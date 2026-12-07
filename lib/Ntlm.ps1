# gmsactl -- ntlm: is Kerberos used, or do Windows logons to the Management Server fall back to NTLM? (menu 18,
# command `ntlm`): audits for Kerberos falling back to NTLM, and a failed audit offers a troubleshooting path.
# Needs only the inventory (discover). Read-only, except the optional collector task (below) and the HTTP SPN fix
# offered after the troubleshooting (Invoke-GmsaNtlmSpnFix), each asked for.
#
# Per Management Server host (the hosts running the Management Server service; -Hosts for others), over WinRM:
#   network logons   the Security log's successful (4624) and failed (4625) network logons (type 3), counted by
#                    package (Kerberos / NTLM, NTLM V1 apart), account and source. Observed in testing: the recorders'
#                    gMSAs log on to the Management Server as Kerberos; an NTLM session shows as NTLM / NTLM V2. Needs
#                    "Audit Logon" (success) on the server, which the Windows STIG requires
#   Kerberos errors  System log events of the Kerberos client (Microsoft-Windows-Security-Kerberos), e.g.
#                    KRB_AP_ERR_MODIFIED (a ticket sealed for another account: SPN on the wrong account)
#   NTLM audit       Microsoft-Windows-NTLM/Operational, when NTLM auditing is on (counts only)
#   IDP log          C:\ProgramData\Milestone\IDP\Logs (idp.log and Archive\idp-*.log): Windows logins
#                    (grant windows_credentials / windows_auth) that failed without a success right after, and
#                    every line naming Kerberos, NTLM, Negotiate or an SSPI error (-IdpPattern). Observed in testing: Milestone
#                    2024 R2 logs each Windows login as a failed grant followed within a second by a success (read as
#                    the Negotiate challenge, UNVERIFIED); its log never names Kerberos or NTLM. The wording of its
#                    Kerberos lines in other deployments is UNVERIFIED, so those lines are counted and shown, not interpreted
#   IIS              Windows authentication of /IDP and /API: kernel-mode authentication and useAppPoolCredentials
#                    decide which account opens HTTP tickets (observed in testing: kernel mode on, app-pool credentials off, so the
#                    COMPUTER account, although the pools run as the Management Server's service account)
# Window: the last -NtlmDays (7) days, starting no earlier than the last gmsactl change (conversion, NETWORK
# SERVICE move, SPN or Kerberos fix), so logons before the change do not count.
# Verdict per server: PASS = Windows network logons by domain accounts and none by NTLM; FAIL = any NTLM one (or a
# Kerberos error); NOT PROVEN = no Windows logon in the window (wait for user activity), or the log does not reach back.
# Troubleshooting (offered after a FAIL; -Troubleshoot runs it unattended): read-only
#   names            the names the recorders use for the Management Server (RecorderConfig.xml); an IP address
#                    cannot use Kerberos
#   HTTP SPNs        for each name: which account holds HTTP/<name> (or HOST/<name>) against the account that opens
#                    the tickets (above): wrong account -> KRB_AP_ERR_MODIFIED -> NTLM; none -> no ticket -> NTLM;
#                    two -> the DC refuses -> NTLM
#   each source      an NTLM source that is a Milestone server: from it, over WinRM, a ticket for HTTP/<name> as the
#                    computer (klist -li 0x3e7 get), its DC (nltest), TCP 88 to that DC, its clock against the DC.
#                    The error says network (no KDC), configuration (no SPN, encryption types) or clock. Another
#                    source (a workstation): tools\Test-KerberosToMilestone.ps1, run there as an affected user
#   fix              the HTTP SPN rows the script can mend (Fix): typed FIX or -NtlmFix, journaled with the previous owners
#   then             the kerberos check (menu 16) for clocks, secure channels, VideoOS SPNs and encryption types
# Collector (optional; see README): the Security log of a busy server can roll over within days and the IDP
# log keeps about 20 files, so an audit that must cover weeks needs a record kept on the server. -NtlmCollector
# Install puts C:\ProgramData\gmsactl\auth-audit\Collect-AuthAudit.ps1 (folder: SYSTEM and Administrators only) and an
# hourly SYSTEM task '\gmsactl\gmsactl auth audit' that writes the same counts for each hour into <yyyyMMdd>.jsonl
# (kept 90 days). The audit then reads those files for the hours they cover and the live logs after. Offered when the
# Security log does not reach back to the window's start. -NtlmCollector Remove takes task and folder away.
# Reports: gmsactl-logs\gmsactl-ntlm-<ms>.csv (this run) and gmsactl-ntlm-history.csv (one line per run and server).

$script:GmsaNtlmColumns = @('ManagementServer', 'Server', 'Check', 'Result', 'Account', 'Source', 'Count', 'LastUtc', 'Detail', 'WindowUtc', 'LastUpdateUtc')
$script:GmsaNtlmHistColumns = @('RunUtc', 'ManagementServer', 'Server', 'SinceUtc', 'CoveredFromUtc', 'Kerberos', 'Ntlm', 'NtlmV1', 'KerberosErrors', 'IdpWindowsFailures', 'Verdict')
$script:GmsaIdpLogDir = 'C:\ProgramData\Milestone\IDP\Logs'
$script:GmsaIdpPattern = '(?i)kerberos|\bntlm\b|negotiate|spnego|SEC_E_|KRB_AP|KRB_ERR|KDC_ERR|0x8009030[0-9a-f]|0x8009034[0-9a-f]|AcceptSecurityContext|InitializeSecurityContext|logon failure'
$script:GmsaAuthCollectorDir = 'C:\ProgramData\gmsactl\auth-audit'

# A time from a fact: a DateTime, or text in round-trip form (JSON from the collector: PS 5.1 keeps text, PS 7 makes
# a DateTime of it). UTC, or $null.
function ConvertTo-GmsaAuthUtc { param([object]$Value)
  if ($null -eq $Value -or '' -eq $Value) { return $null }
  if ($Value -is [datetime]) { if ($Value.Kind -eq 'Unspecified') { return [datetime]::SpecifyKind($Value, 'Utc') }; return $Value.ToUniversalTime() }
  try { return [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() } catch { return $null }
}

# On the Management Server (WinRM, or the collector task): the counts for [Since, Until). Every time is text in
# round-trip form, so the result survives JSON unchanged. Read-only.
$script:GmsaAuthFactsScript = {
  param([datetime]$Since, [datetime]$Until, [string]$IdpDir = 'C:\ProgramData\Milestone\IDP\Logs', [string]$Pattern = '', [int]$Max = 200000)
  $s = $Since.ToUniversalTime(); $u = $Until.ToUniversalTime()
  $rt = { param($t) if ($null -eq $t) { '' } else { ([datetime]$t).ToUniversalTime().ToString('o') } }
  $tw = "TimeCreated[@SystemTime>='$($s.ToString('yyyy-MM-ddTHH:mm:ss.000Z'))' and @SystemTime<'$($u.ToString('yyyy-MM-ddTHH:mm:ss.000Z'))']"
  $o = [ordered]@{ Host = $env:COMPUTERNAME; Fqdn = ''; Domain = ''; SinceUtc = (& $rt $s); UntilUtc = (& $rt $u); SecOldestUtc = ''; Logons = @(); LogonCapped = $false
                   Krb = @(); NtlmOp = @(); Idp = $null; Iis = @(); Errors = @() }
  try { $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop; $o.Domain = [string]$cs.Domain; $o.Fqdn = "$($cs.DNSHostName).$($cs.Domain)" } catch { $o.Errors += "computer: $($_.Exception.Message)" }
  $read = { param($log, $xp, $max) try { @(Get-WinEvent -LogName $log -FilterXPath $xp -MaxEvents $max -ErrorAction Stop) } catch { if ($_.Exception.Message -match 'No events were found|There is not an event log|could not be found') { @() } else { throw } } }
  try { $o.SecOldestUtc = & $rt (Get-WinEvent -LogName Security -MaxEvents 1 -Oldest -ErrorAction Stop).TimeCreated } catch { $o.Errors += "Security log: $(($_.Exception.Message -split "`n")[0])" }
  # network logons (type 3); property positions are the same in every version of 4624 / 4625
  $g = @{}
  foreach ($k in @(@{ Id = 4624; Kind = 'logon'; P = 10; W = 11; L = 14; I = 18; St = -1 }, @{ Id = 4625; Kind = 'fail'; P = 12; W = 13; L = 15; I = 19; St = 9 })) {
    try { $ev = & $read 'Security' "*[System[EventID=$($k.Id) and $tw]] and *[EventData[Data[@Name='LogonType']='3']]" $Max } catch { $o.Errors += "Security $($k.Id): $(($_.Exception.Message -split "`n")[0])"; continue }
    if (@($ev).Count -ge $Max) { $o.LogonCapped = $true }
    foreach ($e in @($ev)) { $p = $e.Properties
      $st = ''; if ($k.St -ge 0) { try { $st = '0x{0:x8}' -f [uint32]$p[$k.St].Value } catch { $st = [string]$p[$k.St].Value } }
      $row = @([string]$k.Kind, [string]$p[$k.P].Value, [string]$p[$k.L].Value, [string]$p[6].Value, [string]$p[5].Value, [string]$p[$k.I].Value, [string]$p[$k.W].Value, $st)
      $key = $row -join '|'
      if (-not $g.ContainsKey($key)) { $g[$key] = [pscustomobject]@{ Kind = $row[0]; Pkg = $row[1]; Lm = $row[2]; Domain = $row[3]; User = $row[4]; Ip = $row[5]; Ws = $row[6]; Status = $row[7]; Count = 0; LastUtc = $e.TimeCreated.ToUniversalTime() } }
      $g[$key].Count++; $t = $e.TimeCreated.ToUniversalTime(); if ($t -gt $g[$key].LastUtc) { $g[$key].LastUtc = $t } } }
  $o.Logons = @($g.Values | ForEach-Object { $_.LastUtc = & $rt $_.LastUtc; $_ })
  # Kerberos client errors and NTLM audit events: counted by id (and the Kerberos error name), one sample each
  foreach ($k in @(@{ Log = 'System'; Xp = "*[System[Provider[@Name='Microsoft-Windows-Security-Kerberos' or @Name='Kerberos'] and $tw]]"; To = 'Krb' },
                   @{ Log = 'Microsoft-Windows-NTLM/Operational'; Xp = "*[System[$tw]]"; To = 'NtlmOp' })) {
    try { $ev = & $read $k.Log $k.Xp 5000 } catch { $o.Errors += "$($k.Log): $(($_.Exception.Message -split "`n")[0])"; continue }
    $m = @{}
    foreach ($e in @($ev)) { $msg = ''; try { $msg = ([string]$e.Message) -replace '\s+', ' ' } catch {}
      $code = if ($msg -match '\b(KRB_[A-Z_]+|KDC_ERR_[A-Z_]+)\b') { $Matches[1] } elseif ($msg -match '\b0x[0-9a-fA-F]{1,8}\b') { $Matches[0] } else { '' }
      $key = "$($e.Id)|$code"
      if (-not $m.ContainsKey($key)) { $m[$key] = [pscustomobject]@{ Id = [int]$e.Id; Code = $code; Count = 0; LastUtc = $e.TimeCreated.ToUniversalTime(); Sample = $(if ($msg.Length -gt 400) { $msg.Substring(0, 400) } else { $msg }) } }
      $m[$key].Count++; $t = $e.TimeCreated.ToUniversalTime(); if ($t -gt $m[$key].LastUtc) { $m[$key].LastUtc = $t } }
    $o[$k.To] = @($m.Values | ForEach-Object { $_.LastUtc = & $rt $_.LastUtc; $_ }) }
  # the IDP log
  $idp = [ordered]@{ Dir = $IdpDir; Files = 0; Lines = 0; WinOk = 0; WinFail = 0; WinUnrecovered = 0; Matches = @(); Error = '' }
  try {
    if (-not (Test-Path -LiteralPath $IdpDir)) { $idp.Error = "not found: $IdpDir" }
    else {
      $rx = '^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?)([+-]\d\d:\d\d|Z)?\s+\[\s*\d+\]\s+(\w+)\s+-\s+(.*)$'
      $inv = [Globalization.CultureInfo]::InvariantCulture; $pend = @{}; $mm = @{}; $inWin = $false; $last = $null
      $note = { param($shape, $line, $t, $lvl)
        $sh = ($shape -replace '[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}', '<id>' -replace '"[^"]{0,200}"', '"x"' -replace "'[^']{0,200}'", "'x'" -replace '\d+', 'N')
        if ($sh.Length -gt 200) { $sh = $sh.Substring(0, 200) }
        if (-not $mm.ContainsKey($sh)) { $mm[$sh] = [pscustomobject]@{ Shape = $sh; Level = $lvl; Count = 0; LastUtc = $t; Sample = $(if ($line.Length -gt 400) { $line.Substring(0, 400) } else { $line }) } }
        $mm[$sh].Count++; if ($t -gt $mm[$sh].LastUtc) { $mm[$sh].LastUtc = $t } }
      foreach ($f in @(Get-ChildItem -LiteralPath $IdpDir -Recurse -File -Filter '*.log' -ErrorAction Stop | Where-Object { $_.LastWriteTimeUtc -ge $s } | Sort-Object LastWriteTimeUtc)) {
        $idp.Files++
        $fs = [IO.File]::Open($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')   # the IDP keeps idp.log open
        $sr = New-Object IO.StreamReader($fs)
        try { while ($null -ne ($l = $sr.ReadLine())) {
          if ($l -match $rx) {
            $txt = $Matches[1]; $off = $Matches[2]; $lvl = $Matches[3]; $msg = $Matches[4]
            $t = $null
            try { if ($off -and $off -ne 'Z') { $t = [DateTimeOffset]::ParseExact("$txt$off", 'yyyy-MM-dd HH:mm:ss.FFFFFFFzzz', $inv).UtcDateTime } else { $t = [datetime]::ParseExact($txt, 'yyyy-MM-dd HH:mm:ss.FFFFFFF', $inv).ToUniversalTime() } } catch { continue }
            $inWin = ($t -ge $s -and $t -lt $u); $last = $t; if (-not $inWin) { continue }
            $idp.Lines++
            if ($msg -match '"GrantType":"(windows_credentials|windows_auth)"') {
              $cid = if ($msg -match '"ClientId":"([^"]*)"') { $Matches[1] } else { '?' }
              if ($msg -match '^Token request validation success') { $idp.WinOk++
                if ($pend.ContainsKey($cid)) { if (($t - $pend[$cid]).TotalSeconds -gt 10) { $idp.WinUnrecovered++ }; $pend.Remove($cid) } }
              elseif ($lvl -match '^(ERROR|WARN|FATAL)') { $idp.WinFail++
                if ($pend.ContainsKey($cid) -and ($t - $pend[$cid]).TotalSeconds -gt 10) { $idp.WinUnrecovered++ }
                $pend[$cid] = $t } }
            if ($Pattern -and $msg -match $Pattern) { & $note $msg $msg $t $lvl }
          }
          elseif ($inWin -and $Pattern -and $l -match $Pattern) { & $note "(continued) $($l.Trim())" $l.Trim() $last 'TEXT' }   # a stack trace or a wrapped message
        } } finally { $sr.Close(); $fs.Close() } }
      foreach ($cid in @($pend.Keys)) { if (($u - $pend[$cid]).TotalSeconds -gt 10) { $idp.WinUnrecovered++ } }
      $idp.Matches = @($mm.Values | ForEach-Object { $_.LastUtc = & $rt $_.LastUtc; $_ })
    } } catch { $idp.Error = ($_.Exception.Message -split "`n")[0] }
  $o.Idp = [pscustomobject]$idp
  # IIS Windows authentication of the Milestone applications that take Windows logins
  try { Import-Module WebAdministration -ErrorAction Stop
    foreach ($a in @(Get-WebApplication -ErrorAction Stop | Where-Object { $_.path -in '/IDP', '/API', '/ManagementServer' })) {
      $site = if ([string]$a.ItemXPath -match "@name='([^']+)'") { $Matches[1] } else { 'Default Web Site' }
      $w = Get-WebConfiguration -Filter system.webServer/security/authentication/windowsAuthentication -PSPath 'IIS:\' -Location "$site$($a.path)" -ErrorAction Stop
      $pool = Get-Item "IIS:\AppPools\$($a.applicationPool)" -ErrorAction Stop
      $o.Iis += [pscustomobject]@{ App = [string]$a.path; Site = $site; Enabled = [bool]$w.enabled; Kernel = [bool]$w.useKernelMode; AppPoolCreds = [bool]$w.useAppPoolCredentials
                                   Providers = (@($w.providers.Collection | ForEach-Object { [string]$_.value }) -join ','); Pool = [string]$a.applicationPool
                                   PoolIdentity = [string]$pool.processModel.identityType; PoolUser = [string]$pool.processModel.userName } } }
  catch { $o.Errors += "IIS: $(($_.Exception.Message -split "`n")[0])" }
  [pscustomobject]$o
}

# A facts object with every field (the mock and the tests build theirs with it).
function New-GmsaAuthFacts { param([hashtable]$Values = @{})
  $o = [ordered]@{ Host = ''; Fqdn = ''; Domain = ''; SinceUtc = ''; UntilUtc = ''; SecOldestUtc = ''; Logons = @(); LogonCapped = $false; Krb = @(); NtlmOp = @(); Errors = @(); Iis = @()
                   Idp = [pscustomobject]@{ Dir = ''; Files = 0; Lines = 0; WinOk = 0; WinFail = 0; WinUnrecovered = 0; Matches = @(); Error = '' } }
  foreach ($k in $Values.Keys) { $o[$k] = $Values[$k] }
  return [pscustomobject]$o
}

# Sums hourly (collector) and live facts into one. The newest one gives the host facts, the IIS settings and the
# Security log's oldest event. Pure.
function Merge-GmsaAuthFacts { param([object[]]$Facts)
  $f = @($Facts | Where-Object { $_ } | Sort-Object { ConvertTo-GmsaAuthUtc $_.UntilUtc })
  if (-not $f) { return $null }
  $sum = { param([hashtable]$into, [object[]]$items, [string[]]$keys, [string[]]$copy)
    foreach ($i in @($items | Where-Object { $_ })) {
      $k = (@($keys | ForEach-Object { [string]$i.$_ }) -join '|')
      if (-not $into.ContainsKey($k)) { $n = [ordered]@{}; foreach ($c in $copy) { $n[$c] = $i.$c }; $n.Count = 0; $n.LastUtc = $null; $into[$k] = [pscustomobject]$n }
      $into[$k].Count += [int]$i.Count; $t = ConvertTo-GmsaAuthUtc $i.LastUtc; if ($t -and (-not $into[$k].LastUtc -or $t -gt $into[$k].LastUtc)) { $into[$k].LastUtc = $t } } }
  $lg = @{}; $kr = @{}; $nt = @{}; $im = @{}
  foreach ($x in $f) {
    & $sum $lg @($x.Logons) @('Kind', 'Pkg', 'Lm', 'Domain', 'User', 'Ip', 'Ws', 'Status') @('Kind', 'Pkg', 'Lm', 'Domain', 'User', 'Ip', 'Ws', 'Status')
    & $sum $kr @($x.Krb) @('Id', 'Code') @('Id', 'Code', 'Sample')
    & $sum $nt @($x.NtlmOp) @('Id', 'Code') @('Id', 'Code', 'Sample')
    if ($x.Idp) { & $sum $im @($x.Idp.Matches) @('Shape') @('Shape', 'Level', 'Sample') } }
  $new = $f[-1]
  $idp = [pscustomobject]@{ Dir = $(if ($new.Idp) { [string]$new.Idp.Dir } else { '' }); Files = 0; Lines = 0; WinOk = 0; WinFail = 0; WinUnrecovered = 0; Matches = @($im.Values); Error = '' }
  foreach ($x in @($f | Where-Object { $_.Idp })) { foreach ($n in 'Files', 'Lines', 'WinOk', 'WinFail', 'WinUnrecovered') { $idp.$n += [int]$x.Idp.$n } }
  $idp.Error = (@($f | Where-Object { $_.Idp -and $_.Idp.Error } | ForEach-Object { [string]$_.Idp.Error } | Sort-Object -Unique) -join '; ')
  $iis = @(@($f | Where-Object { @($_.Iis).Count } | Select-Object -Last 1) | ForEach-Object { @($_.Iis) })
  return (New-GmsaAuthFacts @{ Host = [string]$new.Host; Fqdn = [string]$new.Fqdn; Domain = [string]$new.Domain
    SinceUtc = (@($f | ForEach-Object { ConvertTo-GmsaAuthUtc $_.SinceUtc } | Where-Object { $_ } | Sort-Object) | Select-Object -First 1)
    UntilUtc = (ConvertTo-GmsaAuthUtc $new.UntilUtc); SecOldestUtc = (ConvertTo-GmsaAuthUtc $new.SecOldestUtc)
    Logons = @($lg.Values); LogonCapped = [bool](@($f | Where-Object { $_.LogonCapped }).Count); Krb = @($kr.Values); NtlmOp = @($nt.Values); Idp = $idp; Iis = $iis
    Errors = @($f | ForEach-Object { @($_.Errors) } | Where-Object { $_ } | Sort-Object -Unique) })
}

# What a Kerberos error name or status code most likely means, and where to look. Pure.
function Get-GmsaKrbErrorHint { param([string]$Text)
  $t = [string]$Text
  switch -Regex ($t) {
    'KRB_AP_ERR_MODIFIED|0xc0000033|0x29\b' { return 'configuration: the ticket was sealed for another account than the one that opened it -- the SPN is on the wrong account (or on two), or the account''s password changed and the client holds an old ticket' }
    'KDC_ERR_S_PRINCIPAL_UNKNOWN|0xc000018b|\b0x7\b' { return 'configuration: no account holds that SPN (a missing SPN answers 0xc000018b), or the client uses a name (alias, IP address) no SPN covers' }
    'PRINCIPAL_NOT_UNIQUE|\b0x8\b' { return 'configuration: two accounts hold the same SPN; the DC refuses the ticket' }
    'KRB_AP_ERR_SKEW|0xc0000133|0x25\b' { return 'clock: more than 5 minutes between client, server and DC' }
    'ETYPE_NOTSUPP|0xc00002fd|\b0xe\b|0x80090342' { return 'configuration: no encryption type both sides allow (the account''s msDS-SupportedEncryptionTypes, the policy, or a password set before AES)' }
    'no logon servers|0xc000005e|0x51f\b|0x80090311|NO_AUTHENTICATING_AUTHORITY|KDC_UNREACH|0xc0000192|cannot contact' { return 'network: no domain controller answered for Kerberos (TCP/UDP 88 between the client and its DC, DNS SRV records, or the client''s site)' }
    'KRB_AP_ERR_TKT_EXPIRED|KRB_AP_ERR_TKT_NYV' { return 'clock or ticket age: the ticket expired or is not yet valid' }
    'KDC_ERR_C_PRINCIPAL_UNKNOWN|0xc0000064' { return 'configuration: the client account does not exist where the DC looked (deleted, renamed, or another domain without a trust path)' }
    'KDC_ERR_PREAUTH_FAILED|0xc000006a' { return 'credentials: wrong password for the client account (a stale password stored in a service, a task or a mapped drive)' }
    'KRB_AP_ERR_BAD_INTEGRITY|0xc000006d' { return 'configuration: the ticket did not decrypt (the account''s key does not match: password changed, duplicate SPN)' }
  }
  return ''
}

# The account whose key opens HTTP tickets for an IIS application: the computer account with kernel-mode
# authentication and useAppPoolCredentials off (or a built-in pool identity), else the pool's user. Pure.
function Get-GmsaHttpTicketAccount { param([object]$Iis, [string]$Server)
  $pc = "$(Get-GmsaShortName $Server)`$"
  if (-not $Iis) { return [pscustomobject]@{ Account = $pc; Why = 'IIS settings not read: assumed the default (kernel-mode authentication, the computer account)' } }
  if ([string]$Iis.PoolIdentity -in 'ApplicationPoolIdentity', 'NetworkService', 'LocalSystem', 'LocalService' -or -not $Iis.PoolUser) { return [pscustomobject]@{ Account = $pc; Why = "$($Iis.App) runs in $($Iis.Pool) as $($Iis.PoolIdentity): the computer account opens the tickets" } }
  $user = (([string]$Iis.PoolUser -split '\\')[-1]) -replace '@.*$', ''
  if ($Iis.Kernel -and -not $Iis.AppPoolCreds) { return [pscustomobject]@{ Account = $pc; Why = "$($Iis.App): kernel-mode authentication on and useAppPoolCredentials off, so the computer account opens the tickets, not $($Iis.PoolUser) (the pool's account)" } }
  return [pscustomobject]@{ Account = $user; Why = "$($Iis.App): $(if (-not $Iis.Kernel) { 'kernel-mode authentication off' } else { 'useAppPoolCredentials on' }), so the pool's account $($Iis.PoolUser) opens the tickets" }
}

# Findings from merged facts. Rows: Server, Check, Result (OK/WARN/FAIL/INFO), Account, Source, Count, LastUtc, Detail.
# Returns @{ Rows; Verdict; Kerberos; Ntlm; NtlmV1; KrbErrors; IdpFail; NtlmSources }. Pure.
# -OnlyAccounts: count only logons by these accounts (sAMAccountNames; a recorder read for the Milestone servers' own
# logons, -NtlmRecorders); none then means the Milestone servers do not use Windows logons there.
function Get-GmsaNtlmFindings { param([object]$Facts, [string]$Server, [datetime]$SinceUtc, [int]$Top = 25, [string[]]$OnlyAccounts = @())
  $rows = New-Object System.Collections.ArrayList
  $add = { param($check, $result, $detail, $acct = '', $src = '', $count = '', $last = $null) [void]$rows.Add([pscustomobject]@{ Server = $Server; Check = $check; Result = $result; Account = $acct; Source = $src; Count = [string]$count; LastUtc = $(if ($last) { Format-GmsaUtc $last } else { '' }); Detail = $detail }) }
  $me = Get-GmsaShortName $(if ($Facts.Host) { [string]$Facts.Host } else { $Server })
  $src = { param($l) $ip = ([string]$l.Ip) -replace '^::ffff:', ''; if ($ip -and $ip -notin '-', '') { if ($ip -in '::1', '127.0.0.1') { "$me (itself)" } else { $ip } } elseif ([string]$l.Ws -and [string]$l.Ws -ne '-') { ([string]$l.Ws).TrimStart('\') } else { '(source not logged)' } }
  $ok = @($Facts.Logons | Where-Object { $_ -and $_.Kind -eq 'logon' })
  # who counts: domain accounts (computers and gMSAs included); not anonymous, not the server's own local accounts
  $isDomain = { param($l) $d = [string]$l.Domain; $u = [string]$l.User
    -not ($u -match '^(ANONYMOUS LOGON|-)?$' -or $d -match '^(NT AUTHORITY|NT-AUTORIT.*|Window Manager|Font Driver Host)$' -or ($d -ieq $me) -or $d -eq '' -or $d -eq '-') }
  $only = @($OnlyAccounts | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLower() })
  $mine = { param($l) -not $only.Count -or $only -contains ([string]$l.User).ToLower() }
  $dom = @($ok | Where-Object { (& $isDomain $_) -and (& $mine $_) }); $other = @($ok | Where-Object { -not (& $isDomain $_) -and -not $only.Count })
  $krb = @($dom | Where-Object { $_.Pkg -eq 'Kerberos' }); $ntlm = @($dom | Where-Object { $_.Pkg -match 'NTLM' })
  $sumOf = { param($x) [int](@($x | ForEach-Object { [int]$_.Count }) | Measure-Object -Sum).Sum }
  $nK = & $sumOf $krb; $nN = & $sumOf $ntlm; $v1 = @($ntlm | Where-Object { $_.Lm -match 'V1' -or $_.Lm -eq 'LM' }); $nV1 = & $sumOf $v1
  $since = Format-GmsaUtc $SinceUtc
  # log coverage
  $oldest = ConvertTo-GmsaAuthUtc $Facts.SecOldestUtc; $from = ConvertTo-GmsaAuthUtc $Facts.SinceUtc
  $covered = if ($from -and $from -gt $SinceUtc) { $from } else { $SinceUtc }
  if ($oldest -and $oldest -gt $covered) { $covered = $oldest }
  $short = ($covered - $SinceUtc).TotalHours -gt 1
  if ($short) { & $add 'log coverage' 'WARN' "the Security log holds events only since $(Format-GmsaUtc $covered) (window from $since UTC): earlier logons are not known. A busy server's log rolls over; the collector task keeps a record (ntlm -NtlmCollector Install)" }
  if ($Facts.LogonCapped) { & $add 'log coverage' 'WARN' 'more network logons than the read limit: the counts are a lower bound' }
  foreach ($e in @($Facts.Errors)) { & $add 'read' 'WARN' ([string]$e) }
  # Kerberos and NTLM
  $kAcc = @($krb | ForEach-Object { "$($_.Domain)\$($_.User)" } | Sort-Object -Unique)
  if ($nK) { & $add 'Kerberos' 'OK' "$nK network logon(s) by $($kAcc.Count) domain account(s) used Kerberos" '' '' $nK (@($krb | ForEach-Object { ConvertTo-GmsaAuthUtc $_.LastUtc } | Sort-Object) | Select-Object -Last 1) }
  $grp = @($ntlm | Group-Object { "$($_.Domain)\$($_.User)|$(& $src $_)" } | ForEach-Object { [pscustomobject]@{ Key = $_.Name; Rows = $_.Group; N = (& $sumOf $_.Group) } } | Sort-Object N -Descending)
  $i = 0
  foreach ($x in $grp) { $i++; if ($i -gt $Top) { break }
    $acct, $s = $x.Key -split '\|', 2
    $lm = @($x.Rows | ForEach-Object { [string]$_.Lm } | Where-Object { $_ -and $_ -ne '-' } | Sort-Object -Unique) -join '/'
    & $add 'NTLM fallback' 'FAIL' "$($x.N) network logon(s) by $acct from $s used NTLM$(if ($lm) { " ($lm)" }) instead of Kerberos" $acct $s $x.N (@($x.Rows | ForEach-Object { ConvertTo-GmsaAuthUtc $_.LastUtc } | Sort-Object) | Select-Object -Last 1) }
  if ($grp.Count -gt $Top) { & $add 'NTLM fallback' 'FAIL' "and $($grp.Count - $Top) more account/source pair(s) (all in the history file's counts)" }
  if ($nV1) { & $add 'NTLMv1' 'FAIL' "$nV1 of them used NTLM V1 (STIG: LAN Manager authentication level must refuse LM and NTLM V1): $(@($v1 | ForEach-Object { "$($_.Domain)\$($_.User)" } | Sort-Object -Unique) -join ', ')" }
  $anon = & $sumOf @($other | Where-Object { [string]$_.User -match '^ANONYMOUS LOGON$' }); $loc = & $sumOf @($other | Where-Object { [string]$_.User -notmatch '^ANONYMOUS LOGON$' })
  if ($anon -or $loc) { & $add 'not counted' 'INFO' "$(if ($anon) { "$anon anonymous network logon(s)" })$(if ($anon -and $loc) { '; ' })$(if ($loc) { "$loc by local or built-in accounts (no Kerberos for them)" }) -- not counted as fallback" }
  $fail = @($Facts.Logons | Where-Object { $_ -and $_.Kind -eq 'fail' -and (& $isDomain $_) -and (& $mine $_) })
  foreach ($x in @($fail | Group-Object { "$($_.Domain)\$($_.User)|$(& $src $_)|$($_.Pkg)|$($_.Status)" } | Sort-Object { & $sumOf $_.Group } -Descending | Select-Object -First 10)) {
    $acct, $s, $pkg, $stt = $x.Name -split '\|', 4
    & $add 'failed logons' 'WARN' "$(& $sumOf $x.Group) failed network logon(s) by $acct from $s ($pkg, status $stt)$(if ($h = Get-GmsaKrbErrorHint $stt) { ": $h" })" $acct $s (& $sumOf $x.Group) }
  # Kerberos client errors on the server
  $nKe = 0
  foreach ($k in @($Facts.Krb | Where-Object { $_ } | Sort-Object { [int]$_.Count } -Descending)) { $nKe += [int]$k.Count
    $h = Get-GmsaKrbErrorHint "$($k.Code) $($k.Sample)"
    & $add 'Kerberos errors' 'FAIL' "System event $($k.Id)$(if ($k.Code) { " $($k.Code)" }) x$($k.Count)$(if ($h) { " -- $h" }): $($k.Sample)" '' '' $k.Count (ConvertTo-GmsaAuthUtc $k.LastUtc) }
  foreach ($k in @($Facts.NtlmOp | Where-Object { $_ })) { & $add 'NTLM audit log' 'INFO' "NTLM/Operational event $($k.Id) x$($k.Count): $($k.Sample)" '' '' $k.Count (ConvertTo-GmsaAuthUtc $k.LastUtc) }
  # the IDP log
  $idp = $Facts.Idp
  if ($idp) {
    if ($idp.Error) { & $add 'IDP log' 'WARN' "not read: $($idp.Error)" }
    else {
      $d = "$($idp.Lines) line(s) in $($idp.Files) file(s); Windows logins: $($idp.WinOk) succeeded, $($idp.WinFail) failed grant(s) of which $($idp.WinUnrecovered) without a success within 10 s"
      & $add 'IDP log' $(if ($idp.WinUnrecovered) { 'WARN' } else { 'OK' }) $d '' '' $idp.WinUnrecovered
      foreach ($m in @($idp.Matches | Where-Object { $_ } | Sort-Object { [int]$_.Count } -Descending | Select-Object -First 10)) {
        $h = Get-GmsaKrbErrorHint ([string]$m.Sample)
        & $add 'IDP log' $(if ([string]$m.Level -match 'ERROR|WARN|FATAL') { 'WARN' } else { 'INFO' }) "x$($m.Count) [$($m.Level)]$(if ($h) { " -- $h" }): $($m.Sample)" '' '' $m.Count (ConvertTo-GmsaAuthUtc $m.LastUtc) } } }
  # IIS
  foreach ($w in @($Facts.Iis | Where-Object { $_ -and $_.Enabled })) {
    $ta = Get-GmsaHttpTicketAccount $w $Server
    $prov = [string]$w.Providers
    $r = if ($prov -notmatch '(?i)negotiate') { 'FAIL' } else { 'INFO' }
    & $add 'IIS' $r "$($w.App): Windows authentication providers $prov$(if ($r -eq 'FAIL') { ' -- no Negotiate: only NTLM is offered' }); $($ta.Why)" $ta.Account }
  # verdict
  $verdict = if ($nN -or $nKe) { 'FAIL' } elseif (-not $nK -and $only.Count) { 'NONE' } elseif (-not $nK) { 'NOT PROVEN' } elseif ($short) { 'PASS (PART OF THE WINDOW)' } else { 'PASS' }
  $vd = switch -Regex ($verdict) {
    '^FAIL' { "$nN NTLM network logon(s) by domain accounts and $nK Kerberos since $(Format-GmsaUtc $covered)$(if ($nKe) { "; $nKe Kerberos error event(s)" })" }
    '^NONE' { "no network logon by the Milestone servers' accounts since $(Format-GmsaUtc $covered): they do not use Windows authentication to this server, so its names need no SPN for them" }
    '^NOT PROVEN' { "no network logon by a domain account since $(Format-GmsaUtc $covered): nothing to judge yet. Wait for user activity (Smart Client and Management Client logins, recorders connecting) and run ntlm again" }
    default { "$nK network logon(s) by domain accounts, all Kerberos, since $(Format-GmsaUtc $covered)" } }
  & $add 'verdict' $(if ($verdict -like 'PASS*') { 'OK' } elseif ($verdict -eq 'FAIL') { 'FAIL' } else { 'WARN' }) "${verdict}: $vd"
  $srcs = @($grp | ForEach-Object { ($_.Key -split '\|', 2)[1] } | Sort-Object -Unique)
  return [pscustomobject]@{ Rows = @($rows); Verdict = $verdict; Kerberos = $nK; Ntlm = $nN; NtlmV1 = $nV1; KrbErrors = $nKe; IdpFail = [int]$(if ($idp) { $idp.WinUnrecovered } else { 0 }); NtlmSources = $srcs; CoveredFrom = $covered; Short = $short }
}

# The SPN rows for one name clients use for the Management Server. $Owners: spn (lower) -> account names. Pure.
# Fix (on FAIL rows the script can mend): the SPN to register on $TicketAccount (and remove from any other account).
# -CnameOf: $Name is a CNAME of that name. Observed in testing: a .NET Framework client given a CNAME asks for
# HTTP/<target>, so the target's SPN decides; HTTP/<cname> is not needed for such clients.
function Get-GmsaHttpSpnRows { param([string]$Server, [string]$Name, [string]$TicketAccount, [hashtable]$Owners, [string]$UsedBy = '', [string]$CnameOf = '')
  $mk = { param($r, $d, $fix = '') [pscustomobject]@{ Server = $Server; Check = 'troubleshoot: HTTP SPN'; Result = $r; Account = $TicketAccount; Source = $Name; Count = ''; LastUtc = ''; Detail = $d; Fix = $fix } }
  if ($CnameOf -and $CnameOf -ine $Name) {
    $t = Get-GmsaHttpSpnRows -Server $Server -Name $CnameOf -TicketAccount $TicketAccount -Owners $Owners
    $by0 = if ($UsedBy) { " (used by $UsedBy)" } else { '' }
    if ($t.Result -eq 'OK') { return (& $mk 'OK' "$Name$by0 is a CNAME of ${CnameOf}: Windows .NET clients (Milestone's) ask for HTTP/$CnameOf, and $($t.Detail -replace '^HTTP/\S+ |^HOST/\S+ ', 'its SPN ')") }
    return (& $mk $t.Result "$Name$by0 is a CNAME of ${CnameOf}: clients ask for HTTP/$CnameOf, and $($t.Detail)" $t.Fix) }
  $by = if ($UsedBy) { " (used by $UsedBy)" } else { '' }
  if (Test-GmsaIpAddress $Name) { return (& $mk 'FAIL' "clients reach the Management Server by the address $Name${by}: Kerberos needs a name, so every such logon is NTLM. Point them at the host name (the recorder's Server Configurator, the client's login address)") }
  $o = { param($s) @(if ($Owners.ContainsKey($s.ToLower())) { $Owners[$s.ToLower()] }) }
  $http = @(& $o "HTTP/$Name"); $hostSpn = @(& $o "HOST/$Name")
  $ta = $TicketAccount; $isPc = $ta -match '\$$'
  if ($http.Count -gt 1) { return (& $mk 'FAIL' "HTTP/$Name$by is on $($http.Count) accounts ($($http -join ', ')): the DC refuses the ticket and clients fall back to NTLM. Keep it on $ta only" "HTTP/$Name") }
  if ($http.Count -eq 1 -and $http[0] -ine $ta) { return (& $mk 'FAIL' "HTTP/$Name$by is on $($http[0]), but $ta opens the tickets (see IIS): every ticket fails to open (KRB_AP_ERR_MODIFIED) and the logon falls back to NTLM. Move HTTP/$Name to $ta$(if ($isPc -and ($hostSpn -contains $ta)) { " -- or remove it: HOST/$Name on $ta covers HTTP already" })" "HTTP/$Name") }
  if ($http.Count -eq 1) { return (& $mk 'OK' "HTTP/$Name$by is on $ta, the account that opens the tickets") }
  if ($isPc -and $hostSpn.Count -eq 1 -and $hostSpn[0] -ieq $ta) { return (& $mk 'OK' "HOST/$Name$by is on $ta (it covers HTTP): tickets are sealed for the account that opens them") }
  if ($hostSpn.Count -gt 1) { return (& $mk 'FAIL' "HOST/$Name$by is on $($hostSpn.Count) accounts ($($hostSpn -join ', ')): the DC refuses the ticket") }
  if ($hostSpn.Count -eq 1) { return (& $mk 'FAIL' "HOST/$Name$by is on $($hostSpn[0]), but $ta opens the tickets: register HTTP/$Name on $ta" "HTTP/$Name") }
  return (& $mk 'FAIL' "no account holds HTTP/$Name or HOST/$Name$by (a second A record or another name the computer account does not carry; a CNAME is judged by its target): clients get no ticket and use NTLM (configuration). Register HTTP/$Name on $ta" "HTTP/$Name")
}

# One client test (from a Milestone server) turned into rows. Pure.
function Get-GmsaKrbClientRows { param([object]$Test, [string]$Server, [string]$Source)
  $rows = @(); $c = Get-GmsaShortName ([string]$Test.Host)
  $mk = { param($chk, $r, $d) [pscustomobject]@{ Server = $Server; Check = "troubleshoot: $chk"; Result = $r; Account = "$c`$"; Source = $Source; Count = ''; LastUtc = ''; Detail = $d } }
  if (-not $Test.Dc) { $rows += & $mk 'client DC' 'FAIL' "$c found no domain controller ($($Test.DcError)): network or DNS (the _ldap/_kerberos SRV records, its site)" }
  else {
    $rows += & $mk 'client DC' 'OK' "$c uses $($Test.Dc)"
    if ($Test.Port88 -eq $false) { $rows += & $mk 'client to KDC' 'FAIL' "$c cannot open TCP 88 to $($Test.Dc): network (a firewall between them); without it a large ticket cannot be fetched and Windows falls back to NTLM" }
    elseif ($Test.Port88) { $rows += & $mk 'client to KDC' 'OK' "TCP 88 to $($Test.Dc) open" }
    if ($null -ne $Test.OffsetSec) { $a = [math]::Abs([double]$Test.OffsetSec)
      $rows += & $mk 'client clock' $(if ($a -gt 300) { 'FAIL' } elseif ($a -gt 60) { 'WARN' } else { 'OK' }) ("{0:0.0} s from {1}{2}" -f $a, $Test.Dc, $(if ($a -gt 300) { ' (Kerberos refuses more than 5 minutes)' })) } }
  foreach ($r in @($Test.Resolve)) { if (-not $r.Addresses) { $rows += & $mk 'client DNS' 'FAIL' "$c cannot resolve $($r.Name)" } }
  foreach ($t in @($Test.Tests)) {
    if ($t.Ok) { $rows += & $mk 'client ticket' 'OK' "$c got a ticket for $($t.Spn) ($($t.Enc)): this client can use Kerberos to that name -- if its logons are still NTLM, the server does not accept the ticket (see the HTTP SPN rows) or the client connects by another name or an address" }
    else { $h = Get-GmsaKrbErrorHint "$($t.Code) $($t.Text)"
      $rows += & $mk 'client ticket' 'FAIL' "$c got no ticket for $($t.Spn): $($t.Code) $($t.Text)$(if ($h) { " -- $h" })" } }
  return $rows
}

# The Management Server hosts of an inventory: the hosts running its service, else the Management Server's name.
function Get-GmsaMsHosts { param([object]$Inventory)
  $h = @(@($Inventory.Hosts) | Where-Object { @($_.Services | Where-Object { [string]$_.DisplayName -eq 'Milestone XProtect Management Server' }).Count })
  if ($h) { return @($h | ForEach-Object { if ($_.PSObject.Properties.Name -contains 'Fqdn' -and $_.Fqdn) { [string]$_.Fqdn } else { [string]$_.Host } }) }
  return @([string]$Inventory.ManagementServer)
}

# The last time gmsactl changed something Kerberos depends on (any host): conversions, NETWORK SERVICE moves, SPN
# and Kerberos fixes. UTC or $null.
function Get-GmsaLastAuthChange { param([object[]]$Records)
  $last = $null
  foreach ($r in @($Records)) {
    if ($r.event -ne 'result' -or [string]$r.status -ne 'OK') { continue }
    $act = if ($r.PSObject.Properties.Name -contains 'action') { [string]$r.action } else { '' }
    $id = if ($r.PSObject.Properties.Name -contains 'id') { [string]$r.id } else { '' }
    if (-not ($act -in 'run conversion worker', 'svc-netsvc' -or $act -like 'kerberos fix*' -or $id -like 'spn:*')) { continue }
    $t = ConvertTo-GmsaAuthUtc $r.ts; if ($t -and (-not $last -or $t -gt $last)) { $last = $t } }
  return $last
}

function Invoke-GmsaNtlmAudit {
  param([hashtable]$Provider, [object]$Inventory, [string]$WorkDir, [string[]]$Hosts = @(), [int]$Days = 7, [switch]$Interactive, [switch]$Troubleshoot,
        [switch]$NoFix, [string]$Collector = '', [string]$IdpLogPath = '', [string]$IdpPattern = '', [datetime]$NowUtc = [datetime]::MinValue,
        [switch]$Fix, [switch]$Recorders)
  $ms = [string]$Inventory.ManagementServer
  $now = if ($NowUtc -ne [datetime]::MinValue) { $NowUtc } else { [DateTime]::UtcNow }
  $idpDir = if ($IdpLogPath) { $IdpLogPath } else { $script:GmsaIdpLogDir }; $pat = if ($IdpPattern) { $IdpPattern } else { $script:GmsaIdpPattern }
  Write-GmsaHeading "NTLM fallback audit: $ms"
  $targets = if (@($Hosts)) { @($Hosts) } else { @(Get-GmsaMsHosts $Inventory) }
  # the window
  $since = $now.AddDays(-[math]::Max(1, $Days))
  $chg = Get-GmsaLastAuthChange (Read-GmsaJournal (Get-GmsaJournalPath $WorkDir $ms))
  if ($chg -and $chg -gt $since) { Write-GmsaInfo "window: since the last gmsactl change, $(Format-GmsaUtc $chg) (logons before it do not count)"; $since = $chg }
  else { Write-GmsaInfo "window: the last $Days day(s), since $(Format-GmsaUtc $since)$(if ($chg) { " (last gmsactl change $(Format-GmsaUtc $chg), before that)" })" }
  Write-GmsaInfo 'a client keeps a Kerberos ticket (and a failure to get one) for up to 10 hours: after an SPN change, judge by logons from the hours after it, or sign the clients out and in'
  # the collector, when asked for
  if ($Collector -in 'Install', 'Remove') {
    foreach ($t in $targets) { $n = Get-GmsaShortName $t
      Write-GmsaIntent "ntlm-collector:$n" $n "$($Collector.ToLower()) the auth-audit collector task" @{ dir = $script:GmsaAuthCollectorDir }
      try { $r = & $Provider.AuthCollector $t $Collector (New-GmsaAuthCollectorScript -IdpDir $idpDir -Pattern $pat); Write-GmsaResult "ntlm-collector:$n" $n "$($Collector.ToLower()) the auth-audit collector task" 'OK' @{ detail = [string]$r }; Write-GmsaOk "  ${n}: $r" }
      catch { Write-GmsaResult "ntlm-collector:$n" $n "$($Collector.ToLower()) the auth-audit collector task" 'FAILED' @{ reason = $_.Exception.Message }; Write-GmsaFail "  ${n}: $($_.Exception.Message)" } }
    if ($Collector -eq 'Remove') { return [pscustomobject]@{ Rows = @(); Open = 0; Verdicts = @{} } }
  }
  $all = @(); $hist = @(); $verdicts = @{}
  foreach ($t in $targets) {
    $n = Get-GmsaShortName $t
    Write-GmsaInfo "${n}:"
    $coll = $null; try { $coll = & $Provider.AuthCollected $t $since } catch { Write-GmsaTrace "ntlm ${n}: collector files: $($_.Exception.Message)" }
    $liveFrom = $since; $parts = @()
    if ($coll -and @($coll.Facts).Count) { $parts += @($coll.Facts); $lc = ConvertTo-GmsaAuthUtc $coll.LastUtc; if ($lc -and $lc -gt $liveFrom) { $liveFrom = $lc }
      Write-GmsaInfo "  collector: $(@($coll.Facts).Count) hour(s) kept on the server, up to $(Format-GmsaUtc $lc); the live logs after that" }
    try { $parts += & $Provider.AuthFacts $t $liveFrom $now $idpDir $pat }
    catch { Write-GmsaFail "  not read: $($_.Exception.Message)"
            $all += [pscustomobject]@{ Server = $n; Check = '(host)'; Result = 'UNREACHABLE'; Account = ''; Source = ''; Count = ''; LastUtc = ''; Detail = $_.Exception.Message }; $verdicts[$n] = 'UNREACHABLE'; continue }
    $f = Merge-GmsaAuthFacts $parts
    if ($coll -and @($coll.Facts).Count) { $f.SecOldestUtc = $null }   # the collector covers what the log no longer holds
    $res = Get-GmsaNtlmFindings -Facts $f -Server $n -SinceUtc $since
    $rows = @($res.Rows)
    foreach ($r in $rows) { Write-GmsaLine $(switch ($r.Result) { 'OK' { 'ok' } 'INFO' { 'info' } 'WARN' { 'warn' } default { 'fail' } }) ("  {0,-5} {1,-15} {2}" -f $r.Result, $r.Check, $r.Detail) }
    $verdicts[$n] = $res.Verdict
    # the troubleshooting path, after a FAIL
    if ($res.Verdict -eq 'FAIL') {
      $go = $Troubleshoot -or ($Interactive -and -not $NoFix -and ((Read-GmsaAnswer '  Run the troubleshooting checks now (read-only: SPNs, the names clients use, Kerberos from the NTLM sources)? (Y/n)' 'y') -match '^(y|yes)$'))
      if ($go) { $tr = @(Invoke-GmsaNtlmTroubleshoot -Provider $Provider -Inventory $Inventory -Facts $f -Server $t -Sources $res.NtlmSources); $rows += $tr
                 # the fix, as the next step: typed FIX, or -NtlmFix unattended
                 if (-not $NoFix) { $rows += @(Invoke-GmsaNtlmSpnFix -Provider $Provider -Inventory $Inventory -Rows $tr -Server $t -Interactive:$Interactive -Apply:$Fix) } }
      else { Write-GmsaInfo "  troubleshooting not run: ntlm -Troubleshoot runs it (read-only)" } }
    # the collector, when the log does not reach back
    if ($res.Short -and -not ($coll -and $coll.Installed) -and $Collector -ne 'Install' -and -not $NoFix) {
      if ($Interactive -and (Confirm-GmsaAction "  The Security log on $n does not reach back to the window's start. Install the hourly collector task there (SYSTEM; read-only; keeps 90 days of counts in $script:GmsaAuthCollectorDir, which only SYSTEM and Administrators may change)? ntlm -NtlmCollector Remove takes it away." -Word 'YES')) {
        Write-GmsaIntent "ntlm-collector:$n" $n 'install the auth-audit collector task' @{ dir = $script:GmsaAuthCollectorDir }
        try { $r = & $Provider.AuthCollector $t 'Install' (New-GmsaAuthCollectorScript -IdpDir $idpDir -Pattern $pat); Write-GmsaResult "ntlm-collector:$n" $n 'install the auth-audit collector task' 'OK' @{ detail = [string]$r }; Write-GmsaOk "  $r" }
        catch { Write-GmsaResult "ntlm-collector:$n" $n 'install the auth-audit collector task' 'FAILED' @{ reason = $_.Exception.Message }; Write-GmsaFail "  collector: $($_.Exception.Message)" } }
      elseif (-not $Interactive) { Write-GmsaInfo "  to keep a record beyond the log's reach: ntlm -NtlmCollector Install" } }
    $all += $rows
    $hist += [pscustomobject]@{ RunUtc = Format-GmsaUtc $now; ManagementServer = $ms; Server = $n; SinceUtc = Format-GmsaUtc $since; CoveredFromUtc = Format-GmsaUtc $res.CoveredFrom; Kerberos = $res.Kerberos; Ntlm = $res.Ntlm; NtlmV1 = $res.NtlmV1; KerberosErrors = $res.KrbErrors; IdpWindowsFailures = $res.IdpFail; Verdict = $res.Verdict }
  }
  # -NtlmRecorders: the recorders' and failover servers' own Security logs, for logons by the Milestone servers'
  # accounts (does the Management Server, or another Milestone server, use Windows logons to a recorder?). Observed
  # in testing: 10 days on a recorder held no logon by the Management Server's service account.
  if ($Recorders) {
    $accts = @(Get-GmsaMilestoneAccounts $Inventory)
    $rs = @(@($Inventory.Hosts) | Where-Object { $_.Reachable -and @($_.Services | Where-Object { [string]$_.DisplayName -match 'Recording Server|Failover Server' }).Count -and -not @($_.Services | Where-Object { [string]$_.DisplayName -eq 'Milestone XProtect Management Server' }).Count } |
             ForEach-Object { if ($_.PSObject.Properties.Name -contains 'Fqdn' -and $_.Fqdn) { [string]$_.Fqdn } else { [string]$_.Host } })
    Write-GmsaInfo "recorders: $($rs.Count) read for network logons by the Milestone servers' $($accts.Count) account(s)"
    foreach ($t in $rs) { $n = Get-GmsaShortName $t
      try { $f = & $Provider.AuthFacts $t $since $now $idpDir $pat } catch { $all += [pscustomobject]@{ Server = $n; Check = '(host)'; Result = 'UNREACHABLE'; Account = ''; Source = ''; Count = ''; LastUtc = ''; Detail = $_.Exception.Message }; $verdicts[$n] = 'UNREACHABLE'; Write-GmsaFail "  ${n}: not read: $($_.Exception.Message)"; continue }
      $res = Get-GmsaNtlmFindings -Facts (Merge-GmsaAuthFacts @($f)) -Server $n -SinceUtc $since -OnlyAccounts $accts
      $rows = @($res.Rows | Where-Object { $_.Check -notin 'IDP log', 'IIS' })
      foreach ($r in @($rows | Where-Object { $_.Result -ne 'INFO' })) { Write-GmsaLine $(switch ($r.Result) { 'OK' { 'ok' } 'WARN' { 'warn' } default { 'fail' } }) ("  {0,-5} {1,-12} {2,-15} {3}" -f $r.Result, $n, $r.Check, $r.Detail) }
      $verdicts[$n] = $res.Verdict; $all += $rows
      $hist += [pscustomobject]@{ RunUtc = Format-GmsaUtc $now; ManagementServer = $ms; Server = $n; SinceUtc = Format-GmsaUtc $since; CoveredFromUtc = Format-GmsaUtc $res.CoveredFrom; Kerberos = $res.Kerberos; Ntlm = $res.Ntlm; NtlmV1 = $res.NtlmV1; KerberosErrors = $res.KrbErrors; IdpWindowsFailures = 0; Verdict = $res.Verdict } }
    if (@($rs | Where-Object { $verdicts[(Get-GmsaShortName $_)] -eq 'FAIL' })) { Write-GmsaInfo "  a recorder FAIL: a Milestone server reaches it with NTLM. Kerberos to a recorder's name or alias needs that name's SPN on the account that runs the receiving service (discover -AliasName, plan, apply)" } }
  $dir = Get-GmsaLogDir $WorkDir; $k = Get-GmsaShortName $ms
  $stamp = Format-GmsaUtc $now; $win = "$(Format-GmsaUtc $since) .. $stamp"
  $out = @($all | ForEach-Object { [pscustomobject]@{ ManagementServer = $ms; Server = $_.Server; Check = $_.Check; Result = $_.Result; Account = $_.Account; Source = $_.Source; Count = $_.Count; LastUtc = $_.LastUtc; Detail = $_.Detail; WindowUtc = $win; LastUpdateUtc = $stamp } })
  $p = Join-Path $dir "gmsactl-ntlm-$k.csv"
  $out | Select-Object $script:GmsaNtlmColumns | Export-Csv -LiteralPath $p -NoTypeInformation -Encoding UTF8
  $hp = Join-Path $dir 'gmsactl-ntlm-history.csv'
  if ($hist) { Invoke-GmsaFileLock $hp { $hist | Select-Object $script:GmsaNtlmHistColumns | Export-Csv -LiteralPath $hp -NoTypeInformation -Encoding UTF8 -Append } }
  Write-GmsaInfo "NTLM report: $p; trend: $hp"
  $open = @($verdicts.Values | Where-Object { $_ -in 'FAIL', 'UNREACHABLE' }).Count
  Write-GmsaLine $(if ($open) { 'fail' } elseif (@($verdicts.Values | Where-Object { $_ -like 'NOT PROVEN*' }).Count) { 'warn' } else { 'ok' }) "ntlm result for ${ms}: $(@($verdicts.Keys | Sort-Object | ForEach-Object { "$_ $($verdicts[$_])" }) -join '; ')"
  if ($open) { Write-GmsaInfo 'then: kerberos (menu 16) checks clocks, secure channels, the VideoOS SPNs and encryption types on every server, and offers each fix' }
  return [pscustomobject]@{ Rows = $out; Open = $open; Verdicts = $verdicts }
}

# The troubleshooting path for one server (read-only). Rows like Get-GmsaNtlmFindings'.
function Invoke-GmsaNtlmTroubleshoot { param([hashtable]$Provider, [object]$Inventory, [object]$Facts, [string]$Server, [string[]]$Sources = @())
  $n = Get-GmsaShortName $Server; $rows = @()
  Write-GmsaHeading "Troubleshooting: why logons to $n are NTLM"
  # 1. who opens the tickets
  $iis = @($Facts.Iis | Where-Object { $_ -and $_.App -eq '/IDP' } | Select-Object -First 1)
  $ta = Get-GmsaHttpTicketAccount $(if ($iis) { $iis[0] } else { $null }) $n
  Write-GmsaInfo "  tickets for the IDP are opened by $($ta.Account): $($ta.Why)"
  # 2. the names clients use: the server's own, and the ones in the recorders' configuration
  $fq = if ($Facts.Fqdn) { [string]$Facts.Fqdn } elseif ($Server -match '\.') { $Server } elseif ($Inventory.DnsDomain) { "$n.$($Inventory.DnsDomain)" } else { $Server }
  $names = [ordered]@{}; $names[$n.ToLower()] = 'the short name'; if ($fq -and $fq -ne $n) { $names[$fq.ToLower()] = 'the full name' }
  $cfgHosts = @(@($Inventory.Hosts) | Where-Object { $_.Reachable -and (Get-GmsaShortName $_.Host) -ine $n -and @($_.Services | Where-Object { [string]$_.DisplayName -match 'Recording Server|Failover Server' }).Count } | ForEach-Object { if ($_.PSObject.Properties.Name -contains 'Fqdn' -and $_.Fqdn) { [string]$_.Fqdn } else { [string]$_.Host } })
  if ($cfgHosts -and $Provider.ContainsKey('Prefetch') -and $cfgHosts.Count -gt 1) { [void](& $Provider.Prefetch @('ClientConfig') $cfgHosts @{}) }
  $used = @{}
  foreach ($h in $cfgHosts) { try { foreach ($a in @(& $Provider.ClientConfig $h)) { if (-not $a) { continue }; $k = ([string]$a).ToLower(); if (-not $used.ContainsKey($k)) { $used[$k] = @() }; $used[$k] += (Get-GmsaShortName $h) } } catch { Write-GmsaTrace "ntlm: $h configuration: $($_.Exception.Message)" } }
  foreach ($k in @($used.Keys)) { if (-not $names.Contains($k)) { $names[$k] = '' } }
  # the server's other names found by discover (DNS CNAMEs and A records, -AliasName); a CNAME is judged by its target
  $cnameOf = @{}
  $msRec = @($Inventory.Hosts | Where-Object { (Get-GmsaShortName $_.Host) -ieq $n }) | Select-Object -First 1
  foreach ($a in @(if ($msRec -and $msRec.PSObject.Properties.Name -contains 'Aliases') { @($msRec.Aliases) })) { if (-not $a) { continue }
    $k = ([string]$a.Name).ToLower(); if (-not $names.Contains($k)) { $names[$k] = '' }
    if ([string]$a.Kind -eq 'CNAME' -and $a.Target) { $cnameOf[$k] = ([string]$a.Target).ToLower() } }
  $msIps = @(); try { $msIps = @([Net.Dns]::GetHostAddresses($fq) | ForEach-Object { $_.IPAddressToString }) } catch {}
  foreach ($k in @($names.Keys)) {
    if ((Test-GmsaIpAddress $k) -and $msIps.Count -and $msIps -notcontains $k) { continue }   # an address of another server
    $owners = @{}
    $co = if ($cnameOf.ContainsKey($k)) { $cnameOf[$k] } elseif ($cnameOf.ContainsKey("$k.$([string]$Inventory.DnsDomain)".ToLower())) { $cnameOf["$k.$([string]$Inventory.DnsDomain)".ToLower()] } elseif (Test-GmsaIpAddress $k) { '' } else {
      # the console's resolver: the canonical name of a CNAME (short or full name of the server itself is not one)
      try { $hn = ([string][Net.Dns]::GetHostEntry($k).HostName).ToLower(); if ($hn -and (Get-GmsaShortName $hn) -ine (Get-GmsaShortName $k)) { $hn } else { '' } } catch { '' } }
    if (-not (Test-GmsaIpAddress $k)) { foreach ($s in @("HTTP/$k", "HOST/$k") + @(if ($co) { "HTTP/$co", "HOST/$co" })) { try { $owners[$s.ToLower()] = @(& $Provider.SpnOwners $s | ForEach-Object { [string]$_.Account }) } catch { $owners[$s.ToLower()] = @() } } }
    $by = if ($used.ContainsKey($k)) { $u = @($used[$k] | Sort-Object -Unique); "$($u.Count) recorder(s): $(@($u | Select-Object -First 5) -join ', ')$(if ($u.Count -gt 5) { ', ...' })" } else { '' }
    $rows += Get-GmsaHttpSpnRows -Server $n -Name $k -TicketAccount $ta.Account -Owners $owners -UsedBy $by -CnameOf $co }
  # 3. Kerberos from each NTLM source that is a Milestone server (top 10); the others get the workstation script
  $byIp = @{}; foreach ($h in @($Inventory.Hosts)) { $nm = if ($h.PSObject.Properties.Name -contains 'Fqdn' -and $h.Fqdn) { [string]$h.Fqdn } else { [string]$h.Host }
    try { foreach ($ip in @([Net.Dns]::GetHostAddresses($nm))) { $byIp[$ip.IPAddressToString] = $nm } } catch {}; $byIp[(Get-GmsaShortName $h.Host).ToLower()] = $nm }
  $tested = @{}; $ws = @()
  $spnNames = @($names.Keys | Where-Object { -not (Test-GmsaIpAddress $_) })
  foreach ($s in @($Sources | Select-Object -First 10)) {
    $key = if ($byIp.ContainsKey($s)) { $s } elseif ($byIp.ContainsKey(([string]$s).ToLower())) { ([string]$s).ToLower() } else { '' }
    if (-not $key) { $nm = ''; if (Test-GmsaIpAddress $s) { try { $nm = [Net.Dns]::GetHostEntry($s).HostName } catch {} }
      if ($nm -and $byIp.ContainsKey((Get-GmsaShortName $nm).ToLower())) { $key = (Get-GmsaShortName $nm).ToLower() } else { $ws += $(if ($nm) { "$s ($nm)" } else { $s }); continue } }
    $h = $byIp[$key]; if ($tested.ContainsKey($h)) { continue }; $tested[$h] = $true
    Write-GmsaInfo "  testing Kerberos from $(Get-GmsaShortName $h) (an NTLM source) to $($spnNames -join ', ')..."
    try { $test = & $Provider.KrbClientTest $h @($spnNames) ([string]$Inventory.DnsDomain); $rows += Get-GmsaKrbClientRows -Test $test -Server $n -Source $s }
    catch { $rows += [pscustomobject]@{ Server = $n; Check = 'troubleshoot: client ticket'; Result = 'WARN'; Account = ''; Source = $s; Count = ''; LastUtc = ''; Detail = "$(Get-GmsaShortName $h) not tested: $($_.Exception.Message)" } } }
  if ($ws) { $rows += [pscustomobject]@{ Server = $n; Check = 'troubleshoot: workstations'; Result = 'INFO'; Account = ''; Source = ($ws -join '; '); Count = ''; LastUtc = ''
               Detail = "not Milestone servers, so not tested from here: on each, as a user whose logon was NTLM, run tools\Test-KerberosToMilestone.ps1 -ManagementServer $fq (no admin rights needed; it says whether that client gets a ticket and, if not, why)" } }
  foreach ($r in $rows) { Write-GmsaLine $(switch ($r.Result) { 'OK' { 'ok' } 'INFO' { 'info' } 'WARN' { 'warn' } default { 'fail' } }) ("  {0,-5} {1} {2}" -f $r.Result, ($r.Check -replace '^troubleshoot: ', ''), $r.Detail) }
  $bad = @($rows | Where-Object { $_.Result -eq 'FAIL' })
  $net = @($bad | Where-Object { $_.Detail -match 'network' }); $cfg = @($bad | Where-Object { $_.Detail -match 'configuration|SPN|address|alias' }); $clk = @($bad | Where-Object { $_.Detail -match 'clock' })
  Write-GmsaInfo ("  likely cause: {0}" -f $(if ($cfg) { "configuration ($($cfg.Count) finding(s): the SPN or name rows above)" } elseif ($net) { "the network ($($net.Count) finding(s): clients that cannot reach a DC for Kerberos)" } elseif ($clk) { 'clocks' } else { 'not found from here: run tools\Test-KerberosToMilestone.ps1 on an affected client, and kerberos (menu 16)' }))
  return $rows
}

# The accounts the Milestone servers log on with elsewhere: each host's computer account and every domain account
# (gMSA or user) its Milestone services run as. sAMAccountNames, lower case. Pure.
function Get-GmsaMilestoneAccounts { param([object]$Inventory)
  $o = @()
  foreach ($h in @($Inventory.Hosts)) { $c = Get-GmsaShortName ([string]$h.Host); if ($c) { $o += "$c`$".ToLower() }
    foreach ($s in @($h.Services | Where-Object { [string]$_.DisplayName -like 'Milestone*' })) { $a = [string]$s.StartName
      if ($a -match '^(NT AUTHORITY|NT SERVICE)\\|^LocalSystem$|^\.\\' -or -not $a) { continue }
      $o += ((($a -split '\\')[-1]) -replace '@.*$', '').ToLower() } }
  return @($o | Where-Object { $_ } | Sort-Object -Unique)
}

# The fix after the troubleshooting, offered as the next step and applied by script: the HTTP SPNs the rows name (Fix) onto the account that opens the tickets and off any other, with the
# SPN step's account (the AD account or -SpnCredential; Domain Admin or delegated Write servicePrincipalName). Asked
# with a typed FIX, or -NtlmFix. Journaled ('kerberos fix: HTTP SPN', with the owners before), so the next ntlm window
# starts after it. Then the Kerberos test from the Milestone sources again. Returns rows.
function Invoke-GmsaNtlmSpnFix { param([hashtable]$Provider, [object]$Inventory, [object[]]$Rows, [string]$Server, [switch]$Interactive, [switch]$Apply)
  $n = Get-GmsaShortName $Server
  $fx = @($Rows | Where-Object { $_ -and $_.PSObject.Properties.Name -contains 'Fix' -and $_.Fix })
  $notFixable = @($Rows | Where-Object { $_ -and $_.Result -eq 'FAIL' -and $_.Check -eq 'troubleshoot: HTTP SPN' -and -not ($_.PSObject.Properties.Name -contains 'Fix' -and $_.Fix) })
  if ($notFixable) { Write-GmsaInfo "  not fixed by script: $(@($notFixable | ForEach-Object { $_.Source }) -join ', ') (an address in a recorder's configuration: the Server Configurator on that recorder; a HOST SPN on two computers: AD review)" }
  if (-not $fx) { return @() }
  $out = @()
  $mk = { param($r, $a, $d) [pscustomobject]@{ Server = $n; Check = 'fix: HTTP SPN'; Result = $r; Account = $a; Source = ''; Count = ''; LastUtc = ''; Detail = $d } }
  $plan = @($fx | Group-Object Account | ForEach-Object { [pscustomobject]@{ Account = $_.Name; Spns = @($_.Group | ForEach-Object { [string]$_.Fix } | Sort-Object -Unique) } })
  $before = @{}
  Write-GmsaHeading "Proposed fix for ${n} (Active Directory, servicePrincipalName)"
  foreach ($p in $plan) { foreach ($spn in $p.Spns) {
      $own = @(); try { $own = @(& $Provider.SpnOwners $spn | ForEach-Object { [string]$_.Account }) } catch {}
      $before[$spn] = $own
      Write-GmsaInfo "  register $spn on $($p.Account)$(if (@($own | Where-Object { $_ -ine $p.Account })) { "; remove it from $(@($own | Where-Object { $_ -ine $p.Account }) -join ', ')" })" } }
  Write-GmsaInfo '  no restart; clients keep the tickets they hold (and failures to get one) until they expire, up to 10 hours, or klist purge'
  $go = $Apply -or ($Interactive -and (Confirm-GmsaAction "  Apply this fix now with the SPN step's account?" -Word 'FIX'))
  if (-not $go) { Write-GmsaInfo "  not applied: ntlm -NtlmFix applies it; or discover -AliasName '<alias>=$n', then plan and apply"; return @(& $mk 'INFO' '' "fix offered, not applied: $(@($plan | ForEach-Object { "$($_.Spns -join ', ') on $($_.Account)" }) -join '; ')") }
  try { [void](& $Provider.SpnConnect) } catch { Write-GmsaFail "  the SPN step's account could not sign in: $($_.Exception.Message)"; return @(& $mk 'FAIL' '' "fix not applied: $($_.Exception.Message)") }
  foreach ($p in $plan) {
    $id = "ntlm-spn:${n}:$($p.Account)"; $was = (@($p.Spns | ForEach-Object { "$_=$(@($before[$_]) -join '+')" }) -join ';')
    Write-GmsaIntent $id $p.Account 'kerberos fix: HTTP SPN' @{ spns = @($p.Spns); before = $was }
    try { $r = [string](& $Provider.SetSpnOn ([pscustomobject]@{ Account = $p.Account; Spns = @($p.Spns) }))
          Write-GmsaResult $id $p.Account 'kerberos fix: HTTP SPN' $(if ($r -eq 'NO CHANGE') { 'NO CHANGE' } else { 'OK' }) @{ detail = $r; before = $was }
          Write-GmsaOk "  $($p.Account): $r"
          $undo = @(foreach ($spn in $p.Spns) { if (@($before[$spn]) -notcontains $p.Account) { "setspn -D $spn $($p.Account)" }; foreach ($o in @($before[$spn] | Where-Object { $_ -ine $p.Account })) { "setspn -S $spn $o" } })
          if ($undo) { Write-GmsaInfo "  to undo: $($undo -join '; ')" }
          $out += & $mk 'OK' $p.Account "$r$(if ($undo) { " (undo: $($undo -join '; '))" })" }
    catch { Write-GmsaResult $id $p.Account 'kerberos fix: HTTP SPN' 'FAILED' @{ reason = $_.Exception.Message; before = $was }
            Write-GmsaFail "  $($p.Account): $($_.Exception.Message)"; $out += & $mk 'FAIL' $p.Account $_.Exception.Message } }
  # the Kerberos test again from the Milestone servers tested before
  $spnNames = @($fx | ForEach-Object { ([string]$_.Fix) -replace '^HTTP/', '' } | Sort-Object -Unique)
  foreach ($c in @($Rows | Where-Object { $_.Check -eq 'troubleshoot: client ticket' -and $_.Account } | ForEach-Object { ([string]$_.Account).TrimEnd('$') } | Sort-Object -Unique)) {
    $h = @($Inventory.Hosts | Where-Object { (Get-GmsaShortName $_.Host) -ieq $c } | ForEach-Object { if ($_.PSObject.Properties.Name -contains 'Fqdn' -and $_.Fqdn) { [string]$_.Fqdn } else { [string]$_.Host } }) | Select-Object -First 1
    if (-not $h) { continue }
    try { $t = & $Provider.KrbClientTest $h $spnNames ([string]$Inventory.DnsDomain)
          foreach ($r in @(Get-GmsaKrbClientRows -Test $t -Server $n -Source $c | Where-Object { $_.Check -eq 'troubleshoot: client ticket' })) { $r.Check = 'fix: client ticket after'; $out += $r
            Write-GmsaLine $(if ($r.Result -eq 'OK') { 'ok' } else { 'fail' }) "  after the fix: $($r.Detail)" } }
    catch { Write-GmsaWarn "  ${c}: not tested again: $($_.Exception.Message)" } }
  Write-GmsaInfo "  then: wait for user activity (or sign clients out and in) and run ntlm again; its window starts at this fix"
  return $out
}

# The collector task's script: the facts reader plus the hourly loop. Text, for the server.
function New-GmsaAuthCollectorScript { param([string]$IdpDir = $script:GmsaIdpLogDir, [string]$Pattern = $script:GmsaIdpPattern)
  $q = { param($s) "'" + ([string]$s -replace "'", "''") + "'" }
  return @"
# gmsactl auth-audit collector (installed by: gmsactl ntlm -NtlmCollector Install; removed by -NtlmCollector Remove).
# Runs hourly as SYSTEM. Read-only: counts the network logons (Kerberos / NTLM), Kerberos client errors, NTLM audit
# events and IDP log lines of the hour into <yyyyMMdd>.jsonl next to this file; files older than 90 days are deleted.
`$ErrorActionPreference = 'Stop'
`$dir = $(& $q $script:GmsaAuthCollectorDir)
`$facts = {
$($script:GmsaAuthFactsScript.ToString())
}
`$state = Join-Path `$dir 'last.txt'
`$until = [DateTime]::UtcNow
`$since = `$until.AddHours(-1)
if (Test-Path `$state) { try { `$since = [DateTime]::Parse((Get-Content `$state -Raw).Trim(), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() } catch {} }
if ((`$until - `$since).TotalDays -gt 7) { `$since = `$until.AddDays(-7) }
`$f = & `$facts `$since `$until $(& $q $IdpDir) $(& $q $Pattern) 200000
`$f.Iis = @()
Add-Content -LiteralPath (Join-Path `$dir ('{0:yyyyMMdd}.jsonl' -f `$until)) -Value (`$f | ConvertTo-Json -Depth 6 -Compress) -Encoding UTF8
Set-Content -LiteralPath `$state -Value `$until.ToString('o')
Get-ChildItem -LiteralPath `$dir -Filter '*.jsonl' | Where-Object { `$_.LastWriteTimeUtc -lt `$until.AddDays(-90) } | Remove-Item -Force
"@
}
