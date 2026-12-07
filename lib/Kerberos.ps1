# gmsactl -- Kerberos check and repair (menu 16, command `kerberos`). Needs only the inventory (discover); no plan.
#
# Per Milestone server whose services run as a gMSA (read live, so hosts converted by hand count too):
#   clock            the host's clock against its domain controller (w32tm /stripchart). Kerberos refuses more than
#                    5 minutes; over 1 minute is reported. Fix: w32tm /resync /force on the host
#   secure channel   Test-ComputerSecureChannel: a broken computer trust means no computer ticket, so no gMSA.
#                    Fix: Test-ComputerSecureChannel -Repair with the AD account (typed REPAIR)
#   password         the gMSA exists and lets the host retrieve its password (the computer, or a group it is in,
#                    on the writable DC), and the host can use it now (NetQueryServiceAccount / sealed password read
#                    as SYSTEM, as apply does). Fixes: the computer added to the gMSA's one allowed group, the change
#                    replicated to the host's DC (Sync-ADObject), then the computer's tickets renewed (klist -li
#                    0x3e7 purge: no restart, no reboot). Still not usable after that: a reboot (apply does it)
#   service token    a service's token holds the groups its account had when the service started. A group the
#                    gMSA joined later (the member link's replication metadata) is not in it until the service
#                    restarts. Fix: restart those services (typed RESTART; a primary's Recording Server is
#                    briefly offline, its failover may take over)
#   SPNs             each VideoOS SPN of the services on the gMSA registered on that gMSA and on no other account.
#                    Fix: moved to the gMSA (the apply SPN step; same account and rights checks)
#   SPNs (current    a service that stays on its own account (the Management Server's host, which gmsactl never
#   account)         converts; built-in accounts): its VideoOS SPNs on that account -- the domain account, or for
#                    NETWORK SERVICE / LocalSystem the computer account -- and on no other. Without them clients
#                    fall back to NTLM. Fix: registered there (typed YES; the SPN step's account and rights checks;
#                    writing a computer object's SPNs usually needs a Domain Admin or a delegated right)
#   encryption       msDS-SupportedEncryptionTypes equals the target: AES256 only (default) or AES128 + AES256 (the
#                    STIG baseline), asked once and kept in <ms>.settings.json (-KerberosEncryption). New gMSAs are
#                    created with it. Fix: set to the target (typed AES), offered only where the host's policy allows
#                    AES256
#   host policy      "Network security: Configure encryption types allowed for Kerberos" on the host (the policy
#                    registry value). DES/RC4 allowed, AES256 not allowed, or not set (Windows then allows RC4) is a
#                    finding; AES128 still allowed while the target is AES256 only is a warning. Reported only: it is
#                    set by Group Policy for the whole domain
# Then, for the domain (domain controllers over WinRM with the AD account; Event Log Readers or Domain Admins):
#   ciphers in use   every Kerberos ticket the DCs issued in the last -CipherDays (7) days with a type other than
#                    AES256 (events 4768/4769, TicketEncryptionType), by account, service and client; each DC's own
#                    policy value and whether it audits Kerberos tickets; the accounts with SPNs whose encryption
#                    types allow less than AES256. When every DC was read, audits both, and issued nothing weaker,
#                    the report says the domain policy can be narrowed to 0x7ffffff0 (AES256 + future types).
#                    gmsactl does not change Group Policy.
# Reports: gmsactl-logs\gmsactl-kerberos.csv (one row per server, account and check, kept across runs) and
# gmsactl-logs\gmsactl-kerberos-ciphers.csv (tickets weaker than AES256, this run).

$script:GmsaKrbColumns = @('ManagementServer', 'Server', 'Account', 'Check', 'Result', 'Detail', 'Action', 'LastReachedUtc', 'LastUpdateUtc')
# Kerberos encryption type bits (msDS-SupportedEncryptionTypes and the policy value) and ticket types (events 4768/4769)
# (a list, not an ordered dictionary: an ordered dictionary indexed by an int reads by position)
$script:GmsaKrbBits = @(@(1, 'DES-CBC-CRC'), @(2, 'DES-CBC-MD5'), @(4, 'RC4'), @(8, 'AES128'), @(16, 'AES256'))
$script:GmsaKrbTicketTypes = @{ '0x1' = 'DES-CBC-CRC'; '0x3' = 'DES-CBC-MD5'; '0x11' = 'AES128'; '0x12' = 'AES256'; '0x17' = 'RC4'; '0x18' = 'RC4-EXP' }
$script:GmsaKrbTargets = @{ 'AES256' = 16; 'AES128,AES256' = 24 }

function Format-GmsaKrbBits { param([object]$Value)
  if ($null -eq $Value) { return 'not set' }
  $n = @($script:GmsaKrbBits | Where-Object { [int]$Value -band $_[0] } | ForEach-Object { $_[1] })
  return $(if ($n) { $n -join ', ' } else { 'none' })
}
# The encryption target: -KerberosEncryption, else the saved choice, else asked once (interactive), else AES256 only.
function Resolve-GmsaKrbTarget { param([string]$WorkDir, [string]$ManagementServer, [string]$Given, [switch]$Interactive, [switch]$NoAsk)
  $set = Read-GmsaSettings $WorkDir $ManagementServer
  $saved = if ($set.Contains('KerberosEncryption')) { [string]$set.KerberosEncryption } else { '' }
  $t = if ($Given) { $Given } elseif ($saved) { $saved } else { '' }
  if (-not $t -and $Interactive -and -not $NoAsk) {
    Write-GmsaInfo 'Kerberos encryption types for the gMSAs: 1 = AES256 only; 2 = AES128 + AES256 (the Windows STIG baseline). Kept for this Management Server; new gMSAs are created with it.'
    $a = Read-GmsaAnswer 'Encryption types (1 or 2)' '1'
    $t = if ($a -eq '2') { 'AES128,AES256' } else { 'AES256' }
  }
  if (-not $t) { $t = 'AES256' }
  if (-not $script:GmsaKrbTargets.ContainsKey($t)) { throw "unknown Kerberos encryption target '$t' (AES256, or AES128,AES256)" }
  if ($t -ne $saved -and ($Given -or $Interactive)) { $set['KerberosEncryption'] = $t; Save-GmsaSettings $WorkDir $ManagementServer $set }
  return $t
}
# The host's (or DC's) Kerberos policy value against the target. Pure.
function Get-GmsaKrbPolicyRow { param([string]$Server, [object]$Value, [string]$Target, [string]$Check = 'host policy')
  $mask = $script:GmsaKrbTargets[$Target]
  $mk = { param($r, $d) [pscustomobject]@{ Server = $Server; Account = ''; Check = $Check; Result = $r; Detail = $d; Action = 'none' } }
  if ($null -eq $Value) { return (& $mk 'FAIL' 'Kerberos encryption types not set by policy: Windows then allows RC4 (set "Network security: Configure encryption types allowed for Kerberos")') }
  $v = [long]$Value; $hex = '0x{0:x}' -f $v; $names = Format-GmsaKrbBits ($v -band 0x1f)
  if ($v -band 0x7) { return (& $mk 'FAIL' "$hex allows ${names}: DES/RC4 must not be allowed (STIG)") }
  if (-not ($v -band 0x10)) { return (& $mk 'FAIL' "$hex allows ${names}: no AES256") }
  if (($v -band 0x8) -and -not ($mask -band 0x8)) { return (& $mk 'WARN' "$hex allows ${names}: AES128 still allowed (target AES256 only; narrow to 0x7ffffff0 when the cipher report shows nothing uses it)") }
  return (& $mk 'OK' "$hex allows $names")
}

# The gMSAs the Milestone services on a host run as (an account ending in $ that is not the host's own computer).
function Get-GmsaHostGmsas { param([object[]]$Services, [string]$Server)
  $me = "$(Get-GmsaShortName $Server)`$"
  return @(@($Services) | Where-Object { [string]$_.StartName -match '\$$' -and ((([string]$_.StartName) -split '\\')[-1]) -ine $me } | ForEach-Object { [string]$_.StartName } | Sort-Object -Unique)
}

# Rows for the host-wide checks (clock, secure channel). Pure.
function Get-GmsaKerberosHostRows { param([object]$Facts, [string]$Server)
  $rows = @()
  $off = $Facts.OffsetSec; $src = 'its domain controller'
  if ($null -eq $off -and $Facts.PSObject.Properties.Name -contains 'ConsoleSkewSec') { $off = $Facts.ConsoleSkewSec; $src = "this console (the DC was not measured$(if ($Facts.OffsetError) { ": $($Facts.OffsetError)" }))" }
  if ($null -eq $off) { $rows += [pscustomobject]@{ Server = $Server; Account = ''; Check = 'clock'; Result = 'WARN'; Detail = 'offset not measured'; Action = 'none' } }
  else {
    $a = [math]::Abs([double]$off); $txt = $(if ($a -lt 1) { "within 1 s of $src" } else { "{0:0.0} s {1} $src" -f $a, $(if ([double]$off -ge 0) { 'ahead of' } else { 'behind' }) }) + $(if ($Facts.TimeSource) { "; time source $($Facts.TimeSource)" } else { '' })
    if ($a -gt 300) { $rows += [pscustomobject]@{ Server = $Server; Account = ''; Check = 'clock'; Result = 'FAIL'; Detail = "$txt (Kerberos refuses more than 5 minutes)"; Action = 'resync' } }
    elseif ($a -gt 60) { $rows += [pscustomobject]@{ Server = $Server; Account = ''; Check = 'clock'; Result = 'WARN'; Detail = $txt; Action = 'resync' } }
    else { $rows += [pscustomobject]@{ Server = $Server; Account = ''; Check = 'clock'; Result = 'OK'; Detail = $txt; Action = 'none' } }
  }
  if ($Facts.SecureChannel -eq $true) { $rows += [pscustomobject]@{ Server = $Server; Account = ''; Check = 'secure channel'; Result = 'OK'; Detail = "trust with the domain works$(if ($Facts.Dc) { " (DC $($Facts.Dc))" })"; Action = 'none' } }
  elseif ($Facts.SecureChannel -eq $false) { $rows += [pscustomobject]@{ Server = $Server; Account = ''; Check = 'secure channel'; Result = 'FAIL'; Detail = 'the computer''s trust with the domain is broken: no computer ticket, so no gMSA'; Action = 'repair' } }
  else { $rows += [pscustomobject]@{ Server = $Server; Account = ''; Check = 'secure channel'; Result = 'WARN'; Detail = "not tested: $($Facts.SecureChannelError)"; Action = 'none' } }
  return $rows
}

# Rows for one gMSA on one host. $Ad: Get-GmsaLiveKerberosAd; $Ready: GmsaReady; $Owners: spn -> account names. Pure.
function Get-GmsaKerberosAccountRows {
  param([string]$Server, [string]$Gmsa, [object[]]$Services, [object]$Ad, [object]$Ready, [object]$HostRec, [string]$DnsDomain, [hashtable]$Owners, [string]$Target = 'AES256', [object]$HostPolicy = 0x7ffffff8)
  $rows = @(); $mk = { param($check, $result, $detail, $action) [pscustomobject]@{ Server = $Server; Account = $Gmsa; Check = $check; Result = $result; Detail = $detail; Action = $action } }
  if (-not $Ad -or -not $Ad.Exists) { return @(& $mk 'password' 'FAIL' "$Gmsa is not in AD (the services run as an account that does not exist): run plan and apply" 'none') }
  $mine = @(@($Services) | Where-Object { Test-GmsaAccountIs ([string]$_.StartName) $Gmsa })
  # password retrieval and use
  if (-not @($Ad.AllowedVia)) {
    $grp = @($Ad.AllowedGroups)
    if ($grp.Count -eq 1) { $rows += & $mk 'password' 'FAIL' "$Server is not allowed to retrieve its password: not in $($grp[0]), the group the gMSA allows" "join:$($grp[0])" }
    elseif ($grp.Count -eq 0) { $rows += & $mk 'password' 'FAIL' "the gMSA allows no group or computer to retrieve its password: run apply (its AD step sets it)" 'none' }
    else { $rows += & $mk 'password' 'FAIL' "$Server is in none of the groups the gMSA allows ($($grp -join ', ')): add it to the right one" 'none' }
  } elseif ($Ready -and $Ready.Ready) { $rows += & $mk 'password' 'OK' "allowed through $(@($Ad.AllowedVia) -join ', '); $($Ready.Detail)" 'none' }
  elseif ($Ready) { $rows += & $mk 'password' 'FAIL' "allowed through $(@($Ad.AllowedVia) -join ', '), but $($Ready.Detail)" 'renew' }
  else { $rows += & $mk 'password' 'WARN' "allowed through $(@($Ad.AllowedVia) -join ', '); use on the host not tested" 'none' }
  # groups joined after the services started
  $starts = @($mine | Where-Object { $_.State -eq 'Running' } | ForEach-Object { ConvertFrom-GmsaUtc $_.StartedUtc } | Where-Object { $_ } | Sort-Object)
  if ($starts) {
    $late = @(@($Ad.Groups) | Where-Object { $t = ConvertFrom-GmsaUtc $_.AddedUtc; $t -and $t -gt $starts[0] })
    $unk = @(@($Ad.Groups) | Where-Object { -not $_.AddedUtc })
    if ($late) {
      $lastAdd = $late | ForEach-Object { ConvertFrom-GmsaUtc $_.AddedUtc } | Sort-Object -Descending | Select-Object -First 1
      $who = @($mine | Where-Object { $_.State -eq 'Running' -and (ConvertFrom-GmsaUtc $_.StartedUtc) -lt $lastAdd } | ForEach-Object { [string]$_.DisplayName })
      $rows += & $mk 'service token' 'FAIL' "joined $(@($late | ForEach-Object { "$($_.Group) ($(Format-GmsaUtc (ConvertFrom-GmsaUtc $_.AddedUtc)))" }) -join ', ') after $(@($who | ForEach-Object { $_ -replace '^Milestone XProtect ', '' }) -join ', ') started ($(Format-GmsaUtc $starts[0])): their token lacks it until they restart" "restart:$($who -join ';')"
    } else { $rows += & $mk 'service token' 'OK' "in $(@($Ad.Groups).Count) group(s), none joined after its services started$(if ($unk) { " (join time not read for $(@($unk | ForEach-Object { $_.Group }) -join ', '))" })" 'none' }
  }
  # SPNs
  $hr = [pscustomobject]@{ Host = $Server; Fqdn = $(if ($HostRec -and $HostRec.PSObject.Properties.Name -contains 'Fqdn') { [string]$HostRec.Fqdn } else { '' }); Services = @($mine) }
  $spns = @(Get-GmsaHostSpns -HostRec $hr -DnsDomain $DnsDomain | ForEach-Object { $_.Spns } | ForEach-Object { $_ })
  if ($spns) {
    $n = (($Gmsa -split '\\')[-1]).TrimEnd('$') + '$'
    $bad = @(foreach ($s in $spns) { $o = @(if ($Owners.ContainsKey($s.ToLower())) { $Owners[$s.ToLower()] }); if (-not $o) { "$s missing" } elseif (@($o | Where-Object { $_ -ine $n }).Count) { "$s on $($o -join ', ')" } })
    if ($bad) { $rows += & $mk 'SPNs' 'FAIL' "$($bad -join '; ') (expected on $n only)" 'spn' } else { $rows += & $mk 'SPNs' 'OK' "$($spns.Count) VideoOS SPN(s) on $n only" 'none' }
  }
  # encryption types against the target; offered only where the host may use AES256
  $e = $Ad.EncTypes; $want = $script:GmsaKrbTargets[$Target]
  $canFix = ($null -eq $HostPolicy) -or ([long]$HostPolicy -band 0x10)
  $act = if ($canFix) { 'enc' } else { 'none' }
  $tn = Format-GmsaKrbBits $want
  if ($null -eq $e -or [int]$e -eq 0) { $rows += & $mk 'encryption' 'FAIL' "msDS-SupportedEncryptionTypes not set (the DC's default applies, RC4 included); target $tn$(if (-not $canFix) { '; the host''s policy does not allow AES256' })" $act }
  elseif (([int]$e -band 0x1f) -ne $want) { $rows += & $mk 'encryption' 'FAIL' "allows $(Format-GmsaKrbBits ([int]$e -band 0x1f)); target $tn$(if (-not $canFix) { '; the host''s policy does not allow AES256: fix that first' })" $act }
  else { $rows += & $mk 'encryption' 'OK' "$tn (target)" 'none' }
  return $rows
}

# Who must hold a service's VideoOS SPNs while it stays on its current account (a host gmsactl does not convert,
# such as the Management Server's): a domain account itself; NETWORK SERVICE / LocalSystem -> the computer account
# (they act as it on the network); a local account -> nobody (Kerberos impossible: NTLM only). Pure.
function Get-GmsaSpnOwnerFor { param([string]$StartName, [string]$Server)
  $n = [string]$StartName
  if ($n -match '(?i)^(NT AUTHORITY\\)?(NETWORK ?SERVICE|LOCAL ?SYSTEM|SYSTEM)$' -or $n -match '(?i)^LocalSystem$') { return [pscustomobject]@{ Owner = "$(Get-GmsaShortName $Server)`$"; Kind = 'computer' } }
  if ((Get-GmsaAccountKind $n (Get-GmsaShortName $Server)) -eq 'DomainUser') { return [pscustomobject]@{ Owner = (($n -split '\\')[-1] -replace '@.*$', ''); Kind = 'user' } }
  return [pscustomobject]@{ Owner = ''; Kind = (Get-GmsaAccountKind $n (Get-GmsaShortName $Server)) }
}
# VideoOS SPN rows for the services on a host that do not run as a gMSA, grouped by the account that must hold them.
# $SpnFor (out): owner -> the SPNs, for the fix. Pure apart from $Owners (spn -> account names, read before).
function Get-GmsaKerberosCurrentSpnRows { param([string]$Server, [object[]]$Services, [object]$HostRec, [string]$DnsDomain, [hashtable]$Owners, [hashtable]$SpnFor)
  $rows = @()
  $cur = @(@($Services) | Where-Object { $script:GmsaSpnPorts.Contains([string]$_.DisplayName) -and (Get-GmsaAccountKind ([string]$_.StartName) (Get-GmsaShortName $Server)) -ne 'Managed' })
  foreach ($g in @($cur | Group-Object { (Get-GmsaSpnOwnerFor ([string]$_.StartName) $Server).Owner })) {
    $o = Get-GmsaSpnOwnerFor ([string]$g.Group[0].StartName) $Server
    $names = @($g.Group | ForEach-Object { ([string]$_.DisplayName) -replace '^Milestone XProtect ', '' }) -join ', '
    if (-not $o.Owner) { $rows += [pscustomobject]@{ Server = $Server; Account = [string]$g.Group[0].StartName; Check = 'SPNs (current account)'; Result = 'WARN'; Detail = "$names run(s) as a local account: no SPN can be registered; clients use NTLM"; Action = 'none' }; continue }
    $hr = [pscustomobject]@{ Host = $Server; Fqdn = $(if ($HostRec -and $HostRec.PSObject.Properties.Name -contains 'Fqdn') { [string]$HostRec.Fqdn } else { '' }); Services = @($g.Group) }
    $spns = @(Get-GmsaHostSpns -HostRec $hr -DnsDomain $DnsDomain | ForEach-Object { $_.Spns } | ForEach-Object { $_ })
    if (-not $spns) { continue }
    $SpnFor[$o.Owner] = $spns
    $bad = @(foreach ($sp in $spns) { $ow = @(if ($Owners.ContainsKey($sp.ToLower())) { $Owners[$sp.ToLower()] }); if (-not $ow) { "$sp missing" } elseif (@($ow | Where-Object { $_ -ine $o.Owner }).Count) { "$sp on $($ow -join ', ')" } })
    $who = if ($o.Kind -eq 'computer') { "$($o.Owner) (the computer account: $names run as $([string]$g.Group[0].StartName))" } else { "$($o.Owner) ($names)" }
    if ($bad) { $rows += [pscustomobject]@{ Server = $Server; Account = $o.Owner; Check = 'SPNs (current account)'; Result = 'FAIL'; Detail = "$($bad -join '; ') -- expected on $who; Kerberos falls back to NTLM"; Action = "spnon:$($o.Owner)" } }
    else { $rows += [pscustomobject]@{ Server = $Server; Account = $o.Owner; Check = 'SPNs (current account)'; Result = 'OK'; Detail = "$($spns.Count) VideoOS SPN(s) on $who only"; Action = 'none' } }
  }
  return $rows
}

# The current account's own encryption types against the target (a domain account holding VideoOS SPNs). Pure.
function Get-GmsaKrbAccountEncRow { param([string]$Server, [string]$Sam, [object]$Enc, [string]$Target)
  $want = $script:GmsaKrbTargets[$Target]; $tn = Format-GmsaKrbBits $want
  $pw = if ($Enc -and $Enc.PwdLastSet) { "; password set $(Format-GmsaUtc (ConvertFrom-GmsaUtc $Enc.PwdLastSet))" } else { '' }
  $e = if ($Enc) { $Enc.EncTypes } else { $null }
  if ($null -eq $e -or [int]$e -eq 0) { return [pscustomobject]@{ Server = $Server; Account = $Sam; Check = 'encryption (current account)'; Result = 'FAIL'; Detail = "not set: tickets for its SPNs use the DC default (often RC4); target $tn$pw"; Action = "accenc:$Sam" } }
  if (([int]$e -band 0x1f) -ne $want) { return [pscustomobject]@{ Server = $Server; Account = $Sam; Check = 'encryption (current account)'; Result = 'FAIL'; Detail = "allows $(Format-GmsaKrbBits ([int]$e -band 0x1f)); target $tn$pw"; Action = "accenc:$Sam" } }
  return [pscustomobject]@{ Server = $Server; Account = $Sam; Check = 'encryption (current account)'; Result = 'OK'; Detail = "$tn (target)$pw"; Action = 'none' }
}

function Write-GmsaKrbRow { param([object]$Row)
  $lvl = switch ($Row.Result) { 'OK' { 'ok' } 'WARN' { 'warn' } 'FIXED' { 'ok' } default { 'fail' } }
  Write-GmsaLine $lvl ("  {0,-5} {1,-15} {2}{3}" -f $Row.Result, $Row.Check, $(if ($Row.Account) { "$($Row.Account): " } else { '' }), $Row.Detail)
}

# A ticket type weaker than the target ('0x12' AES256; '0x11' AES128 counts only when the target is AES256 only).
function Test-GmsaKrbWeak { param([string]$EncType, [string]$Target)
  $t = ([string]$EncType).ToLower()
  if ($t -in '0x12', '0xffffffff', '') { return $false }
  if ($t -eq '0x11') { return ($Target -eq 'AES256') }
  return $true
}
# The domain: each DC's policy and Kerberos auditing, the tickets weaker than the target it issued in the last $Days
# days, and the accounts with SPNs allowing less than the target. Rows for gmsactl-kerberos.csv; the tickets and
# accounts go to gmsactl-kerberos-ciphers.csv.
function Invoke-GmsaKrbCipherReport {
  param([hashtable]$Provider, [string]$WorkDir, [int]$Days = 7, [string]$Target = 'AES256')
  $tn = Format-GmsaKrbBits $script:GmsaKrbTargets[$Target]
  Write-GmsaHeading "Ciphers in use across the domain (domain controllers, last $Days day(s); target $tn only)"
  $since = [DateTime]::UtcNow.AddDays(-$Days)
  $rows = @(); $detail = @(); $allRead = $true; $auditOk = $true; $capped = @()
  $mk = { param($srv, $check, $r, $d) [pscustomobject]@{ Server = $srv; Account = ''; Check = $check; Result = $r; Detail = $d; Action = 'none' } }
  try { $dcs = @(& $Provider.KrbDcs) } catch { Write-GmsaFail "domain controllers not listed: $($_.Exception.Message)"; return [pscustomobject]@{ Rows = @(& $mk '(domain)' 'ciphers in use' 'WARN' "domain controllers not listed: $($_.Exception.Message)"); Ready = $false } }
  $hb = New-GmsaHeartbeat "reading $($dcs.Count) domain controller(s)" 60 0
  foreach ($dc in $dcs) {
    $n = Get-GmsaShortName ([string]$dc.Name); Write-GmsaHeartbeat $hb
    try { $f = & $Provider.KrbDcFacts ([string]$dc.Name) $since 5000 } catch {
      $allRead = $false; $rows += & $mk $n 'ciphers in use' 'WARN' "not read: $($_.Exception.Message)"; continue }
    $pr = Get-GmsaKrbPolicyRow -Server $n -Value $f.Policy -Target $Target -Check 'DC policy'
    if ($null -ne $f.KdcDefault) { $pr.Detail += "; KDC default for accounts without types: $(Format-GmsaKrbBits ([int]$f.KdcDefault -band 0x1f))" }
    $rows += $pr
    $aud = "ticket operations (4769): $(if ($f.AuditTgs) { $f.AuditTgs } else { 'not read' }); authentication service (4768): $(if ($f.AuditAs) { $f.AuditAs } else { 'not read' })"
    if ($f.AuditTgs -match 'Success' -and $f.AuditAs -match 'Success') { $rows += & $mk $n 'DC audit' 'OK' $aud }
    else { $auditOk = $false; $rows += & $mk $n 'DC audit' 'WARN' "$aud -- tickets are not all logged, so the count below is not proof (STIG: Success and Failure)" }
    $weak = @(@($f.Events) | Where-Object { Test-GmsaKrbWeak $_.EncType $Target })
    if ($f.Error) { $allRead = $false; $rows += & $mk $n 'ciphers in use' 'WARN' "Security log not read: $($f.Error)" }
    elseif ($weak) {
      $sum = @($weak | Group-Object { $script:GmsaKrbTicketTypes[[string]$_.EncType] } | ForEach-Object { "$(($_.Group | Measure-Object Count -Sum).Sum) $(if ($_.Name) { $_.Name } else { 'other' })" }) -join ', '
      $top = @($weak | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Account)->$(if ($_.Service) { $_.Service } else { 'krbtgt' }) from $($_.Client) ($($_.Count))" }) -join '; '
      $rows += & $mk $n 'ciphers in use' 'FAIL' "tickets weaker than $tn in $Days day(s): $sum; most: $top"
    } else { $rows += & $mk $n 'ciphers in use' 'OK' "no ticket weaker than $tn in $Days day(s)" }
    if ($f.Capped) { $capped += $n }
    foreach ($e in $weak) { $detail += [pscustomobject]@{ Kind = 'ticket'; Dc = $n; EventId = $e.EventId; Type = $(if ($script:GmsaKrbTicketTypes.ContainsKey([string]$e.EncType)) { $script:GmsaKrbTicketTypes[[string]$e.EncType] } else { [string]$e.EncType }); Account = $e.Account; Service = $e.Service; Client = $e.Client; Count = $e.Count; FirstUtc = $e.FirstUtc; LastUtc = $e.LastUtc; Setting = '' } }
  }
  # accounts that receive service tickets and allow less than the target
  try {
    $acc = @(& $Provider.KrbSpnAccounts)
    $want = $script:GmsaKrbTargets[$Target]
    $bad = @($acc | Where-Object { $null -eq $_.EncTypes -or [int]$_.EncTypes -eq 0 -or (([int]$_.EncTypes -band 0x1f) -band (-bnot $want)) -or -not ([int]$_.EncTypes -band 0x10) })
    foreach ($b in $bad) { $detail += [pscustomobject]@{ Kind = 'account setting'; Dc = ''; EventId = ''; Type = ''; Account = $b.Account; Service = "$($b.Spns) SPN(s)"; Client = ''; Count = ''; FirstUtc = ''; LastUtc = ''; Setting = (Format-GmsaKrbBits $b.EncTypes) } }
    if ($bad) { $rows += & $mk '(domain)' 'SPN accounts' 'WARN' "$($bad.Count) of $($acc.Count) account(s) with SPNs allow less than $tn only (or are not set): $(@($bad | Select-Object -First 5 | ForEach-Object { "$($_.Account) ($(Format-GmsaKrbBits $_.EncTypes))" }) -join '; ')$(if ($bad.Count -gt 5) { '; ...' }) -- see gmsactl-kerberos-ciphers.csv" }
    else { $rows += & $mk '(domain)' 'SPN accounts' 'OK' "all $($acc.Count) account(s) with SPNs allow $tn only" }
  } catch { $rows += & $mk '(domain)' 'SPN accounts' 'WARN' "not read: $($_.Exception.Message)" }
  $ticketsWeak = @($detail | Where-Object { $_.Kind -eq 'ticket' })
  $policyWide = @($rows | Where-Object { $_.Check -eq 'DC policy' -and $_.Result -ne 'OK' })
  if ($allRead -and $auditOk -and -not $ticketsWeak -and -not $capped) {
    $rows += & $mk '(domain)' 'narrow policy' 'OK' "every DC read and audited; no ticket weaker than $tn in $Days day(s)$(if ($policyWide -or $Target -eq 'AES256') { ". The Kerberos encryption policy (GPO 'Network security: Configure encryption types allowed for Kerberos') can be narrowed to $(if ($Target -eq 'AES256') { 'AES256 + future types (0x7ffffff0)' } else { 'AES128 + AES256 + future types (0x7ffffff8)' }) once the accounts above are set; change it on a test OU first" })"
  } else {
    $why = @(); if (-not $allRead) { $why += 'not every DC was read' }; if (-not $auditOk) { $why += 'not every DC audits Kerberos tickets' }; if ($ticketsWeak) { $why += "$(($ticketsWeak | Measure-Object Count -Sum).Sum) weaker ticket(s) issued" }; if ($capped) { $why += "the event read stopped at 5000 on $($capped -join ', ') (more may exist)" }
    $rows += & $mk '(domain)' 'narrow policy' 'WARN' "not yet: $($why -join '; '). Narrow the policy only when a run shows none"
  }
  # on screen: identical DC results once with a count (a large domain can have well over 100 DCs, 3 lines each), the rest per DC; the CSV has every row
  foreach ($g in @($rows | Where-Object { $_.Server -ne '(domain)' } | Group-Object Check, Result, Detail)) {
    $f = $g.Group[0]
    if ($g.Count -gt 1) { Write-GmsaKrbRow ([pscustomobject]@{ Result = $f.Result; Check = $f.Check; Account = "$($g.Count) DCs"; Detail = $f.Detail }) }
    else { Write-GmsaKrbRow ([pscustomobject]@{ Result = $f.Result; Check = $f.Check; Account = $f.Server; Detail = $f.Detail }) }
  }
  foreach ($r in @($rows | Where-Object { $_.Server -eq '(domain)' })) { Write-GmsaKrbRow $r }
  $cp = Join-Path (Get-GmsaLogDir $WorkDir) 'gmsactl-kerberos-ciphers.csv'
  $detail | Select-Object Kind, Dc, EventId, Type, Account, Service, Client, Count, FirstUtc, LastUtc, Setting | Export-Csv -Path $cp -NoTypeInformation -Encoding UTF8
  Write-GmsaInfo "cipher report: $cp ($(@($ticketsWeak).Count) ticket group(s), $(@($detail | Where-Object Kind -eq 'account setting').Count) account(s))"
  return [pscustomobject]@{ Rows = $rows; Ready = ($allRead -and $auditOk -and -not $ticketsWeak -and -not $capped) }
}

function Invoke-GmsaKerberos {
  param([hashtable]$Provider, [object]$Inventory, [string]$WorkDir, [string[]]$Hosts = @(), [switch]$Interactive, [switch]$Yes, [switch]$NoFix, [string]$Target = 'AES256', [int]$CipherDays = 7)
  $ms = [string]$Inventory.ManagementServer
  Write-GmsaHeading "Kerberos: $ms (encryption target: $(Format-GmsaKrbBits $script:GmsaKrbTargets[$Target]) only)"
  $targets = @(@($Inventory.Hosts) | Where-Object { @(Get-GmsaMilestoneServices $_).Count -or -not $_.Reachable })
  if (@($Hosts)) { $want = @($Hosts | ForEach-Object { Get-GmsaShortName $_ }); $targets = @($targets | Where-Object { $want -contains (Get-GmsaShortName $_.Host) }) }
  $dns = [string]$Inventory.DnsDomain
  $ask = { param($q, $word) if ($Yes) { return $true }; if (-not $Interactive) { return $false }
           if ($word) { return (Confirm-GmsaAction "  $q  Enter leaves it as it is." -Word $word) }
           return ((Read-GmsaAnswer "  $q (y/N)" 'n') -match '^(y|yes)$') }
  $all = @(); $fixed = 0; $spnReady = $false
  foreach ($h in $targets) {
    $name = Get-GmsaShortName $h.Host
    Write-GmsaInfo "${name}:"
    try { $f = & $Provider.KerberosHost $name } catch {
      Write-GmsaFail "  not read: $($_.Exception.Message)"
      $all += [pscustomobject]@{ Server = $name; Account = ''; Check = '(host)'; Result = 'UNREACHABLE'; Detail = $_.Exception.Message; Action = 'none'; Reached = $false }; continue }
    $rows = @(Get-GmsaKerberosHostRows -Facts $f -Server $name)
    $pol = if ($f.PSObject.Properties.Name -contains 'EncPolicy') { $f.EncPolicy } else { $null }
    $rows += Get-GmsaKrbPolicyRow -Server $name -Value $pol -Target $Target
    $gm = @(Get-GmsaHostGmsas -Services $f.Services -Server $name)
    if (-not $gm) { Write-GmsaInfo '  no Milestone service runs as a gMSA here: clock, secure channel, and the SPNs of the accounts its services run as' }
    foreach ($g in $gm) {
      try { $ad = & $Provider.KerberosAd $g $name } catch { $rows += [pscustomobject]@{ Server = $name; Account = $g; Check = 'password'; Result = 'WARN'; Detail = "AD not read: $($_.Exception.Message)"; Action = 'none' }; continue }
      $ready = $null; if ($ad.Exists -and @($ad.AllowedVia)) { try { $ready = & $Provider.GmsaReady $name $g } catch {} }
      $owners = @{}
      $hr = [pscustomobject]@{ Host = $name; Fqdn = $(if ($h.PSObject.Properties.Name -contains 'Fqdn') { [string]$h.Fqdn } else { '' }); Services = @($f.Services | Where-Object { Test-GmsaAccountIs ([string]$_.StartName) $g }) }
      foreach ($s in @(Get-GmsaHostSpns -HostRec $hr -DnsDomain $dns | ForEach-Object { $_.Spns } | ForEach-Object { $_ })) { try { $owners[$s.ToLower()] = @(& $Provider.SpnOwners $s | ForEach-Object { [string]$_.Account }) } catch { $owners[$s.ToLower()] = @() } }
      $rows += @(Get-GmsaKerberosAccountRows -Server $name -Gmsa $g -Services $f.Services -Ad $ad -Ready $ready -HostRec $h -DnsDomain $dns -Owners $owners -Target $Target -HostPolicy $pol)
    }
    # services that stay on their own account (the Management Server's host, built-in accounts): their SPNs there
    $curOwners = @{}; $spnFor = @{}
    $hrAll = [pscustomobject]@{ Host = $name; Fqdn = $(if ($h.PSObject.Properties.Name -contains 'Fqdn') { [string]$h.Fqdn } else { '' }); Services = @($f.Services | Where-Object { (Get-GmsaAccountKind ([string]$_.StartName) $name) -ne 'Managed' }) }
    foreach ($sp in @(Get-GmsaHostSpns -HostRec $hrAll -DnsDomain $dns | ForEach-Object { $_.Spns } | ForEach-Object { $_ })) { try { $curOwners[$sp.ToLower()] = @(& $Provider.SpnOwners $sp | ForEach-Object { [string]$_.Account }) } catch { $curOwners[$sp.ToLower()] = @() } }
    $rows += @(Get-GmsaKerberosCurrentSpnRows -Server $name -Services $f.Services -HostRec $h -DnsDomain $dns -Owners $curOwners -SpnFor $spnFor)
    # a domain account holding SPNs: its own encryption types (observed in testing: such an account with none set got RC4 tickets)
    $accEnc = @{}
    foreach ($own in @($spnFor.Keys | Where-Object { $_ -notmatch '\$$' } | Sort-Object)) {
      try { $accEnc[$own] = & $Provider.AccountEnc $own; $rows += Get-GmsaKrbAccountEncRow -Server $name -Sam $own -Enc $accEnc[$own] -Target $Target }
      catch { $rows += [pscustomobject]@{ Server = $name; Account = $own; Check = 'encryption (current account)'; Result = 'WARN'; Detail = "not read: $($_.Exception.Message)"; Action = 'none' } } }
    foreach ($r in $rows) { Write-GmsaKrbRow $r }
    if (-not $NoFix) {
      foreach ($r in @($rows | Where-Object { $_.Action -ne 'none' })) {
        $did = $null
        try {
          switch -Regex ($r.Action) {
            '^resync$' { if (& $ask "Resync $name's clock with its domain controller now?" '') { $did = & $Provider.SyncClock $name } }
            '^repair$' { if (& $ask "Repair $name's secure channel with the AD account now?" 'REPAIR') { $did = & $Provider.RepairChannel $name } }
            '^join:(.+)$' { $grp = $Matches[1]
                if (& $ask "Add ${name}`$ to $grp (AD), replicate it to the host's DC and renew the host's tickets now?" 'YES') {
                  $l = @(& $Provider.AddComputerToGroup $name $grp)
                  if ($f.Dc) { try { $l += & $Provider.SyncToDc $r.Account $f.Dc } catch { $l += "not replicated to $($f.Dc) now ($($_.Exception.Message)): scheduled replication brings it" } }
                  & $Provider.RenewTickets $name; $l += 'computer tickets renewed (klist -li 0x3e7 purge)'
                  $rd = & $Provider.GmsaReady $name $r.Account; $l += $rd.Detail
                  if (-not $rd.Ready) { $l += 'still not usable: reboot the host (apply does it during its conversion)' }
                  $did = $l -join '; ' } }
            '^renew$' { if (& $ask "Renew $name's computer tickets (klist -li 0x3e7 purge; no restart) and test again?" '') {
                  & $Provider.RenewTickets $name; $rd = & $Provider.GmsaReady $name $r.Account
                  $did = "computer tickets renewed; $($rd.Detail)$(if (-not $rd.Ready) { '; still not usable: reboot the host (apply does it during its conversion)' })" } }
            '^spn$' { if (& $ask "Move the VideoOS SPNs of $name to $($r.Account) now?" 'YES') {
                  if (-not $spnReady) { [void](& $Provider.SpnConnect); $spnReady = $true }
                  $hr = [pscustomobject]@{ Host = $name; Fqdn = $(if ($h.PSObject.Properties.Name -contains 'Fqdn') { [string]$h.Fqdn } else { '' }); Services = @($f.Services | Where-Object { Test-GmsaAccountIs ([string]$_.StartName) $r.Account }) }
                  $sp = @(Get-GmsaHostSpns -HostRec $hr -DnsDomain $dns | ForEach-Object { $_.Spns } | ForEach-Object { $_ })
                  $did = & $Provider.SetSpn ([pscustomobject]@{ Gmsa = $r.Account; Spns = $sp }) } }
            '^accenc:(.+)$' { $own = $Matches[1]; $prev = if ($accEnc.ContainsKey($own)) { $accEnc[$own].EncTypes } else { $null }
                Write-GmsaWarn "  $own keeps its password: AES keys exist only if it was set after the domain supported AES ($(if ($accEnc[$own].PwdLastSet) { "set $(Format-GmsaUtc (ConvertFrom-GmsaUtc $accEnc[$own].PwdLastSet))" } else { 'date not read' })). A ticket is requested right after the change; if it fails the old value is put back"
                if (& $ask "Set ${own}'s Kerberos encryption types to $(Format-GmsaKrbBits $script:GmsaKrbTargets[$Target]) only now?" 'AES') {
                  if (-not $spnReady) { [void](& $Provider.SpnConnect); $spnReady = $true }
                  $l = @(& $Provider.SetAccountEnc $own $script:GmsaKrbTargets[$Target])
                  $sp = @($spnFor[$own]) | Select-Object -Last 1
                  $t = [string](& $Provider.TestTicket $name $sp)
                  if ($t -match '^OK (.*AES.*)$') { $did = "$($l -join '; '); ticket for $sp from ${name}: $($Matches[1])" }
                  else { [void](& $Provider.SetAccountEnc $own $prev)
                         $did = "$($l -join '; '); but no ticket for $sp afterwards ($t): put back to $(Format-GmsaKrbBits $prev). Its password probably has no AES key: change it (and the password stored in every service that runs as $own), then run kerberos again -- STILL NOT FIXED" } } }
            '^spnon:(.+)$' { $own = $Matches[1]
                if (& $ask "Register the VideoOS SPNs of $name on $own now (removed from any other account)?" 'YES') {
                  if (-not $spnReady) { [void](& $Provider.SpnConnect); $spnReady = $true }
                  $did = & $Provider.SetSpnOn ([pscustomobject]@{ Account = $own; Spns = @($spnFor[$own]) }) } }
            '^enc$' { if (& $ask "Set $($r.Account)'s Kerberos encryption types to $(Format-GmsaKrbBits $script:GmsaKrbTargets[$Target]) only now?" 'AES') { $did = & $Provider.SetEncTypes $r.Account $Target } }
            '^restart:(.*)$' { $svcs = @($Matches[1] -split ';' | Where-Object { $_ })
                if ($svcs -and (& $ask "Restart $(@($svcs | ForEach-Object { $_ -replace '^Milestone XProtect ', '' }) -join ', ') on $name now$(if ($svcs -match 'Recording Server') { ' (the recorder is offline for a moment; its failover may take over)' })?" 'RESTART')) {
                  $did = (@(& $Provider.RestartServices $name $svcs) -join '; ') } }
          }
        } catch { $did = $null; Write-GmsaFail "  $($r.Check): $($_.Exception.Message)"; $r.Detail += " -- fix failed: $($_.Exception.Message)" }
        if ($null -ne $did) {
          Write-GmsaIntent "kerberos:$name/$($r.Check)" $name "kerberos fix: $($r.Check)" @{ account = $r.Account; action = $r.Action }
          Write-GmsaResult "kerberos:$name/$($r.Check)" $name "kerberos fix: $($r.Check)" 'OK' @{ detail = [string]$did }
          Write-GmsaInfo "    $did"
          $r.Detail = "fixed $(Format-GmsaUtc ([DateTime]::UtcNow)): $did (was: $($r.Detail))"; $r.Result = 'FIXED'; $r.Action = 'none'; $fixed++
          if ([string]$did -match 'still not usable|NOT repaired|STILL NOT FIXED') { $r.Result = 'FAIL' }
        }
      }
    }
    $all += $rows
  }
  if ($CipherDays -gt 0 -and $Provider.ContainsKey('KrbDcs')) { $all += @((Invoke-GmsaKrbCipherReport -Provider $Provider -WorkDir $WorkDir -Days $CipherDays -Target $Target).Rows) }
  $path = Join-Path (Get-GmsaLogDir $WorkDir) 'gmsactl-kerberos.csv'
  $out = @($all | ForEach-Object { $_ | Add-Member -NotePropertyName ManagementServer -NotePropertyValue $ms -Force -PassThru })
  $p = Save-GmsaStatusRows -Path $path -Columns $script:GmsaKrbColumns -Key @('ManagementServer', 'Server', 'Account', 'Check') -Rows $out -SortBy @('ManagementServer', 'Server', 'Account', 'Check')
  $cnt = @($out | Group-Object Result | ForEach-Object { "$($_.Count) $($_.Name)" }) -join ', '
  Write-GmsaInfo "Kerberos report: $p ($cnt)"
  return [pscustomobject]@{ Rows = $out; Fixed = $fixed; Open = @($out | Where-Object { $_.Result -in 'FAIL', 'UNREACHABLE' }).Count }
}
