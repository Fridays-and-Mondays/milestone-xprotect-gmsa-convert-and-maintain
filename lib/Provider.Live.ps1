<#
  Provider.Live.ps1 -- gmsactl's live operations: MilestonePSTools against the Management Server,
  WinRM/CIM to every Milestone host and file server, the ActiveDirectory module for gMSAs.

  Every operation is one entry in the provider table (Get-GmsaLiveProvider); the engine only calls the
  table, so tests swap in Provider.Mock.ps1 with the same contract.

  Recipes established in testing:
    * failover recorders in a FailoverGroup do not appear in Get-VmsFailoverRecorder with no arguments;
      enumerate the groups and their members separately
    * a primary's cover is read from RecordingServerFailovers HotStandby / PrimaryFailoverGroup
    * failover is driven by stopping the primary's Recording Server service (there is no failover cmdlet)
    * the re-plumb worker runs ON the target from a scheduled task with primary credentials (a WinRM
      second hop makes ServerConfigurator /register fail with 401 and leaves 'secret not found')
    * a new retrieval-group membership reaches the host's Kerberos ticket only after a reboot
  Not proven on a live deployment (UNVERIFIED until rehearsed): discovery of Mobile Servers and other
  registered services through MilestonePSTools (falls back to service scans and -ExtraHosts), the
  matching-permission writes, and the failover-before-primary order.

  Credentials: passed in by the caller, used for the session only, never written anywhere. Three roles
  (Connect.ps1): the Milestone account (WinRM to Milestone hosts, Management Server login, the scheduled
  task that runs the worker, registered with it and unregistered afterwards), the AD account (groups,
  gMSAs, audit AD facts), the file-server account (CIM to file servers; shares mapped with it).
#>
Set-StrictMode -Version Latest

$script:LiveCred = $null      # WinRM / scheduled-task / VMS credential (session only)
$script:LiveAdCred = $null    # optional separate AD credential
$script:LiveFsCred = $null    # file-server credential (-FileServerCredential, or the Milestone/AD account)
$script:LiveShares = @{}      # \\server\share -> mapped with LiveFsCred this session
$script:LiveAdServer = ''     # optional DC to target
$script:LiveOu = ''           # optional OU DN for new groups/gMSAs
$script:LiveSql = ''          # SQL instance holding the management DBs, as seen FROM the management host
$script:LiveWorker = ''       # path to apply-gmsa-deltas.ps1
$script:LiveSpnCred = $null   # account for the SPN step: -SpnCredential, else the AD account

$script:RoleByService = [ordered]@{
  'Milestone XProtect Management Server'     = 'ManagementServer'
  'Milestone XProtect Recording Server'      = 'RecordingServer'
  'Milestone XProtect Failover Server'       = 'FailoverRecorder'
  'Milestone XProtect Mobile Server'         = 'MobileServer'
  'Milestone XProtect Event Server'          = 'EventServer'
  'Milestone XProtect Log Server'            = 'LogServer'
  'Milestone XProtect Data Collector Server' = 'DataCollector'
}

# The name WinRM connects to. Milestone often registers hosts by short name; a console outside the
# domain has no DNS suffix for them, and a TrustedHosts entry such as *.corp.example.org matches only a
# full name. A short name is therefore completed with the Management Server's DNS suffix or the AD DNS
# domain, whichever resolves first (cached per run).
$script:LiveTargets = @{}; $script:LiveHostCred = $null
function Resolve-GmsaTarget { param([string]$Computer)
  if (-not $Computer -or $Computer.Contains('.') -or (Test-GmsaIpAddress $Computer)) { return $Computer }
  $k = $Computer.ToUpper(); if ($script:LiveTargets.ContainsKey($k)) { return $script:LiveTargets[$k] }
  $t = $Computer; $sfx = @()
  if ([string]$script:LiveMsName -match '^[^.]+\.(.+)$') { $sfx += $Matches[1] }
  if ($script:LiveDnsDomain) { $sfx += [string]$script:LiveDnsDomain }
  foreach ($s in @($sfx | Select-Object -Unique)) {
    try { if (@(Resolve-DnsName "$Computer.$s" -Type A -DnsOnly -QuickTimeout -ErrorAction Stop).Count) { $t = "$Computer.$s"; break } }
    catch { Write-GmsaTrace "target: $Computer.$s does not resolve: $($_.Exception.Message)" }
  }
  Write-GmsaTrace "target: $Computer -> $t"
  $script:LiveTargets[$k] = $t; return $t
}
# The account each Milestone server is reached with. Normally the server admin account; a host that refuses it gets
# the first other account of this run it accepts as a local administrator (STIG WN22-MS-000080 --
# "deny access to this computer from the network" for Domain Admins -- can be applied on some hosts and not on others).
$script:LiveHostCredFor = @{}; $script:LiveHostSwitched = @{}; $script:LivePriv = @{}; $script:LiveWorkDir = ''
function Get-GmsaHostCredFor { param([string]$Computer)
  $k = ((($Computer -split '\.')[0])).ToUpperInvariant()
  if ($script:LiveHostCredFor.ContainsKey($k)) { return $script:LiveHostCredFor[$k].Cred }
  return $script:LiveHostCred
}
function Get-GmsaCredName { param($c) if ($c) { [string]$c.UserName } else { "$env:USERDOMAIN\$env:USERNAME (logged on)" } }
# Worth trying another account: any WinRM refusal except "the host is not there" (a refusal worded
# otherwise would mean no other account is tried and discover only says it failed)
function Test-GmsaAccessDenied { param([string]$Message)
  if ($Message -match 'cannot find the computer|network path was not found|could not be resolved|No such host|timed out|is unreachable|actively refused|verify that the specified computer name is valid|firewall exception') { return $false }
  return [bool]($Message -match 'Access is denied|0x80070005|logon|credential|password|Kerberos|0x8009|authenticat|not granted|unauthori|permission|WinRM client cannot process|The WinRM client received an HTTP status code of 401')
}
# Every account of this run (the server admin first, then AD, Milestone, file server, the logged-on user) tested on one
# host: a session, and local Administrators in it. Read only. Rows: Account, Cred, Ok, Admin, Detail, Privileged.
function Get-GmsaHostAccountTests { param([string]$Computer)
  $seen = @(); $rows = @()
  foreach ($c in @($script:LiveHostCred, $script:LiveAdCred, $script:LiveCred, $script:LiveFsCred, $null)) {
    $n = Get-GmsaCredName $c; if ($seen -contains $n.ToLowerInvariant()) { continue }; $seen += $n.ToLowerInvariant()
    $ok = $false; $adm = $false; $det = ''
    try { $a = @{ ComputerName = (Resolve-GmsaTarget $Computer); ErrorAction = 'Stop' }; if ($c) { $a.Credential = $c }
          $adm = [bool](Invoke-Command @a -ScriptBlock { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) })
          $ok = $true; $det = if ($adm) { 'session opens; local administrator' } else { 'session opens; NOT a local administrator' } }
    catch { $det = (($_.Exception.Message -split "`n")[0] -replace '^.*?failed with the following error message\s*:\s*', '').Trim() }
    $rows += [pscustomobject]@{ Account = $n; Cred = $c; Ok = $ok; Admin = $adm; Detail = $det; Privileged = $(if ($ok -and $adm) { @(Get-GmsaLivePrivilegedGroups $c) -join '; ' } else { '' }) }
  }
  return $rows
}
# Domain Admins / Schema Admins / Enterprise Admins among an account's groups (empty = not privileged, or not read)
function Get-GmsaLivePrivilegedGroups { param([pscredential]$Cred)
  $n = Get-GmsaCredName $Cred; if ($script:LivePriv.ContainsKey($n)) { return $script:LivePriv[$n] }
  $out = @()
  try { Import-Module ActiveDirectory -ErrorAction Stop; $a = Get-GmsaLiveAdArgs
        $sam = if ($Cred) { (($Cred.UserName -split '\\')[-1]) -replace '@.*$', '' } else { $env:USERNAME }
        $u = Get-ADUser -Identity $sam @a
        $tg = (Get-ADObject -Identity $u.DistinguishedName -Properties tokenGroups @a).tokenGroups
        $out = @(foreach ($g in @($tg)) { if ($g.Value -match '-(512|518|519)$') { try { [string]$g.Translate([Security.Principal.NTAccount]).Value } catch { [string]$g.Value } } }) }
  catch {
    Write-GmsaTrace "privileged groups of ${n} (connected domain): $($_.Exception.Message)"
    # an account of another domain (a server admin in another domain of the forest would otherwise have its
    # Enterprise Admins membership go unseen): its SID, its UPN from the global catalog, then a token for it (S4U,
    # no password) whose groups include the universal ones
    # in testing, a GC://<SID=...> bind returned nothing; a forest-wide global catalog search by objectSid and the
    # implicit UPN sam@<domain of its DN> worked (S4U groups: Domain/Enterprise/Schema Admins, as expected)
    try { $sid = if ($Cred) { (New-Object Security.Principal.NTAccount($Cred.UserName)).Translate([Security.Principal.SecurityIdentifier]) } else { [Security.Principal.WindowsIdentity]::GetCurrent().User }
          $b = New-Object byte[] $sid.BinaryLength; $sid.GetBinaryForm($b, 0); $hex = ($b | ForEach-Object { '\{0:x2}' -f $_ }) -join ''
          $forest = [System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest().Name
          $se = New-Object DirectoryServices.DirectorySearcher([adsi]"GC://$forest", "(objectSid=$hex)", @('sAMAccountName', 'distinguishedName'))
          $r = $se.FindOne(); if (-not $r) { throw "$($sid.Value) not in the global catalog" }
          $dom = ((([string]$r.Properties['distinguishedname'][0]) -split ',') | Where-Object { $_ -like 'DC=*' } | ForEach-Object { $_.Substring(3) }) -join '.'
          $upn = "$([string]$r.Properties['samaccountname'][0])@$dom"
          $wi = New-Object Security.Principal.WindowsIdentity($upn)
          $out = @(foreach ($g in @($wi.Groups)) { if ($g.Value -match '-(512|518|519)$') { try { [string]$g.Translate([Security.Principal.NTAccount]).Value } catch { [string]$g.Value } } })
          Write-GmsaTrace "privileged groups of ${n} read through its own domain (S4U as $upn): $($out -join ', ')" }
    catch { Write-GmsaTrace "privileged groups of ${n} (other domain): $($_.Exception.Message)" } }
  $script:LivePriv[$n] = $out; return $out
}
# Rows written by 0.1.52 cited WN22-MS-000070 for the deny-network STIG; it is WN22-MS-000080 (000070 is the allow
# list). Corrected in place, once, when the report is next opened.
function Update-GmsaHostAccessIds { param([string]$WorkDir)
  try { $p = Join-Path (Get-GmsaLogDir $WorkDir) 'gmsactl-hostaccess.csv'
        if (-not (Test-Path -LiteralPath $p)) { return }
        $t = [IO.File]::ReadAllText($p)
        if ($t -notmatch 'WN22-MS-000070') { return }
        [IO.File]::WriteAllText($p, ($t -replace 'WN22-MS-000070', 'WN22-MS-000080'), (New-Object Text.UTF8Encoding($true)))
        Write-GmsaInfo "gmsactl-hostaccess.csv: STIG ID corrected to WN22-MS-000080 in the rows written by 0.1.52" }
  catch { Write-GmsaTrace "host access report not corrected: $($_.Exception.Message)" }
}
# The account that worked on each host in an earlier run (gmsactl-hostaccess.csv), used first this run (otherwise
# every command spends about 6 s per host on the account the host refuses, then tests every other
# account). Only when that earlier run's refused account is this run's intended one, and the account that worked
# is one of this run's; a host that now refuses it falls back as before (the other accounts, the intended first).
function Use-GmsaKnownHostAccounts { param([string]$WorkDir)
  try { $p = Join-Path (Get-GmsaLogDir $WorkDir) 'gmsactl-hostaccess.csv'
        if (-not (Test-Path -LiteralPath $p)) { return }
        $last = @{}; foreach ($r in @(Import-Csv -LiteralPath $p)) { if ([string]$r.Server -and [string]$r.UsedAccount) { $last[([string]$r.Server).ToUpperInvariant() + '|' + $(if ([string]$r.Note -like 'file server*') { 'fs' } else { 'host' })] = $r } }
        $creds = @{}; foreach ($c in @($script:LiveHostCred, $script:LiveAdCred, $script:LiveCred, $script:LiveFsCred, $null)) { $n = (Get-GmsaCredName $c).ToLowerInvariant(); if (-not $creds.ContainsKey($n)) { $creds[$n] = $c } }
        $nh = 0; $nf = 0
        foreach ($key in $last.Keys) { $r = $last[$key]; $k, $kind = $key -split '\|'
          $want = if ($kind -eq 'fs') { Get-GmsaCredName $script:LiveFsCred } else { Get-GmsaCredName $script:LiveHostCred }
          if ([string]$r.Account -ne $want) { continue }
          $u = ([string]$r.UsedAccount).ToLowerInvariant(); if (-not $creds.ContainsKey($u)) { continue }
          if ($kind -eq 'fs') { if (-not $script:LiveFsCredFor.ContainsKey($k)) { $script:LiveFsCredFor[$k] = $creds[$u]; $nf++ } }
          elseif (-not $script:LiveHostCredFor.ContainsKey($k)) { $script:LiveHostCredFor[$k] = [pscustomobject]@{ Cred = $creds[$u] }; $nh++ } }
        if ($nh -or $nf) { Write-GmsaInfo "$(if ($nh) { "$nh Milestone server(s)" })$(if ($nh -and $nf) { ' and ' })$(if ($nf) { "$nf file server(s)" }) reached with the account that worked there before (gmsactl-hostaccess.csv)" } }
  catch { Write-GmsaTrace "known host accounts not read: $($_.Exception.Message)" }
}
function Add-GmsaHostAccessRow { param([hashtable]$Row)
  if (-not $script:LiveWorkDir) { return }
  try { $p = Join-Path (Get-GmsaLogDir $script:LiveWorkDir) 'gmsactl-hostaccess.csv'
        [pscustomobject]([ordered]@{ Time = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'); Server = $Row.Server; Account = $Row.Account; Refused = $Row.Refused; UsedAccount = $Row.UsedAccount
                                     Privileged = $Row.Privileged; Note = $Row.Note }) | ForEach-Object { $o = $_; Invoke-GmsaFileLock -Path $p -Script { $o | Export-Csv -Path $p -Append -NoTypeInformation -Encoding UTF8 } } }
  catch { Write-GmsaTrace "host access report: $($_.Exception.Message)" }
}
# One try per host per run: the other accounts given (AD, Milestone, file server, then the logged-on user), each
# tested by a session that must hold local Administrators. The first that works is used for that host from now on.
function Switch-GmsaHostAccount { param([string]$Computer, [string]$Why)
  $k = ((($Computer -split '\.')[0])).ToUpperInvariant()
  if ($script:LiveHostSwitched.ContainsKey($k)) { return $false }; $script:LiveHostSwitched[$k] = $true
  $cur = Get-GmsaHostCredFor $Computer; $curN = Get-GmsaCredName $cur
  $why1 = (($Why -split "`n")[0] -replace '^.*?failed with the following error message\s*:\s*', '').Trim()
  $tests = @(Get-GmsaHostAccountTests $Computer | Where-Object { $_.Account -ne $curN })
  $tried = @($tests | ForEach-Object { "$($_.Account): $($_.Detail)" })
  foreach ($t in $tests) { Write-GmsaTrace "${k}: account $($t.Account): $($t.Detail)" }
  $win = @($tests | Where-Object { $_.Ok -and $_.Admin }) | Select-Object -First 1
  if ($win) { $c = $win.Cred; $n = $win.Account
    $script:LiveHostCredFor[$k] = [pscustomobject]@{ Cred = $c }
    $priv = @(if ($win.Privileged) { $win.Privileged -split '; ' })
    $note = if ($priv) { "$n is in $($priv -join ', ') and was accepted over the network: STIG WN22-MS-000080 (deny network logon to privileged accounts) is NOT in effect on $k; $curN, the intended account, is not a local administrator there -- correct the host's policy and group membership" } else { "$curN was refused; $n is used for this host" }
    Write-GmsaWarn "${k}: $curN refused ($why1): using $n for this host$(if ($priv) { " -- $n is in $($priv -join ', '): STIG WN22-MS-000080 is not in effect on $k (gmsactl-hostaccess.csv)" })"
    Add-GmsaHostAccessRow @{ Server = $k; Account = $curN; Refused = $why1; UsedAccount = $n; Privileged = ($priv -join '; '); Note = $note }
    return $true
  }
  Write-GmsaFail "${k}: $curN refused ($why1); no other account of this run is accepted there as a local administrator: $($tried -join '; ')"
  Add-GmsaHostAccessRow @{ Server = $k; Account = $curN; Refused = $why1; UsedAccount = ''; Privileged = ''; Note = "no account of this run accepted: $($tried -join '; ')" }
  return $false
}
function Get-GmsaCimArgs { param([string]$Computer, [switch]$FileServer)
  $a = @{ ComputerName = (Resolve-GmsaTarget $Computer); ErrorAction = 'Stop' }
  $fk = ((($Computer -split '\.')[0])).ToUpperInvariant()
  $c = if ($FileServer) { if ($script:LiveFsCredFor.ContainsKey($fk)) { $script:LiveFsCredFor[$fk] } else { $script:LiveFsCred } } else { Get-GmsaHostCredFor $Computer }
  if ($c) { $a.Credential = $c }
  return $a
}
# WinRM from a console outside the domain cannot use Kerberos; NTLM then needs the target in the
# console's TrustedHosts (or HTTPS). Say so instead of the bare WinRM text.
function Get-GmsaWinRmHint { param([string]$Message)
  if ($Message -match 'TrustedHosts|Kerberos|cannot process the request|0x8009030e|0x80090322') {
    return "$Message -- from a console that is not in the domain, add the hosts to TrustedHosts (Set-Item WSMan:\localhost\Client\TrustedHosts -Value '<host>,<host>' -Concatenate) or use WinRM over HTTPS; see README, Accounts"
  }
  return $Message
}
# -TimeoutSec (read-only calls only): the call is given up after that many seconds and tried once more (WinRM
# has no time limit of its own; a read that never answers would hold apply for hours).
function Invoke-GmsaRemote { param([string]$Computer, [scriptblock]$Script, [object[]]$ArgumentList = @(), [int]$TimeoutSec = 0)
  $a = Get-GmsaCimArgs $Computer
  try { return (Invoke-GmsaRemoteOnce $Computer $a $Script $ArgumentList $TimeoutSec) }
  catch {
    $m = $_.Exception.Message
    if ((Test-GmsaAccessDenied $m) -and (Switch-GmsaHostAccount $Computer $m)) { $a = Get-GmsaCimArgs $Computer; return (Invoke-GmsaRemoteOnce $Computer $a $Script $ArgumentList $TimeoutSec) }
    $h = Get-GmsaWinRmHint $m; if ($h -ne $m) { throw $h }; throw }
}
function Invoke-GmsaRemoteOnce { param([string]$Computer, [hashtable]$A, [scriptblock]$Script, [object[]]$ArgumentList, [int]$TimeoutSec)
  if ($TimeoutSec -le 0) { return Invoke-Command @A -ScriptBlock $Script -ArgumentList $ArgumentList }
  for ($try = 1; $try -le 2; $try++) {
    $j = Invoke-Command @A -ScriptBlock $Script -ArgumentList $ArgumentList -AsJob
    try {
      if (Wait-Job -Job $j -Timeout $TimeoutSec) { return (Receive-Job -Job $j -ErrorAction Stop) }
      Stop-Job -Job $j -ErrorAction SilentlyContinue
      Write-GmsaTrace "${Computer}: no answer in $TimeoutSec s (try $try of 2): call stopped"
    } finally { Remove-Job -Job $j -Force -ErrorAction SilentlyContinue }
  }
  throw "${Computer}: no answer in $TimeoutSec s, twice (WinRM call stopped; the host or the network is not answering)"
}
# Reads of many hosts at once (otherwise discover, verify, register and retire read the hosts one after
# another). One WinRM job per host and kind, at most $Throttle at a time; each answer is kept for one use within
# 5 minutes by the one-host read (Invoke-GmsaRemoteCached), which reads the host itself when nothing is kept --
# a host the batch could not reach or sign in to (account fallback, password asked again) or a read after a
# change. Read-only scripts only.
$script:GmsaPrefetch = @{}
function Start-GmsaLivePrefetch { param([string[]]$Kinds, [string[]]$Computers, [hashtable]$ArgsByKind = @{}, [int]$Throttle = 20)
  $scripts = @{ HostFacts = $script:HostFactsScript; MilestoneAccounts = $script:GmsaMsAccountsScript; LogonRight = ${function:Get-GmsaLogonRightFacts}
                Registration = ${function:Get-GmsaRegistrationFacts}; Usage = $script:UsageScript; ClientConfig = $script:GmsaClientConfigScript }
  $script:GmsaPrefetch = @{}   # nothing kept from an earlier command
  $todo = New-Object System.Collections.Queue
  foreach ($c in @($Computers | Where-Object { $_ } | Sort-Object -Unique)) { foreach ($k in @($Kinds)) { if ($scripts.ContainsKey($k)) { $todo.Enqueue(@($k, [string]$c)) } } }
  if (-not $todo.Count) { return }
  $n = $todo.Count; $t0 = Get-Date; $jobs = @{}; $ok = 0
  $hb = New-GmsaHeartbeat "reading $(@($Computers).Count) host(s) in parallel" 30
  while ($todo.Count -or $jobs.Count) {
    while ($todo.Count -and $jobs.Count -lt $Throttle) {
      $kc = $todo.Dequeue(); $k = $kc[0]; $c = $kc[1]
      try { $a = Get-GmsaCimArgs $c; $ia = @{}; if ($ArgsByKind.ContainsKey($k)) { $ia.ArgumentList = $ArgsByKind[$k] }
            $jobs["$k|$c"] = Invoke-Command @a @ia -AsJob -ScriptBlock $scripts[$k] } catch { Write-GmsaTrace "prefetch $k ${c}: $($_.Exception.Message)" } }
    foreach ($key in @($jobs.Keys | Where-Object { $jobs[$_].State -in 'Completed', 'Failed', 'Stopped' })) {
      $j = $jobs[$key]; $jobs.Remove($key); $k, $c = $key -split '\|', 2
      try { if ($j.State -ne 'Completed') { throw [string]$j.ChildJobs[0].JobStateInfo.Reason.Message }
            $v = @(Receive-Job $j -ErrorAction Stop)
            $script:GmsaPrefetch["$k|$((($c -split '\.')[0]).ToUpperInvariant())"] = @{ Value = $v; At = (Get-Date) }; $ok++ }
      catch { Write-GmsaTrace "prefetch $k ${c}: $($_.Exception.Message) -- read on its own later" }
      Remove-Job $j -Force -ErrorAction SilentlyContinue }
    if ($jobs.Count) { Start-Sleep -Milliseconds 300; Write-GmsaHeartbeat $hb } }
  Write-GmsaInfo ("  read {0} of {1} in parallel in {2:n0} s{3}" -f $ok, $n, ((Get-Date) - $t0).TotalSeconds, $(if ($ok -lt $n) { "; $($n - $ok) read one at a time below" }))
}
function Invoke-GmsaRemoteCached { param([string]$Kind, [string]$Computer, [scriptblock]$Script, [object[]]$ArgumentList = @())
  $key = "$Kind|$((($Computer -split '\.')[0]).ToUpperInvariant())"
  if ($script:GmsaPrefetch.ContainsKey($key)) { $e = $script:GmsaPrefetch[$key]; $script:GmsaPrefetch.Remove($key)
    if (((Get-Date) - $e.At).TotalMinutes -lt 5) { $v = @($e.Value); if ($v.Count -eq 1) { return $v[0] }; return $v } }
  return (Invoke-GmsaRemote $Computer $Script $ArgumentList -TimeoutSec $script:GmsaReadTimeoutSec)
}
$script:GmsaReadTimeoutSec = 300
# Reach a share as the file-server account: one FileSystem drive per share, for this session. Windows
# then uses that account for every UNC access to the server (Test-Path, Get-Acl, icacls).
# Removes the share connections this run made. Without this they outlive the process (they belong to the
# logon session), and the next run with another file-server account finds the share "already connected".
function Close-GmsaShares {
  foreach ($k in @($script:LiveShares.Keys)) {   # each share on its own: one failure must not leave the rest connected
    $name = $script:LiveShares[$k]
    try { Remove-PSDrive -Name $name -Scope Global -Force -ErrorAction Stop } catch { Write-GmsaTrace "share drive ${name}: $($_.Exception.Message)" }
    # through cmd: "connection not found" (already gone with the drive) must not become a terminating error
    $o = & cmd.exe /d /c "net use `"$k`" /delete /y 2>&1"; Write-GmsaTrace "share $k disconnect: $o"
    $script:LiveShares.Remove($k)
  }
}
function Use-GmsaShare { param([string]$ShareUnc)
  if (-not $script:LiveFsCred -or -not $ShareUnc) { return }
  # the file-server account is the logged-on account (typed again for the Milestone login): the session already
  # reaches the share as that account, and mapping it again with a credential fails "multiple connections"
  # (a warning on every path, although all of them were read)
  if (([string]$script:LiveFsCred.UserName) -ieq "$env:USERDOMAIN\$env:USERNAME") { return }
  $k = $ShareUnc.ToLower(); if ($script:LiveShares.ContainsKey($k)) { return }
  $name = 'GMSAFS' + ($script:LiveShares.Count + 1)
  try { New-PSDrive -Name $name -PSProvider FileSystem -Root $ShareUnc -Credential $script:LiveFsCred -Scope Global -ErrorAction Stop | Out-Null; $script:LiveShares[$k] = $name; Write-GmsaTrace "share $ShareUnc mapped as $name for $($script:LiveFsCred.UserName)" }
  catch { Write-GmsaTrace "share $ShareUnc not mapped: $($_.Exception.Message)"; if ($_.Exception.Message -match 'multiple connections') { Write-GmsaWarn "$ShareUnc is already connected as another user on this console (net use): disconnect it so the file-server account is used" } else { throw } }
}

# --------------------------------------------------------------------------------------------------
# Milestone topology
# --------------------------------------------------------------------------------------------------
# A property of a MilestonePSTools object, or '' when this module release does not expose it (StrictMode
# makes a missing property an error, and the object shapes differ between releases).
function Get-GmsaProp { param([object]$Object, [string[]]$Name)
  if ($null -eq $Object) { return '' }
  foreach ($n in $Name) { if ($Object.PSObject.Properties.Name -contains $n -and $null -ne $Object.$n -and [string]$Object.$n) { return [string]$Object.$n } }
  return ''
}

# The Management Server's host name. The ManagementServer configuration item has no HostName in some
# MilestonePSTools releases; the connected site's address, then the name typed to connect, stand in.
function Get-GmsaLiveMsHost { param([object]$Ms)
  $h = Get-GmsaProp $Ms 'HostName', 'ComputerName'
  if (-not $h) { try { $h = [string][VideoOS.Platform.EnvironmentManager]::Instance.MasterSite.ServerId.ServerHostname } catch { Write-GmsaTrace "topology: MasterSite host name: $($_.Exception.Message)" } }
  if (-not $h -and $script:LiveMsName) { $h = [string]$script:LiveMsName }
  if ($h -match '^[a-z]+://([^:/]+)') { $h = $Matches[1] }
  Write-GmsaTrace "topology: Management Server host '$h'"
  return $h
}

# A failover recorder's host name: HostName, else its name when that is a host name (no spaces). Traced when neither.
function Get-GmsaFailoverHostName { param([object]$F)
  $fh = Get-GmsaProp $F 'HostName'
  if (-not $fh) { $n = [string](Get-GmsaProp $F 'Name'); if ($n -match '^[A-Za-z0-9][A-Za-z0-9.-]*$') { $fh = $n } }
  if (-not $fh) { Write-GmsaTrace "topology: failover recorder '$(Get-GmsaProp $F 'Name')' has no host name (properties: $(@($F.PSObject.Properties.Name) -join ', '))" }
  return [string]$fh
}
# The failover recorders of a failover group. With MilestonePSTools 25.2.61, groups with members can come back
# with none from Get-VmsFailoverRecorder -FailoverGroup (errors silenced), so every primary looks uncovered.
# Read: the cmdlet (errors traced), then the group's own FailoverRecorderFolder.
function Get-GmsaFailoverGroupMembers { param([object]$Group)
  $name = Get-GmsaProp $Group 'Name'; $out = @(); $why = @()
  try { $out = @(Get-VmsFailoverRecorder -FailoverGroup $Group -ErrorAction Stop | Where-Object { $_ }) } catch { $why += "Get-VmsFailoverRecorder -FailoverGroup: $($_.Exception.Message)" }
  if (-not $out) { try { $out = @($Group.FailoverRecorderFolder.FailoverRecorders | Where-Object { $_ }) } catch { $why += "FailoverRecorderFolder: $($_.Exception.Message)" } }
  Write-GmsaTrace "topology: failover group '$name': $($out.Count) member(s)$(if ($why) { " ($($why -join '; '))" })"
  return @($out)
}
function Get-GmsaLiveTopology {
  $ms = Get-VmsManagementServer
  $groups = @(); try { $groups = @(Get-VmsFailoverGroup -ErrorAction Stop) } catch { Write-GmsaTrace "topology: Get-VmsFailoverGroup: $($_.Exception.Message)" }
  $foById = @{}; $fo = @{}; $pools = @()
  $ungrouped = @(); try { $ungrouped = @(Get-VmsFailoverRecorder -ErrorAction Stop | Where-Object { $_ }) } catch { Write-GmsaTrace "topology: Get-VmsFailoverRecorder: $($_.Exception.Message)" }
  Write-GmsaTrace "topology: $($ungrouped.Count) failover recorder(s) outside groups, $($groups.Count) failover group(s)"
  foreach ($f in $ungrouped) {
    $fh = Get-GmsaFailoverHostName $f; if (-not $fh) { continue }
    $foById[(Get-GmsaProp $f 'Id').ToUpper()] = $fh; $fo[$fh] = ''
  }
  $groupById = @{}; $memberOf = [ordered]@{}
  foreach ($g in $groups) {
    $gid = (Get-GmsaProp $g 'Id').ToUpper(); $groupById[$gid] = Get-GmsaProp $g 'Name'; $memberOf[$gid] = @()
    foreach ($f in @(Get-GmsaFailoverGroupMembers $g)) {
      $fh = Get-GmsaFailoverHostName $f; if (-not $fh) { continue }
      $foById[(Get-GmsaProp $f 'Id').ToUpper()] = $fh; $fo[$fh] = Get-GmsaProp $g 'Name'; $memberOf[$gid] += $fh
    }
  }
  # every failover recorder at once (-Recurse), placed in its group by its parent path (FailoverGroup[<id>]): a
  # third way to the members when a group still has none (-Recurse lists grouped failovers, each
  # with ParentItemPath = FailoverGroup[<group id>])
  $all = @(); try { $all = @(Get-VmsFailoverRecorder -Recurse -ErrorAction Stop | Where-Object { $_ }) } catch { Write-GmsaTrace "topology: Get-VmsFailoverRecorder -Recurse: $($_.Exception.Message)" }
  $added = 0
  foreach ($f in $all) {
    $fh = Get-GmsaFailoverHostName $f; if (-not $fh -or $fo.ContainsKey($fh)) { continue }
    $pp = [string](Get-GmsaProp $f 'ParentItemPath'); $gid = if ($pp -match 'FailoverGroup\[([0-9a-fA-F\-]+)\]') { $Matches[1].ToUpper() } else { '' }
    $foById[(Get-GmsaProp $f 'Id').ToUpper()] = $fh; $added++
    if ($gid -and $memberOf.Contains($gid)) { $fo[$fh] = $groupById[$gid]; $memberOf[$gid] += $fh } else { $fo[$fh] = '' }
  }
  Write-GmsaTrace "topology: Get-VmsFailoverRecorder -Recurse: $($all.Count) failover recorder(s), $added not found the other ways"
  foreach ($gid in @($memberOf.Keys)) { $pools += [pscustomobject]@{ Name = $groupById[$gid]; Members = @($memberOf[$gid]) } }
  $recorders = @()
  foreach ($r in @(Get-VmsRecordingServer)) {
    $storage = @()
    foreach ($st in @(Get-VmsStorage -RecordingServer $r -ErrorAction SilentlyContinue)) {
      $dp = Get-GmsaProp $st 'DiskPath'
      if ($dp) { $storage += [pscustomobject]@{ Kind = 'live'; Name = (Get-GmsaProp $st 'Name'); Path = $dp.TrimEnd('\') } }
      foreach ($a in @(Get-VmsArchiveStorage -Storage $st -ErrorAction SilentlyContinue)) {
        $dp = Get-GmsaProp $a 'DiskPath'
        if ($dp) { $storage += [pscustomobject]@{ Kind = 'archive'; Name = (Get-GmsaProp $a 'Name'); Path = $dp.TrimEnd('\') } }
      }
    }
    $partner = ''; $pool = ''
    try {
      $fov = $r.RecordingServerFailoverFolder.RecordingServerFailovers
      $hs  = [string]$fov.GetProperty('HotStandby')
      $pfg = [string]$fov.GetProperty('PrimaryFailoverGroup')
      if ($hs  -match 'FailoverRecorder\[([0-9a-fA-F\-]+)\]') { $partner = [string]$foById[$Matches[1].ToUpper()] }
      if ($pfg -match 'FailoverGroup\[([0-9a-fA-F\-]+)\]')    { $pool = [string]$groupById[$Matches[1].ToUpper()] }
    } catch {}
    $rh = Get-GmsaProp $r 'HostName'; if (-not $rh) { Write-GmsaWarn "recording server $(Get-GmsaProp $r 'Name') has no host name in the configuration: skipped"; continue }
    $recorders += [pscustomobject]@{ Host = $rh; Name = (Get-GmsaProp $r 'Name'); Storage = @($storage); FailoverPartner = $partner; FailoverPool = $pool }
  }
  $failovers = @($fo.Keys | Sort-Object | ForEach-Object { [pscustomobject]@{ Host = $_; Pool = $fo[$_] } })

  # Other registered roles. MilestonePSTools exposes these differently across releases, so try what this
  # module offers and record where each host came from (UNVERIFIED on a live deployment; service scans
  # of every known host and -ExtraHosts cover what this misses).
  $other = @()
  foreach ($cmd in 'Get-VmsMobileServer', 'Get-VmsEventServer', 'Get-VmsLogServer', 'Get-VmsApiGateway') {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { continue }
    try {
      foreach ($o in @(& $cmd -ErrorAction Stop)) {
        foreach ($p in 'HostName', 'Address', 'ServerAddress', 'Uri') {
          if ($o.PSObject.Properties.Name -contains $p -and $o.$p) {
            $hn = [string]$o.$p; if ($hn -match '^[a-z]+://([^:/]+)') { $hn = $Matches[1] }
            $other += [pscustomobject]@{ Host = $hn; Role = ($cmd -replace '^Get-Vms', ''); Source = $cmd }; break
          }
        }
      }
    } catch {}
  }
  [pscustomobject]@{ ManagementServer = (Get-GmsaLiveMsHost $ms); ManagementName = (Get-GmsaProp $ms 'Name')
                     Recorders = @($recorders); Failovers = @($failovers); Pools = @($pools); Other = @($other) }
}

# --------------------------------------------------------------------------------------------------
# Host facts (services, IIS pools, FQDN) -- one remote call per host
# --------------------------------------------------------------------------------------------------
$script:HostFactsScript = {
  $svcs = @(Get-CimInstance Win32_Service | Where-Object { $_.DisplayName -like 'Milestone*' -or $_.Name -like 'Milestone*' -or $_.DisplayName -like '*XProtect*' } |
            ForEach-Object { [pscustomobject]@{ Name = $_.Name; DisplayName = $_.DisplayName; StartName = $_.StartName; State = $_.State; StartMode = $_.StartMode } })
  $pools = @()
  if (Get-Module -ListAvailable WebAdministration) {
    try { Import-Module WebAdministration -ErrorAction Stop
      foreach ($p in @(Get-ChildItem IIS:\AppPools | Where-Object { $_.Name -like 'VideoOS*' })) {
        $pm = $p.processModel
        $acct = if ($pm.identityType -eq 'SpecificUser') { [string]$pm.userName } else { [string]$pm.identityType }
        $pools += [pscustomobject]@{ Name = $p.Name; Identity = $acct; State = [string]$p.state }
      }
    } catch {}
  }
  $fqdn = try { [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName } catch { $env:COMPUTERNAME }
  [pscustomobject]@{ Fqdn = $fqdn; Services = $svcs; AppPools = $pools }
}
function Get-GmsaLiveHostFacts {
  param([string]$Computer)
  try {
    $f = Invoke-GmsaRemoteCached 'HostFacts' $Computer $script:HostFactsScript
    $roles = @(); foreach ($s in @($f.Services)) { $r = $script:RoleByService[[string]$s.DisplayName]; if (-not $r -and $s.Name -eq 'MilestoneEventServerService') { $r = 'EventServer' }; if ($r -and $roles -notcontains $r) { $roles += $r } }
    if (@($f.AppPools | Where-Object { $_.Name -like '*API Gateway*' })) { $roles += 'ApiGateway' }
    [pscustomobject]@{ Reachable = $true; Fqdn = [string]$f.Fqdn; Services = @($f.Services); AppPools = @($f.AppPools); ServiceRoles = @($roles); Error = '' }
  } catch {
    [pscustomobject]@{ Reachable = $false; Fqdn = (Resolve-GmsaTarget $Computer); Services = @(); AppPools = @(); ServiceRoles = @(); Error = $_.Exception.Message }
  }
}

# --------------------------------------------------------------------------------------------------
# Account usage on one host: everywhere the given accounts appear (services of any kind, scheduled
# tasks, local groups, user rights, http.sys URL reservations, IIS app pools).
# --------------------------------------------------------------------------------------------------
$script:UsageScript = {
  param([string[]]$Accounts)
  $rows = @()
  $sids = @{}
  foreach ($a in $Accounts) { try { $sids[$a] = (New-Object System.Security.Principal.NTAccount($a)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch {} }
  $match = { param($s) foreach ($a in $Accounts) { if ($s -and ($s -ieq $a -or ($s -split '\\')[-1] -ieq ($a -split '\\')[-1] -or ($sids.ContainsKey($a) -and $s -eq $sids[$a]))) { return $a } }; return $null }
  foreach ($s in @(Get-CimInstance Win32_Service)) { $m = & $match ([string]$s.StartName); if ($m) { $rows += [pscustomobject]@{ Account = $m; Kind = 'service'; Item = $s.DisplayName; Detail = "$($s.State), $($s.StartMode)" } } }
  try { foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) { $m = & $match ([string]$t.Principal.UserId); if ($m) { $rows += [pscustomobject]@{ Account = $m; Kind = 'scheduled-task'; Item = "$($t.TaskPath)$($t.TaskName)"; Detail = [string]$t.State } } } } catch {}
  try { foreach ($g in @(Get-LocalGroup -ErrorAction Stop)) { foreach ($mbr in @(Get-LocalGroupMember -Group $g -ErrorAction SilentlyContinue)) { $m = & $match ([string]$mbr.Name); if (-not $m -and $mbr.SID) { $m = & $match ([string]$mbr.SID.Value) }; if ($m) { $rows += [pscustomobject]@{ Account = $m; Kind = 'local-group'; Item = $g.Name; Detail = '' } } } } } catch {}
  try {
    $cfg = Join-Path $env:TEMP ("ur_{0}.cfg" -f [guid]::NewGuid().ToString('N'))
    secedit /export /cfg $cfg /areas USER_RIGHTS | Out-Null
    foreach ($ln in @(Get-Content $cfg -ErrorAction SilentlyContinue)) {
      if ($ln -match '^(Se\w+)\s*=\s*(.*)$') { $right = $Matches[1]
        foreach ($e in ($Matches[2] -split ',')) { $e = $e.Trim().TrimStart('*'); $m = & $match $e; if ($m) { $rows += [pscustomobject]@{ Account = $m; Kind = 'user-right'; Item = $right; Detail = '' } } } }
    }
    Remove-Item $cfg -ErrorAction SilentlyContinue
  } catch {}
  $url = $null
  foreach ($ln in @(& netsh http show urlacl 2>$null)) {
    if ($ln -match 'Reserved URL\s*:\s*(\S+)') { $url = $Matches[1] }
    elseif ($ln -match 'SDDL:\s*(\S+)' -and $url) { foreach ($a in $sids.Keys) { if ($Matches[1] -match [regex]::Escape($sids[$a])) { $rows += [pscustomobject]@{ Account = $a; Kind = 'url-reservation'; Item = $url; Detail = '' } } }; $url = $null }
  }
  if (Get-Module -ListAvailable WebAdministration) {
    try { Import-Module WebAdministration -ErrorAction Stop
      foreach ($p in @(Get-ChildItem IIS:\AppPools)) { if ($p.processModel.identityType -eq 'SpecificUser') { $m = & $match ([string]$p.processModel.userName); if ($m) { $rows += [pscustomobject]@{ Account = $m; Kind = 'iis-app-pool'; Item = $p.Name; Detail = '' } } } }
    } catch {}
  }
  $rows
}
function Get-GmsaLiveUsage {
  param([string]$Computer, [string[]]$Accounts)
  if (-not $Accounts) { return @() }
  try { return @(Invoke-GmsaRemoteCached 'Usage' $Computer $script:UsageScript @(,$Accounts) | Select-Object Account, Kind, Item, Detail) }
  catch { return @([pscustomobject]@{ Account = '*'; Kind = 'error'; Item = $Computer; Detail = $_.Exception.Message }) }
}

# --------------------------------------------------------------------------------------------------
# File servers: share + NTFS entries on each storage path
# --------------------------------------------------------------------------------------------------
# The account a file server is read with: the file-server account; if it refuses CIM (for example, Windows
# Server Core file servers that refuse a file-server account from another domain of the forest would otherwise be
# reported as "not Windows"), the other accounts of this run in turn (server admin, AD, Milestone, logged-on), like the hosts.
# The switch is logged in gmsactl-hostaccess.csv. Returns @{ Cim; Cred; Error } (Cim $null when none worked).
$script:LiveFsCredFor = @{}
function Open-GmsaFileServerCim { param([string]$Server)
  $k = ((($Server -split '\.')[0])).ToUpperInvariant()
  $target = Resolve-GmsaTarget $Server
  if ($script:LiveFsCredFor.ContainsKey($k)) { $c0 = $script:LiveFsCredFor[$k]; $a = @{ ComputerName = $target; ErrorAction = 'Stop' }; if ($c0) { $a.Credential = $c0 }
    try { return @{ Cim = (New-CimSession @a); Cred = $c0; Error = '' } }
    catch { $m0 = $_.Exception.Message
            # the account remembered from an earlier run is refused now: the usual order (file-server account first)
            if (-not (Test-GmsaAccessDenied $m0)) { return @{ Cim = $null; Cred = $c0; Error = (Get-GmsaWinRmHint $m0) } }
            $script:LiveFsCredFor.Remove($k); Write-GmsaTrace "file server ${k}: $(Get-GmsaCredName $c0) (earlier run) refused now: $m0" } }
  $first = $script:LiveFsCred; $firstN = Get-GmsaCredName $first
  try { $a = @{ ComputerName = $target; ErrorAction = 'Stop' }; if ($first) { $a.Credential = $first }
        return @{ Cim = (New-CimSession @a); Cred = $first; Error = '' } }
  catch { $err = (($_.Exception.Message -split "`n")[0]).Trim() }
  if (-not (Test-GmsaAccessDenied $err)) { return @{ Cim = $null; Cred = $first; Error = (Get-GmsaWinRmHint $err) } }
  $seen = @($firstN.ToLowerInvariant()); $tried = @()
  foreach ($c in @($script:LiveHostCred, $script:LiveAdCred, $script:LiveCred, $null)) {
    $n = Get-GmsaCredName $c; if ($seen -contains $n.ToLowerInvariant()) { continue }; $seen += $n.ToLowerInvariant()
    try { $a = @{ ComputerName = $target; ErrorAction = 'Stop' }; if ($c) { $a.Credential = $c }
          $cs = New-CimSession @a
          $script:LiveFsCredFor[$k] = $c
          Write-GmsaWarn "file server ${k}: $firstN refused ($err): reading it as $n"
          Add-GmsaHostAccessRow @{ Server = $k; Account = $firstN; Refused = $err; UsedAccount = $n; Privileged = ''; Note = 'file server: read with another account of this run' }
          return @{ Cim = $cs; Cred = $c; Error = '' } }
    catch { $tried += "${n}: $((($_.Exception.Message -split "`n")[0]).Trim())" } }
  Add-GmsaHostAccessRow @{ Server = $k; Account = $firstN; Refused = $err; UsedAccount = ''; Privileged = ''; Note = "file server: no account of this run accepted: $($tried -join '; ')" }
  return @{ Cim = $null; Cred = $first; Error = "$(Get-GmsaWinRmHint $err) (other accounts: $($tried -join '; '))" }
}
# A path's NTFS permissions read on the file server itself over WinRM (Get-SmbShare gives the share's folder), for
# when SMB refuses Get-Acl to the account ("Access is denied" on every path of a file server).
# Returns @{ AclFrom (UNC); Exists; Ntfs } or throws.
function Read-GmsaRemoteAcl { param([string]$Server, $Cred, [object]$PathRec)
  $rel = ([string]$PathRec.Path).Substring(([string]$PathRec.ShareUnc).Length).TrimStart('\')
  $a = @{ ComputerName = (Resolve-GmsaTarget $Server); ErrorAction = 'Stop' }; if ($Cred) { $a.Credential = $Cred }
  $r = Invoke-Command @a -ArgumentList ([string]$PathRec.Share), $rel -ScriptBlock { param($share, $rel)
    $sh = Get-SmbShare -Name $share -ErrorAction Stop
    $p = if ($rel) { Join-Path $sh.Path $rel } else { $sh.Path }
    $probe = $p
    while ($probe -and -not (Test-Path -LiteralPath $probe)) { $parent = Split-Path $probe -Parent; if (-not $parent -or $parent -eq $probe -or $parent.Length -lt $sh.Path.TrimEnd('\').Length) { $probe = ''; break }; $probe = $parent }
    if (-not $probe) { throw "$p not found on the server" }
    $sub = $probe.Substring($sh.Path.TrimEnd('\').Length).TrimStart('\')
    [pscustomobject]@{ Sub = $sub; Exists = ($probe -eq $p); Ntfs = @((Get-Acl -LiteralPath $probe).Access | ForEach-Object {
        [pscustomobject]@{ Identity = [string]$_.IdentityReference; Rights = [string]$_.FileSystemRights; Type = [string]$_.AccessControlType; Inherited = [bool]$_.IsInherited } }) } }
  $from = if ($r.Sub) { "$([string]$PathRec.ShareUnc)\$($r.Sub)" } else { [string]$PathRec.ShareUnc }
  return @{ AclFrom = $from; Exists = [bool]$r.Exists; Ntfs = @($r.Ntfs | ForEach-Object { [pscustomobject]@{ Identity = [string]$_.Identity; Rights = [string]$_.Rights; Type = [string]$_.Type; Inherited = [bool]$_.Inherited } }) }
}
# Every remaining path of one file server read over WinRM in ONE call (one call per path takes about
# 4.5 s each after SMB refused). Returns path -> @{ AclFrom; Exists; Ntfs } or @{ Error } per path.
function Read-GmsaRemoteAcls { param([string]$Server, $Cred, [object[]]$PathRecs)
  $items = @($PathRecs | ForEach-Object { [pscustomobject]@{ Path = [string]$_.Path; Share = [string]$_.Share; Rel = ([string]$_.Path).Substring(([string]$_.ShareUnc).Length).TrimStart('\') } })
  $a = @{ ComputerName = (Resolve-GmsaTarget $Server); ErrorAction = 'Stop' }; if ($Cred) { $a.Credential = $Cred }
  $rows = @(Invoke-Command @a -ArgumentList (,$items) -ScriptBlock { param($items)
    foreach ($it in $items) {
      try { $sh = Get-SmbShare -Name $it.Share -ErrorAction Stop
            $p = if ($it.Rel) { Join-Path $sh.Path $it.Rel } else { $sh.Path }; $probe = $p
            while ($probe -and -not (Test-Path -LiteralPath $probe)) { $parent = Split-Path $probe -Parent; if (-not $parent -or $parent -eq $probe -or $parent.Length -lt $sh.Path.TrimEnd('\').Length) { $probe = ''; break }; $probe = $parent }
            if (-not $probe) { throw "$p not found on the server" }
            [pscustomobject]@{ Path = $it.Path; Sub = $probe.Substring($sh.Path.TrimEnd('\').Length).TrimStart('\'); Exists = ($probe -eq $p); Error = ''
              Ntfs = @((Get-Acl -LiteralPath $probe).Access | ForEach-Object { [pscustomobject]@{ Identity = [string]$_.IdentityReference; Rights = [string]$_.FileSystemRights; Type = [string]$_.AccessControlType; Inherited = [bool]$_.IsInherited } }) } }
      catch { [pscustomobject]@{ Path = $it.Path; Sub = ''; Exists = $false; Ntfs = @(); Error = (($_.Exception.Message -split "`n")[0]).Trim() } } } })
  $out = @{}
  foreach ($r in $rows) { $rec = @($PathRecs | Where-Object { [string]$_.Path -eq [string]$r.Path }) | Select-Object -First 1
    if ($r.Error) { $out[[string]$r.Path] = @{ Error = [string]$r.Error }; continue }
    $from = if ($r.Sub) { "$([string]$rec.ShareUnc)\$($r.Sub)" } else { [string]$rec.ShareUnc }
    $out[[string]$r.Path] = @{ AclFrom = $from; Exists = [bool]$r.Exists; Ntfs = @($r.Ntfs | ForEach-Object { [pscustomobject]@{ Identity = [string]$_.Identity; Rights = [string]$_.Rights; Type = [string]$_.Type; Inherited = [bool]$_.Inherited } }) } }
  return $out
}
function Get-GmsaLiveFileServerFacts {
  param([string]$Server, [object[]]$Paths)   # Paths: objects with Path, ShareUnc, Share
  $windows = $true; $cim = $null; $err = ''; $cimErr = ''
  $o = Open-GmsaFileServerCim $Server; $cim = $o.Cim; $fsCred = $o.Cred
  if (-not $cim) { $windows = $false; $cimErr = [string]$o.Error; $err = $cimErr }
  $out = @(); $pre = $null   # $pre: the remaining paths read over WinRM in one call, once SMB has refused one
  try {
    foreach ($p in @($Paths)) {
      $shareAces = @(); $ntfs = @(); $exists = $false; $aclFrom = ''
      if ($cim) {
        try { $shareAces = @(Get-SmbShareAccess -CimSession $cim -Name $p.Share -ErrorAction Stop | ForEach-Object {
                [pscustomobject]@{ Account = [string]$_.AccountName; Right = [string]$_.AccessRight; Type = [string]$_.AccessControlType } }) } catch {}
      }
      if ($pre -and $pre.ContainsKey([string]$p.Path)) {
        $x = $pre[[string]$p.Path]; $missing = $false; $pathErr = ''
        if ($x.ContainsKey('Error')) { if ($x.Error -match 'No MSFT_SMBShare|MSFT_SMBShare.*not found|share.*does not exist') { $missing = $true } else { $pathErr = "over WinRM as $(Get-GmsaCredName $fsCred): $($x.Error)" } }
        else { $aclFrom = $x.AclFrom; $exists = $x.Exists; $ntfs = @($x.Ntfs) }
        if ($pathErr -and -not $err) { $err = "$($p.Path): $pathErr" }
        $out += [pscustomobject]@{ Path = $p.Path; Share = $p.Share; ShareUnc = $p.ShareUnc; Exists = $exists; AclFrom = $aclFrom; ShareAces = $shareAces; NtfsAces = $ntfs; Error = $pathErr; ShareMissing = $missing }
        continue }
      $mapErr = ''; try { Use-GmsaShare $p.ShareUnc } catch { $mapErr = (($_.Exception.Message -split "`n")[0]).Trim() }
      # one path that cannot be read (for example "Access is denied" on an archive share root for the
      # file-server account) is recorded as not read with its reason, instead of stopping discover before the inventory
      $pathErr = ''
      try {
        $probe = $p.Path
        while ($probe -and -not (Test-Path -LiteralPath $probe -ErrorAction Stop)) { $parent = Split-Path $probe -Parent; if (-not $parent -or $parent -eq $probe -or $parent.Length -lt $p.ShareUnc.Length) { $probe = ''; break }; $probe = $parent }
        if ($probe) {
          $exists = ($probe -eq $p.Path); $aclFrom = $probe
          $ntfs = @((Get-Acl -LiteralPath $probe -ErrorAction Stop).Access | ForEach-Object {
                  [pscustomobject]@{ Identity = [string]$_.IdentityReference; Rights = [string]$_.FileSystemRights; Type = [string]$_.AccessControlType; Inherited = [bool]$_.IsInherited } })
        }
      } catch { $aclFrom = ''; $exists = $false; $ntfs = @()
                $pathErr = "$(($_.Exception.Message -split "`n")[0]) (as $(if ($script:LiveFsCred) { $script:LiveFsCred.UserName } else { 'the logged-on account' }))" }
      # SMB refused, but the server answers WinRM: read the permissions on the server itself
      if ($pathErr -and $cim) {
        try { $ra = Read-GmsaRemoteAcl $Server $fsCred $p; $aclFrom = $ra.AclFrom; $exists = $ra.Exists; $ntfs = @($ra.Ntfs)
              Write-GmsaTrace "file server ${Server}: $($p.Path) read over WinRM as $(Get-GmsaCredName $fsCred) (SMB: $pathErr)"; $pathErr = ''
              # SMB refused this account here: the paths still to read go over WinRM together, without trying SMB each
              $rest = @($Paths | Select-Object -Skip ([array]::IndexOf(@($Paths), $p) + 1))
              if ($rest -and -not $pre) { try { $pre = Read-GmsaRemoteAcls $Server $fsCred $rest; Write-GmsaTrace "file server ${Server}: $($rest.Count) more path(s) read over WinRM in one call" } catch { Write-GmsaTrace "file server ${Server}: batch read failed ($($_.Exception.Message)); one path at a time" } } }
        catch { $pathErr = "$pathErr; over WinRM as $(Get-GmsaCredName $fsCred): $((($_.Exception.Message -split "`n")[0]).Trim())" } }
      # nothing found over SMB and no error: Test-Path says only "not there". The server tells whether the share
      # exists at all (a recorder's archive path can name a share the file server does not have)
      $missing = $false
      if (-not $aclFrom -and -not $pathErr -and $cim) {
        try { $ra = Read-GmsaRemoteAcl $Server $fsCred $p; $aclFrom = $ra.AclFrom; $exists = $ra.Exists; $ntfs = @($ra.Ntfs) }
        catch { $m = (($_.Exception.Message -split "`n")[0]).Trim()
                if ($m -match 'No MSFT_SMBShare|MSFT_SMBShare.*not found|share.*does not exist') { $missing = $true; Write-GmsaTrace "file server ${Server}: share $($p.Share) does not exist ($m)" }
                else { $pathErr = "not found over SMB; over WinRM as $(Get-GmsaCredName $fsCred): $m" } } }
      if ($pathErr -and $mapErr -and $pathErr -notmatch [regex]::Escape($mapErr)) { $pathErr = "$pathErr (share connection: $mapErr)" }
      if ($pathErr -and -not $err) { $err = "$($p.Path): $pathErr" }
      $out += [pscustomobject]@{ Path = $p.Path; Share = $p.Share; ShareUnc = $p.ShareUnc; Exists = $exists; AclFrom = $aclFrom; ShareAces = $shareAces; NtfsAces = $ntfs; Error = $pathErr; ShareMissing = $missing }
    }
  } finally { if ($cim) { Remove-CimSession $cim } }
  [pscustomobject]@{ Host = $Server; Reachable = [bool](@($out | Where-Object { $_.AclFrom }).Count -gt 0 -or $cim); Windows = $windows; Error = $err; CimError = $cimErr; ReadAs = $(if ($cim) { Get-GmsaCredName $fsCred } else { '' }); Paths = @($out) }
}

function ConvertTo-GmsaIcaclsPerm { param([string]$Rights)
  $r = $Rights -split ',\s*'
  if ($r -contains 'FullControl') { return 'F' }
  if ($r -contains 'Modify') { return 'M' }
  $p = @(); if ($r -contains 'ReadAndExecute') { $p += 'RX' } elseif ($r -contains 'Read' -or $r -contains 'ReadData') { $p += 'R' }
  if ($r -contains 'Write' -or $r -contains 'WriteData') { $p += 'W' }
  if (-not $p) { $p = @('M') }
  return ($p -join ',')
}
# The gMSA's SID, read from the writable DC gmsactl works with. A just-created gMSA may not yet exist on
# the DC a file server or a recorder asks (a read-only DC in another site gets it only at the next
# inter-site replication), so grants use the SID and never ask another DC to look up the name.
function Get-GmsaLiveGmsaSid { param([string]$Gmsa)
  Import-Module ActiveDirectory -ErrorAction Stop
  $n = (($Gmsa -split '\\')[-1]).TrimEnd('$')
  $a = @{ ErrorAction = 'Stop' }; if ($script:LiveAdServer) { $a.Server = $script:LiveAdServer }; if ($script:LiveAdCred) { $a.Credential = $script:LiveAdCred }
  return [string](Get-ADServiceAccount -Identity $n @a).SID
}
# A share permission written by SID through the share's security descriptor (Win32_LogicalShareSecuritySetting),
# so the file server never has to turn DOMAIN\name$ into a SID. Grant-SmbShareAccess by name can fail with
# "No mapping between account names and security IDs" on a file server, and Grant-SmbShareAccess does not take a
# SID. Tested: this route works on a file server whose DC is read-only. Replaces any earlier entry of the SID.
$script:GmsaShareMask = @{ Full = [uint32]2032127; Change = [uint32]1245631; Read = [uint32]1179817 }
function Grant-GmsaShareBySid { param([Microsoft.Management.Infrastructure.CimSession]$Cim, [string]$Share, [string]$Sid, [string]$Right)
  if (-not $script:GmsaShareMask.ContainsKey($Right)) { throw "unknown share right '$Right'" }
  $s = Get-CimInstance -CimSession $Cim -ClassName Win32_LogicalShareSecuritySetting -Filter "Name='$($Share -replace "'", "''")'" -ErrorAction Stop
  if (-not $s) { throw "share $Share not found" }
  $g = Invoke-CimMethod -InputObject $s -MethodName GetSecurityDescriptor -ErrorAction Stop
  if ($g.ReturnValue -ne 0) { throw "GetSecurityDescriptor returned $($g.ReturnValue)" }
  $sd = $g.Descriptor
  $so = New-Object Security.Principal.SecurityIdentifier($Sid); $bytes = New-Object byte[] $so.BinaryLength; $so.GetBinaryForm($bytes, 0)
  $keep = @($sd.DACL | Where-Object { $_ -and -not ($_.Trustee.SIDString -eq $Sid) })
  $trustee = New-CimInstance -ClassName Win32_Trustee -ClientOnly -Property @{ SID = $bytes }
  $ace = New-CimInstance -ClassName Win32_ACE -ClientOnly -Property @{ AccessMask = $script:GmsaShareMask[$Right]; AceFlags = [uint32]0; AceType = [uint32]0; Trustee = $trustee }
  $sd.DACL = [ciminstance[]](@($keep) + @($ace))
  $r = Invoke-CimMethod -InputObject $s -MethodName SetSecurityDescriptor -Arguments @{ Descriptor = $sd } -ErrorAction Stop
  if ($r.ReturnValue -ne 0) { throw "SetSecurityDescriptor returned $($r.ReturnValue)" }
}
# The NTFS grant runs ON the file server, as a scheduled task (SYSTEM) that gmsactl writes and starts there over
# WinRM (file-server account), then checks for its result file. Windows copies the new inheritable entry onto
# every file below: on the server's own disk that is a local walk (in testing, 20,000 files: 3.3 s local vs 18.6 s
# over the network; more across sites). The task keeps running if the console disconnects, and a rerun finds
# it (same id = hash of path and SID): still running -> keep waiting; finished -> use its result.
# Throws [GmsaRemoteUnavailable] only when the server cannot be reached that way (the caller then falls back
# to the network path); an icacls failure is a normal error and is not retried over the network.
class GmsaRemoteUnavailable : System.Exception { GmsaRemoteUnavailable([string]$m) : base($m) {} }
# Start the icacls task on the file server (see above). Returns a handle for Get-GmsaNtfsTaskState.
function Start-GmsaNtfsTask {
  param([string]$Server, [string]$Share, [string]$ShareUnc, [string]$Path, [string]$Sid, [string]$Perm, [string]$Gmsa)
  try { $o = Open-GmsaFileServerCim $Server; if (-not $o.Cim) { throw $o.Error }; $cim = $o.Cim; $a = Get-GmsaCimArgs $Server -FileServer; try { $sh = Get-SmbShare -CimSession $cim -Name $Share -ErrorAction Stop } finally { Remove-CimSession $cim } }
  catch { throw [GmsaRemoteUnavailable]::new("share $Share on ${Server}: $($_.Exception.Message)") }
  $rel = $Path.Substring([math]::Min($Path.Length, $ShareUnc.TrimEnd('\').Length)).TrimStart('\')
  $local = if ($rel) { Join-Path $sh.Path $rel } else { $sh.Path }
  $sha = [Security.Cryptography.SHA256]::Create(); try { $id = (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("$local|$Sid|$Perm")) | Select-Object -First 6 | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
  $start = { param($local, $sid, $perm, $id)
    $dir = 'C:\Windows\Temp\gmsactl'; New-Item -ItemType Directory -Force $dir | Out-Null
    $res = "$dir\ntfs-$id.result.json"; $task = "gmsactl-ntfs-$id"
    if (Test-Path $res) { return 'finished-before' }
    $t = Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    if ($t -and $t.State -eq 'Running') { return 'already-running' }
    if (-not (Test-Path -LiteralPath $local)) { throw "local path $local not found on the file server" }
    $ps = "$dir\ntfs-$id.ps1"
    Set-Content -Path $ps -Encoding UTF8 -Value @"
`$t0 = Get-Date
`$o = & icacls.exe '$($local -replace "'", "''")' /grant '*${sid}:(OI)(CI)$perm' 2>&1
[pscustomobject]@{ Exit = `$LASTEXITCODE; Out = ((`$o | ForEach-Object { [string]`$_ }) -join ' '); Seconds = [int]((Get-Date) - `$t0).TotalSeconds } | ConvertTo-Json | Set-Content -Path '$res' -Encoding UTF8
"@
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$ps`""
    $set = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries
    Register-ScheduledTask -TaskName $task -Action $act -User 'SYSTEM' -RunLevel Highest -Settings $set -Force | Out-Null
    Start-ScheduledTask -TaskName $task
    return 'started' }
  try { $how = Invoke-Command @a -ScriptBlock $start -ArgumentList $local, $Sid, $Perm, $id }
  catch { if ($_.Exception.Message -match 'not found on the file server') { throw }; throw [GmsaRemoteUnavailable]::new("WinRM to ${Server}: $($_.Exception.Message)") }
  if ($how -eq 'already-running') { Write-GmsaInfo "  ${Server}: the grant for $Gmsa on $local is already running there (started by an earlier run); waiting for it" }
  elseif ($how -eq 'started') { Write-GmsaInfo "  ${Server}: started the NTFS grant for $Gmsa on $local there (task gmsactl-ntfs-$id; runs on even if this console disconnects)" }
  return [pscustomobject]@{ Server = $Server; Id = $id; Local = $local; Gmsa = $Gmsa; Misses = 0; Started = (Get-Date) }
}
# One look at a started task: running | done | failed (with Text).
function Get-GmsaNtfsTaskState { param([object]$Handle)
  $a = Get-GmsaCimArgs $Handle.Server -FileServer
  $poll = { param($id) $res = "C:\Windows\Temp\gmsactl\ntfs-$id.result.json"
    if (Test-Path $res) { return (Get-Content -Raw $res) }
    $t = Get-ScheduledTask -TaskName "gmsactl-ntfs-$id" -ErrorAction SilentlyContinue
    if (-not $t) { return 'NO-TASK' }; if ($t.State -ne 'Running') { $i = Get-ScheduledTaskInfo -TaskName "gmsactl-ntfs-$id"; return "STOPPED $($t.State) $($i.LastTaskResult)" }
    return '' }
  try { $r = [string](Invoke-Command @a -ScriptBlock $poll -ArgumentList $Handle.Id); $Handle.Misses = 0 }
  catch { $Handle.Misses++; if ($Handle.Misses -ge 8) { return [pscustomobject]@{ State = 'failed'; Text = "lost contact with $($Handle.Server) for 2 minutes; the grant continues there: run apply again to pick up its result" } }; return [pscustomobject]@{ State = 'running'; Text = '' } }
  if (-not $r) { return [pscustomobject]@{ State = 'running'; Text = '' } }
  if ($r -eq 'NO-TASK') { return [pscustomobject]@{ State = 'failed'; Text = "the grant task on $($Handle.Server) disappeared before writing a result" } }
  if ($r -like 'STOPPED*') {
    Start-Sleep -Seconds 5; $r = [string](Invoke-Command @a -ScriptBlock $poll -ArgumentList $Handle.Id)
    if (-not $r -or $r -like 'STOPPED*' -or $r -eq 'NO-TASK') { return [pscustomobject]@{ State = 'failed'; Text = "the grant task on $($Handle.Server) stopped without a result ($r)" } } }
  $res = $r | ConvertFrom-Json
  try { Invoke-Command @a -ArgumentList $Handle.Id -ScriptBlock { param($id) Unregister-ScheduledTask -TaskName "gmsactl-ntfs-$id" -Confirm:$false -ErrorAction SilentlyContinue; Remove-Item "C:\Windows\Temp\gmsactl\ntfs-$id.*" -Force -ErrorAction SilentlyContinue } | Out-Null } catch {}
  if ([int]$res.Exit -ne 0) { return [pscustomobject]@{ State = 'failed'; Text = "icacls failed on $($Handle.Server):$($Handle.Local) (exit $($res.Exit)): $($res.Out)" } }
  return [pscustomobject]@{ State = 'done'; Text = "on $($Handle.Server) ($($Handle.Local), $($res.Seconds) s)" }
}
# icacls over the share from this console (the fallback): .NET Process (Start-Process -PassThru with redirected
# output loses the exit code) with a progress line about once a minute.
function Invoke-GmsaNtfsOverNetwork { param([string]$Target, [string]$Sid, [string]$Perm, [string]$Gmsa)
  $psi = New-Object Diagnostics.ProcessStartInfo
  $psi.FileName = 'icacls.exe'; $psi.Arguments = "`"$Target`" /grant *${Sid}:(OI)(CI)$Perm"
  $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
  $p = [Diagnostics.Process]::Start($psi)
  $so = $p.StandardOutput.ReadToEndAsync(); $se = $p.StandardError.ReadToEndAsync()   # read while it runs: a full pipe would block icacls
  $hb = New-GmsaHeartbeat "NTFS permission for $Gmsa being copied onto every file below $Target (over the network)" 60
  while (-not $p.HasExited) { Start-Sleep -Seconds 5; Write-GmsaHeartbeat $hb }
  $p.WaitForExit()
  $o = ("$($so.Result) $($se.Result)" -replace '\s+', ' ').Trim()
  if ($p.ExitCode -ne 0) { throw "icacls failed on ${Target} (exit $($p.ExitCode)): $o" }
}
# Start one file-server grant: the share right (quick) now; the NTFS right started as a task on the file server.
# Returns a handle: State done (nothing left), running (poll with Get-GmsaLiveFsGrantState), network (the NTFS
# part must run over the network: Get-GmsaLiveFsGrantState does it, blocking).
function Start-GmsaLiveFsGrant {
  param([object]$Detail)
  $done = @()
  $sid = Get-GmsaLiveGmsaSid $Detail.Gmsa
  $fsHost = $Detail.ShareUnc -replace '^\\\\([^\\]+)\\.*$', '$1'
  if ($Detail.NeedShare -and $Detail.WindowsFileServer) {
    $o = Open-GmsaFileServerCim $fsHost; if (-not $o.Cim) { throw "file server ${fsHost}: $($o.Error)" }; $cim = $o.Cim
    try {
      try { Grant-GmsaShareBySid -Cim $cim -Share $Detail.Share -Sid $sid -Right $Detail.ShareRight; $done += "share $($Detail.ShareUnc) +$($Detail.ShareRight) (by SID $sid)" }
      catch { $bySid = $_.Exception.Message
              try { Grant-SmbShareAccess -CimSession $cim -Name $Detail.Share -AccountName $Detail.Gmsa -AccessRight $Detail.ShareRight -Force -ErrorAction Stop | Out-Null; $done += "share $($Detail.ShareUnc) +$($Detail.ShareRight) (by name; by SID failed: $bySid)" }
              catch { throw "share $($Detail.ShareUnc): by SID: $bySid; by name: $($_.Exception.Message)" } } }
    finally { Remove-CimSession $cim }
  }
  $h = [pscustomobject]@{ State = 'done'; Done = $done; Task = $null; Target = $Detail.Path; Sid = $sid; Perm = ''; Gmsa = $Detail.Gmsa }
  if ($Detail.NeedNtfs) {
    Use-GmsaShare $Detail.ShareUnc
    if (-not (Test-Path -LiteralPath $Detail.Path)) { New-Item -ItemType Directory -Path $Detail.Path -Force -ErrorAction Stop | Out-Null; $h.Done += "created $($Detail.Path)" }
    $h.Perm = ConvertTo-GmsaIcaclsPerm $Detail.NtfsRights
    $h.State = 'network'
    if ($Detail.WindowsFileServer) {
      try { $h.Task = Start-GmsaNtfsTask -Server $fsHost -Share $Detail.Share -ShareUnc $Detail.ShareUnc -Path $Detail.Path -Sid $sid -Perm $h.Perm -Gmsa $Detail.Gmsa; $h.State = 'running' }
      catch [GmsaRemoteUnavailable] { Write-GmsaWarn "  NTFS grant on $fsHost itself not possible ($($_.Exception.Message)); it runs over the network, which is slower for a large archive" }
    }
  }
  return $h
}
# One look at a started grant. Returns State done | running | failed, with Text (the summary when done).
function Get-GmsaLiveFsGrantState { param([object]$Handle)
  $base = @($Handle.Done)
  if ($Handle.State -eq 'done') { return [pscustomobject]@{ State = 'done'; Text = ($base -join '; ') } }
  if ($Handle.State -eq 'network') {
    try { Invoke-GmsaNtfsOverNetwork -Target $Handle.Target -Sid $Handle.Sid -Perm $Handle.Perm -Gmsa $Handle.Gmsa }
    catch { return [pscustomobject]@{ State = 'failed'; Text = $_.Exception.Message } }
    $Handle.State = 'done'; $Handle.Done = $base + "NTFS $($Handle.Target) +($($Handle.Perm)) over the network"
    return [pscustomobject]@{ State = 'done'; Text = ($Handle.Done -join '; ') }
  }
  $st = Get-GmsaNtfsTaskState $Handle.Task
  if ($st.State -eq 'done') { $Handle.State = 'done'; $Handle.Done = $base + "NTFS $($Handle.Target) +($($Handle.Perm)) $($st.Text)"; return [pscustomobject]@{ State = 'done'; Text = ($Handle.Done -join '; ') } }
  return $st
}
# One grant, start to finish (single-step use).
function Grant-GmsaLiveFileServer {
  param([object]$Detail)
  $h = Start-GmsaLiveFsGrant $Detail
  $hb = New-GmsaHeartbeat "file-server grant for $($Detail.Gmsa)" 60
  if ($h.State -eq 'running') { $hb = New-GmsaHeartbeat "NTFS permission for $($Detail.Gmsa) being copied onto every file below $($h.Task.Local) on $($h.Task.Server)" 60 }
  while ($true) {
    $st = Get-GmsaLiveFsGrantState $h
    if ($st.State -eq 'done') { return $st.Text }
    if ($st.State -eq 'failed') { throw $st.Text }
    Start-Sleep -Seconds 15; Write-GmsaHeartbeat $hb
  }
}

# --------------------------------------------------------------------------------------------------
# Milestone roles and AD facts for the audit
# --------------------------------------------------------------------------------------------------
function Get-GmsaLiveVmsRoleUsage {
  param([string[]]$Accounts)
  $rows = @()
  # Get-VmsRole with no Management Server login waits forever instead of failing.
  if (-not $script:LiveConnectedTo) { return @([pscustomobject]@{ Account = '*'; Kind = 'error'; Item = 'VMS roles'; Detail = 'not logged in to the Management Server' }) }
  try {
    foreach ($role in @(Get-VmsRole -ErrorAction Stop)) {
      foreach ($m in @(Get-VmsRoleMember -Role $role -ErrorAction SilentlyContinue)) {
        $n = Get-GmsaProp $m 'AccountName', 'Name'; $d = Get-GmsaProp $m 'Domain'; if (-not $n) { continue }
        foreach ($a in $Accounts) { if (($a -split '\\')[-1] -ieq $n -or $a -ieq "$d\$n") { $rows += [pscustomobject]@{ Account = $a; Kind = 'vms-role'; Item = (Get-GmsaProp $role 'Name'); Detail = '' } } }
      }
    }
  } catch { $rows += [pscustomobject]@{ Account = '*'; Kind = 'error'; Item = 'VMS roles'; Detail = $_.Exception.Message } }
  return $rows
}
function Get-GmsaLiveAdAccount {
  param([string]$Account)
  if (-not (Get-Module -ListAvailable ActiveDirectory)) { return $null }
  Import-Module ActiveDirectory -ErrorAction SilentlyContinue
  $sam = ($Account -split '\\')[-1] -replace '@.*$', ''
  $a = @{ Identity = $sam; Properties = 'Enabled','PasswordLastSet','PasswordNeverExpires','LastLogonDate','ServicePrincipalName','MemberOf','AdminCount','objectClass'; ErrorAction = 'Stop' }
  if ($script:LiveAdServer) { $a.Server = $script:LiveAdServer }; if ($script:LiveAdCred) { $a.Credential = $script:LiveAdCred }
  $oa = @{ ErrorAction = 'Stop' }; if ($script:LiveAdServer) { $oa.Server = $script:LiveAdServer }; if ($script:LiveAdCred) { $oa.Credential = $script:LiveAdCred }
  try { $u = Get-ADObject -Filter "sAMAccountName -eq '$sam'" -Properties objectClass @oa } catch { $u = $null }
  try {
    $x = Get-ADUser @a
    [pscustomobject]@{ Account = $Account; Class = 'user'; Enabled = $x.Enabled; PasswordLastSet = $x.PasswordLastSet; PasswordNeverExpires = $x.PasswordNeverExpires;
                       LastLogonDate = $x.LastLogonDate; Spns = @($x.ServicePrincipalName).Count; Groups = @($x.MemberOf | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }); AdminCount = $x.AdminCount }
  } catch { if ($u) { [pscustomobject]@{ Account = $Account; Class = [string]$u.objectClass } } else { $null } }
}

# retire: the account on every domain controller. lastLogon and badPasswordTime are per DC (not
# replicated), so each DC is asked; one that does not answer on ADWS (9389) in 3 s is reported, not waited for.
# retire: lastLogon / badPasswordTime of ALL the old accounts from each DC in one query (instead of one query
# per account per DC). Kept for the session; Get-GmsaLiveRetireAd uses it, a DC that failed here is skipped.
$script:GmsaRetireBatch = @{}
$script:GmsaRetireMain = @{}
function Read-GmsaLiveRetireBatch { param([string[]]$Accounts)
  Import-Module ActiveDirectory -ErrorAction Stop
  $w = @{ ErrorAction = 'Stop' }; if ($script:LiveAdServer) { $w.Server = $script:LiveAdServer }; if ($script:LiveAdCred) { $w.Credential = $script:LiveAdCred }
  if (-not (Get-Variable -Name GmsaRetireDcs -Scope Script -ErrorAction SilentlyContinue) -or -not $script:GmsaRetireDcs) { $script:GmsaRetireDcs = @(Get-ADDomainController -Filter * @w | Sort-Object HostName) }
  if (-not (Get-Variable -Name GmsaDeadDcs -Scope Script -ErrorAction SilentlyContinue)) { $script:GmsaDeadDcs = @{} }
  $sams = @($Accounts | ForEach-Object { (($_ -split '\\')[-1]) -replace '@.*$', '' } | Where-Object { $_ } | Sort-Object -Unique)
  if (-not $sams) { return }
  $filter = "(|$(@($sams | ForEach-Object { "(sAMAccountName=$(ConvertTo-GmsaLdapValue $_))" }) -join ''))"
  # the replicated attributes once, from the AD server (not once per account)
  try { foreach ($x in @(Get-ADUser -LDAPFilter $filter -Properties Enabled, Description, lastLogonTimestamp @w)) { $script:GmsaRetireMain[([string]$x.SamAccountName).ToLowerInvariant()] = $x } }
  catch { Write-GmsaTrace "retire: batch read of the accounts: $($_.Exception.Message)" }
  $dcs = @($script:GmsaRetireDcs | Where-Object { -not $script:GmsaDeadDcs.ContainsKey([string]$_.HostName) })
  $t0 = Get-Date
  Write-GmsaInfo "  reading lastLogon / badPasswordTime of $($sams.Count) account(s) on $($dcs.Count) DC(s) at once: one query per DC..."
  # every DC's ADWS port probed together, then the DCs that answered queried together (not one after another)
  $up = Test-GmsaTcpPorts @($dcs | ForEach-Object { [string]$_.HostName }) 9389 3000
  $live = @()
  foreach ($dc in $dcs) { $n = [string]$dc.HostName
    if ($up[$n]) { $live += $n } else { $script:GmsaDeadDcs[$n] = 'ADWS (TCP 9389) does not answer from this console' } }
  $q = { param($dc, $s)
    $a = @{ LDAPFilter = $s.Filter; Properties = 'lastLogon', 'badPasswordTime'; Server = $dc; ErrorAction = 'Stop' }; if ($s.Cred) { $a.Credential = $s.Cred }
    @(Get-ADUser @a | ForEach-Object { [pscustomobject]@{ Sam = [string]$_.SamAccountName; lastLogon = $_.lastLogon; badPasswordTime = $_.badPasswordTime } }) }
  $res = Invoke-GmsaLocalParallel -Items $live -Script $q -Shared @{ Filter = $filter; Cred = $script:LiveAdCred } -Throttle 16 -TimeoutSec 90 -Modules @('ActiveDirectory')
  foreach ($n in $live) { $r = $res[$n]
    if ($r -and $r.ContainsKey('Value')) { $m = @{}; foreach ($x in @($r.Value)) { if ($x) { $m[([string]$x.Sam).ToLowerInvariant()] = $x } }; $script:GmsaRetireBatch[$n] = $m }
    else { $script:GmsaDeadDcs[$n] = $(if ($r) { [string]$r.Error } else { 'no answer' }) } }
  $dead = @($dcs | Where-Object { $script:GmsaDeadDcs.ContainsKey([string]$_.HostName) } | ForEach-Object { [string]$_.HostName })
  foreach ($n in $dead) { Write-GmsaWarn "    ${n}: $($script:GmsaDeadDcs[$n]) -- not asked again this session" }
  Write-GmsaInfo ("  {0} of {1} DC(s) answered in {2:n0} s" -f ($dcs.Count - $dead.Count), $dcs.Count, ((Get-Date) - $t0).TotalSeconds)
}
function Get-GmsaLiveRetireAd {
  param([string]$Account)
  Import-Module ActiveDirectory -ErrorAction Stop
  $sam = ($Account -split '\\')[-1] -replace '@.*$', ''
  $w = @{ ErrorAction = 'Stop' }; if ($script:LiveAdServer) { $w.Server = $script:LiveAdServer }; if ($script:LiveAdCred) { $w.Credential = $script:LiveAdCred }
  $u = $script:GmsaRetireMain[$sam.ToLowerInvariant()]   # read with the batch
  if (-not $u) { try { $u = Get-ADUser -Identity $sam -Properties Enabled, Description, lastLogonTimestamp @w } catch { return [pscustomobject]@{ Found = $false } } }
  $ft = { param($v) if ($v -and [int64]$v -gt 0) { [datetime]::FromFileTimeUtc([int64]$v) } else { $null } }
  # the DC list once per session; a DC that did not answer once is not asked again this session (otherwise
  # the same DCs fail for every account, each after its own wait)
  if (-not (Get-Variable -Name GmsaRetireDcs -Scope Script -ErrorAction SilentlyContinue) -or -not $script:GmsaRetireDcs) { $script:GmsaRetireDcs = @(Get-ADDomainController -Filter * @w | Sort-Object HostName) }
  if (-not (Get-Variable -Name GmsaDeadDcs -Scope Script -ErrorAction SilentlyContinue)) { $script:GmsaDeadDcs = @{} }
  $dcs = @($script:GmsaRetireDcs)
  $skip = @($dcs | Where-Object { $script:GmsaDeadDcs.ContainsKey([string]$_.HostName) })
  $left = @($dcs | Where-Object { -not $script:GmsaDeadDcs.ContainsKey([string]$_.HostName) -and -not $script:GmsaRetireBatch.ContainsKey([string]$_.HostName) })
  if ($left) { Write-GmsaInfo "  reading lastLogon / badPasswordTime of $sam on $($left.Count) DC(s), one at a time$(if ($skip) { "; $($skip.Count) skipped (no answer earlier this session)" })..." }
  $i = 0
  $per = foreach ($dc in $dcs) {
    $n = [string]$dc.HostName; $i++
    if ($script:GmsaDeadDcs.ContainsKey($n)) { [pscustomobject]@{ Dc = $n; ReadOnly = [bool]$dc.IsReadOnly; LastLogon = $null; BadPasswordTime = $null; Error = "skipped: $($script:GmsaDeadDcs[$n]) (earlier this session)"; Skipped = $true }; continue }
    if ($script:GmsaRetireBatch.ContainsKey($n)) { $x = $script:GmsaRetireBatch[$n][$sam.ToLowerInvariant()]
      [pscustomobject]@{ Dc = $n; ReadOnly = [bool]$dc.IsReadOnly; LastLogon = $(if ($x) { & $ft $x.lastLogon }); BadPasswordTime = $(if ($x) { & $ft $x.badPasswordTime }); Error = ''; Skipped = $false }; continue }
    Write-Progress -Activity "retire: $sam" -Status "DC $i of $($dcs.Count): $n" -PercentComplete ([int](100 * ($i - 1) / [math]::Max(1, $dcs.Count)))
    $t0 = Get-Date
    if (-not (Test-GmsaTcpPort $n 9389 3000)) { $e = 'ADWS (TCP 9389) does not answer from this console'; $script:GmsaDeadDcs[$n] = $e
      Write-GmsaWarn "    $n ($i/$($dcs.Count)): $e -- not asked again this session"
      [pscustomobject]@{ Dc = $n; ReadOnly = [bool]$dc.IsReadOnly; LastLogon = $null; BadPasswordTime = $null; Error = $e; Skipped = $false }; continue }
    try { $a = @{ Identity = $sam; Properties = 'lastLogon', 'badPasswordTime'; Server = $n; ErrorAction = 'Stop' }; if ($script:LiveAdCred) { $a.Credential = $script:LiveAdCred }
          $x = Get-ADUser @a
          Write-GmsaTrace ("retire {0}: {1} answered in {2:n1} s" -f $sam, $n, ((Get-Date) - $t0).TotalSeconds)
          [pscustomobject]@{ Dc = $n; ReadOnly = [bool]$dc.IsReadOnly; LastLogon = (& $ft $x.lastLogon); BadPasswordTime = (& $ft $x.badPasswordTime); Error = ''; Skipped = $false } }
    catch { $e = (($_.Exception.Message -split "`n")[0])
            # a DC that cannot be reached (not an answer about this account) is not asked again
            if ($e -match '(?i)unable to contact|server is not operational|not available|timed? ?out|RPC server|cannot find.*server|no such host|actively refused') { $script:GmsaDeadDcs[$n] = $e; Write-GmsaWarn "    $n ($i/$($dcs.Count)): $e -- not asked again this session" }
            [pscustomobject]@{ Dc = $n; ReadOnly = [bool]$dc.IsReadOnly; LastLogon = $null; BadPasswordTime = $null; Error = $e; Skipped = $false } }
  }
  Write-Progress -Activity "retire: $sam" -Completed
  return [pscustomobject]@{ Found = $true; Sam = $sam; Enabled = [bool]$u.Enabled; Description = [string]$u.Description; LastLogonTimestamp = (& $ft $u.lastLogonTimestamp); Dcs = @($per) }
}
# retire: logon events for the account since a time, from the Security log of the given DCs (remote event
# log: RPC to the DC; the account needs Event Log Readers there, Domain Admins have it).
function Get-GmsaLiveRetireEvents {
  param([string]$Sam, [datetime]$Since, [string[]]$Dcs)
  $iso = $Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.000Z')
  $xp = "*[System[(EventID=4624 or EventID=4625 or EventID=4768 or EventID=4771 or EventID=4776) and TimeCreated[@SystemTime>='$iso']]] and *[EventData[Data[@Name='TargetUserName']='$Sam']]"
  # on the DC: the matching events reduced to plain fields (no event objects cross the wire)
  $read = { param($xp)
    $o = @()
    try { $ev = @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 500 -ErrorAction Stop) } catch { if ($_.Exception.Message -match 'No events were found') { return @() }; throw }
    foreach ($e in $ev) { $d = @{}; foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[[string]$n.Name] = [string]$n.'#text' }
      $o += [pscustomobject]@{ Time = $e.TimeCreated.ToUniversalTime(); EventId = $e.Id; Ip = [string]$d['IpAddress']; Workstation = $(if ($d['WorkstationName']) { $d['WorkstationName'] } else { [string]$d['Workstation'] }); LogonType = [string]$d['LogonType'] } }
    return $o }
  $out = @()
  if (-not (Get-Variable -Name GmsaDeadEventDcs -Scope Script -ErrorAction SilentlyContinue)) { $script:GmsaDeadEventDcs = @{} }
  Write-GmsaInfo "  reading the logon events of $Sam since $(Format-GmsaUtc $Since) UTC from the Security log of $(@($Dcs).Count) DC(s)..."
  foreach ($dc in @($Dcs)) {
    if ($script:GmsaDeadEventDcs.ContainsKey($dc)) { $out += [pscustomobject]@{ Dc = $dc; Error = "skipped: $($script:GmsaDeadEventDcs[$dc]) (earlier this session)" }; continue }
    Write-Progress -Activity "retire: $Sam logon events" -Status $dc
    # WinRM to the DC first (often the only path open to a DC under the STIG), then the remote event log (RPC)
    $rows = $null; $errs = @()
    try { $a = @{ ComputerName = $dc; ScriptBlock = $read; ArgumentList = @($xp); ErrorAction = 'Stop' }; if ($script:LiveAdCred) { $a.Credential = $script:LiveAdCred }
          $rows = @(Invoke-Command @a | Select-Object Time, EventId, Ip, Workstation, LogonType) }
    catch { $errs += "WinRM: $(($_.Exception.Message -split "`n")[0])" }
    if ($null -eq $rows) {
      try { $a = @{ ComputerName = $dc; LogName = 'Security'; FilterXPath = $xp; MaxEvents = 500; ErrorAction = 'Stop' }; if ($script:LiveAdCred) { $a.Credential = $script:LiveAdCred }
            $rows = @(); foreach ($e in @(Get-WinEvent @a)) { $d = @{}; foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[[string]$n.Name] = [string]$n.'#text' }
              $rows += [pscustomobject]@{ Time = $e.TimeCreated.ToUniversalTime(); EventId = $e.Id; Ip = [string]$d['IpAddress']; Workstation = $(if ($d['WorkstationName']) { $d['WorkstationName'] } else { [string]$d['Workstation'] }); LogonType = [string]$d['LogonType'] } } }
      catch { $m = ($_.Exception.Message -split "`n")[0]; if ($m -match 'No events were found') { $rows = @() } else { $errs += "event log (RPC): $m" } }
    }
    if ($null -eq $rows) { $e = "$($errs -join '; ') -- reading a DC's Security log needs WinRM or RPC to it, and Event Log Readers (or Domain Admins) there"; $script:GmsaDeadEventDcs[$dc] = $e; $out += [pscustomobject]@{ Dc = $dc; Error = $e }; continue }
    foreach ($r in $rows) { $out += [pscustomobject]@{ Dc = $dc; Time = $r.Time; EventId = $r.EventId; Ip = $r.Ip; Workstation = $r.Workstation; LogonType = $r.LogonType; Error = '' } }
  }
  Write-Progress -Activity "retire: $Sam logon events" -Completed
  return $out
}
# retire: the logon events of ALL the accounts used since their last change, one read per DC, the DCs read together
# (rather than each account reading every DC's Security log on its own, one DC after another). Counted on the DC:
# one row per account, source and event id comes back, not every event. $Requests: @{ Sam; Since; Dcs }.
$script:GmsaRetireEventsScript = {
  param([object[]]$Want, [int]$Max, [string]$Computer = '', [pscredential]$Cred = $null)   # Computer: the remote event log (RPC) instead of this host's
  $rem = @{}; if ($Computer) { $rem.ComputerName = $Computer; if ($Cred) { $rem.Credential = $Cred } }
  $since = @{}; foreach ($w in $Want) { $since[([string]$w.Sam).ToLowerInvariant()] = ([datetime]$w.Since).ToUniversalTime() }
  $ev = @(); $capped = $false
  for ($i = 0; $i -lt @($Want).Count; $i += 15) {   # the event log refuses a query with too many terms: 15 accounts per query
    $part = @($Want)[$i..([math]::Min($i + 14, @($Want).Count - 1))]
    $iso = (@($part | ForEach-Object { [datetime]$_.Since }) | Sort-Object | Select-Object -First 1).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.000Z')
    $names = @($part | ForEach-Object { "Data[@Name='TargetUserName']='$($_.Sam)'" }) -join ' or '
    $xp = "*[System[(EventID=4624 or EventID=4625 or EventID=4768 or EventID=4771 or EventID=4776) and TimeCreated[@SystemTime>='$iso']]] and *[EventData[$names]]"
    try { $got = @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents $Max -ErrorAction Stop @rem); if ($got.Count -ge $Max) { $capped = $true }; $ev += $got }
    catch { if ($_.Exception.Message -notmatch 'No events were found') { throw } } }
  $g = @{}
  foreach ($e in $ev) { $d = @{}; foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[[string]$n.Name] = [string]$n.'#text' }
    $sam = ([string]$d['TargetUserName']).ToLowerInvariant(); $t = $e.TimeCreated.ToUniversalTime()
    if (-not $since.ContainsKey($sam) -or $t -le $since[$sam]) { continue }
    $ws = if ($d['WorkstationName']) { [string]$d['WorkstationName'] } else { [string]$d['Workstation'] }
    $k = "$sam|$($d['IpAddress'])|$ws|$($e.Id)"
    if (-not $g.ContainsKey($k)) { $g[$k] = [pscustomobject]@{ Sam = $sam; Time = $t; EventId = $e.Id; Ip = [string]$d['IpAddress']; Workstation = $ws; LogonType = [string]$d['LogonType']; Count = 0 } }
    $g[$k].Count++; if ($t -gt $g[$k].Time) { $g[$k].Time = $t } }
  [pscustomobject]@{ Capped = $capped; Rows = @($g.Values) }
}
function Get-GmsaLiveRetireEventsMany {
  param([object[]]$Requests, [int]$Max = 20000, [int]$TimeoutSec = 180)
  if (-not (Get-Variable -Name GmsaDeadEventDcs -Scope Script -ErrorAction SilentlyContinue)) { $script:GmsaDeadEventDcs = @{} }
  $byDc = @{}
  foreach ($r in @($Requests)) { foreach ($dc in @($r.Dcs)) { if (-not $byDc.ContainsKey($dc)) { $byDc[$dc] = @() }; $byDc[$dc] += [pscustomobject]@{ Sam = [string]$r.Sam; Since = ([datetime]$r.Since).ToUniversalTime() } } }
  $out = @(); if (-not $byDc.Count) { return $out }
  Write-GmsaInfo "  reading the logon events of $(@($Requests).Count) account(s) from the Security log of $($byDc.Count) DC(s) at once..."
  $t0 = Get-Date; $jobs = @{}; $failed = @{}
  foreach ($dc in @($byDc.Keys)) {
    if ($script:GmsaDeadEventDcs.ContainsKey($dc)) { $out += [pscustomobject]@{ Dc = $dc; Sam = '*'; Error = "skipped: $($script:GmsaDeadEventDcs[$dc]) (earlier this session)" }; continue }
    # WinRM to the DC first (often the only path open to a DC under the STIG), then the remote event log (RPC)
    try { $a = @{ ComputerName = $dc; ScriptBlock = $script:GmsaRetireEventsScript; ArgumentList = @(@($byDc[$dc]), $Max); AsJob = $true; ErrorAction = 'Stop' }; if ($script:LiveAdCred) { $a.Credential = $script:LiveAdCred }
          $jobs[$dc] = Invoke-Command @a } catch { $failed[$dc] = "WinRM: $(($_.Exception.Message -split "`n")[0])" } }
  $deadline = (Get-Date).AddSeconds($TimeoutSec)
  while (@($jobs.Values | Where-Object { $_.State -notin 'Completed', 'Failed', 'Stopped' }).Count -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 300 }
  foreach ($dc in @($jobs.Keys)) { $j = $jobs[$dc]
    try { if ($j.State -eq 'Completed') { $v = @(Receive-Job $j -ErrorAction Stop)[0]
            foreach ($x in @($v.Rows)) { $out += [pscustomobject]@{ Dc = $dc; Sam = [string]$x.Sam; Time = $x.Time; EventId = $x.EventId; Ip = $x.Ip; Workstation = $x.Workstation; LogonType = $x.LogonType; Count = [int]$x.Count; Capped = [bool]$v.Capped; Error = '' } } }
          elseif ($j.State -eq 'Failed') { $failed[$dc] = "WinRM: $((([string]$j.ChildJobs[0].JobStateInfo.Reason.Message) -split "`n")[0])" }
          else { Stop-Job $j -ErrorAction SilentlyContinue; $failed[$dc] = "WinRM: no answer in $TimeoutSec s" } }
    catch { $failed[$dc] = "WinRM: $(($_.Exception.Message -split "`n")[0])" }
    Remove-Job $j -Force -ErrorAction SilentlyContinue }
  foreach ($dc in @($failed.Keys)) {   # the remote event log (RPC), for the DCs WinRM did not reach
    try { $v = & $script:GmsaRetireEventsScript @($byDc[$dc]) $Max $dc $script:LiveAdCred
          foreach ($x in @($v.Rows)) { $out += [pscustomobject]@{ Dc = $dc; Sam = [string]$x.Sam; Time = $x.Time; EventId = $x.EventId; Ip = $x.Ip; Workstation = $x.Workstation; LogonType = $x.LogonType; Count = [int]$x.Count; Capped = [bool]$v.Capped; Error = '' } } }
    catch { $e = "$($failed[$dc]); event log (RPC): $(($_.Exception.Message -split "`n")[0]) -- reading a DC's Security log needs WinRM or RPC to it, and Event Log Readers (or Domain Admins) there"
            $script:GmsaDeadEventDcs[$dc] = $e; $out += [pscustomobject]@{ Dc = $dc; Sam = '*'; Error = $e } } }
  Write-GmsaInfo ("  {0} of {1} DC Security log(s) read in {2:n0} s" -f ($byDc.Count - @($out | Where-Object { $_.Error } | ForEach-Object { $_.Dc } | Sort-Object -Unique).Count), $byDc.Count, ((Get-Date) - $t0).TotalSeconds)
  return $out
}
# ntlm (lib/Ntlm.ps1): the Management Server's logon counts, the collector task, the names the recorders use for the
# Management Server, and a Kerberos ticket test from a Milestone server.
function Get-GmsaLiveAuthFacts { param([string]$Computer, [datetime]$Since, [datetime]$Until, [string]$IdpDir, [string]$Pattern)
  # a busy server's Security log takes time to read: 15 minutes before the call is given up
  $f = Invoke-GmsaRemote $Computer $script:GmsaAuthFactsScript @($Since, $Until, $IdpDir, $Pattern, 200000) -TimeoutSec 900
  return @($f)[0]
}
function Get-GmsaLiveAuthCollected { param([string]$Computer, [datetime]$Since)
  $r = Invoke-GmsaRemote $Computer { param($dir, $since)
    $o = [ordered]@{ Installed = [bool](Get-ScheduledTask -TaskPath '\gmsactl\' -TaskName 'gmsactl auth audit' -ErrorAction SilentlyContinue); Lines = @() }
    if (Test-Path -LiteralPath $dir) {
      $d0 = ([datetime]$since).ToUniversalTime().Date
      foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter '*.jsonl' | Where-Object { $_.BaseName -match '^\d{8}$' -and [datetime]::ParseExact($_.BaseName, 'yyyyMMdd', $null) -ge $d0.AddDays(-1) } | Sort-Object Name)) {
        $o.Lines += @(Get-Content -LiteralPath $f.FullName -Encoding UTF8 | Where-Object { $_ }) } }
    [pscustomobject]$o } @($script:GmsaAuthCollectorDir, $Since) -TimeoutSec 300
  $r = @($r)[0]
  $facts = @(foreach ($l in @($r.Lines)) { try { $x = $l | ConvertFrom-Json; if ((ConvertTo-GmsaAuthUtc $x.UntilUtc) -gt $Since) { $x } } catch {} })
  $last = @($facts | ForEach-Object { ConvertTo-GmsaAuthUtc $_.UntilUtc } | Sort-Object) | Select-Object -Last 1
  return [pscustomobject]@{ Installed = [bool]$r.Installed; Facts = $facts; LastUtc = $last }
}
function Set-GmsaLiveAuthCollector { param([string]$Computer, [string]$Action, [string]$Content)
  return [string](@(Invoke-GmsaRemote $Computer { param($dir, $action, $content)
    $root = Split-Path -Parent $dir
    if ($action -eq 'Remove') {
      Unregister-ScheduledTask -TaskPath '\gmsactl\' -TaskName 'gmsactl auth audit' -Confirm:$false -ErrorAction SilentlyContinue
      if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
      if ((Test-Path -LiteralPath $root) -and -not @(Get-ChildItem -LiteralPath $root -Force).Count) { Remove-Item -LiteralPath $root -Force }
      return "removed: task \gmsactl\gmsactl auth audit and $dir" }
    # SYSTEM runs the script found here: the folder and its parent are owned by Administrators and only SYSTEM and
    # Administrators have any right on them (a user who could change the file would run code as SYSTEM)
    foreach ($d in $root, $dir) {
      if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
      $acl = New-Object Security.AccessControl.DirectorySecurity
      $acl.SetAccessRuleProtection($true, $false)
      foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))) }
      $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
      Set-Acl -LiteralPath $d -AclObject $acl }
    $file = Join-Path $dir 'Collect-AuthAudit.ps1'
    Set-Content -LiteralPath $file -Value $content -Encoding UTF8
    # run as a command, not as a script file: a policy that only lets signed script files run does not stop it
    $cmd = "& ([scriptblock]::Create([IO.File]::ReadAllText('$file')))"
    $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -Command `"$cmd`""
    $t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Hours 1)
    $p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -StartWhenAvailable -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskPath '\gmsactl\' -TaskName 'gmsactl auth audit' -Action $a -Trigger $t -Principal $p -Settings $s -Description 'gmsactl: hourly counts of Kerberos / NTLM network logons for the ntlm audit (read-only)' -Force | Out-Null
    Start-ScheduledTask -TaskPath '\gmsactl\' -TaskName 'gmsactl auth audit'
    "installed: $file and the hourly SYSTEM task \gmsactl\gmsactl auth audit (first run now)" } @($script:GmsaAuthCollectorDir, $Action, $Content))[-1])
}
# the names a recorder or failover server uses for the Management Server (RecorderConfig.xml); host names only
$script:GmsaClientConfigScript = {
  $o = @()
  foreach ($f in 'C:\ProgramData\Milestone\XProtect Recording Server\RecorderConfig.xml') {
    if (-not (Test-Path -LiteralPath $f)) { continue }
    try { [xml]$x = Get-Content -LiteralPath $f -Raw
          foreach ($n in @($x.SelectNodes('//server/address')) + @($x.SelectNodes('//server/authorizationserveraddress'))) {
            $v = ([string]$n.InnerText).Trim(); if ($v -match '^[a-z]+://([^:/]+)') { $v = $Matches[1] } elseif ($v -match '^([^:/]+)') { $v = $Matches[1] }
            if ($v) { $o += $v } } } catch {} }
  @($o | Sort-Object -Unique)
}
function Get-GmsaLiveClientConfig { param([string]$Computer) @(Invoke-GmsaRemoteCached 'ClientConfig' $Computer $script:GmsaClientConfigScript) }
# IIS Windows authentication of the Milestone applications (the same read as the ntlm facts, alone): which account
# opens HTTP tickets (discover, for the plan's HTTP SPNs of other names)
$script:GmsaIisAuthScript = {
  $o = @()
  try { Import-Module WebAdministration -ErrorAction Stop
    foreach ($a in @(Get-WebApplication -ErrorAction Stop | Where-Object { $_.path -in '/IDP', '/API', '/ManagementServer' })) {
      $site = if ([string]$a.ItemXPath -match "@name='([^']+)'") { $Matches[1] } else { 'Default Web Site' }
      $w = Get-WebConfiguration -Filter system.webServer/security/authentication/windowsAuthentication -PSPath 'IIS:\' -Location "$site$($a.path)" -ErrorAction Stop
      $pool = Get-Item "IIS:\AppPools\$($a.applicationPool)" -ErrorAction Stop
      $o += [pscustomobject]@{ App = [string]$a.path; Site = $site; Enabled = [bool]$w.enabled; Kernel = [bool]$w.useKernelMode; AppPoolCreds = [bool]$w.useAppPoolCredentials
                               Providers = (@($w.providers.Collection | ForEach-Object { [string]$_.value }) -join ','); Pool = [string]$a.applicationPool
                               PoolIdentity = [string]$pool.processModel.identityType; PoolUser = [string]$pool.processModel.userName } } } catch {}
  $o
}
function Get-GmsaLiveIisAuth { param([string]$Computer) @(Invoke-GmsaRemote $Computer $script:GmsaIisAuthScript) }
# The A and CNAME records of an AD-integrated DNS zone, read over LDAP with the AD account (dnsNode objects are
# readable by authenticated users by default). Each partition that holds the zone is read; a missing one is skipped.
# Returns @{ Name (FQDN); Type; Data } (lib/Aliases.ps1 ConvertFrom-GmsaDnsRecord).
function Get-GmsaLiveDnsRecords { param([string]$Zone)
  Import-Module ActiveDirectory -ErrorAction Stop
  $a = Get-GmsaLiveAdArgs
  $d = Get-ADDomain @a
  $fdn = 'DC=' + (([string]$d.Forest -split '\.') -join ',DC=')
  $z = ConvertTo-GmsaLdapValue $Zone
  $bases = @("DC=$z,CN=MicrosoftDNS,DC=DomainDnsZones,$($d.DistinguishedName)", "DC=$z,CN=MicrosoftDNS,DC=ForestDnsZones,$fdn", "DC=$z,CN=MicrosoftDNS,CN=System,$($d.DistinguishedName)")
  $out = @(); $found = 0; $errs = @()
  foreach ($b in $bases) {
    try { $nodes = @(Get-ADObject -SearchBase $b -SearchScope OneLevel -LDAPFilter '(objectClass=dnsNode)' -Properties name, dnsRecord, dNSTombstoned @a) } catch { $errs += ($_.Exception.Message -split "`n")[0]; continue }
    $found++
    foreach ($n in $nodes) { if ($n.dNSTombstoned) { continue }
      $nm = [string]$n.Name; $fq = if ($nm -eq '@') { $Zone.ToLower() } else { "$nm.$Zone".ToLower() }
      foreach ($v in @($n.dnsRecord)) { $r = ConvertFrom-GmsaDnsRecord ([byte[]]$v); if ($r) { $out += [pscustomobject]@{ Name = $fq; Type = $r.Type; Data = $r.Data } } } } }
  if (-not $found) { throw "zone $Zone not found in AD ($($errs | Select-Object -First 1))" }
  return $out
}
# a ticket for each HTTP/<name> as the computer (SYSTEM's logon session), its DC, TCP 88 to it, its clock against it
$script:GmsaKrbClientScript = {
  param([string[]]$Names, [string]$Domain)
  $o = [ordered]@{ Host = $env:COMPUTERNAME; Dc = ''; DcError = ''; Port88 = $null; OffsetSec = $null; Resolve = @(); Tests = @() }
  $nl = @(& nltest.exe "/dsgetdc:$Domain" 2>&1 | ForEach-Object { [string]$_ })
  if (($nl -join "`n") -match 'DC: \\\\(\S+)') { $o.Dc = $Matches[1] } else { $o.DcError = (@($nl | Where-Object { $_ -match '\S' } | Select-Object -First 2) -join ' ') }
  if ($o.Dc) {
    $c = New-Object Net.Sockets.TcpClient
    try { $ar = $c.BeginConnect($o.Dc, 88, $null, $null); $o.Port88 = [bool]($ar.AsyncWaitHandle.WaitOne(3000) -and $c.Connected) } catch { $o.Port88 = $false } finally { $c.Close() }
    $w = (@(& w32tm.exe /stripchart "/computer:$($o.Dc)" /samples:1 /dataonly 2>&1) -join "`n")
    if ($w -match ',\s*([+-]?\d+(\.\d+)?)s') { $o.OffsetSec = [double]$Matches[1] } }
  foreach ($n in @($Names)) {
    $ips = @(); try { $ips = @([Net.Dns]::GetHostAddresses($n) | ForEach-Object { $_.IPAddressToString }) } catch {}
    $o.Resolve += [pscustomobject]@{ Name = $n; Addresses = ($ips -join ',') }
    $spn = "HTTP/$n"
    $r = (@(& klist.exe -li 0x3e7 get $spn 2>&1 | ForEach-Object { [string]$_ }) -join "`n")
    $ok = $r -match 'has been retrieved successfully'
    $enc = if ($r -match 'KerbTicket Encryption Type:\s*(\S+)') { $Matches[1] } else { '' }
    $err = @($r -split "`n" | Where-Object { $_ -match '(?i)fail|error' } | Select-Object -First 2)   # e.g. 'klist failed with 0xc000018b/-1073741429: <text>'
    $code = if ($ok) { '' } elseif (($err -join ' ') -match '(0x[0-9a-fA-F]{8})') { $Matches[1] } elseif ($r -match '(0xc[0-9a-fA-F]{7})') { $Matches[1] } else { '' }
    $txt = if ($ok) { '' } else { (($err -join ' ') -replace '^.*?0x[0-9a-fA-F]{8}(/-?\d+)?:?\s*', '').Trim() }
    if ($txt.Length -gt 300) { $txt = $txt.Substring(0, 300) }
    $o.Tests += [pscustomobject]@{ Spn = $spn; Ok = [bool]$ok; Enc = $enc; Code = $code; Text = $txt } }
  [pscustomobject]$o
}
function Test-GmsaLiveKrbClient { param([string]$Computer, [string[]]$Names, [string]$Domain)
  return @(Invoke-GmsaRemote $Computer $script:GmsaKrbClientScript @(@($Names), $Domain) -TimeoutSec 180)[0]
}
# Roll Milestone services back to their old accounts on one host (lib/Rollback.ps1): accounts over WinRM (the
# passwords go only into that session), then /register and the start in the server admin's scheduled task.
$script:GmsaRollbackTask = @'
param([string]$Services)
function Log($m) { Write-Host ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $m) }
$names = @($Services -split ';' | Where-Object { $_ })
$sc = 'C:\Program Files\Milestone\Server Configurator\ServerConfigurator.exe'
if (Test-Path $sc) { $p = Start-Process -FilePath $sc -ArgumentList '/register', '/quiet' -PassThru -NoNewWindow; $null = $p.Handle; if (-not $p.WaitForExit(150000)) { $p.Kill(); Log 'RESULT /register timed out' } else { Log "RESULT /register exit $($p.ExitCode)" } }
else { Log 'RESULT ServerConfigurator not found: /register skipped' }
foreach ($n in $names) { $s = Get-CimInstance Win32_Service -Filter "DisplayName='$n'"; if ($s -and $s.StartMode -eq 'Auto') { try { Start-Service -Name $s.Name -ErrorAction Stop } catch { Log "RESULT ${n}: start: $($_.Exception.Message)" } } }
$sec = @{ 'Milestone XProtect Recording Server' = 'C:\ProgramData\Milestone\XProtect Recording Server\Secure\idp.sec'; 'Milestone XProtect Data Collector Server' = 'C:\ProgramData\Milestone\XProtect Data Collector Server\idp.sec' }
$deadline = (Get-Date).AddSeconds(120)
do { Start-Sleep 5; $miss = @($names | Where-Object { $sec.ContainsKey($_) -and (Get-Service -DisplayName $_).Status -eq 'Running' -and -not (Test-Path $sec[$_]) }) } while ($miss -and (Get-Date) -lt $deadline)
Start-Sleep 45
foreach ($n in $names) { $s = Get-CimInstance Win32_Service -Filter "DisplayName='$n'"; Log "RESULT ${n}: $($s.State) as $($s.StartName)$(if ($sec.ContainsKey($n)) { "; secret $(if (Test-Path $sec[$n]) { 'written' } else { 'missing' })" })" }
$rl = 'C:\ProgramData\Milestone\XProtect Recording Server\Logs\RecorderEngine.log'
if (Test-Path $rl) { $l = @(Get-Content $rl -Tail 200 | Where-Object { $_ -match "Recording server '.*' started|registration to the management server is broken|secret was not found" } | Select-Object -Last 1); if ($l) { Log "RESULT recorder log: $($l[0])" } }
Log 'DONE'
'@
function Invoke-GmsaLiveRollback {
  param([string]$Computer, [object[]]$Spec)
  $out = @(Invoke-GmsaRemote $Computer { param($spec)
    $o = @()
    $secrets = 'C:\ProgramData\Milestone\XProtect Recording Server\Secure\idp.sec', 'C:\ProgramData\Milestone\XProtect Data Collector Server\idp.sec'
    $svc = @(foreach ($i in $spec) { Get-CimInstance Win32_Service -Filter "DisplayName='$($i.Service)'" })
    foreach ($s in $svc) { Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue }
    Start-Sleep 3
    foreach ($s in $svc) { $x = Get-CimInstance Win32_Service -Filter "Name='$($s.Name)'"; if ($x.State -ne 'Stopped' -and $x.ProcessId) { Stop-Process -Id $x.ProcessId -Force -ErrorAction SilentlyContinue } }
    foreach ($i in $spec) { $s = Get-CimInstance Win32_Service -Filter "DisplayName='$($i.Service)'"
      $r = Invoke-CimMethod -InputObject $s -MethodName Change -Arguments @{ StartName = $i.Account; StartPassword = $i.Password }
      if ($r.ReturnValue -ne 0) { throw "$($i.Service): changing the account to $($i.Account) returned $($r.ReturnValue)" }
      $o += "$($i.Service): account -> $($i.Account)" }
    $t = Get-Date -Format 'yyyyMMdd-HHmmss'
    foreach ($f in $secrets) { if (Test-Path $f) { Move-Item $f "$f.gmsa-failed-$t" -Force; $o += "set aside $f (as .gmsa-failed-$t)" } }
    $o } @(,$Spec))
  $names = (@($Spec | ForEach-Object { $_.Service }) -join ';') -replace "'", "''"
  $out += @(Invoke-GmsaLiveTask -Computer $Computer -Content $script:GmsaRollbackTask -Name 'rollback' -Arguments "-Services '$names'" -What 'rollback (register + start)' -Pattern 'RESULT' -TimeoutMin 8 | ForEach-Object { ($_ -replace '^\[[0-9:]+\]\s*RESULT\s*', '').Trim() })
  return $out
}

function Disable-GmsaLiveOldAccount {
  param([string]$Sam, [string]$Note)
  Import-Module ActiveDirectory -ErrorAction Stop
  $w = @{ ErrorAction = 'Stop' }; if ($script:LiveAdServer) { $w.Server = $script:LiveAdServer }; if ($script:LiveAdCred) { $w.Credential = $script:LiveAdCred }
  $u = Get-ADUser -Identity $Sam -Properties Description @w
  Disable-ADAccount -Identity $u @w
  $msg = "disabled $Sam"
  try { $d = if ($u.Description) { "$Note | was: $($u.Description)" } else { $Note }; if ($d.Length -gt 1024) { $d = $d.Substring(0, 1024) }
        Set-ADUser -Identity $u -Description $d @w; $msg += '; note added to its description' }
  catch { $msg += "; description not changed ($($_.Exception.Message))" }
  return $msg
}

# --------------------------------------------------------------------------------------------------
# AD: per-host retrieval group + gMSA
# --------------------------------------------------------------------------------------------------
# KDS root keys grant read only to SYSTEM, Domain Admins and Enterprise Admins. A filter on objectClass
# cannot be evaluated for any other account, so the key is silently left out and the forest looks empty.
# A one-level search with no attribute test needs only List Contents on CN=Master Root Keys, which
# Authenticated Users have: it returns the key's name to a delegated account too.
function Get-GmsaKdsRootKeyEntry {
  param([string]$ConfigNc, [hashtable]$Common)
  $base = "CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,$ConfigNc"
  return @(Get-ADObject -SearchBase $base -SearchScope OneLevel -Filter * @Common)
}

# An existing gMSA (made before gmsactl, or by hand) must allow the retrieval group to read its password.
# When the gMSAs exist before the first apply, an AD step that reports NO CHANGE without checking this leaves a
# failover that still cannot use its gMSA after a reboot (NetQueryServiceAccount 3).
# Additive: principals already allowed stay allowed. Returns what changed (nothing when already allowed).
function Grant-GmsaLiveRetrieval { param([string]$Name, [string]$Group, [hashtable]$Common)
  $g = Get-ADServiceAccount -Identity $Name -Properties PrincipalsAllowedToRetrieveManagedPassword @Common
  $grp = Get-ADGroup -Identity $Group @Common
  $allowed = @($g.PrincipalsAllowedToRetrieveManagedPassword | ForEach-Object { [string]$_ })
  if ($allowed -contains $grp.DistinguishedName) { return @() }
  try { Set-ADServiceAccount -Identity $Name -PrincipalsAllowedToRetrieveManagedPassword (@($allowed) + $grp.DistinguishedName) @Common }
  catch { throw "gMSA $Name does not allow group $Group to retrieve its password, and adding it failed: $($_.Exception.Message). It allows: $(if ($allowed) { ($allowed | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join '; ' } else { 'nobody' }). The AD account needs write on that gMSA ($($g.DistinguishedName))" }
  return @("gMSA $Name now allows group $Group to retrieve its password (it allowed: $(if ($allowed) { ($allowed | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join '; ' } else { 'nobody' }))")
}
# The same, at conversion time (the AD step may have finished in an earlier run): computer in the group,
# gMSA allows the group. Returns the changes made, or nothing.
function Confirm-GmsaLiveRetrieval { param([string]$Gmsa, [string]$Group, [string]$Computer)
  Import-Module ActiveDirectory -ErrorAction Stop
  $common = @{ ErrorAction = 'Stop' }; if ($script:LiveAdServer) { $common.Server = $script:LiveAdServer }; if ($script:LiveAdCred) { $common.Credential = $script:LiveAdCred }
  $name = (($Gmsa -split '\\')[-1]).TrimEnd('$'); $done = @()
  $cmp = Get-ADComputer -Identity ((Get-GmsaShortName $Computer)) @common
  if (-not @(Get-ADGroupMember -Identity $Group @common | Where-Object { $_.distinguishedName -eq $cmp.DistinguishedName }).Count) { Add-ADGroupMember -Identity $Group -Members $cmp @common; $done += "$($cmp.Name)`$ added to $Group (the host needs a reboot to use it)" }
  $done += @(Grant-GmsaLiveRetrieval $name $Group $common)
  return $done
}
# File-server access through AD groups (plan FileAccess = 'group'): the gMSA joins the groups, among those
# named in the paths' permissions, that the old account is a member of (directly or nested: tokenGroups).
function Get-GmsaLiveOldGroupSids { param([string[]]$Old, [hashtable]$Common)
  $sids = @()
  foreach ($o in @($Old)) {
    $sam = ($o -split '\\')[-1]
    $u = Get-ADObject -LDAPFilter "(sAMAccountName=$sam)" @Common | Select-Object -First 1
    if (-not $u) { continue }
    # tokenGroups is computed and returned only by a base search, which reading by DN performs
    $sids += @((Get-ADObject -Identity $u.DistinguishedName -Properties tokenGroups @Common).tokenGroups | ForEach-Object { [string]$_.Value })
  }
  return @($sids | Sort-Object -Unique)
}
function Join-GmsaLiveGroups { param([object]$Detail)
  Import-Module ActiveDirectory -ErrorAction Stop
  $common = @{ ErrorAction = 'Stop' }; if ($script:LiveAdServer) { $common.Server = $script:LiveAdServer }; if ($script:LiveAdCred) { $common.Credential = $script:LiveAdCred }
  $name = (([string]$Detail.Gmsa -split '\\')[-1]).TrimEnd('$')
  $gm = Get-ADServiceAccount -Identity $name -Properties MemberOf @common
  # groups the operator chose for a file server that was not read join without the old account's membership as a condition
  $chosen = @(Get-GmsaChosenGroups $Detail)
  $oldSids = @(Get-GmsaLiveOldGroupSids @(([string]$Detail.From) -split ';' | Where-Object { $_ }) $common)
  if (-not $oldSids -and @(@($Detail.Groups) | Where-Object { $chosen -notcontains $_ }).Count) { throw "the old account $($Detail.From) was not found in AD (or has no groups): its groups cannot be matched" }
  $lines = @()
  foreach ($gn in @($Detail.Groups)) {
    $sam = ($gn -split '\\')[-1]
    $g = Get-ADGroup -LDAPFilter "(sAMAccountName=$sam)" -Properties allowedAttributesEffective @common | Select-Object -First 1
    if (-not $g) { $lines += "skipped ${gn}: not a group (an account, or a group of another domain)"; continue }
    if ($chosen -notcontains $gn -and $oldSids -notcontains [string]$g.SID.Value) { $lines += "skipped ${gn}: $($Detail.From) is not a member"; continue }
    if (@($gm.MemberOf) -contains $g.DistinguishedName) { $lines += "$name already in $gn"; continue }
    if (@($g.allowedAttributesEffective) -notcontains 'member') { throw "the AD account cannot add members to $gn ($($g.DistinguishedName)): it needs Write Members on that group (its owner or a Domain Admin can add $name`$ instead)" }
    Add-ADGroupMember -Identity $g -Members $gm @common
    $lines += "$name added to $gn"
  }
  return $lines
}
# AD groups whose name contains the text (to choose the file-access group for a file server that was not
# read). DOMAIN\sam names, at most 50, with their description.
function Find-GmsaLiveGroups { param([string]$Text)
  Import-Module ActiveDirectory -ErrorAction Stop
  $common = @{ ErrorAction = 'Stop' }; if ($script:LiveAdServer) { $common.Server = $script:LiveAdServer }; if ($script:LiveAdCred) { $common.Credential = $script:LiveAdCred }
  $nb = (Get-ADDomain @common).NetBIOSName
  $t = ($Text -replace '[\\*()\x00]', '').Trim(); if (-not $t) { return @() }
  @(Get-ADGroup -LDAPFilter "(|(name=*$t*)(sAMAccountName=*$t*))" -Properties Description -ResultSetSize 50 @common | Sort-Object SamAccountName | ForEach-Object {
      [pscustomobject]@{ Name = "$nb\$($_.SamAccountName)"; Description = [string]$_.Description } })
}
function Test-GmsaLiveGroups { param([object]$Detail)
  Import-Module ActiveDirectory -ErrorAction Stop
  $common = @{ ErrorAction = 'Stop' }; if ($script:LiveAdServer) { $common.Server = $script:LiveAdServer }; if ($script:LiveAdCred) { $common.Credential = $script:LiveAdCred }
  $name = (([string]$Detail.Gmsa -split '\\')[-1]).TrimEnd('$')
  $gm = Get-ADServiceAccount -Identity $name -Properties MemberOf @common
  $oldSids = @(Get-GmsaLiveOldGroupSids @(([string]$Detail.From) -split ';' | Where-Object { $_ }) $common)
  $exp = @(); $miss = @()
  foreach ($gn in @($Detail.Groups)) { $g = Get-ADGroup -LDAPFilter "(sAMAccountName=$(($gn -split '\\')[-1]))" @common | Select-Object -First 1
    $chosen = @(Get-GmsaChosenGroups $Detail)
    if ($g -and ($oldSids -contains [string]$g.SID.Value -or $chosen -contains $gn)) { $exp += $gn; if (@($gm.MemberOf) -notcontains $g.DistinguishedName) { $miss += $gn } } }
  return [pscustomobject]@{ Expected = $exp; Missing = $miss }
}
function New-GmsaLiveAccount {
  param([string]$Gmsa, [string]$Group, [string]$Computer, [string]$DnsDomain)
  Import-Module ActiveDirectory -ErrorAction Stop
  $common = @{ ErrorAction = 'Stop' }; if ($script:LiveAdServer) { $common.Server = $script:LiveAdServer }; if ($script:LiveAdCred) { $common.Credential = $script:LiveAdCred }
  # Get-KdsRootKey takes no -Server/-Credential; read the root keys from the configuration partition instead
  $cfg = (Get-ADRootDSE @common).configurationNamingContext
  $kds = @(Get-GmsaKdsRootKeyEntry -ConfigNc $cfg -Common $common)
  if (-not $kds) { throw 'no KDS root key found in the forest (CN=Master Root Keys is empty). Confirm as a Domain Admin with Get-KdsRootKey on a writable DC before creating one (Add-KdsRootKey), then allow 10 hours for it to replicate' }
  $name = $Gmsa.TrimEnd('$'); $done = @()
  $g = Get-ADGroup -Filter "Name -eq '$Group'" @common
  if (-not $g) { $p = @{ Name = $Group; GroupScope = 'Global'; GroupCategory = 'Security' } + $common; if ($script:LiveOu) { $p.Path = $script:LiveOu }; New-ADGroup @p; $done += "group $Group created" }
  $cmp = Get-ADComputer -Identity $Computer.TrimEnd('$') @common
  $isMember = @(Get-ADGroupMember -Identity $Group @common | Where-Object { $_.distinguishedName -eq $cmp.DistinguishedName }).Count -gt 0
  if (-not $isMember) { Add-ADGroupMember -Identity $Group -Members $cmp @common; $done += "$Computer added to $Group" }
  if (-not (Get-ADServiceAccount -Filter "Name -eq '$name'" @common)) {
    $p = @{ Name = $name; DNSHostName = "$name.$DnsDomain"; PrincipalsAllowedToRetrieveManagedPassword = $Group; Enabled = $true
            KerberosEncryptionType = [string[]]@(([string]$script:LiveKrbEnc) -split ',' | Where-Object { $_ }) } + $common
    if ($script:LiveOu) { $p.Path = $script:LiveOu }
    New-ADServiceAccount @p; $done += "gMSA $name created"
  } else { $done += @(Grant-GmsaLiveRetrieval $name $Group $common) }
  if (-not $done) { return 'NO CHANGE' }
  return ($done -join '; ')
}

# --------------------------------------------------------------------------------------------------
# Kerberos SPNs (VideoOS/<host>:<port>). Reads use the AD account: servicePrincipalName is readable by
# every authenticated user. Writes use the AD account (or -SpnCredential): an account that only created the gMSA
# may write SPNs that match the gMSA's own DNS host name (validated write) and no others, and it has no
# right on the old service account (verified in testing), so moving VideoOS SPNs needs a Domain Admin or an
# explicit delegation of Write servicePrincipalName on both objects.
# --------------------------------------------------------------------------------------------------
function Get-GmsaLiveAdArgs { param([switch]$Spn)
  $a = @{ ErrorAction = 'Stop' }; if ($script:LiveAdServer) { $a.Server = $script:LiveAdServer }
  $c = if ($Spn) { $script:LiveSpnCred } else { $script:LiveAdCred }; if ($c) { $a.Credential = $c }
  return $a
}
function ConvertTo-GmsaLdapValue { param([string]$Value)   # RFC 4515 escaping for a filter value
  return (($Value -replace '\\', '\5c') -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29' -replace "`0", '\00')
}
function Get-GmsaLiveSpnOwners { param([string]$Spn, [switch]$AsSpnAccount)
  Import-Module ActiveDirectory -ErrorAction Stop
  $a = Get-GmsaLiveAdArgs -Spn:$AsSpnAccount
  @(Get-ADObject -LDAPFilter "(servicePrincipalName=$(ConvertTo-GmsaLdapValue $Spn))" -Properties sAMAccountName, objectClass, servicePrincipalName @a | ForEach-Object {
      $o = $_; [pscustomobject]@{ Account = [string]$o.sAMAccountName; Class = [string]@($o.objectClass)[-1]; Dn = [string]$o.DistinguishedName
                                   Values = [string[]]@($o.servicePrincipalName | Where-Object { $_ -ieq $Spn } | ForEach-Object { [string]$_ }) } })
}
function Get-GmsaLiveVideoOsSpns {
  Import-Module ActiveDirectory -ErrorAction Stop
  $a = Get-GmsaLiveAdArgs
  @(Get-ADObject -LDAPFilter '(servicePrincipalName=VideoOS/*)' -Properties sAMAccountName, objectClass, servicePrincipalName @a | ForEach-Object {
      $o = $_; @($o.servicePrincipalName | Where-Object { $_ -like 'VideoOS/*' }) | ForEach-Object { [pscustomobject]@{ Account = [string]$o.sAMAccountName; Class = [string]@($o.objectClass)[-1]; Spn = [string]$_ } } })
}
# The account for the SPN step: -SpnCredential, else the AD account. Checked by binding with it.
function Connect-GmsaLiveSpnAccount {
  # Default: the AD account (one operator, with the rights the permissions step sets). -SpnCredential
  # gives a separate account instead.
  if (-not $script:LiveSpnCred) { $script:LiveSpnCred = $script:LiveAdCred }
  if ($script:LiveSpnCred) { $script:LiveSpnCred = ConvertTo-GmsaQualifiedCredential $script:LiveSpnCred $script:LiveNetBios }
  Import-Module ActiveDirectory -ErrorAction Stop
  $a = Get-GmsaLiveAdArgs -Spn
  $who = if ($script:LiveSpnCred) { $script:LiveSpnCred.UserName } else { [Security.Principal.WindowsIdentity]::GetCurrent().Name }
  try { $dom = Get-ADDomain @a } catch { throw "the account for the SPN step ($who) could not sign in to the domain: $($_.Exception.Message)" }
  Write-GmsaInfo "SPN step account: $who (domain $($dom.DNSRoot))"
  return $who
}
# Can that account write servicePrincipalName on this object? (allowedAttributesEffective, read with
# the account itself). Checked on every object before the first write, so a missing right stops
# the step before anything changes.
function Test-GmsaLiveSpnWritable { param([string]$Dn)
  $a = Get-GmsaLiveAdArgs -Spn
  $o = Get-ADObject -Identity $Dn -Properties allowedAttributesEffective @a
  return (@($o.allowedAttributesEffective) -contains 'servicePrincipalName')
}
function Set-GmsaLiveSpn { param([object]$Detail)
  Import-Module ActiveDirectory -ErrorAction Stop
  $a = Get-GmsaLiveAdArgs -Spn
  $name = (([string]$Detail.Gmsa -split '\\')[-1]).TrimEnd('$')
  $g = Get-ADServiceAccount -Identity $name -Properties servicePrincipalName @a
  $mine = "$name`$"
  # read everything first, check rights, then change
  $work = @()
  foreach ($spn in @($Detail.Spns)) {
    $own = @(Get-GmsaLiveSpnOwners $spn -AsSpnAccount)
    $work += [pscustomobject]@{ Spn = $spn; Others = @($own | Where-Object { $_.Account -ine $mine }); OnGmsa = [bool]@($own | Where-Object { $_.Account -ieq $mine }) }
  }
  $dns = @(@($g.DistinguishedName) + @($work | ForEach-Object { $_.Others } | ForEach-Object { $_.Dn }) | Sort-Object -Unique)
  $denied = @($dns | Where-Object { -not (Test-GmsaLiveSpnWritable $_) })
  if (@($work | Where-Object { -not $_.OnGmsa -or $_.Others })) {
    if ($denied) { $who = if ($script:LiveSpnCred) { $script:LiveSpnCred.UserName } else { 'the logged-on account' }
                   throw "$who cannot write servicePrincipalName on: $(@($denied | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join ', '). Run the permissions step (menu 11) to check and set the rights" }
  }
  $done = @()
  foreach ($w in $work) {
    foreach ($o in $w.Others) {   # remove first: the domain controller refuses a duplicate SPN on add
      Set-ADObject -Identity $o.Dn -Remove @{ servicePrincipalName = [string[]]@($o.Values | ForEach-Object { [string]$_ }) } @a   # plain strings: AD rejects PSObject-wrapped values
      $done += "$($w.Spn) removed from $($o.Account)"
    }
    if (-not $w.OnGmsa) { Set-ADServiceAccount -Identity $name -ServicePrincipalNames @{ Add = [string]$w.Spn } @a; $done += "$($w.Spn) added to $mine" }
  }
  if (-not $done) { return 'NO CHANGE' }
  return ($done -join '; ')
}

# The same for a service that stays on its own account (kerberos, "SPNs (current account)"): the SPNs onto that
# account -- a domain user, or the computer account (NETWORK SERVICE / LocalSystem) -- and off any other. Rights are
# checked on every object first, with the SPN step's account.
function Set-GmsaLiveSpnOn { param([object]$Detail)
  Import-Module ActiveDirectory -ErrorAction Stop
  $a = Get-GmsaLiveAdArgs -Spn
  $sam = [string]$Detail.Account
  $t = Get-ADObject -LDAPFilter "(sAMAccountName=$(ConvertTo-GmsaLdapValue $sam))" -Properties servicePrincipalName @a | Select-Object -First 1
  if (-not $t) { throw "account $sam not found in AD" }
  $work = @(foreach ($spn in @($Detail.Spns)) { $own = @(Get-GmsaLiveSpnOwners $spn -AsSpnAccount)
    [pscustomobject]@{ Spn = $spn; Others = @($own | Where-Object { $_.Account -ine $sam }); On = [bool]@($own | Where-Object { $_.Account -ieq $sam }) } })
  if (-not @($work | Where-Object { -not $_.On -or $_.Others })) { return 'NO CHANGE' }
  $dns = @(@([string]$t.DistinguishedName) + @($work | ForEach-Object { $_.Others } | ForEach-Object { $_.Dn }) | Sort-Object -Unique)
  $denied = @($dns | Where-Object { -not (Test-GmsaLiveSpnWritable $_) })
  if ($denied) { $who = if ($script:LiveSpnCred) { $script:LiveSpnCred.UserName } else { 'the logged-on account' }
                 throw "$who cannot write servicePrincipalName on: $(@($denied | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join ', ') (a Domain Admin can, or grant Write servicePrincipalName on that object)" }
  $done = @()
  foreach ($w in $work) {
    foreach ($o in $w.Others) { Set-ADObject -Identity $o.Dn -Remove @{ servicePrincipalName = [string[]]@($o.Values | ForEach-Object { [string]$_ }) } @a; $done += "$($w.Spn) removed from $($o.Account)" }
    if (-not $w.On) { Set-ADObject -Identity $t.DistinguishedName -Add @{ servicePrincipalName = [string[]]@([string]$w.Spn) } @a; $done += "$($w.Spn) added to $sam" }
  }
  return ($done -join '; ')
}
# A service account's Kerberos encryption types and password date (kerberos, "encryption (current account)").
function Get-GmsaLiveAccountEnc { param([string]$Sam)
  Import-Module ActiveDirectory -ErrorAction Stop
  $a = Get-GmsaLiveAdArgs
  $o = Get-ADObject -LDAPFilter "(sAMAccountName=$(ConvertTo-GmsaLdapValue $Sam))" -Properties 'msDS-SupportedEncryptionTypes', pwdLastSet @a | Select-Object -First 1
  if (-not $o) { throw "account $Sam not found in AD" }
  $pw = $null; if ($o.pwdLastSet) { $pw = [DateTime]::FromFileTimeUtc([int64]$o.pwdLastSet).ToString('o') }
  return [pscustomobject]@{ EncTypes = $o.'msDS-SupportedEncryptionTypes'; PwdLastSet = $pw; Dn = [string]$o.DistinguishedName }
}
# Set (an int) or clear ($null) msDS-SupportedEncryptionTypes on any account, with the SPN step's account.
function Set-GmsaLiveAccountEnc { param([string]$Sam, [object]$Value)
  Import-Module ActiveDirectory -ErrorAction Stop
  $a = Get-GmsaLiveAdArgs -Spn
  $o = Get-ADObject -LDAPFilter "(sAMAccountName=$(ConvertTo-GmsaLdapValue $Sam))" @a | Select-Object -First 1
  if (-not $o) { throw "account $Sam not found in AD" }
  if ($null -eq $Value) { Set-ADObject -Identity $o.DistinguishedName -Clear 'msDS-SupportedEncryptionTypes' @a; return "${Sam}: encryption types cleared (the DC default applies)" }
  Set-ADObject -Identity $o.DistinguishedName -Replace @{ 'msDS-SupportedEncryptionTypes' = [int]$Value } @a
  return "${Sam}: encryption types set to $([int]$Value)"
}
# On a host, as the computer (SYSTEM's logon session): a fresh service ticket for an SPN; its type, or the error.
function Test-GmsaLiveTicket { param([string]$Computer, [string]$Spn)
  return [string](Invoke-GmsaRemote $Computer { param($spn)
    & klist.exe -li 0x3e7 purge | Out-Null
    $o = (& klist.exe -li 0x3e7 get $spn 2>&1 | Out-String)
    $m = [regex]::Matches($o, "Server: $([regex]::Escape($spn)) @[^\r\n]*[\r\n]+\s*KerbTicket Encryption Type: ([^\r\n]+)")
    if ($m.Count) { 'OK ' + $m[0].Groups[1].Value.Trim() } else { 'FAILED ' + ((($o -split "`r?`n") | Where-Object { $_ -match 'Error|fail|0x' }) -join ' ').Trim() } } @($Spn))
}

# --------------------------------------------------------------------------------------------------
# Service control, readiness, reboot, worker
# --------------------------------------------------------------------------------------------------
function Get-GmsaLiveServiceState {
  param([string]$Computer, [string]$DisplayName)
  try { $s = Invoke-GmsaRemote $Computer { param($d) Get-CimInstance -ClassName Win32_Service -Filter "DisplayName='$d'" | Select-Object -ExpandProperty State } @($DisplayName) -TimeoutSec 120
        if ($s) { return [string]$s }; return 'Absent' } catch { return 'Unreachable' }
}
function Set-GmsaLiveRecService {
  param([string]$Computer, [ValidateSet('Stop','Start')] [string]$Action, [int]$TimeoutSec = 180)
  Invoke-GmsaRemote $Computer { param($act)
    $svc = Get-Service -DisplayName 'Milestone XProtect Recording Server' -ErrorAction Stop
    if ($act -eq 'Stop') { if ($svc.Status -ne 'Stopped') { Stop-Service -InputObject $svc -Force -ErrorAction Stop } }
    elseif ($svc.Status -ne 'Running') { Start-Service -InputObject $svc -ErrorAction Stop } } @($Action) | Out-Null
  $want = if ($Action -eq 'Stop') { 'Stopped' } else { 'Running' }
  $deadline = (Get-Date).AddSeconds($TimeoutSec); $hb = New-GmsaHeartbeat "$Computer Recording Server to $($want.ToLower())" 30 ([int][math]::Ceiling($TimeoutSec / 60))
  do { Start-Sleep -Seconds 3; Write-GmsaHeartbeat $hb; $st = Get-GmsaLiveServiceState $Computer 'Milestone XProtect Recording Server' } while ($st -ne $want -and (Get-Date) -lt $deadline)
  return ($st -eq $want)
}
# Can the host resolve the gMSA (its own domain controller has the new account)? Also names that DC.
function Test-GmsaLiveVisible {
  param([string]$Computer, [string]$Gmsa, [bool]$NameOnly = $false)
  try {
    $v = Invoke-GmsaRemote $Computer { param($g)
      $dc = ''; try { $dc = (((& nltest /dsgetdc: 2>$null) | Select-String '^\s*DC: ') -replace '^\s*DC: \\\\', '').Trim() } catch {}
      try { [void]([Security.Principal.NTAccount]$g).Translate([Security.Principal.SecurityIdentifier]); [pscustomobject]@{ Visible = $true; Dc = $dc; Detail = '' } }
      catch { [pscustomobject]@{ Visible = $false; Dc = $dc; Detail = $_.Exception.InnerException.Message } } } @($Gmsa)
  } catch { return [pscustomobject]@{ Visible = $null; Dc = ''; Detail = $_.Exception.Message } }
  if ($NameOnly -or -not $v.Visible -or -not $v.Dc) { return $v }
  # The host's DC must also hold the computer's membership of a group the gMSA allows: that DC (often a
  # read-only DC) puts the groups into the computer's Kerberos ticket. Observed: the gMSA name
  # resolved on a recorder's RODC, but the group membership had not reached it; the host could not use
  # the gMSA after a reboot (its boot groups lacked the retrieval group).
  try {
    Import-Module ActiveDirectory -ErrorAction Stop
    $w = @{ ErrorAction = 'Stop' }; if ($script:LiveAdServer) { $w.Server = $script:LiveAdServer }; if ($script:LiveAdCred) { $w.Credential = $script:LiveAdCred }
    $r = @{ ErrorAction = 'Stop'; Server = [string]$v.Dc }; if ($script:LiveAdCred) { $r.Credential = $script:LiveAdCred }
    $n = (($Gmsa -split '\\')[-1]).TrimEnd('$')
    $cmp = Get-ADComputer -Identity (Get-GmsaShortName $Computer) @w
    $allowed = @((Get-ADServiceAccount -Identity $n -Properties PrincipalsAllowedToRetrieveManagedPassword @w).PrincipalsAllowedToRetrieveManagedPassword | ForEach-Object { [string]$_ })
    if ($allowed -contains $cmp.DistinguishedName) { return $v }
    foreach ($gdn in $allowed) {
      $o = Get-ADObject -Identity $gdn -Properties member, objectClass @r
      if ($o.objectClass -eq 'group' -and @($o.member) -contains $cmp.DistinguishedName) { return $v }
    }
    return [pscustomobject]@{ Visible = $false; Dc = $v.Dc; Detail = "$($v.Dc) knows $n but not $($cmp.Name)'s membership of a group it allows ($(@($allowed | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join '; '))" }
  } catch { $v.Detail = "group membership on $($v.Dc) not read: $($_.Exception.Message)"; return $v }
}
# Push the gMSA and its retrieval group (with the new membership) from the writable DC gmsactl works
# with to one other DC, now: AD's replicate-single-object (Sync-ADObject). Needs the replication-
# synchronize right on the destination DC (Domain Admins and DCs have it by default); otherwise the
# caller waits for scheduled replication.
function Sync-GmsaLiveToDc { param([string]$Gmsa, [string]$Dc)
  Import-Module ActiveDirectory -ErrorAction Stop
  $n = (($Gmsa -split '\\')[-1]).TrimEnd('$')
  $a = @{ ErrorAction = 'Stop' }; if ($script:LiveAdServer) { $a.Server = $script:LiveAdServer }; if ($script:LiveAdCred) { $a.Credential = $script:LiveAdCred }
  $g = Get-ADServiceAccount -Identity $n -Properties PrincipalsAllowedToRetrieveManagedPassword @a
  $src = if ($script:LiveAdServer) { $script:LiveAdServer } else { [string]((Get-ADDomainController -Discover -Writable -Service ADWS -ForceDiscover).HostName | Select-Object -First 1) }
  $s = @{ Source = $src; Destination = $Dc; ErrorAction = 'Stop' }; if ($script:LiveAdCred) { $s.Credential = $script:LiveAdCred }
  $dns = @(@($g.DistinguishedName) + @($g.PrincipalsAllowedToRetrieveManagedPassword) | Where-Object { $_ })
  foreach ($dn in $dns) { Sync-ADObject -Object $dn @s }
  return "$($dns.Count) object(s) replicated from $src to $Dc"
}
# Can the host use its gMSA now? NetQueryServiceAccount (netapi32, what Test-ADServiceAccount calls; no RSAT
# needed) run as SYSTEM in a short task, so it asks AD with the computer's own Kerberos ticket. Tested: from a WinRM
# session it fails (0xC0000136, no network credentials); as SYSTEM it returns 3 (cannot install: the computer's
# ticket does not carry the new group yet, reboot needed) or 4/5 (can install / installed: usable).
# (Without this check, hosts lacking RSAT would be rebooted on every attempt, even right after a reboot.)
$script:GmsaNetQueryCs = 'using System; using System.Runtime.InteropServices; public static class GmsaNetApi { [DllImport("netapi32.dll", CharSet=CharSet.Unicode)] static extern int NetQueryServiceAccount(string s, string a, int l, out IntPtr b); [DllImport("netapi32.dll")] static extern int NetApiBufferFree(IntPtr b); public static string State(string a) { IntPtr b; int rc = NetQueryServiceAccount(null, a, 0, out b); if (rc != 0) return "rc=0x" + rc.ToString("X8"); int s = Marshal.ReadInt32(b); NetApiBufferFree(b); return "state=" + s; } }'
function Test-GmsaLiveReady {
  param([string]$Computer, [string]$Gmsa)
  $n = (($Gmsa -split '\\')[-1].TrimEnd('$')) + '$'
  try {
    $r = [string](Invoke-GmsaRemote $Computer { param($n, $cs)
      $d = 'C:\Windows\Temp\gmsactl'; New-Item -ItemType Directory -Force $d | Out-Null
      $out = "$d\gmsaready.out"; Remove-Item $out -Force -ErrorAction SilentlyContinue
      $q = $n -replace "'", "''"
      Set-Content "$d\gmsaready.ps1" -Encoding UTF8 -Value ("Add-Type -TypeDefinition '" + ($cs -replace "'", "''") + "'`n" + @"
`$s = [GmsaNetApi]::State('$q')
`$dc = ''; `$b = 0
try {
  `$dc = (((& nltest /dsgetdc: 2>`$null) | Select-String '^\s*DC: ') -replace '^\s*DC: \\\\', '').Trim()
  `$f = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://`$dc")
  `$f.Filter = "(&(objectClass=msDS-GroupManagedServiceAccount)(sAMAccountName=$q))"; `$hit = `$f.FindOne()
  if (`$hit) {
    # a sealed LDAP connection: writable DCs refuse msDS-ManagedPassword over [adsi] ("operations error")
    Add-Type -AssemblyName System.DirectoryServices.Protocols
    `$c = New-Object DirectoryServices.Protocols.LdapConnection(`$dc); `$c.AuthType = 'Negotiate'; `$c.SessionOptions.Sealing = `$true; `$c.SessionOptions.Signing = `$true; `$c.Bind()
    `$e = `$c.SendRequest((New-Object DirectoryServices.Protocols.SearchRequest([string]`$hit.Properties['distinguishedname'][0], '(objectClass=*)', 'Base', @('msDS-ManagedPassword')))).Entries[0]
    if (`$e.Attributes.Contains('msDS-ManagedPassword')) { `$b = `$e.Attributes['msDS-ManagedPassword'][0].Length }; `$c.Dispose() }
} catch { `$b = -1 }
"`$s;blob=`$b;dc=`$dc" | Set-Content '$out'
"@)
      $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$d\gmsaready.ps1`""
      Unregister-ScheduledTask -TaskName 'gmsactl-gmsaready' -Confirm:$false -ErrorAction SilentlyContinue
      Register-ScheduledTask -TaskName 'gmsactl-gmsaready' -Action $a -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
      Start-ScheduledTask -TaskName 'gmsactl-gmsaready'
      $t = (Get-Date).AddSeconds(90); while (-not (Test-Path $out) -and (Get-Date) -lt $t) { Start-Sleep -Seconds 2 }
      $v = if (Test-Path $out) { (Get-Content $out -Raw).Trim() } else { 'no answer' }
      Unregister-ScheduledTask -TaskName 'gmsactl-gmsaready' -Confirm:$false -ErrorAction SilentlyContinue
      Remove-Item "$d\gmsaready.ps1", $out -Force -ErrorAction SilentlyContinue
      $v } @($n, $script:GmsaNetQueryCs))
    if ($r -match '^state=(4|5);') { return [pscustomobject]@{ Ready = $true; Known = $true; Detail = "the host can use $n (NetQueryServiceAccount $(($r -split ';')[0]))" } }
    # What a service start does: read the managed password from the host's own DC, as the computer. Observed:
    # behind a read-only DC, NetQueryServiceAccount said "cannot install" (3) while the RODC
    # returned the password to the host (a 290-byte blob: header + current password). In testing, over a sealed
    # LDAP connection an allowed gMSA gives 290 bytes, another host's gMSA 0.
    if ($r -match ';blob=([1-9]\d*);dc=(.*)$') { return [pscustomobject]@{ Ready = $true; Known = $true; Detail = "the host reads the $n password from its DC $($Matches[2]) ($($Matches[1]) bytes; NetQueryServiceAccount $(($r -split ';')[0]))" } }
    if ($r -match '^state=3;') { return [pscustomobject]@{ Ready = $false; Known = $true; Detail = "the host cannot use $n yet (NetQueryServiceAccount: cannot install; its Kerberos ticket predates the group membership)" } }
    return [pscustomobject]@{ Ready = $false; Known = $false; Detail = "gMSA check on the host gave '$r'; a reboot is used to be sure" }
  } catch { return [pscustomobject]@{ Ready = $false; Known = $false; Detail = "gMSA check on the host failed ($($_.Exception.Message)); a reboot is used to be sure" } }
}
function Restart-GmsaLiveHost {
  param([string]$Computer, [int]$TimeoutMin = 15)
  Start-GmsaLiveReboot $Computer; Wait-GmsaLiveReboot $Computer $TimeoutMin
}
# a reboot in two halves, so several hosts reboot at once: start (until it is down), then wait (until WinRM answers)
function Start-GmsaLiveReboot { param([string]$Computer)
  try { Invoke-GmsaRemote $Computer { Restart-Computer -Force } | Out-Null } catch {}
  $down = $false; $d1 = (Get-Date).AddMinutes(3); $hb = New-GmsaHeartbeat "$Computer shutting down" 30 3
  do { Start-Sleep -Seconds 10; Write-GmsaHeartbeat $hb; try { Invoke-GmsaRemote $Computer { $true } | Out-Null } catch { $down = $true } } while (-not $down -and (Get-Date) -lt $d1)
}
function Wait-GmsaLiveReboot { param([string]$Computer, [int]$TimeoutMin = 15)
  $up = $false; $d2 = (Get-Date).AddMinutes($TimeoutMin); $hb = New-GmsaHeartbeat "$Computer starting again (WinRM)" 60 $TimeoutMin
  do { Start-Sleep -Seconds 15; Write-GmsaHeartbeat $hb; try { $up = [bool](Invoke-GmsaRemote $Computer { $true }) } catch { $up = $false } } while (-not $up -and (Get-Date) -lt $d2)
  if (-not $up) { throw "$Computer did not come back on WinRM within $TimeoutMin min" }
  Start-Sleep -Seconds 20
}
# Starting a script on a Milestone server under the server admin account. It must run locally with that
# account's network credentials (a WinRM second hop makes ServerConfigurator /register fail with 401).
# A scheduled task with a stored password fails where "Network access: Do not allow storage of passwords and
# credentials for network authentication" is enabled (DisableDomainCreds=1, a Windows STIG setting): "A specified
# logon session does not exist" (reproduced in testing with that one value). Start-Process
# -Credential from WinRM is refused ("Access is denied") and an S4U task has no Kerberos TGT.
# So: a task as SYSTEM (no stored password) logs the server admin on (batch logon: full token, "Log on as a batch
# job", which local Administrators hold, as a password task needed too) and starts the script in that logon, which
# holds a TGT. The password reaches the host DPAPI-protected (LocalMachine) in a file only SYSTEM and Administrators
# can read; the SYSTEM task deletes it as soon as it has read it, and the console removes any leftover afterwards.
$script:GmsaRunAsCs = @'
using System; using System.Runtime.InteropServices; using System.ComponentModel;
public static class GmsaRunAs {
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool LogonUser(string u, string d, string p, int type, int prov, out IntPtr tok);
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct SI { public int cb; public string r, desk, title; public int x, y, xs, ys, xc, yc, fill, flags; public short show, r2; public IntPtr r3, i, o, e; }
  [StructLayout(LayoutKind.Sequential)] struct PI { public IntPtr hp, ht; public int pid, tid; }
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool CreateProcessAsUser(IntPtr tok, string app, string cmd, IntPtr pa, IntPtr ta, bool inh, int flags, IntPtr env, string dir, ref SI si, out PI pi);
  [DllImport("userenv.dll", SetLastError=true)] static extern bool CreateEnvironmentBlock(out IntPtr env, IntPtr tok, bool inh);
  [DllImport("userenv.dll")] static extern bool DestroyEnvironmentBlock(IntPtr env);
  [DllImport("kernel32.dll")] static extern int WaitForSingleObject(IntPtr h, int ms);
  [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out int code);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  static Exception Fail(string what) { return new Exception(what + ": " + new Win32Exception(Marshal.GetLastWin32Error()).Message); }
  public static string LogonType = "";
  public static int Run(string user, string domain, string pw, string cmd, int timeoutMs) {
    IntPtr tok; string who = (domain == null ? "" : domain + "\\") + user;
    // batch (4): full token. Where "Log on as a batch job" is not granted (1385),
    // network with cleartext credentials (8): the right WinRM already uses; its logon keeps the credentials
    // for outbound connections (ServerConfigurator /register), and a domain administrator's token is not filtered.
    if (LogonUser(user, domain, pw, 4, 0, out tok)) { LogonType = "batch"; }
    else {
      int e = Marshal.GetLastWin32Error();
      if (e != 1385) throw new Exception("logon as " + who + ": " + new Win32Exception(e).Message);
      if (!LogonUser(user, domain, pw, 8, 0, out tok)) throw Fail("logon as " + who + " (batch not granted on this computer; network logon too)");
      LogonType = "network";
    }
    try {
      IntPtr env; if (!CreateEnvironmentBlock(out env, tok, false)) env = IntPtr.Zero;
      SI si = new SI(); si.cb = Marshal.SizeOf(si); si.desk = ""; PI pi;
      bool ok = CreateProcessAsUser(tok, null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x400 | 0x08000000, env, "C:\\Windows\\Temp", ref si, out pi);
      Exception err = ok ? null : Fail("start process");
      if (env != IntPtr.Zero) DestroyEnvironmentBlock(env);
      if (err != null) throw err;
      WaitForSingleObject(pi.hp, timeoutMs); int code; GetExitCodeProcess(pi.hp, out code);
      CloseHandle(pi.hp); CloseHandle(pi.ht); return code;
    } finally { CloseHandle(tok); }
  }
}
'@
# Host side: write the protected password and the SYSTEM launcher, start it. $wrap writes $done when it ends; a
# launch failure is written to $log as "LAUNCH FAILED: ..." with $done, so the console sees it at once.
$script:GmsaHostLaunch = {
  param([string]$name, [string]$wrap, [string]$log, [string]$done, [string]$user, [string]$pw, [string]$cs, [int]$timeoutMs)
  $d = 'C:\Windows\Temp\gmsactl'; New-Item -ItemType Directory -Force $d | Out-Null
  Add-Type -AssemblyName System.Security
  $cred = "$d\$name.cred"
  [IO.File]::WriteAllBytes($cred, [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($pw), $null, 'LocalMachine'))
  & icacls.exe $cred /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
  [IO.File]::WriteAllText("$d\runas.cs", $cs)
  if ($user -match '^(.+?)\\(.+)$') { $dom = $Matches[1]; $u = $Matches[2]; if ($dom -eq '.') { $dom = $env:COMPUTERNAME } } else { $dom = ''; $u = $user }
  $q = { param($v) "'" + ($v -replace "'", "''") + "'" }
  Set-Content -Path "$d\launch-$name.ps1" -Encoding UTF8 -Value @"
try {
  Add-Type -AssemblyName System.Security
  `$b = [IO.File]::ReadAllBytes($(& $q $cred)); Remove-Item $(& $q $cred) -Force
  `$p = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect(`$b, `$null, 'LocalMachine'))
  if (-not ('GmsaRunAs' -as [type])) { Add-Type -TypeDefinition ([IO.File]::ReadAllText($(& $q "$d\runas.cs"))) }
  `$dom = $(& $q $dom); if (-not `$dom) { `$dom = `$null }
  [void][GmsaRunAs]::Run($(& $q $u), `$dom, `$p, $(& $q "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$wrap`""), $timeoutMs)
} catch { Add-Content -Path $(& $q $log) -Value ('LAUNCH FAILED: ' + `$_.Exception.Message); Set-Content -Path $(& $q $done) -Value 'done' }
"@
  Unregister-ScheduledTask -TaskName "gmsactl-$name" -Confirm:$false -ErrorAction SilentlyContinue
  $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$d\launch-$name.ps1`""
  Register-ScheduledTask -TaskName "gmsactl-$name" -Action $a -User 'SYSTEM' -RunLevel Highest -Force -ErrorAction Stop | Out-Null
  Start-ScheduledTask -TaskName "gmsactl-$name"
}
$script:GmsaHostLaunchCleanup = { param([string]$name)
  Unregister-ScheduledTask -TaskName "gmsactl-$name" -Confirm:$false -ErrorAction SilentlyContinue
  Remove-Item "C:\Windows\Temp\gmsactl\$name.cred", "C:\Windows\Temp\gmsactl\launch-$name.ps1", "C:\Windows\Temp\gmsactl\runas.cs" -Force -ErrorAction SilentlyContinue }
# The logged-on user's password, asked once per run when a host accepts only that account and an on-host task has to
# run there (when every recorder refuses the server admin account, discover and the WinRM steps work as
# the logged-on user, but apply would stop on all of them -- a scheduled task needs a password, and a session has none).
# Checked against its domain (one logon), retried typed twice (lockout rule); used for this run only, never stored.
$script:LiveLoggedOnCred = $null; $script:LiveLoggedOnAsked = $false
function Get-GmsaLoggedOnCredential {
  if ($script:LiveLoggedOnCred) { return $script:LiveLoggedOnCred }
  if ($script:LiveLoggedOnAsked -or -not (Test-GmsaInteractive)) { return $null }
  $script:LiveLoggedOnAsked = $true
  $acct = "$env:USERDOMAIN\$env:USERNAME"
  Write-GmsaHeading 'Logged-on account password (for the conversion task)'
  $c = Read-GmsaAccountPassword "Hosts that refuse the server admin account accept $acct, the account this console is logged on with. The conversion runs on each host as a scheduled task, which needs that account's password (for this run only; never stored). Enter = skip those hosts:" $acct
  if (-not $c) { return $null }
  for ($try = 1; $true; $try++) {
    $v = Test-GmsaDomainPassword $c
    if ($v -ne 'bad') { if ($v -ne 'ok') { Write-GmsaTrace "logged-on account password not checked: $v" }; $script:LiveLoggedOnCred = $c; Write-GmsaOk "  $acct is used for the on-host tasks on the hosts that accept only it"; return $c }
    $c = Request-GmsaPasswordAgain -Credential $c -What 'logged-on account' -Try $try -Reason 'the domain refused it'
  }
}
function Start-GmsaLiveHostTask { param([string]$Computer, [string]$Name, [string]$Wrap, [string]$Log, [string]$Done, [int]$TimeoutMin)
  $hc = Get-GmsaHostCredFor $Computer
  $hk = ((($Computer -split '\.')[0])).ToUpperInvariant()
  if (-not $hc -and $script:LiveHostCredFor.ContainsKey($hk)) { $hc = Get-GmsaLoggedOnCredential; if ($hc) { $script:LiveHostCredFor[$hk] = [pscustomobject]@{ Cred = $hc } } }
  if (-not $hc) { throw "${Computer}: the account used there (the logged-on user, after the server admin account was refused) has no password for the on-host task: run interactively to be asked for it, or give an account that is a local administrator on $Computer with -HostCredential" }
  $user = $hc.UserName; $pw = $hc.GetNetworkCredential().Password
  Invoke-GmsaRemote $Computer $script:GmsaHostLaunch @($Name, $Wrap, $Log, $Done, $user, $pw, $script:GmsaRunAsCs, (($TimeoutMin + 5) * 60000)) | Out-Null
}
# Before a host is rebooted or changed: does the launcher work there (password, batch logon right, a Kerberos TGT)?
function Test-GmsaLiveHostTask { param([string]$Computer)
  if (-not $script:LiveHostCred) { throw 'the on-host steps need the server admin account''s password (asked for at the start of apply, or -HostCredential)' }
  $n = 'precheck'
  try { Invoke-GmsaRemote $Computer { $true } | Out-Null } catch {}   # the account for this host (another one if the server admin is refused)
  Invoke-GmsaRemote $Computer { $d = 'C:\Windows\Temp\gmsactl'; New-Item -ItemType Directory -Force $d | Out-Null
    Remove-Item "$d\precheck.log", "$d\precheck.done" -Force -ErrorAction SilentlyContinue
    Set-Content -Path "$d\run-precheck.ps1" -Encoding UTF8 -Value @'
$t = (klist tgt 2>&1 | Out-String)
$g = @([Security.Principal.WindowsIdentity]::GetCurrent().Groups | ForEach-Object { $_.Value })
$lt = if ($g -contains 'S-1-5-3') { 'batch' } elseif ($g -contains 'S-1-5-2') { 'network' } else { 'other' }
$el = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
"PRECHECK user=$(whoami) logon=$lt elevated=$el tgt=$(if ($t -match 'krbtgt') { 'yes' } else { 'no' })" | Set-Content 'C:\Windows\Temp\gmsactl\precheck.log'
Set-Content 'C:\Windows\Temp\gmsactl\precheck.done' 'done'
'@ } | Out-Null
  Start-GmsaLiveHostTask $Computer $n 'C:\Windows\Temp\gmsactl\run-precheck.ps1' 'C:\Windows\Temp\gmsactl\precheck.log' 'C:\Windows\Temp\gmsactl\precheck.done' 2
  $t = (Get-Date).AddSeconds(90); $r = ''
  do { Start-Sleep -Seconds 3; $r = [string](Invoke-GmsaRemote $Computer { if (Test-Path 'C:\Windows\Temp\gmsactl\precheck.done') { Get-Content 'C:\Windows\Temp\gmsactl\precheck.log' -Raw } }) } while (-not $r -and (Get-Date) -lt $t)
  try { Invoke-GmsaRemote $Computer $script:GmsaHostLaunchCleanup @($n) | Out-Null; Invoke-GmsaRemote $Computer { Remove-Item 'C:\Windows\Temp\gmsactl\precheck.*', 'C:\Windows\Temp\gmsactl\run-precheck.ps1' -Force -ErrorAction SilentlyContinue } | Out-Null } catch {}
  return (Resolve-GmsaPrecheckText $Computer $r)
}
# The precheck task's log line judged: the text when the worker can start there, else a terminating error.
function Resolve-GmsaPrecheckText { param([string]$Computer, [string]$r)
  if (-not $r) { throw "${Computer}: the on-host task under $((Get-GmsaHostCredFor $Computer).UserName) did not start within 90 s" }
  if ($r -match 'LAUNCH FAILED: (.*)') { $m = $Matches[1].Trim()
    if ($m -match 'user name or password is incorrect|unknown user name or bad password') { throw [System.Security.Authentication.InvalidCredentialException]::new("${Computer}: the server admin password was refused: $m") }
    throw "${Computer}: cannot start a task under $((Get-GmsaHostCredFor $Computer).UserName): $m" }
  if ($r -match 'elevated=False') { throw "${Computer}: a task under $((Get-GmsaHostCredFor $Computer).UserName) does not run as an administrator ($($r.Trim())): the account must be a local administrator there" }
  if ($r -notmatch 'tgt=yes') { throw "${Computer}: a task under $((Get-GmsaHostCredFor $Computer).UserName) has no Kerberos ticket ($($r.Trim())); ServerConfigurator /register would fail" }
  return $r.Trim()
}
# The same check on many hosts at once (one after another, each host can take up to 90 s). Each host
# gets one WinRM job that writes the precheck script, launches it as the server admin, waits on the host for it
# and cleans up; at most $Throttle at a time. Returns host -> @{ Text } or @{ Error; Retry } -- Retry: the job
# could not reach or sign in to the host, so the caller runs the one-host check there (account fallback,
# password asked again), which this batch cannot do.
function Test-GmsaLiveHostTasks { param([string[]]$Computers, [int]$Throttle = 20)
  if (-not $script:LiveHostCred) { throw 'the on-host steps need the server admin account''s password (asked for at the start of apply, or -HostCredential)' }
  $remote = { param($launchText, $cleanText, $user, $pw, $cs)
    $d = 'C:\Windows\Temp\gmsactl'; New-Item -ItemType Directory -Force $d | Out-Null
    Remove-Item "$d\precheck.log", "$d\precheck.done" -Force -ErrorAction SilentlyContinue
    Set-Content -Path "$d\run-precheck.ps1" -Encoding UTF8 -Value @'
$t = (klist tgt 2>&1 | Out-String)
$g = @([Security.Principal.WindowsIdentity]::GetCurrent().Groups | ForEach-Object { $_.Value })
$lt = if ($g -contains 'S-1-5-3') { 'batch' } elseif ($g -contains 'S-1-5-2') { 'network' } else { 'other' }
$el = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
"PRECHECK user=$(whoami) logon=$lt elevated=$el tgt=$(if ($t -match 'krbtgt') { 'yes' } else { 'no' })" | Set-Content 'C:\Windows\Temp\gmsactl\precheck.log'
Set-Content 'C:\Windows\Temp\gmsactl\precheck.done' 'done'
'@
    & ([scriptblock]::Create($launchText)) 'precheck' "$d\run-precheck.ps1" "$d\precheck.log" "$d\precheck.done" $user $pw $cs (7 * 60000)
    $t = (Get-Date).AddSeconds(90); $r = ''
    do { Start-Sleep -Seconds 2; if (Test-Path "$d\precheck.done") { $r = [string](Get-Content "$d\precheck.log" -Raw) } } while (-not $r -and (Get-Date) -lt $t)
    try { & ([scriptblock]::Create($cleanText)) 'precheck'; Remove-Item "$d\precheck.*", "$d\run-precheck.ps1" -Force -ErrorAction SilentlyContinue } catch {}
    "PRECHECK-RESULT:$r" }
  $out = @{}; $jobs = @{}; $queue = New-Object System.Collections.Queue; foreach ($c in @($Computers)) { $queue.Enqueue($c) }
  $launch = $script:GmsaHostLaunch.ToString(); $clean = $script:GmsaHostLaunchCleanup.ToString()
  $n = @($Computers).Count; $done = 0; $hb = New-GmsaHeartbeat "the worker check on $n host(s)" 30
  while ($queue.Count -or $jobs.Count) {
    while ($queue.Count -and $jobs.Count -lt $Throttle) {
      $c = [string]$queue.Dequeue(); $hk = ((($c -split '\.')[0])).ToUpperInvariant()
      $hc = Get-GmsaHostCredFor $c
      if (-not $hc -and $script:LiveHostCredFor.ContainsKey($hk)) { $hc = Get-GmsaLoggedOnCredential; if ($hc) { $script:LiveHostCredFor[$hk] = [pscustomobject]@{ Cred = $hc } } }
      if (-not $hc) { $out[$c] = @{ Error = "${c}: no password for the on-host task"; Retry = $true }; continue }
      try { $a = Get-GmsaCimArgs $c
            $jobs[$c] = Invoke-Command @a -AsJob -ScriptBlock $remote -ArgumentList @($launch, $clean, $hc.UserName, $hc.GetNetworkCredential().Password, $script:GmsaRunAsCs) }
      catch { $out[$c] = @{ Error = $_.Exception.Message; Retry = $true } } }
    $fin = @($jobs.Keys | Where-Object { $jobs[$_].State -in 'Completed', 'Failed', 'Stopped' })
    foreach ($c in $fin) {
      $j = $jobs[$c]; $jobs.Remove($c); $done++
      $txt = ''; $err = ''
      try { $txt = [string](@(Receive-Job $j -ErrorAction Stop) | Where-Object { [string]$_ -like 'PRECHECK-RESULT:*' } | Select-Object -Last 1) } catch { $err = $_.Exception.Message }
      if (-not $err -and $j.State -eq 'Failed') { $err = [string]$j.ChildJobs[0].JobStateInfo.Reason.Message }
      Remove-Job $j -Force -ErrorAction SilentlyContinue
      if ($err -or -not $txt) { $out[$c] = @{ Error = $(if ($err) { $err } else { 'no answer from the WinRM job' }); Retry = $true }; continue }
      try { $out[$c] = @{ Text = (Resolve-GmsaPrecheckText $c ($txt -replace '^PRECHECK-RESULT:', '')) } }
      catch { $out[$c] = @{ Error = $_.Exception.Message; Retry = ($_.Exception -is [System.Security.Authentication.InvalidCredentialException]) } } }
    if ($jobs.Count) { Start-Sleep -Milliseconds 500; Write-GmsaHeartbeat $hb }
  }
  return $out
}
# Run a script on a Milestone server as a scheduled task under the server admin account (a WinRM second hop
# would make ServerConfigurator /register fail with 401), wait for it with a progress line, return log lines.
function Invoke-GmsaLiveTask {
  param([string]$Computer, [string]$Content, [string]$Name, [string]$Arguments, [string]$What, [string]$Pattern, [int]$TimeoutMin = 20)
  if (-not $script:LiveHostCred) { throw "the $What runs as a scheduled task on $Computer, which needs a password: give the server admin account (asked for at the start of apply, or -HostCredential)" }
  Invoke-GmsaRemote $Computer { param($content, $name, $arguments)
    $dir = 'C:\Windows\Temp\gmsactl'; New-Item -ItemType Directory -Force $dir | Out-Null
    $script = "$dir\$name.ps1"; $wrap = "$dir\run-$name.ps1"; $log = "$dir\$name.log"; $done = "$dir\$name.done"
    Remove-Item $done, $log -Force -ErrorAction SilentlyContinue
    Set-Content -Path $script -Value $content -Encoding UTF8
    Set-Content -Path $wrap -Encoding UTF8 -Value @"
`$ErrorActionPreference='Continue'
Start-Transcript -Path '$log' -Force | Out-Null
& '$script' $arguments
Stop-Transcript | Out-Null
Set-Content -Path '$done' -Value 'done'
"@
  } @($Content, $Name, $Arguments) | Out-Null
  Start-GmsaLiveHostTask $Computer $Name "C:\Windows\Temp\gmsactl\run-$Name.ps1" "C:\Windows\Temp\gmsactl\$Name.log" "C:\Windows\Temp\gmsactl\$Name.done" $TimeoutMin
  $deadline = (Get-Date).AddMinutes($TimeoutMin); $ok = $false
  $hb = New-GmsaHeartbeat "$What on $Computer" 60 $TimeoutMin
  do { Start-Sleep -Seconds 10; Write-GmsaHeartbeat $hb; try { $ok = [bool](Invoke-GmsaRemote $Computer { param($n) Test-Path "C:\Windows\Temp\gmsactl\$n.done" } @($Name)) } catch { $ok = $false } } while (-not $ok -and (Get-Date) -lt $deadline)
  $log = ''; try { $log = [string](Invoke-GmsaRemote $Computer { param($n) if (Test-Path "C:\Windows\Temp\gmsactl\$n.log") { Get-Content "C:\Windows\Temp\gmsactl\$n.log" -Raw } } @($Name)) } catch {}
  try { Invoke-GmsaRemote $Computer $script:GmsaHostLaunchCleanup @($Name) | Out-Null } catch {}
  if ($log -match 'LAUNCH FAILED: ([^\r\n]*)') { throw "$What on ${Computer}: could not start under $((Get-GmsaHostCredFor $Computer).UserName): $($Matches[1])" }
  if (-not $ok) { throw "$What on $Computer did not finish within $TimeoutMin min" }
  return @($log -split "`r?`n" | Where-Object { $_ -match $Pattern })
}

# Move Milestone services that need no domain identity (Mobile Server, Data Collector) on a host that is not
# converted to a gMSA back to NETWORK SERVICE, Milestone's default: no password, no interactive logon, the
# computer account on the network. Same re-plumbing as the gMSA worker, for NETWORK SERVICE: URL reservations
# and certificate keys the old account held, the component's ProgramData folder, Performance Monitor Users
# (Data Collector), and the Data Collector's client secret (bound to the old account; it registers again
# after ServerConfigurator /register). The Mobile Server has no client secret.
$script:GmsaNetSvcWorker = @'
param([string]$Services, [string]$StoragePaths = '')
$ErrorActionPreference = 'Stop'
function Log($m) { Write-Host ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $m) }
$ns = 'NT AUTHORITY\NetworkService'; $nsSid = 'S-1-5-20'
$names = @($Services -split ';' | Where-Object { $_ })
$svcs = @(Get-CimInstance Win32_Service | Where-Object { $names -contains $_.DisplayName })
if (-not $svcs) { Log 'FAILED: none of the services found'; return }
$old = @($svcs | ForEach-Object { [string]$_.StartName } | Where-Object { $_ -and $_ -notmatch '(?i)networkservice|network service' } | Sort-Object -Unique)
$oldSids = @(foreach ($o in $old) { try { ([Security.Principal.NTAccount]$o).Translate([Security.Principal.SecurityIdentifier]).Value } catch { Log "  could not resolve $o" } })
Log ("services: {0}; from: {1}" -f (($svcs | ForEach-Object { $_.DisplayName }) -join ', '), ($old -join ', '))
# 1 URL reservations held by the old account -> add NETWORK SERVICE (same mask)
$url = $null; $map = @{}
foreach ($ln in (& netsh http show urlacl)) { if ($ln -match 'Reserved URL\s*:\s*(\S+)') { $url = $Matches[1] } elseif ($ln -match 'SDDL:\s*(\S+)' -and $url) { $map[$url] = $Matches[1]; $url = $null } }
foreach ($u in @($map.Keys)) { $sddl = $map[$u]
  foreach ($os in $oldSids) { if ($sddl -match ('\(A;;(G[AX]);;;' + [regex]::Escape($os) + '\)') -and $sddl -notmatch ';;;NS\)') {
      $new = $sddl -replace '(D:)', "`$1(A;;$($Matches[1]);;;NS)"
      & netsh http delete urlacl url=$u | Out-Null; $r = & netsh http add urlacl url=$u sddl=$new 2>&1
      if ($LASTEXITCODE -ne 0) { & netsh http add urlacl url=$u sddl=$sddl | Out-Null; Log "  urlacl $u FAILED ($r), restored" } else { Log "  urlacl $u +NETWORK SERVICE" }
      break } } }
# 2 certificate private keys the old account can read -> NETWORK SERVICE read
foreach ($c in (Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue)) {
  $paths = @()
  try { $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($c); if ($rsa -and $rsa.Key.UniqueName) { $paths += Join-Path "$env:ProgramData\Microsoft\Crypto\Keys" $rsa.Key.UniqueName } } catch {}
  try { if ($c.PrivateKey -and $c.PrivateKey.CspKeyContainerInfo.UniqueKeyContainerName) { $paths += Join-Path "$env:ProgramData\Microsoft\Crypto\RSA\MachineKeys" $c.PrivateKey.CspKeyContainerInfo.UniqueKeyContainerName } } catch {}
  foreach ($p in ($paths | Select-Object -Unique)) { if (Test-Path $p) {
      $acl = (Get-Acl $p).Access | ForEach-Object { try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch {} }
      if (@($acl | Where-Object { $oldSids -contains $_ }).Count) { & icacls $p /grant '*S-1-5-20:R' | Out-Null; Log "  certificate key $($c.Subject): +R NETWORK SERVICE" } } } }
# 3 the component folders
$dirs = @{ 'Milestone XProtect Mobile Server' = 'C:\ProgramData\Milestone\XProtect Mobile Server'; 'Milestone XProtect Data Collector Server' = 'C:\ProgramData\Milestone\XProtect Data Collector Server'
           'Milestone XProtect Recording Server' = 'C:\ProgramData\Milestone\XProtect Recording Server'; 'Milestone XProtect Failover Server' = 'C:\ProgramData\Milestone\XProtect Failover Server' }
foreach ($s in $svcs) { $d = $dirs[$s.DisplayName]; if ($d -and (Test-Path $d)) { & icacls $d /grant '*S-1-5-20:(OI)(CI)M' /T /C /Q | Out-Null; Log "  $d +Modify NETWORK SERVICE" } }
# the recorder's own local storage (live database, local archives): NETWORK SERVICE needs Modify like any account
foreach ($p in @($StoragePaths -split ';' | Where-Object { $_ })) { if (Test-Path -LiteralPath $p) { & icacls $p /grant '*S-1-5-20:(OI)(CI)M' /C /Q | Out-Null; Log "  $p +Modify NETWORK SERVICE (rc=$LASTEXITCODE)" } else { Log "  $p not found (skipped)" } }
$dc = @($svcs | Where-Object { $_.DisplayName -eq 'Milestone XProtect Data Collector Server' })
if ($dc) {
  foreach ($grp in 'Performance Monitor Users', 'Performance Log Users') { $r = & cmd /c "net localgroup `"$grp`" `"$ns`" /add 2>&1"; if ($LASTEXITCODE -eq 0 -or $r -match '1378|already') { Log "  NETWORK SERVICE in $grp" } }
}
# 4 stop, change the account, reset the Data Collector's secret
foreach ($s in $svcs) { Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue }
foreach ($s in $svcs) { $r = Invoke-CimMethod -InputObject $s -MethodName Change -Arguments @{ StartName = $ns; StartPassword = ''; DesktopInteract = $false }; Log ("  {0}: Change -> NETWORK SERVICE rc={1}" -f $s.DisplayName, $r.ReturnValue) }
# client secrets are bound to the account that wrote them: set aside, ServerConfigurator /register writes new ones
$secrets = @{ 'Milestone XProtect Data Collector Server' = 'C:\ProgramData\Milestone\XProtect Data Collector Server\idp.sec'
              'Milestone XProtect Recording Server' = 'C:\ProgramData\Milestone\XProtect Recording Server\Secure\idp.sec'
              'Milestone XProtect Failover Server' = 'C:\ProgramData\Milestone\XProtect Failover Server\Secure\idp.sec' }
$reg = $false
foreach ($s in $svcs) { $f = $secrets[$s.DisplayName]; if ($f) { $reg = $true
  if (Test-Path $f) { $bak = "$f.pre-netsvc-$(Get-Date -Format yyyyMMddHHmmss).bak"; Copy-Item $f $bak -Force; Remove-Item $f -Force; Log "  $($s.DisplayName) secret set aside ($bak)" } } }
if ($reg) {
  $sc = 'C:\Program Files\Milestone\Server Configurator\ServerConfigurator.exe'
  if (Test-Path $sc) { $p = Start-Process -FilePath $sc -ArgumentList '/register', '/quiet' -NoNewWindow -PassThru; if (-not $p.WaitForExit(150000)) { $p.Kill(); Log '  ServerConfigurator /register timed out' } else { Log '  ServerConfigurator /register returned' } }
}
# a failover host's Recording Server is its standby: the Failover Server starts it when it takes over
$isFo = [bool]@($svcs | Where-Object { $_.DisplayName -eq 'Milestone XProtect Failover Server' })
foreach ($s in $svcs) { if ($isFo -and $s.DisplayName -eq 'Milestone XProtect Recording Server') { continue }
  if ($s.StartMode -eq 'Disabled') { continue }
  try { Start-Service -Name $s.Name -ErrorAction Stop } catch { Log "  start $($s.DisplayName): $($_.Exception.Message)" } }
Start-Sleep -Seconds 45
foreach ($s in $svcs) { $x = Get-CimInstance Win32_Service -Filter "Name='$($s.Name)'"; Log ("  RESULT {0} = {1}/{2}" -f $x.DisplayName, $x.StartName, $x.State) }
Log 'DONE'
'@
# The Mobile Server's own sign-in. Tested (XProtect 2024 R2, Mobile Server on the Management Server host and on a
# separate host):
#   - each client user is signed in to the Management Server with that user's own credentials (Mobile Server log:
#     MultiUserEnvironment.LoginUserContext); what a user sees is decided by the user's roles, not by this identity;
#   - the service identity must still be a VMS user (not one: VMO61008 / IDP invalid_client, no channels open);
#   - it does NOT need the Administrators role: a role with only Management Server Connect + Read + Edit (the set
#     in Milestone's Mobile Server manual) runs clean. Without Read it cannot read the server-log options (falls
#     back to defaults); without Edit it cannot write its own registration (RegisteredServers), so the Management
#     Client never lists a new Mobile Server;
#   - the identity is NETWORK SERVICE (S-1-5-20) on the Management Server host and the host's computer account
#     elsewhere; the per-service SID (NT SERVICE\...) is refused (VMO61008);
#   - adding the member needs no IDP / Management Server application-pool recycle (only the Administrators
#     path did: the IDP caches its admin list).
$script:GmsaMobileRoleName  = 'Mobile Server service'
$script:GmsaMobileRolePerms = @('CONNECT', 'GENERIC_READ', 'GENERIC_WRITE')
function Get-GmsaMobileIdentity {
  param([string]$HostName, [string]$ManagementServer, [string]$Domain)
  if ((Get-GmsaShortName $HostName) -eq (Get-GmsaShortName $ManagementServer)) { return [pscustomobject]@{ Name = 'NT AUTHORITY\NetworkService'; Sid = 'S-1-5-20' } }
  $n = "$Domain\$(Get-GmsaShortName $HostName)`$"
  $sid = ([Security.Principal.NTAccount]$n).Translate([Security.Principal.SecurityIdentifier]).Value
  return [pscustomobject]@{ Name = $n; Sid = $sid }
}
# A service identity in a narrow Milestone role (MilestonePSTools, so the change is in Milestone's audit log).
# Shared by the Mobile Server (phase 6) and the failover gMSAs (phase 3).
# Every Milestone role and its members, read ONCE per run and kept (reading all roles and their
# members can take 4-6 min on a large installation; done for each failover gMSA it would cost hours in apply and verify).
# Kept per Management Server; a member gmsactl adds is added to it; verify reads it afresh once (RoleCacheReset).
$script:LiveRoleIndex = $null
function Get-GmsaLiveRoleIndex { param([switch]$Refresh)
  if (-not $script:LiveConnectedTo) { throw 'not logged in to the Management Server' }
  $ix = $script:LiveRoleIndex
  if (-not $Refresh -and $ix -and $ix.Ms -eq $script:LiveConnectedTo) { return $ix }
  $t0 = Get-Date
  $roles = @(Get-VmsRole -ErrorAction Stop)
  $by = @{}; $members = 0
  foreach ($role in $roles) {
    $n = [string](Get-GmsaProp $role 'Name'); $adm = [string](Get-GmsaProp $role 'RoleType') -match '^Admin'; $t1 = Get-Date
    foreach ($m in @(Get-VmsRoleMember -Role $role -ErrorAction SilentlyContinue)) {
      $sid = [string](Get-GmsaProp $m 'Sid'); if (-not $sid) { continue }; $members++
      if (-not $by.ContainsKey($sid)) { $by[$sid] = New-Object System.Collections.ArrayList }
      [void]$by[$sid].Add([pscustomobject]@{ Name = $n; Admin = $adm }) }
    $sec = ((Get-Date) - $t1).TotalSeconds; if ($sec -ge 2) { Write-GmsaTrace ("roles: members of '{0}' read in {1:N1} s" -f $n, $sec) } }
  Write-GmsaTrace ("roles: {0} role(s), {1} member(s) read in {2:N1} s (kept for this run)" -f $roles.Count, $members, ((Get-Date) - $t0).TotalSeconds)
  $script:LiveRoleIndex = @{ Ms = $script:LiveConnectedTo; Roles = $roles; BySid = $by; Configured = @{} }
  return $script:LiveRoleIndex
}
function Get-GmsaLiveRoleState {
  param([string]$Sid, [string]$RoleName)
  $ix = Get-GmsaLiveRoleIndex
  $e = if ($Sid -and $ix.BySid.ContainsKey($Sid)) { @($ix.BySid[$Sid]) } else { @() }
  $in = @($e | ForEach-Object { $_.Name }); $admin = @($e | Where-Object { $_.Admin } | ForEach-Object { $_.Name })
  return [pscustomobject]@{ Roles = $in; Admin = $admin; InRole = ($in -contains $RoleName) }
}
function Grant-GmsaLiveServiceRole {
  param([string]$RoleName, [string[]]$Perms, [string]$Description, [string]$Name, [string]$Sid, [string]$Who)
  $ix = Get-GmsaLiveRoleIndex
  $lines = @()
  $role = @($ix.Roles) | Where-Object { [string](Get-GmsaProp $_ 'Name') -eq $RoleName } | Select-Object -First 1
  if (-not $role) {
    $role = New-VmsRole -Name $RoleName -Description $Description -ErrorAction Stop
    $ix.Roles = @($ix.Roles) + @($role)
    $lines += "created Milestone role '$RoleName'"
  }
  # the role's own settings: checked once per run (they do not change between the hosts of one run)
  if (-not $ix.Configured.ContainsKey($RoleName)) {
    Set-VmsRole -Role $role -AllowSmartClientLogOn:$false -AllowMobileClientLogOn:$false -AllowWebClientLogOn:$false -ErrorAction Stop
    $ms = Get-VmsRoleOverallSecurity -Role $role -SecurityNamespace 'Management Server' -ErrorAction Stop
    $set = @{}; foreach ($k in $Perms) { if ([string]$ms[$k] -ne 'Allow') { $set[$k] = 'Allow' } }
    if ($set.Count) { Set-VmsRoleOverallSecurity -Role $role -SecurityNamespace $ms.SecurityNamespace -Permissions $set -ErrorAction Stop; $lines += "role permissions set: Management Server $(@($set.Keys | Sort-Object) -join ', ')" }
    $extra = @($ms.Keys | Where-Object { $_ -notin @('Role', 'DisplayName', 'SecurityNamespace') + $Perms -and [string]$ms[$_] -eq 'Allow' })
    if ($extra) { $lines += "WARNING: role '$RoleName' also allows Management Server $($extra -join ', ') (not needed by the $Who; left as found)" }
    $ix.Configured[$RoleName] = $true
  }
  $st = Get-GmsaLiveRoleState $Sid $RoleName
  if (-not $st.InRole) {
    Add-VmsRoleMember -Role $role -Sid $Sid -ErrorAction Stop; $lines += "$Name added to role '$RoleName' (not an administrator)"
    if (-not $ix.BySid.ContainsKey($Sid)) { $ix.BySid[$Sid] = New-Object System.Collections.ArrayList }
    [void]$ix.BySid[$Sid].Add([pscustomobject]@{ Name = $RoleName; Admin = $false })
  }
  else { $lines += "$Name already in role '$RoleName'" }
  if ($st.Admin) { $lines += "NOTE: $Name is also in $($st.Admin -join ', '): left as found; the $Who does not need it" }
  return $lines
}
function Get-GmsaLiveMobileRoleState { param([string]$Sid)
  $st = Get-GmsaLiveRoleState $Sid $script:GmsaMobileRoleName; $st | Add-Member -NotePropertyName InMobileRole -NotePropertyValue $st.InRole -PassThru }
function Grant-GmsaLiveMobileRole { param([string]$Name, [string]$Sid)
  Grant-GmsaLiveServiceRole -RoleName $script:GmsaMobileRoleName -Perms $script:GmsaMobileRolePerms -Name $Name -Sid $Sid -Who 'Mobile Server (other services on that host may use it)' `
    -Description 'Service identity of the XProtect Mobile Server(s): Management Server Connect, Read, Edit only. Created by gmsactl.' }

# Failover gMSAs (apply phase 3): a role with Management Server Connect only and no client logon, never
# Administrators. Tested (XProtect 2024 R2, failover group of one): a failover Failover Server signs in with its own IDP client
# secret (client_credentials, client "Failover Server"); with its gMSA in this role, and also in no role at all,
# it watched its primaries, re-registered (secret deleted + ServerConfigurator /register by the server admin),
# took over a primary (complete configuration and device loaded from the Management Server) and failed back.
# The role is kept so the gMSA is a VMS user should the Failover Server ever sign in with Windows credentials.
$script:GmsaFailoverRoleName  = 'Failover Server service'
$script:GmsaFailoverRolePerms = @('CONNECT')
function Grant-GmsaLiveFailoverRole { param([string]$Gmsa)
  $sid = Get-GmsaLiveGmsaSid $Gmsa
  Grant-GmsaLiveServiceRole -RoleName $script:GmsaFailoverRoleName -Perms $script:GmsaFailoverRolePerms -Name $Gmsa -Sid $sid -Who 'Failover Server' `
    -Description 'Service identities (gMSAs) of failover recording servers: Management Server Connect only. Created by gmsactl.' }
function Get-GmsaLiveFailoverRoleState { param([string]$Gmsa)
  $st = Get-GmsaLiveRoleState (Get-GmsaLiveGmsaSid $Gmsa) $script:GmsaFailoverRoleName; $st | Add-Member -NotePropertyName Identity -NotePropertyValue $Gmsa -PassThru }
# Fire and forget, a failed conversion whose old account's password was not given (running on the
# local network account is better than staying stopped): the host's services that are on the gMSA are moved to NETWORK
# SERVICE (Milestone's default) -- "Log on as a service" for it on the host, a failover host's computer account in the
# role 'Failover Server service', the same re-plumbing as the NETWORK SERVICE worker plus the recorder's local storage
# and new client secrets (/register as the server admin). On the network it is the computer account: file-server
# archives it has no rights on stay unreachable until the host is converted again.
function Set-GmsaLiveNetSvcFallback {
  param([object]$Detail, [string]$Domain)
  $lines = @()
  try { $lines += "Log on as a service: $(Grant-GmsaLiveServiceLogon $Detail.Host 'S-1-5-20')" } catch { $lines += "Log on as a service for NETWORK SERVICE not granted: $($_.Exception.Message)" }
  if (@($Detail.Services) -contains 'Milestone XProtect Failover Server') {
    try { $lines += @(Grant-GmsaLiveFailoverRole "$Domain\$(Get-GmsaShortName $Detail.Host)`$") } catch { $lines += "role 'Failover Server service' for the computer account not set ($($_.Exception.Message)): the Failover Server may not sign in" } }
  $lines += @(Invoke-GmsaLiveTask -Computer $Detail.Host -Content $script:GmsaNetSvcWorker -Name 'netsvc' -Arguments "-Services '$((@($Detail.Services) -join ';') -replace "'", "''")' -StoragePaths '$((@($Detail.StoragePaths) -join ';') -replace "'", "''")'" -What 'NETWORK SERVICE fallback' -Pattern 'RESULT|FAILED|rc=|regist|secret|Modify|not found')
  return $lines
}
function Set-GmsaLiveNetworkService {
  param([object]$Detail, [string]$ManagementServer, [string]$Domain)
  $lines = @()
  $mobile = @($Detail.Services) -contains 'Milestone XProtect Mobile Server'
  if ($mobile) {
    $id = Get-GmsaMobileIdentity $Detail.Host $ManagementServer $Domain
    $lines += @(Grant-GmsaLiveMobileRole $id.Name $id.Sid)
  }
  $lines += @(Invoke-GmsaLiveTask -Computer $Detail.Host -Content $script:GmsaNetSvcWorker -Name 'netsvc' -Arguments "-Services '$((@($Detail.Services) -join ';') -replace "'", "''")'" -What 'NETWORK SERVICE change' -Pattern 'RESULT|FAILED|rc=|register|DONE' -TimeoutMin 10)
  if ($mobile) {
    # Running is not enough: the Mobile Server opens its channels only after signing in. Its ports are http.sys
    # listeners (owned by System, not by its process), so the proof is its own log line "Initialized HTTP
    # communication channel on port: N" written after this restart.
    $wait = { param([int]$Minutes)
      $mark = Invoke-GmsaRemote $Detail.Host { $d = 'C:\ProgramData\Milestone\XProtect Mobile Server\Logs'
        $f = Get-ChildItem $d -Filter 'MobileServer*.log' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        $n = if ($f) { @(Get-Content $f.FullName).Count } else { 0 }
        Restart-Service -DisplayName 'Milestone XProtect Mobile Server' -Force
        [pscustomobject]@{ File = $(if ($f) { $f.FullName } else { '' }); Lines = $n } }
      $deadline = (Get-Date).AddMinutes($Minutes); $p = ''; $den = $false
      $hb = New-GmsaHeartbeat "Mobile Server on $($Detail.Host) signing in and opening its channels" 30 $Minutes
      while ((Get-Date) -lt $deadline -and -not $p) {
        Start-Sleep -Seconds 10; Write-GmsaHeartbeat $hb
        $r = Invoke-GmsaRemote $Detail.Host { param($file, $skip)
          $d = 'C:\ProgramData\Milestone\XProtect Mobile Server\Logs'
          $f = Get-ChildItem $d -Filter 'MobileServer*.log' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
          $new = if ($f -and $f.FullName -eq $file) { @(Get-Content $f.FullName | Select-Object -Skip $skip) } elseif ($f) { @(Get-Content $f.FullName) } else { @() }
          $p = @($new | Where-Object { $_ -match 'Initialized HTTPS? communication channel on port:\s*(\d+)' } | ForEach-Object { if ($_ -match 'port:\s*(\d+)') { $Matches[1] } }) | Sort-Object -Unique
          $mip = Get-ChildItem 'C:\ProgramData\Milestone\MIPSDK' -Filter 'MIP*.log' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
          $den = [bool]($mip -and $mip.LastWriteTime -gt (Get-Date).AddMinutes(-1) -and (Get-Content $mip.FullName -Tail 20 | Select-String 'VMO61008'))
          [pscustomobject]@{ Ports = ($p -join ','); Denied = $den } } @($mark.File, $mark.Lines)
        $p = [string]$r.Ports; $den = [bool]$r.Denied
      }
      [pscustomobject]@{ Ports = $p; Denied = $den } }
    $lines += 'Mobile Server restarted'
    $w = & $wait 4
    if (-not $w.Ports -and $w.Denied) {
      # Fallback only: an IDP that still holds an old answer for this identity. In testing: never needed for the role
      # member; the Administrators path did need it.
      $rp = Invoke-GmsaRemote $ManagementServer { Import-Module WebAdministration -ErrorAction Stop
        @(Get-ChildItem IIS:\AppPools | Where-Object { $_.Name -in 'VideoOS IDP AppPool', 'VideoOS Management Server AppPool' } | ForEach-Object { Restart-WebAppPool -Name $_.Name; $_.Name }) }
      $lines += "sign-in still refused (VMO61008): recycled on ${ManagementServer}: $(@($rp) -join ', '); Mobile Server restarted again"
      Start-Sleep -Seconds 10
      $w = & $wait 4
    }
    if ($w.Ports) { $lines += "Mobile Server channels open on port(s) $($w.Ports)" }
    else { $lines += "FAILED: the Mobile Server runs but did not open its channels$(if ($w.Denied) { ' (the Management Server refuses its sign-in: VMO61008)' }); see C:\ProgramData\Milestone\XProtect Mobile Server\Logs and C:\ProgramData\Milestone\MIPSDK" }
  }
  return $lines
}

function Invoke-GmsaLiveWorker {
  param([string]$Computer, [string]$Gmsa, [string[]]$Leave = @(), [int]$TimeoutMin = 20, [switch]$NoWait)
  if (-not $script:LiveHostCred) { throw 'the conversion worker runs as a scheduled task, which needs a password: give the server admin account (-HostCredential, local administrator on the target) instead of the logged-on user' }
  $content = if (Get-Variable -Name GmsaEmbeddedWorker -Scope Script -ErrorAction SilentlyContinue) { $script:GmsaEmbeddedWorker } else { Get-Content -Raw -Path $script:LiveWorker }
  Invoke-GmsaRemote $Computer { param($content, $gmsa, $leave)
    $dir = 'C:\Windows\Temp\gmsactl'; New-Item -ItemType Directory -Force $dir | Out-Null
    $script = "$dir\apply-gmsa-deltas.ps1"; $wrap = "$dir\run-apply.ps1"; $log = "$dir\apply.log"; $done = "$dir\apply.done"
    Remove-Item $done, $log -Force -ErrorAction SilentlyContinue
    Set-Content -Path $script -Value $content -Encoding UTF8
    Set-Content -Path $wrap -Encoding UTF8 -Value @"
`$ErrorActionPreference='Continue'
Start-Transcript -Path '$log' -Force | Out-Null
& '$script' -Gmsa '$gmsa' -NoVmsAdmin -LeaveStopped '$leave'
Stop-Transcript | Out-Null
Set-Content -Path '$done' -Value 'done'
"@
  } @($content, $Gmsa, ((@($Leave) -join ';') -replace "'", "''")) | Out-Null
  Start-GmsaLiveHostTask $Computer 'apply' 'C:\Windows\Temp\gmsactl\run-apply.ps1' 'C:\Windows\Temp\gmsactl\apply.log' 'C:\Windows\Temp\gmsactl\apply.done' $TimeoutMin
  if ($NoWait) { return }
  return (Wait-GmsaLiveWorker $Computer $TimeoutMin)
}
# the conversion worker started by Invoke-GmsaLiveWorker -NoWait: wait for it, collect its log (several hosts'
# workers run at once and are waited for one after the other: the batch takes as long as the slowest)
function Wait-GmsaLiveWorker {
  param([string]$Computer, [int]$TimeoutMin = 20)
  $deadline = (Get-Date).AddMinutes($TimeoutMin); $ok = $false
  $hb = New-GmsaHeartbeat "conversion worker on $Computer (services restart, components register again)" 60 $TimeoutMin
  do { Start-Sleep -Seconds 10; Write-GmsaHeartbeat $hb; try { $ok = [bool](Invoke-GmsaRemote $Computer { Test-Path 'C:\Windows\Temp\gmsactl\apply.done' }) } catch { $ok = $false } } while (-not $ok -and (Get-Date) -lt $deadline)
  $log = ''; try { $log = [string](Invoke-GmsaRemote $Computer { if (Test-Path 'C:\Windows\Temp\gmsactl\apply.log') { Get-Content 'C:\Windows\Temp\gmsactl\apply.log' -Raw } }) } catch {}
  try { Invoke-GmsaRemote $Computer $script:GmsaHostLaunchCleanup @('apply') | Out-Null } catch {}
  if ($log -match 'LAUNCH FAILED: ([^\r\n]*)') { throw "conversion worker on ${Computer}: could not start under $((Get-GmsaHostCredFor $Computer).UserName): $($Matches[1])" }
  if (-not $ok) { throw "conversion worker on $Computer did not finish within $TimeoutMin min" }
  return @($log -split "`r?`n" | Where-Object { $_ -match 'REFUSING|rc=|secret|register|WARNING|ERROR|FAILED|failed|gMSA =|Access is denied|401|DONE|Exception' })
}
function Get-GmsaLiveMilestoneAccounts {
  param([string]$Computer)
  return @(Invoke-GmsaRemoteCached 'MilestoneAccounts' $Computer $script:GmsaMsAccountsScript | Select-Object DisplayName, StartName, State, StartMode)
}
$script:GmsaMsAccountsScript = { Get-CimInstance -ClassName Win32_Service -Filter "DisplayName like 'Milestone XProtect%'" |
           ForEach-Object { [pscustomobject]@{ DisplayName = $_.DisplayName; StartName = $_.StartName; State = $_.State; StartMode = $_.StartMode } } }

# --------------------------------------------------------------------------------------------------
# Start settings: automatic (not delayed) start and recovery restarts (svc-startup step, verify, rollback)
# --------------------------------------------------------------------------------------------------
# Runs ON a Milestone server (sent over WinRM as this function's body). -Mode read reports each named service's
# start settings; set gives every AUTOMATIC one plain automatic start (a delayed one is set back to automatic) and
# the recovery restarts; restore puts back the rows -Before (as read before set). A Manual service (a failover
# host's Recording Server, which its Failover Server starts) and a Disabled one are left alone.
# Observed in testing (Windows 11, XProtect 2024 R2, every domain controller blocked from the host at boot, cached
# logons on): a service on a gMSA logged on from the host's cached logon only in roughly the first two minutes
# after boot. A logon about 25 s after boot failed (7038 "the specified domain either does not exist or could not
# be contacted"), one at 40-90 s succeeded, and every logon from about 2.5 minutes on failed -- also with
# Automatic (Delayed Start), whose first attempt came about 2.5 minutes after boot, so delayed start kept the
# services stopped until a domain controller answered. Windows counts a failed logon as a failure (7031) and runs
# the recovery action: the first restart (60 s) falls inside the window. The installer's recovery actions are two
# restarts and then none; the third action here is a restart, which Windows repeats for every later failure, so
# a service that missed the window starts by itself once a domain controller answers. With CachedLogonsCount 0
# no logon succeeded: every row carries the host's value (CachedLogons) so that verify can say so.
function Invoke-GmsaStartupOnHost {
  param([string]$Mode, [string[]]$Names, [object[]]$Before = @(), [int]$ResetSec = 86400, [string]$Actions = 'restart/60000/restart/120000/restart/300000')
  $read = {
    param([string]$display)
    $s = Get-CimInstance Win32_Service -Filter ("DisplayName='{0}'" -f ($display -replace "'", "''"))
    if (-not $s) { return $null }
    $p = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)" -ErrorAction SilentlyContinue
    $delayed = [bool]($p -and $p.PSObject.Properties['DelayedAutostart'] -and [int]$p.DelayedAutostart -eq 1)
    # FailureActions (REG_BINARY): reset period, two 32-bit placeholders, action count, a placeholder, then
    # (type, delay ms) per action; type 0 none, 1 restart, 2 reboot, 3 run a command
    $reset = 0; $acts = @()
    if ($p -and $p.PSObject.Properties['FailureActions']) {
      $b = [byte[]]$p.FailureActions
      if ($b.Length -ge 20) {
        $reset = [BitConverter]::ToUInt32($b, 0); $n = [BitConverter]::ToUInt32($b, 12)
        for ($i = 0; $i -lt $n -and (28 + 8 * $i) -le $b.Length; $i++) {
          $t = [BitConverter]::ToUInt32($b, 20 + 8 * $i); $d = [BitConverter]::ToUInt32($b, 24 + 8 * $i)
          $w = switch ($t) { 1 { 'restart' } 2 { 'reboot' } 3 { 'run' } default { '""' } }
          $acts += "$w/$d" } } }
    [pscustomobject]@{ DisplayName = $display; Name = [string]$s.Name; StartMode = [string]$s.StartMode; State = [string]$s.State
                       Delayed = $delayed; Reset = [int64]$reset; Actions = ($acts -join '/'); CachedLogons = $cached }
  }
  $cached = ''; try { $cached = [string](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop).CachedLogonsCount } catch {}
  $sc = { param([string]$line) $o = @(& cmd.exe /c "sc.exe $line" 2>&1 | ForEach-Object { [string]$_ }); [pscustomobject]@{ Rc = $LASTEXITCODE; Text = (($o | Where-Object { $_ -match '\S' }) -join ' ').Trim() } }
  foreach ($n in @($Names)) {
    $r = & $read $n
    if (-not $r) { [pscustomobject]@{ DisplayName = $n; Result = 'MISSING'; Detail = 'service not found'; Before = $null; After = $null }; continue }
    if ($Mode -eq 'read') { [pscustomobject]@{ DisplayName = $n; Result = 'READ'; Detail = ''; Before = $r; After = $r }; continue }
    if ($Mode -eq 'set') {
      if ($r.StartMode -ne 'Auto') { [pscustomobject]@{ DisplayName = $n; Result = 'SKIPPED'; Detail = "start mode $($r.StartMode): left as it is"; Before = $r; After = $r }; continue }
      $msgs = @()
      if ($r.Delayed) { $x = & $sc "config `"$($r.Name)`" start= auto"; if ($x.Rc) { $msgs += "automatic start: rc=$($x.Rc) $($x.Text)" } }
      if ($r.Actions -ne $Actions -or $r.Reset -ne $ResetSec) { $x = & $sc "failure `"$($r.Name)`" reset= $ResetSec actions= $Actions"; if ($x.Rc) { $msgs += "recovery: rc=$($x.Rc) $($x.Text)" } }
      $a = & $read $n
      $res = if ($msgs) { 'FAILED' } elseif (-not $r.Delayed -and $r.Actions -eq $Actions -and $r.Reset -eq $ResetSec) { 'NO CHANGE' } else { 'OK' }
      [pscustomobject]@{ DisplayName = $n; Result = $res; Detail = ($msgs -join '; '); Before = $r; After = $a }; continue
    }
    if ($Mode -eq 'restore') {
      $b = @($Before | Where-Object { $_ -and [string]$_.DisplayName -eq $n }) | Select-Object -First 1
      if (-not $b) { [pscustomobject]@{ DisplayName = $n; Result = 'SKIPPED'; Detail = 'no recorded settings'; Before = $r; After = $r }; continue }
      $msgs = @()
      if ([string]$b.StartMode -eq 'Auto' -and [bool]$b.Delayed -and -not $r.Delayed) { $x = & $sc "config `"$($r.Name)`" start= delayed-auto"; if ($x.Rc) { $msgs += "start: rc=$($x.Rc) $($x.Text)" } }
      elseif ([string]$b.StartMode -eq 'Auto' -and -not [bool]$b.Delayed -and $r.Delayed) { $x = & $sc "config `"$($r.Name)`" start= auto"; if ($x.Rc) { $msgs += "start: rc=$($x.Rc) $($x.Text)" } }
      if ([string]$b.Actions -ne $r.Actions -or [int64]$b.Reset -ne $r.Reset) {
        $act = if ([string]$b.Actions) { [string]$b.Actions } else { '""' }
        $x = & $sc "failure `"$($r.Name)`" reset= $([int64]$b.Reset) actions= $act"; if ($x.Rc) { $msgs += "recovery: rc=$($x.Rc) $($x.Text)" } }
      $a = & $read $n
      [pscustomobject]@{ DisplayName = $n; Result = $(if ($msgs) { 'FAILED' } else { 'RESTORED' }); Detail = ($msgs -join '; '); Before = $r; After = $a }
    }
  }
}
function Invoke-GmsaLiveStartup { param([string]$Computer, [string]$Mode, [string[]]$Names, [object[]]$Before = @())
  return @(Invoke-GmsaRemote $Computer ${function:Invoke-GmsaStartupOnHost} @($Mode, [string[]]$Names, @($Before)))
}

# --------------------------------------------------------------------------------------------------
# Registration and Kerberos checks (lib/Registration.ps1, lib/Kerberos.ps1)
# --------------------------------------------------------------------------------------------------
# Runs ON a Milestone server (sent over WinRM as this function's body; the tests run it locally against a
# folder of sample logs). Reads each component's service, client secret and the log lines that show whether
# it is registered (observed with XProtect 2024 R2) -- Recording Server "Recording server '<name>' started" and, when
# the registration is broken, "... offline because its registration to the management server is broken" a few
# seconds later (the service keeps running); Failover Server "New state: <state>" and "Token successfully
# obtained from the authorization server" after each start; Data Collector "Successfully maintained live
# counters" about once a minute, "Retrying: RegisterDataCollectorServerCommand" while it cannot register.
# Times are returned in UTC ISO 8601; the logs carry their own UTC offset.
function Get-GmsaRegistrationFacts {
  param([string]$Root = 'C:\ProgramData\Milestone', [object[]]$Services = $null, [int]$Tail = 6000)
  function ConvertTo-GmsaLogTime([string]$Line) {
    if ($Line -match '^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?)([+-]\d\d:\d\d)') {
      try { return [DateTimeOffset]::Parse($Matches[1] + $Matches[2], [Globalization.CultureInfo]::InvariantCulture).UtcDateTime.ToString('o') } catch { return '' } }
    return ''
  }
  function Find-GmsaLastLine([string[]]$Lines, [string]$Pattern) {
    for ($i = $Lines.Count - 1; $i -ge 0; $i--) { if ($Lines[$i] -match $Pattern) { $m = $Matches; return [pscustomobject]@{ Time = (ConvertTo-GmsaLogTime $Lines[$i]); Text = ($Lines[$i] -replace '^\S+ \S+\s+\[\s*\d+\]\s*', '').Trim(); Match = $(if ($m.Count -gt 1) { [string]$m[1] } else { '' }) } } }
    return $null
  }
  function Read-GmsaLogTail([string]$Path) { if (Test-Path -LiteralPath $Path) { return [string[]]@(Get-Content -LiteralPath $Path -Tail $Tail -ErrorAction SilentlyContinue) }; return [string[]]@() }
  function Get-GmsaSecretFact([string]$Path) { if (Test-Path -LiteralPath $Path) { [pscustomobject]@{ Exists = $true; WrittenUtc = (Get-Item -LiteralPath $Path).LastWriteTimeUtc.ToString('o') } } else { [pscustomobject]@{ Exists = $false; WrittenUtc = '' } } }
  if ($null -eq $Services) {
    $Services = @(Get-CimInstance -ClassName Win32_Service -Filter "DisplayName like 'Milestone XProtect%'" | ForEach-Object {
      $st = ''; if ($_.ProcessId) { try { $st = (Get-Process -Id $_.ProcessId -ErrorAction Stop).StartTime.ToUniversalTime().ToString('o') } catch {} }
      [pscustomobject]@{ DisplayName = [string]$_.DisplayName; Name = [string]$_.Name; State = [string]$_.State; StartMode = [string]$_.StartMode; StartName = [string]$_.StartName; StartedUtc = $st } })
  }
  $rec = [string[]]@(Read-GmsaLogTail (Join-Path $Root 'XProtect Recording Server\Logs\RecorderEngine.log'))
  $fo  = [string[]]@(Read-GmsaLogTail (Join-Path $Root 'XProtect Failover Server\Logs\FailoverService.log'))
  $dc  = [string[]]@(Read-GmsaLogTail (Join-Path $Root 'XProtect Data Collector Server\Logs\DataCollectorEngine.log'))
  # each storage's state since the Recording Server last opened its media database (observed with XProtect 2024 R2:
  # 'Bank directory is unavailable "Local default" (path: C:\MediaDatabase)' at every start after the conversion --
  # the gMSA could not use the folder the old account created; the service ran and registered all the same)
  $banks = @(); $ix = -1
  for ($i = $rec.Count - 1; $i -ge 0; $i--) { if ($rec[$i] -match 'Initializing media database|Loading cached recording server configuration') { $ix = $i; break } }
  if ($ix -ge 0) { $seen = [ordered]@{}
    for ($i = $ix; $i -lt $rec.Count; $i++) { if ($rec[$i] -match 'Bank directory is (un)?available "(.*?)" \(path: (.*?)\)') {
      $seen[$Matches[2]] = [pscustomobject]@{ Name = $Matches[2]; Path = $Matches[3]; Available = (-not $Matches[1]); Time = (ConvertTo-GmsaLogTime $rec[$i]) } } }
    $banks = @($seen.Values) }
  [pscustomobject]@{
    NowUtc   = [DateTime]::UtcNow.ToString('o')
    Services = @($Services)
    Secrets  = [pscustomobject]@{
      Recording     = Get-GmsaSecretFact (Join-Path $Root 'XProtect Recording Server\Secure\idp.sec')
      Failover      = Get-GmsaSecretFact (Join-Path $Root 'XProtect Failover Server\Secure\idp.sec')
      DataCollector = Get-GmsaSecretFact (Join-Path $Root 'XProtect Data Collector Server\idp.sec') }
    Rec = [pscustomobject]@{
      Started     = Find-GmsaLastLine $rec "Recording server '(.+?)' started"
      Broken      = Find-GmsaLastLine $rec 'registration to the management server is broken'
      SecretError = Find-GmsaLastLine $rec '(secret was not found|decrypting secret|Cannot find the secret|invalid_client)'
      Banks       = @($banks) }
    Fo = [pscustomobject]@{
      State    = Find-GmsaLastLine $fo 'New state: (\S+)'
      Starting = Find-GmsaLastLine $fo 'New state: Starting'
      Failover = Find-GmsaLastLine $fo 'New state: Failover'
      Token    = Find-GmsaLastLine $fo '(Token successfully obtained|New token has been obtained)'
      # observed with XProtect 2023 R2: "Failed to obtain a new token from Identity Provider" after each start for
      # days before any conversion; after it, "The current account does not have sufficient permissions ..." every 10 s
      Fatal    = Find-GmsaLastLine $fo '(FatalError|Cannot find the secret|decrypting secret|invalid_client|Failed to obtain a new token|Failed to get token|does not have sufficient permissions)' }
    Dc = [pscustomobject]@{
      Ok    = Find-GmsaLastLine $dc '(Successfully maintained live counters|Successfully applied new configuration)'
      Retry = Find-GmsaLastLine $dc 'Retrying: RegisterDataCollectorServerCommand'
      Error = Find-GmsaLastLine $dc '\]\s+ERROR\s' }
  }
}
# Runs ON a Milestone server: who holds "Log on as a service" now (and the deny right), whether Group Policy
# defines it (RSoP: the winning GPO's name), each Milestone service account's SID, and the logon failures the
# Service Control Manager logged (7041, 7 days). A gMSA can lose the right after
# conversion; every restart then fails "Cannot start service" (7041 "not been granted the requested logon type").
function Get-GmsaLogonRightFacts {
  $f = "$env:TEMP\gmsactl-ur-$([guid]::NewGuid().ToString('N')).cfg"
  & secedit.exe /export /cfg $f /areas USER_RIGHTS | Out-Null
  $lines = @(Get-Content $f -ErrorAction SilentlyContinue); Remove-Item $f -Force -ErrorAction SilentlyContinue
  $list = { param($name) $l = $lines | Where-Object { $_ -match "^$name\s*=" } | Select-Object -First 1
    if (-not $l) { return @() }; @((($l -split '=', 2)[1]) -split ',' | ForEach-Object { $_.Trim().TrimStart('*') } | Where-Object { $_ }) }
  $gpo = { param($right) $r = Get-CimInstance -Namespace root\rsop\computer -ClassName RSOP_UserPrivilegeRight -Filter "UserRight='$right' AND precedence=1" -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $r) { return '' }; $n = ''; try { $g = Get-CimInstance -Namespace root\rsop\computer -ClassName RSOP_GPO -Filter "id='$($r.GPOID)'" -ErrorAction Stop | Select-Object -First 1; if ($g) { $n = [string]$g.name } } catch {}
    if ($n) { $n } else { [string]$r.GPOID } }
  $acc = @{}
  foreach ($s in @(Get-CimInstance Win32_Service -Filter "DisplayName like 'Milestone XProtect%'")) {
    $n = [string]$s.StartName; if (-not $n -or $n -match '(?i)^(LocalSystem|NT AUTHORITY\\|NT SERVICE\\)') { continue }
    if (-not $acc.ContainsKey($n)) { $sid = ''; try { $sid = (New-Object Security.Principal.NTAccount($n)).Translate([Security.Principal.SecurityIdentifier]).Value } catch {}
                                     $acc[$n] = [pscustomobject]@{ Account = $n; Sid = $sid; Services = @() } }
    $acc[$n].Services += [string]$s.DisplayName }
  $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7041; StartTime = (Get-Date).AddDays(-7) } -MaxEvents 50 -ErrorAction SilentlyContinue |
          ForEach-Object { [pscustomobject]@{ Time = $_.TimeCreated.ToUniversalTime().ToString('o'); Text = (($_.Message -split "`r?`n") | Select-Object -First 1) } })
  # the defining GPO's own list (RSoP names -> SIDs): a local grant shows in the effective list until the next refresh only
  $gpoAllow = @(); $r = Get-CimInstance -Namespace root\rsop\computer -ClassName RSOP_UserPrivilegeRight -Filter "UserRight='SeServiceLogonRight' AND precedence=1" -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($r) { $gpoAllow = @(foreach ($n in @($r.AccountList)) { if ([string]$n -match '^\*?S-1-') { ([string]$n).TrimStart('*') } else { try { (New-Object Security.Principal.NTAccount([string]$n)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { "unresolved:$n" } } }) }
  [pscustomobject]@{ Allow = @(& $list 'SeServiceLogonRight'); Deny = @(& $list 'SeDenyServiceLogonRight'); AllowGpo = (& $gpo 'SeServiceLogonRight'); DenyGpo = (& $gpo 'SeDenyServiceLogonRight')
                     GpoAllow = $gpoAllow; Accounts = @($acc.Values); Events = $ev }
}
function Get-GmsaLiveLogonRightFacts { param([string]$Computer)
  $f = Invoke-GmsaRemoteCached 'LogonRight' $Computer ${function:Get-GmsaLogonRightFacts}
  # groups the accounts are in (a right granted to a group counts): tokenGroups from AD
  foreach ($a in @($f.Accounts)) { $g = @(); try { Import-Module ActiveDirectory -ErrorAction Stop; $g = @(Get-GmsaLiveOldGroupSids @([string]$a.Account) (Get-GmsaLiveAdArgs)) } catch {}
    $a | Add-Member -NotePropertyName GroupSids -NotePropertyValue $g -Force }
  return $f
}
# Accounts in AD: SID and every group SID (tokenGroups), for "who holds Log on as a service and through what".
function Get-GmsaLiveRightAccounts { param([string[]]$Accounts)
  Import-Module ActiveDirectory -ErrorAction Stop
  $a = Get-GmsaLiveAdArgs
  @(foreach ($n in @($Accounts | Where-Object { $_ } | Sort-Object -Unique)) {
      $sam = (($n -split '\\')[-1]) -replace '@.*$', ''
      $o = Get-ADObject -LDAPFilter "(sAMAccountName=$(ConvertTo-GmsaLdapValue $sam))" -Properties objectSid @a | Select-Object -First 1
      if (-not $o) { continue }
      $g = @((Get-ADObject -Identity $o.DistinguishedName -Properties tokenGroups @a).tokenGroups | ForEach-Object { [string]$_.Value })
      [pscustomobject]@{ Account = $n; Sid = [string]$o.objectSid.Value; GroupSids = $g } })
}
# Names of SIDs that are domain groups (a right listed for a local or built-in group cannot be joined in AD).
function Get-GmsaLiveDomainGroups { param([string[]]$Sids)
  Import-Module ActiveDirectory -ErrorAction Stop
  $a = Get-GmsaLiveAdArgs
  @(foreach ($sid in @($Sids | Where-Object { $_ -match '^S-1-5-21-' } | Sort-Object -Unique)) {
      try { $g = Get-ADGroup -Identity $sid @a; [pscustomobject]@{ Sid = $sid; Name = "$($script:LiveNetBios)\$($g.SamAccountName)" -replace '^\\', ''; Dn = [string]$g.DistinguishedName } } catch {} })
}
# Add a gMSA to groups (by SID) that hold "Log on as a service" on its host. Returns one line per group.
function Add-GmsaLiveLogonGroups { param([object]$Detail)
  Import-Module ActiveDirectory -ErrorAction Stop
  $a = Get-GmsaLiveAdArgs
  $n = (([string]$Detail.Gmsa -split '\\')[-1]).TrimEnd('$')
  $gm = Get-ADServiceAccount -Identity $n -Properties MemberOf @a
  @(foreach ($sid in @($Detail.GroupSids)) {
      $g = Get-ADGroup -Identity $sid -Properties allowedAttributesEffective @a
      if (@($gm.MemberOf) -contains $g.DistinguishedName) { "$n`$ already in $($g.SamAccountName)"; continue }
      if (@($g.allowedAttributesEffective) -notcontains 'member') { throw "the AD account cannot add members to $($g.SamAccountName) ($($g.DistinguishedName)): it needs Write Members on that group (its owner or a Domain Admin can add $n`$ instead)" }
      Add-ADGroupMember -Identity $g -Members $gm @a
      "$n`$ added to $($g.SamAccountName)" })
}
# Grant "Log on as a service" on a host now (secedit, as the worker does). Group Policy that defines the right
# replaces the list at its next refresh.
function Grant-GmsaLiveServiceLogon { param([string]$Computer, [string]$Sid)
  return [string](Invoke-GmsaRemote $Computer { param($sid)
    $cfg = "$env:TEMP\gmsactl-slr-$([guid]::NewGuid().ToString('N')).cfg"; $db = "$env:TEMP\gmsactl-slr.sdb"
    & secedit.exe /export /cfg $cfg /areas USER_RIGHTS | Out-Null
    $c = @(Get-Content $cfg); $line = $c | Where-Object { $_ -match '^SeServiceLogonRight\s*=' } | Select-Object -First 1
    if ($line -and $line -match [regex]::Escape($sid)) { Remove-Item $cfg -Force; return 'already granted' }
    if ($line) { $c = $c -replace '^SeServiceLogonRight\s*=.*$', "$line,*$sid" }
    else { $i = [array]::IndexOf($c, ($c | Where-Object { $_ -match '^\[Privilege Rights\]' } | Select-Object -First 1)); if ($i -lt 0) { $c += '[Privilege Rights]'; $i = $c.Count - 1 }
           $c = @($c[0..$i]) + "SeServiceLogonRight = *$sid" + @(if ($i + 1 -lt $c.Count) { $c[($i + 1)..($c.Count - 1)] }) }
    $c | Set-Content $cfg -Encoding Unicode
    & secedit.exe /configure /db $db /cfg $cfg /areas USER_RIGHTS /quiet | Out-Null
    Remove-Item $cfg, $db -Force -ErrorAction SilentlyContinue
    'granted' } @($Sid))
}
# Runs ON a Milestone server: why each named service is not running, from the event logs of the last $Hours hours --
# the Service Control Manager (System: 7000 failed to start, 7009/7011 timeout, 7022/7023/7024 stopped with an error,
# 7031/7034 terminated, 7038/7041 logon) and the service executable's own crash (.NET Runtime: e.g. 1023 "You must
# install or update .NET"; Application Error 1000 with its exception code). One line per service, or nothing found.
function Get-GmsaServiceFailureFacts {
  param([string[]]$Names, [int]$Hours = 72)
  $since = (Get-Date).AddHours(-$Hours)
  $sys = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7000, 7009, 7011, 7022, 7023, 7024, 7031, 7034, 7038, 7041; StartTime = $since } -MaxEvents 400 -ErrorAction SilentlyContinue)
  $app = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = '.NET Runtime', 'Application Error', 'Application Hang'; StartTime = $since } -MaxEvents 400 -ErrorAction SilentlyContinue)
  $key = { param($e)
    $lines = @(($e.Message -split "`r?`n") | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $pick = @($lines | Where-Object { $_ -match '^(Message|Description|Exception Info|Exception code|Faulting module name):|You must install|could not be found|not found|denied' } | Select-Object -First 2)
    # SCM messages end their first line with "...the following error:" and give it on the next
    $t = if ($e.ProviderName -eq 'Service Control Manager') { (@($lines | Select-Object -First 2) -join ' ') } elseif ($pick) { $pick -join ' ' } else { $lines | Select-Object -First 1 }
    "$($e.ProviderName) $($e.Id) $($e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm'))Z: $(([string]$t).Substring(0, [math]::Min(300, ([string]$t).Length)))" }
  @(foreach ($n in @($Names)) {
      $exe = ''; $s = Get-CimInstance Win32_Service -Filter "DisplayName='$($n -replace "'", "''")'" -ErrorAction SilentlyContinue
      if ($s -and $s.PathName) { $exe = Split-Path -Leaf (([string]$s.PathName -replace '^"([^"]+)".*$', '$1') -replace '^(\S+\.exe)\s.*$', '$1') }
      # the most telling event around the latest failure (within an hour of it): logon failure > failed to start >
      # stopped with an error > timeout > terminated (a 7031 "terminated unexpectedly" alone says little)
      $rank = @{ 7041 = 1; 7038 = 1; 7000 = 2; 7023 = 3; 7024 = 3; 7022 = 4; 7009 = 4; 7011 = 4; 7031 = 5; 7034 = 5 }
      $mine = @($sys | Where-Object { $_.Message -match [regex]::Escape($n) })
      $se = $null
      if ($mine) { $t0 = $mine[0].TimeCreated; $se = $mine | Where-Object { ($t0 - $_.TimeCreated).TotalMinutes -le 60 } | Sort-Object { $rank[$_.Id] }, { -$_.TimeCreated.Ticks } | Select-Object -First 1 }
      $ae = if ($exe) { $app | Where-Object { $_.Message -match [regex]::Escape($exe) } | Select-Object -First 1 } else { $null }
      $parts = @(); if ($ae) { $parts += & $key $ae }; if ($se) { $parts += & $key $se }
      [pscustomobject]@{ Service = $n; Exe = $exe; Cause = ($parts -join ' | ') } })
}
function Get-GmsaLiveServiceFailureCause { param([string]$Computer, [string[]]$Names)
  $r = @{}; foreach ($x in @(Invoke-GmsaRemote $Computer ${function:Get-GmsaServiceFailureFacts} @(,[string[]]$Names))) { $r[[string]$x.Service] = [string]$x.Cause }
  return $r
}
# Runs ON a failover host: is it covering a recorder now, and when did it last take over / hand back (its own clock).
# Observed with XProtect 2024 R2: "New state: Failover" at the takeover; after the primary starts again, the failover's
# Recording Server closes its temporary database ("Removed bank"), then "Failover server service has returned from
# failover state" and "New state: Waiting" -> "Watching" (8 s after the primary's start, 90 s takeover).
function Get-GmsaFailoverStatus {
  param([string]$Root = 'C:\ProgramData\Milestone', [int]$Tail = 3000)
  $t = { param($l) if ($l -match '^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?)([+-]\d\d:\d\d)') { try { return [DateTimeOffset]::Parse($Matches[1] + $Matches[2], [Globalization.CultureInfo]::InvariantCulture).UtcDateTime.ToString('o') } catch {} }; '' }
  $p = Join-Path $Root 'XProtect Failover Server\Logs\FailoverService.log'
  $l = [string[]]@(if (Test-Path -LiteralPath $p) { Get-Content -LiteralPath $p -Tail $Tail -ErrorAction SilentlyContinue })
  $last = { param($pat) for ($i = $l.Count - 1; $i -ge 0; $i--) { if ($l[$i] -match $pat) { return [pscustomobject]@{ Time = (& $t $l[$i]); Match = $(if ($Matches.Count -gt 1) { $Matches[1] } else { '' }) } } }; $null }
  $st = & $last 'New state: (\S+)'; $fo = & $last 'New state: Failover'; $rt = & $last 'returned from failover state'
  $who = & $last 'Taking over the responsibilities for recorder \[([^\]:]+)'
  # the host's own Recording Server (a failover's when it covers, a primary's otherwise): last start and last failure
  $rp = Join-Path $Root 'XProtect Recording Server\Logs\RecorderEngine.log'
  $l = [string[]]@(if (Test-Path -LiteralPath $rp) { Get-Content -LiteralPath $rp -Tail 1500 -ErrorAction SilentlyContinue })
  $rs = & $last "Recording server '(.+?)' started"; $rb = & $last '(registration to the management server is broken|secret was not found|decrypting secret|Cannot find the secret|invalid_client)'
  [pscustomobject]@{ NowUtc = [DateTime]::UtcNow.ToString('o'); State = $(if ($st) { $st.Match } else { '' })
                     FailoverUtc = $(if ($fo) { $fo.Time } else { '' }); ReturnedUtc = $(if ($rt) { $rt.Time } else { '' }); Covering = $(if ($who) { $who.Match } else { '' })
                     RecStartedUtc = $(if ($rs) { $rs.Time } else { '' }); RecStartedAs = $(if ($rs) { $rs.Match } else { '' }); RecBrokenUtc = $(if ($rb) { $rb.Time } else { '' }); RecBrokenText = $(if ($rb) { $rb.Match } else { '' }) }
}
function Get-GmsaLiveFailoverStatus { param([string]$Computer) return (Invoke-GmsaRemote $Computer ${function:Get-GmsaFailoverStatus}) }
# Modify for the service account on the recorder's own (non-UNC) storage folders, inherited by everything below.
# The old account created and owns them; a gMSA had only what BUILTIN\Users has (observed: bank not loaded).
# The SID comes from AD on the console when it can (a gMSA created a minute earlier may not yet be known
# to the recorder's DC, so translating its name there fails: "Some or all identity references could not be translated").
# Modify (inherited below) for an account on folders of the host, written by SID. Not icacls: icacls looks the SID up
# first and fails with 1332 "No mapping between account names and security IDs" while the host's domain controller
# does not know a gMSA created minutes earlier (the local storage step would fail on every recorder).
# Runs where it is defined (the host, through Invoke-GmsaRemote, or gmsactl-local in process).
function Set-GmsaFolderModifyBySid { param([string]$Sid, [string[]]$Paths, [string]$Label)
  $mod = [Security.AccessControl.FileSystemRights]::Modify
  $sidObj = New-Object Security.Principal.SecurityIdentifier($Sid)
  foreach ($p in @($Paths)) {
    if (-not (Test-Path -LiteralPath $p)) { "${p}: not found on this host (skipped)"; continue }
    $di = Get-Item -LiteralPath $p -Force
    $acl = $di.GetAccessControl([Security.AccessControl.AccessControlSections]::Access)
    $has = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
             $_.IdentityReference.Value -eq $Sid -and $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band $mod) -eq $mod -and
             [string]$_.InheritanceFlags -match 'ContainerInherit' -and [string]$_.InheritanceFlags -match 'ObjectInherit' })
    if ($has) { "${p}: $Label already has Modify there"; continue }
    $rule = New-Object Security.AccessControl.FileSystemAccessRule($sidObj, $mod, ([Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'), [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)
    $acl.AddAccessRule($rule)
    try { $di.SetAccessControl($acl) } catch { throw "${p}: could not write the permission for ${Label} (${Sid}): $($_.Exception.Message)" }
    "${p}: $Label granted Modify, inherited by everything below"
  }
}
function Grant-GmsaLiveLocalStorage { param([string]$Computer, [string]$Account, [string[]]$Paths)
  $sid0 = ''; if ($Account -match '\$$' -or $Account -notmatch '^(NT AUTHORITY|NT SERVICE)\\') { try { $sid0 = [string](Get-GmsaLiveGmsaSid $Account) } catch {} }
  return @(Invoke-GmsaRemote $Computer { param($acct, $paths, $sid0, $fn)
    $sid = if ($sid0) { $sid0 } else { (New-Object Security.Principal.NTAccount($acct)).Translate([Security.Principal.SecurityIdentifier]).Value }
    ${function:Set-GmsaFolderModifyBySid} = [scriptblock]::Create($fn)
    Set-GmsaFolderModifyBySid -Sid $sid -Paths $paths -Label $acct } @($Account, @($Paths), $sid0, ${function:Set-GmsaFolderModifyBySid}.ToString()))
}
function Get-GmsaLiveRegistrationFacts { param([string]$Computer)
  return (Invoke-GmsaRemoteCached 'Registration' $Computer ${function:Get-GmsaRegistrationFacts})
}
# ServerConfigurator /register on one host as the server admin (the same scheduled task the conversion uses),
# then the named services restarted (running ones stopped first) and checked; RESULT lines come back.
$script:GmsaRegisterTask = @'
param([string]$Restart)
function Log($m) { Write-Host ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $m) }
$names = @($Restart -split ';' | Where-Object { $_ })
foreach ($n in $names) { $s = Get-CimInstance Win32_Service -Filter "DisplayName='$n'"; if ($s -and $s.State -ne 'Stopped') { Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue; Start-Sleep 3
  $s = Get-CimInstance Win32_Service -Filter "Name='$($s.Name)'"; if ($s.State -ne 'Stopped' -and $s.ProcessId) { Stop-Process -Id $s.ProcessId -Force -ErrorAction SilentlyContinue; Start-Sleep 2 } } }
$sc = 'C:\Program Files\Milestone\Server Configurator\ServerConfigurator.exe'
if (Test-Path $sc) { $p = Start-Process -FilePath $sc -ArgumentList '/register', '/quiet' -PassThru -NoNewWindow; $null = $p.Handle; if (-not $p.WaitForExit(150000)) { $p.Kill(); Log 'RESULT /register timed out' } else { Log "RESULT /register exit $($p.ExitCode)" } }
else { Log 'RESULT ServerConfigurator not found: /register skipped' }
$order = 'Recording Server', 'Data Collector', 'Failover Server'
foreach ($o in $order) { foreach ($n in @($names | Where-Object { $_ -match $o })) { try { Start-Service -DisplayName $n -ErrorAction Stop } catch { Log "RESULT ${n}: start: $($_.Exception.Message)" }; Start-Sleep 5 } }
Start-Sleep 60
foreach ($n in $names) { $s = Get-CimInstance Win32_Service -Filter "DisplayName='$n'"; Log "RESULT ${n}: $($s.State) as $($s.StartName)" }
Log 'DONE'
'@
function Invoke-GmsaLiveRegister { param([string]$Computer, [string[]]$Restart)
  $names = (@($Restart) -join ';') -replace "'", "''"
  return @(Invoke-GmsaLiveTask -Computer $Computer -Content $script:GmsaRegisterTask -Name 'register' -Arguments "-Restart '$names'" -What 'ServerConfigurator /register' -Pattern 'RESULT' -TimeoutMin 8 | ForEach-Object { ($_ -replace '^\[[0-9:]+\]\s*RESULT\s*', '').Trim() })
}
function Start-GmsaLiveServices { param([string]$Computer, [string[]]$Names)
  return @(Invoke-GmsaRemote $Computer { param($names)
    foreach ($n in $names) { try { Start-Service -DisplayName $n -ErrorAction Stop; "${n}: started" } catch { "${n}: $($_.Exception.Message)" } } } @(,[string[]]$Names))
}
function Restart-GmsaLiveServices { param([string]$Computer, [string[]]$Names)
  return @(Invoke-GmsaRemote $Computer { param($names)
    foreach ($n in $names) { try { Restart-Service -DisplayName $n -Force -ErrorAction Stop; "${n}: restarted" } catch { "${n}: $($_.Exception.Message)" } } } @(,[string[]]$Names))
}
# Runs ON a Milestone server: its clock against its domain controller, its secure channel, and when each
# Milestone service started (a service's token holds the groups its account had when it started).
function Get-GmsaKerberosHostFacts {
  $dc = ''; try { $dc = (((& nltest.exe /dsgetdc: 2>$null) | Select-String '^\s*DC: ') -replace '^\s*DC: \\\\', '').Trim() } catch {}
  $off = $null; $offText = ''
  if ($dc) { $sc = @(& w32tm.exe /stripchart /computer:$dc /samples:1 /dataonly 2>&1 | ForEach-Object { [string]$_ })
    $l = $sc | Where-Object { $_ -match ',\s*([+-]\d+(\.\d+)?)s\s*$' } | Select-Object -Last 1
    # stripchart prints the DC's offset from this host (in testing, a host set 2 minutes fast printed -120 s); report host minus DC
    if ($l -and $l -match ',\s*([+-]\d+(\.\d+)?)s\s*$') { $off = -[double]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture) } else { $offText = (($sc | Select-Object -Last 1) -as [string]) } }
  $src = ''; try { $src = ((& w32tm.exe /query /source 2>&1) | Select-Object -First 1 | Out-String).Trim() } catch {}
  $chan = $null; $chanErr = ''; try { $chan = [bool](Test-ComputerSecureChannel -ErrorAction Stop) } catch { $chanErr = $_.Exception.Message }
  $svc = @(Get-CimInstance -ClassName Win32_Service -Filter "DisplayName like 'Milestone XProtect%'" | ForEach-Object {
    $st = ''; if ($_.ProcessId) { try { $st = (Get-Process -Id $_.ProcessId -ErrorAction Stop).StartTime.ToUniversalTime().ToString('o') } catch {} }
    [pscustomobject]@{ DisplayName = [string]$_.DisplayName; State = [string]$_.State; StartMode = [string]$_.StartMode; StartName = [string]$_.StartName; StartedUtc = $st } })
  $pol = $null; try { $pol = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' -Name SupportedEncryptionTypes -ErrorAction Stop).SupportedEncryptionTypes } catch {}
  [pscustomobject]@{ NowUtc = [DateTime]::UtcNow.ToString('o'); Dc = $dc; OffsetSec = $off; OffsetError = $offText; TimeSource = $src; SecureChannel = $chan; SecureChannelError = $chanErr; Services = $svc; EncPolicy = $pol }
}
function Get-GmsaLiveKerberosHostFacts { param([string]$Computer)
  $t1 = [DateTime]::UtcNow; $f = Invoke-GmsaRemote $Computer ${function:Get-GmsaKerberosHostFacts}; $t2 = [DateTime]::UtcNow
  $mid = $t1.AddTicks([long](($t2 - $t1).Ticks / 2))
  $f | Add-Member -NotePropertyName ConsoleSkewSec -NotePropertyValue ([math]::Round(([DateTime]::Parse([string]$f.NowUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) - $mid).TotalSeconds, 1)) -Force
  return $f
}
# The gMSA in AD, as Kerberos needs it: who may retrieve its password (and whether the host is among them, on the
# writable DC), its encryption types, its SPNs, and when it was added to each of its groups (the member link's
# replication metadata: FirstOriginatingCreateTime).
function Get-GmsaLiveKerberosAd { param([string]$Gmsa, [string]$Computer)
  Import-Module ActiveDirectory -ErrorAction Stop
  $a = Get-GmsaLiveAdArgs
  $n = (($Gmsa -split '\\')[-1]).TrimEnd('$')
  $g = Get-ADServiceAccount -Filter "sAMAccountName -eq '$n`$'" -Properties PrincipalsAllowedToRetrieveManagedPassword, 'msDS-SupportedEncryptionTypes', servicePrincipalName, MemberOf @a | Select-Object -First 1
  if (-not $g) { return [pscustomobject]@{ Exists = $false; Name = $n } }
  $cmp = Get-ADComputer -Identity (Get-GmsaShortName $Computer) @a
  $allowed = @($g.PrincipalsAllowedToRetrieveManagedPassword | ForEach-Object { [string]$_ })
  $via = @(); $groups = @()
  foreach ($dn in $allowed) {
    if ($dn -eq $cmp.DistinguishedName) { $via += '(the computer itself)'; continue }
    $o = Get-ADObject -Identity $dn -Properties objectClass, sAMAccountName @a
    if ($o.objectClass -ne 'group') { continue }
    $groups += [string]$o.sAMAccountName
    if (@(Get-ADGroupMember -Identity $dn -Recursive @a | Where-Object { $_.distinguishedName -eq $cmp.DistinguishedName }).Count) { $via += [string]$o.sAMAccountName }
  }
  $mem = @()
  foreach ($gdn in @($g.MemberOf)) {
    $t = ''; $name = (($gdn -split ',')[0] -replace '^CN=')
    $rm = @{ Object = $gdn; Properties = 'member'; ShowAllLinkedValues = $true; ErrorAction = 'Stop' }
    $rm.Server = if ($a.ContainsKey('Server')) { $a.Server } else { [string]((Get-ADDomainController -Discover -Writable).HostName | Select-Object -First 1) }
    if ($a.ContainsKey('Credential')) { $rm.Credential = $a.Credential }
    try { $md = Get-ADReplicationAttributeMetadata @rm | Where-Object { [string]$_.AttributeValue -eq [string]$g.DistinguishedName } | Select-Object -First 1
          if ($md -and $md.FirstOriginatingCreateTime) { $t = ([DateTime]$md.FirstOriginatingCreateTime).ToUniversalTime().ToString('o') } } catch {}
    $mem += [pscustomobject]@{ Group = $name; Dn = [string]$gdn; AddedUtc = $t }
  }
  [pscustomobject]@{ Exists = $true; Name = $n; Dn = [string]$g.DistinguishedName; EncTypes = $g.'msDS-SupportedEncryptionTypes'; AllowedGroups = $groups; AllowedVia = $via
                     Spns = @($g.servicePrincipalName | ForEach-Object { [string]$_ }); Groups = $mem; ComputerDn = [string]$cmp.DistinguishedName }
}
function Add-GmsaLiveComputerToGroup { param([string]$Computer, [string]$Group)
  Import-Module ActiveDirectory -ErrorAction Stop
  $a = Get-GmsaLiveAdArgs
  $cmp = Get-ADComputer -Identity (Get-GmsaShortName $Computer) @a
  Add-ADGroupMember -Identity $Group -Members $cmp @a
  return "$($cmp.Name)`$ added to $Group"
}
function Set-GmsaLiveEncTypes { param([string]$Gmsa, [string]$Target = 'AES256')
  Import-Module ActiveDirectory -ErrorAction Stop
  $a = Get-GmsaLiveAdArgs
  $n = (($Gmsa -split '\\')[-1]).TrimEnd('$')
  $types = [string[]]@($Target -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
  Set-ADServiceAccount -Identity $n -KerberosEncryptionType $types @a
  return "$n`$: Kerberos encryption types set to $($types -join ', ')"
}
# The domain's controllers (name, read-only), for the cipher report.
function Get-GmsaLiveKrbDcs {
  Import-Module ActiveDirectory -ErrorAction Stop
  $a = Get-GmsaLiveAdArgs
  return @(Get-ADDomainController -Filter * @a | ForEach-Object { [pscustomobject]@{ Name = [string]$_.HostName; ReadOnly = [bool]$_.IsReadOnly } })
}
# Runs ON a domain controller: its Kerberos policy value and KDC default, whether it audits Kerberos tickets, and
# the tickets it issued since -Since with a type other than AES256 (4768 TGT, 4769 service ticket), grouped.
function Get-GmsaKrbDcFacts {
  param([string]$SinceIso, [int]$Max = 5000)
  $pol = $null; try { $pol = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' -Name SupportedEncryptionTypes -ErrorAction Stop).SupportedEncryptionTypes } catch {}
  $kdc = $null; try { $kdc = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\KDC' -Name DefaultDomainSupportedEncTypes -ErrorAction Stop).DefaultDomainSupportedEncTypes } catch {}
  $audit = @{}
  foreach ($g in @{ Tgs = '{0CCE9240-69AE-11D9-BED3-505054503030}'; As = '{0CCE9242-69AE-11D9-BED3-505054503030}' }.GetEnumerator()) {
    try { $r = @(& auditpol.exe /get /subcategory:$($g.Value) /r 2>$null | Where-Object { $_ } | ConvertFrom-Csv) | Select-Object -First 1
          $audit[$g.Key] = if ($r) { [string]$r.'Inclusion Setting' } else { '' } } catch { $audit[$g.Key] = "not read: $($_.Exception.Message)" } }
  $xp = "*[System[(EventID=4768 or EventID=4769) and TimeCreated[@SystemTime>='$SinceIso']]] and *[EventData[Data[@Name='TicketEncryptionType']!='0x12' and Data[@Name='TicketEncryptionType']!='0xffffffff']]"
  $ev = @(); $err = ''
  try { $ev = @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents $Max -ErrorAction Stop) } catch { if ($_.Exception.Message -notmatch 'No events were found') { $err = $_.Exception.Message } }
  $rows = @(foreach ($e in $ev) { $d = @{}; foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[[string]$n.Name] = [string]$n.'#text' }
    [pscustomobject]@{ EventId = $e.Id; EncType = ([string]$d['TicketEncryptionType']).ToLower(); Account = [string]$d['TargetUserName']; Service = [string]$d['ServiceName']; Client = ([string]$d['IpAddress']) -replace '^::ffff:', ''; Time = $e.TimeCreated.ToUniversalTime() } })
  $grouped = @($rows | Group-Object EventId, EncType, Account, Service, Client | ForEach-Object { $f = $_.Group[0]
    [pscustomobject]@{ EventId = $f.EventId; EncType = $f.EncType; Account = $f.Account; Service = $f.Service; Client = $f.Client; Count = $_.Count
                       FirstUtc = ($_.Group | Sort-Object Time | Select-Object -First 1).Time.ToString('o'); LastUtc = ($_.Group | Sort-Object Time | Select-Object -Last 1).Time.ToString('o') } })
  [pscustomobject]@{ Policy = $pol; KdcDefault = $kdc; AuditTgs = [string]$audit['Tgs']; AuditAs = [string]$audit['As']; Events = $grouped; Read = $ev.Count; Capped = ($ev.Count -ge $Max); Error = $err }
}
function Get-GmsaLiveKrbDcFacts { param([string]$Dc, [datetime]$SinceUtc, [int]$Max = 5000)
  $a = @{ ComputerName = $Dc; ScriptBlock = ${function:Get-GmsaKrbDcFacts}; ArgumentList = @($SinceUtc.ToString('yyyy-MM-ddTHH:mm:ss.000Z'), $Max); ErrorAction = 'Stop' }
  if ($script:LiveAdCred) { $a.Credential = $script:LiveAdCred }
  try { return (Invoke-Command @a) } catch { throw "WinRM to $Dc with $(if ($script:LiveAdCred) { $script:LiveAdCred.UserName } else { 'the logged-on account' }): $(($_.Exception.Message -split "`n")[0]) -- reading a DC's policy and Security log needs WinRM to it and Event Log Readers (or Domain Admins) there" }
}
# Accounts with SPNs that are users or managed service accounts (they receive service tickets), and their types.
function Get-GmsaLiveKrbSpnAccounts {
  Import-Module ActiveDirectory -ErrorAction Stop
  $a = Get-GmsaLiveAdArgs
  return @(Get-ADObject -LDAPFilter '(&(servicePrincipalName=*)(|(objectCategory=person)(objectClass=msDS-GroupManagedServiceAccount)(objectClass=msDS-ManagedServiceAccount)))' -Properties sAMAccountName, 'msDS-SupportedEncryptionTypes', objectClass, servicePrincipalName @a |
    Where-Object { [string]$_.sAMAccountName -ne 'krbtgt' } |
    ForEach-Object { [pscustomobject]@{ Account = [string]$_.sAMAccountName; Class = [string]@($_.objectClass)[-1]; EncTypes = $_.'msDS-SupportedEncryptionTypes'; Spns = @($_.servicePrincipalName).Count } })
}
function Sync-GmsaLiveClock { param([string]$Computer)
  return [string](Invoke-GmsaRemote $Computer { (& w32tm.exe /resync /force 2>&1 | Out-String).Trim() })
}
function Repair-GmsaLiveSecureChannel { param([string]$Computer)
  if (-not $script:LiveAdCred) { throw 'repairing the secure channel needs the AD account''s password (this run uses the logged-on account, whose password WinRM cannot pass on)' }
  return [string](Invoke-GmsaRemote $Computer { param($c) if (Test-ComputerSecureChannel -Repair -Credential $c -ErrorAction Stop) { 'secure channel repaired' } else { 'secure channel NOT repaired' } } @($script:LiveAdCred))
}

# --------------------------------------------------------------------------------------------------
# Storage on file servers that could not be read (lib/Storage.ps1)
# --------------------------------------------------------------------------------------------------
# From this console: does the file server resolve, answer ping, answer on SMB (TCP 445, 3 s)?
function Test-GmsaLiveFileServerNow { param([string]$Server)
  $addr = ''; try { $addr = [string](@([Net.Dns]::GetHostAddresses($Server) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.IPAddressToString }) | Select-Object -First 1) } catch {}
  $ping = $false; if ($addr) { try { $ping = ((New-Object Net.NetworkInformation.Ping).Send($addr, 1500).Status -eq 'Success') } catch {} }
  $smb = $false; if ($addr) { $t = New-Object Net.Sockets.TcpClient; try { $ar = $t.BeginConnect($addr, 445, $null, $null); $smb = ($ar.AsyncWaitHandle.WaitOne(3000) -and $t.Connected) } catch {} finally { $t.Close() } }
  return [pscustomobject]@{ Resolves = [bool]$addr; Address = $addr; Ping = $ping; Smb = $smb }
}
# A recording server's live storages and their archives, from the Management Server (connected first).
function Get-GmsaLiveRecorderStorage { param([string]$RecorderName)
  Import-Module MilestonePSTools -ErrorAction Stop
  $rs = Get-VmsRecordingServer -Name $RecorderName -ErrorAction Stop | Select-Object -First 1
  @(foreach ($st in @(Get-VmsStorage -RecordingServer $rs)) {
      $sn = [string](Get-GmsaProp $st 'Name'); $sr = Get-GmsaProp $st 'RetainMinutes'
      [pscustomobject]@{ Kind = 'live'; Storage = $sn; Name = $sn; Path = ([string](Get-GmsaProp $st 'DiskPath')).TrimEnd('\'); RetainMinutes = $sr; LiveRetainMinutes = $sr }
      foreach ($a in @(Get-VmsArchiveStorage -Storage $st)) {
        [pscustomobject]@{ Kind = 'archive'; Storage = $sn; Name = [string](Get-GmsaProp $a 'Name'); Path = ([string](Get-GmsaProp $a 'DiskPath')).TrimEnd('\'); RetainMinutes = (Get-GmsaProp $a 'RetainMinutes'); LiveRetainMinutes = $sr } } })
}
# Remove one archive storage from a recording server's configuration, then read back that it is gone.
function Remove-GmsaLiveArchive { param([string]$RecorderName, [string]$StorageName, [string]$ArchiveName)
  Import-Module MilestonePSTools -ErrorAction Stop
  $rs = Get-VmsRecordingServer -Name $RecorderName -ErrorAction Stop | Select-Object -First 1
  $find = { @(foreach ($st in @(Get-VmsStorage -RecordingServer $rs)) { if ($StorageName -and [string](Get-GmsaProp $st 'Name') -ne $StorageName) { continue }
              @(Get-VmsArchiveStorage -Storage $st) | Where-Object { [string](Get-GmsaProp $_ 'Name') -eq $ArchiveName } }) }
  $a = @(& $find)
  if ($a.Count -ne 1) { throw "archive '$ArchiveName' on $RecorderName$(if ($StorageName) { " (storage '$StorageName')" }): found $($a.Count), expected 1 -- nothing removed" }
  Remove-VmsArchiveStorage -ArchiveStorage $a[0] -Confirm:$false -ErrorAction Stop
  # read back past MilestonePSTools' cache (otherwise the cached storage still lists the removed archive)
  if (Get-Command Clear-VmsCache -ErrorAction SilentlyContinue) { Clear-VmsCache }
  $rs = Get-VmsRecordingServer -Name $RecorderName -ErrorAction Stop | Select-Object -First 1
  if (@(& $find).Count) { throw "archive '$ArchiveName' still configured on $RecorderName after the removal" }
  return "archive '$ArchiveName' removed from $RecorderName"
}

# MilestonePSTools sends usage telemetry to Azure Application Insights unless the account opts out, and
# prints a notice about it. Admin consoles should send no telemetry: opt this account out
# (a per-user module setting) and say so.
function Disable-GmsaVmsTelemetry {
  try {
    if (-not (Get-Command Set-VmsModuleConfig -ErrorAction SilentlyContinue)) { return }
    if (-not (Get-VmsModuleConfig).ApplicationInsights.Enabled) { return }
    Set-VmsModuleConfig -EnableTelemetry $false
    Write-GmsaInfo 'MilestonePSTools telemetry turned off for this account (Set-VmsModuleConfig -EnableTelemetry $false); undo with -EnableTelemetry $true'
  } catch { Write-GmsaTrace "MilestonePSTools telemetry setting not changed: $($_.Exception.Message)" }
}

# Every message in an exception chain (MilestonePSTools' ServerNotFoundMIPException arrives with an empty
# message of its own; the reason, when there is one, is in an inner exception).
function Get-GmsaExceptionChain { param([object]$ErrorRecord)
  $e = if ($ErrorRecord -is [Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } else { $ErrorRecord }
  $out = @(); $n = 0
  while ($e -and $n -lt 6) { $m = ([string]$e.Message).Trim(); $out += "$($e.GetType().Name)$(if ($m) { ": $m" })"; $e = $e.InnerException; $n++ }
  return ($out -join ' <- ')
}
# What can be seen of a Management Server from this console, without logging in.
function Get-GmsaMsProbe { param([string]$Server)
  $r = [ordered]@{ Server = $Server; Addresses = ''; Port80 = $false; Port443 = $false; Idp = '' }
  try { $r.Addresses = (@([Net.Dns]::GetHostAddresses($Server) | ForEach-Object { $_.IPAddressToString }) -join ', ') } catch { $r.Addresses = "not resolved ($($_.Exception.InnerException.Message))" }
  if ($r.Addresses -and $r.Addresses -notlike 'not resolved*') {
    $r.Port80 = Test-GmsaTcpPort $Server 80 3000; $r.Port443 = Test-GmsaTcpPort $Server 443 3000
    foreach ($scheme in @($(if ($r.Port443) { 'https' }), $(if ($r.Port80) { 'http' }) | Where-Object { $_ })) {
      try { $w = Invoke-WebRequest -Uri "${scheme}://$Server/IDP/.well-known/openid-configuration" -UseBasicParsing -TimeoutSec 10 -ErrorAction Stop; $r.Idp = "$scheme $([int]$w.StatusCode)"; break }
      catch { $code = try { [int]$_.Exception.Response.StatusCode } catch { 0 }; $r.Idp = "$scheme $(if ($code) { $code } else { $_.Exception.Message })" }
    }
  }
  return [pscustomobject]$r
}
# Log in to the Management Server. On failure: say what the console can see of it, and when a short
# name was typed, try the full DNS name once (the Milestone login can need the name the server's
# identity service is registered under). Returns the name that worked.
function Invoke-GmsaMsConnect {
  param([string]$Server, [string]$DnsDomain, [scriptblock]$Connect, [scriptblock]$Probe)
  try { & $Connect $Server; return $Server }
  catch { $first = $_ }
  $why = Get-GmsaExceptionChain $first; $why2 = ''
  Write-GmsaFail "Management Server login to ${Server} failed: $why"
  $p = & $Probe $Server
  Write-GmsaInfo ("  {0}: address {1}; TCP 80 {2}; TCP 443 {3}; identity service (/IDP) {4}" -f $Server, $(if ($p.Addresses) { $p.Addresses } else { '?' }), $(if ($p.Port80) { 'open' } else { 'closed' }), $(if ($p.Port443) { 'open' } else { 'closed' }), $(if ($p.Idp) { $p.Idp } else { 'not tried' }))
  # the server answered and refused the password: another name would only add a failed logon (lockout)
  $refusedFirst = $why -match 'InvalidCredentials|\(401\)|logon attempt failed|user name or password'
  if ($Server -notmatch '\.' -and $DnsDomain -and -not $refusedFirst) {
    $fq = "$Server.$DnsDomain".ToLower()
    Write-GmsaInfo "  trying the full name $fq"
    try { & $Connect $fq; Write-GmsaWarn "connected as ${fq}: give the full name at the prompt next time (it is remembered)"; return $fq }
    catch { $why2 = Get-GmsaExceptionChain $_; Write-GmsaFail "  $fq failed too: $why2" }
  }
  # A refused credential says so in either attempt; it outranks the probe. For example, the full name
  # can answer 401 "The logon attempt failed" while the short name gives ServerNotFound; the message must
  # then not blame the identity service (its anonymous probe can give http 500).
  $refused = @($why, $why2) | Where-Object { $_ -match 'InvalidCredentials|\(401\)|logon attempt failed|user name or password' } | Select-Object -First 1
  $hint = if ($refused) { "the Management Server refused the Milestone account's credentials ($(if ($refused -match 'logon attempt failed') { 'The logon attempt failed' } else { '401' })): check the password typed at the prompt, and whether the account is locked out or its password expired (in its own domain)" }
          elseif (-not $p.Addresses -or $p.Addresses -like 'not resolved*') { 'the name does not resolve from this console: check the name, or use the full DNS name' }
          elseif (-not $p.Port80 -and -not $p.Port443) { 'the server answers neither TCP 80 nor 443 from this console: is it running, and does a firewall allow this console?' }
          elseif ($p.Idp -and $p.Idp -notmatch ' 200$') { "the Milestone identity service did not answer normally ($($p.Idp)): check the Management Server and IIS on it" }
          else { 'the server is reachable: check the Milestone account (password, lockout, VMS role), and log in once with the Management Client from this console to compare' }
  throw "could not log in to the Management Server ${Server} ($why). Most likely: $hint"
}

function Get-GmsaLiveProvider {
  param([pscredential]$Credential, [pscredential]$AdCredential, [pscredential]$FileServerCredential, [pscredential]$HostCredential, [string]$AdServer, [string]$OuDn, [string]$SqlServer = '', [string]$WorkerPath, [string]$DnsDomain, [pscredential]$SpnCredential, [string]$NetBios)
  $script:LiveSpnCred = $SpnCredential; $script:LiveNetBios = $NetBios
  $script:LiveHostCred = $HostCredential; $script:LiveMsName = ''; $script:LiveConnectedTo = ''; $script:LiveRoleIndex = $null; $script:LiveDnsDomain = $DnsDomain; $script:LiveTargets = @{}; $script:LiveCred = $Credential; $script:LiveAdCred = $AdCredential; $script:LiveFsCred = $FileServerCredential; $script:LiveAdServer = $AdServer
  $script:LiveOu = $OuDn; $script:LiveSql = $SqlServer; $script:LiveWorker = $WorkerPath; $script:LiveKrbEnc = 'AES256'
  @{
    Name             = 'live'
    Connect          = { param($ManagementServer) Import-Module MilestonePSTools -ErrorAction Stop
                         Disable-GmsaVmsTelemetry
                         $a = @{ Server = $ManagementServer; AcceptEula = $true; Force = $true; ErrorAction = 'Stop' }; if ($script:LiveCred) { $a.Credential = $script:LiveCred }
                         if ($script:LiveConnectedTo -and $script:LiveConnectedTo -eq $ManagementServer) { return }   # already logged in this run
                         $srv0 = $ManagementServer
                         for ($try = 1; ; $try++) {
                           try { $used = Invoke-GmsaMsConnect -Server $srv0 -DnsDomain $script:LiveDnsDomain `
                                   -Connect { param($srv) $a.Server = $srv; $script:GmsaMsTried = $srv; Connect-ManagementServer @a } -Probe { param($srv) Get-GmsaMsProbe $srv }; break }
                           catch {
                             if ($_.Exception.Message -notmatch "refused the Milestone account's credentials" -or -not $script:LiveCred) { throw }
                             $old = $script:LiveCred
                             $new = Request-GmsaPasswordAgain $old 'Milestone account' $try '401 from the Management Server'
                             # the same account chosen for other roles gets the corrected password too
                             foreach ($v in 'LiveHostCred', 'LiveFsCred', 'LiveAdCred') { $c = Get-Variable -Name $v -Scope Script -ValueOnly; if ($c -and $c.UserName -eq $old.UserName) { Set-Variable -Name $v -Scope Script -Value $new } }
                             $script:LiveCred = $new; $a.Credential = $new
                             if ($script:GmsaMsTried) { $srv0 = $script:GmsaMsTried }   # the name that answered: a bad password is not tried twice per round
                           } }
                         $script:LiveMsName = $used
                         $script:LiveConnectedTo = $ManagementServer }
    Topology         = { Get-GmsaLiveTopology }
    HostFacts        = { param($Computer) Get-GmsaLiveHostFacts $Computer }
    Usage            = { param($Computer, $Accounts) Get-GmsaLiveUsage $Computer $Accounts }
    FileServerFacts  = { param($Server, $Paths) Get-GmsaLiveFileServerFacts $Server $Paths }
    VmsRoleUsage     = { param($Accounts) Get-GmsaLiveVmsRoleUsage $Accounts }
    AdAccount        = { param($Account) Get-GmsaLiveAdAccount $Account }
    NewGmsa          = { param($Gmsa, $Group, $Computer, $DnsDomain) New-GmsaLiveAccount $Gmsa $Group $Computer $DnsDomain }
    GrantFileServer  = { param($Detail) Grant-GmsaLiveFileServer $Detail }
    GrantFailoverRole = { param($Gmsa) Grant-GmsaLiveFailoverRole $Gmsa }
    JoinGroups       = { param($Detail) Join-GmsaLiveGroups $Detail }
    GroupCheck       = { param($Detail) Test-GmsaLiveGroups $Detail }
    FindGroups       = { param($Text) Find-GmsaLiveGroups $Text }
    FailoverRole     = { param($Gmsa) Get-GmsaLiveFailoverRoleState $Gmsa }
    RoleCacheReset   = { $script:LiveRoleIndex = $null }
    ServiceState     = { param($Computer, $DisplayName) Get-GmsaLiveServiceState $Computer $DisplayName }
    RecService       = { param($Computer, $Action) Set-GmsaLiveRecService $Computer $Action }
    GmsaReady        = { param($Computer, $Gmsa) Test-GmsaLiveReady $Computer $Gmsa }
    GmsaVisible      = { param($Computer, $Gmsa, $NameOnly) Test-GmsaLiveVisible $Computer $Gmsa ([bool]$NameOnly) }
    StartFsGrant     = { param($Detail) Start-GmsaLiveFsGrant $Detail }
    NetSvc           = { param($Detail, $ManagementServer, $Domain) Set-GmsaLiveNetworkService $Detail $ManagementServer $Domain }
    NetSvcFallback   = { param($Detail, $Domain) Set-GmsaLiveNetSvcFallback $Detail $Domain }
    Startup          = { param($Computer, $Mode, $Names, $Before) Invoke-GmsaLiveStartup $Computer $Mode @($Names) @($Before) }
    MobileRole       = { param($HostName, $ManagementServer, $Domain) $id = Get-GmsaMobileIdentity $HostName $ManagementServer $Domain; $st = Get-GmsaLiveMobileRoleState $id.Sid; $st | Add-Member -NotePropertyName Identity -NotePropertyValue $id.Name -PassThru }
    HostPassword     = { [bool]$script:LiveHostCred }
    SetHostCred      = { param($Cred) $script:LiveHostCred = $Cred }
    FsGrantState     = { param($Handle) Get-GmsaLiveFsGrantState $Handle }
    GmsaSid          = { param($Gmsa) Get-GmsaLiveGmsaSid $Gmsa }
    SyncToDc         = { param($Gmsa, $Dc) Sync-GmsaLiveToDc $Gmsa $Dc }
    Reboot           = { param($Computer) Restart-GmsaLiveHost $Computer }
    RebootStart      = { param($Computer) Start-GmsaLiveReboot $Computer }
    RebootWait       = { param($Computer) Wait-GmsaLiveReboot $Computer }
    RunWorker        = { param($Computer, $Gmsa, $Leave) Invoke-GmsaLiveWorker $Computer $Gmsa @($Leave) }
    StartWorker      = { param($Computer, $Gmsa, $Leave) Invoke-GmsaLiveWorker $Computer $Gmsa @($Leave) -NoWait }
    WaitWorker       = { param($Computer) Wait-GmsaLiveWorker $Computer }
    HostTaskCheck    = { param($Computer)
                         for ($try = 1; ; $try++) {
                           try { return (Test-GmsaLiveHostTask $Computer) }
                           catch [System.Security.Authentication.InvalidCredentialException] { $script:LiveHostCred = Request-GmsaPasswordAgain $script:LiveHostCred 'server admin' $try $_.Exception.Message } } }
    HostTaskCheckMany= { param($Computers) Test-GmsaLiveHostTasks @($Computers) }
    Prefetch         = { param($Kinds, $Computers, $ArgsByKind) if (-not $ArgsByKind) { $ArgsByKind = @{} }; Start-GmsaLivePrefetch @($Kinds) @($Computers) $ArgsByKind }
    RenewTickets     = { param($Computer) Invoke-GmsaRemote $Computer { (& klist.exe -li 0x3e7 purge 2>&1 | Out-String).Trim() } | Out-Null }
    GmsaRetrieval    = { param($Gmsa, $Group, $Computer) Confirm-GmsaLiveRetrieval $Gmsa $Group $Computer }
    MilestoneAccounts= { param($Computer) Get-GmsaLiveMilestoneAccounts $Computer }
    RetireAd         = { param($Account) Get-GmsaLiveRetireAd $Account }
    RetireAdMany     = { param($Accounts) Read-GmsaLiveRetireBatch @($Accounts) }
    Rollback         = { param($Computer, $Spec) Invoke-GmsaLiveRollback $Computer $Spec }
    RetireEvents     = { param($Sam, $Since, $Dcs) Get-GmsaLiveRetireEvents $Sam $Since $Dcs }
    RetireEventsMany = { param($Requests) Get-GmsaLiveRetireEventsMany @($Requests) }
    AuthFacts        = { param($Computer, $Since, $Until, $IdpDir, $Pattern) Get-GmsaLiveAuthFacts $Computer $Since $Until $IdpDir $Pattern }
    AuthCollected    = { param($Computer, $Since) Get-GmsaLiveAuthCollected $Computer $Since }
    AuthCollector    = { param($Computer, $Action, $Content) Set-GmsaLiveAuthCollector $Computer $Action $Content }
    ClientConfig     = { param($Computer) Get-GmsaLiveClientConfig $Computer }
    IisAuth          = { param($Computer) Get-GmsaLiveIisAuth $Computer }
    DnsRecords       = { param($Zone) Get-GmsaLiveDnsRecords $Zone }
    KrbClientTest    = { param($Computer, $Names, $Domain) Test-GmsaLiveKrbClient $Computer @($Names) $Domain }
    RetireDisable    = { param($Sam, $Note) Disable-GmsaLiveOldAccount $Sam $Note }
    Uptime           = { param($Computer) Invoke-GmsaRemote $Computer { ((Get-Date) - (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime).TotalDays } -TimeoutSec 120 }
    SpnConnect       = { Connect-GmsaLiveSpnAccount }
    SetSpn           = { param($Detail) Set-GmsaLiveSpn $Detail }
    SetSpnOn         = { param($Detail) Set-GmsaLiveSpnOn $Detail }
    AccountEnc       = { param($Sam) Get-GmsaLiveAccountEnc $Sam }
    SetAccountEnc    = { param($Sam, $Value) Set-GmsaLiveAccountEnc $Sam $Value }
    TestTicket       = { param($Computer, $Spn) Test-GmsaLiveTicket $Computer $Spn }
    SpnOwners        = { param($Spn) Get-GmsaLiveSpnOwners $Spn }
    VideoOsSpns      = { Get-GmsaLiveVideoOsSpns }
    SetOu            = { param($Ou) $script:LiveOu = $Ou }
    PermAccount      = { Get-GmsaLivePermAccount }
    PermServer       = { [string]$script:LiveAdServer }
    PermDomain       = { Get-GmsaLivePermDomain }
    PermAccountGroups= { Get-GmsaLivePermAccountGroups }
    PermFindGroup    = { param($Name) Find-GmsaLivePermGroup $Name }
    PermObject       = { param($Kind, $Name) Get-GmsaLivePermObject $Kind $Name }
    PermAdState      = { param($Group, $Computer, $Gmsa) Get-GmsaLivePermAdState $Group $Computer $Gmsa }
    PermExists       = { param($Dn) Test-GmsaLivePermExists $Dn }
    PermAcl          = { param($Dn) Get-GmsaLivePermAcl $Dn }
    PermGrant        = { param($Specs, $GroupSid, $Credential) Grant-GmsaLivePerm $Specs $GroupSid $Credential }
    PermEffective    = { param($GroupC, $GmsaC, $Holders, $Gmsas) Get-GmsaLivePermEffective $GroupC $GmsaC $Holders $Gmsas }
    PermGroupAccess  = { param($Names) Get-GmsaLivePermGroupAccess $Names }
    PermFindPrincipal= { param($Name) Find-GmsaLivePermPrincipal $Name }
    RegistrationFacts= { param($Computer) Get-GmsaLiveRegistrationFacts $Computer }
    FailoverStatus   = { param($Computer) Get-GmsaLiveFailoverStatus $Computer }
    GrantLocalStorage= { param($Computer, $Account, $Paths) Grant-GmsaLiveLocalStorage $Computer $Account @($Paths) }
    FileServerProbe  = { param($Server) Test-GmsaLiveFileServerNow $Server }
    ServiceFailureCause = { param($Computer, $Names) Get-GmsaLiveServiceFailureCause $Computer @($Names) }
    LogonRightFacts  = { param($Computer) Get-GmsaLiveLogonRightFacts $Computer }
    GrantServiceLogon= { param($Computer, $Sid) Grant-GmsaLiveServiceLogon $Computer $Sid }
    RightAccounts    = { param($Accounts) Get-GmsaLiveRightAccounts @($Accounts) }
    DomainGroups     = { param($Sids) Get-GmsaLiveDomainGroups @($Sids) }
    JoinLogonGroups  = { param($Detail) Add-GmsaLiveLogonGroups $Detail }
    RecorderStorage  = { param($RecorderName) Get-GmsaLiveRecorderStorage $RecorderName }
    RemoveArchive    = { param($RecorderName, $StorageName, $ArchiveName) Remove-GmsaLiveArchive $RecorderName $StorageName $ArchiveName }
    Register         = { param($Computer, $Restart) Invoke-GmsaLiveRegister $Computer @($Restart) }
    StartServices    = { param($Computer, $Names) Start-GmsaLiveServices $Computer @($Names) }
    RestartServices  = { param($Computer, $Names) Restart-GmsaLiveServices $Computer @($Names) }
    KerberosHost     = { param($Computer) Get-GmsaLiveKerberosHostFacts $Computer }
    KerberosAd       = { param($Gmsa, $Computer) Get-GmsaLiveKerberosAd $Gmsa $Computer }
    AddComputerToGroup = { param($Computer, $Group) Add-GmsaLiveComputerToGroup $Computer $Group }
    SetEncTypes      = { param($Gmsa, $Target) Set-GmsaLiveEncTypes $Gmsa $Target }
    SetKrbTarget     = { param($Target) $script:LiveKrbEnc = $Target }
    KrbDcs           = { Get-GmsaLiveKrbDcs }
    KrbDcFacts       = { param($Dc, $SinceUtc, $Max) Get-GmsaLiveKrbDcFacts $Dc $SinceUtc $Max }
    KrbSpnAccounts   = { Get-GmsaLiveKrbSpnAccounts }
    SyncClock        = { param($Computer) Sync-GmsaLiveClock $Computer }
    RepairChannel    = { param($Computer) Repair-GmsaLiveSecureChannel $Computer }
    Sleep            = { param($Seconds) Start-Sleep -Seconds $Seconds }
  }
}
