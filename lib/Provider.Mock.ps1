<#
  Provider.Mock.ps1 -- an in-memory Milestone fleet with the same contract as Provider.Live.ps1, for
  the tests and for a rehearsal of the menu without a deployment (gmsactl.ps1 -Mock <fleet.json>).

  It models what the engine's safety rules depend on:
    * each host's Milestone services and their logon accounts
    * a primary's Recording Server stopping -> its dedicated failover, or one free pool member, covers it
    * a pool member is busy while it covers; a primary with no free cover is NOT recording
    * a gMSA becomes usable on a host only after that host reboots following its group membership
  and records history: every service change, the most primaries offline at once per pool, and every
  primary that stopped while no failover could cover it (must stay empty).
#>
Set-StrictMode -Version Latest

function New-GmsaMockState {
  param([object]$Fleet)
  $st = [ordered]@{
    Fleet = $Fleet; Hosts = @{}; Gmsas = @{}; Members = @{}; ReadyAfterBoot = @{}; Booted = @{}; Grants = @(); VmsAdmins = @(); FailoverRole = @(); MobileRole = @(); HostTaskFail = @(); RetrievalMissing = @(); Joined = @{}; AdGroups = @('CORP\Recorder-Storage', 'CORP\Recorder-Archive', 'CORP\Video-Admins')
    History = New-Object System.Collections.ArrayList; Uptime = @{}; AdLogon = @{}; AdDisabled = @(); DcDown = @(); LogonEvents = @(); FailSecretOn = @(); VisibleChecks = New-Object System.Collections.ArrayList; MaxOfflinePerPool = @{}; Uncovered = New-Object System.Collections.ArrayList
    FailWorkerOn = @(); Covering = @{}; Spns = @{}; SpnConnects = 0; SpnDenied = $false; MissingShares = @()
    # permissions step: the operator's groups, ACLs per DN (normalized rules), grants made, chosen OU
    PermGroups = @([pscustomobject]@{ Name = 'Domain Users'; Sid = 'S-1-5-21-9-513'; Dn = 'CN=Domain Users,CN=Users,DC=example,DC=local' },
                   [pscustomobject]@{ Name = 'Milestone Operators'; Sid = 'S-1-5-21-9-1101'; Dn = 'CN=Milestone Operators,OU=Groups,DC=example,DC=local' })
    OtherGroups = @([pscustomobject]@{ Name = 'Recorder Admins'; Sid = 'S-1-5-21-9-1102'; Dn = 'CN=Recorder Admins,OU=Groups,DC=example,DC=local' })
    Acl = @{}; PermGrants = New-Object System.Collections.ArrayList; Ou = ''; NoWriteGroups = @()
    NotVisible = @{}   # host -> number of visibility checks that still say 'not replicated'
    Syncs = @(); SyncDenied = $false
    FsRunning = 0; FsMaxParallel = 0; FailFsOn = @()
    # registration (lib/Registration.ps1): host -> broken components ('rec', 'fo', 'dc', 'secret'); failover -> last takeover
    RegBroken = @{}; Takeovers = @{}; TakeoverFails = @(); StartFails = @(); Registered = @(); StartupFail = @(); CachedLogons = @{}
    # Kerberos (lib/Kerberos.ps1)
    KrbSkew = @{}; KrbChannel = @{}; KrbNotAllowed = @(); KrbLateGroup = @{}; KrbEnc = @{}; KrbRestarted = @{}; KrbRenewFixes = @(); KrbMissing = @()
    AcctEnc = @{}; NoAesKey = @(); NoLogonRight = @(); FailCause = @{}; FsFactsThrow = $false; BankFail = @{}; StorageGrants = @{}; MergePolls = @{}; WorkerOut = @{}; Slept = [Collections.ArrayList]::new(); LogonPolicy = @{}; LocalGrants = @{}; AcctGroups = @{}; GroupNames = @{}; RemovedArchives = @(); KrbTarget = 'AES256'; KrbDcDown = @(); KrbDcPolicy = @{}; KrbTickets = @(); KrbSpnAccts = @(); KrbHostPolicy = @{}; Dcs = @(); Llts = @{}; EventReads = 0
    # ntlm (lib/Ntlm.ps1): host -> facts (New-GmsaAuthFacts), host -> RecorderConfig names, host -> client test, host -> collector
    AuthFacts = @{}; ClientCfg = @{}; ClientTests = @{}; Collector = @{}; AuthReads = [Collections.ArrayList]::new()
    # aliases (lib/Aliases.ps1): the zone's A/CNAME records (@{ Name; Type; Data }), host -> IIS facts; DnsFail = the read throws
    DnsRecs = @(); Iis = @{}; DnsFail = $false
  }
  # optional "Spns": [ { "Spn": "VideoOS/host:7609", "Account": "svc-x" } ] -- spn (lower case) -> accounts
  if ($Fleet.PSObject.Properties.Name -contains 'Spns') { foreach ($e in @($Fleet.Spns)) { $k = ([string]$e.Spn).ToLower(); if (-not $st.Spns.Contains($k)) { $st.Spns[$k] = @() }; $st.Spns[$k] += [string]$e.Account } }
  foreach ($h in @($Fleet.Hosts)) {
    $svcs = @(); foreach ($s in @($h.Services)) { $svcs += [pscustomobject]@{ Name = $s.Name; DisplayName = $s.DisplayName; StartName = $s.StartName; State = $s.State; StartMode = 'Auto' } }
    $st.Hosts[([string]$h.Host).ToUpper()] = [pscustomobject]@{ Host = $h.Host; Reachable = ($h.PSObject.Properties.Name -notcontains 'Reachable' -or [bool]$h.Reachable); Services = $svcs;
      AppPools = @(if ($h.PSObject.Properties.Name -contains 'AppPools') { $h.AppPools }); Usage = @(if ($h.PSObject.Properties.Name -contains 'Usage') { $h.Usage }) }
  }
  return [pscustomobject]$st
}

# A stable SID per account name, so the mock's facts, grants and group joins agree.
function Get-GmsaMockSid { param([string]$Name) $n = ((($Name -split '\\')[-1]).TrimEnd('$')).ToLower(); $h = 0; foreach ($ch in $n.ToCharArray()) { $h = ($h * 31 + [int]$ch) % 1000003 }; "S-1-5-21-9-$h" }
function Get-GmsaMockHost { param($State, [string]$Computer) return $State.Hosts[(($Computer -split '\.')[0]).ToUpper()] }
function Get-GmsaMockSvc  { param($State, [string]$Computer, [string]$Display) $h = Get-GmsaMockHost $State $Computer; if (-not $h) { return $null }; return ($h.Services | Where-Object { $_.DisplayName -eq $Display } | Select-Object -First 1) }

# Recompute who covers whom after any Recording Server change.
function Update-GmsaMockCover {
  param($State)
  $f = $State.Fleet
  $State.Covering = @{}
  $busy = @{}
  foreach ($r in @($f.Recorders)) {
    $svc = Get-GmsaMockSvc $State $r.Host 'Milestone XProtect Recording Server'
    if (-not $svc -or $svc.State -eq 'Running') { continue }
    $cover = $null
    if ($r.FailoverPartner) {
      $fs = Get-GmsaMockSvc $State $r.FailoverPartner 'Milestone XProtect Failover Server'
      if ($fs -and $fs.State -eq 'Running') { $cover = $r.FailoverPartner }
    } elseif ($r.FailoverPool) {
      $pool = $f.Pools | Where-Object { $_.Name -eq $r.FailoverPool } | Select-Object -First 1
      foreach ($m in @($pool.Members)) {
        $fs = Get-GmsaMockSvc $State $m 'Milestone XProtect Failover Server'
        if ($fs -and $fs.State -eq 'Running' -and -not $busy.ContainsKey($m)) { $cover = $m; $busy[$m] = $true; break }
      }
    }
    $State.Covering[$r.Host] = $cover
  }
  foreach ($pool in @($f.Pools)) {
    $down = @($f.Recorders | Where-Object { $_.FailoverPool -eq $pool.Name -and (Get-GmsaMockSvc $State $_.Host 'Milestone XProtect Recording Server').State -ne 'Running' }).Count
    if (-not $State.MaxOfflinePerPool.ContainsKey($pool.Name) -or $down -gt $State.MaxOfflinePerPool[$pool.Name]) { $State.MaxOfflinePerPool[$pool.Name] = $down }
  }
  foreach ($k in @($State.Covering.Keys)) { if (-not $State.Covering[$k]) { [void]$State.Uncovered.Add($k) } }
}

function Get-GmsaMockProvider {
  param([object]$State)
  $script:GmsaMock = $State
  $script:GmsaMockProvider = @{
    Name             = 'mock'
    Connect          = { param($ManagementServer) [void]$script:GmsaMock.History.Add("connect $ManagementServer") }
    Topology         = { $f = $script:GmsaMock.Fleet
                         [pscustomobject]@{ ManagementServer = $f.ManagementServer; ManagementName = $f.ManagementServer
                           Recorders = @($f.Recorders); Failovers = @($f.Failovers); Pools = @($f.Pools); Other = @(if ($f.PSObject.Properties.Name -contains 'Other') { $f.Other }) } }
    HostFacts        = { param($Computer) $h = Get-GmsaMockHost $script:GmsaMock $Computer
                         if (-not $h -or -not $h.Reachable) { return [pscustomobject]@{ Reachable = $false; Fqdn = $Computer; Services = @(); AppPools = @(); ServiceRoles = @(); Error = 'mock: unreachable' } }
                         $map = @{ 'Milestone XProtect Management Server' = 'ManagementServer'; 'Milestone XProtect Recording Server' = 'RecordingServer'; 'Milestone XProtect Failover Server' = 'FailoverRecorder'; 'Milestone XProtect Mobile Server' = 'MobileServer'; 'Milestone XProtect Event Server' = 'EventServer'; 'Milestone XProtect Log Server' = 'LogServer'; 'Milestone XProtect Data Collector Server' = 'DataCollector' }
                         $roles = @(); foreach ($s in $h.Services) { $r = $map[$s.DisplayName]; if ($r -and $roles -notcontains $r) { $roles += $r } }
                         [pscustomobject]@{ Reachable = $true; Fqdn = $h.Host; Services = @($h.Services | ForEach-Object { $_.PSObject.Copy() }); AppPools = @($h.AppPools); ServiceRoles = $roles; Error = '' } }
    Usage            = { param($Computer, $Accounts) $h = Get-GmsaMockHost $script:GmsaMock $Computer; if (-not $h) { return @() }
                         $rows = @(); foreach ($s in $h.Services) { foreach ($a in $Accounts) { if ($s.StartName -ieq $a) { $rows += [pscustomobject]@{ Account = $a; Kind = 'service'; Item = $s.DisplayName; Detail = $s.State } } } }
                         foreach ($u in @($h.Usage)) { if ($Accounts -contains $u.Account) { $rows += [pscustomobject]@{ Account = $u.Account; Kind = $u.Kind; Item = $u.Item; Detail = '' } } }
                         return $rows }
    FileServerFacts  = { param($Server, $Paths) if ($script:GmsaMock.FsFactsThrow) { throw 'Access is denied' }
                         $fs = $script:GmsaMock.Fleet.FileServers | Where-Object { (Get-GmsaServerKey $_.Host) -eq (Get-GmsaServerKey $Server) } | Select-Object -First 1
                         if (-not $fs) { return [pscustomobject]@{ Host = $Server; Reachable = $false; Windows = $false; Error = 'mock: unknown'; Paths = @() } }
                         $out = @(); foreach ($p in @($Paths)) { $e = $fs.Paths | Where-Object { $_.Path -ieq $p.Path } | Select-Object -First 1
                           $share = @(); $ntfs = @(); if ($e) { $share = @($e.ShareAces); $ntfs = @($e.NtfsAces) }
                           foreach ($g in @($script:GmsaMock.Grants | Where-Object { $_.Path -ieq $p.Path })) { if ($g.Share) { $share += [pscustomobject]@{ Account = $g.Gmsa; Right = $g.Share; Type = 'Allow' } }; if ($g.Ntfs) { $ntfs += [pscustomobject]@{ Identity = $g.Gmsa; Rights = $g.Ntfs; Type = 'Allow'; Inherited = $false } } }
                           $miss = @($script:GmsaMock.MissingShares) -contains $p.ShareUnc
                           $out += [pscustomobject]@{ Path = $p.Path; Share = $p.Share; ShareUnc = $p.ShareUnc; Exists = ([bool]$e -and -not $miss); AclFrom = $(if ($miss) { '' } else { $p.Path }); ShareAces = $share; NtfsAces = $ntfs; Error = ''; ShareMissing = $miss } }
                         [pscustomobject]@{ Host = $Server; Reachable = $true; Windows = ($fs.PSObject.Properties.Name -notcontains 'Windows' -or [bool]$fs.Windows); Error = ''; Paths = $out } }
    VmsRoleUsage     = { param($Accounts) @(@($script:GmsaMock.Fleet.VmsRoles) | Where-Object { $Accounts -contains $_.Account } | ForEach-Object { [pscustomobject]@{ Account = $_.Account; Kind = 'vms-role'; Item = $_.Role; Detail = '' } }) }
    AdAccount        = { param($Account) [pscustomobject]@{ Account = $Account; Class = 'user'; Enabled = $true; PasswordNeverExpires = $true; PasswordLastSet = '2024-01-01'; LastLogonDate = '2026-11-18'; Spns = 0; Groups = @('Domain Users'); AdminCount = $null } }
    NewGmsa          = { param($Gmsa, $Group, $Computer, $DnsDomain)
                         if ($script:GmsaMock.Gmsas.ContainsKey($Gmsa) -and $script:GmsaMock.Members.ContainsKey($Group)) { return 'NO CHANGE' }
                         $script:GmsaMock.Gmsas[$Gmsa] = $Group; $script:GmsaMock.Members[$Group] = $Computer; $script:GmsaMock.KrbEnc[$Gmsa.TrimEnd('$')] = $(if ($script:GmsaMock.KrbTarget -eq 'AES128,AES256') { 24 } else { 16 }); $script:GmsaMock.ReadyAfterBoot[(($Computer.TrimEnd('$')) -split '\.')[0].ToUpper()] = $true
                         [void]$script:GmsaMock.History.Add("ad $Gmsa $Group $Computer"); return "gMSA $Gmsa created; $Computer added to $Group" }
    GrantFileServer  = { param($Detail) $script:GmsaMock.Grants += [pscustomobject]@{ Path = $Detail.Path; Gmsa = $Detail.Gmsa; Share = $(if ($Detail.NeedShare) { $Detail.ShareRight } else { '' }); Ntfs = $(if ($Detail.NeedNtfs) { $Detail.NtfsRights } else { '' }) }
                         [void]$script:GmsaMock.History.Add("grant $($Detail.Path) $($Detail.Gmsa)"); return "granted $($Detail.ShareRight) / $($Detail.NtfsRights)" }
    GrantFailoverRole = { param($Gmsa) if ($script:GmsaMock.FailoverRole -contains $Gmsa) { return @("$Gmsa already in role 'Failover Server service'") }
                         $script:GmsaMock.FailoverRole += $Gmsa; [void]$script:GmsaMock.History.Add("vmsrole $Gmsa"); return @("$Gmsa added to role 'Failover Server service' (not an administrator)") }
    FailoverRole     = { param($Gmsa) [pscustomobject]@{ Identity = $Gmsa; Roles = @(if ($script:GmsaMock.FailoverRole -contains $Gmsa) { 'Failover Server service' }) + @(if ($script:GmsaMock.VmsAdmins -contains $Gmsa) { 'Administrators' });
                         Admin = @(if ($script:GmsaMock.VmsAdmins -contains $Gmsa) { 'Administrators' }); InRole = ($script:GmsaMock.FailoverRole -contains $Gmsa) } }
    ServiceState     = { param($Computer, $DisplayName) $h = Get-GmsaMockHost $script:GmsaMock $Computer; if (-not $h -or -not $h.Reachable) { return 'Unreachable' }
                         $s = Get-GmsaMockSvc $script:GmsaMock $Computer $DisplayName; if ($s) { return $s.State }; return 'Absent' }
    RecService       = { param($Computer, $Action) $s = Get-GmsaMockSvc $script:GmsaMock $Computer 'Milestone XProtect Recording Server'; if (-not $s) { return $false }
                         $s.State = $(if ($Action -eq 'Stop') { 'Stopped' } else { 'Running' }); [void]$script:GmsaMock.History.Add("rec $Action $Computer"); Update-GmsaMockCover $script:GmsaMock
                         foreach ($k in @($script:GmsaMock.Covering.Keys)) { $m = $script:GmsaMock.Covering[$k]; if (-not $m) { continue }; $mk = (($m -split '\.')[0]).ToUpper()
                           if ($script:GmsaMock.TakeoverFails -contains $mk) { $script:GmsaMock.RegBroken[$mk] = @('rec'); $script:GmsaMock.Takeovers[$mk] = [pscustomobject]@{ Time = [DateTime]::UtcNow.AddSeconds(1); Name = $k; Broken = $true } }
                           else { $script:GmsaMock.Takeovers[$mk] = [pscustomobject]@{ Time = [DateTime]::UtcNow.AddSeconds(1); Name = $k; Broken = $false } } }
                         return $true }
    GmsaReady        = { param($Computer, $Gmsa) $k = (($Computer -split '\.')[0]).ToUpper(); $ok = $script:GmsaMock.Booted.ContainsKey($k)
                         [pscustomobject]@{ Ready = $ok; Known = $true; Detail = "mock: booted since group join = $ok" } }
    Reboot           = { param($Computer) $k = (($Computer -split '\.')[0]).ToUpper(); $script:GmsaMock.Uptime[$k] = 0; if ($script:GmsaMock.ReadyAfterBoot.ContainsKey($k)) { $script:GmsaMock.Booted[$k] = $true }; [void]$script:GmsaMock.History.Add("reboot $Computer") }
    JoinGroups       = { param($Detail) $g = [string]$Detail.Gmsa; if (-not $script:GmsaMock.Joined.ContainsKey($g)) { $script:GmsaMock.Joined[$g] = @() }
                         @(foreach ($x in @($Detail.Groups)) { if ($script:GmsaMock.Joined[$g] -contains $x) { "$g already in $x" } else { $script:GmsaMock.Joined[$g] += $x; [void]$script:GmsaMock.History.Add("join $g $x"); "$g added to $x" } }) }
    FindGroups       = { param($Text) @(@($script:GmsaMock.AdGroups) | Where-Object { $_ -like "*$Text*" } | ForEach-Object { [pscustomobject]@{ Name = $_; Description = '' } }) }
    GroupCheck       = { param($Detail) $g = [string]$Detail.Gmsa; [pscustomobject]@{ Expected = @($Detail.Groups); Missing = @(@($Detail.Groups) | Where-Object { -not $script:GmsaMock.Joined.ContainsKey($g) -or $script:GmsaMock.Joined[$g] -notcontains $_ }) } }
    GmsaRetrieval    = { param($Gmsa, $Group, $Computer) $n = (($Gmsa -split '\\')[-1]).TrimEnd('$')
                         if ($script:GmsaMock.RetrievalMissing -contains $n) { $script:GmsaMock.RetrievalMissing = @($script:GmsaMock.RetrievalMissing | Where-Object { $_ -ne $n }); [void]$script:GmsaMock.History.Add("retrieval $n $Group"); return @("gMSA $n now allows group $Group to retrieve its password (it allowed: nobody)") }
                         return @() }
    HostTaskCheck    = { param($Computer) if ($script:GmsaMock.HostTaskFail -contains ((($Computer -split '\.')[0]).ToUpper())) { throw "mock: ${Computer}: cannot start a task under the server admin: A specified logon session does not exist" }; 'PRECHECK user=mock tgt=yes' }
    HostTaskCheckMany= { param($Computers) $o = @{}
                         foreach ($c in @($Computers)) { if ($script:GmsaMock.HostTaskFail -contains ((($c -split '\.')[0]).ToUpper())) { $o[$c] = @{ Error = "mock: ${c}: cannot start a task under the server admin: A specified logon session does not exist"; Retry = $false } } else { $o[$c] = @{ Text = 'PRECHECK user=mock tgt=yes' } } }; $o }
    RunWorker        = { param($Computer, $Gmsa, $Leave) $h = Get-GmsaMockHost $script:GmsaMock $Computer
                         if ($script:GmsaMock.FailWorkerOn -contains $h.Host) { throw "mock: worker failed on $Computer" }
                         if ($script:GmsaMock.FailSecretOn -contains $h.Host) { foreach ($s in $h.Services) { if ($s.DisplayName -like 'Milestone XProtect*') { $s.StartName = $Gmsa; $s.State = 'Stopped' } }; [void]$script:GmsaMock.History.Add("convert-failed $Computer"); return @('ERROR: not healthy after start (round 2): secret not written') }
                         if (@($h.Services | Where-Object { $_.DisplayName -eq 'Milestone XProtect Management Server' })) { return @('REFUSING: this is an ALL-IN-ONE Management Server') }
                         foreach ($s in $h.Services) { if ($s.DisplayName -like 'Milestone XProtect*') { $s.StartName = $Gmsa; if (@($Leave) -notcontains $s.DisplayName) { $s.State = 'Running' } } }   # like the worker: the services gmsactl says were stopped before stay stopped
                         [void]$script:GmsaMock.History.Add("convert $Computer $Gmsa"); Update-GmsaMockCover $script:GmsaMock; return @('DONE') }
    Uptime           = { param($Computer) $h = Get-GmsaMockHost $script:GmsaMock $Computer; if (-not $h -or -not $h.Reachable) { throw "mock: $Computer unreachable" }; $k = (($Computer -split '\.')[0]).ToUpper(); if ($script:GmsaMock.Uptime.ContainsKey($k)) { [double]$script:GmsaMock.Uptime[$k] } else { 1.0 } }
    Rollback         = { param($Computer, $Spec) $h = Get-GmsaMockHost $script:GmsaMock $Computer; $l = @()
                         foreach ($i in @($Spec)) { foreach ($s in @($h.Services | Where-Object { $_.DisplayName -eq $i.Service })) { $s.StartName = $i.Account; $s.State = 'Running' }; $l += "$($i.Service): account -> $($i.Account) (rc=0; 0=ok)" }
                         [void]$script:GmsaMock.History.Add("rollback $Computer"); $l }
    RetireAd         = { param($Account) $sam = (($Account -split '\\')[-1]).ToLower()
                         $l = if ($script:GmsaMock.AdLogon.ContainsKey($sam)) { $script:GmsaMock.AdLogon[$sam] } else { (Get-Date).ToUniversalTime().AddDays(-60) }
                         $dcl = if (@($script:GmsaMock.Dcs).Count) { @($script:GmsaMock.Dcs) } else { @('dc01.example.local', 'rodc01.example.local') }
                         $dcs = foreach ($dc in $dcl) {
                           if ($script:GmsaMock.DcDown -contains $dc) { [pscustomobject]@{ Dc = $dc; ReadOnly = ($dc -like 'rodc*'); LastLogon = $null; BadPasswordTime = $null; Error = 'mock: ADWS does not answer' } }
                           else { [pscustomobject]@{ Dc = $dc; ReadOnly = ($dc -like 'rodc*'); LastLogon = $(if ($dc -like 'dc01*') { $l } else { $l.AddDays(-1) }); BadPasswordTime = $null; Error = '' } } }
                         [pscustomobject]@{ Found = $true; Sam = $sam; Enabled = ($script:GmsaMock.AdDisabled -notcontains $sam); Description = ''; LastLogonTimestamp = $(if ($script:GmsaMock.Llts.ContainsKey($sam)) { $script:GmsaMock.Llts[$sam] } else { $l.AddDays(-5) }); Dcs = @($dcs) } }
    RetireEvents     = { param($Sam, $Since, $Dcs) @($script:GmsaMock.LogonEvents | Where-Object { $_.Sam -ieq $Sam -and $Dcs -contains $_.Dc -and $_.Time -gt $Since }) }
    RetireEventsMany = { param($Requests) $script:GmsaMock.EventReads++
                         @(foreach ($q in @($Requests)) { @($script:GmsaMock.LogonEvents | Where-Object { $_.Sam -ieq $q.Sam -and @($q.Dcs) -contains $_.Dc -and $_.Time -gt $q.Since }) }) }
    AuthFacts        = { param($Computer, $Since, $Until, $IdpDir, $Pattern) $k = (($Computer -split '\.')[0]).ToUpper(); [void]$script:GmsaMock.AuthReads.Add("$k $(Format-GmsaUtc $Since)")
                         $h = Get-GmsaMockHost $script:GmsaMock $Computer; if ($h -and -not $h.Reachable) { throw "mock: $Computer unreachable" }
                         if ($script:GmsaMock.AuthFacts.ContainsKey($k)) { $script:GmsaMock.AuthFacts[$k] } else { New-GmsaAuthFacts @{ Host = $k; SinceUtc = $Since.ToString('o'); UntilUtc = $Until.ToString('o') } } }
    AuthCollected    = { param($Computer, $Since) $k = (($Computer -split '\.')[0]).ToUpper()
                         if ($script:GmsaMock.Collector.ContainsKey($k)) { $c = $script:GmsaMock.Collector[$k]; [pscustomobject]@{ Installed = [bool]$c.Installed; Facts = @($c.Facts); LastUtc = $(if (@($c.Facts).Count) { @($c.Facts | ForEach-Object { ConvertTo-GmsaAuthUtc $_.UntilUtc } | Sort-Object)[-1] }) } }
                         else { [pscustomobject]@{ Installed = $false; Facts = @(); LastUtc = $null } } }
    AuthCollector    = { param($Computer, $Action, $Content) $k = (($Computer -split '\.')[0]).ToUpper(); [void]$script:GmsaMock.History.Add("collector $Action $k")
                         if ($Action -eq 'Install') { $script:GmsaMock.Collector[$k] = @{ Installed = $true; Facts = @(); Content = $Content }; "installed on $k" } else { $script:GmsaMock.Collector.Remove($k); "removed from $k" } }
    IisAuth          = { param($Computer) $k = (($Computer -split '\.')[0]).ToUpper(); @(if ($script:GmsaMock.Iis.ContainsKey($k)) { $script:GmsaMock.Iis[$k] }) }
    DnsRecords       = { param($Zone) if ($script:GmsaMock.DnsFail) { throw 'mock: DNS zone not readable' }; @($script:GmsaMock.DnsRecs) }
    ClientConfig     = { param($Computer) $k = (($Computer -split '\.')[0]).ToUpper(); @(if ($script:GmsaMock.ClientCfg.ContainsKey($k)) { $script:GmsaMock.ClientCfg[$k] }) }
    KrbClientTest    = { param($Computer, $Names, $Domain) $k = (($Computer -split '\.')[0]).ToUpper(); [void]$script:GmsaMock.History.Add("krbtest $k")
                         if ($script:GmsaMock.ClientTests.ContainsKey($k)) { $script:GmsaMock.ClientTests[$k] } else { throw "mock: no client test for $k" } }
    RetireDisable    = { param($Sam, $Note) $script:GmsaMock.AdDisabled += $Sam.ToLower(); [void]$script:GmsaMock.History.Add("disable $Sam"); "disabled $Sam; note added to its description" }
    MilestoneAccounts= { param($Computer) $h = Get-GmsaMockHost $script:GmsaMock $Computer; if (-not $h -or -not $h.Reachable) { throw "mock: $Computer unreachable" }
                         @($h.Services | Where-Object { $_.DisplayName -like 'Milestone XProtect*' } | ForEach-Object { [pscustomobject]@{ DisplayName = $_.DisplayName; StartName = $_.StartName; State = $_.State } }) }
    SpnConnect       = { $script:GmsaMock.SpnConnects++; if ($script:GmsaMock.SpnDenied) { throw 'mock: SPN account refused' }; 'mock-da' }
    SpnOwners        = { param($Spn) $k = $Spn.ToLower(); @(if ($script:GmsaMock.Spns.Contains($k)) { $script:GmsaMock.Spns[$k] | ForEach-Object { [pscustomobject]@{ Account = $_; Class = 'user' } } }) }
    VideoOsSpns      = { @($script:GmsaMock.Spns.Keys | ForEach-Object { $k = $_; $script:GmsaMock.Spns[$k] | ForEach-Object { [pscustomobject]@{ Account = $_; Class = 'user'; Spn = $k } } }) }
    SetSpn           = { param($Detail) $g = (([string]$Detail.Gmsa -split '\\')[-1]); $done = @()
                         foreach ($spn in @($Detail.Spns)) { $k = $spn.ToLower(); $own = @(if ($script:GmsaMock.Spns.Contains($k)) { $script:GmsaMock.Spns[$k] })
                           foreach ($o in @($own | Where-Object { $_ -ine $g })) { $done += "$spn removed from $o" }
                           if (-not ($own -icontains $g)) { $done += "$spn added to $g" }
                           $script:GmsaMock.Spns[$k] = @($g) }
                         [void]$script:GmsaMock.History.Add("spn $g $(@($Detail.Spns).Count)"); if ($done) { $done -join '; ' } else { 'NO CHANGE' } }
    SetSpnOn         = { param($Detail) $g = [string]$Detail.Account; $done = @()
                         foreach ($spn in @($Detail.Spns)) { $k = $spn.ToLower(); $own = @(if ($script:GmsaMock.Spns.Contains($k)) { $script:GmsaMock.Spns[$k] })
                           foreach ($o in @($own | Where-Object { $_ -ine $g })) { $done += "$spn removed from $o" }
                           if (-not ($own -icontains $g)) { $done += "$spn added to $g" }
                           $script:GmsaMock.Spns[$k] = @($g) }
                         [void]$script:GmsaMock.History.Add("spnon $g $(@($Detail.Spns).Count)"); if ($done) { $done -join '; ' } else { 'NO CHANGE' } }
    AccountEnc       = { param($Sam) [pscustomobject]@{ EncTypes = $(if ($script:GmsaMock.AcctEnc.ContainsKey($Sam)) { $script:GmsaMock.AcctEnc[$Sam] } else { $null }); PwdLastSet = '2019-03-01T00:00:00Z'; Dn = "CN=$Sam,DC=example,DC=local" } }
    SetAccountEnc    = { param($Sam, $Value) if ($null -eq $Value) { $script:GmsaMock.AcctEnc.Remove($Sam) } else { $script:GmsaMock.AcctEnc[$Sam] = [int]$Value }; [void]$script:GmsaMock.History.Add("acctenc $Sam $Value"); "${Sam}: encryption types set to $Value" }
    TestTicket       = { param($Computer, $Spn) $own = @($script:GmsaMock.Spns[$Spn.ToLower()]) | Select-Object -First 1
                         if ($script:GmsaMock.NoAesKey -contains $own -and $script:GmsaMock.AcctEnc.ContainsKey($own) -and ($script:GmsaMock.AcctEnc[$own] -band 0x4) -eq 0) { 'FAILED Error calling API LsaCallAuthenticationPackage (GetTicket substatus): 0x8009030e KDC has no support for encryption type' } else { 'OK AES-256-CTS-HMAC-SHA1-96' } }
    SetOu            = { param($Ou) $script:GmsaMock.Ou = $Ou }
    NetSvcFallback   = { param($Detail, $Domain) $h = Get-GmsaMockHost $script:GmsaMock $Detail.Host
                         $isFo = @($Detail.Services) -contains 'Milestone XProtect Failover Server'
                         foreach ($s in @($h.Services | Where-Object { @($Detail.Services) -contains $_.DisplayName })) { $s.StartName = 'NT AUTHORITY\NetworkService'; if (-not ($isFo -and $s.DisplayName -eq 'Milestone XProtect Recording Server')) { $s.State = 'Running' } }
                         [void]$script:GmsaMock.History.Add("netsvcfallback $($Detail.Host) $(@($Detail.Services) -join ',') storage=$(@($Detail.StoragePaths) -join ',')")
                         @(@($Detail.Services) | ForEach-Object { "RESULT $_ = NT AUTHORITY\NetworkService/Running" }) }
    # start settings: each mock service starts as the XProtect installer leaves it (Automatic, recovery: two restarts
    # after 60 s, reset after 600 s); StartupFail lists hosts whose change fails
    Startup          = { param($Computer, $Mode, $Names, $Before) $h = Get-GmsaMockHost $script:GmsaMock $Computer
                         if (-not $h -or -not $h.Reachable) { throw "${Computer}: WinRM unreachable" }
                         [void]$script:GmsaMock.History.Add("startup $Mode $((($Computer -split '\.')[0]).ToUpper()) $(@($Names) -join ',')")
                         $cl = if ($script:GmsaMock.CachedLogons.ContainsKey((($Computer -split '\.')[0]).ToUpper())) { [string]$script:GmsaMock.CachedLogons[(($Computer -split '\.')[0]).ToUpper()] } else { '10' }
                         $snap = { param($s) [pscustomobject]@{ DisplayName = [string]$s.DisplayName; Name = [string]$s.Name; StartMode = [string]$s.StartMode; State = [string]$s.State; Delayed = [bool]$s.Delayed; Reset = [int64]$s.Reset; Actions = [string]$s.Actions; CachedLogons = $cl } }
                         foreach ($n in @($Names)) {
                           $s = @($h.Services | Where-Object { $_.DisplayName -eq $n }) | Select-Object -First 1
                           if (-not $s) { [pscustomobject]@{ DisplayName = $n; Result = 'MISSING'; Detail = 'service not found'; Before = $null; After = $null }; continue }
                           foreach ($p in @(@('Delayed', $false), @('Reset', [int64]600), @('Actions', 'restart/60000/restart/60000'))) { if ($s.PSObject.Properties.Name -notcontains $p[0]) { $s | Add-Member -NotePropertyName $p[0] -NotePropertyValue $p[1] } }
                           $b = & $snap $s
                           if ($Mode -eq 'read') { [pscustomobject]@{ DisplayName = $n; Result = 'READ'; Detail = ''; Before = $b; After = $b }; continue }
                           if ($Mode -eq 'set') {
                             if ($b.StartMode -ne 'Auto') { [pscustomobject]@{ DisplayName = $n; Result = 'SKIPPED'; Detail = "start mode $($b.StartMode): left as it is"; Before = $b; After = $b }; continue }
                             if (@($script:GmsaMock.StartupFail) -contains (($Computer -split '\.')[0]).ToUpper()) { [pscustomobject]@{ DisplayName = $n; Result = 'FAILED'; Detail = 'recovery: rc=5 Access is denied.'; Before = $b; After = $b }; continue }
                             $same = -not $b.Delayed -and $b.Actions -eq $script:GmsaStartupActions -and $b.Reset -eq 86400
                             $s.Delayed = $false; $s.Actions = $script:GmsaStartupActions; $s.Reset = [int64]86400
                             [pscustomobject]@{ DisplayName = $n; Result = $(if ($same) { 'NO CHANGE' } else { 'OK' }); Detail = ''; Before = $b; After = (& $snap $s) }; continue }
                           $r0 = @(@($Before) | Where-Object { $_ -and [string]$_.DisplayName -eq $n }) | Select-Object -First 1
                           if (-not $r0) { [pscustomobject]@{ DisplayName = $n; Result = 'SKIPPED'; Detail = 'no recorded settings'; Before = $b; After = $b }; continue }
                           $s.Delayed = [bool]$r0.Delayed; $s.Actions = [string]$r0.Actions; $s.Reset = [int64]$r0.Reset
                           [pscustomobject]@{ DisplayName = $n; Result = 'RESTORED'; Detail = ''; Before = $b; After = (& $snap $s) } } }
    NetSvc           = { param($Detail, $ManagementServer, $Domain) $h = Get-GmsaMockHost $script:GmsaMock $Detail.Host
                         foreach ($s in @($h.Services | Where-Object { @($Detail.Services) -contains $_.DisplayName })) { $s.StartName = 'NT AUTHORITY\NetworkService'; $s.State = 'Running' }
                         if (@($Detail.Services) -contains 'Milestone XProtect Mobile Server') { $ms = (($ManagementServer -split '\.')[0]).ToUpper(); $hn = (($Detail.Host -split '\.')[0]).ToUpper()
                           $script:GmsaMock.MobileRole += $(if ($hn -eq $ms) { 'NT AUTHORITY\NetworkService' } else { "$Domain\$hn`$" }) }
                         [void]$script:GmsaMock.History.Add("netsvc $($Detail.Host) $(@($Detail.Services) -join ',')")
                         @(if (@($Detail.Services) -contains 'Milestone XProtect Mobile Server') { "$($script:GmsaMock.MobileRole[-1]) added to role 'Mobile Server service' (not an administrator)" }) +
                         @(foreach ($n in @($Detail.Services)) { "RESULT $n = NT AUTHORITY\NetworkService/Running" }) + 'DONE' }
    MobileRole       = { param($HostName, $ManagementServer, $Domain) $ms = (($ManagementServer -split '\.')[0]).ToUpper(); $h = (($HostName -split '\.')[0]).ToUpper()
                         $id = if ($h -eq $ms) { 'NT AUTHORITY\NetworkService' } else { "$Domain\$h`$" }
                         [pscustomobject]@{ Identity = $id; Roles = @(if ($script:GmsaMock.MobileRole -contains $id) { 'Mobile Server service' }); Admin = @(); InMobileRole = ($script:GmsaMock.MobileRole -contains $id) } }
    HostPassword     = { $true }
    SetHostCred      = { param($Cred) }
    GmsaVisible      = { param($Computer, $Gmsa, $NameOnly) [void]$script:GmsaMock.VisibleChecks.Add("$((($Computer -split '\.')[0]).ToUpper())$(if ($NameOnly) { ' name' })"); $k = (($Computer -split '\.')[0]).ToUpper(); $n = 0; if ($script:GmsaMock.NotVisible.ContainsKey($k)) { $n = $script:GmsaMock.NotVisible[$k] }
                         if ($n -gt 0) { $script:GmsaMock.NotVisible[$k] = $n - 1; [pscustomobject]@{ Visible = $false; Dc = 'rodc01.example.local'; Detail = 'mock: not replicated' } } else { [pscustomobject]@{ Visible = $true; Dc = 'rodc01.example.local'; Detail = '' } } }
    GmsaSid          = { param($Gmsa) Get-GmsaMockSid $Gmsa }
    StartFsGrant     = { param($Detail) if ($script:GmsaMock.FailFsOn -contains $Detail.Path) { throw "mock: share grant failed on $($Detail.Path)" }
                         $script:GmsaMock.FsRunning++; if ($script:GmsaMock.FsRunning -gt $script:GmsaMock.FsMaxParallel) { $script:GmsaMock.FsMaxParallel = $script:GmsaMock.FsRunning }
                         [pscustomobject]@{ Detail = $Detail; Polls = 2 } }
    FsGrantState     = { param($Handle) $Handle.Polls--; if ($Handle.Polls -gt 0) { return [pscustomobject]@{ State = 'running'; Text = '' } }
                         $script:GmsaMock.FsRunning--; $d = $Handle.Detail
                         $script:GmsaMock.Grants += [pscustomobject]@{ Path = $d.Path; Gmsa = $d.Gmsa; Share = $(if ($d.NeedShare) { $d.ShareRight } else { '' }); Ntfs = $(if ($d.NeedNtfs) { $d.NtfsRights } else { '' }) }
                         [void]$script:GmsaMock.History.Add("grant $($d.Path) $($d.Gmsa)"); [pscustomobject]@{ State = 'done'; Text = "granted $($d.ShareRight) / $($d.NtfsRights)" } }
    SyncToDc         = { param($Gmsa, $Dc) $script:GmsaMock.Syncs += "$Gmsa>$Dc"; if ($script:GmsaMock.SyncDenied) { throw 'mock: Access is denied' }
                         foreach ($k in @($script:GmsaMock.NotVisible.Keys)) { $script:GmsaMock.NotVisible[$k] = 0 }; '2 object(s) replicated from dc01 to rodc01' }
    PermAccount      = { 'EXAMPLE\operator' }
    PermServer       = { 'dc01.example.local' }
    PermDomain       = { [pscustomobject]@{ Dn = 'DC=example,DC=local'; Users = 'CN=Users,DC=example,DC=local'; Msa = 'CN=Managed Service Accounts,DC=example,DC=local'; Sid = 'S-1-5-21-9' } }
    PermAccountGroups= { @($script:GmsaMock.PermGroups) }
    PermFindGroup    = { param($Name) @($script:GmsaMock.PermGroups) + @($script:GmsaMock.OtherGroups) | Where-Object { $_.Name -ieq (($Name -split '\\')[-1]) } | Select-Object -First 1 }
    PermObject       = { param($Kind, $Name) $n = (($Name -split '\\')[-1]).TrimEnd('$')
                         switch ($Kind) {
                           'gmsa'     { if ($script:GmsaMock.Gmsas.Contains("$n`$")) { [pscustomobject]@{ Dn = "CN=$n,OU=gMSAs,DC=example,DC=local"; Protected = $false } } }
                           'computer' { [pscustomobject]@{ Dn = "CN=$n,OU=Recorders,DC=example,DC=local"; Protected = $false } }
                           default    { [pscustomobject]@{ Dn = "CN=$n,OU=Service Accounts,DC=example,DC=local"; Protected = $false } } } }
    PermAdState      = { param($Group, $Computer, $Gmsa) $k = (($Gmsa -split '\\')[-1]).TrimEnd('$') + '$'
                         [pscustomobject]@{ GroupExists = $script:GmsaMock.Members.ContainsKey($Group); ComputerMember = $script:GmsaMock.Members.ContainsKey($Group)
                                            GmsaExists = $script:GmsaMock.Gmsas.ContainsKey($k); GmsaAllowsGroup = ($script:GmsaMock.Gmsas.ContainsKey($k) -and $script:GmsaMock.Gmsas[$k] -eq $Group) } }
    PermExists       = { param($Dn) $Dn -like '*DC=example,DC=local' }
    PermAcl          = { param($Dn) @(if ($script:GmsaMock.Acl.Contains($Dn)) { $script:GmsaMock.Acl[$Dn] }) }
    PermGrant        = { param($Specs, $GroupSid, $Credential)
                         foreach ($s in @($Specs)) {
                           if (-not $script:GmsaMock.Acl.Contains($s.Target)) { $script:GmsaMock.Acl[$s.Target] = @() }
                           $script:GmsaMock.Acl[$s.Target] += [pscustomobject]@{ Sid = $GroupSid; Allow = $true; Rights = $s.Rights; ObjectType = $s.Object; InheritedType = $s.Inherited
                             InheritOnly = $false; ContainerInherit = ($s.Scope -eq 'descendants') }
                           [void]$script:GmsaMock.PermGrants.Add("$($s.Kind)@$($s.Target)") } }
    PermEffective    = { param($GroupC, $GmsaC, $Holders, $Gmsas) @(if ($GroupC) { [pscustomobject]@{ What = "create groups in $GroupC"; Ok = ($script:GmsaMock.PermGrants.Count -gt 0) } }) }
    # groups a gMSA joins: writable unless listed in NoWriteGroups (and not granted since)
    PermGroupAccess  = { param($Names) @(foreach ($n in @($Names)) { $sam = ([string]$n -split '\\')[-1]; $dn = "CN=$sam,OU=Groups,DC=example,DC=local"
                           [pscustomobject]@{ Name = [string]$n; Found = $true; Dn = $dn; Sid = "S-1-5-21-9-g-$sam"; CanWrite = (@($script:GmsaMock.NoWriteGroups) -notcontains $sam) } }) }
    PermFindPrincipal= { param($Name) $n = (([string]$Name -split '\\')[-1]); if ($n -ieq 'opuser') { [pscustomobject]@{ Name = 'opuser'; Sid = 'S-1-5-21-9-2001'; Dn = 'CN=opuser,OU=Users,DC=example,DC=local' } }
                           else { @($script:GmsaMock.PermGroups) + @($script:GmsaMock.OtherGroups) | Where-Object { $_.Name -ieq $n } | Select-Object -First 1 } }
    RegistrationFacts= { param($Computer) $h = Get-GmsaMockHost $script:GmsaMock $Computer; if (-not $h -or -not $h.Reachable) { throw "mock: $Computer unreachable" }
                         $k = (($Computer -split '\.')[0]).ToUpper(); $now = [DateTime]::UtcNow; $base = $now.AddHours(-1); $iso = { param($t) if ($t) { ([DateTime]$t).ToString('o') } else { '' } }
                         $bk = @(if ($script:GmsaMock.RegBroken.ContainsKey($k)) { $script:GmsaMock.RegBroken[$k] })
                         $line = { param($t, $text, $m) [pscustomobject]@{ Time = (& $iso $t); Text = $text; Match = $m } }
                         $isFo = [bool]@($h.Services | Where-Object { $_.DisplayName -eq 'Milestone XProtect Failover Server' })
                         $svc = @($h.Services | Where-Object { $_.DisplayName -like 'Milestone XProtect*' } | ForEach-Object { [pscustomobject]@{ DisplayName = $_.DisplayName; Name = $_.Name; State = $_.State
                                  StartMode = $(if ($isFo -and $_.DisplayName -eq 'Milestone XProtect Recording Server') { 'Manual' } else { 'Auto' }); StartName = $_.StartName; StartedUtc = $(if ($_.State -eq 'Running') { & $iso $base.AddMinutes(1) } else { '' }) } })
                         $rs = $svc | Where-Object { $_.DisplayName -eq 'Milestone XProtect Recording Server' } | Select-Object -First 1
                         $tk = if ($script:GmsaMock.Takeovers.ContainsKey($k)) { $script:GmsaMock.Takeovers[$k] } else { $null }
                         $covering = @($script:GmsaMock.Covering.Values | Where-Object { $_ -and (($_ -split '\.')[0]).ToUpper() -eq $k }).Count -gt 0
                         $recStarted = $null; $recBroken = $null; $foFail = $null
                         if ($isFo) { if ($tk) { $recStarted = & $line $tk.Time "Recording server '$($tk.Name)' started." $tk.Name; $foFail = & $line $tk.Time.AddSeconds(-2) 'New state: Failover' 'Failover'; if ($tk.Broken) { $recBroken = & $line $tk.Time.AddSeconds(2) 'registration to the management server is broken' '' } }
                                      else { $recStarted = & $line $base.AddDays(-1) "Recording server 'old' started." 'old' } }
                         elseif ($rs -and $rs.State -eq 'Running') { $recStarted = & $line $base.AddMinutes(2) "Recording server '$k' started." $k }
                         if (-not $isFo -and $bk -contains 'rec') { $recBroken = & $line $base.AddMinutes(3) 'registration to the management server is broken' '' }
                         $fsRun = [bool]@($svc | Where-Object { $_.DisplayName -eq 'Milestone XProtect Failover Server' -and $_.State -eq 'Running' })
                         [pscustomobject]@{ NowUtc = (& $iso $now); Services = $svc
                           Secrets = [pscustomobject]@{ Recording = [pscustomobject]@{ Exists = ($bk -notcontains 'secret'); WrittenUtc = (& $iso $base) }; Failover = [pscustomobject]@{ Exists = $true; WrittenUtc = (& $iso $base) }; DataCollector = [pscustomobject]@{ Exists = $true; WrittenUtc = (& $iso $base) } }
                           Rec = [pscustomobject]@{ Started = $recStarted; Broken = $recBroken; SecretError = $null
                                                    Banks = @(if ($rs -and $rs.State -eq 'Running') { [pscustomobject]@{ Name = 'Local default'; Path = 'C:\MediaDatabase'; Available = -not ($script:GmsaMock.BankFail.ContainsKey($k) -and $script:GmsaMock.BankFail[$k]); Time = (& $iso $base.AddMinutes(2)) } }) }
                           Fo = [pscustomobject]@{ State = $(if (-not $isFo) { $null } elseif ($bk -contains 'fo') { & $line $base.AddMinutes(2) 'New state: FatalError' 'FatalError' } elseif ($covering) { & $line $now.AddSeconds(-5) 'New state: Failover' 'Failover' } else { & $line $base.AddMinutes(1).AddSeconds(20) 'New state: Watching' 'Watching' })
                                                   Starting = $(if ($isFo) { & $line $base.AddMinutes(1) 'New state: Starting' 'Starting' }); Failover = $foFail
                                                   Token = $(if ($isFo -and $fsRun -and $bk -notcontains 'fo') { & $line $base.AddMinutes(1).AddSeconds(10) 'Token successfully obtained from the authorization server.' '' }); Fatal = $(if ($bk -contains 'fo') { & $line $base.AddMinutes(2) 'Cannot find the secret file' '' }) }
                           Dc = [pscustomobject]@{ Ok = (& $line $now.AddMinutes(-1) 'Successfully maintained live counters' ''); Retry = $(if ($bk -contains 'dc') { & $line $now.AddSeconds(-20) 'Retrying: RegisterDataCollectorServerCommand' '' }); Error = $null } } }
    Register         = { param($Computer, $Restart) $h = Get-GmsaMockHost $script:GmsaMock $Computer; $k = (($Computer -split '\.')[0]).ToUpper()
                         $script:GmsaMock.RegBroken.Remove($k); $script:GmsaMock.Registered += $k
                         foreach ($s in @($h.Services | Where-Object { @($Restart) -contains $_.DisplayName })) { $s.State = 'Running' }
                         [void]$script:GmsaMock.History.Add("register $Computer"); @('/register exit 0') + @(@($Restart) | ForEach-Object { "${_}: Running" }) }
    StartServices    = { param($Computer, $Names) $h = Get-GmsaMockHost $script:GmsaMock $Computer; $k = (($Computer -split '\.')[0]).ToUpper()
                         [void]$script:GmsaMock.History.Add("start $Computer $(@($Names) -join ',')")
                         foreach ($s in @($h.Services | Where-Object { @($Names) -contains $_.DisplayName })) { if ($script:GmsaMock.StartFails -contains $k -or $script:GmsaMock.NoLogonRight -contains $k) { "$($s.DisplayName): Cannot start service" } else { $s.State = 'Running'; "$($s.DisplayName): started" } } }
    RestartServices  = { param($Computer, $Names) $k = (($Computer -split '\.')[0]).ToUpper(); if (@($Names) -contains 'Milestone XProtect Recording Server' -and $script:GmsaMock.StorageGrants.ContainsKey($k)) { $script:GmsaMock.BankFail[$k] = $false }; $script:GmsaMock.KrbRestarted[$k] = [DateTime]::UtcNow; [void]$script:GmsaMock.History.Add("restart $Computer $(@($Names) -join ',')"); @(@($Names) | ForEach-Object { "${_}: restarted" }) }
    KerberosHost     = { param($Computer) $h = Get-GmsaMockHost $script:GmsaMock $Computer; if (-not $h -or -not $h.Reachable) { throw "mock: $Computer unreachable" }; $k = (($Computer -split '\.')[0]).ToUpper()
                         $st = if ($script:GmsaMock.KrbRestarted.ContainsKey($k)) { $script:GmsaMock.KrbRestarted[$k] } else { [DateTime]::UtcNow.AddDays(-2) }
                         [pscustomobject]@{ NowUtc = [DateTime]::UtcNow.ToString('o'); Dc = 'rodc01.example.local'; OffsetSec = $(if ($script:GmsaMock.KrbSkew.ContainsKey($k)) { [double]$script:GmsaMock.KrbSkew[$k] } else { 0.2 }); OffsetError = ''; TimeSource = 'rodc01.example.local'
                           SecureChannel = $(if ($script:GmsaMock.KrbChannel.ContainsKey($k)) { [bool]$script:GmsaMock.KrbChannel[$k] } else { $true }); SecureChannelError = ''; ConsoleSkewSec = 0; EncPolicy = $(if ($script:GmsaMock.KrbHostPolicy.ContainsKey($k)) { $script:GmsaMock.KrbHostPolicy[$k] } else { 0x7ffffff0 })
                           Services = @($h.Services | Where-Object { $_.DisplayName -like 'Milestone XProtect*' } | ForEach-Object { [pscustomobject]@{ DisplayName = $_.DisplayName; State = $_.State; StartMode = 'Auto'; StartName = $_.StartName; StartedUtc = $(if ($_.State -eq 'Running') { $st.ToString('o') } else { '' }) } }) } }
    KerberosAd       = { param($Gmsa, $Computer) $n = (($Gmsa -split '\\')[-1]).TrimEnd('$'); $k = (($Computer -split '\.')[0]).ToUpper()
                         if ($script:GmsaMock.KrbMissing -contains $n) { return [pscustomobject]@{ Exists = $false; Name = $n } }
                         $grp = "MilestoneHosts-$k"
                         [pscustomobject]@{ Exists = $true; Name = $n; Dn = "CN=$n,OU=gMSAs,DC=example,DC=local"; EncTypes = $(if ($script:GmsaMock.KrbEnc.ContainsKey($n)) { $script:GmsaMock.KrbEnc[$n] } else { 28 })
                           AllowedGroups = @($grp); AllowedVia = @(if ($script:GmsaMock.KrbNotAllowed -notcontains $k) { $grp }); Spns = @()
                           Groups = @(if ($script:GmsaMock.KrbLateGroup.ContainsKey($n)) { [pscustomobject]@{ Group = $script:GmsaMock.KrbLateGroup[$n]; Dn = "CN=$($script:GmsaMock.KrbLateGroup[$n]),DC=example,DC=local"; AddedUtc = [DateTime]::UtcNow.AddDays(-1).ToString('o') } }); ComputerDn = "CN=$k,DC=example,DC=local" } }
    AddComputerToGroup = { param($Computer, $Group) $k = (($Computer -split '\.')[0]).ToUpper(); $script:GmsaMock.KrbNotAllowed = @($script:GmsaMock.KrbNotAllowed | Where-Object { $_ -ne $k })
                         [void]$script:GmsaMock.History.Add("addgroup $Computer $Group"); "$k`$ added to $Group" }
    SetEncTypes      = { param($Gmsa, $Target) $n = (($Gmsa -split '\\')[-1]).TrimEnd('$'); $script:GmsaMock.KrbEnc[$n] = $(if ($Target -eq 'AES256') { 16 } else { 24 }); [void]$script:GmsaMock.History.Add("enctypes $n $Target"); "$n`$: Kerberos encryption types set to $Target" }
    SetKrbTarget     = { param($Target) $script:GmsaMock.KrbTarget = $Target }
    KrbDcs           = { @([pscustomobject]@{ Name = 'dc01.example.local'; ReadOnly = $false }, [pscustomobject]@{ Name = 'rodc01.example.local'; ReadOnly = $true }) }
    KrbDcFacts       = { param($Dc, $SinceUtc, $Max) $k = (($Dc -split '\.')[0]).ToLower()
                         if ($script:GmsaMock.KrbDcDown -contains $k) { throw "mock: WinRM to $Dc refused" }
                         [pscustomobject]@{ Policy = $(if ($script:GmsaMock.KrbDcPolicy.ContainsKey($k)) { $script:GmsaMock.KrbDcPolicy[$k] } else { 0x7ffffff8 }); KdcDefault = $null; AuditTgs = 'Success and Failure'; AuditAs = 'Success and Failure'
                           Events = @($script:GmsaMock.KrbTickets | Where-Object { $_.Dc -eq $k }); Read = 0; Capped = $false; Error = '' } }
    KrbSpnAccounts   = { @($script:GmsaMock.KrbSpnAccts) }
    SyncClock        = { param($Computer) $k = (($Computer -split '\.')[0]).ToUpper(); $script:GmsaMock.KrbSkew[$k] = 0.1; [void]$script:GmsaMock.History.Add("resync $Computer"); 'The command completed successfully.' }
    RepairChannel    = { param($Computer) $k = (($Computer -split '\.')[0]).ToUpper(); $script:GmsaMock.KrbChannel[$k] = $true; [void]$script:GmsaMock.History.Add("repairchannel $Computer"); 'secure channel repaired' }
    RenewTickets     = { param($Computer) $k = (($Computer -split '\.')[0]).ToUpper(); [void]$script:GmsaMock.History.Add("renew $Computer"); if ($script:GmsaMock.KrbRenewFixes -contains $k) { $script:GmsaMock.Booted[$k] = $true } }
    LogonRightFacts  = { param($Computer) $h = Get-GmsaMockHost $script:GmsaMock $Computer; $k = (($Computer -split '\.')[0]).ToUpper()
                         $acc = @(@($h.Services | Where-Object { $_.DisplayName -like 'Milestone XProtect*' -and [string]$_.StartName -notmatch '(?i)^(LocalSystem|NT AUTHORITY\\)' }) | Group-Object StartName | ForEach-Object {
                                  $an = $_.Name; [pscustomobject]@{ Account = $an; Sid = (Get-GmsaMockSid $an); Services = @($_.Group | ForEach-Object { $_.DisplayName }); GroupSids = @(if ($script:GmsaMock.AcctGroups.ContainsKey($an.ToLower())) { $script:GmsaMock.AcctGroups[$an.ToLower()] }) } })
                         $pol = if ($script:GmsaMock.LogonPolicy.ContainsKey($k)) { $script:GmsaMock.LogonPolicy[$k] } elseif ($script:GmsaMock.NoLogonRight -contains $k) { [pscustomobject]@{ Gpo = 'ORG - Service logon'; Sids = @('S-1-5-21-9-77') } } else { $null }
                         $local = @(if ($script:GmsaMock.LocalGrants.ContainsKey($k)) { $script:GmsaMock.LocalGrants[$k] })
                         [pscustomobject]@{ Allow = $(if ($pol) { @($pol.Sids) + $local } else { @($acc | ForEach-Object { $_.Sid }) + $local }); Deny = @(); AllowGpo = $(if ($pol) { $pol.Gpo } else { '' }); DenyGpo = ''
                                            GpoAllow = $(if ($pol) { @($pol.Sids) } else { @() }); Accounts = $acc
                                            Events = @(if ($script:GmsaMock.NoLogonRight -contains $k) { [pscustomobject]@{ Time = [DateTime]::UtcNow.AddHours(-1).ToString('o'); Text = "The Milestone XProtect Data Collector Server service was unable to log on as $(@($acc)[0].Account) with the currently configured password" } }) } }
    GrantServiceLogon= { param($Computer, $Sid) $k = (($Computer -split '\.')[0]).ToUpper(); $script:GmsaMock.NoLogonRight = @($script:GmsaMock.NoLogonRight | Where-Object { $_ -ne $k })
                         if (-not $script:GmsaMock.LocalGrants.ContainsKey($k)) { $script:GmsaMock.LocalGrants[$k] = @() }; $script:GmsaMock.LocalGrants[$k] += $Sid; [void]$script:GmsaMock.History.Add("grantlogon $k"); 'granted' }
    RightAccounts    = { param($Accounts) @(foreach ($a in @($Accounts)) { [pscustomobject]@{ Account = $a; Sid = (Get-GmsaMockSid $a); GroupSids = @(if ($script:GmsaMock.AcctGroups.ContainsKey($a.ToLower())) { $script:GmsaMock.AcctGroups[$a.ToLower()] }) } }) }
    DomainGroups     = { param($Sids) @(foreach ($sid in @($Sids)) { if ($script:GmsaMock.GroupNames.ContainsKey($sid)) { [pscustomobject]@{ Sid = $sid; Name = $script:GmsaMock.GroupNames[$sid]; Dn = "CN=$sid" } } }) }
    JoinLogonGroups  = { param($Detail) $g = ([string]$Detail.Gmsa).ToLower(); if (-not $script:GmsaMock.AcctGroups.ContainsKey($g)) { $script:GmsaMock.AcctGroups[$g] = @() }
                         @(foreach ($sid in @($Detail.GroupSids)) { if ($script:GmsaMock.AcctGroups[$g] -contains $sid) { "$($Detail.Gmsa) already in $($script:GmsaMock.GroupNames[$sid])" } else { $script:GmsaMock.AcctGroups[$g] += $sid; [void]$script:GmsaMock.History.Add("logonjoin $($Detail.Gmsa) $sid"); "$($Detail.Gmsa) added to $($script:GmsaMock.GroupNames[$sid])" } }) }
    ServiceFailureCause = { param($Computer, $Names) $k = (($Computer -split '\.')[0]).ToUpper(); $r = @{}; foreach ($n in @($Names)) { $r[$n] = $(if ($script:GmsaMock.FailCause.ContainsKey("$k|$n")) { $script:GmsaMock.FailCause["$k|$n"] } else { '' }) }; $r }
    FileServerProbe  = { param($Server) [pscustomobject]@{ Resolves = $false; Address = ''; Ping = $false; Smb = $false } }
    RecorderStorage  = { param($RecorderName) $r = @($script:GmsaMock.Fleet.Recorders) | Where-Object { $_.Name -eq $RecorderName } | Select-Object -First 1
                         @(foreach ($st in @($r.Storage)) { if ($script:GmsaMock.RemovedArchives -contains "$RecorderName|$($st.Name)") { continue }
                             [pscustomobject]@{ Kind = $st.Kind; Storage = 'Local'; Name = $st.Name; Path = $st.Path; RetainMinutes = $(if ($st.Kind -eq 'archive') { 43200 } else { 1440 }); LiveRetainMinutes = 1440 } }) }
    RemoveArchive    = { param($RecorderName, $StorageName, $ArchiveName) $script:GmsaMock.RemovedArchives += "$RecorderName|$ArchiveName"; [void]$script:GmsaMock.History.Add("removearchive $RecorderName $ArchiveName"); "archive '$ArchiveName' removed from $RecorderName" }
    RebootStart      = { param($Computer) [void]$script:GmsaMock.History.Add("rebootstart $Computer"); & $script:GmsaMockProvider.Reboot $Computer }
    RebootWait       = { param($Computer) [void]$script:GmsaMock.History.Add("rebootwait $Computer") }
    StartWorker      = { param($Computer, $Gmsa, $Leave) [void]$script:GmsaMock.History.Add("workerstart $Computer"); $script:GmsaMock.WorkerOut[(($Computer -split '\.')[0]).ToUpper()] = @(& $script:GmsaMockProvider.RunWorker $Computer $Gmsa $Leave) }
    WaitWorker       = { param($Computer) [void]$script:GmsaMock.History.Add("workerwait $Computer"); $k = (($Computer -split '\.')[0]).ToUpper(); $o = @($script:GmsaMock.WorkerOut[$k]); $script:GmsaMock.WorkerOut.Remove($k); $o }
    Sleep            = { param($Seconds) [void]$script:GmsaMock.Slept.Add([int]$Seconds) }
    FailoverStatus   = { param($Computer) $k = (($Computer -split '\.')[0]).ToUpper(); $n = [DateTime]::UtcNow
                         $c = @($script:GmsaMock.Covering.Values | Where-Object { $_ -and (($_ -split '\.')[0]).ToUpper() -eq $k }).Count -gt 0
                         # MergePolls: how many more reads a failover keeps "covering" after its primary is back (a merge that takes a while)
                         if (-not $c -and $script:GmsaMock.MergePolls.ContainsKey($k) -and $script:GmsaMock.MergePolls[$k] -gt 0) { $script:GmsaMock.MergePolls[$k]--; $c = $true }
                         $tk = if ($script:GmsaMock.Takeovers.ContainsKey($k)) { ([DateTime]$script:GmsaMock.Takeovers[$k].Time).AddSeconds(-1) } else { $n.AddDays(-1) }
                         $t1 = if ($script:GmsaMock.Takeovers.ContainsKey($k)) { $script:GmsaMock.Takeovers[$k] } else { $null }
                         $rsv = Get-GmsaMockSvc $script:GmsaMock $Computer 'Milestone XProtect Recording Server'
                         $isFoH = [bool](Get-GmsaMockSvc $script:GmsaMock $Computer 'Milestone XProtect Failover Server')
                         $rsT = if ($isFoH) { if ($t1 -and -not $t1.Broken) { ([DateTime]$t1.Time).ToString('o') } else { '' } } elseif ($rsv -and $rsv.State -eq 'Running') { $n.ToString('o') } else { '' }
                         [pscustomobject]@{ NowUtc = $n.ToString('o'); State = $(if ($c) { 'Failover' } else { 'Watching' }); FailoverUtc = $tk.ToString('o')
                                            ReturnedUtc = $(if ($c) { '' } else { $n.ToString('o') }); Covering = $(if ($t1) { [string]$t1.Name } else { '' })
                                            RecStartedUtc = $rsT; RecStartedAs = $(if ($t1) { [string]$t1.Name } else { '' })
                                            RecBrokenUtc = $(if ($isFoH -and $t1 -and $t1.Broken) { ([DateTime]$t1.Time).ToString('o') } else { '' }); RecBrokenText = $(if ($isFoH -and $t1 -and $t1.Broken) { 'registration to the management server is broken' } else { '' }) } }
    GrantLocalStorage= { param($Computer, $Account, $Paths) $k = (($Computer -split '\.')[0]).ToUpper()
                         $had = @(if ($script:GmsaMock.StorageGrants.ContainsKey($k)) { $script:GmsaMock.StorageGrants[$k] }); $script:GmsaMock.StorageGrants[$k] = @(@($had) + @($Paths) | Sort-Object -Unique)
                         @($Paths | ForEach-Object { if ($had -contains $_) { "${_}: $Account already has Modify there" } else { "${_}: $Account granted Modify, inherited by everything below" } }) }
  }
  return $script:GmsaMockProvider
}
