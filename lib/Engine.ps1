<#
  Engine.ps1 -- gmsactl commands: discover, audit, plan, apply, verify. Talks only to the provider table
  (Provider.Live.ps1 or Provider.Mock.ps1), prints colored [state] lines, and journals every change.

  Files (all under <work folder>\gmsactl-logs, named after the Management Server):
    <ms>.inventory.json   what discover found
    <ms>.audit.csv        every place each service account is used
    <ms>.plan.json        the ordered plan (plan id = hash of its steps)
    <ms>.change-report.md the change-management report (plan and assess; + a timestamped copy that
                          apply never rewrites: attach that one to the change request)
    <ms>.journal.jsonl    intent/result per change; the resume record for apply
    gmsactl.<command>.<yyyyMMdd-HHmmss>.log   the screen output of one run, with debug detail
    PAUSE / STOP          create to pause or stop apply between steps
#>
Set-StrictMode -Version Latest

function Get-GmsaFile { param([string]$WorkDir, [string]$ManagementServer, [string]$Suffix)
  return Join-Path (Get-GmsaLogDir $WorkDir) ((Get-GmsaSafeName $ManagementServer) + $Suffix) }

# The gMSA name prefix of a Management Server: -GmsaPrefix (then saved), else the saved one, else 'sa'.
# A changed prefix keeps the old one in EarlierGmsaPrefixes: hosts converted under it stay this tool's accounts.
function Set-GmsaNamePrefixSetting { param([object]$Settings, [string]$Prefix)
  $old = if ($Settings.GmsaPrefix) { [string]$Settings.GmsaPrefix } else { 'sa' }
  if ($old -ne $Prefix) {
    $Settings.EarlierGmsaPrefixes = @(@(@($Settings.EarlierGmsaPrefixes) + $old) | Where-Object { $_ -and $_ -ne $Prefix } | Sort-Object -Unique)
    if ($Settings.GmsaPrefix) { Write-GmsaWarn "gMSA name prefix changed from '$old' to '$Prefix': hosts already converted keep their $old... accounts; hosts converted from now on get $Prefix..." } }
  $Settings.GmsaPrefix = $Prefix
}
function Initialize-GmsaNamePrefix { param([string]$WorkDir, [string]$ManagementServer, [string]$Prefix = '')
  $set = Read-GmsaSettings $WorkDir $ManagementServer
  if ($Prefix) {
    $Prefix = $Prefix.Trim().ToLower()
    if (-not (Test-GmsaNamePrefix $Prefix)) { throw "-GmsaPrefix '$Prefix': 1 to 6 letters and digits, starting with a letter" }
    if ($Prefix -ne [string]$set.GmsaPrefix) { Set-GmsaNamePrefixSetting $set $Prefix; Save-GmsaSettings $WorkDir $ManagementServer $set } }
  $script:GmsaNamePrefix = if ($set.GmsaPrefix) { [string]$set.GmsaPrefix } else { 'sa' }
  $script:GmsaEarlierPrefixes = @($set.EarlierGmsaPrefixes | Where-Object { $_ })
}

function Save-GmsaJson { param([object]$Object, [string]$Path) $Object | ConvertTo-Json -Depth 12 | Set-Content -Path $Path -Encoding UTF8 }
function Read-GmsaJson { param([string]$Path) if (-not (Test-Path $Path)) { return $null }; return (Get-Content -Raw -Path $Path -Encoding UTF8 | ConvertFrom-Json) }

function Format-GmsaAccount {
  param([string]$StartName, [string]$HostName)
  $k = Get-GmsaAccountKind $StartName $HostName
  switch ($k) { 'DomainUser' { return @('warn', "$StartName (user account)") } 'LocalUser' { return @('warn', "$StartName (local user account)") }
                'Managed' { return @('ok', "$StartName (managed service account)") } 'BuiltIn' { return @('info', "$StartName (built-in)") }
                default { return @('info', "$StartName ($k)") } }
}

# ===================================================================================================
# discover
# ===================================================================================================
# 'GROUP=host1,host2' strings <-> name(lower) -> @{ Name; Hosts }. Pure.
function ConvertFrom-GmsaFailoverMemberSpec { param([string[]]$Spec = @())
  $m = [ordered]@{}
  foreach ($x in @($Spec | Where-Object { $_ })) { if ([string]$x -notmatch '^\s*([^=]+?)\s*=\s*(.*)$') { Write-GmsaWarn "failover members '$x': expected '<group>=<host>,<host>'"; continue }
    $hs = @($Matches[2] -split '[,;\s]+' | Where-Object { $_ } | Sort-Object -Unique)
    $m[$Matches[1].ToLowerInvariant()] = @{ Name = $Matches[1]; Hosts = $hs } }
  return $m
}
function ConvertTo-GmsaFailoverMemberSpec { param($Map) @(foreach ($k in @($Map.Keys)) { if (@($Map[$k].Hosts).Count) { "$($Map[$k].Name)=$(@($Map[$k].Hosts) -join ',')" } }) }
function Invoke-GmsaDiscover {
  param([hashtable]$Provider, [string]$ManagementServer, [string]$WorkDir, [string]$Domain, [string]$DnsDomain, [string[]]$ExtraHosts = @(), [string[]]$FailoverMember = @(), [string[]]$AliasName = @())
  Write-GmsaHeading "Discover: $ManagementServer"
  & $Provider.Connect $ManagementServer
  Write-GmsaOk "connected to the Management Server"
  $topo = & $Provider.Topology
  Write-GmsaInfo ("{0} recording server(s), {1} failover recorder(s), {2} failover group(s), {3} other registered server(s)" -f @($topo.Recorders).Count, @($topo.Failovers).Count, @($topo.Pools).Count, @($topo.Other).Count)
  # failover groups read with no members: their failover recorders as the operator gives them (the
  # Management Client can show members that MilestonePSTools does not return). -FailoverMember 'GROUP=host1,host2', or asked
  # here; kept in <ms>.settings.json and reused. Each host is then read like any other; one that runs no Failover
  # Server is reported (and the plan does not count it as a standby)
  # copies: the operator's entries must not change what the provider returned
  $topo = [pscustomobject]@{ ManagementServer = $topo.ManagementServer; Recorders = @($topo.Recorders); Failovers = @($topo.Failovers | ForEach-Object { $_ })
                             Pools = @($topo.Pools | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Members = @($_.Members) } }); Other = @($topo.Other) }
  $emptyPools = @($topo.Pools | Where-Object { -not @($_.Members).Count })
  if ($emptyPools) {
    $msKey = Get-GmsaShortName ([string]$topo.ManagementServer)
    $set = Read-GmsaSettings $WorkDir $msKey
    $known = ConvertFrom-GmsaFailoverMemberSpec @(@($set.FailoverMembers) + @($FailoverMember))
    $changed = [bool]@($FailoverMember).Count
    foreach ($pl in $emptyPools) { $nm = [string]$pl.Name; $k = $nm.ToLowerInvariant()
      $users = @($topo.Recorders | Where-Object { [string]$_.FailoverPool -eq $nm }).Count
      $cur = if ($known.Contains($k)) { @($known[$k].Hosts) } else { @() }
      if (Test-GmsaInteractive) {
        Write-GmsaWarn "failover group '$nm' ($users recorder(s) use it) came back from the Management Server with no failover recorders$(if ($cur) { "; entered earlier: $($cur -join ', ')" })"
        $ans = [string](Read-GmsaAnswer "  its failover recorders (host names, comma-separated; Enter = $(if ($cur) { 'keep those' } else { 'none' }); - = clear)")
        if ($ans -eq '-') { $cur = @(); $changed = $true }
        elseif ($ans) { $cur = @($ans -split '[,;\s]+' | Where-Object { $_ } | ForEach-Object { $_.Trim() } | Sort-Object -Unique); $changed = $true } }
      if ($cur) { $known[$k] = @{ Name = $nm; Hosts = @($cur) }
        $pl.Members = @($cur)
        foreach ($h in $cur) { if (-not @($topo.Failovers | Where-Object { (Get-GmsaShortName $_.Host) -eq (Get-GmsaShortName $h) })) {
            $topo.Failovers = @($topo.Failovers) + @([pscustomobject]@{ Host = $h; Pool = $nm; Source = 'entered' }) } }
        Write-GmsaInfo "failover group '$nm': failover recorders as entered: $($cur -join ', ') (read like any other host below)" }
      elseif ($known.Contains($k)) { $known.Remove($k) } }
    if ($changed) { $set.FailoverMembers = @(ConvertTo-GmsaFailoverMemberSpec $known); Save-GmsaSettings $WorkDir $msKey $set }
  }
  # a failover group that recorders use but whose members were not read: said here, not only as
  # "no working member" in the plan, so the run is not mistaken for one without failovers
  foreach ($pl in @($topo.Pools | Where-Object { -not @($_.Members).Count })) {
    $users = @($topo.Recorders | Where-Object { [string]$_.FailoverPool -eq [string]$pl.Name }).Count
    Write-GmsaFail "failover group '$($pl.Name)': the Management Server returned no failover recorders in it$(if ($users) { " ($users recorder(s) use it)" }) -- its primaries are blocked until they are read" }
  if (@($topo.Pools | Where-Object { -not @($_.Members).Count })) {
    Write-GmsaInfo "  enter its failover recorders when discover asks (interactive), or: discover -FailoverMember '<group>=<host>,<host>'"
    Write-GmsaInfo '  every way of reading them returned none, without an error: the Milestone login most likely cannot see failover servers (UNVERIFIED). In the Management Client:'
    Write-GmsaInfo "  Security > Roles > the role of the login gmsactl uses > Overall Security > Failover servers: Read (or run with a login in the Administrators role), then discover again" }

  $roles = @{}; $source = @{}
  $addHost = { param($h, $role, $src) if (-not $h) { return }; $k = Get-GmsaShortName $h
    if (-not $roles.ContainsKey($k)) { $roles[$k] = @(); $source[$k] = @() }
    if ($role -and $roles[$k] -notcontains $role) { $roles[$k] += $role }
    if ($source[$k] -notcontains $src) { $source[$k] += $src } }
  & $addHost $topo.ManagementServer 'ManagementServer' 'api'
  foreach ($r in @($topo.Recorders)) { & $addHost $r.Host 'RecordingServer' 'api' }
  foreach ($f in @($topo.Failovers)) { & $addHost $f.Host 'FailoverRecorder' $(if ($f.PSObject.Properties.Name -contains 'Source' -and $f.Source) { [string]$f.Source } else { 'api' }) }
  foreach ($o in @($topo.Other)) { & $addHost $o.Host $o.Role ([string]$o.Source) }
  foreach ($x in @($ExtraHosts)) { & $addHost $x '' 'extra-hosts' }

  $hosts = @()
  # every host read at once first; the loop below reports them in order
  if ($Provider.ContainsKey('Prefetch') -and @($roles.Keys).Count -gt 1) { Write-GmsaInfo "reading $(@($roles.Keys).Count) host(s) in parallel (up to 20 at a time)..."; & $Provider.Prefetch @('HostFacts', 'LogonRight') @($roles.Keys | Sort-Object) @{} }
  foreach ($k in ($roles.Keys | Sort-Object)) {
    $f = & $Provider.HostFacts $k
    $all = @($roles[$k]); foreach ($r in @($f.ServiceRoles)) { if ($all -notcontains $r) { $all += $r } }
    $colocated = (@($f.Services | Where-Object { $_.DisplayName -eq 'Milestone XProtect Management Server' }).Count -gt 0)
    $rec = [pscustomobject][ordered]@{ Host = $k; Fqdn = $f.Fqdn; Roles = @($all); Source = @($source[$k]); Reachable = [bool]$f.Reachable
                                       ColocatedMgmt = $colocated; Services = @($f.Services); AppPools = @($f.AppPools); Error = [string]$f.Error }
    $hosts += $rec
    # "Log on as a service" on this host: who holds it, the GPO that defines it, and how the service accounts (now
    # and before gmsactl: the status report) hold it -- the plan joins a gMSA to the group its old account has it from
    if ($f.Reachable -and $Provider.ContainsKey('LogonRightFacts')) {
      try { $lf = & $Provider.LogonRightFacts $k
            $prev = @(Read-GmsaStatusRows (Get-GmsaStatusPath $WorkDir 'services') | Where-Object { (Get-GmsaShortName ([string]$_.Server)) -eq $k -and $_.AccountBefore } |
                      ForEach-Object { @(([string]$_.AccountBefore) -split ';') } | Where-Object { $_ -and (Get-GmsaAccountKind $_ $k) -eq 'DomainUser' } | Sort-Object -Unique)
            $old = @(); if ($prev -and $Provider.ContainsKey('RightAccounts')) { $old = @(& $Provider.RightAccounts $prev) }
            $grp = @(); if ($Provider.ContainsKey('DomainGroups')) { $grp = @(& $Provider.DomainGroups @($lf.Allow)) }
            $rec | Add-Member -NotePropertyName LogonRight -NotePropertyValue ([pscustomobject]@{ Allow = @($lf.Allow); Deny = @($lf.Deny); AllowGpo = [string]$lf.AllowGpo; GpoAllow = @(if ($lf.PSObject.Properties.Name -contains 'GpoAllow') { $lf.GpoAllow })
                                                                                                 Accounts = @($lf.Accounts); Old = $old; AllowGroups = $grp }) -Force }
      catch { Write-GmsaTrace "${k}: Log on as a service not read: $($_.Exception.Message)" }
    }
    if (-not $f.Reachable) {
      $why = if ([string]$f.Error -match 'TrustedHosts') { "not trusted for WinRM by this console (TrustedHosts; command below)" } else { "not reachable over WinRM ($($f.Error))" }
      Write-GmsaFail "${k}: $why -- roles from the API: $($roles[$k] -join ', ')"; continue }
    Write-GmsaOk "${k}: $($all -join ', ')$(if ($colocated -and ($all -contains 'RecordingServer')) { ' (shares the Management Server host)' })"
    foreach ($s in @($f.Services | Where-Object { $_.DisplayName -like 'Milestone*' -or $_.Name -like 'Milestone*' })) {
      $fa = Format-GmsaAccount ([string]$s.StartName) $k
      Write-GmsaLine $fa[0] ("    {0}: {1}, {2}" -f $s.DisplayName, $fa[1], $s.State)
    }
    foreach ($p in @($f.AppPools)) { $fa = Format-GmsaAccount ([string]$p.Identity) $k; Write-GmsaLine $fa[0] ("    IIS {0}: {1}" -f $p.Name, $fa[1]) }
  }

  $unread = @($hosts | Where-Object { -not $_.Reachable })
  if ($unread) {
    Write-GmsaFail ("{0} of {1} host(s) could not be read: audit and plan cannot see their services until discover reads them" -f $unread.Count, @($hosts).Count)
    $untrusted = @($unread | Where-Object { [string]$_.Error -match 'TrustedHosts' } | ForEach-Object { if ($_.Fqdn) { [string]$_.Fqdn } else { [string]$_.Host } } | Sort-Object -Unique)
    if ($untrusted) {
      Write-GmsaInfo 'this console is outside the domain, so WinRM needs these hosts in its TrustedHosts. In PowerShell run as administrator:'
      Write-Host ("    Set-Item WSMan:\localhost\Client\TrustedHosts -Value '{0}' -Concatenate -Force" -f ($untrusted -join ','))
      Write-GmsaInfo 'then run discover again'
    }
  }

  # other names of the servers (CNAMEs, A records, the names the recorders use; lib/Aliases.ps1) and the Management
  # Server's IIS settings: the plan registers SPNs for the names in use
  if (Get-Command Invoke-GmsaAliasDiscovery -ErrorAction SilentlyContinue) { Invoke-GmsaAliasDiscovery -Provider $Provider -Hosts $hosts -DnsDomain $DnsDomain -MsHost ([string]$topo.ManagementServer) -WorkDir $WorkDir -AliasName $AliasName }

  # storage paths and file servers
  $byServer = @{}; $fsName = @{}
  foreach ($r in @($topo.Recorders)) {
    foreach ($s in @($r.Storage)) {
      $u = Get-GmsaUncParts ([string]$s.Path)
      $state = if ($u) { 'warn' } else { 'info' }
      Write-GmsaLine $state ("{0}: {1} storage {2}{3}" -f (Get-GmsaShortName $r.Host), $s.Kind, $s.Path, $(if ($u) { ' (UNC: file server ' + $u.Server + ')' } else { ' (local)' }))
      if ($u) { $k = Get-GmsaServerKey $u.Server; if (-not $byServer.ContainsKey($k)) { $byServer[$k] = @(); $fsName[$k] = $u.Server }
                if ($u.Server.Length -gt $fsName[$k].Length) { $fsName[$k] = $u.Server }   # contact it by its fullest name
                if (-not @($byServer[$k] | Where-Object { $_.Path -ieq $u.Path })) { $byServer[$k] += $u } }
    }
  }
  $fileServers = @()
  foreach ($k in ($byServer.Keys | Sort-Object)) {
    # a file server that cannot be read is recorded as such; discover goes on and writes the inventory
    try { $fs = & $Provider.FileServerFacts $fsName[$k] @($byServer[$k]) }
    catch { $fs = [pscustomobject]@{ Host = $fsName[$k]; Reachable = $false; Windows = $false; Error = (($_.Exception.Message -split "`n")[0]); Paths = @() } }
    $fileServers += $fs
    if (-not $fs.Reachable) { Write-GmsaFail "file server ${k}: not reachable ($($fs.Error))"; continue }
    $nAll = @($fs.Paths).Count; $nRead = @($fs.Paths | Where-Object { $_.PSObject.Properties.Name -contains 'AclFrom' -and $_.AclFrom }).Count
    $as = if ($fs.PSObject.Properties.Name -contains 'ReadAs' -and $fs.ReadAs) { " as $($fs.ReadAs)" } else { '' }
    $cimE = if ($fs.PSObject.Properties.Name -contains 'CimError' -and $fs.CimError) { [string]$fs.CimError } else { '' }
    $kind = if ($fs.Windows) { "WinRM/CIM answered$as" } else { "WinRM/CIM refused$(if ($cimE) { " ($((($cimE -split "`n")[0])))" }) -- share permissions not read" }
    $line = "file server ${k}: $nRead of $nAll path(s) read; $kind"
    if ($nRead -lt $nAll -or -not $fs.Windows) { Write-GmsaWarn $line } else { Write-GmsaOk $line }
    foreach ($p in @($fs.Paths)) {
      if ($p.PSObject.Properties.Name -contains 'Error' -and $p.Error) { Write-GmsaFail "    $($p.Path): not read: $($p.Error) -- its recorder stays blocked until it is read (storage, menu 17, to review or accept the risk)" }
      elseif ($p.PSObject.Properties.Name -contains 'ShareMissing' -and $p.ShareMissing) { Write-GmsaWarn "    $($p.Path): share '$($p.Share)' does not exist on $k -- the recorder cannot archive there today; create the share or correct the storage path in the Management Client (not a blocker for the conversion)"
        # marked protected, so register/verify/apply skip it instead of repairing it; delete its row to undo
        try { if (@(Add-GmsaProtectedPath @([string]$p.Path) "share '$($p.Share)' does not exist on $k (discover $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')))")) { Write-GmsaInfo "      marked PROTECTED (skipped from now on): $($script:GmsaProtectedFile)" } } catch {} }
      elseif (-not $p.Exists) { Write-GmsaWarn "    $($p.Path) does not exist yet; rights read from $($p.AclFrom)" } }
  }
  # the name later commands log in with: the one that worked now. The Management Server reports itself by its short
  # name (every later login would fail on it, then retry the full name) -- keep the full name given
  $msConnect = [string]$topo.ManagementServer
  $used = $ManagementServer
  # failover recorders entered by the operator: each must answer and run a Failover Server
  foreach ($f in @($topo.Failovers | Where-Object { $_.PSObject.Properties.Name -contains 'Source' -and $_.Source -eq 'entered' })) {
    $hr = @($hosts | Where-Object { $_.Host -eq (Get-GmsaShortName $f.Host) }) | Select-Object -First 1
    if (-not $hr -or -not $hr.Reachable) { Write-GmsaFail "$($f.Host) (entered for failover group '$($f.Pool)'): not read -- it cannot be counted as a standby until it is" }
    elseif (-not @($hr.Services | Where-Object { [string]$_.DisplayName -eq 'Milestone XProtect Failover Server' })) { Write-GmsaFail "$($f.Host) (entered for failover group '$($f.Pool)'): no Failover Server service on it -- check the name" }
    else { Write-GmsaOk "$($f.Host) (entered for failover group '$($f.Pool)'): Failover Server found" } }
  $live = if (Get-Variable -Name LiveMsName -Scope Script -ErrorAction SilentlyContinue) { [string]$script:LiveMsName } else { '' }
  if ($live -match '\.' -and (Get-GmsaShortName $live) -eq (Get-GmsaShortName $ManagementServer)) { $used = $live }   # the name that answered (this server only)
  if ($msConnect -notmatch '\.' -and $used -match '\.' -and (Get-GmsaShortName $used) -eq (Get-GmsaShortName $msConnect)) { $msConnect = $used }
  $inv = [pscustomobject][ordered]@{
    ManagementServer = Get-GmsaShortName $topo.ManagementServer; ManagementFqdn = $msConnect
    Domain = $Domain; DnsDomain = $DnsDomain; Discovered = (Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz')
    Hosts = @($hosts); Recorders = @($topo.Recorders); Failovers = @($topo.Failovers); Pools = @($topo.Pools); FileServers = @($fileServers)
  }
  $path = Get-GmsaFile $WorkDir $inv.ManagementServer '.inventory.json'
  Save-GmsaJson $inv $path
  Write-GmsaInfo "inventory written: $path"
  Write-GmsaFinding $(if ($unread) { 'warn' } else { 'info' }) $inv.ManagementServer ("discovered {0} host(s) ({1} read), {2} file server(s)" -f @($hosts).Count, (@($hosts).Count - $unread.Count), @($fileServers).Count) @{ inventory = $path }
  return $inv
}

# ===================================================================================================
# audit -- every place each non-built-in service account is used
# ===================================================================================================
function Invoke-GmsaAudit {
  param([hashtable]$Provider, [object]$Inventory, [string]$WorkDir, [string]$GroupPrefix = 'MilestoneHosts', [string]$ManagementServer = '')
  Write-GmsaHeading "Account usage audit: $($Inventory.ManagementServer)"
  # The VMS role check needs a Management Server login; audit run on its own has none yet.
  $ms = if ($ManagementServer) { $ManagementServer } elseif ($Inventory.ManagementFqdn) { [string]$Inventory.ManagementFqdn } else { [string]$Inventory.ManagementServer }
  & $Provider.Connect $ms
  $accounts = @()
  foreach ($h in @($Inventory.Hosts)) {
    foreach ($s in @($h.Services)) { $k = Get-GmsaAccountKind ([string]$s.StartName) $h.Host; if ($k -in 'DomainUser','LocalUser','Managed') { if ($accounts -notcontains [string]$s.StartName) { $accounts += [string]$s.StartName } } }
    foreach ($p in @($h.AppPools)) { $k = Get-GmsaAccountKind ([string]$p.Identity) $h.Host; if ($k -in 'DomainUser','LocalUser','Managed') { if ($accounts -notcontains [string]$p.Identity) { $accounts += [string]$p.Identity } } }
  }
  $unread = @($Inventory.Hosts | Where-Object { -not $_.Reachable })
  if ($unread) { Write-GmsaFail ("audit incomplete: {0} of {1} host(s) were not read by discover ({2}); their services and accounts are unknown. Fix access and run discover again" -f $unread.Count, @($Inventory.Hosts).Count, (@($unread | ForEach-Object { $_.Host }) -join ', ')) }
  if (-not $accounts) {
    if ($unread) { Write-GmsaInfo 'no user or managed accounts found on the hosts that were read' } else { Write-GmsaOk 'no user or managed accounts run any Milestone service' }
    return @()
  }
  $converting = @{}
  foreach ($h in @($Inventory.Hosts)) { if (@($h.Roles | Where-Object { $_ -in 'RecordingServer','FailoverRecorder' })) {
      $d = Get-GmsaHostDecision -HostRec $h -Domain $Inventory.Domain -GroupPrefix $GroupPrefix; if ($d.Action -eq 'Convert') { $converting[$h.Host] = $d } } }

  $rows = @()
  $rh = @($Inventory.Hosts | Where-Object { $_.Reachable } | ForEach-Object { [string]$_.Host })
  if ($Provider.ContainsKey('Prefetch') -and $rh.Count -gt 1 -and @($accounts).Count) { & $Provider.Prefetch @('Usage') $rh @{ Usage = @(,@($accounts)) } }
  foreach ($h in @($Inventory.Hosts | Where-Object { $_.Reachable })) {
    foreach ($u in @(& $Provider.Usage $h.Host $accounts)) {
      $after = 'stays -- review'
      if ($u.Kind -eq 'service' -and $converting.ContainsKey($h.Host) -and [string]$u.Item -like 'Milestone XProtect*') { $after = "moves to $($converting[$h.Host].Gmsa)" }
      elseif ($u.Kind -in 'url-reservation','user-right','local-group' -and $converting.ContainsKey($h.Host)) { $after = 'kept; gMSA added alongside' }
      $rows += [pscustomobject][ordered]@{ Account = $u.Account; Host = $h.Host; Kind = $u.Kind; Item = $u.Item; Detail = $u.Detail; AfterConversion = $after }
    }
  }
  $seenShares = @()
  foreach ($fs in @($Inventory.FileServers)) {
    foreach ($p in @($fs.Paths)) {
      $u = Get-GmsaUncParts ([string]$p.ShareUnc); $sk = if ($u) { "$(Get-GmsaServerKey $u.Server)\$($u.Share)".ToLower() } else { ([string]$p.ShareUnc).ToLower() }
      if ($seenShares -contains $sk) { $shareAces = @() } else { $seenShares += $sk; $shareAces = @($p.ShareAces) }   # the same share under two names: once
      foreach ($a in $shareAces) { if (Test-GmsaIdentityMatch ([string]$a.Account) $accounts) { $rows += [pscustomobject][ordered]@{ Account = [string]$a.Account; Host = $fs.Host; Kind = 'share'; Item = $p.ShareUnc; Detail = "$($a.Type) $($a.Right)"; AfterConversion = 'kept; gMSA granted the same' } } }
      foreach ($a in @($p.NtfsAces))  { if (Test-GmsaIdentityMatch ([string]$a.Identity) $accounts) { $rows += [pscustomobject][ordered]@{ Account = [string]$a.Identity; Host = $fs.Host; Kind = 'ntfs'; Item = $p.Path; Detail = "$($a.Type) $($a.Rights)$(if ($a.Inherited) { ' (inherited)' })"; AfterConversion = 'kept; gMSA granted the same' } } }
    }
  }
  foreach ($u in @(& $Provider.VmsRoleUsage $accounts)) { $rows += [pscustomobject][ordered]@{ Account = $u.Account; Host = $Inventory.ManagementServer; Kind = $u.Kind; Item = $u.Item; Detail = $u.Detail; AfterConversion = 'stays -- review' } }

  foreach ($a in $accounts) {
    $ad = & $Provider.AdAccount $a
    $mine = @($rows | Where-Object { $_.Account -ieq $a -or ($_.Account -split '\\')[-1] -ieq ($a -split '\\')[-1] })
    $kind = Get-GmsaAccountKind $a
    $lvl = if ($kind -eq 'Managed') { 'ok' } else { 'warn' }
    Write-GmsaLine $lvl ("{0}: {1} use(s) on {2} host(s)" -f $a, $mine.Count, @($mine | Select-Object -ExpandProperty Host -Unique).Count)
    if ($ad) {
      $bits = @(); foreach ($p in 'Enabled','PasswordNeverExpires','PasswordLastSet','LastLogonDate','Spns','AdminCount') { if ($ad.PSObject.Properties.Name -contains $p -and $null -ne $ad.$p) { $bits += "$p=$($ad.$p)" } }
      if ($ad.PSObject.Properties.Name -contains 'Groups' -and $ad.Groups) { $bits += "groups=$((@($ad.Groups)) -join ',')" }
      Write-GmsaInfo "    AD: $($bits -join '; ')"
      if ($ad.PSObject.Properties.Name -contains 'PasswordNeverExpires' -and $ad.PasswordNeverExpires) { Write-GmsaWarn '    password never expires' }
      if ($ad.PSObject.Properties.Name -contains 'AdminCount' -and $ad.AdminCount) { Write-GmsaWarn '    adminCount set: member (or former member) of a protected admin group' }
    }
    foreach ($r in $mine) {
      $lv = if ($r.AfterConversion -like 'moves*') { 'ok' } elseif ($r.AfterConversion -like 'kept*') { 'info' } else { 'warn' }
      Write-GmsaLine $lv ("    {0} {1}: {2} {3} -> {4}" -f $r.Host, $r.Kind, $r.Item, $r.Detail, $r.AfterConversion)
    }
    $stays = @($mine | Where-Object { $_.AfterConversion -like 'stays*' })
    if ($stays) { Write-GmsaFinding 'warn' $a ("{0} use(s) are not replaced by the conversion; the account cannot be retired until they are moved" -f $stays.Count) }
  }
  $rows += @(Invoke-GmsaSpnAudit -Provider $Provider -Inventory $Inventory -Converting $converting)
  $path = Get-GmsaFile $WorkDir $Inventory.ManagementServer '.audit.csv'
  $rows | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8
  Write-GmsaInfo "audit written: $path"
  return $rows
}

# Kerberos part of the audit: every VideoOS SPN in the domain against the services that use it.
#   missing    a Milestone service has no SPN: Kerberos is not possible, clients fall back to NTLM
#   elsewhere  the SPN is on an account that does not run the service: tickets are made with the wrong
#              key and the service rejects them (Kerberos errors in the Milestone logs)
#   duplicate  the SPN is on more than one account: the domain controller refuses to issue a ticket
#   malformed  the host part repeats the DNS domain: nothing asks for it
#   unknown    the host is not in this Milestone inventory (another site, or a server that is gone)
function Invoke-GmsaSpnAudit {
  param([hashtable]$Provider, [object]$Inventory, [hashtable]$Converting = @{})
  Write-GmsaHeading 'Kerberos service principal names (VideoOS)'
  try { $all = @(& $Provider.VideoOsSpns) } catch { Write-GmsaWarn "VideoOS SPNs not read: $($_.Exception.Message)"; return @() }
  $rows = New-Object System.Collections.ArrayList; $bySpn = @{}
  foreach ($a in $all) { $k = ([string]$a.Spn).ToLower(); if (-not $bySpn.ContainsKey($k)) { $bySpn[$k] = @() }; $bySpn[$k] += $a }
  $expected = @{}
  $add = { param($lvl, $acct, $hostName, $spn, $detail, $after)
    [void]$rows.Add([pscustomobject][ordered]@{ Account = $acct; Host = $hostName; Kind = 'spn'; Item = $spn; Detail = $detail; AfterConversion = $after })
    Write-GmsaLine $lvl ("    {0} {1}: {2}" -f $hostName, $spn, $detail) }
  foreach ($h in @($Inventory.Hosts | Where-Object { $_.Reachable })) {
    $c = Get-GmsaShortName $h.Host
    # The accounts that run the services NOW: the inventory is as old as the last discover (a host
    # converted since then would look wrong). Falls back to the inventory when the host cannot be read.
    $live = $null; try { $live = @(& $Provider.MilestoneAccounts $h.Host) } catch { Write-GmsaTrace "${c}: live service accounts not read: $($_.Exception.Message)" }
    if ($live) {
      $svcs = @($h.Services | ForEach-Object { $s = $_; $n = $live | Where-Object { $_.DisplayName -eq $s.DisplayName } | Select-Object -First 1
        [pscustomobject]@{ DisplayName = $s.DisplayName; StartName = $(if ($n) { [string]$n.StartName } else { [string]$s.StartName }) } })
      $h = [pscustomobject]@{ Host = $h.Host; Fqdn = $(if ($h.PSObject.Properties.Name -contains 'Fqdn') { $h.Fqdn } else { '' }); Services = $svcs }
    }
    foreach ($e in @(Get-GmsaHostSpns -HostRec $h -DnsDomain ([string]$Inventory.DnsDomain))) {
      $runAs = (([string]$e.Account -split '\\')[-1]) -replace '@.*$', ''
      if ($runAs -match '^(NT AUTHORITY\\)?(NETWORK ?SERVICE|LOCAL ?SYSTEM|SYSTEM)$' -or $e.Account -match '(?i)NETWORK ?SERVICE|LocalSystem') { $runAs = "$c`$" }
      $after = if ($Converting.ContainsKey($h.Host) -or $Converting.ContainsKey($c)) { $g = if ($Converting.ContainsKey($h.Host)) { $Converting[$h.Host].Gmsa } else { $Converting[$c].Gmsa }; "moves to $g (SPN step, Domain Admin)" } else { 'stays -- review' }
      foreach ($spn in $e.Spns) {
        $expected[$spn.ToLower()] = $true
        $own = @(if ($bySpn.ContainsKey($spn.ToLower())) { $bySpn[$spn.ToLower()] })
        $names = @($own | ForEach-Object { [string]$_.Account })
        if (-not $names) { & $add 'warn' $e.Account $h.Host $spn "missing: $($e.Service) runs as $($e.Account); Kerberos falls back to NTLM" $after }
        elseif ($names.Count -gt 1) { & $add 'fail' ($names -join ';') $h.Host $spn "duplicate: on $($names -join ', '); the domain controller refuses tickets for it" $after }
        elseif ($names[0] -ine $runAs) { & $add 'fail' $names[0] $h.Host $spn "elsewhere: on $($names[0]) but $($e.Service) runs as $($e.Account); Kerberos fails for it" $after }
        else { & $add 'ok' $names[0] $h.Host $spn "registered on $($names[0]), which runs $($e.Service)" $after }
      }
    }
  }
  $known = @($Inventory.Hosts | ForEach-Object { Get-GmsaShortName $_.Host })
  foreach ($k in ($bySpn.Keys | Sort-Object)) {
    if ($expected.ContainsKey($k)) { continue }
    $own = @($bySpn[$k]); $spn = [string]$own[0].Spn; $names = @($own | ForEach-Object { [string]$_.Account })
    if (Test-GmsaMalformedSpn $spn) { & $add 'warn' ($names -join ';') '-' $spn "malformed (domain repeated) on $($names -join ', '): nothing asks for it; safe to remove (setspn -D $spn $($names[0]))" 'stays -- review'; continue }
    $hp = (($spn -replace '^VideoOS/', '') -split ':')[0]
    $where = if ($known -contains (Get-GmsaShortName $hp)) { 'no Milestone service on this host uses this port' } else { 'host not in this Milestone inventory (another site, or a server that is gone)' }
    $lvl = if ($names.Count -gt 1) { 'fail' } else { 'info' }
    & $add $lvl ($names -join ';') $hp $spn "$(if ($names.Count -gt 1) { 'duplicate, ' })on $($names -join ', '): $where" 'stays -- review'
  }
  $miss = @($rows | Where-Object { $_.Detail -like 'missing*' }).Count; $bad = @($rows | Where-Object { $_.Detail -like 'duplicate*' -or $_.Detail -like 'elsewhere*' }).Count
  if ($bad) { Write-GmsaFinding 'fail' 'kerberos' "$bad SPN(s) duplicated or on the wrong account: Kerberos fails for those services" }
  if ($miss) { Write-GmsaFinding 'warn' 'kerberos' "$miss SPN(s) missing: those services use NTLM. Converted hosts get theirs from the SPN step" }
  if (-not $bad -and -not $miss) { Write-GmsaFinding 'ok' 'kerberos' 'every Milestone service has its VideoOS SPNs on the account that runs it' }
  return @($rows)
}

# ===================================================================================================
# plan
# ===================================================================================================
function Show-GmsaPlan {
  param([object]$Plan)
  Write-GmsaHeading "Plan $(Format-GmsaPlanLabel $Plan): $($Plan.ManagementServer)"
  foreach ($d in @($Plan.Decisions)) {
    $lv = switch ($d.Action) { 'Convert' { 'plan' } 'Done' { 'ok' } 'Report' { 'info' } 'Skip' { 'skip' } default { 'fail' } }
    Write-GmsaLine $lv ("{0} [{1}] {2}: {3}{4}" -f $d.Host, (@($d.Roles) -join ','), $d.Action, $d.Reason, $(if ($d.Action -eq 'Convert') { " -> $($d.Gmsa)" }))
  }
  foreach ($w in @($Plan.Warnings)) { Write-GmsaWarn $w }
  $last = 0
  foreach ($s in @($Plan.Steps)) {
    if ($s.Phase -ne $last) { Write-GmsaHeading ("  Phase {0}: {1}" -f $s.Phase, $script:GmsaPhaseNames["$($s.Phase)"]); $last = $s.Phase }
    $d = $s.Detail
    switch ($s.Kind) {
      'ad-gmsa'          { Write-GmsaPlan "  $($s.Id): create $($d.Gmsa) readable by $($d.Group) (member $($d.Computer))" }
      'fs-grant'         { $need = @(); if ($d.NeedShare) { $need += "share $($d.ShareRight)" }; if ($d.NeedNtfs) { $need += "NTFS $($d.NtfsRights)" }
                           if (-not $need) { Write-GmsaOk "  $($s.Id): $($d.Gmsa) already has the rights of $($d.From) on $($d.Path)" }
                           else { Write-GmsaPlan "  $($s.Id): $($d.Gmsa) gets $($need -join ' + ') on $($d.Path) (same as $($d.From))" }
                           if ($d.Notes) { Write-GmsaWarn "      $($d.Notes)" } }
      'host-storage'     { Write-GmsaPlan "  $($s.Id): $($d.Gmsa) gets Modify on its local storage $(@($d.Paths) -join ', ') (inherited below)$(if ($d.Converted) { '; already converted: its Recording Server restarts if that storage is not loaded' })" }
      'ad-logonright'    { Write-GmsaPlan "  $($s.Id): add $($d.Gmsa) to $(@($d.Groups) -join ', '), through which $($d.From) holds 'Log on as a service' in Group Policy '$($d.Gpo)'$(if ($d.Converted) { '; already converted: granted locally too and its stopped services started' })" }
      'ad-groupjoin'     { $ch = @(Get-GmsaChosenGroups $d); $rest = @(@($d.Groups) | Where-Object { $ch -notcontains $_ })
                           Write-GmsaPlan "  $($s.Id): add $($d.Gmsa) to $((@($(if ($rest) { "whichever of $($rest -join ', ') $($d.From) is a member of (checked in AD at apply)" }), $(if ($ch) { "$($ch -join ', ') (chosen for a file server that was not read)" })) | Where-Object { $_ }) -join '; and to ') -- file-server access for $(@($d.Paths).Count) path(s)" }
      'mgmt-vmsrole'     { Write-GmsaPlan "  $($s.Id): add $($d.Gmsa) to role 'Failover Server service' (Management Server Connect only) on $($s.Target)" }
      'convert-failover' { Write-GmsaPlan "  $($s.Id): convert $($s.Target) to $($d.Gmsa)$(if ($d.Pool) { " (pool $($d.Pool))" }) -- $($d.Note)" }
      'convert-wave'     { $hs = @($d.Primaries | ForEach-Object { $_.Host }) -join ', '
                           $cov = switch ($d.Cover) { 'dedicated' { "covered by $(Get-GmsaWavePartners $d)$(if (@($d.Primaries).Count -gt 1) { ', all pairs at the same time' })" } 'pool' { "pool $($d.Pool), at most $($d.Capacity) offline at once" } default { if (@($d.Primaries).Count -gt 1) { 'NO failover, all together: recording stops on each' } else { 'NO failover: recording stops' } } }
                           $lv = if ($d.Cover -eq 'none') { 'warn' } else { 'plan' }
                           Write-GmsaLine $lv "  $($s.Id): convert $hs ($cov)" }
      'ad-spn'           { Write-GmsaPlan "  $($s.Id): move $(@($d.Spns).Count) VideoOS SPN(s) ($($d.Ports)) to $($d.Gmsa)$(if ($d.From) { " from $($d.From) if registered there" })" }
      'ad-spn-http'      { Write-GmsaPlan "  $($s.Id): register $(@($d.Spns) -join ', ') on $($d.Account), the account that opens IIS tickets on $($s.Target) (other names in use: $($d.Aliases))" }
      'svc-netsvc'       { Write-GmsaPlan "  $($s.Id): $(@($d.Services) -join ', ') on $($s.Target) from $($d.From) to NETWORK SERVICE (services restart)" }
      'svc-startup'      { Write-GmsaPlan "  $($s.Id): $(@($d.Services) -join ', ') on $($s.Target): restart after 1, 2 and 5 minutes, then every 5 minutes, when it fails (also a failed logon at boot); automatic start, not delayed" }
      'verify'           { Write-GmsaPlan "  $($s.Id): re-read every converted host, its Kerberos SPNs, and every file server" }
    }
  }
}

function Invoke-GmsaPlanCmd {
  param([object]$Inventory, [string]$WorkDir, [string]$GroupPrefix, [switch]$IncludeBuiltIn, [int]$PoolReserve = -1, [int]$MaxWave = 0, [switch]$AllowRecordingGap, [switch]$Interactive, [string[]]$AcceptFileServer = @(), [string[]]$AcceptFileServerGroup = @(), [string]$LogonRightGroup = '', [hashtable]$Provider = $null, [switch]$GapParallel,
        [object]$NoStartupSettings = $null)   # $true/$false: -NoStartupSettings given (kept in the settings); $null: the kept choice (default: set them)
  # Per-host choices instead of switches: recorders that no failover covers, and recorders on a
  # built-in account. Asked in an interactive run, remembered in <ms>.settings.json, reused unattended.
  $set = Read-GmsaSettings $WorkDir $Inventory.ManagementServer
  if ($null -ne $NoStartupSettings -and [bool]$set.StartupSettings -eq [bool]$NoStartupSettings) {
    $set.StartupSettings = -not [bool]$NoStartupSettings; Save-GmsaSettings $WorkDir $Inventory.ManagementServer $set
    Write-GmsaInfo "start settings (delayed start, recovery restarts): $(if ($set.StartupSettings) { 'set on hosts on their gMSA' } else { 'left as they are (-NoStartupSettings; plan with -NoStartupSettings:$false to set them again)' })" }
  # gMSA account names: asked once per Management Server (-GmsaPrefix sets it unattended), then kept
  if ($Interactive -and -not $set.GmsaPrefix) {
    $ex = @($Inventory.Hosts | Where-Object { @(@($_.Roles) | Where-Object { $script:ConvertRoles -contains $_ }).Count } | Select-Object -First 3 | ForEach-Object { Get-GmsaShortName $_.Host })
    Write-GmsaInfo 'gMSA account names: <prefix><host name without - _ . separators>, 15 characters at most (a longer name is shortened and ends in 4 hash characters). Asked once and saved for this Management Server.'
    while ($true) {
      $a = ([string](Read-GmsaAnswer 'gMSA name prefix (1-6 letters and digits, starting with a letter)' $script:GmsaNamePrefix)).Trim().ToLower()
      if (Test-GmsaNamePrefix $a) { break }; Write-GmsaWarn "'$a': 1 to 6 letters and digits, starting with a letter" }
    Set-GmsaNamePrefixSetting $set $a; Save-GmsaSettings $WorkDir $Inventory.ManagementServer $set
    $script:GmsaNamePrefix = $a; $script:GmsaEarlierPrefixes = @($set.EarlierGmsaPrefixes | Where-Object { $_ })
    if ($ex) { Write-GmsaInfo "  gMSA names: $(@($ex | ForEach-Object { "$_ -> $(Get-GmsactlGmsaName $_ $a)" }) -join '; ')" }
  }
  $gap = @($set.GapHosts); $bi = @($set.BuiltInHosts); $nsv = @($set.NetSvc)
  # hosts gmsactl itself moved to NETWORK SERVICE after a failed conversion (fire and forget without the old password,
  # or rollback -RollbackToNetworkService) are converted again: NETWORK SERVICE was a stopgap, not a choice
  try { $why0 = Get-GmsaStepReasons (Read-GmsaJournal (Get-GmsaJournalPath $WorkDir $Inventory.ManagementServer)) ''
        $back = @($why0.Keys | Where-Object { $_ -like 'rollback:*' -and [string]$why0[$_] -match '^OK .*NETWORK SERVICE' } | ForEach-Object { ($_ -split ':', 2)[1] })
        $back = @($back | Where-Object { $h0 = $_; @($Inventory.Hosts | Where-Object { (Get-GmsaShortName $_.Host) -eq $h0 -and @(Get-GmsaMilestoneServices $_ | Where-Object { [string]$_.StartName -match '(?i)networkservice|network service' }).Count }).Count })
        foreach ($b in $back) { if ($bi -notcontains $b) { $bi += $b; Write-GmsaInfo "${b}: on NETWORK SERVICE since gmsactl's fallback after a failed conversion: planned for conversion again" } } } catch { Write-GmsaTrace "fallback hosts not read: $($_.Exception.Message)" }
  # file servers not read whose risk was accepted (storage, menu 17, or -AcceptFileServer): kept with who and when
  if (@($AcceptFileServer)) { $set.AcceptedFileServers = @(Add-GmsaAcceptedFileServer @($set.AcceptedFileServers) @($AcceptFileServer))
    # unattended: the group(s) their recorders' gMSAs join there (-AcceptFileServerGroup; 'skip' = none)
    if (@($AcceptFileServerGroup)) { $gch = if (@($AcceptFileServerGroup) -contains 'skip') { 'skip' } else { 'groups' }
      foreach ($af in @($AcceptFileServer)) { $set.AcceptedFileServers = @(Set-GmsaAcceptedFileServerGroups @($set.AcceptedFileServers) $af $gch @(@($AcceptFileServerGroup) | Where-Object { $_ -ne 'skip' })) } }
    Save-GmsaSettings $WorkDir $Inventory.ManagementServer $set }
  $acc = @($set.AcceptedFileServers | Where-Object { $_ })
  # only acceptances that still apply (the server still has unread paths) are mentioned
  $unreadSrv = @(Get-GmsaUnreadStorage $Inventory | ForEach-Object { $_.Server } | Sort-Object -Unique)
  $acc = @($acc | Where-Object { $unreadSrv -contains (Get-GmsaServerKey ([string]$_.Server)) })
  if ($acc) { Write-GmsaWarn "file servers not read, risk accepted: $(@($acc | ForEach-Object { "$($_.Server) ($($_.Accepted) by $($_.By))" }) -join '; ') -- their recorders are converted without their access checked (storage, menu 17, to review)" }
  $fa = if ($set.FileAccess -in 'group', 'direct') { [string]$set.FileAccess } else { 'direct' }
  # "Log on as a service" for gMSAs whose old account is not known (converted before gmsactl recorded it): which of the
  # policy's domain groups they join -- asked once, remembered, used unattended (fire and forget too)
  $lrg = if ($LogonRightGroup) { $LogonRightGroup } elseif ($set.Contains('LogonRightGroup')) { [string]$set.LogonRightGroup } else { '' }
  $lrProbe = New-GmsaPlan -Inventory $Inventory -GroupPrefix $GroupPrefix -PoolReserve $PoolReserve -MaxWave $MaxWave -GapHosts @($set.GapHosts) -BuiltInHosts @($set.BuiltInHosts)
  $unknown = @(foreach ($d in @($lrProbe.Decisions | Where-Object { $_.Action -in 'Convert', 'Done' -and $_.Gmsa })) {
      $hr = $Inventory.Hosts | Where-Object { (Get-GmsaShortName $_.Host) -eq (Get-GmsaShortName $d.Host) } | Select-Object -First 1
      $olds = if ($d.Action -eq 'Done') { @(if ($hr -and $hr.PSObject.Properties.Name -contains 'LogonRight' -and $hr.LogonRight -and $hr.LogonRight.PSObject.Properties.Name -contains 'Old') { @($hr.LogonRight.Old | ForEach-Object { [string]$_.Account }) }) } else { @($d.OldAccounts) }
      $nd = Get-GmsaLogonRightNeed -HostRec $hr -Gmsa "$($lrProbe.Domain)\$($d.Gmsa)" -OldAccounts @($olds)
      if ($nd -and -not @($nd.Groups) -and -not $nd.Direct -and $hr.LogonRight.PSObject.Properties.Name -contains 'AllowGroups' -and @($hr.LogonRight.AllowGroups).Count) { [pscustomobject]@{ Host = Get-GmsaShortName $d.Host; Gpo = $nd.Gpo; Groups = @($hr.LogonRight.AllowGroups) } } })
  if ($unknown -and $Interactive -and -not $LogonRightGroup) {
    $opts = @($unknown | ForEach-Object { $_.Groups } | ForEach-Object { [string]$_.Name } | Sort-Object -Unique)
    Write-GmsaInfo "'Log on as a service' on $(@($unknown | ForEach-Object { $_.Host }) -join ', '): Group Policy '$($unknown[0].Gpo)' grants it to these domain groups, and these hosts' old service accounts are not known (converted before gmsactl recorded them). Which group should their gMSAs join?"
    for ($i = 0; $i -lt $opts.Count; $i++) { Write-GmsaInfo "  $($i + 1) = $($opts[$i])" }
    $def = if ($lrg -and $opts -contains $lrg) { [string]([array]::IndexOf($opts, $lrg) + 1) } else { $g = @($opts | Where-Object { $_ -match '(?i)log ?on.*service|service.*log ?on' }) | Select-Object -First 1; if ($g) { [string]([array]::IndexOf($opts, $g) + 1) } else { '' } }
    $ans = [string](Read-GmsaAnswer "Group number (Enter = $(if ($def) { $def } else { 'none: leave them on the local grant' }); n = none)" $def)
    $lrg = if ($ans -match '^\d+$' -and [int]$ans -ge 1 -and [int]$ans -le $opts.Count) { $opts[[int]$ans - 1] } else { '' }
  }
  if ($lrg) { $set.LogonRightGroup = $lrg; if ($unknown) { Write-GmsaInfo "gMSAs whose old account is not known join $lrg for 'Log on as a service'" } }
  if ($LogonRightGroup -or $Interactive) { Save-GmsaSettings $WorkDir $Inventory.ManagementServer $set }
  if ($Interactive) {
    Write-GmsaInfo 'File-server access for the gMSAs:'
    Write-GmsaInfo '  g = add each gMSA to the AD group(s) the old service account has its share access through (shares created outside Milestone that grant a recorder group)'
    Write-GmsaInfo '  d = rights of its own on each share and folder, matching the old account (least privilege)'
    $ans = [string](Read-GmsaAnswer "File-server access [g/d] (Enter = $(if ($fa -eq 'group') { 'g' } else { 'd' }))")
    if ($ans -match '^(g|group)$') { $fa = 'group' } elseif ($ans -match '^(d|direct)$') { $fa = 'direct' }
    $set.FileAccess = $fa
  } elseif ($fa -eq 'group') { Write-GmsaInfo 'file-server access: AD group membership (saved by an earlier interactive plan)' }
  # accepted file servers that were not read: which AD group(s) their recorders' gMSAs join there
  # (default to the groups found on the file servers that were read; else search AD; skipping is possible, not advised)
  $noChoice = @($acc | Where-Object { -not (Get-GmsaAcceptedGroupChoice $_) })
  if ($noChoice -and $Interactive) {
    $cand = @(Get-GmsaReadServerGroups $Inventory); $unr = @(Get-GmsaUnreadStorage $Inventory)
    foreach ($a in $noChoice) { $sk = Get-GmsaServerKey ([string]$a.Server)
      $recs = @($unr | Where-Object { $_.Server -eq $sk } | ForEach-Object { $_.Recorder } | Sort-Object -Unique)
      $sel = Select-GmsaFileServerGroups -Provider $Provider -Server $sk -Candidates $cand -Recorders $recs
      if ($sel.Choice) { $set.AcceptedFileServers = @(Set-GmsaAcceptedFileServerGroups @($set.AcceptedFileServers) $sk $sel.Choice @($sel.Groups))
        Write-GmsaJournalRecord @{ event = 'finding'; level = 'warn'; target = $sk; message = $(if ($sel.Choice -eq 'groups') { "file server $sk not read: its recorders' gMSAs join $(@($sel.Groups) -join ', ') (operator's choice)" } else { "file server $sk not read: group membership skipped by the operator" }) } } }
    Save-GmsaSettings $WorkDir $Inventory.ManagementServer $set
    $acc = @($set.AcceptedFileServers | Where-Object { $_ -and $unreadSrv -contains (Get-GmsaServerKey ([string]$_.Server)) })
  } elseif ($noChoice) { Write-GmsaWarn "file servers not read with no group chosen: $(@($noChoice | ForEach-Object { $_.Server }) -join ', ') -- their recorders' gMSAs join no group there (plan interactively, storage menu 17, or -AcceptFileServerGroup)" }
  # old accounts of hosts already converted, from the earlier plan (group mode joins their gMSAs too)
  $prior = @{}; $pp = Read-GmsaJson (Get-GmsaFile $WorkDir $Inventory.ManagementServer '.plan.json')
  if ($pp) { foreach ($x in @($pp.Decisions | Where-Object { @($_.NetworkIdentities).Count })) { $prior[(Get-GmsaShortName $x.Host)] = @($x.NetworkIdentities) } }
  if ($Interactive) {
    $probe = New-GmsaPlan -Inventory $Inventory -GroupPrefix $GroupPrefix -PoolReserve $PoolReserve -MaxWave $MaxWave
    $items = @(Get-GmsaNetSvcCandidates -Inventory $Inventory -Decisions @($probe.Decisions))
    if ($items) { $nsv = @(Select-GmsaHosts 'Milestone services on a user account that should run as NETWORK SERVICE (Milestone''s default; no password, nothing to rotate)' $items $nsv) }
    $set.NetSvc = $nsv
  }
  if ($Interactive -and -not ($AllowRecordingGap -and $IncludeBuiltIn)) {
    if (-not $AllowRecordingGap) {
      $items = @($probe.Decisions | Where-Object { $_.Action -eq 'Blocked' -and $_.Reason -like '*no failover covers it*' } | ForEach-Object { [pscustomobject]@{ Host = Get-GmsaShortName $_.Host; Reason = 'no failover recorder: RECORDING STOPS on it while it converts (a few minutes, plus a reboot if needed)' } })
      $gap = @(Select-GmsaHosts 'Recorders that no failover covers' $items $gap)
    }
    if (-not $IncludeBuiltIn) {
      $items = @($probe.Decisions | Where-Object { $_.Action -eq 'Report' -and @($_.OldKinds) -contains 'BuiltIn' } | ForEach-Object { [pscustomobject]@{ Host = Get-GmsaShortName $_.Host; Reason = $_.Reason } })
      $bi = @(Select-GmsaHosts 'Recorders on a built-in account (NETWORK SERVICE / LocalSystem): no password to manage' $items $bi)
    }
    $set.GapHosts = $gap; $set.BuiltInHosts = $bi
    # several recorders without a failover: one at a time (only one off at once) or together (shorter overall)
    if (@($gap).Count -gt 1 -and -not $GapParallel) {
      Write-GmsaInfo "Recorders converted without a failover ($(@($gap).Count)): each stops recording for a few minutes while it converts."
      Write-GmsaInfo '  1 = one at a time (only one recorder off at once; longest overall)'
      Write-GmsaInfo '  t = together (all off during the same few minutes; -MaxWave limits how many at once)'
      $cur = if ($set.Contains('GapParallel') -and $set.GapParallel) { 't' } else { '1' }
      $ans = [string](Read-GmsaAnswer "Recorders without a failover [1/t]" $cur)
      $set.GapParallel = ($ans -match '^(t|together)$')
    }
    Save-GmsaSettings $WorkDir $Inventory.ManagementServer $set
  } elseif ($gap -or $bi -or $nsv) { Write-GmsaInfo "choices saved by an earlier interactive plan: without failover $(if ($gap) { $gap -join ', ' } else { 'none' }); built-in $(if ($bi) { $bi -join ', ' } else { 'none' }); to NETWORK SERVICE $(if ($nsv) { $nsv -join ', ' } else { 'none' })" }
  if ($Interactive) { Save-GmsaSettings $WorkDir $Inventory.ManagementServer $set }
  $plan = New-GmsaPlan -Inventory $Inventory -GroupPrefix $GroupPrefix -IncludeBuiltIn:$IncludeBuiltIn -PoolReserve $PoolReserve -MaxWave $MaxWave -AllowRecordingGap:$AllowRecordingGap -GapHosts $gap -BuiltInHosts $bi -NetSvc $nsv -FileAccess $fa -AcceptedFileServers $acc -LogonRightGroup $lrg -PriorOld $prior -GapParallel:($GapParallel -or ($set.Contains('GapParallel') -and [bool]$set.GapParallel)) -NoStartupSettings:(-not [bool]$set.StartupSettings)
  Show-GmsaPlan $plan
  $path = Get-GmsaFile $WorkDir $Inventory.ManagementServer '.plan.json'
  # A new plan id (the plan changed) must not redo steps that are identical in the previous plan and finished
  # there (re-planning would otherwise repeat hours of NTFS copies): they are carried over in the journal.
  $prev = Read-GmsaJson $path
  if ($prev -and $prev.PlanId -ne $plan.PlanId) {
    $old = Get-GmsaStepState (Read-GmsaJournal (Get-GmsaJournalPath $WorkDir $Inventory.ManagementServer)) $prev.PlanId
    $key = { param($s) "$($s.Id)|$($s.Target)|" + ($s.Detail | ConvertTo-Json -Compress -Depth 6) }
    $prevKeys = @{}; foreach ($s in @($prev.Steps)) { $prevKeys[(& $key $s)] = $true }
    $carried = 0
    foreach ($s in @($plan.Steps)) {
      if ($s.Kind -eq 'verify' -or -not $old.ContainsKey($s.Id) -or $old[$s.Id] -notin 'OK', 'NO CHANGE') { continue }
      if (-not $prevKeys.ContainsKey((& $key $s))) { continue }
      Write-GmsaResult $s.Id $s.Target $s.Kind $old[$s.Id] @{ plan = $plan.PlanId; detail = "carried over from plan $($prev.PlanId) (same step, finished there)" }
      $carried++
    }
    if ($carried) { Write-GmsaOk "$carried finished step(s) of plan $($prev.PlanId) are the same in this plan and stay done" }
  }
  Save-GmsaJson $plan $path
  Write-GmsaInfo "plan written: $path"
  $ver = if (Get-Variable -Name GmsactlVersion -ErrorAction SilentlyContinue) { [string]$GmsactlVersion } else { '' }
  [void](Write-GmsaChangeReport -Plan $plan -Inventory $Inventory -WorkDir $WorkDir -Version $ver)
  Write-GmsaFinding 'info' $Inventory.ManagementServer "plan $(Format-GmsaPlanLabel $plan): $(@($plan.Steps).Count) step(s)" @{ plan = $plan.PlanId }
  return $plan
}

# ===================================================================================================
# apply
# ===================================================================================================
# STOP / PAUSE in gmsactl-logs act on every window; STOP-<server> / PAUSE-<server> (short Management Server name,
# e.g. PAUSE-MS01) on that server's window only (several windows can share one work folder).
function Get-GmsaControlFile { param([string]$WorkDir, [string]$Name)
  $d = Get-GmsaLogDir $WorkDir
  $k = if ($script:JournalPath) { ([IO.Path]::GetFileName($script:JournalPath) -replace '\.journal\.jsonl$', '') } else { '' }
  foreach ($f in @($Name) + @(if ($k) { "$Name-$k" })) { $p = Join-Path $d $f; if (Test-Path $p) { return $p } }
  return $null
}
function Test-GmsaStop  { param([string]$WorkDir) return [bool](Get-GmsaControlFile $WorkDir 'STOP') }
function Wait-GmsaPause {
  param([hashtable]$Provider, [string]$WorkDir)
  $said = $false
  while (($p = Get-GmsaControlFile $WorkDir 'PAUSE') -and -not (Test-GmsaStop $WorkDir)) { if (-not $said) { Write-GmsaWarn "paused: delete $p to continue, or create STOP to stop"; $said = $true }; & $Provider.Sleep 15 }
}

function Test-GmsaOnAccount {
  param([object[]]$Accounts, [string]$Gmsa, [string[]]$LeaveStopped = @())   # LeaveStopped: display names that need the account but need not run
  $bare = ($Gmsa -split '\\')[-1]
  # Every Milestone service must run as the gMSA. Only automatic-start services must be running: a failover
  # host's own Recording Server is Manual and stays stopped until the Failover Server starts it to cover.
  $bad = @($Accounts | Where-Object {
      $mode = if ($_.PSObject.Properties.Name -contains 'StartMode' -and $_.StartMode) { [string]$_.StartMode } else { 'Auto' }
      ([string]$_.StartName -split '\\')[-1] -ine $bare -or ($_.State -ne 'Running' -and $mode -eq 'Auto' -and @($LeaveStopped) -notcontains [string]$_.DisplayName) })
  return [pscustomobject]@{ Ok = ($bad.Count -eq 0 -and @($Accounts).Count -gt 0); Bad = @($bad | ForEach-Object { "$($_.DisplayName)=$($_.StartName)/$($_.State)" }) }
}

# A new gMSA exists on the writable DC at once, but a host resolves names through ITS domain controller:
# a read-only DC in another site receives the account only at the next inter-site replication (by
# default every 180 minutes). Converting before that fails ("No mapping between account names and
# security IDs"), so wait here -- before a primary is failed over -- and stop with a clear message if it
# does not arrive. $script:GmsaVisibleWaitMin is the wait.
$script:GmsaVisibleWaitMin = 15
$script:GmsaTaskChecked = @{}   # short host -> when the worker check passed in this run (Test-GmsaHostTasks)
# Reboot policy: no recorder runs longer than this many days without a reboot (0 = not checked). -MaxUptimeDays.
if (-not (Get-Variable -Name GmsaMaxUptimeDays -Scope Script -ErrorAction SilentlyContinue)) { $script:GmsaMaxUptimeDays = 30 }
# -NameOnly: the host only has to resolve the gMSA (the Management Server, which checks the SID when the
# gMSA is added to a Milestone role: "User does not exist. Parameter name: Sid" can appear minutes after
# the gMSA was made, when the Management Server's DC has not received it yet), not use it.
function Wait-GmsaVisible {
  param([hashtable]$Provider, [string]$Computer, [string]$Gmsa, [switch]$NameOnly)
  if (-not $Provider.ContainsKey('GmsaVisible')) { return }
  $v = & $Provider.GmsaVisible $Computer $Gmsa $NameOnly.IsPresent
  if ($v.Visible -ne $false) { return }
  $dc = if ($v.Dc) { $v.Dc } else { 'its domain controller' }
  Write-GmsaWarn "${Computer}: $dc does not know $Gmsa or its group membership yet (a change reaches a read-only or remote DC at its next replication)$(if ($v.Detail) { ": $($v.Detail)" })"
  # fast path: replicate just the gMSA and its group to that DC now
  if ($v.Dc -and $Provider.ContainsKey('SyncToDc')) {
    Write-GmsaInfo "  replicating $Gmsa and its group to $dc now"
    try { $r = & $Provider.SyncToDc $Gmsa $v.Dc; Write-GmsaOk "  $r"; Write-GmsaResult 'replicate' $Computer "replicate $Gmsa to $dc" 'OK' @{ detail = [string]$r }
          & $Provider.Sleep 5; $v = & $Provider.GmsaVisible $Computer $Gmsa $NameOnly.IsPresent
          if ($v.Visible -ne $false) { Write-GmsaOk "${Computer}: $dc now knows $Gmsa"; return } }
    catch { Write-GmsaWarn "  could not replicate to ${dc}: $($_.Exception.Message) (needs the replication-synchronize right on that DC; Domain Admins have it). Waiting for scheduled replication instead" }
  }
  Write-GmsaInfo "  waiting up to $($script:GmsaVisibleWaitMin) min for $dc; checking every minute"
  $deadline = (Get-Date).AddMinutes($script:GmsaVisibleWaitMin); $hb = New-GmsaHeartbeat "$Computer waiting for $dc to receive $Gmsa" 60 $script:GmsaVisibleWaitMin
  while ((Get-Date) -lt $deadline) {
    & $Provider.Sleep 60; Write-GmsaHeartbeat $hb
    $v = & $Provider.GmsaVisible $Computer $Gmsa $NameOnly.IsPresent
    if ($v.Visible -ne $false) { Write-GmsaOk "${Computer}: $dc now knows $Gmsa"; return }
  }
  throw "${Computer}: $dc still does not know $Gmsa. Wait for replication (or replicate the account to $dc), then run apply again; finished steps are skipped and nothing on $Computer was changed"
}

# One host's identity change. The host must be idle (failover not covering anything, or a primary that
# has already failed over). Reboots it first when its new group membership is not yet in its ticket.
# The services a host ran before gmsactl first touched it: the 'before' recorded with the first conversion
# attempt on it (journal), else the inventory when discover read it before any attempt, else $null (unknown).
# The first 'run conversion worker' intent per host, from the journal. Read incrementally: only the lines added since
# the last call are parsed (verify asks for every host; the journal grows each run and was re-read whole per host).
$script:GmsaFirstIntent = @{ Path = ''; Offset = 0; ByHost = @{} }
function Get-GmsaFirstWorkerIntent { param([string]$ShortHost)
  $c = $script:GmsaFirstIntent
  if (-not $script:JournalPath -or -not (Test-Path $script:JournalPath)) { return $null }
  if ($c.Path -ne $script:JournalPath -or (Get-Item $script:JournalPath).Length -lt $c.Offset) { $c.Path = $script:JournalPath; $c.Offset = 0; $c.ByHost = @{} }
  $fs = [IO.File]::Open($script:JournalPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
  try {
    [void]$fs.Seek($c.Offset, [IO.SeekOrigin]::Begin)
    $buf = New-Object byte[] ($fs.Length - $c.Offset); $n = 0; while ($n -lt $buf.Length) { $k = $fs.Read($buf, $n, $buf.Length - $n); if ($k -le 0) { break }; $n += $k }
  } finally { $fs.Dispose() }
  $text = [Text.Encoding]::UTF8.GetString($buf, 0, $n)
  $end = $text.LastIndexOf("`n")   # a line still being written is read next time
  if ($end -ge 0) {
    foreach ($ln in $text.Substring(0, $end).Split("`n")) {
      if ($ln -notmatch '"run conversion worker"') { continue }
      try { $r = $ln.Trim([char]0xFEFF, "`r", ' ') | ConvertFrom-Json } catch { continue }
      if ($r.PSObject.Properties.Name -contains 'event' -and $r.event -eq 'intent' -and $r.PSObject.Properties.Name -contains 'action' -and $r.action -eq 'run conversion worker') {
        $t = Get-GmsaShortName ([string]$r.target); if (-not $c.ByHost.ContainsKey($t)) { $c.ByHost[$t] = $r } } }
    $c.Offset += [Text.Encoding]::UTF8.GetByteCount($text.Substring(0, $end + 1))
  }
  $k2 = Get-GmsaShortName $ShortHost
  if ($c.ByHost.ContainsKey($k2)) { return $c.ByHost[$k2] }
  return $null
}
function Get-GmsaServicesBefore {
  param([string]$Computer, [object]$Inventory)
  $h = Get-GmsaShortName $Computer
  $first = $null
  $first = Get-GmsaFirstWorkerIntent $h
  if ($first -and $first.PSObject.Properties.Name -contains 'before') {
    return ,@(([string]$first.before -split ';') | Where-Object { $_ } | ForEach-Object { $n, $st = $_ -split '=', 2; [pscustomobject]@{ DisplayName = $n; State = $st } })
  }
  if ($Inventory) {
    $hr = ($Inventory.Hosts | Where-Object { (Get-GmsaShortName $_.Host) -eq $h } | Select-Object -First 1)
    $disc = $null; try { $disc = [datetime]::Parse([string]$Inventory.Discovered, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() } catch {}
    $att = if ($first) { [datetime]::Parse([string]$first.ts, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() } else { $null }
    if ($hr -and $disc -and (-not $att -or $disc -lt $att)) { return ,@($hr.Services | ForEach-Object { [pscustomobject]@{ DisplayName = [string]$_.DisplayName; State = [string]$_.State } }) }
  }
  return $null
}

function Convert-GmsaHost {
  param([hashtable]$Provider, [string]$StepId, [string]$Computer, [string]$Gmsa, [string]$Group = '', [object]$Inventory = $null)
  $r = @(Convert-GmsaHosts -Provider $Provider -StepId $StepId -Inventory $Inventory -Hosts @([pscustomobject]@{ Host = $Computer; Gmsa = $Gmsa; Group = $Group }))[0]
  if ($r.Error) { throw $r.Error }
  return $r.Result
}
# Converts several idle hosts together (1:1 failovers, or a pool with room for all, need not wait for each
# other). In stages: (1) each host's checks, one after the other (quick); reboots it needs are started at
# once; (2) the reboots waited for; (3) the conversion worker started on every host; (4) the workers waited for --
# they run at the same time, so the batch takes about as long as its slowest host; (5) each host's result checked.
# A host's failure is its own: returned with Error, the others go on. Returns one {Host; Result; Error} per host.
function Convert-GmsaHosts {
  param([hashtable]$Provider, [string]$StepId, [object[]]$Hosts, [object]$Inventory = $null)
  $ctx = @(foreach ($h in @($Hosts)) { [pscustomobject]@{ Host = [string]$h.Host; Gmsa = [string]$h.Gmsa; Group = [string]$h.Group; StepId = $(if ($h.PSObject.Properties.Name -contains 'StepId' -and $h.StepId) { [string]$h.StepId } else { $StepId }); Leave = @(); BeforeText = ''; Result = ''; Error = ''; Reboot = ''; Started = $false; Lines = @() } })
  $quiet = @($ctx).Count -eq 1   # one host: the caller reports its failure
  $fail = { param($x, $msg) $x.Error = $msg; $x.Result = 'FAILED' }
  $canStart = $Provider.ContainsKey('RebootStart') -and $Provider.ContainsKey('RebootWait')
  # 1. checks; reboots started
  foreach ($x in $ctx) {
    $Computer = $x.Host; $Gmsa = $x.Gmsa; $Group = $x.Group
    try {
      $acc0 = @(& $Provider.MilestoneAccounts $Computer)
      # A service that was not running before gmsactl first touched the host is left as found by the worker (for
      # example a failover host's Data Collector already stopped because its .NET runtime is missing). "Before" is the
      # state recorded with the first attempt, or discover's: a service stopped by a failed attempt of ours is started
      # again (a rerun must not take such a stopped service for "stopped before"). A primary's Recording Server,
      # stopped for the fail-over, is never left.
      $before = Get-GmsaServicesBefore $Computer $Inventory
      $known = $null -ne $before   # (an if-expression yielding an empty array would give $null: a flag instead)
      $wasStopped = @($before | Where-Object { $_ -and $_.State -ne 'Running' } | ForEach-Object { [string]$_.DisplayName })
      $leave = @($acc0 | Where-Object { $_.State -ne 'Running' -and [string]$_.DisplayName -notmatch 'Recording Server' -and (-not $known -or $wasStopped -contains [string]$_.DisplayName) } | ForEach-Object { [string]$_.DisplayName })
      $beforeText = (@($(if ($null -ne $before) { $before } else { $acc0 }) | ForEach-Object { "$($_.DisplayName)=$($_.State)" }) -join ';')
      $now = Test-GmsaOnAccount $acc0 $Gmsa $leave
      if ($now.Ok) { Write-GmsaOk "${Computer}: already running as $Gmsa$(if ($leave) { " ($($leave -join ', ') on it but not running, as before)" })"; $x.Result = 'NO CHANGE'; continue }
      if ($leave) { Write-GmsaWarn "${Computer}: $($leave -join ', ') not running before the conversion: moved to the gMSA but left stopped (as found). Check why on the host (Application event log)" }

      $x.Leave = @($leave); $x.BeforeText = $beforeText
      Wait-GmsaVisible -Provider $Provider -Computer $Computer -Gmsa $Gmsa
      # before any reboot: can the conversion worker be started there at all (otherwise a host could reboot several
      # times, then fail to start it). The check takes about 20 s a host, while a wave's primaries are on their
      # failovers: not repeated for a host whose check passed at the start of this run, less than 12 hours ago
      $tk = Get-GmsaShortName $Computer; $tc = if ($script:GmsaTaskChecked.ContainsKey($tk)) { $script:GmsaTaskChecked[$tk] } else { $null }
      if ($tc -and ((Get-Date) - $tc).TotalHours -lt 12) { Write-GmsaTrace "${Computer}: on-host task check passed at $($tc.ToString('HH:mm')) in this run: not repeated" }
      elseif ($Provider.ContainsKey('HostTaskCheck')) { $hc = & $Provider.HostTaskCheck $Computer; Write-GmsaTrace "${Computer}: on-host task check: $hc" }
      # the gMSA must allow its group, and the computer be in it (the AD step may have found both already there)
      if ($Group -and $Provider.ContainsKey('GmsaRetrieval')) {
        Write-GmsaIntent "$($x.StepId)/$Computer" $Computer 'check gMSA retrieval' @{ gmsa = $Gmsa; group = $Group }
        $fix = @(& $Provider.GmsaRetrieval $Gmsa $Group $Computer)
        foreach ($y in $fix) { Write-GmsaWarn "  $y" }
        Write-GmsaResult "$($x.StepId)/$Computer" $Computer 'check gMSA retrieval' $(if ($fix) { 'OK' } else { 'NO CHANGE' }) @{ detail = ($fix -join '; ') }
      }
      # Recorders are not to run longer than $script:GmsaMaxUptimeDays days between reboots (reboot policy). The host is
      # idle here (failover not covering, or primary failed over), so this is the moment to reboot one that is overdue.
      if ($script:GmsaMaxUptimeDays -gt 0 -and $Provider.ContainsKey('Uptime')) {
        $up = $null; try { $up = [double](& $Provider.Uptime $Computer) } catch { Write-GmsaWarn "  ${Computer}: uptime not read ($($_.Exception.Message))" }
        if ($null -ne $up -and $up -gt $script:GmsaMaxUptimeDays) {
          Write-GmsaInfo ("{0}: up {1:N0} days (limit {2}): rebooting now, while it is idle" -f $Computer, $up, $script:GmsaMaxUptimeDays)
          Write-GmsaIntent "$($x.StepId)/$Computer" $Computer 'reboot (uptime)' @{ uptimeDays = [math]::Round($up, 1) }
          if ($canStart) { & $Provider.RebootStart $Computer } else { & $Provider.Reboot $Computer }
          $x.Reboot = 'uptime'; Write-GmsaResult "$($x.StepId)/$Computer" $Computer 'reboot (uptime)' 'OK' @{ uptimeDays = [math]::Round($up, 1) }
          continue
        }
      }
      $ready = & $Provider.GmsaReady $Computer $Gmsa
      if (-not $ready.Ready -and $Provider.ContainsKey('RenewTickets')) {
        # a fresh computer ticket carries group memberships made since boot (observed in testing: klist purge of the
        # SYSTEM logon session made a just-joined gMSA usable, services kept running) -- tried before any reboot
        Write-GmsaInfo "${Computer}: $($ready.Detail) -- renewing the computer's Kerberos tickets"
        try { & $Provider.RenewTickets $Computer; & $Provider.Sleep 3; $ready = & $Provider.GmsaReady $Computer $Gmsa } catch { Write-GmsaWarn "  ticket renewal on ${Computer}: $($_.Exception.Message)" }
      }
      if ($ready.Ready) { Write-GmsaInfo "${Computer}: $($ready.Detail); no reboot needed" }
      else {
        Write-GmsaInfo "${Computer}: $($ready.Detail) -- rebooting so its Kerberos ticket carries the new group"
        Write-GmsaIntent "$($x.StepId)/$Computer" $Computer 'reboot'
        if ($canStart) { & $Provider.RebootStart $Computer } else { & $Provider.Reboot $Computer }
        $x.Reboot = 'group'; Write-GmsaResult "$($x.StepId)/$Computer" $Computer 'reboot' 'OK'
      }
    } catch { & $fail $x $_.Exception.Message; if (-not $quiet) { Write-GmsaFail $_.Exception.Message } }
  }
  # 2. the reboots, started together, waited for; the gMSA must be usable after one
  foreach ($x in @($ctx | Where-Object { $_.Reboot -and -not $_.Result })) {
    try {
      if ($canStart) { & $Provider.RebootWait $x.Host }
      $ready = & $Provider.GmsaReady $x.Host $x.Gmsa
      if ($ready.Known -and -not $ready.Ready) { throw "gMSA $(if ($x.Reboot -eq 'group') { 'still ' })not usable on $($x.Host) after a reboot ($($ready.Detail)). Check with tools\Test-GmsaRetrieval.ps1 -Computer $($x.Host): who the gMSA allows, the computer's groups, and its DC" }
      if ($ready.Ready) { Write-GmsaInfo "$($x.Host): $($ready.Detail) after the reboot" }
    } catch { & $fail $x $_.Exception.Message; if (-not $quiet) { Write-GmsaFail $_.Exception.Message } }
  }
  # 3. the conversion worker started on every host still going
  $split = $Provider.ContainsKey('StartWorker') -and $Provider.ContainsKey('WaitWorker') -and @($ctx | Where-Object { -not $_.Result }).Count -gt 1
  foreach ($x in @($ctx | Where-Object { -not $_.Result })) {
    $Computer = $x.Host; $Gmsa = $x.Gmsa; $leave = $x.Leave; $beforeText = $x.BeforeText
    try {
      Write-GmsaIntent "$($x.StepId)/$Computer" $Computer 'run conversion worker' @{ gmsa = $Gmsa; before = $beforeText }
      # Group Policy that defines "Log on as a service" without the gMSA: the worker's local grant is removed at the next
      # refresh, and the next start of these services fails (event 7041)
      if ($Provider.ContainsKey('LogonRightFacts') -and $Provider.ContainsKey('GmsaSid')) {
        try { $lf = & $Provider.LogonRightFacts $Computer; $gs = [string](& $Provider.GmsaSid $Gmsa)
              # the policy's own list; the gMSA counts through its groups too (otherwise the warning would ignore the group
              # the plan's logon:<host> step had just added it to, and read as if fire and forget would leave it temporary)
              $pol = if ($lf.PSObject.Properties.Name -contains 'GpoAllow' -and @($lf.GpoAllow).Count) { @($lf.GpoAllow) } else { @($lf.Allow) }
              $gids = @(); if ($Provider.ContainsKey('RightAccounts')) { try { $ra = @(& $Provider.RightAccounts @($Gmsa)) | Select-Object -First 1; if ($ra) { $gids = @($ra.GroupSids) } } catch {} }
              $via = @($gids | Where-Object { $pol -contains $_ })
              if ($lf.AllowGpo -and $gs -and $pol -notcontains $gs -and $pol -notcontains 'S-1-5-80-0' -and -not $via) {
                $planned = $script:GmsaCurrentPlan -and @($script:GmsaCurrentPlan.Steps | Where-Object { $_.Kind -eq 'ad-logonright' -and (Get-GmsaShortName $_.Target) -eq (Get-GmsaShortName $Computer) })
                Write-GmsaWarn "  ${Computer}: Group Policy '$($lf.AllowGpo)' sets 'Log on as a service' without $Gmsa, nor a group it is in. The conversion grants it locally, the next policy refresh takes it away, and the next start of these services fails. $(if ($planned) { "The plan's logon:$(Get-GmsaShortName $Computer) step did not give it a group in that policy: see its result" } else { "Add $Gmsa (or a group it is in, or NT SERVICE\ALL SERVICES) to that policy; menu 15 grants it again meanwhile" })"
                Write-GmsaJournalRecord @{ event = 'finding'; level = 'warn'; target = $Computer; message = "Group Policy '$($lf.AllowGpo)' sets Log on as a service without $Gmsa" } }
              elseif ($lf.AllowGpo -and $via) { Write-GmsaInfo "  'Log on as a service': Group Policy '$($lf.AllowGpo)' covers $Gmsa through its group membership: permanent" } }
        catch { Write-GmsaTrace "${Computer}: logon right not read: $($_.Exception.Message)" }
      }

      if ($split) { & $Provider.StartWorker $Computer $Gmsa $leave; $x.Started = $true; Write-GmsaInfo "${Computer}: conversion worker started" }
      else { $x.Lines = @(& $Provider.RunWorker $Computer $Gmsa $leave); $x.Started = $true }
    } catch { & $fail $x $_.Exception.Message; if (-not $quiet) { Write-GmsaFail $_.Exception.Message } }
  }
  if ($split -and @($ctx | Where-Object { $_.Started }).Count -gt 1) { Write-GmsaInfo "conversion workers running on $(@($ctx | Where-Object { $_.Started } | ForEach-Object { $_.Host }) -join ', ') at the same time" }
  # 4. waited for (5. and each result checked)
  foreach ($x in @($ctx | Where-Object { $_.Started -and -not $_.Result })) {
    $Computer = $x.Host; $Gmsa = $x.Gmsa; $leave = $x.Leave
    try {
      $lines = if ($split) { @(& $Provider.WaitWorker $Computer) } else { @($x.Lines) }
      if (@($lines | Where-Object { $_ -match 'REFUSING' })) { Write-GmsaResult "$($x.StepId)/$Computer" $Computer 'run conversion worker' 'FAILED' @{ reason = 'worker refused (Management Server on the host)' }; throw "${Computer}: the worker refused -- the Management Server runs on this host" }
      $after = Test-GmsaOnAccount (& $Provider.MilestoneAccounts $Computer) $Gmsa $leave
      if (-not $after.Ok) {
        # the worker's own account of what it did (so a cause such as a primary left without its secret is shown)
        Write-GmsaWarn "${Computer}: the conversion worker's log (C:\Windows\Temp\gmsactl\apply.log on the host):"
        foreach ($l in @($lines | Select-Object -Last 40)) { Write-GmsaWarn "    $l" }
        Write-GmsaResult "$($x.StepId)/$Computer" $Computer 'run conversion worker' 'FAILED' @{ reason = ($after.Bad -join '; ') }; throw "${Computer}: not every Milestone service is running as ${Gmsa}: $($after.Bad -join '; ')" }
      Write-GmsaResult "$($x.StepId)/$Computer" $Computer 'run conversion worker' 'OK' @{ gmsa = $Gmsa }
      Write-GmsaOk "${Computer}: every Milestone service running as $Gmsa"
      $x.Result = 'OK'
    } catch { & $fail $x $_.Exception.Message; if (-not $quiet) { Write-GmsaFail $_.Exception.Message } }
  }
  return @($ctx | ForEach-Object { [pscustomobject]@{ Host = $_.Host; Result = $(if ($_.Error) { 'FAILED' } else { $_.Result }); Error = $_.Error } })
}

function Invoke-GmsaFailoverStep {
  param([hashtable]$Provider, [object]$Step, [object]$Inventory)
  Test-GmsaFailoverStepReady -Provider $Provider -Step $Step -Inventory $Inventory
  $d = $Step.Detail; $c = $Step.Target
  return (Convert-GmsaHost -Provider $Provider -StepId $Step.Id -Computer $c -Gmsa $d.Gmsa -Group ([string]$d.Group) -Inventory $Inventory)
}
# Before a failover recorder converts: throws when it must not convert now. -Batch: its pool's other members convert
# at the same time, so they are not required to be ready to cover (failovers one after another can take an hour; the
# primaries keep recording meanwhile, only their standby is away for the minutes of the conversion).
# A copy of the provider whose ServiceState answers each host/service once (the failover batch's readiness checks).
function New-GmsaStateMemo { param([hashtable]$Provider)
  $stc = @{}; $ss0 = $Provider.ServiceState; $pb = $Provider.Clone()
  $pb.ServiceState = { param($c, $n) $key = "$((([string]$c) -split '\.')[0].ToUpperInvariant())|$n"; if (-not $stc.ContainsKey($key)) { $stc[$key] = & $ss0 $c $n }; $stc[$key] }.GetNewClosure()
  return @{ Provider = $pb; Cache = $stc }
}
function Test-GmsaFailoverStepReady {
  param([hashtable]$Provider, [object]$Step, [object]$Inventory, [switch]$Batch)
  $d = $Step.Detail; $c = $Step.Target
  if ($d.Pool -and $Batch) {
    if ((& $Provider.ServiceState $Inventory.ManagementServer 'Milestone XProtect Management Server') -ne 'Running') { throw 'the Management Server is not running: pool failover depends on it' }
  } elseif ($d.Pool) {
    $others = @(([string]$d.Members -split ';') | Where-Object { $_ -and (Get-GmsaShortName $_) -ne $c })
    $healthy = @($others | Where-Object { (& $Provider.ServiceState $_ 'Milestone XProtect Failover Server') -eq 'Running' })
    if ($others.Count -gt 0 -and $healthy.Count -eq 0) { throw "pool $($d.Pool): no other member is ready to cover while $c converts" }
    if ($others.Count -gt 0) { Write-GmsaOk "pool $($d.Pool): $($healthy.Count) other member(s) ready while $c converts" } else { Write-GmsaWarn "pool $($d.Pool): single member; its primaries have no standby while it converts" }
    if ((& $Provider.ServiceState $Inventory.ManagementServer 'Milestone XProtect Management Server') -ne 'Running') { throw 'the Management Server is not running: pool failover depends on it' }
  } else {
    foreach ($p in @(([string]$d.Covers -split ';') | Where-Object { $_ })) {
      if ((& $Provider.ServiceState $p 'Milestone XProtect Recording Server') -ne 'Running') { throw "${p}: its Recording Server is not running, and $c is its standby -- not converting the standby now" }
    }
    Write-GmsaWarn "${c}: dedicated failover; $($d.Covers) records without a standby while it converts"
  }
  $fsState = & $Provider.ServiceState $c 'Milestone XProtect Failover Server'
  if ($fsState -eq 'Running') {
    $busy = @($Inventory.Recorders | Where-Object { ((Get-GmsaShortName ([string]$_.FailoverPartner)) -eq $c -or ($d.Pool -and [string]$_.FailoverPool -eq $d.Pool)) -and (& $Provider.ServiceState $_.Host 'Milestone XProtect Recording Server') -ne 'Running' })
    if ($busy -and -not $d.Pool) { throw "${c}: is covering $($busy.Host -join ', ') right now" }
    # a pool member covering a primary right now is not taken away from it in a batch
    if ($busy -and $Batch -and (& $Provider.ServiceState $c 'Milestone XProtect Recording Server') -eq 'Running') { throw "${c}: its Recording Server is running (covering a primary now): converted in a later run" }
  }
}

# each failover host's own clock now (its log times are compared with it, never with this console's clock)
function Get-GmsaFailoverClocks { param([hashtable]$Provider, [string[]]$Members)
  $since = @{}
  if (-not $Provider.ContainsKey('FailoverStatus')) { return $since }
  foreach ($m in @($Members)) { try { $st = & $Provider.FailoverStatus $m; $n = ConvertFrom-GmsaUtc $st.NowUtc; if ($n) { $since[$m] = $n.AddSeconds(-2) } } catch { Write-GmsaTrace "${m}: failover state not read: $($_.Exception.Message)" } }
  return $since
}
# After the fail-back: wait until every failover that took over since -Since says it has returned from failover state
# (it has handed the recordings back and closed its temporary database) -- as long as that takes, up to -TimeoutSec.
# A failover whose log cannot be read gets the old fixed wait (-FallbackSec).
function Wait-GmsaFailoverReturn {
  param([hashtable]$Provider, [string[]]$Members, [hashtable]$Since, [int]$TimeoutSec = 1800, [int]$FallbackSec = 60, [string]$For = '')
  $read = @(@($Members) | Where-Object { $Since -and $Since.ContainsKey($_) })
  if (-not $read) { if ($FallbackSec -gt 0) { Write-GmsaInfo "waiting $FallbackSec s for the failover to hand $For back (its state could not be read)"; & $Provider.Sleep $FallbackSec }; return }
  $t0 = Get-Date; $waited = 0; $noted = 0; $took = @()
  while ($true) {
    $pending = @()
    foreach ($m in $read) {
      try { $st = & $Provider.FailoverStatus $m } catch { Write-GmsaTrace "${m}: failover state not read: $($_.Exception.Message)"; continue }
      $fo = ConvertFrom-GmsaUtc $st.FailoverUtc; $rt = ConvertFrom-GmsaUtc $st.ReturnedUtc
      if ($fo -and $fo -ge $Since[$m]) { if ($took -notcontains $m) { $took += $m }; if (-not ($rt -and $rt -ge $fo)) { $pending += $m } }
    }
    $secs = [int][Math]::Max($waited, ((Get-Date) - $t0).TotalSeconds)
    if (-not $pending) {
      if ($took) { Write-GmsaOk "$($took -join ', ') handed $For back after $secs s (returned from failover state)" }
      else { Write-GmsaInfo "no failover took over for $For (nothing to hand back)" }
      return }
    if ($secs -ge $TimeoutSec) { Write-GmsaWarn "$($pending -join ', ') still covering $For after $secs s: going on; it hands back by itself (check it in the Management Client)"; return }
    if ($secs - $noted -ge 30) { Write-GmsaInfo "  waiting for $($pending -join ', ') to hand $For back ($secs s)"; $noted = $secs }
    & $Provider.Sleep 5; $waited += 5
  }
}
# One wave's checks before anything is stopped: its primaries (left out, already done, not recording), their DCs,
# the worker check, and the cover (pool capacity / dedicated partner running). Returns 'NO CHANGE', or the wave's
# context for Invoke-GmsaWaveBatches; throws when nothing of it can go.
function Initialize-GmsaWaveStep {
  param([hashtable]$Provider, [object]$Step, [object]$Inventory, [int]$PoolReserve = -1, [int]$MaxWave = 0)
  $d = $Step.Detail
  $todo = @(); $left = @()   # left: "host: reason" for primaries this wave does not touch
  $exHosts = if (Get-Variable -Name GmsaExcludedHosts -Scope Script -ErrorAction SilentlyContinue) { $script:GmsaExcludedHosts } else { @{} }
  $stopOnErr = [bool](Get-Variable -Name GmsaStopOnError -Scope Script -ValueOnly -ErrorAction SilentlyContinue)
  foreach ($p in @($d.Primaries)) {
    if ($exHosts -and $exHosts.ContainsKey((Get-GmsaShortName $p.Host))) { $left += "$($p.Host): $($exHosts[(Get-GmsaShortName $p.Host)])"; Write-GmsaWarn "$($p.Host): left out ($($exHosts[(Get-GmsaShortName $p.Host)]))"; continue }
    $now = Test-GmsaOnAccount (& $Provider.MilestoneAccounts $p.Host) $p.Gmsa
    if ($now.Ok) { Write-GmsaOk "$($p.Host): already running as $($p.Gmsa)"; continue }
    if ((& $Provider.ServiceState $p.Host 'Milestone XProtect Recording Server') -ne 'Running') {
      if ($stopOnErr) { throw "$($p.Host): its Recording Server is not running before the wave -- investigate first" }
      $left += "$($p.Host): its Recording Server is not running before the wave -- investigate first"; Write-GmsaFail $left[-1]; continue }
    $todo += $p
  }
  if (-not $todo) { if ($left) { throw "wave $($Step.Id): $($left -join '; ')" }; return 'NO CHANGE' }
  # every primary's own DC must know its gMSA before it is failed over
  $ready = @()
  foreach ($p in $todo) {
    try { Wait-GmsaVisible -Provider $Provider -Computer $p.Host -Gmsa $p.Gmsa; $ready += $p }
    catch { if ($stopOnErr) { throw }; $left += "$($p.Host): $($_.Exception.Message)"; Write-GmsaFail $left[-1] } }
  $todo = $ready
  if (-not $todo) { throw "wave $($Step.Id): $($left -join '; ')" }
  # and the worker must be able to start on it: checked before any primary is failed over (a check run after
  # the hand-over would stop the wave, sending the primary to its failover and back for nothing)
  if ($Provider.ContainsKey('HostTaskCheck')) {
    $many = @{}; if ($Provider.ContainsKey('HostTaskCheckMany') -and @($todo).Count -gt 1) { $many = & $Provider.HostTaskCheckMany @($todo | ForEach-Object { [string]$_.Host }) }
    foreach ($p in $todo) {
      $m = if ($many.ContainsKey([string]$p.Host)) { $many[[string]$p.Host] } else { $null }
      if ($m -and $m.ContainsKey('Text')) { Write-GmsaTrace "$($p.Host): on-host task check: $($m.Text)"; continue }
      if ($m -and -not $m.Retry) { throw $m.Error }
      $hc = & $Provider.HostTaskCheck $p.Host; Write-GmsaTrace "$($p.Host): on-host task check: $hc" } }

  $partnerOf = { param($p) $v = if ($p -is [Collections.IDictionary]) { if ($p.Contains('Partner')) { [string]$p['Partner'] } else { '' } } elseif ($p.PSObject.Properties.Name -contains 'Partner') { [string]$p.Partner } else { '' }
                  if ($v) { $v } else { [string]$d.Partner } }
  $size = $todo.Count
  if ($d.Cover -eq 'pool') {
    $members = @(([string]$d.PoolMembers -split ';') | Where-Object { $_ })
    $healthy = @($members | Where-Object { (& $Provider.ServiceState $_ 'Milestone XProtect Failover Server') -eq 'Running' })
    $mine = @($todo | ForEach-Object { $_.Host })
    $down = @($Inventory.Recorders | Where-Object { [string]$_.FailoverPool -eq $d.Pool -and $mine -notcontains (Get-GmsaShortName $_.Host) -and (& $Provider.ServiceState $_.Host 'Milestone XProtect Recording Server') -ne 'Running' }).Count
    $cap = Get-GmsaPoolCapacity -Members $healthy.Count -Reserve $PoolReserve -MaxWave $MaxWave -AlreadyDown $down
    Write-GmsaInfo ("pool {0}: {1} of {2} member(s) ready, {3} primary(ies) already failed over, {4} may go offline at once" -f $d.Pool, $healthy.Count, $members.Count, $down, $cap)
    if ($cap -lt 1) { throw "pool $($d.Pool) has no spare failover capacity right now" }
    if ($cap -lt $size) { Write-GmsaWarn "pool $($d.Pool): wave of $size reduced to batches of $cap"; $size = $cap }
    if ((& $Provider.ServiceState $Inventory.ManagementServer 'Milestone XProtect Management Server') -ne 'Running') { throw 'the Management Server is not running: pool failover depends on it' }
  } elseif ($d.Cover -eq 'dedicated') {
    # 1:1 failovers: each covers only its own primary, so every pair converts at the same time
    $ok1 = @()
    foreach ($p in $todo) { $pt = & $partnerOf $p
      if ((& $Provider.ServiceState $pt 'Milestone XProtect Failover Server') -ne 'Running') {
        if ($stopOnErr) { throw "${pt}: Failover Server is not running, it cannot cover $($p.Host)" }
        $left += "$($p.Host): its failover $pt has no running Failover Server -- left recording on its old account"; Write-GmsaFail $left[-1] }
      else { $ok1 += $p } }
    $todo = $ok1
    if (-not $todo) { throw "wave $($Step.Id): $($left -join '; ')" }
    $size = if ($MaxWave -gt 0) { [Math]::Min($MaxWave, $todo.Count) } else { $todo.Count }
    if ($todo.Count -gt 1) { Write-GmsaInfo "$($todo.Count) primaries with their own failover: converted together$(if ($size -lt $todo.Count) { " in batches of $size (-MaxWave)" })" }
  } else {
    # no failover: one primary per wave, or every one the operator chose to convert together (plan -GapParallel)
    $size = if ($MaxWave -gt 0) { [Math]::Min($MaxWave, $todo.Count) } else { $todo.Count }
    if ($todo.Count -gt 1) { Write-GmsaWarn "$($todo.Count) primaries without a failover: converted together$(if ($size -lt $todo.Count) { " in batches of $size (-MaxWave)" }) -- none of them records until its conversion ends" }
  }

  $watch = if ($d.Cover -eq 'dedicated') { @($todo | ForEach-Object { & $partnerOf $_ } | Sort-Object -Unique) } elseif ($d.Cover -eq 'pool') { @(([string]$d.PoolMembers -split ';') | Where-Object { $_ }) } else { @() }
  return [pscustomobject]@{ Step = $Step; D = $d; PartnerOf = $partnerOf; Watch = $watch; Batches = (Split-GmsaWaves -Items $todo -Size $size)
                            Left = [System.Collections.ArrayList]@($left); Failed = [System.Collections.ArrayList]@(); NotRec = [System.Collections.ArrayList]@()
                            Batch = @(); Since = $null; Done = $false; Err = ''
                            Label = ''; RoundHosts = @(); Notified = @(); StopAt = $null }   # email notifications (lib\Notify.ps1)
}

# The batches of one or more waves, round by round (waves of different failover groups at the same time,
# -ParallelPools). In each round every wave's next batch is failed over together, each cover checked for its
# own wave, all of them converted in one Convert-GmsaHosts call, failed back, the hand-backs waited for and the
# post-conversion test run together. A wave that fails stops only itself. Returns step id -> @{ Status; Reason }.
function Invoke-GmsaWaveBatches {
  param([hashtable]$Provider, [object[]]$Ctx, [object]$Inventory, [int]$SettleSec = 60, [switch]$SkipPostTest)
  $stopOnErr = [bool](Get-Variable -Name GmsaStopOnError -Scope Script -ValueOnly -ErrorAction SilentlyContinue)
  $round = 0
  while ($true) {
    $act = @($Ctx | Where-Object { -not $_.Done -and $round -lt @($_.Batches).Count })
    if (-not $act) { break }
    foreach ($c in $act) { $c.Batch = @($c.Batches[$round]); $c.Since = Get-GmsaFailoverClocks -Provider $Provider -Members $c.Watch }
    # email: each wave's hosts, the estimate and its cover, before anything stops (waves starting together: one email)
    $started = @($act)
    if (Test-GmsaNotifyOn) {
      foreach ($c in $act) { $d = $c.D; $c.Notified = @(); $c.RoundHosts = @($c.Batch | ForEach-Object { [string]$_.Host }); $c.StopAt = Get-Date
        $c.Label = (Get-GmsaNotifyWaveLabel $c.Step) + $(if (@($c.Batches).Count -gt 1) { " batch $($round + 1) of $(@($c.Batches).Count)" })
        Send-GmsaNoticeStart -Label $c.Label -Kind 'PrimaryWave' -Hosts $c.RoundHosts -Cover (Get-GmsaNotifyCoverText -D $d -Batch @($c.Batch) -PartnerOf $c.PartnerOf) }
      Send-GmsaNotifyPending }
    # 1. fail over
    foreach ($c in $act) {
      $stopped = @()
      foreach ($p in @($c.Batch)) {
        Write-GmsaIntent "$($c.Step.Id)/$($p.Host)" $p.Host 'fail over (stop Recording Server)'
        if (-not (& $Provider.RecService $p.Host 'Stop')) {
          Write-GmsaResult "$($c.Step.Id)/$($p.Host)" $p.Host 'fail over (stop Recording Server)' 'FAILED'
          foreach ($q in $stopped) { & $Provider.RecService $q.Host 'Start' | Out-Null }   # the others of this wave record again
          $c.Err = "$($p.Host): Recording Server did not stop"; $c.Done = $true; break }
        Write-GmsaResult "$($c.Step.Id)/$($p.Host)" $p.Host 'fail over (stop Recording Server)' 'OK'; $stopped += $p } }
    $act = @($act | Where-Object { -not $_.Done })
    if (-not $act) { Send-GmsaWaveRoundNotices -Provider $Provider -Started $started; $round++; continue }
    & $Provider.Sleep 10
    # 2. each wave's cover took over
    foreach ($c in $act) { $d = $c.D; $names = @($c.Batch | ForEach-Object { $_.Host })
      if ($d.Cover -eq 'dedicated') {
        $took = @()
        foreach ($p in @($c.Batch)) { $pt = & $c.PartnerOf $p
          if ((& $Provider.ServiceState $pt 'Milestone XProtect Recording Server') -ne 'Running') {
            & $Provider.RecService $p.Host 'Start' | Out-Null
            if ($stopOnErr) { foreach ($q in $took) { & $Provider.RecService $q.Host 'Start' | Out-Null }; $c.Err = "$pt did not take over; $($p.Host) failed back"; $c.Done = $true; break }
            [void]$c.Left.Add("$($p.Host): $pt did not take over; failed back on its old account"); Write-GmsaFail $c.Left[-1] }
          else { Write-GmsaOk "$pt covering $($p.Host)"; $took += $p } }
        $c.Batch = $took
      } elseif ($d.Cover -eq 'pool') {
        $up = @(([string]$d.PoolMembers -split ';') | Where-Object { $_ -and (& $Provider.ServiceState $_ 'Milestone XProtect Failover Server') -eq 'Running' })
        if (-not $up) { foreach ($p in @($c.Batch)) { & $Provider.RecService $p.Host 'Start' | Out-Null }; $c.Err = "pool $($d.Pool) has no running member; $($names -join ', ') failed back"; $c.Done = $true }
        else { Write-GmsaOk "pool $($d.Pool) covering $($names -join ', ')" }
      } else { Write-GmsaWarn "$($names -join ', '): no failover -- not recording until converted" } }
    $act = @($act | Where-Object { -not $_.Done -and @($_.Batch).Count })
    if (-not $act) { Send-GmsaWaveRoundNotices -Provider $Provider -Started $started; $round++; continue }
    # 3. convert the idle primaries of every wave at the same time
    $all = @(foreach ($c in $act) { foreach ($p in @($c.Batch)) { [pscustomobject]@{ Host = $p.Host; Gmsa = $p.Gmsa; Group = [string]$p.Group; StepId = [string]$c.Step.Id } } })
    if ($act.Count -gt 1) { Write-GmsaInfo "converting $($all.Count) primaries of $($act.Count) waves together ($(@($act | ForEach-Object { $_.Step.Id }) -join ', ')): each failover group covers its own" }
    foreach ($cr in @(Convert-GmsaHosts -Provider $Provider -StepId ([string]$act[0].Step.Id) -Inventory $Inventory -Hosts $all)) {
      if ($cr.Error) { $c = @($act | Where-Object { @($_.Batch | ForEach-Object { $_.Host }) -contains $cr.Host }) | Select-Object -First 1
                       [void]$c.Failed.Add($cr.Host); [void]$c.Left.Add("$($cr.Host): $($cr.Error)") } }
    # 4. fail back (always, converted or not: leave every primary recording)
    foreach ($c in $act) { foreach ($p in @($c.Batch)) {
      Write-GmsaIntent "$($c.Step.Id)/$($p.Host)" $p.Host 'fail back (start Recording Server)'
      $ok = & $Provider.RecService $p.Host 'Start'
      Write-GmsaResult "$($c.Step.Id)/$($p.Host)" $p.Host 'fail back (start Recording Server)' $(if ($ok) { 'OK' } else { 'FAILED' })
      if ($ok) { Write-GmsaOk "$($p.Host): recording again" } else { Write-GmsaFail "$($p.Host): Recording Server did not start -- check it now"; [void]$c.NotRec.Add($p.Host); [void]$c.Left.Add("$($p.Host): Recording Server did not start after the conversion")
                                                                 if (Test-GmsaNotifyOn) { Send-GmsaNoticeFail -Label $c.Label -Computer $p.Host -Reason 'Recording Server did not start when failed back after the conversion'; $c.Notified += [string]$p.Host } } } }
    # 5. the failovers hand their recordings back (they do so at the same time; each wave's are waited for)
    foreach ($c in $act) { if ($c.Watch) { Wait-GmsaFailoverReturn -Provider $Provider -Members $c.Watch -Since $c.Since -FallbackSec $SettleSec -For (@($c.Batch | ForEach-Object { $_.Host }) -join ', ') } }
    # 6. a short failover/failback on the new account proves both sides work: every wave's batch at once
    if (-not $SkipPostTest) {
      $tw = @($act | Where-Object { $_.D.Cover -ne 'none' })
      $tb = @{}; foreach ($c in $tw) { $tb[$c.Step.Id] = @($c.Batch | Where-Object { $c.Failed -notcontains $_.Host }); $c.Since = Get-GmsaFailoverClocks -Provider $Provider -Members $c.Watch }
      foreach ($c in $tw) { foreach ($p in $tb[$c.Step.Id]) { & $Provider.RecService $p.Host 'Stop' | Out-Null } }
      if (@($tw | Where-Object { @($tb[$_.Step.Id]).Count })) { & $Provider.Sleep 20 }
      $tOk = @{}; foreach ($c in $tw) { foreach ($p in $tb[$c.Step.Id]) { $tOk[$p.Host] = [bool](& $Provider.RecService $p.Host 'Start') } }
      foreach ($c in $tw) { $mine = @($tb[$c.Step.Id])
        if (@($mine | Where-Object { $tOk[$_.Host] })) { Wait-GmsaFailoverReturn -Provider $Provider -Members $c.Watch -Since $c.Since -FallbackSec $SettleSec -For (@($mine | ForEach-Object { $_.Host }) -join ', ') }
        foreach ($p in $mine) {
          if ($tOk[$p.Host]) { Write-GmsaOk "$($p.Host): post-conversion failover test passed" }
          else { Write-GmsaFail "$($p.Host): post-conversion failover test failed"; [void]$c.Failed.Add($p.Host); [void]$c.NotRec.Add($p.Host); [void]$c.Left.Add("$($p.Host): post-conversion failover test failed (Recording Server did not start again)")
                 if ((Test-GmsaNotifyOn) -and @($c.Notified) -notcontains [string]$p.Host) { Send-GmsaNoticeFail -Label $c.Label -Computer $p.Host -Reason 'Recording Server did not start again after the post-conversion failover test'; $c.Notified += [string]$p.Host } } } } }
    # a primary that is not recording again stops its wave; any other failure only that primary
    foreach ($c in $act) { if ($c.NotRec.Count -or ($c.Failed.Count -and $stopOnErr)) { $c.Done = $true } }
    Send-GmsaWaveRoundNotices -Provider $Provider -Started $started
    $round++
  }
  $res = @{}
  foreach ($c in $Ctx) {
    if ($c.Err) { $res[$c.Step.Id] = @{ Status = 'FAILED'; Reason = "wave $($c.Step.Id): $($c.Err)$(if ($c.Left.Count) { "; $(@($c.Left) -join '; ')" })" }; continue }
    if ($c.Failed.Count -or $c.Left.Count) { $res[$c.Step.Id] = @{ Status = 'FAILED'; Reason = "wave $($c.Step.Id): $(@($c.Left) -join '; ')$(if ($c.NotRec.Count) { '' } else { ' (every primary left recording)' })" }; continue }
    $res[$c.Step.Id] = @{ Status = 'OK'; Reason = '' } }
  return $res
}

function Invoke-GmsaWaveStep {
  param([hashtable]$Provider, [object]$Step, [object]$Inventory, [int]$PoolReserve = -1, [int]$MaxWave = 0, [int]$SettleSec = 60, [switch]$SkipPostTest)
  $c = Initialize-GmsaWaveStep -Provider $Provider -Step $Step -Inventory $Inventory -PoolReserve $PoolReserve -MaxWave $MaxWave
  if ($c -is [string]) { return $c }
  $r = (Invoke-GmsaWaveBatches -Provider $Provider -Ctx @($c) -Inventory $Inventory -SettleSec $SettleSec -SkipPostTest:$SkipPostTest)[$Step.Id]
  if ($r.Status -ne 'OK') { throw $r.Reason }
  return 'OK'
}

# Phase 2 in parallel: every file-server grant is started (share right now, NTFS copy as a task on its file
# server), then all are watched together. Each is journaled and reported as it finishes; a summary line is
# printed about once a minute while any still runs. Returns @{ <step id> = @{ Status; Detail } }.
function Invoke-GmsaFsGrantBatch {
  param([hashtable]$Provider, [object[]]$Steps, [object]$Plan)
  $res = [ordered]@{}; $h = [ordered]@{}; $t0 = @{}
  $servers = @($Steps | ForEach-Object { [string]$_.Target } | Sort-Object -Unique)
  Write-GmsaInfo "file-server rights: $($Steps.Count) path(s) on $($servers.Count) file server(s). Share rights first; then the NTFS permission copies run at the same time, each on its own file server"
  foreach ($s in $Steps) {
    Write-GmsaIntent $s.Id $s.Target $s.Kind @{ plan = $Plan.PlanId }
    if (-not $s.Detail.NeedShare -and -not $s.Detail.NeedNtfs) { $res[$s.Id] = @{ Status = 'NO CHANGE'; Detail = 'NO CHANGE' }; continue }
    $t0[$s.Id] = Get-Date
    try { $h[$s.Id] = & $Provider.StartFsGrant $s.Detail }
    catch { $res[$s.Id] = @{ Status = 'FAILED'; Detail = $_.Exception.Message }; Write-GmsaFail "$($s.Id): $($_.Exception.Message)" }
  }
  $hb = New-GmsaHeartbeat 'file-server NTFS grants' 60
  while ($true) {
    $open = @($h.Keys | Where-Object { -not $res.Contains($_) })
    if (-not $open) { break }
    foreach ($id in $open) {
      $st = & $Provider.FsGrantState $h[$id]
      if ($st.State -eq 'running') { continue }
      $took = (Get-Date) - $t0[$id]; $tt = if ($took.TotalSeconds -ge 60) { " ({0}m {1}s)" -f [int][math]::Floor($took.TotalMinutes), $took.Seconds } else { '' }
      if ($st.State -eq 'done') { $res[$id] = @{ Status = 'OK'; Detail = $st.Text }; Write-GmsaOk "${id}: $($st.Text)$tt" }
      else { $res[$id] = @{ Status = 'FAILED'; Detail = $st.Text }; Write-GmsaFail "${id}: $($st.Text)" }
    }
    $left = @($h.Keys | Where-Object { -not $res.Contains($_) })
    if (-not $left) { break }
    if ((Get-Date) -ge $hb.Next) {
      $hb.Next = (Get-Date).AddSeconds($hb.Every); $e = (Get-Date) - $hb.Start
      Write-GmsaInfo ("  ... file-server NTFS grants: {0} of {1} finished; still running ({2}:{3:00}): {4}" -f ($h.Count - $left.Count), $h.Count, [int][math]::Floor($e.TotalMinutes), $e.Seconds, ($left -join ', '))
    }
    & $Provider.Sleep 15
  }
  return $res
}

# After prepare: does each recorder's own domain controller already know its gMSA? Pushes the gMSA and
# its group there when it does not (replicate-single-object), so apply in the change window starts at once.
function Invoke-GmsaReplicationCheck {
  param([hashtable]$Provider, [object]$Plan)
  Write-GmsaHeading 'Replication: does each recorder''s domain controller know its gMSA?'
  $ok = 0; $notYet = @()
  foreach ($d in @($Plan.Decisions | Where-Object { $_.Action -eq 'Convert' })) {
    $g = "$($Plan.Domain)\$($d.Gmsa)"
    $v = & $Provider.GmsaVisible $d.Host $g
    if ($v.Visible -eq $null) { Write-GmsaWarn "  $($d.Host): not checked ($($v.Detail))"; $notYet += $d.Host; continue }
    if (-not $v.Visible -and $v.Dc -and $Provider.ContainsKey('SyncToDc')) {
      try { $r = & $Provider.SyncToDc $g $v.Dc; Write-GmsaInfo "  $($d.Host): $r"; Write-GmsaResult 'replicate' $d.Host "replicate $g to $($v.Dc)" 'OK' @{ detail = [string]$r }; & $Provider.Sleep 5; $v = & $Provider.GmsaVisible $d.Host $g }
      catch { Write-GmsaWarn "  $($d.Host): could not replicate to $($v.Dc): $($_.Exception.Message)" }
    }
    if ($v.Visible) { Write-GmsaOk "  $($d.Host): $($v.Dc) knows $g"; $ok++ } else { Write-GmsaWarn "  $($d.Host): $($v.Dc) does not know $g (or its group membership) yet$(if ($v.Detail) { ': ' + $v.Detail })"; $notYet += $d.Host }
  }
  if ($notYet) { Write-GmsaFinding 'warn' 'replication' "$($notYet.Count) recorder(s) whose DC does not know the gMSA yet: $($notYet -join ', '). Run prepare (or this check) again later; apply also waits for it" }
  else { Write-GmsaFinding 'ok' 'replication' "every recorder's domain controller knows its gMSA ($ok)" }
}

# Before apply changes anything: the OU for new objects, and the operator group's AD rights.
# Interactive: the permissions step with its prompts (and the offer to set missing rights). Unattended:
# the OU from -OuDn or the saved choice, and a read-only check when an operator group was saved.
function Invoke-GmsaPermissionGate {
  param([hashtable]$Provider, [object]$Plan, [object]$Inventory, [string]$WorkDir, [string]$OuDn = '', [switch]$Interactive)
  $set = Read-GmsaSettings $WorkDir $Plan.ManagementServer
  if ($Interactive -and -not $OuDn -and $set.GmsaOu -and $set.OperatorGroup) {
    # Saved OU and operator group that already have every right: no questions (rather than asking both
    # again on every apply). Menu 11 changes them; a missing right falls through to the interactive step below.
    $r = $null
    try { $r = Invoke-GmsaPermissions -Provider $Provider -Plan $Plan -Inventory $Inventory -WorkDir $WorkDir } catch { Write-GmsaTrace "saved permissions choice not usable: $($_.Exception.Message)" }
    if ($r -and -not $r.Missing) { Write-GmsaInfo "using the saved OU and operator group $($r.Group) (menu 11 changes them)"; return }
  }
  if ($Interactive) {
    $r = Invoke-GmsaPermissions -Provider $Provider -Plan $Plan -Inventory $Inventory -WorkDir $WorkDir -Interactive -OuDn $OuDn
    if ($r.Missing -and -not (Confirm-GmsaAction 'Rights are still missing; apply will stop at the first step that needs one. Start apply anyway?')) { throw 'apply not started: Active Directory rights are missing (menu 11 sets them)' }
    return
  }
  $ou = if ($OuDn) { $OuDn } else { [string]$set.GmsaOu }
  if ($ou) { & $Provider.SetOu $(if ($ou -eq 'default') { '' } else { $ou }) }
  if ($ou -and $set.OperatorGroup) {
    try { [void](Invoke-GmsaPermissions -Provider $Provider -Plan $Plan -Inventory $Inventory -WorkDir $WorkDir -OuDn $ou) } catch { Write-GmsaWarn "permissions not checked: $($_.Exception.Message)" }
  } elseif (-not $ou) { Write-GmsaInfo 'no OU chosen for new groups and gMSAs: the domain default containers are used (choose one in menu 11, or -OuDn)' }
}

# The server-side work (conversion worker, NETWORK SERVICE change) runs as a scheduled task on each server,
# which needs the server admin account's password; with the logged-on user there is none. Ask for it before
# apply starts (the run would otherwise stop at phase 4 after hours of earlier phases).
function Request-GmsaHostPassword {
  param([hashtable]$Provider, [object]$Plan, [string]$WorkDir, [switch]$Interactive)
  if (-not $Provider.ContainsKey('HostPassword') -or (& $Provider.HostPassword)) { return }
  $state = Get-GmsaStepState (Read-GmsaJournal (Get-GmsaJournalPath $WorkDir $Plan.ManagementServer)) $Plan.PlanId
  $need = @($Plan.Steps | Where-Object { $_.Kind -in 'convert-failover', 'convert-wave', 'svc-netsvc' -and -not ($state.ContainsKey($_.Id) -and $state[$_.Id] -in 'OK', 'NO CHANGE') })
  if (-not $need) { return }
  if (-not $Interactive) { throw 'the conversion runs as a scheduled task on each server, which needs the server admin account with its password: run with -HostCredential' }
  Write-GmsaWarn "$($need.Count) step(s) run as a scheduled task on the Milestone servers, which needs the server admin account's password (the logged-on account has none to give)"
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $c = Read-GmsaCredential 'Server admin account (local administrator on the Milestone servers; used for the tasks, never stored)' $me
  if (-not $c) { throw 'no server admin account given' }
  $c = Confirm-GmsaDomainPassword $c 'server admin'
  & $Provider.SetHostCred $c
}

# Before apply changes anything: can the worker be started on every host it will still change? One short
# task per host; a refusal stops the run before any failover, reboot or AD change.
# Returns the hosts that failed (short name -> reason). With -StopOnError the first failure stops the run.
function Test-GmsaHostTasks {
  param([hashtable]$Provider, [object]$Plan, [string]$WorkDir, [switch]$StopOnError)
  $bad = @{}
  $script:GmsaTaskChecked = @{}   # short host -> when the worker check passed in this run (the conversion does not repeat it)
  if (-not $Provider.ContainsKey('HostTaskCheck')) { return $bad }
  $state = Get-GmsaStepState (Read-GmsaJournal (Get-GmsaJournalPath $WorkDir $Plan.ManagementServer)) $Plan.PlanId
  $hosts = @(foreach ($s in @($Plan.Steps | Where-Object { $_.Kind -in 'convert-failover', 'convert-wave', 'svc-netsvc' -and -not ($state.ContainsKey($_.Id) -and $state[$_.Id] -in 'OK', 'NO CHANGE') })) {
    if ($s.Kind -eq 'convert-wave') { @($s.Detail.Primaries) | ForEach-Object { [string]$_.Host } } else { [string]$s.Target } }) | Sort-Object -Unique
  if (-not $hosts) { return $bad }
  Write-GmsaHeading "Checking the worker can start on $(@($hosts).Count) host(s) before anything changes"
  # all hosts at once where the provider can (checking a large fleet one host after another is slow); a host the
  # batch could not reach or sign in to is checked on its own below (account fallback, password asked again)
  $many = @{}
  if ($Provider.ContainsKey('HostTaskCheckMany') -and @($hosts).Count -gt 1) {
    Write-GmsaInfo "  checking $(@($hosts).Count) host(s) in parallel (up to 20 at a time, up to 90 s each)..."
    $many = & $Provider.HostTaskCheckMany @($hosts) }
  foreach ($h in $hosts) {
    if ($many.ContainsKey($h)) { $m = $many[$h]
      if ($m.ContainsKey('Text')) { Write-GmsaOk "  ${h}: $($m.Text)"; $script:GmsaTaskChecked[(Get-GmsaShortName $h)] = Get-Date; continue }
      if (-not $m.Retry) {
        if ($StopOnError) { throw "$($m.Error). Nothing was changed: fix this host (or leave it out of the plan) and run apply again" }
        $bad[(Get-GmsaShortName $h)] = "precheck failed: $($m.Error)"; Write-GmsaFail "  ${h}: $($m.Error)"
        Write-GmsaWarn "  ${h}: left out of this run (nothing changed on it); the other hosts go ahead. The reason goes to the status report"; continue }
      Write-GmsaTrace "${h}: parallel check: $($m.Error) -- checked on its own" }
    try { $r = & $Provider.HostTaskCheck $h; Write-GmsaOk "  ${h}: $r"; $script:GmsaTaskChecked[(Get-GmsaShortName $h)] = Get-Date }
    catch {
      if ($StopOnError) { throw "$($_.Exception.Message). Nothing was changed: fix this host (or leave it out of the plan) and run apply again" }
      $bad[(Get-GmsaShortName $h)] = "precheck failed: $($_.Exception.Message)"
      Write-GmsaFail "  ${h}: $($_.Exception.Message)"
      Write-GmsaWarn "  ${h}: left out of this run (nothing changed on it); the other hosts go ahead. The reason goes to the status report"
    }
  }
  return $bad
}

function Invoke-GmsaApply {
  param([hashtable]$Provider, [object]$Plan, [object]$Inventory, [string]$WorkDir, [switch]$DryRun, [switch]$Yes,
        [int]$PoolReserve = -1, [int]$MaxWave = 0, [int]$SettleSec = 60, [switch]$SkipPostTest,
        [int]$MaxPhase = 0,   # prepare: run only phases 1..MaxPhase (no Milestone service restarts)
        [switch]$StopOnError, [hashtable]$Excluded = @{},   # Excluded: short host -> reason (failed the precheck)
        [int]$FailoverReserve = 0,   # failover recorders per pool kept out of the first parallel batch (converted in a second one)
        [switch]$ParallelPools)      # waves of different failover groups at the same time
  $script:GmsaCurrentPlan = $Plan    # the conversion's 'Log on as a service' check names the plan's logon step
  # A failed step stops only what depends on it; the other hosts go ahead (one host's error
  # does not hold every reachable host). -StopOnError restores stopping at the first failure.
  $script:GmsaStopOnError = [bool]$StopOnError; $script:GmsaExcludedHosts = $Excluded
  $outcome = @{}   # this run: step id -> @{ Status = FAILED|SKIPPED; Reason }
  $jpath = Get-GmsaJournalPath $WorkDir $Plan.ManagementServer
  $state = Get-GmsaStepState (Read-GmsaJournal $jpath) $Plan.PlanId
  Write-GmsaHeading ("{0} plan {1}{2}" -f $(if ($MaxPhase) { 'Prepare' } else { 'Apply' }), (Format-GmsaPlanLabel $Plan), $(if ($DryRun) { ' (dry run: nothing is changed)' } elseif ($MaxPhase) { " (phases 1-$MaxPhase only: no Milestone service restarts)" }))
  if ($Plan.ManagementServer -ne $Inventory.ManagementServer) { throw 'plan and inventory are for different Management Servers' }
  $connected = $false; $spnReady = $false
  $okSet = @{}; foreach ($k in $state.Keys) { if ($state[$k] -in 'OK','NO CHANGE') { $okSet[$k] = $true } }
  $phaseConfirmed = @{}
  $counts = @{ ok = 0; nochange = 0; skipped = 0; failed = 0; later = 0 }
  $total = @($Plan.Steps | Where-Object { -not $MaxPhase -or [int]$_.Phase -le $MaxPhase }).Count; $n0 = 0
  $batched = @{}; $reported = $false
  foreach ($s in @($Plan.Steps)) {
    if ($MaxPhase -and [int]$s.Phase -gt $MaxPhase) { $counts.later++; continue }
    $n0++
    if ($batched.ContainsKey($s.Id)) { continue }   # finished in the parallel file-server batch
    if (Test-GmsaStop $WorkDir) { Write-GmsaWarn 'STOP file present: stopping before the next step'; break }
    Wait-GmsaPause $Provider $WorkDir
    # "Log on as a service" is re-checked on every run (idempotent: a gMSA already in the group is NO CHANGE): a later
    # policy or group change takes the right away again, and fire and forget is meant to leave every host running
    if ($okSet.ContainsKey($s.Id) -and $s.Kind -notin 'ad-logonright', 'host-storage') { Write-GmsaOk "$($s.Id): done in an earlier run"; $counts.nochange++; continue }
    $waiting = @(@($s.After) | Where-Object { $_ -and -not $okSet.ContainsKey($_) })
    # pool members go one after another only for capacity, which each step checks again itself: a member
    # that failed or was skipped (left as it was) does not hold the next one
    $waiting = @($waiting | Where-Object { -not ($outcome.ContainsKey($_) -and (($s.Kind -eq 'convert-failover' -and $_ -like 'fo:*') -or ($s.Kind -eq 'convert-wave' -and $_ -like 'wave:*'))) })
    if ($waiting -and -not $DryRun) {
      $why = (@($waiting | ForEach-Object { if ($outcome.ContainsKey($_)) { "$_ ($($outcome[$_].Status.ToLower()): $($outcome[$_].Reason))" } else { $_ } }) -join '; ')
      Write-GmsaSkip "$($s.Id): waits for $why"; Write-GmsaResult $s.Id $s.Target $s.Kind 'SKIPPED' @{ plan = $Plan.PlanId; reason = "waits for $why" }
      $outcome[$s.Id] = @{ Status = 'SKIPPED'; Reason = "waits for $why" }
      $counts.skipped++; continue
    }
    $ex = if ($s.Kind -in 'convert-failover', 'svc-netsvc') { [string]$s.Target } else { '' }
    if ($ex -and $Excluded.ContainsKey((Get-GmsaShortName $ex)) -and -not $DryRun) {
      $why = $Excluded[(Get-GmsaShortName $ex)]
      Write-GmsaFail "$($s.Id): $why"; Write-GmsaResult $s.Id $s.Target $s.Kind 'FAILED' @{ plan = $Plan.PlanId; reason = $why }
      $outcome[$s.Id] = @{ Status = 'FAILED'; Reason = $why }; $counts.failed++; continue
    }
    if ($DryRun) {
      Write-GmsaPlan "$($s.Id): $($s.Kind) $($s.Target)"; Write-GmsaResult $s.Id $s.Target $s.Kind 'DRY RUN' @{ plan = $Plan.PlanId }; $okSet[$s.Id] = $true; continue
    }
    if (-not $phaseConfirmed.ContainsKey([int]$s.Phase) -and $s.Kind -ne 'verify') {
      $n = @($Plan.Steps | Where-Object { $_.Phase -eq $s.Phase -and -not $okSet.ContainsKey($_.Id) }).Count
      if ($s.Kind -eq 'ad-spn') {
        Write-GmsaInfo 'Kerberos SPNs: each converted host''s VideoOS service principal names move to its gMSA (removed from the old account, added to the gMSA).'
        Write-GmsaInfo 'This phase writes servicePrincipalName on the gMSAs and on the old service accounts, with the AD account (or -SpnCredential). The permissions step (menu 11) checks and sets that right.'
      }
      if (-not (Confirm-GmsaAction "Phase $($s.Phase), $($script:GmsaPhaseNames["$($s.Phase)"]): $n step(s)." -Yes:$Yes)) { Write-GmsaWarn "phase $($s.Phase) not confirmed: stopping"; break }
      $phaseConfirmed[[int]$s.Phase] = $true
    }
    if (-not $connected -and $s.Kind -in 'mgmt-vmsrole','convert-failover','convert-wave','svc-netsvc') { & $Provider.Connect $Inventory.ManagementFqdn; $connected = $true }
    # failover recorders: converted together, in one batch, or two with -FailoverReserve
    if ($s.Kind -eq 'convert-failover') {
      $todo = @($Plan.Steps | Where-Object { $_.Kind -eq 'convert-failover' -and -not $okSet.ContainsKey($_.Id) -and -not $batched.ContainsKey($_.Id) -and -not $Excluded.ContainsKey((Get-GmsaShortName ([string]$_.Target))) -and
                                             -not @(@($_.After) | Where-Object { $_ -and $_ -notlike 'fo:*' -and -not $okSet.ContainsKey($_) }) })
      $first = @(); $second = @(); $kept = @{}
      foreach ($t in $todo) { $pool = [string]$t.Detail.Pool
        if ($pool -and $FailoverReserve -gt 0) { if (-not $kept.ContainsKey($pool)) { $kept[$pool] = 0 }; if ($kept[$pool] -lt $FailoverReserve) { $kept[$pool]++; $second += $t; continue } }
        $first += $t }
      $foNo = 0; $foOf = @(@(,$first) + @(,$second) | Where-Object { @($_).Count }).Count
      foreach ($batch in @(,$first) + @(,$second)) {
        if (-not @($batch).Count) { continue }
        $foNo++
        $go = @()
        # each host's service state read once for the whole batch (otherwise every pool member re-reads every primary
        # of its pool -- with dozens of failovers and primaries that takes over half an hour before the batch starts)
        $memo = New-GmsaStateMemo $Provider; $pb = $memo.Provider; $stc = $memo.Cache
        $t0b = Get-Date
        foreach ($t in @($batch)) {
          try { Test-GmsaFailoverStepReady -Provider $pb -Step $t -Inventory $Inventory -Batch; $go += $t }
          catch { $counts.failed++; Write-GmsaResult $t.Id $t.Target $t.Kind 'FAILED' @{ plan = $Plan.PlanId; reason = $_.Exception.Message }; Write-GmsaFail "$($t.Id): $($_.Exception.Message)"
                  $outcome[$t.Id] = @{ Status = 'FAILED'; Reason = $_.Exception.Message }; $batched[$t.Id] = $true } }
        Write-GmsaTrace ("failover batch readiness: {0} service state(s) read in {1:N0} s" -f $stc.Count, ((Get-Date) - $t0b).TotalSeconds)
        if (-not $go) { continue }
        $pools = @($go | ForEach-Object { [string]$_.Detail.Pool } | Where-Object { $_ } | Sort-Object -Unique)
        Write-GmsaInfo ("[{0}/{1}] converting {2} failover recorder(s) together: {3} -- users signed in to them are signed out; a host may reboot once{4}" -f $n0, $total, @($go).Count, (@($go | ForEach-Object { $_.Target }) -join ', '),
                        $(if ($pools -and $FailoverReserve -le 0) { "; pool(s) $($pools -join ', ') have no standby for these minutes (the primaries keep recording; -FailoverReserve 1 keeps one per pool)" }))
        foreach ($t in $go) { Write-GmsaIntent $t.Id $t.Target $t.Kind @{ plan = $Plan.PlanId; batch = (@($go | ForEach-Object { $_.Id }) -join ';') } }
        $foLabel = "phase 4 failover recorders$(if ($foOf -gt 1) { " batch $foNo of $foOf" })"
        if (Test-GmsaNotifyOn) { Send-GmsaNoticeStart -Label $foLabel -Kind 'FailoverRecorders' -Hosts @($go | ForEach-Object { [string]$_.Target }) -What 'Failover Server' -Cover "NO STANDBY -- the primaries keep recording, but a primary that stops in these minutes has no failover$(if ($pools) { " (failover group(s) $($pools -join ', '))" })"
                                 Send-GmsaNotifyPending }
        $t0 = Get-Date
        $res = @(Convert-GmsaHosts -Provider $Provider -StepId 'fo' -Hosts @($go | ForEach-Object { [pscustomobject]@{ Host = [string]$_.Target; Gmsa = [string]$_.Detail.Gmsa; Group = [string]$_.Detail.Group } }) -Inventory $Inventory)
        $took = (Get-Date) - $t0; $tt = " ({0}m {1}s)" -f [int][math]::Floor($took.TotalMinutes), $took.Seconds
        if (Test-GmsaNotifyOn) {
          $fb = @(); $fn = @{}
          foreach ($t in $go) { $h = [string]$t.Target; $r0 = $res | Where-Object { (Get-GmsaShortName $_.Host) -eq (Get-GmsaShortName $h) } | Select-Object -First 1
            try { $fst = [string](& $Provider.ServiceState $h 'Milestone XProtect Failover Server') } catch { $fst = 'not read' }
            if ($fst -eq 'Running') { $fb += $h } else { $fn[$h] = "Failover Server is $fst$(if ($r0 -and $r0.Error) { " -- $($r0.Error)" })" } }
          Send-GmsaNoticeBack -Label $foLabel -Kind 'FailoverRecorders' -Back $fb -NotBack $fn -Since $t0 -What 'running their Failover Server again (standby back)'
          Send-GmsaNotifyPending }
        foreach ($t in $go) {
          $r0 = $res | Where-Object { (Get-GmsaShortName $_.Host) -eq (Get-GmsaShortName ([string]$t.Target)) } | Select-Object -First 1
          if (-not $r0 -or $r0.Result -eq 'FAILED') { $why = if ($r0) { [string]$r0.Error } else { 'no result' }
            $counts.failed++; Write-GmsaResult $t.Id $t.Target $t.Kind 'FAILED' @{ plan = $Plan.PlanId; reason = $why }; Write-GmsaFail "$($t.Id): $why"; $outcome[$t.Id] = @{ Status = 'FAILED'; Reason = $why } }
          else { $st0 = if ($r0.Result -eq 'NO CHANGE') { 'NO CHANGE' } else { 'OK' }
            Write-GmsaResult $t.Id $t.Target $t.Kind $st0 @{ plan = $Plan.PlanId; detail = "converted with $(@($go).Count - 1) other failover recorder(s)" }
            Write-GmsaOk "$($t.Id): $(if ($st0 -eq 'OK') { "on $($t.Detail.Gmsa)" } else { 'already in place' })$tt"; $okSet[$t.Id] = $true; if ($st0 -eq 'OK') { $counts.ok++ } else { $counts.nochange++ } }
          $batched[$t.Id] = $true }
        if ($StopOnError -and @($go | Where-Object { $outcome.ContainsKey($_.Id) })) { break }
      }
      if ($StopOnError -and @($todo | Where-Object { $outcome.ContainsKey($_.Id) -and $outcome[$_.Id].Status -eq 'FAILED' })) { Write-GmsaWarn 'stopping: a failover recorder failed to convert (the others in its batch finished). Fix the cause and run apply again; finished steps are skipped.'; break }
      if (-not $batched.ContainsKey($s.Id) -and -not $okSet.ContainsKey($s.Id)) { } else { continue }
    }
    # waves of different failover groups at the same time (-ParallelPools): the waves ready now, one
    # per group (a pool, or one wave of dedicated pairs), none sharing a host. Each group covers only its own
    # primaries; within a group the waves still go one after another (their order in the plan).
    if ($s.Kind -eq 'convert-wave' -and $ParallelPools -and $s.Detail.Cover -in 'pool', 'dedicated') {
      $prop = { param($o, $n) if ($o -is [Collections.IDictionary]) { if ($o.Contains($n)) { [string]$o[$n] } else { '' } } elseif ($o -and $o.PSObject.Properties.Name -contains $n) { [string]$o.$n } else { '' } }
      $hostsOf = { param($w) @(@($w.Detail.Primaries | ForEach-Object { & $prop $_ 'Host' }) + @((& $prop $w.Detail 'PoolMembers') -split ';') + @($w.Detail.Primaries | ForEach-Object { & $prop $_ 'Partner' }) + @(& $prop $w.Detail 'Partner') | Where-Object { $_ } | ForEach-Object { Get-GmsaShortName $_ }) }
      $grp = @($s); $keys = @("$($s.Detail.Cover):$(if ($s.Detail.Cover -eq 'pool') { $s.Detail.Pool } else { $s.Id })"); $used = @(& $hostsOf $s)
      foreach ($t in @($Plan.Steps | Where-Object { $_.Kind -eq 'convert-wave' -and $_.Id -ne $s.Id -and $_.Detail.Cover -in 'pool', 'dedicated' -and -not $okSet.ContainsKey($_.Id) -and -not $batched.ContainsKey($_.Id) -and -not $outcome.ContainsKey($_.Id) })) {
        $k = "$($t.Detail.Cover):$(if ($t.Detail.Cover -eq 'pool') { $t.Detail.Pool } else { $t.Id })"
        if ($keys -contains $k) { continue }
        $wt = @(@($t.After) | Where-Object { $_ -and -not $okSet.ContainsKey($_) -and -not ($outcome.ContainsKey($_) -and $_ -like 'wave:*') })
        if ($wt) { continue }
        $th = @(& $hostsOf $t); if (@($th | Where-Object { $used -contains $_ })) { continue }
        $grp += $t; $keys += $k; $used += $th }
      if ($grp.Count -gt 1) {
        Write-GmsaInfo ("[{0}/{1}] {2} waves of different failover groups together: {3} -- fail over, convert, fail back, settle, test; each group covers its own primaries" -f $n0, $total, $grp.Count, (@($grp | ForEach-Object { "$($_.Id) ($(if ($_.Detail.Cover -eq 'pool') { "pool $($_.Detail.Pool)" } else { 'dedicated pairs' }): $(@($_.Detail.Primaries | ForEach-Object { $_.Host }) -join ', '))" }) -join '; '))
        $t0 = Get-Date; $ctxs = @()
        foreach ($t in $grp) {
          Write-GmsaIntent $t.Id $t.Target $t.Kind @{ plan = $Plan.PlanId; together = (@($grp | ForEach-Object { $_.Id }) -join ';') }
          try { $c = Initialize-GmsaWaveStep -Provider $Provider -Step $t -Inventory $Inventory -PoolReserve $PoolReserve -MaxWave $MaxWave
                if ($c -is [string]) { Write-GmsaResult $t.Id $t.Target $t.Kind 'NO CHANGE' @{ plan = $Plan.PlanId; detail = 'NO CHANGE' }; Write-GmsaOk "$($t.Id): already in place"; $counts.nochange++; $okSet[$t.Id] = $true; $batched[$t.Id] = $true }
                else { $ctxs += $c } }
          catch { $counts.failed++; Write-GmsaResult $t.Id $t.Target $t.Kind 'FAILED' @{ plan = $Plan.PlanId; reason = $_.Exception.Message }; Write-GmsaFail "$($t.Id): $($_.Exception.Message)"
                  $outcome[$t.Id] = @{ Status = 'FAILED'; Reason = $_.Exception.Message }; $batched[$t.Id] = $true } }
        if ($ctxs) {
          $res = Invoke-GmsaWaveBatches -Provider $Provider -Ctx $ctxs -Inventory $Inventory -SettleSec $SettleSec -SkipPostTest:$SkipPostTest
          $took = (Get-Date) - $t0; $tt = " ({0}m {1}s)" -f [int][math]::Floor($took.TotalMinutes), $took.Seconds
          foreach ($c in $ctxs) { $t = $c.Step; $r0 = $res[$t.Id]; $batched[$t.Id] = $true
            if ($r0.Status -eq 'OK') { Write-GmsaResult $t.Id $t.Target $t.Kind 'OK' @{ plan = $Plan.PlanId; detail = "OK; with $(@($ctxs).Count - 1) other wave(s)" }; Write-GmsaOk "$($t.Id): OK$tt"; $counts.ok++; $okSet[$t.Id] = $true }
            else { $counts.failed++; Write-GmsaResult $t.Id $t.Target $t.Kind 'FAILED' @{ plan = $Plan.PlanId; reason = $r0.Reason }; Write-GmsaFail "$($t.Id): $($r0.Reason)"; $outcome[$t.Id] = @{ Status = 'FAILED'; Reason = $r0.Reason } } } }
        if ($StopOnError -and @($grp | Where-Object { $outcome.ContainsKey($_.Id) })) { Write-GmsaWarn 'stopping: a wave failed. Fix the cause and run apply again; finished steps are skipped.'; break }
        continue
      }
    }
    # phase 2: all file-server grants at once (their NTFS copies run in parallel on the file servers)
    if ($s.Kind -eq 'fs-grant' -and $Provider.ContainsKey('StartFsGrant')) {
      $todo = @($Plan.Steps | Where-Object { $_.Kind -eq 'fs-grant' -and -not $okSet.ContainsKey($_.Id) -and -not @(@($_.After) | Where-Object { $_ -and -not $okSet.ContainsKey($_) }) })
      $br = Invoke-GmsaFsGrantBatch -Provider $Provider -Steps $todo -Plan $Plan
      $bad = $false
      foreach ($id in $br.Keys) {
        $st = $todo | Where-Object { $_.Id -eq $id } | Select-Object -First 1; $r0 = $br[$id]
        if ($r0.Status -eq 'FAILED') { $counts.failed++; Write-GmsaResult $id $st.Target $st.Kind 'FAILED' @{ plan = $Plan.PlanId; reason = $r0.Detail }; $bad = $true; $outcome[$id] = @{ Status = 'FAILED'; Reason = [string]$r0.Detail } }
        else { Write-GmsaResult $id $st.Target $st.Kind $r0.Status @{ plan = $Plan.PlanId; detail = [string]$r0.Detail }; $okSet[$id] = $true; if ($r0.Status -eq 'OK') { $counts.ok++ } else { $counts.nochange++ } }
        $batched[$id] = $true
      }
      if ($bad -and $StopOnError) { Write-GmsaWarn 'stopping: a file-server grant failed (the others finished). Fix the cause and run apply again; finished steps are skipped.'; break }
      if ($bad) { Write-GmsaWarn 'a file-server grant failed (the others finished): the recorders that need it are skipped, the rest go ahead' }
      continue
    }
    if (-not $spnReady -and $s.Kind -in 'ad-spn', 'ad-spn-http') {
      try { & $Provider.SpnConnect | Out-Null; $spnReady = $true }
      catch { $counts.failed++; Write-GmsaResult $s.Id $s.Target $s.Kind 'FAILED' @{ plan = $Plan.PlanId; reason = $_.Exception.Message }; Write-GmsaFail "$($s.Id): $($_.Exception.Message)"
              Write-GmsaWarn 'stopping before the SPN phase. The converted hosts keep running. Their services use NTLM where no SPN exists; an SPN still on an old account makes Kerberos fail for that name until this phase runs (see audit). Run apply again when the SPN account is available; finished steps are skipped.'; break }
    }
    Write-GmsaIntent $s.Id $s.Target $s.Kind @{ plan = $Plan.PlanId }
    Write-GmsaInfo ("[{0}/{1}] {2}: starting{3}" -f $n0, $total, $s.Id, $(switch ($s.Kind) {
        'fs-grant'         { if ($s.Detail.NeedNtfs) { " -- Windows copies the new NTFS permission onto every file and folder below $($s.Detail.Path); a large archive takes a while" } else { '' } }
        'convert-failover' { ' -- users signed in to the host are signed out; the host may reboot once' }
        'convert-wave'     { ' -- fail over, convert (users signed in to the host are signed out), fail back, settle, test' }
        'svc-netsvc'       { ' -- the services restart; the Mobile Server is unavailable for about a minute (no Management Server restart or app-pool recycle)' }
        'svc-startup'      { ' -- no restart: takes effect at the next boot or failure' }
        default            { '' } }))
    $mobLabel = ''
    if ((Test-GmsaNotifyOn) -and $s.Kind -eq 'svc-netsvc' -and @($s.Detail.Services) -contains 'Milestone XProtect Mobile Server') {
      $mobLabel = "phase 6 Mobile Server $(Get-GmsaShortName ([string]$s.Target))"
      Send-GmsaNoticeStart -Label $mobLabel -Kind 'MobileServer' -Hosts @([string]$s.Target) -What 'Mobile Server' -Cover 'NO FAILOVER -- the Mobile Server (mobile and web clients) is unavailable until it starts again'
      Send-GmsaNotifyPending }
    $t0 = Get-Date
    try {
      $r = switch ($s.Kind) {
        'ad-gmsa'          { & $Provider.NewGmsa $s.Detail.Gmsa $s.Detail.Group $s.Detail.Computer $Inventory.DnsDomain }
        'fs-grant'         { if (-not $s.Detail.NeedShare -and -not $s.Detail.NeedNtfs) { 'NO CHANGE' } else { & $Provider.GrantFileServer $s.Detail } }
        'host-storage'     { $l = @(& $Provider.GrantLocalStorage $s.Target $s.Detail.Gmsa @($s.Detail.Paths)); foreach ($x in $l) { Write-GmsaInfo "  $x" }
                             if ($s.Detail.Converted -and $Provider.ContainsKey('RegistrationFacts')) {
                               $ub = @(Get-GmsaUnavailableBanks (& $Provider.RegistrationFacts $s.Target))
                               if ($ub) {
                                 Write-GmsaWarn "  $($s.Target): storage not loaded at its last start ($(@($ub | ForEach-Object { $_.Path }) -join ', ')): restarting its Recording Server"
                                 $l += @(& $Provider.RestartServices $s.Target @('Milestone XProtect Recording Server')); & $Provider.Sleep 20
                                 $ub = @(Get-GmsaUnavailableBanks (& $Provider.RegistrationFacts $s.Target))
                                 if ($ub) { throw "$($s.Target): storage still not loaded after the grant and a restart: $(@($ub | ForEach-Object { $_.Path }) -join ', ')" }
                                 $l += 'storage loaded after the restart' } }
                             if (@($l | Where-Object { $_ -match 'granted|restart' })) { $l -join '; ' } else { 'NO CHANGE' } }
        'ad-logonright'    { $l = @(& $Provider.JoinLogonGroups $s.Detail)
                             foreach ($x in $l) { Write-GmsaInfo "  $x" }
                             if ($s.Detail.Converted) {
                               # already on its gMSA: the policy covers it from the next logon once the host's DC has the membership;
                               # a local grant starts the services now (failover services can stop after a policy refresh)
                               $sid = [string](& $Provider.GmsaSid $s.Detail.Gmsa); $l += "local grant: $(& $Provider.GrantServiceLogon $s.Target $sid)"
                               $before = Get-GmsaServicesBefore $s.Target $Inventory
                               $acc = @(& $Provider.MilestoneAccounts $s.Target)
                               $isFo = [bool]@($acc | Where-Object { $_.DisplayName -eq 'Milestone XProtect Failover Server' })
                               # a primary's Recording Server is recorded "stopped before" because gmsactl had failed it over by then:
                               # it is always started (as the worker does); other services only if they ran before gmsactl
                               $start = @($acc | Where-Object { $sv = $_; $sv.State -ne 'Running' -and (Test-GmsaAccountIs ([string]$sv.StartName) $s.Detail.Gmsa) -and
                                          (-not ($sv.PSObject.Properties.Name -contains 'StartMode') -or [string]$sv.StartMode -eq 'Auto') -and
                                          ((-not $isFo -and $sv.DisplayName -eq 'Milestone XProtect Recording Server') -or
                                           -not ($before -and @($before | Where-Object { $_.DisplayName -eq $sv.DisplayName -and $_.State -ne 'Running' }))) } | ForEach-Object { [string]$_.DisplayName })
                               if ($start) { $o = @(& $Provider.StartServices $s.Target $start); foreach ($x in $o) { Write-GmsaInfo "  $x" }; $l += $o
                                             & $Provider.Sleep 30
                                             $still = @(@(& $Provider.MilestoneAccounts $s.Target) | Where-Object { $start -contains $_.DisplayName -and $_.State -ne 'Running' } | ForEach-Object { $_.DisplayName })
                                             # the right is in place: a service that still does not start fails for another reason (for
                                             # example a Data Collector broken before gmsactl) -- reported, not this step's failure
                                             if ($still) { $m = "still stopped with the right in place -- not a logon problem: $(Get-GmsaFailureCauseText $Provider $s.Target @($still))"; Write-GmsaWarn "  $($s.Target): $m"; $l += $m } }
                             }
                             if (-not @($l | Where-Object { $_ -match 'added to|granted$|started' })) { 'NO CHANGE' } else { @($l) -join '; ' } }
        'ad-groupjoin'     { $l = @(& $Provider.JoinGroups $s.Detail)
                             foreach ($x in $l) { if ($x -match '^(WARNING|NOTE|skipped)') { Write-GmsaWarn "  $x" } else { Write-GmsaInfo "  $x" } }
                             if (-not @($l | Where-Object { $_ -match 'added to|already in' })) {
                               if (@($s.Detail.GroupOnly).Count) { throw "$($s.Detail.Gmsa): joined no group, and $(@($s.Detail.GroupOnly) -join ', ') grant(s) access only through these groups: $(@($l) -join ' | ')" }
                               Write-GmsaWarn "  NOTE: $($s.Detail.From) is in none of these groups; its access comes from entries of its own, matched by the per-share step" }
                             # a host already on its gMSA keeps its services' old token: the new group counts only after they
                             # restart (a later apply can join a converted recorder's gMSA to its archive group, and nothing
                             # restarts it). Not restarted here: recording; the kerberos command offers it.
                             if (@($l | Where-Object { $_ -match 'added to' }) -and $Provider.ContainsKey('MilestoneAccounts')) {
                               try { $on = @(@(& $Provider.MilestoneAccounts $s.Detail.Recorder) | Where-Object { (Test-GmsaAccountIs ([string]$_.StartName) $s.Detail.Gmsa) -and $_.State -eq 'Running' })
                                     if ($on) { Write-GmsaWarn "  $($s.Detail.Recorder) already runs as $($s.Detail.Gmsa): $(@($on | ForEach-Object { $_.DisplayName -replace '^Milestone XProtect ', '' }) -join ', ') get the new group only when restarted (menu 16, kerberos, offers it)" } } catch {} }
                             if (-not @($l | Where-Object { $_ -match 'added to' })) { 'NO CHANGE' } else { @($l) -join '; ' } }
        'mgmt-vmsrole'     { Wait-GmsaVisible -Provider $Provider -Computer $Inventory.ManagementFqdn -Gmsa $s.Detail.Gmsa -NameOnly
                             $l = @(& $Provider.GrantFailoverRole $s.Detail.Gmsa)
                             foreach ($x in $l) { if ($x -match '^(WARNING|NOTE)') { Write-GmsaWarn "  $x" } else { Write-GmsaInfo "  $x" } }
                             if (-not @($l | Where-Object { $_ -match 'added to role|already in role' })) { throw "$($s.Detail.Gmsa): not added to role 'Failover Server service': $(@($l) -join ' | ')" }
                             @($l) -join '; ' }
        'convert-failover' { Invoke-GmsaFailoverStep -Provider $Provider -Step $s -Inventory $Inventory }
        'convert-wave'     { Invoke-GmsaWaveStep -Provider $Provider -Step $s -Inventory $Inventory -PoolReserve $PoolReserve -MaxWave $MaxWave -SettleSec $SettleSec -SkipPostTest:$SkipPostTest }
        'ad-spn'           { & $Provider.SetSpn $s.Detail }
        'ad-spn-http'      { & $Provider.SetSpnOn ([pscustomobject]@{ Account = [string]$s.Detail.Account; Spns = @($s.Detail.Spns) }) }
        'svc-netsvc'       { $l = @(& $Provider.NetSvc $s.Detail $Inventory.ManagementServer $Plan.Domain)
                             $bad = @($l | Where-Object { $_ -match 'RESULT' -and $_ -notmatch '(?i)NetworkService/Running|NETWORK SERVICE/Running' })
                             if (-not @($l | Where-Object { $_ -match 'DONE' }) -or $bad -or @($l | Where-Object { $_ -match 'FAILED' })) { throw "$($s.Target): $(@($l) -join ' | ')" }
                             $notes = @($l | Where-Object { $_ -match "role|Mobile Server (restarted|channels)|recycled|^NOTE|^WARNING" })
                             foreach ($n in $notes) { if ($n -match '^(NOTE|WARNING)') { Write-GmsaWarn "  $n" } else { Write-GmsaInfo "  $n" } }
                             "$(@($s.Detail.Services) -join ', ') now NETWORK SERVICE$(if ($notes) { '; ' + ($notes -join '; ') })" }
        'svc-startup'      { $rows = @(& $Provider.Startup $s.Target 'set' @($s.Detail.Services) @())
                             Save-GmsaStartupBefore $WorkDir $s.Target $rows
                             foreach ($r in $rows) { Write-GmsaInfo "  $($r.DisplayName): $($r.Result)$(if ($r.Before -and $r.Result -eq 'OK') { " (was $($r.Before.StartMode)$(if ($r.Before.Delayed) { ' (Delayed Start)' }), recovery '$($r.Before.Actions)')" })$(if ($r.Detail) { " -- $($r.Detail)" })" }
                             $nc = Get-GmsaNoCachedLogonText $rows; if ($nc) { Write-GmsaWarn "  $nc" }
                             $bad = @($rows | Where-Object { $_.Result -in 'FAILED', 'MISSING' })
                             if ($bad) { throw "$($s.Target): $(@($bad | ForEach-Object { "$($_.DisplayName): $($_.Result) $($_.Detail)" }) -join '; ')" }
                             $ok = @($rows | Where-Object { $_.Result -eq 'OK' })
                             if (-not $ok) { 'NO CHANGE' } else { "$($ok.Count) service(s): restart after 1, 2 and 5 minutes, then every 5; automatic start" } }
        'verify'           { if (Test-GmsaNotifyOn) { $script:GmsaFindingSink = New-Object System.Collections.ArrayList }
                             try { $v = Invoke-GmsaVerify -Provider $Provider -Plan $Plan -Inventory $Inventory -WorkDir $WorkDir }
                             finally { if ($null -ne $script:GmsaFindingSink) { $fx = @($script:GmsaFindingSink); $script:GmsaFindingSink = $null; Send-GmsaNoticeVerify -Plan $Plan -Inventory $Inventory -Findings $fx } }
                             $reported = $true; if ($v.Failed) { throw "$($v.Failed) check(s) failed" }; 'verified' }
      }
      $status = if ([string]$r -eq 'NO CHANGE') { 'NO CHANGE' } else { 'OK' }
      Write-GmsaResult $s.Id $s.Target $s.Kind $status @{ plan = $Plan.PlanId; detail = [string]$r }
      $took = (Get-Date) - $t0; $tt = if ($took.TotalSeconds -ge 60) { " ({0}m {1}s)" -f [int][math]::Floor($took.TotalMinutes), $took.Seconds } else { '' }
      if ($status -eq 'OK') { Write-GmsaOk "$($s.Id): $r$tt"; $counts.ok++ } else { Write-GmsaOk "$($s.Id): already in place$tt"; $counts.nochange++ }
      $okSet[$s.Id] = $true
      if ($mobLabel) { Send-GmsaNoticeBack -Label $mobLabel -Kind 'MobileServer' -Back @([string]$s.Target) -Since $t0 -What 'with the Mobile Server running again'; Send-GmsaNotifyPending }
    } catch {
      $counts.failed++
      Write-GmsaResult $s.Id $s.Target $s.Kind 'FAILED' @{ plan = $Plan.PlanId; reason = $_.Exception.Message }
      Write-GmsaFail "$($s.Id): $($_.Exception.Message)"
      $outcome[$s.Id] = @{ Status = 'FAILED'; Reason = $_.Exception.Message }
      if ($mobLabel) { Send-GmsaNoticeFail -Label $mobLabel -Computer ([string]$s.Target) -Reason $_.Exception.Message }
      if ($StopOnError) { Write-GmsaWarn 'stopping: nothing after a failed step runs. Fix the cause and run apply again; finished steps are skipped.'; break }
      Write-GmsaWarn "$($s.Id) failed: going on with the steps that do not need it (the reason goes to the status report)"
    }
  }
  $script:GmsaLastOutcome = $outcome   # the final email names the failed steps
  $fails = @($outcome.Keys | Where-Object { $outcome[$_].Status -eq 'FAILED' } | Sort-Object)
  if ($fails) {
    Write-GmsaHeading 'Failed in this run (fix and run apply again; finished steps are skipped)'
    foreach ($id in $fails) { Write-GmsaFail "  ${id}: $($outcome[$id].Reason)" }
    $sk = @($outcome.Keys | Where-Object { $outcome[$_].Status -eq 'SKIPPED' }).Count
    if ($sk) { Write-GmsaInfo "  $sk step(s) skipped because they need a failed step" }
  }
  # the status reports: verify wrote them when it ran; otherwise from what this run did, with the services read now
  if (-not $DryRun -and -not $reported) { Update-GmsaStatusReport -Provider $Provider -Plan $Plan -Inventory $Inventory -WorkDir $WorkDir }
  Write-GmsaInfo ("{4}: {0} changed, {1} already done, {2} waiting, {3} failed{5}" -f $counts.ok, $counts.nochange, $counts.skipped, $counts.failed, $(if ($MaxPhase) { 'prepare' } else { 'apply' }), $(if ($counts.later) { "; $($counts.later) left for apply (they touch the Milestone servers)" }))
  return [pscustomobject]$counts
}

# ===================================================================================================
# verify
# ===================================================================================================
# Cached logons off (CachedLogonsCount 0, as some hardening baselines set it on servers): observed in testing, a
# service on a gMSA then cannot log on, at boot or by hand, until a domain controller answers; with cached logons on
# it started from the cached logon a minute after boot. '' = not read (nothing said).
function Get-GmsaNoCachedLogonText { param([object[]]$Rows)
  $v = @(@($Rows) | Where-Object { $_ -and $_.Before -and $_.Before.PSObject.Properties.Name -contains 'CachedLogons' } | ForEach-Object { [string]$_.Before.CachedLogons } | Select-Object -First 1)
  if (-not $v -or $v[0] -ne '0') { return '' }
  return 'cached logons are off on this host (Winlogon CachedLogonsCount = 0): its gMSA services cannot start while no domain controller answers -- not at boot, not by hand, not by the recovery restarts. With 1 or more they start from the cached logon (Windows default 10; the DISA STIGs allow up to 4 on Windows Server member servers and up to 10 on Windows 10/11, so 1 to 4 meets both). gmsactl does not change it: it is a hardening policy setting.'
}
function Invoke-GmsaVerify {
  param([hashtable]$Provider, [object]$Plan, [object]$Inventory, [string]$WorkDir = '')   # WorkDir: also update the status reports
  Write-GmsaHeading "Verify: $($Plan.ManagementServer)"
  $failed = 0; $passed = 0
  # the Milestone roles: read afresh once for this verify, then kept (not read again for each failover gMSA)
  if ($Provider.ContainsKey('RoleCacheReset')) { & $Provider.RoleCacheReset }
  $seen = @{}; $fsChecks = @{}   # for the status reports: services read per host ($null = no answer), file-server results per step
  # every host's services, logon right and recorder log read at once first
  $vh = @(@($Plan.Decisions | Where-Object { $_.Action -in 'Convert','Done' } | ForEach-Object { [string]$_.Host }) + @($Plan.Steps | Where-Object { $_.Kind -eq 'svc-netsvc' } | ForEach-Object { [string]$_.Target }) | Sort-Object -Unique)
  if ($Provider.ContainsKey('Prefetch') -and $vh.Count -gt 1) { Write-GmsaInfo "reading $($vh.Count) host(s) in parallel (up to 20 at a time)..."; & $Provider.Prefetch @('MilestoneAccounts', 'LogonRight', 'Registration') $vh @{} }
  foreach ($d in @($Plan.Decisions | Where-Object { $_.Action -in 'Convert','Done' })) {
    $g = "$($Plan.Domain)\$($d.Gmsa)"
    try { $acc = @(& $Provider.MilestoneAccounts $d.Host); $seen[(Get-GmsaShortName $d.Host)] = $acc } catch { $acc = @(); $seen[(Get-GmsaShortName $d.Host)] = $null }
    $stoppedOn = @($acc | Where-Object { $_.State -ne 'Running' -and ([string]$_.StartName -split '\\')[-1] -ieq ($g -split '\\')[-1] -and [string]$_.DisplayName -notmatch 'Recording Server' } | ForEach-Object { [string]$_.DisplayName })
    $t = Test-GmsaOnAccount $acc $g $stoppedOn
    # not running before gmsactl first changed this host (a Data Collector that was already stopped is not a
    # failure of the conversion): reported as found, not as NOT RUNNING
    $b0 = Get-GmsaServicesBefore $d.Host $Inventory   # one array (return ,@()): unrolled below, not piped as one item
    $was = @(@($b0) | Where-Object { $_ -and $_.State -ne 'Running' } | ForEach-Object { [string]$_.DisplayName })
    $asFound = @($stoppedOn | Where-Object { $was -contains $_ }); $stoppedOn = @($stoppedOn | Where-Object { $was -notcontains $_ })
    if ($t.Ok -and $asFound) { Write-GmsaFinding 'info' $d.Host "$(@($asFound | ForEach-Object { $_ -replace '^Milestone XProtect ', '' }) -join ', ') on $g but not running -- as before the conversion (left as found; not a conversion failure)" }
    # one finding for the account, one per service that is not running (a single "every Milestone service on
    # <gMSA>; not running: ..." line reads as if every service ran)
    if ($t.Ok -and $stoppedOn) {
      Write-GmsaFinding 'ok' $d.Host "every Milestone service set to run as $g ($(@($acc).Count - $stoppedOn.Count) running, $($stoppedOn.Count) not)"; $passed++
      foreach ($sv in $stoppedOn) { Write-GmsaFinding 'warn' $d.Host "$($sv -replace '^Milestone XProtect ', '') NOT RUNNING (a service problem, not the account): $(((Get-GmsaFailureCauseText $Provider $d.Host @($sv)) -replace '^[^:]+:\s*', ''))" } }
    elseif ($t.Ok -and $asFound) { Write-GmsaFinding 'ok' $d.Host "every Milestone service set to run as $g; all running except those stopped before the conversion"; $passed++ }
    elseif ($t.Ok) { Write-GmsaFinding 'ok' $d.Host "every Milestone service running as $g"; $passed++ }
    else { Write-GmsaFinding 'fail' $d.Host "not on ${g}: $(if ($t.Bad) { $t.Bad -join '; ' } else { 'unreachable' })"; $failed++ }
  }
  foreach ($st in @($Plan.Steps | Where-Object { $_.Kind -eq 'svc-netsvc' })) {
    try { $acc = @(& $Provider.MilestoneAccounts $st.Target); $seen[(Get-GmsaShortName $st.Target)] = $acc } catch { $acc = @(); $seen[(Get-GmsaShortName $st.Target)] = $null }
    $bad = @(foreach ($n in @($st.Detail.Services)) { $a = $acc | Where-Object { $_.DisplayName -eq $n } | Select-Object -First 1
      if (-not $a -or ([string]$a.StartName -notmatch '(?i)network ?service') -or $a.State -ne 'Running') { "$n=$(if ($a) { "$($a.StartName)/$($a.State)" } else { 'not read' })" } })
    if (-not $bad) { Write-GmsaFinding 'ok' $st.Target "$(@($st.Detail.Services) -join ', ') running as NETWORK SERVICE"; $passed++ }
    else { Write-GmsaFinding 'fail' $st.Target "not on NETWORK SERVICE: $($bad -join '; ')"; $failed++ }
    if (@($st.Detail.Services) -contains 'Milestone XProtect Mobile Server' -and $Provider.ContainsKey('MobileRole')) {
      # the Mobile Server's own sign-in: a VMS user through the narrow role, never needing Administrators
      try { & $Provider.Connect $(if ($Inventory.ManagementFqdn) { [string]$Inventory.ManagementFqdn } else { [string]$Inventory.ManagementServer }); $mr = & $Provider.MobileRole $st.Target $Inventory.ManagementServer $Plan.Domain } catch { $mr = $null; $why = $_.Exception.Message }
      if (-not $mr) { Write-GmsaFinding 'warn' $st.Target "Mobile Server sign-in identity: roles not read ($why)" }
      elseif ($mr.InMobileRole) {
        Write-GmsaFinding 'ok' $st.Target "Mobile Server signs in as $($mr.Identity), in role 'Mobile Server service' (Management Server Connect, Read, Edit)"; $passed++
        if (@($mr.Admin).Count) { Write-GmsaFinding 'warn' $st.Target "$($mr.Identity) is also in $(@($mr.Admin) -join ', '): the Mobile Server does not need it; remove it there if nothing else on that host signs in as $($mr.Identity)" }
      } else { Write-GmsaFinding 'fail' $st.Target "$($mr.Identity) is not in role 'Mobile Server service'$(if (@($mr.Roles).Count) { " (in: $(@($mr.Roles) -join ', '))" }): run apply for this step"; $failed++ }
    }
  }
  # Start settings (svc-startup): each automatic service still starts without delay and restarts when it fails
  if ($Provider.ContainsKey('Startup')) {
    foreach ($st in @($Plan.Steps | Where-Object { $_.Kind -eq 'svc-startup' })) {
      try { $rows = @(& $Provider.Startup $st.Target 'read' @($st.Detail.Services) @()) } catch { Write-GmsaFinding 'warn' $st.Target "start settings not read: $($_.Exception.Message)"; continue }
      $off = @($rows | Where-Object { $_.Before -and [string]$_.Before.StartMode -eq 'Auto' -and -not (-not [bool]$_.Before.Delayed -and [string]$_.Before.Actions -eq $script:GmsaStartupActions) } |
               ForEach-Object { "$(([string]$_.DisplayName) -replace '^Milestone XProtect ', '') ($(if ($_.Before.Delayed) { 'Delayed Start' } else { 'automatic' }), recovery '$($_.Before.Actions)')" })
      if ($off) { Write-GmsaFinding 'warn' $st.Target "start settings changed since gmsactl set them: $($off -join '; ') -- with no domain controller at boot it may stay stopped (run apply for this step)" }
      else { Write-GmsaFinding 'ok' $st.Target "$(@($rows | Where-Object { $_.Before }).Count) service(s): automatic start, restart after 1, 2 and 5 minutes, then every 5"; $passed++ }
      $nc = Get-GmsaNoCachedLogonText $rows
      if ($nc) { Write-GmsaFinding 'warn' $st.Target $nc }
    }
  }
  # File-server access through AD groups: each gMSA in the groups its old account had the access through
  if ($Provider.ContainsKey('GroupCheck')) {
    foreach ($st in @($Plan.Steps | Where-Object { $_.Kind -eq 'ad-groupjoin' })) {
      try { $gc = & $Provider.GroupCheck $st.Detail } catch { Write-GmsaFinding 'warn' $st.Target "groups of $($st.Detail.Gmsa) not read: $($_.Exception.Message)"; $fsChecks[$st.Id] = @{ Result = 'UNREACHABLE'; Detail = "AD not read: $($_.Exception.Message)"; Reached = $false }; continue }
      $miss = @($gc.Missing); $exp = @($gc.Expected)
      if ($miss) { Write-GmsaFinding 'fail' $st.Target "$($st.Detail.Gmsa) is not in $($miss -join ', '), which the old account is in: run apply for this step"; $failed++; $fsChecks[$st.Id] = @{ Result = 'FAIL'; Detail = "not in $($miss -join ', ')" } }
      elseif ($exp) { Write-GmsaFinding 'ok' $st.Target "$($st.Detail.Gmsa) in $($exp -join ', '), like $($st.Detail.From) (file-server access)"; $passed++; $fsChecks[$st.Id] = @{ Result = 'PASS'; Detail = "in $($exp -join ', ')" } }
      else { Write-GmsaFinding 'ok' $st.Target "$($st.Detail.From) is in none of $(@($st.Detail.Groups) -join ', '): file-server access through its own entries (per-share step)"; $passed++; $fsChecks[$st.Id] = @{ Result = 'PASS'; Detail = 'the old account is in none of these groups: access through its own entries (per-share step)' } }
    }
  }
  # Failover gMSAs: VMS users through the narrow role 'Failover Server service', never needing Administrators
  $foSteps = @($Plan.Steps | Where-Object { $_.Kind -eq 'mgmt-vmsrole' })
  if ($foSteps -and $Provider.ContainsKey('FailoverRole')) {
    try { & $Provider.Connect $(if ($Inventory.ManagementFqdn) { [string]$Inventory.ManagementFqdn } else { [string]$Inventory.ManagementServer }); $conn = $true } catch { $conn = $false; $why = $_.Exception.Message }
    foreach ($st in $foSteps) {
      $g = [string]$st.Detail.Gmsa
      $fr = $null; if ($conn) { try { $fr = & $Provider.FailoverRole $g } catch { $why = $_.Exception.Message } }
      if (-not $fr) { Write-GmsaFinding 'warn' $st.Detail.Failover "failover gMSA ${g}: roles not read ($why)"; continue }
      if ($fr.InRole) {
        Write-GmsaFinding 'ok' $st.Detail.Failover "$g in role 'Failover Server service' (Management Server Connect only)"; $passed++
        if (@($fr.Admin).Count) { Write-GmsaFinding 'warn' $st.Detail.Failover "$g is also in $(@($fr.Admin) -join ', '): the Failover Server does not need it (gmsactl 0.1.23 and earlier put it there); remove it in the Management Client" }
      } else { Write-GmsaFinding 'fail' $st.Detail.Failover "$g is not in role 'Failover Server service'$(if (@($fr.Roles).Count) { " (in: $(@($fr.Roles) -join ', '))" }): run apply for this step"; $failed++ }
    }
  }
  # "Log on as a service": each converted host's gMSA holds it from the policy, not only from a local grant
  if ($Provider.ContainsKey('LogonRightFacts')) {
    foreach ($d in @($Plan.Decisions | Where-Object { $_.Action -in 'Convert','Done' -and $_.Gmsa })) {
      $c = Get-GmsaShortName $d.Host
      try { $lf = & $Provider.LogonRightFacts $c } catch { Write-GmsaFinding 'warn' $d.Host "Log on as a service not read: $($_.Exception.Message)"; continue }
      $row = @(Get-GmsaLogonRightRows -Facts $lf -Server $c) | Where-Object { Test-GmsaAccountIs ([string]$_.Account) "$($Plan.Domain)\$($d.Gmsa)" } | Select-Object -First 1
      if (-not $row) { continue }   # not running as the gMSA yet: the account check above reports it
      if ($row.Result -eq 'OK') { Write-GmsaFinding 'ok' $d.Host "Log on as a service: $($row.Detail)"; $passed++ }
      elseif ($row.Result -eq 'TEMPORARY') { Write-GmsaFinding 'fail' $d.Host "Log on as a service: $($row.Detail)"; $failed++ }
      else { Write-GmsaFinding 'fail' $d.Host "Log on as a service: $($row.Detail) (menu 15 fixes it)"; $failed++ }
    }
  }
  # Storage: each converted recorder opened every storage at its last start (observed in testing: the service ran
  # and registered while its local database could not be opened -- nothing recorded there)
  if ($Provider.ContainsKey('RegistrationFacts')) {
    $recHosts = @($Inventory.Recorders | ForEach-Object { Get-GmsaShortName $_.Host })
    foreach ($d in @($Plan.Decisions | Where-Object { $_.Action -in 'Convert','Done' -and $_.Gmsa -and $recHosts -contains (Get-GmsaShortName $_.Host) })) {
      $c = Get-GmsaShortName $d.Host
      try { $rf = & $Provider.RegistrationFacts $c } catch { Write-GmsaFinding 'warn' $d.Host "storage not read: $($_.Exception.Message)"; continue }
      if (-not ($rf.Rec.PSObject.Properties.Name -contains 'Banks') -or -not @($rf.Rec.Banks).Count) { continue }
      $ub = @(Get-GmsaUnavailableBanks $rf)
      foreach ($pb in @(Get-GmsaUnavailableBanks $rf -Protected)) { Write-GmsaFinding 'info' $d.Host "storage '$($pb.Name)' ($($pb.Path)) not loaded: PROTECTED path ($((Test-GmsaPathProtected $pb.Path).Reason)), skipped" }
      if ($ub) { Write-GmsaFinding 'fail' $d.Host "storage NOT LOADED at its last start: $(@($ub | ForEach-Object { "'$($_.Name)' ($($_.Path))" }) -join ', ') -- nothing is recorded there; apply (local:$c) or menu 15 grants the gMSA Modify and restarts its Recording Server"; $failed++ }
      else { Write-GmsaFinding 'ok' $d.Host "storage: $(@($rf.Rec.Banks).Count) loaded at its last start"; Write-GmsaSubLines @($rf.Rec.Banks | ForEach-Object { "'$($_.Name)'  $($_.Path)" }) 4; $passed++ }
    }
  }
  # Kerberos: each converted host's VideoOS SPNs are registered on its gMSA and on no other account.
  # Computed from the inventory, so plans made before the SPN step are checked too.
  foreach ($d in @($Plan.Decisions | Where-Object { $_.Action -in 'Convert','Done' })) {
    $hr = $Inventory.Hosts | Where-Object { (Get-GmsaShortName $_.Host) -eq (Get-GmsaShortName $d.Host) } | Select-Object -First 1
    if (-not $hr) { continue }
    $spns = @(Get-GmsaHostSpns -HostRec $hr -DnsDomain ([string]$Inventory.DnsDomain) | ForEach-Object { $_.Spns } | ForEach-Object { $_ })
    if (-not $spns) { continue }
    $bad = @()
    foreach ($spn in $spns) {
      try { $own = @(& $Provider.SpnOwners $spn) } catch { $bad += "${spn}: not read ($($_.Exception.Message))"; continue }
      $names = @($own | ForEach-Object { [string]$_.Account })
      if (-not $names) { $bad += "$spn missing" }
      elseif (@($names | Where-Object { $_ -ine $d.Gmsa }).Count) { $bad += "$spn on $($names -join ', ')" }
    }
    if (-not $bad) { Write-GmsaFinding 'ok' $d.Host "Kerberos: $($spns.Count) VideoOS SPN(s) registered on $($d.Gmsa) only"; $passed++ }
    else { Write-GmsaFinding 'fail' $d.Host "Kerberos: $($bad -join '; ') (expected on $($d.Gmsa) only; run apply for the SPN step)"; $failed++ }
  }
  # HTTP SPNs of the Management Server's other names: on the account that opens IIS tickets only
  foreach ($st in @($Plan.Steps | Where-Object { $_.Kind -eq 'ad-spn-http' })) {
    $bad = @()
    foreach ($spn in @($st.Detail.Spns)) {
      try { $names = @(& $Provider.SpnOwners $spn | ForEach-Object { [string]$_.Account }) } catch { $bad += "${spn}: not read ($($_.Exception.Message))"; continue }
      if (-not $names) { $bad += "$spn missing" } elseif (@($names | Where-Object { $_ -ine [string]$st.Detail.Account }).Count) { $bad += "$spn on $($names -join ', ')" } }
    if (-not $bad) { Write-GmsaFinding 'ok' $st.Target "Kerberos: $(@($st.Detail.Spns).Count) HTTP SPN(s) of other names on $($st.Detail.Account) only"; $passed++ }
    else { Write-GmsaFinding 'fail' $st.Target "Kerberos: $($bad -join '; ') (expected on $($st.Detail.Account) only; run apply for the SPN step)"; $failed++ } }
  $grants = @($Plan.Steps | Where-Object { $_.Kind -eq 'fs-grant' })
  foreach ($key in @($grants | ForEach-Object { Get-GmsaServerKey $_.Target } | Sort-Object -Unique)) {
    $mine = @($grants | Where-Object { (Get-GmsaServerKey $_.Target) -eq $key })
    $srv = ($mine | ForEach-Object { [string]$_.Target } | Sort-Object Length -Descending | Select-Object -First 1)
    # an offline file server fails its checks and the rest of verify goes on (it used to stop verify)
    try { $facts = & $Provider.FileServerFacts $srv @($mine | ForEach-Object { [pscustomobject]@{ Path = $_.Detail.Path; Share = $_.Detail.Share; ShareUnc = $_.Detail.ShareUnc } }) }
    catch { Write-GmsaFinding 'fail' $srv "file server not reached: $($_.Exception.Message)"; $failed += $mine.Count
            foreach ($s in $mine) { $fsChecks[$s.Id] = @{ Result = 'UNREACHABLE'; Detail = $_.Exception.Message; Reached = $false } }; continue }
    foreach ($s in $mine) {
      $p = $facts.Paths | Where-Object { $_.Path -ieq $s.Detail.Path } | Select-Object -First 1
      if (-not $p) { Write-GmsaFinding 'fail' $srv "$($s.Detail.Path): could not be read"; $failed++; $fsChecks[$s.Id] = @{ Result = 'FAIL'; Detail = 'path not read on the file server' }; continue }
      $sid = ''; if ($Provider.ContainsKey('GmsaSid')) { try { $sid = [string](& $Provider.GmsaSid $s.Detail.Gmsa) } catch {} }
      $shareAces = @($p.ShareAces | ForEach-Object { if ($sid -and ([string]$_.Account).TrimStart('*') -eq $sid) { $c = $_.PSObject.Copy(); $c.Account = $s.Detail.Gmsa; $c } else { $_ } })
      $ntfsAces  = @($p.NtfsAces  | ForEach-Object { if ($sid -and ([string]$_.Identity).TrimStart('*') -eq $sid) { $c = $_.PSObject.Copy(); $c.Identity = $s.Detail.Gmsa; $c } else { $_ } })
      $g = Get-GmsaMirrorGrant -Gmsa $s.Detail.Gmsa -OldIdentities @(([string]$s.Detail.From) -split ';') -ShareAces $shareAces -NtfsAces $ntfsAces
      $shareOk = (-not $g.NeedShare) -or -not $s.Detail.WindowsFileServer
      if ($shareOk -and -not $g.NeedNtfs) { Write-GmsaFinding 'ok' $srv "$($s.Detail.Path): $($s.Detail.Gmsa) has the rights of $($s.Detail.From)"; $passed++; $fsChecks[$s.Id] = @{ Result = 'PASS'; Detail = "has the rights of $($s.Detail.From)" } }
      else { $m = @($(if (-not $shareOk) { 'share ' + $g.ShareRight }), $(if ($g.NeedNtfs) { 'NTFS ' + $g.NtfsRights })) -join ', '
             Write-GmsaFinding 'fail' $srv "$($s.Detail.Path): $($s.Detail.Gmsa) is missing $m"; $failed++; $fsChecks[$s.Id] = @{ Result = 'FAIL'; Detail = "missing $m" } }
    }
  }
  Write-GmsaInfo "verify: $passed passed, $failed failed"
  if ($WorkDir) { Update-GmsaStatusReport -Provider $Provider -Plan $Plan -Inventory $Inventory -WorkDir $WorkDir -Accounts $seen -FileChecks $fsChecks }
  return [pscustomobject]@{ Passed = $passed; Failed = $failed }
}
