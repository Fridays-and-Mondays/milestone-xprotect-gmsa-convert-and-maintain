<#
  Status.ps1 -- two running status reports (CSV) in gmsactl-logs, kept across every run, every plan and
  every Management Server:

    gmsactl-status.csv        one row per Milestone service per server
    gmsactl-fileservers.csv   one row per storage path per recorder (archive file servers)

  Each run (apply, verify) merges its rows in: a row with the same key is replaced, every other row is
  kept, so the files never hold duplicates and old results stay until a later run updates them.
  A server that does not answer keeps its last known values with Result UNREACHABLE and the time it was
  last reached, so actions missed while a server was offline stay visible. Times are UTC.

  Result values:
    PASS          on the account it should be on, and running (or a manual-start service)
    FAIL          the step failed, or the account is right but the service is not running
    FAIL-NoWorse  the account is right and the service is not running -- and it was not running before gmsactl first
                  changed this host either (StateBefore): a problem that predates gmsactl
    PENDING       not changed yet (the plan has not reached it, or apply stopped before it)
    UNREACHABLE   the server (or file server) did not answer this time
    NOT IN SCOPE  the plan leaves this server or service on its current account (Detail says why)
#>
Set-StrictMode -Version Latest

$script:GmsaStatusColumns   = @('ManagementServer', 'Server', 'Role', 'Service', 'AccountBefore', 'AccountAfter', 'Expected', 'State', 'StateBefore', 'Result', 'Step', 'Detail', 'UptimeDays', 'RebootDue', 'LastUpdateUtc', 'LastReachedUtc')
$script:GmsaFsStatusColumns = @('ManagementServer', 'FileServer', 'Path', 'Recorder', 'Gmsa', 'OldAccount', 'Access', 'Rights', 'Result', 'Step', 'Detail', 'LastUpdateUtc', 'LastReachedUtc')
$script:GmsaHostNotReached  = '(server not reached)'

function Get-GmsaStatusPath { param([string]$WorkDir, [ValidateSet('services', 'fileservers')] [string]$Which = 'services')
  Join-Path (Get-GmsaLogDir $WorkDir) $(if ($Which -eq 'services') { 'gmsactl-status.csv' } else { 'gmsactl-fileservers.csv' })
}
function Get-GmsaStatusNow { (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') }
# Server names compare as their short form (\\fs01 and \\fs01.corp.example are one file server; an IP stays whole).
function Get-GmsaStatusKey { param([object]$Row, [string[]]$Fields)
  (@($Fields | ForEach-Object { $v = [string]$Row.$_; if ($_ -in 'Server', 'FileServer', 'ManagementServer' -and $v) { $v = Get-GmsaServerKey $v }; $v.ToLowerInvariant() }) -join '|') }

function Read-GmsaStatusRows { param([string]$Path)
  if (-not (Test-Path $Path)) { return @() }
  try { return @(Import-Csv -Path $Path -Encoding UTF8) } catch { Write-GmsaWarn "status report $Path not read ($($_.Exception.Message)): it is written again from this run"; return @() }
}

# Merge $Rows into the file. Rows of the same key are replaced. -Drop removes keys (a placeholder row
# replaced by real ones). A row with Reached = $false keeps the earlier values and becomes UNREACHABLE.
# Several gmsactl windows share these files (one window per Management Server): read, merge and write under one lock.
function Save-GmsaStatusRows {
  param([string]$Path, [string[]]$Columns, [string[]]$Key, [object[]]$Rows, [string[]]$Drop = @(), [string[]]$SortBy)
  $a = @{} + $PSBoundParameters
  return (Invoke-GmsaFileLock -Path $Path -Script { Save-GmsaStatusRowsUnlocked @a })
}
function Save-GmsaStatusRowsUnlocked {
  param([string]$Path, [string[]]$Columns, [string[]]$Key, [object[]]$Rows, [string[]]$Drop = @(), [string[]]$SortBy)
  $all = [ordered]@{}
  foreach ($r in @(Read-GmsaStatusRows $Path)) { $all[(Get-GmsaStatusKey $r $Key)] = $r }
  foreach ($d in @($Drop)) { if ($all.Contains($d)) { $all.Remove($d) } }
  $now = Get-GmsaStatusNow
  foreach ($r in @($Rows)) {
    $k = Get-GmsaStatusKey $r $Key
    $o = [ordered]@{}; foreach ($c in $Columns) { $o[$c] = if ($r.PSObject.Properties.Name -contains $c) { [string]$r.$c } else { '' } }
    $reached = -not ($r.PSObject.Properties.Name -contains 'Reached') -or [bool]$r.Reached
    $old = if ($all.Contains($k)) { $all[$k] } else { $null }
    if (-not $reached -and $old) {
      foreach ($c in $Columns) { if (-not $o[$c] -and $old.PSObject.Properties.Name -contains $c) { $o[$c] = [string]$old.$c } }
      foreach ($c in 'AccountAfter', 'State', 'Rights') { if ($Columns -contains $c -and $old.PSObject.Properties.Name -contains $c) { $o[$c] = [string]$old.$c } }
      $od = if ($old.PSObject.Properties.Name -contains 'Detail') { [string]$old.Detail } else { '' }
      if ([string]$old.Result -ne 'UNREACHABLE') { $o['Detail'] = "not reached at $now; last result $($old.Result)$(if ($old.LastReachedUtc) { " at $($old.LastReachedUtc)" })$(if ($od) { ": $od" })" } else { $o['Detail'] = $od }
      $o['LastReachedUtc'] = [string]$old.LastReachedUtc
    } elseif ($reached) { $o['LastReachedUtc'] = $now }
    # $o[...] not $o.Name: Windows PowerShell 5.1 under StrictMode throws on a missing key read by name
    if ($Columns -contains 'AccountBefore' -and $old -and -not $o['AccountBefore'] -and $old.PSObject.Properties.Name -contains 'AccountBefore') { $o['AccountBefore'] = [string]$old.AccountBefore }
    if ($Columns -contains 'StateBefore' -and $old -and -not $o['StateBefore'] -and $old.PSObject.Properties.Name -contains 'StateBefore') { $o['StateBefore'] = [string]$old.StateBefore }
    if (-not $reached) { $o['Result'] = 'UNREACHABLE' }
    $o['LastUpdateUtc'] = $now
    $all[$k] = [pscustomobject]$o
  }
  $out = @($all.Values | Sort-Object -Property $SortBy)
  $tmp = "$Path.$PID.tmp"
  $out | Select-Object -Property $Columns | Export-Csv -Path $tmp -NoTypeInformation -Encoding UTF8
  try { Move-Item -Path $tmp -Destination $Path -Force -ErrorAction Stop; return $Path }
  catch {
    # open in Excel (locked): keep the update in a dated copy rather than lose it
    $alt = $Path -replace '\.csv$', ".$((Get-Date).ToString('yyyyMMdd-HHmmss')).csv"
    Move-Item -Path $tmp -Destination $alt -Force
    Write-GmsaWarn "$Path is in use (open in Excel?): this run's status went to $alt; close the file, and the next run merges into it again"
    return $alt
  }
}

# The account a service should end on, from the plan: NETWORK SERVICE for a phase 6 service, the host's
# gMSA on a converted host, nothing (left as is) otherwise.
function Get-GmsaExpectedAccount { param([object]$Plan, [object]$Decision, [string]$Service)
  $short = Get-GmsaShortName $Decision.Host
  $ns = @($Plan.Steps | Where-Object { $_.Kind -eq 'svc-netsvc' -and (Get-GmsaShortName $_.Target) -eq $short -and @($_.Detail.Services) -contains $Service })
  if ($ns) { return 'NT AUTHORITY\NetworkService' }
  # Blocked (offline when planned, no failover, no services read) is a conversion still owed: it is listed as missed
  if ($Decision -and $Decision.Action -in 'Convert', 'Done', 'Blocked' -and $Decision.Gmsa) { return "$($Plan.Domain)\$($Decision.Gmsa)" }
  return ''
}
function Test-GmsaAccountIs { param([string]$Actual, [string]$Expected)
  if (-not $Actual -or -not $Expected) { return $false }
  if ($Expected -match '(?i)network ?service') { return $Actual -match '(?i)network ?service' }
  return (($Actual -split '\\')[-1]) -ieq (($Expected -split '\\')[-1])
}
# The step that changes a host's services, and its latest journaled status in this plan.
function Get-GmsaHostStep { param([object]$Plan, [string]$Short, [string]$Service, [hashtable]$State)
  $ids = @(foreach ($s in @($Plan.Steps)) {
      switch ($s.Kind) {
        'convert-failover' { if ((Get-GmsaShortName $s.Target) -eq $Short) { $s.Id } }
        'convert-wave'     { if (@($s.Detail.Primaries | Where-Object { (Get-GmsaShortName $_.Host) -eq $Short })) { $s.Id } }
        'svc-netsvc'       { if ((Get-GmsaShortName $s.Target) -eq $Short -and @($s.Detail.Services) -contains $Service) { $s.Id } }
      } })
  $id = @($ids | Where-Object { $_ -like 'netsvc:*' }) + @($ids | Where-Object { $_ -notlike 'netsvc:*' }) | Select-Object -First 1
  if (-not $id) { return [pscustomobject]@{ Id = ''; Status = '' } }
  return [pscustomobject]@{ Id = [string]$id; Status = $(if ($State.ContainsKey($id)) { [string]$State[$id] } else { '' }) }
}

# Rows for every server the plan knows. $Accounts: short host name -> the services read now (an array),
# or $null when the host did not answer. Hosts missing from $Accounts are read here.
function Get-GmsaServiceStatusRows {
  param([hashtable]$Provider, [object]$Plan, [object]$Inventory, [hashtable]$Accounts, [hashtable]$State, [object[]]$Existing = @(), [hashtable]$Reasons = @{})
  $rows = @(); $drop = @()
  $ms = [string]$Plan.ManagementServer
  $hostsDone = @{}
  $hostList = @(@($Plan.Decisions) | ForEach-Object { [pscustomobject]@{ Short = Get-GmsaShortName $_.Host; Decision = $_ } })
  # phase 6 servers (the Management Server host, a separate Mobile Server) are not recorder decisions
  foreach ($st in @($Plan.Steps | Where-Object { $_.Kind -eq 'svc-netsvc' })) {
    $sh = Get-GmsaShortName $st.Target
    # its other services are not phase 6's: say why they stay (otherwise the Management Server's core services would
    # read "phase 6: Mobile Server / Data Collector ...", which they are not)
    $ir = $Inventory.Hosts | Where-Object { (Get-GmsaShortName $_.Host) -eq $sh } | Select-Object -First 1
    $why = if ($ir -and @($ir.Roles) -contains 'ManagementServer') { "the Management Server's host: gmsactl does not move its core services (their client secret cannot be re-created by a script); only its Mobile Server / Data Collector go to NETWORK SERVICE (phase 6). Kerberos for their account: menu 16" } else { 'not a recorder: only its Mobile Server / Data Collector go to NETWORK SERVICE (phase 6)' }
    if (-not @($hostList | Where-Object { $_.Short -eq $sh })) { $hostList += [pscustomobject]@{ Short = $sh; Decision = [pscustomobject]@{ Host = $sh; Roles = @(); Action = 'NetSvc'; Reason = $why; Gmsa = ''; OldAccounts = @(); NetworkIdentities = @() } } }
  }
  foreach ($h in $hostList) {
    if ($hostsDone.ContainsKey($h.Short)) { continue }; $hostsDone[$h.Short] = $true
    $d = $h.Decision
    if (-not $Accounts.ContainsKey($h.Short)) {
      try { $Accounts[$h.Short] = @(& $Provider.MilestoneAccounts $h.Short) } catch { $Accounts[$h.Short] = $null; Write-GmsaTrace "status: $($h.Short) not read: $($_.Exception.Message)" }
    }
    $acc = $Accounts[$h.Short]
    $inv = $Inventory.Hosts | Where-Object { (Get-GmsaShortName $_.Host) -eq $h.Short } | Select-Object -First 1
    $role = (@($(if ($inv) { $inv.Roles } else { $d.Roles })) -join ',')
    $mine = @($Existing | Where-Object { $_.ManagementServer -ieq $ms -and $_.Server -ieq $h.Short })
    if ($null -eq $acc) {
      $known = @($mine | Where-Object { $_.Service -ne $script:GmsaHostNotReached })
      if ($known) { foreach ($k in $known) { $rows += [pscustomobject]@{ ManagementServer = $ms; Server = $h.Short; Service = $k.Service; Role = $role; Reached = $false } } }
      else {
        $why = if ($d.Action -eq 'Blocked') { "missed: not changed ($($d.Reason))" } elseif ($d.Action -in 'Convert', 'Done', 'NetSvc') { 'not checked: the server did not answer' } else { [string]$d.Reason }
        $rows += [pscustomobject]@{ ManagementServer = $ms; Server = $h.Short; Role = $role; Service = $script:GmsaHostNotReached; Expected = $(if ($d.Action -in 'Convert', 'Done', 'Blocked' -and $d.Gmsa) { "$($Plan.Domain)\$($d.Gmsa)" }); Result = 'UNREACHABLE'; Detail = $why; Reached = $false }
      }
      continue
    }
    $drop += (Get-GmsaStatusKey ([pscustomobject]@{ ManagementServer = $ms; Server = $h.Short; Service = $script:GmsaHostNotReached }) @('ManagementServer', 'Server', 'Service'))
    # uptime of a recorder (reboot policy: rebooted at least every $script:GmsaMaxUptimeDays days)
    $upd = ''; $due = ''
    if ($role -match 'RecordingServer|FailoverRecorder' -and $Provider.ContainsKey('Uptime') -and $script:GmsaMaxUptimeDays -gt 0) {
      try { $up = [double](& $Provider.Uptime $h.Short); $upd = '{0:N1}' -f $up
            $due = if ($up -le $script:GmsaMaxUptimeDays) { 'no' }
                   elseif ($d.Action -eq 'Convert' -and @(@($acc) | Where-Object { $e = Get-GmsaExpectedAccount $Plan $d ([string]$_.DisplayName); $e -and -not (Test-GmsaAccountIs ([string]$_.StartName) $e) })) { "yes: up $([int]$up) days (limit $($script:GmsaMaxUptimeDays)); apply reboots it during its conversion, while it is idle" }
                   else { "yes: up $([int]$up) days (limit $($script:GmsaMaxUptimeDays)); gmsactl has no conversion left on it: reboot it in a maintenance window$(if (@($d.Roles) -contains 'RecordingServer' -and @($d.Roles) -notcontains 'FailoverRecorder') { ' (its failover covers it)' })" } }
      catch { $due = "not read: $($_.Exception.Message)" }
    }
    # each service's state before gmsactl first changed this host (journal, else an inventory from before), and why
    # the stopped ones do not run (event logs), so a failure that predates gmsactl reads as such
    $bs = Get-GmsaServicesBefore $h.Short $Inventory
    $isFo = [bool]@(@($acc) | Where-Object { [string]$_.DisplayName -eq 'Milestone XProtect Failover Server' })
    $waved = [bool]@($Plan.Steps | Where-Object { $_.Kind -eq 'convert-wave' -and @($_.Detail.Primaries | ForEach-Object { Get-GmsaShortName ([string]$_.Host) }) -contains $h.Short })
    $causes = @{}
    $down = @(@($acc) | Where-Object { $_.State -ne 'Running' -and ((-not ($_.PSObject.Properties.Name -contains 'StartMode')) -or [string]$_.StartMode -eq 'Auto') } | ForEach-Object { [string]$_.DisplayName })
    if ($down -and $Provider.ContainsKey('ServiceFailureCause')) { try { $causes = & $Provider.ServiceFailureCause $h.Short $down } catch { Write-GmsaTrace "status: $($h.Short) failure causes not read: $($_.Exception.Message)" } }
    foreach ($a in @($acc)) {
      $svc = [string]$a.DisplayName
      $sb = ''
      $pv = $mine | Where-Object { $_.Service -ieq $svc } | Select-Object -First 1
      if ($pv -and $pv.PSObject.Properties.Name -contains 'StateBefore' -and $pv.StateBefore) { $sb = [string]$pv.StateBefore }
      elseif ($bs) { $b0 = @($bs | Where-Object { $_.DisplayName -eq $svc }) | Select-Object -First 1
                     # a primary's Recording Server is journaled "stopped" because gmsactl had failed it over by then; a wave
                     # starts only when it records, so it was running
                     if ($b0) { $sb = if (-not $isFo -and $waved -and $svc -eq 'Milestone XProtect Recording Server') { 'Running' } else { [string]$b0.State } } }
      $cause = if ($causes.ContainsKey($svc) -and $causes[$svc]) { [string]$causes[$svc] } else { '' }
      $exp = Get-GmsaExpectedAccount $Plan $d $svc
      $prev = $mine | Where-Object { $_.Service -ieq $svc } | Select-Object -First 1
      $step = Get-GmsaHostStep $Plan $h.Short $svc $State
      $mode = if ($a.PSObject.Properties.Name -contains 'StartMode' -and $a.StartMode) { [string]$a.StartMode } else { 'Auto' }
      $on = Test-GmsaAccountIs ([string]$a.StartName) $exp
      $before = if ($prev -and $prev.AccountBefore) { [string]$prev.AccountBefore }
                elseif ($exp -and -not $on) { [string]$a.StartName }
                elseif (-not $exp) { [string]$a.StartName }
                elseif ($exp -match '(?i)network ?service') { $ns = $Plan.Steps | Where-Object { $_.Kind -eq 'svc-netsvc' -and (Get-GmsaShortName $_.Target) -eq $h.Short } | Select-Object -First 1; if ($ns) { [string]$ns.Detail.From } else { '' } }
                elseif (@($d.OldAccounts)) { @($d.OldAccounts) -join ';' }
                elseif (@($d.NetworkIdentities)) { @($d.NetworkIdentities) -join ';' }
                else { '(converted before this report)' }
      $result, $detail = if (-not $exp) { 'NOT IN SCOPE', [string]$d.Reason }
        elseif ($on -and ($a.State -eq 'Running' -or $mode -ne 'Auto')) { 'PASS', $(if ($a.State -ne 'Running') { "$mode start, $($a.State) (a failover host's own Recording Server waits for the Failover Server)" } else { '' }) }
        elseif ($on -and $sb -and $sb -ne 'Running') { 'FAIL-NoWorse', "on $exp but $($a.State); it was not running before gmsactl either ($sb)$(if ($cause) { ": $cause" } else { ': no reason found in the event logs of the last 3 days' })" }
        elseif ($on) { 'FAIL', "on $exp but $($a.State)$(if ($cause) { ": $cause" } else { ': no reason found in the event logs of the last 3 days (Application and System logs on the host)' })" }
        elseif ($step.Status -eq 'FAILED') { 'FAIL', "step $($step.Id) failed in the last apply: $(if ($Reasons.ContainsKey($step.Id) -and $Reasons[$step.Id]) { $Reasons[$step.Id] } else { 'see gmsactl journal' })" }
        elseif ($step.Status -eq 'SKIPPED') { 'PENDING', "step $($step.Id) not run in the last apply: $(if ($Reasons.ContainsKey($step.Id)) { $Reasons[$step.Id] })" }
        elseif ($d.Action -eq 'Blocked') { 'PENDING', "missed: blocked when planned ($($d.Reason)); run plan and apply again" }
        else { 'PENDING', $(if ($step.Id) { "step $($step.Id) not done yet" } else { 'not in the current plan' }) }
      # a failed conversion rolled back (fire and forget, or the rollback command): FAILED stays, the Detail says so
      $rb = if ($Reasons.ContainsKey("rollback:$($h.Short)")) { [string]$Reasons["rollback:$($h.Short)"] } else { '' }
      # only a rollback after this step's failure counts (an older one belongs to an earlier attempt)
      if ($rb -and $step.Id -and $Reasons.ContainsKey("@ts:$($step.Id)") -and $Reasons.ContainsKey("@ts:rollback:$($h.Short)") -and
          [datetime]$Reasons["@ts:rollback:$($h.Short)"] -lt [datetime]$Reasons["@ts:$($step.Id)"]) { $rb = '' }
      if ($rb -and $result -eq 'FAIL') { $detail = "$detail -- $(if ($rb -match '^OK .*NETWORK SERVICE') { "ROLLED BACK to NETWORK SERVICE at $((($rb -split ' ')[1]) -replace '_', ' ') ($((($rb -split ': ', 2)[1]) -replace '^NETWORK SERVICE \(', '' -replace '\)(;|$)', '$1')): running, not on its old account; convert it again later" } elseif ($rb -match '^OK') { "ROLLED BACK to the old account(s) at $((($rb -split ' ')[1]) -replace '_', ' '): running as before; convert it again later" } else { "rollback FAILED ($rb): check it now" })" }
      $rows += [pscustomobject]@{ ManagementServer = $ms; Server = $h.Short; Role = $role; Service = $svc; AccountBefore = $before; AccountAfter = [string]$a.StartName
                                  Expected = $exp; State = "$($a.State) ($mode)"; StateBefore = $sb; Result = $result; Step = $(if ($step.Id) { "$($step.Id)$(if ($step.Status) { " $($step.Status)" })" }); Detail = $detail; UptimeDays = $upd; RebootDue = $due; Reached = $true }
    }
  }
  return [pscustomobject]@{ Rows = $rows; Drop = $drop }
}

# Server of a UNC path (\\fs01.example.local\share\dir -> fs01.example.local); '' for a local path.
function Get-GmsaUncServer { param([string]$Path) if ($Path -match '^\\\\([^\\]+)\\') { return $Matches[1] }; return '' }

# Rows for every storage path. $Checks: step id -> @{ Result; Detail; Reached } (from verify; a path step of
# a recorder is keyed "<step id>|<path>"); without it, the journal of this plan says what apply did.
function Get-GmsaFsStatusRows { param([object]$Plan, [hashtable]$State, [hashtable]$Checks = @{}, [hashtable]$Reasons = @{})
  $ms = [string]$Plan.ManagementServer
  $fromJournal = { param($id)
    $s = if ($State.ContainsKey($id)) { [string]$State[$id] } else { '' }
    switch ($s) { 'OK' { 'PASS', 'applied' } 'NO CHANGE' { 'PASS', 'already in place' } 'FAILED' { 'FAIL', "step $id failed in the last apply: $(if ($Reasons.ContainsKey($id) -and $Reasons[$id]) { $Reasons[$id] } else { 'see gmsactl journal' })" } 'SKIPPED' { 'PENDING', "step $id not run in the last apply: $(if ($Reasons.ContainsKey($id)) { $Reasons[$id] })" } default { 'PENDING', "step $id not done yet" } } }
  @(foreach ($st in @($Plan.Steps | Where-Object { $_.Kind -in 'fs-grant', 'ad-groupjoin' })) {
      $d = $st.Detail
      $paths = if ($st.Kind -eq 'fs-grant') { @([string]$d.Path) } else { @($d.Paths) }
      foreach ($p in $paths) {
        $ck = if ($st.Kind -eq 'fs-grant') { $st.Id } else { "$($st.Id)|$p" }
        $c = if ($Checks.ContainsKey($ck)) { $Checks[$ck] } elseif ($Checks.ContainsKey($st.Id)) { $Checks[$st.Id] } else { $null }
        if ($c) { $res = [string]$c['Result']; $det = [string]$c['Detail']; $reached = -not ($c.ContainsKey('Reached')) -or [bool]$c['Reached'] } else { $res, $det = & $fromJournal $st.Id; $reached = $true }
        $fs = Get-GmsaServerKey $(if ($st.Kind -eq 'fs-grant') { [string]$st.Target } else { Get-GmsaUncServer $p })   # one name per server (short; an IP as is)
        [pscustomobject]@{ ManagementServer = $ms; FileServer = $fs; Path = $p; Recorder = [string]$d.Recorder; Gmsa = [string]$d.Gmsa; OldAccount = [string]$d.From
          Access = $(if ($st.Kind -eq 'fs-grant') { 'per-share grant' } else { 'AD group' })
          Rights = $(if ($st.Kind -eq 'fs-grant') { (@($(if ($d.ShareRight) { "share $($d.ShareRight)" }), $(if ($d.NtfsRights) { "NTFS $($d.NtfsRights)" })) | Where-Object { $_ }) -join '; ' } else { "member of $(@($d.Groups) -join ', ')" })
          Result = $res; Step = $st.Id; Detail = $det; Reached = $reached }
      } }
    # storage on file servers that were not read, converted anyway (risk accepted): listed so they are not forgotten
    foreach ($a in @(if ($Plan.PSObject.Properties.Name -contains 'AcceptedRisks') { $Plan.AcceptedRisks })) {
      [pscustomobject]@{ ManagementServer = $ms; FileServer = [string]$a.Server; Path = [string]$a.Path; Recorder = [string]$a.Recorder; Gmsa = [string]$a.Gmsa; OldAccount = [string]$a.Old
        Access = '(not read)'; Rights = ''; Result = 'ACCEPTED RISK'; Step = ''
        Detail = $(if ($a.PSObject.Properties.Name -contains 'Groups' -and @($a.Groups).Count) { "file server not read (risk accepted $($a.Accepted) by $($a.By)); the gMSA joins $(@($a.Groups) -join ', '), chosen for this server -- that this server grants it is not checked: check the recorder's archiving" }
                   else { "file server not read; the gMSA's access here was neither prepared nor checked (risk accepted $($a.Accepted) by $($a.By)): it works only if the gMSA is in a group this server already grants; check the recorder's archiving" }); Reached = $true } })
}

# Merge this run's facts into both reports and say where they are.
function Update-GmsaStatusReport {
  param([hashtable]$Provider, [object]$Plan, [object]$Inventory, [string]$WorkDir, [hashtable]$Accounts = @{}, [hashtable]$FileChecks = @{})
  try {
    $recs = Read-GmsaJournal (Get-GmsaJournalPath $WorkDir $Plan.ManagementServer)   # already an array: @() would nest it
    $state = Get-GmsaStepState $recs $Plan.PlanId; $why = Get-GmsaStepReasons $recs $Plan.PlanId
    $sp = Get-GmsaStatusPath $WorkDir 'services'
    $svc = Get-GmsaServiceStatusRows -Provider $Provider -Plan $Plan -Inventory $Inventory -Accounts $Accounts -State $state -Existing @(Read-GmsaStatusRows $sp) -Reasons $why
    $a = Save-GmsaStatusRows -Path $sp -Columns $script:GmsaStatusColumns -Key @('ManagementServer', 'Server', 'Service') -Rows $svc.Rows -Drop $svc.Drop -SortBy @('ManagementServer', 'Server', 'Service')
    $fsr = @(Get-GmsaFsStatusRows -Plan $Plan -State $state -Checks $FileChecks -Reasons $why)
    $b = $null
    if ($fsr -or (Test-Path (Get-GmsaStatusPath $WorkDir 'fileservers'))) {
      $b = Save-GmsaStatusRows -Path (Get-GmsaStatusPath $WorkDir 'fileservers') -Columns $script:GmsaFsStatusColumns -Key @('ManagementServer', 'FileServer', 'Path', 'Recorder', 'Access') -Rows $fsr -SortBy @('ManagementServer', 'FileServer', 'Path', 'Recorder')
    }
    $cnt = @($svc.Rows | Group-Object { if ($_.PSObject.Properties.Name -contains 'Reached' -and -not $_.Reached) { 'UNREACHABLE' } else { [string]$_.Result } } | ForEach-Object { "$($_.Count) $($_.Name)" }) -join ', '
    Write-GmsaInfo "status report: $a ($cnt)$(if ($b) { "; file servers: $b" })"
    $due = @($svc.Rows | Where-Object { $_.PSObject.Properties.Name -contains 'RebootDue' -and [string]$_.RebootDue -like 'yes*' } | ForEach-Object { $_.Server } | Sort-Object -Unique)
    if ($due) { Write-GmsaWarn "recorders up longer than $($script:GmsaMaxUptimeDays) days: $($due -join ', ') (column RebootDue)" }
  } catch { Write-GmsaWarn "status report not written: $($_.Exception.Message)" }
}
