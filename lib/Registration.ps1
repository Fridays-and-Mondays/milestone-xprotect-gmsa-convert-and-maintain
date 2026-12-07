# gmsactl -- registration check and repair (menu 15, command `register`). Needs only the inventory (discover);
# no plan.
#
# Per Milestone server, read over WinRM (Get-GmsaRegistrationFacts): each component's service, its client
# secret and the log lines that show whether it is registered with the Management Server. A running service is
# not proof: a Recording Server has been observed running while it logged "offline because its registration to the
# management server is broken" two seconds after "started".
#
#   Recording Server     OK when its last "Recording server '<name>' started" is later than any "registration ...
#                        broken" or secret error; BROKEN when one of those comes after it
#   Failover Server      OK when it signed in to the identity provider ("Token successfully obtained") since it
#                        started and is not in FatalError
#   Data Collector       OK when "Successfully maintained live counters" is recent and later than any "Retrying:
#                        RegisterDataCollectorServerCommand"
#   failover recorder's  a cold-standby failover host's Recording Server is stopped until it takes over (Manual,
#   Recording Server     started by the Failover Server), so its state proves nothing. PROVEN when the host took over
#                        a recorder since its last registration (its secret's time): "New state: Failover", then
#                        "Recording server '<primary>' started" with no broken line after it. Otherwise NOT PROVEN,
#                        and the takeover test is offered: one covered primary's Recording Server is stopped, the
#                        failover must start recording for it within 4 minutes, and the primary is started again
#                        whatever happens (recording continues on the failover during the test)
#
# Corrections (each asked for, per host; nothing changes without an answer):
#   BROKEN               ServerConfigurator /register as the server admin, in the same scheduled task as the
#                        conversion, then the broken services restarted (typed REGISTER). Never on the host of the
#                        Management Server: its core cannot be re-registered by a script (see the worker)
#   STOPPED              a stopped service that is not a failover's standby recorder: start it (y)
#   NOT PROVEN           the takeover test (typed TEST)
# Report: gmsactl-logs\gmsactl-registration.csv (one row per server and service, kept across runs).

$script:GmsaRegColumns = @('ManagementServer', 'Server', 'Role', 'Service', 'State', 'StartMode', 'Account', 'Secret', 'Result', 'Detail', 'Action', 'LastReachedUtc', 'LastUpdateUtc')
$script:GmsaRegStale = 15   # minutes: a Data Collector that logged nothing good for longer is not proven

function ConvertFrom-GmsaUtc { param([object]$Value)
  if (-not $Value) { return $null }
  try { return [DateTime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() } catch { return $null }
}
function Get-GmsaLineTime { param([object]$Line) if ($Line -and $Line.PSObject.Properties.Name -contains 'Time') { return (ConvertFrom-GmsaUtc $Line.Time) }; return $null }
function Format-GmsaUtc { param([object]$Time) if ($Time) { return ([DateTime]$Time).ToString('yyyy-MM-dd HH:mm') + 'Z' }; return '' }
# A log line without its level and inner exceptions: "RecorderModule.Start() failed: ...: The secret was not found"
function Get-GmsaShortLogText { param([string]$Text) return ((($Text -replace '^(INFO|WARN|ERROR|DEBUG)\s*-\s*', '') -split ' ---> ')[0]).Trim() }
# Latest of several times ($null ignored)
function Get-GmsaLatest { param([object[]]$Times) $t = @($Times | Where-Object { $_ } | Sort-Object -Descending); if ($t) { return $t[0] }; return $null }

# Verdict rows for one host from its facts. -FailoverHost: a Failover Server is installed (its Recording Server is a
# standby). Pure: the tests feed it facts.
# storage the Recording Server could not open at its last start (Rec.Banks from its own log)
# Protected storage paths: archive paths whose write access was taken from the application on
# purpose (retained data), or shares that no longer exist. A path listed here (or a folder below it) is not
# repaired, granted, restarted for or counted as broken; it is shown as PROTECTED. The list is a CSV in the log
# folder (gmsactl-logs\ or gmsactl-local-logs\): Path, Reason, MarkedUtc, MarkedBy. Delete a row to undo.
$script:GmsaProtectedPaths = @(); $script:GmsaProtectedFile = ''
function ConvertTo-GmsaPathKey { param([string]$Path)
  $k = ([string]$Path).Trim().TrimEnd('\').ToLowerInvariant()
  if ($k -match '^\\\\([^\\]+)(\\.*)?$') { $k = '\\' + (($Matches[1] -split '\.')[0]) + $Matches[2] }   # \\fs.domain\x == \\fs\x
  return $k
}
function Import-GmsaProtectedPaths { param([string]$Dir)
  $script:GmsaProtectedFile = Join-Path $Dir 'gmsactl-protected-paths.csv'
  $script:GmsaProtectedPaths = @(if (Test-Path -LiteralPath $script:GmsaProtectedFile) { try { @(Import-Csv -LiteralPath $script:GmsaProtectedFile | Where-Object { [string]$_.Path }) } catch { Write-GmsaWarn "protected paths not read ($($script:GmsaProtectedFile)): $($_.Exception.Message)" } })
}
function Test-GmsaPathProtected { param([string]$Path)
  if (-not @($script:GmsaProtectedPaths).Count -or -not $Path) { return $null }
  $k = ConvertTo-GmsaPathKey $Path
  foreach ($r in @($script:GmsaProtectedPaths)) { $rk = ConvertTo-GmsaPathKey ([string]$r.Path); if ($k -eq $rk -or $k.StartsWith("$rk\")) { return $r } }
  return $null
}
function Add-GmsaProtectedPath { param([string[]]$Paths, [string]$Reason)
  if (-not $script:GmsaProtectedFile) { throw 'the protected-path list has no folder (Import-GmsaProtectedPaths first)' }
  $rows = @($script:GmsaProtectedPaths); $added = @()
  foreach ($p in @($Paths | Where-Object { $_ })) {
    if (Test-GmsaPathProtected $p) { continue }
    $r = [pscustomobject]@{ Path = ([string]$p).TrimEnd('\'); Reason = $Reason; MarkedUtc = [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm'); MarkedBy = "$env:USERDOMAIN\$env:USERNAME" }
    $rows += $r; $added += $r.Path; $script:GmsaProtectedPaths = $rows }
  if ($added) { $rows | Export-Csv -LiteralPath $script:GmsaProtectedFile -NoTypeInformation -Encoding UTF8 }
  return @($added)
}
function Get-GmsaUnavailableBanks { param([object]$Facts, [switch]$Protected)
  # -Protected: the unavailable banks on protected paths instead (shown, never repaired)
  if ($Facts -and $Facts.Rec -and $Facts.Rec.PSObject.Properties.Name -contains 'Banks') {
    return @(@($Facts.Rec.Banks) | Where-Object { $_ -and -not $_.Available -and ([bool]$Protected -eq [bool](Test-GmsaPathProtected ([string]$_.Path))) }) }
  return @()
}
function Get-GmsaRegistrationVerdict {
  param([object]$Facts, [string]$Server, [switch]$ManagementHost)
  $now = ConvertFrom-GmsaUtc $Facts.NowUtc; if (-not $now) { $now = [DateTime]::UtcNow }
  $svc = @($Facts.Services)
  $get = { param($like) $svc | Where-Object { [string]$_.DisplayName -like $like } | Select-Object -First 1 }
  $rs = & $get 'Milestone XProtect Recording Server*'; $fs = & $get 'Milestone XProtect Failover Server*'; $dcs = & $get 'Milestone XProtect Data Collector*'
  $isFo = [bool]$fs
  $rows = @()
  $row = { param($s, $role, $secret, $result, $detail, $action)
    [pscustomobject]@{ Server = $Server; Role = $role; Service = [string]$s.DisplayName; State = [string]$s.State; StartMode = [string]$s.StartMode; Account = [string]$s.StartName
                       Secret = $secret; Result = $result; Detail = $detail; Action = $action } }
  $sec = { param($f) if (-not $f) { 'n/a' } elseif ($f.Exists) { "written $(Format-GmsaUtc (ConvertFrom-GmsaUtc $f.WrittenUtc))" } else { 'missing' } }
  $young = { param($s) $st = ConvertFrom-GmsaUtc $s.StartedUtc; [bool]($st -and ($now - $st).TotalMinutes -lt 3) }
  $fixBroken = if ($ManagementHost) { 'none (Management Server host: re-register with Server Configurator there)' } else { 'register' }

  $foState = ''; $foCovering = $false
  $permHint = { param($t) if ([string]$t -match 'sufficient permissions') { ' -- it signs in, but its account lacks a right on the Management Server: compare its role membership with a failover that runs' } elseif ([string]$t -match 'token') { ' -- it cannot sign in to the identity provider: its registration is broken' } else { '' } }
  if ($fs) {
    $started = ConvertFrom-GmsaUtc $fs.StartedUtc
    $state = if ($Facts.Fo.State) { [string]$Facts.Fo.State.Match } else { '' }; $foState = $state
    $foCovering = ($state -eq 'Failover')
    $tok = Get-GmsaLineTime $Facts.Fo.Token; $fatal = Get-GmsaLineTime $Facts.Fo.Fatal; $stTime = Get-GmsaLineTime $Facts.Fo.Starting
    $since = Get-GmsaLatest @($started, $stTime)
    $s2 = & $sec $Facts.Secrets.Failover
    if ($fs.State -eq 'Running') {
      if ($state -eq 'FatalError' -or ($fatal -and (-not $since -or $fatal -ge $since) -and (-not $tok -or $fatal -gt $tok))) { $rows += & $row $fs 'failover' $s2 'BROKEN' "last log: $(if ($Facts.Fo.Fatal) { (Get-GmsaShortLogText $Facts.Fo.Fatal.Text) + (& $permHint $Facts.Fo.Fatal.Text) } else { "state $state" })" $fixBroken }
      elseif (-not $Facts.Secrets.Failover.Exists) { $rows += & $row $fs 'failover' $s2 'BROKEN' 'running without its client secret' $fixBroken }
      elseif ($tok -and (-not $since -or $tok -ge $since.AddSeconds(-5))) { $rows += & $row $fs 'failover' $s2 'OK' "signed in to the identity provider $(Format-GmsaUtc $tok); state $state" 'none' }
      elseif (& $young $fs) { $rows += & $row $fs 'failover' $s2 'STARTING' 'started less than 3 minutes ago: check again' 'none' }
      else { $rows += & $row $fs 'failover' $s2 'BROKEN' "no sign-in to the identity provider since it started$(if ($state) { "; state $state" })" $fixBroken }
    } else {
      $bad = ($fatal -and (-not $tok -or $fatal -gt $tok)) -or -not $Facts.Secrets.Failover.Exists
      if ($bad) { $rows += & $row $fs 'failover' $s2 'BROKEN' "$($fs.State); $(if ($Facts.Secrets.Failover.Exists) { "last log $(Format-GmsaUtc $fatal): $(Get-GmsaShortLogText $Facts.Fo.Fatal.Text)$(& $permHint $Facts.Fo.Fatal.Text)" } else { 'client secret missing' })" $fixBroken }
      else { $rows += & $row $fs 'failover' $s2 'STOPPED' "$($fs.State) ($($fs.StartMode)): its recorders have no failover while it is stopped" 'start' }
    }
  }
  if ($rs) {
    $role = if ($isFo) { 'failover recorder' } else { 'recorder' }
    $st = Get-GmsaLineTime $Facts.Rec.Started; $br = Get-GmsaLineTime $Facts.Rec.Broken; $se = Get-GmsaLineTime $Facts.Rec.SecretError
    $bad = Get-GmsaLatest @($br, $se)
    $badText = if ($se -and (-not $br -or $se -gt $br)) { Get-GmsaShortLogText $Facts.Rec.SecretError.Text } elseif ($br) { 'offline: its registration to the management server is broken' } else { '' }
    $s1 = & $sec $Facts.Secrets.Recording
    $running = ($rs.State -eq 'Running')
    # on a failover host the Recording Server is the standby unless the host is covering now (state Failover);
    # after a takeover ends, the Failover Server restarts it and it stays running, so running proves nothing there
    if ($running -and -not ($isFo -and -not $foCovering)) {
      $since = ConvertFrom-GmsaUtc $rs.StartedUtc
      if ($bad -and (-not $st -or $bad -ge $st)) { $rows += & $row $rs $role $s1 'BROKEN' "running, but $badText (log $(Format-GmsaUtc $bad))" $fixBroken }
      elseif ($st -and (-not $since -or $st -ge $since.AddSeconds(-5))) { $rows += & $row $rs $role $s1 'OK' "started $(Format-GmsaUtc $st)$(if ($Facts.Rec.Started.Match) { " as '$($Facts.Rec.Started.Match)'" })$(if ($isFo) { "; failover state $foState" })" 'none' }
      elseif (& $young $rs) { $rows += & $row $rs $role $s1 'STARTING' 'started less than 3 minutes ago: check again' 'none' }
      else { $rows += & $row $rs $role $s1 'NO EVIDENCE' 'running, but no "started" line in its log since the service started' $fixBroken }
    } elseif ($isFo) {
      # the standby: stopped (cold standby) or waiting (hot standby) until it takes over
      $ref = Get-GmsaLatest @((ConvertFrom-GmsaUtc $Facts.Secrets.Recording.WrittenUtc), (ConvertFrom-GmsaUtc $Facts.Secrets.Failover.WrittenUtc))
      $fov = Get-GmsaLineTime $Facts.Fo.Failover
      if ($bad -and (-not $st -or $bad -ge $st) -and (-not $ref -or $bad -ge $ref)) { $rows += & $row $rs $role $s1 'BROKEN' "standby; at its last takeover: $badText (log $(Format-GmsaUtc $bad))" $fixBroken }
      elseif ($st -and $ref -and $st -gt $ref -and $fov -and $fov -gt $ref) { $rows += & $row $rs $role $s1 'PROVEN' "standby ($($rs.State)); took over '$($Facts.Rec.Started.Match)' at $(Format-GmsaUtc $st), after its last registration $(Format-GmsaUtc $ref)" 'none' }
      else { $rows += & $row $rs $role $s1 'NOT PROVEN' "standby ($($rs.State)): no takeover since its last registration$(if ($ref) { " $(Format-GmsaUtc $ref)" })$(if (-not $Facts.Secrets.Recording.Exists) { '; its client secret is written when it first starts' })" 'test' }
    } else {
      if ($bad -and (-not $st -or $bad -ge $st)) { $rows += & $row $rs $role $s1 'BROKEN' "$($rs.State); $badText (log $(Format-GmsaUtc $bad))" $fixBroken }
      elseif ($rs.StartMode -eq 'Disabled') { $rows += & $row $rs $role $s1 'DISABLED' 'disabled: not started by gmsactl' 'none' }
      else { $rows += & $row $rs $role $s1 'STOPPED' "$($rs.State) ($($rs.StartMode)): NOT RECORDING unless a failover covers it" 'start' }
    }
  }
  # storage: a bank the Recording Server could not open records nothing there, while the service runs and registers.
  # Shown when it is fine too, so a check that found all storage loaded still says so
  $ub = @(Get-GmsaUnavailableBanks $Facts)
  $allb = @(if ($Facts.Rec -and $Facts.Rec.PSObject.Properties.Name -contains 'Banks') { @($Facts.Rec.Banks) | Where-Object { $_ } })
  if ($rs -and $allb -and $rs.State -eq 'Running' -and -not ($isFo -and -not $foCovering)) {
    $ms = [pscustomobject]@{ DisplayName = 'Milestone XProtect media storage'; State = [string]$rs.State; StartMode = [string]$rs.StartMode; StartName = [string]$rs.StartName }
    if ($ub) {
      $r = & $row $ms 'recorder storage' (& $sec $Facts.Secrets.Recording) 'BROKEN' ("storage not loaded at its last start: $(@($ub | ForEach-Object { "'$($_.Name)' ($($_.Path))" }) -join ', ') (log $(Format-GmsaUtc (ConvertFrom-GmsaUtc $ub[0].Time))) -- NOT RECORDING there; its account most likely lacks rights on the folder") 'storage'
      $r | Add-Member -NotePropertyName Paths -NotePropertyValue @($ub | ForEach-Object { [string]$_.Path } | Sort-Object -Unique)
      $r | Add-Member -NotePropertyName Short -NotePropertyValue "$($ub.Count) of $($allb.Count) storage(s) NOT loaded at its last start (log $(Format-GmsaUtc (ConvertFrom-GmsaUtc $ub[0].Time))) -- NOT RECORDING there; its account most likely lacks rights on the folder"
      $r | Add-Member -NotePropertyName Lines -NotePropertyValue @($allb | ForEach-Object { "$(if ($_.Available) { 'loaded    ' } elseif (Test-GmsaPathProtected ([string]$_.Path)) { 'PROTECTED ' } else { 'NOT LOADED' }) '$($_.Name)'  $($_.Path)" })
      $rows += $r
    } else {
      $pb = @(Get-GmsaUnavailableBanks $Facts -Protected)
      $pn = if ($pb) { "; $($pb.Count) on a protected path not loaded (skipped: $(@($pb | ForEach-Object { $_.Path }) -join ', '))" } else { '' }
      $r = & $row $ms 'recorder storage' (& $sec $Facts.Secrets.Recording) 'OK' "$($allb.Count - $pb.Count) storage(s) loaded at its last start: $(@($allb | Where-Object { $_.Available } | ForEach-Object { "'$($_.Name)' ($($_.Path))" }) -join ', ')$pn" 'none'
      $r | Add-Member -NotePropertyName Short -NotePropertyValue "$($allb.Count - $pb.Count) storage(s) loaded at its last start$(if ($pb) { "; $($pb.Count) protected (skipped)" })"
      $r | Add-Member -NotePropertyName Lines -NotePropertyValue @($allb | ForEach-Object { "$(if ($_.Available) { '' } else { 'PROTECTED  ' })'$($_.Name)'  $($_.Path)" })
      $rows += $r
    }
  }
  if ($dcs) {
    $ok = Get-GmsaLineTime $Facts.Dc.Ok; $re = Get-GmsaLineTime $Facts.Dc.Retry
    $s3 = & $sec $Facts.Secrets.DataCollector
    if ($dcs.State -eq 'Running') {
      if ($re -and (-not $ok -or $re -gt $ok)) { $rows += & $row $dcs 'data collector' $s3 'BROKEN' "keeps retrying its registration (log $(Format-GmsaUtc $re))" $fixBroken }
      elseif ($ok -and ($now - $ok).TotalMinutes -le $script:GmsaRegStale) { $rows += & $row $dcs 'data collector' $s3 'OK' "reporting to the Management Server (log $(Format-GmsaUtc $ok))" 'none' }
      elseif (& $young $dcs) { $rows += & $row $dcs 'data collector' $s3 'STARTING' 'started less than 3 minutes ago: check again' 'none' }
      else { $rows += & $row $dcs 'data collector' $s3 'NO EVIDENCE' "running, but nothing reported for $($script:GmsaRegStale)+ minutes$(if ($ok) { " (last $(Format-GmsaUtc $ok))" })" $fixBroken }
    } elseif ($dcs.StartMode -eq 'Disabled') { $rows += & $row $dcs 'data collector' $s3 'DISABLED' 'disabled: not started by gmsactl' 'none' }
    else { $rows += & $row $dcs 'data collector' $s3 'STOPPED' "$($dcs.State) ($($dcs.StartMode))" 'start' }
  }
  return $rows
}

# "Log on as a service" for each account the host's Milestone services run as. Pure. A right granted to NT SERVICE\ALL
# SERVICES (S-1-5-80-0) covers every service logon (observed in testing: with the gMSA dropped from the list but ALL SERVICES
# kept, the service still started); a group the account is in counts too. When Group Policy defines the right, the list on the
# host IS that policy's list: a local grant lasts only until the next refresh.
function Get-GmsaLogonRightRows { param([object]$Facts, [string]$Server, [object[]]$OldInfo = @(), [object[]]$DomainGroups = @())
  $allow = @($Facts.Allow); $deny = @($Facts.Deny)
  $gpo = [string]$Facts.AllowGpo
  # the policy's own list decides what survives a refresh; without a defining GPO the local list is the policy
  $policy = if ($gpo -and $Facts.PSObject.Properties.Name -contains 'GpoAllow' -and @($Facts.GpoAllow).Count) { @($Facts.GpoAllow) } else { $allow }
  # domain groups in the policy that an old service account of this host is in: joining one makes the gMSA covered
  $via = @(foreach ($o in @($OldInfo)) { foreach ($sid in @($o.GroupSids)) { if ($policy -contains $sid) { $DomainGroups | Where-Object { $_.Sid -eq $sid } } } }) | Sort-Object Sid -Unique
  @(foreach ($a in @($Facts.Accounts)) {
      $ids = @(@([string]$a.Sid) + @(if ($a.PSObject.Properties.Name -contains 'GroupSids') { @($a.GroupSids) }) | Where-Object { $_ })
      $svc = @($a.Services | ForEach-Object { $_ -replace '^Milestone XProtect ', '' }) -join ', '
      $fail = @($Facts.Events | Where-Object { [string]$_.Text -match [regex]::Escape(([string]$a.Account -split '\\')[-1]) }) | Select-Object -Last 1
      $failTxt = if ($fail) { "; logon failure logged $(Format-GmsaUtc (ConvertFrom-GmsaUtc $fail.Time)) (event 7041)" } else { '' }
      $inPolicy = [bool](@($ids | Where-Object { $policy -contains $_ }) -or $policy -contains 'S-1-5-80-0')
      $inNow = [bool](@($ids | Where-Object { $allow -contains $_ }) -or $allow -contains 'S-1-5-80-0')
      $base = [pscustomobject]@{ Server = $Server; Role = 'logon right'; Service = "Log on as a service: $($a.Account)"; State = ''; StartMode = ''; Account = [string]$a.Account; Secret = 'n/a'; Result = ''; Detail = ''; Action = 'none'
                                 Sid = [string]$a.Sid; JoinSids = @($via | ForEach-Object { $_.Sid }); JoinNames = @($via | ForEach-Object { $_.Name }); Gpo = $gpo }
      $join = if ($via) { " -- $(@($via | ForEach-Object { $_.Name }) -join ', ') holds it in that policy and the old service account is a member: adding $($a.Account) there makes it permanent" } else { '' }
      if (@($ids | Where-Object { $deny -contains $_ })) { $base.Result = 'BROKEN'; $base.Detail = "denied 'Log on as a service' $(if ($Facts.DenyGpo) { "by Group Policy '$($Facts.DenyGpo)'" } else { 'by local policy' }): $svc cannot start$failTxt" }
      elseif ($inPolicy) { $viaAll = -not @($ids | Where-Object { $policy -contains $_ })
                           $base.Result = 'OK'; $base.Detail = "holds 'Log on as a service' ($(if ($gpo) { "Group Policy '$gpo' lists it" } else { 'local policy' })$(if ($viaAll) { ' through NT SERVICE\ALL SERVICES' }))$failTxt" }
      elseif ($inNow) { $base.Result = 'TEMPORARY'; $base.Action = $(if ($via) { 'join' } else { 'gpo' })
                        $base.Detail = "holds 'Log on as a service' only by a local grant: Group Policy '$gpo' does not list it and removes it at its next refresh; the next start of $svc after that fails$join$(if (-not $via) { ". Add it to that policy (or NT SERVICE\ALL SERVICES)" })" }
      else { $base.Result = 'BROKEN'; $base.Action = $(if ($via) { 'join' } else { 'grant' })
             $base.Detail = "lacks 'Log on as a service': $svc fail at their next start (Cannot start service; event 7041)$failTxt$(if ($gpo) { ". Group Policy '$gpo' sets that right without $($a.Account)$join$(if (-not $via) { ': add it there (or a group it is in, or NT SERVICE\ALL SERVICES) -- a local grant lasts only until the next policy refresh' })" })" }
      $base })
}

# The primaries a failover host can cover: its 1:1 partners, or the recorders of its failover group(s).
function Get-GmsaCoveredPrimaries { param([object]$Inventory, [string]$Failover)
  $k = Get-GmsaShortName $Failover
  $pools = @(@($Inventory.Pools) | Where-Object { @($_.Members | ForEach-Object { Get-GmsaShortName ([string]$_) }) -contains $k } | ForEach-Object { [string]$_.Name })
  $out = @(@($Inventory.Recorders) | Where-Object { (Get-GmsaShortName ([string]$_.FailoverPartner)) -eq $k -or ($_.FailoverPool -and $pools -contains [string]$_.FailoverPool) })
  $members = @($k); foreach ($p in @(@($Inventory.Pools) | Where-Object { $pools -contains [string]$_.Name })) { $members += @($p.Members | ForEach-Object { Get-GmsaShortName ([string]$_) }) }
  return [pscustomobject]@{ Primaries = $out; Pool = ($pools -join ', '); Members = @($members | Sort-Object -Unique) }
}

# Takeover test for a failover host: stop one covered primary's Recording Server, wait for a failover (this host,
# or another member of its group) to log "Recording server '...' started" for it, start the primary again.
# The takeover test, reported as it happens (one line every 35 s that only said "still waiting", then PROVEN,
# would read like three minutes without recording). From the failover's own log, on its own clock:
#   1 the primary's Recording Server stopped
#   2 which failover took over, and when ("New state: Failover")
#   3 the failover's Recording Server recording for it ("Recording server '<primary>' started"), held -HoldSec
#   4 the primary started again
#   5 the failover hands back ("returned from failover state": recordings handed back, its temporary database
#     closed), and the primary is recording again ("Recording server ... started" on the primary)
function Invoke-GmsaTakeoverTest {
  param([hashtable]$Provider, [object]$Inventory, [string]$Failover, [int]$TimeoutSec = 240, [int]$HoldSec = 30, [int]$ReturnTimeoutSec = 900)
  $c = Get-GmsaCoveredPrimaries $Inventory $Failover
  $cand = @($c.Primaries | Where-Object { (& $Provider.ServiceState $_.Host 'Milestone XProtect Recording Server') -eq 'Running' })
  if (-not $cand) { return [pscustomobject]@{ Result = 'NOT TESTED'; Detail = 'no recorder it covers is running now'; By = '' } }
  $p = $cand[0]; $pn = Get-GmsaShortName $p.Host
  $hm = { param($t) if ($t) { ([DateTime]$t).ToString('HH:mm:ss') + 'Z' } else { '?' } }
  Write-GmsaInfo "  takeover test for ${pn}$(if ($c.Pool) { " (failover group $($c.Pool): $($c.Members -join ', '))" } else { " (failover $($c.Members -join ', '))" }); its Recording Server is started again in every case"
  $t0 = Get-GmsaFailoverClocks -Provider $Provider -Members @($c.Members)
  $p0 = $null; try { $p0 = ConvertFrom-GmsaUtc (& $Provider.FailoverStatus $p.Host).NowUtc } catch {}
  Write-GmsaIntent "takeover:$(Get-GmsaShortName $Failover)" $p.Host 'takeover test (stop the primary''s Recording Server)'
  $by = ''; $why = ''; $took = $null; $rec = $null; $ok = $false
  try {
    $ts = Get-Date; $req = [DateTime]::UtcNow
    Write-GmsaInfo "  1/5 ${pn}: stopping its Recording Server ($(& $hm $req)); a failover takes over"
    if (-not (& $Provider.RecService $p.Host 'Stop')) { throw "${pn}: its Recording Server did not stop" }
    Write-GmsaInfo "      ${pn}: stopped after $([int]((Get-Date) - $ts).TotalSeconds) s"
    $note = 0
    do {
      & $Provider.Sleep 5
      foreach ($m in @($c.Members | Where-Object { $t0.ContainsKey($_) })) {
        if ($by -and $m -ne $by) { continue }
        try { $s = & $Provider.FailoverStatus $m } catch { Write-GmsaTrace "${m}: failover state not read: $($_.Exception.Message)"; continue }
        $fo = ConvertFrom-GmsaUtc $s.FailoverUtc
        if (-not $by -and $fo -and $fo -ge $t0[$m]) {
          $by = $m; $took = $fo
          Write-GmsaOk "  2/5 $m took over $pn at $(& $hm $fo) ($m's clock), $([int][Math]::Max(0, ($fo - $t0[$m]).TotalSeconds - 2)) s after the stop began" }
        if ($by -eq $m) {
          $rs = ConvertFrom-GmsaUtc $s.RecStartedUtc; $rb = ConvertFrom-GmsaUtc $s.RecBrokenUtc
          if ($rb -and $rb -ge $t0[$m] -and (-not $rs -or $rb -ge $rs)) { $why = "${m}: its Recording Server: $($s.RecBrokenText) ($(& $hm $rb))"; break }
          if ($rs -and $rs -ge $t0[$m]) { $rec = $rs; Write-GmsaOk "  3/5 $m recording for $pn since $(& $hm $rs)$(if ($s.RecStartedAs) { " (as '$($s.RecStartedAs)')" })"; break }
        }
      }
      $secs = [int]((Get-Date) - $ts).TotalSeconds
      if (-not $rec -and -not $why -and $secs - $note -ge 20) { $note = $secs
        Write-GmsaInfo $(if ($by) { "  ... $by took over; its Recording Server has not started recording for $pn yet ($secs s)" } else { "  ... no failover has taken over $pn yet ($secs s) -- $pn is not recording meanwhile" }) }
    } while (-not $rec -and -not $why -and ((Get-Date) - $ts).TotalSeconds -lt $TimeoutSec)
    if ($rec -and $HoldSec -gt 0) { Write-GmsaInfo "  recording on $by for $HoldSec s, then $pn takes back"; & $Provider.Sleep $HoldSec }
  } finally {
    $ok = & $Provider.RecService $p.Host 'Start'
    if ($ok) { Write-GmsaOk "  4/5 ${pn}: Recording Server started again at $(& $hm ([DateTime]::UtcNow))" } else { Write-GmsaFail "  ${pn}: its Recording Server did not start again -- check it NOW" }
  }
  if ($rec -and $ok) {
    Wait-GmsaFailoverReturn -Provider $Provider -Members @($by) -Since @{ $by = $t0[$by] } -TimeoutSec $ReturnTimeoutSec -FallbackSec 0 -For $pn
    $again = $null
    for ($i = 0; $i -lt 24 -and -not $again; $i++) {
      try { $ps = & $Provider.FailoverStatus $p.Host; $r0 = ConvertFrom-GmsaUtc $ps.RecStartedUtc; if ($r0 -and (-not $p0 -or $r0 -ge $p0)) { $again = $r0 } } catch {}
      if (-not $again) { & $Provider.Sleep 5 } }
    if ($again) { Write-GmsaOk "  5/5 $pn recording again since $(& $hm $again)" } else { Write-GmsaWarn "  5/5 ${pn}: running, but no 'Recording server ... started' in its log yet -- menu 15 checks it again" }
  }
  if ($rec) { $r = [pscustomobject]@{ Result = 'PROVEN'; Detail = "$by took over $pn at $(& $hm $took) and recorded for it from $(& $hm $rec)"; By = $by } }
  elseif ($why) { $r = [pscustomobject]@{ Result = 'FAILED'; Detail = "takeover for $pn failed: $why"; By = '' } }
  elseif ($by) { $r = [pscustomobject]@{ Result = 'FAILED'; Detail = "$by took over $pn at $(& $hm $took) but its Recording Server did not start recording within $TimeoutSec s"; By = '' } }
  else { $r = [pscustomobject]@{ Result = 'FAILED'; Detail = "no failover took over $pn within $TimeoutSec s"; By = '' } }
  Write-GmsaResult "takeover:$(Get-GmsaShortName $Failover)" $p.Host 'takeover test (stop the primary''s Recording Server)' $(if ($r.Result -eq 'PROVEN') { 'OK' } else { 'FAILED' }) @{ detail = $r.Detail }
  return $r
}

# The /register task runs under the server admin account and needs its password: asked for once, when first needed.
function Request-GmsaHostPasswordNow { param([hashtable]$Provider, [string]$Why)
  if (-not $Provider.ContainsKey('HostPassword') -or (& $Provider.HostPassword)) { return }
  if (-not (Test-GmsaInteractive)) { throw "$Why runs as a scheduled task on the server, which needs the server admin account with its password: run with -HostCredential" }
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $c = Read-GmsaCredential "Server admin account for $Why (local administrator on the Milestone servers; never stored)" $me
  if (-not $c) { throw 'no server admin account given' }
  & $Provider.SetHostCred (Confirm-GmsaDomainPassword $c 'server admin')
}

# Why services are not running, from the host's event logs ("<service>: <cause>; ..."), or the hint where to look.
function Get-GmsaFailureCauseText { param([hashtable]$Provider, [string]$Computer, [string[]]$Names)
  $c = @{}; if ($Provider.ContainsKey('ServiceFailureCause')) { try { $c = & $Provider.ServiceFailureCause $Computer @($Names) } catch { Write-GmsaTrace "${Computer}: failure causes not read: $($_.Exception.Message)" } }
  $t = @(foreach ($n in @($Names)) { $x = if ($c.ContainsKey($n)) { [string]$c[$n] } else { '' }; "$($n -replace '^Milestone XProtect ', ''): $(if ($x) { $x } else { 'no reason in the event logs of the last 3 days' })" })
  return ($t -join '; ')
}

function Write-GmsaRegRow { param([object]$Row)
  $lvl = switch ($Row.Result) { 'OK' { 'ok' } 'PROVEN' { 'ok' } 'STARTING' { 'info' } 'DISABLED' { 'info' } 'STOPPED' { 'warn' } 'NOT PROVEN' { 'warn' } 'NO EVIDENCE' { 'warn' } 'TEMPORARY' { 'warn' } default { 'fail' } }
  $short = $Row.PSObject.Properties.Name -contains 'Short' -and $Row.Short -and $Row.Detail -notmatch '\(was: '
  Write-GmsaLine $lvl ("  {0,-12} {1}: {2}" -f $Row.Result, ($Row.Service -replace '^Milestone XProtect ', ''), $(if ($short) { $Row.Short } else { $Row.Detail }))
  if ($short -and $Row.PSObject.Properties.Name -contains 'Lines') { Write-GmsaSubLines @($Row.Lines) 15 }
}

function Invoke-GmsaRegistration {
  param([hashtable]$Provider, [object]$Inventory, [string]$WorkDir, [string[]]$Hosts = @(), [switch]$Interactive, [switch]$Yes, [switch]$NoFix)
  $ms = [string]$Inventory.ManagementServer
  Write-GmsaHeading "Registration: $ms"
  $targets = @(@($Inventory.Hosts) | Where-Object { @(Get-GmsaMilestoneServices $_ | Where-Object { [string]$_.DisplayName -match 'Recording Server|Failover Server|Data Collector' }).Count -or -not $_.Reachable })
  if (@($Hosts)) { $want = @($Hosts | ForEach-Object { Get-GmsaShortName $_ }); $targets = @($targets | Where-Object { $want -contains (Get-GmsaShortName $_.Host) }) }
  $all = @(); $fixed = 0; $left = 0
  if ($Provider.ContainsKey('Prefetch') -and @($targets).Count -gt 1) { Write-GmsaInfo "reading $(@($targets).Count) host(s) in parallel (up to 20 at a time)..."; & $Provider.Prefetch @('Registration', 'LogonRight') @($targets | ForEach-Object { Get-GmsaShortName $_.Host }) @{} }
  foreach ($h in $targets) {
    $name = Get-GmsaShortName $h.Host
    $mgmt = [bool]($h.PSObject.Properties.Name -contains 'ColocatedMgmt' -and $h.ColocatedMgmt)
    Write-GmsaInfo "${name}:"
    try { $f = & $Provider.RegistrationFacts $name } catch {
      Write-GmsaFail "  not read: $($_.Exception.Message)"
      $all += [pscustomobject]@{ Server = $name; Role = ''; Service = '(host)'; Result = 'UNREACHABLE'; Detail = $_.Exception.Message; Action = 'none'; Reached = $false }; $left++; continue }
    $rows = @(Get-GmsaRegistrationVerdict -Facts $f -Server $name -ManagementHost:$mgmt)
    $lr = @(); if ($Provider.ContainsKey('LogonRightFacts')) { try { $lf = & $Provider.LogonRightFacts $name
      # the host's earlier service accounts (status report): a group they hold the right through is offered for the gMSA
      $prev = @(Read-GmsaStatusRows (Get-GmsaStatusPath $WorkDir 'services') | Where-Object { (Get-GmsaShortName ([string]$_.Server)) -eq $name -and $_.AccountBefore } |
                ForEach-Object { @(([string]$_.AccountBefore) -split ';') } | Where-Object { $_ -and (Get-GmsaAccountKind $_ $name) -eq 'DomainUser' } | Sort-Object -Unique)
      $oi = @(); $dg = @()
      if ($lf.AllowGpo -and $prev -and $Provider.ContainsKey('RightAccounts')) { $oi = @(& $Provider.RightAccounts $prev)
        $pol = if ($lf.PSObject.Properties.Name -contains 'GpoAllow' -and @($lf.GpoAllow).Count) { @($lf.GpoAllow) } else { @($lf.Allow) }
        if ($Provider.ContainsKey('DomainGroups')) { $dg = @(& $Provider.DomainGroups $pol) } }
      $lr = @(Get-GmsaLogonRightRows -Facts $lf -Server $name -OldInfo $oi -DomainGroups $dg) } catch { Write-GmsaTrace "${name}: logon right not read: $($_.Exception.Message)" } }
    $rows = @($lr) + @($rows)
    foreach ($r in $rows) { Write-GmsaRegRow $r }
    if ($NoFix) { $all += $rows; $left += @($rows | Where-Object { $_.Action -ne 'none' }).Count; continue }
    # 0. an account without "Log on as a service": nothing of it starts until it has the right.
    #    Through the group the old account holds it from (permanent), else a local grant (temporary under a GPO)
    foreach ($r in @($rows | Where-Object { $_.Action -eq 'join' })) {
      Write-GmsaInfo "  fix: add $($r.Account) to $(@($r.JoinNames) -join ', ') (Group Policy '$($r.Gpo)' grants 'Log on as a service' to it), and grant it locally so its services start now"
      if ($Yes -or ($Interactive -and (Confirm-GmsaAction "  Add $($r.Account) to $(@($r.JoinNames) -join ', ') now?  Enter leaves it." -Word 'YES'))) {
        Write-GmsaIntent "logonright:$name" $name "add $($r.Account) to $(@($r.JoinNames) -join ', ') (Log on as a service)"
        try { $l = @(& $Provider.JoinLogonGroups ([pscustomobject]@{ Gmsa = $r.Account; GroupSids = @($r.JoinSids) }))
              $g = & $Provider.GrantServiceLogon $name $r.Sid
              Write-GmsaResult "logonright:$name" $name "add $($r.Account) to $(@($r.JoinNames) -join ', ') (Log on as a service)" 'OK' @{ detail = (@($l) + "local grant: $g") -join '; ' }
              $r.Result = 'OK'; $r.Detail = "$(@($l) -join '; ') $(Format-GmsaUtc ([DateTime]::UtcNow)); granted locally meanwhile (the policy covers it once the host's DC has the membership) (was: $($r.Detail))"; $r.Action = 'none'
              foreach ($x in $l) { Write-GmsaOk "  $x" }; $fixed++ }
        catch { Write-GmsaResult "logonright:$name" $name "add $($r.Account) to $(@($r.JoinNames) -join ', ') (Log on as a service)" 'FAILED' @{ reason = $_.Exception.Message }; Write-GmsaFail "  $($_.Exception.Message)" }
      } else { Write-GmsaInfo "  ${name}: left as it is" }
    }
    foreach ($r in @($rows | Where-Object { $_.Action -eq 'grant' })) {
      $tmp = [string]$r.Detail -match 'Group Policy'
      Write-GmsaInfo "  fix: grant 'Log on as a service' to $($r.Account) on $name now$(if ($tmp) { ' -- TEMPORARY: the Group Policy named above takes it away at its next refresh; services started meanwhile keep running, the next restart after that fails again' })"
      if ($Yes -or ($Interactive -and (Confirm-GmsaAction "  Grant 'Log on as a service' to $($r.Account) on $name now?  Enter leaves it." -Word 'GRANT'))) {
        Write-GmsaIntent "logonright:$name" $name "grant Log on as a service to $($r.Account)"
        try { $g = & $Provider.GrantServiceLogon $name $r.Sid
              Write-GmsaResult "logonright:$name" $name "grant Log on as a service to $($r.Account)" 'OK' @{ detail = $g }
              $r.Result = $(if ($tmp) { 'TEMPORARY' } else { 'OK' }); $r.Detail = "granted locally $(Format-GmsaUtc ([DateTime]::UtcNow))$(if ($tmp) { '; still missing from the Group Policy: add it there' }) (was: $($r.Detail))"; $r.Action = $(if ($tmp) { 'gpo' } else { 'none' })
              Write-GmsaOk "  $($r.Account): $g"; $fixed++ }
        catch { Write-GmsaResult "logonright:$name" $name "grant Log on as a service to $($r.Account)" 'FAILED' @{ reason = $_.Exception.Message }; Write-GmsaFail "  $($_.Exception.Message)" }
      } else { Write-GmsaInfo "  ${name}: left as it is" }
    }
    # 0b. storage the Recording Server could not open: Modify for its account on those folders, then restart it
    foreach ($r in @($rows | Where-Object { $_.Action -eq 'storage' })) {
      Write-GmsaInfo "  fix: grant $($r.Account) Modify on $(@($r.Paths) -join ', ') (inherited below), then restart the Recording Server so it opens the storage$(if (-not @($rows | Where-Object { $_.Role -eq 'failover recorder' })) { ' -- its failover covers it while it restarts' })"
      if ($Yes -or ($Interactive -and (Confirm-GmsaAction "  Grant and restart on $name now?  Enter leaves it." -Word 'GRANT'))) {
        Write-GmsaIntent "storage:$name" $name "grant $($r.Account) Modify on local storage; restart Recording Server"
        try { $l = @(& $Provider.GrantLocalStorage $name $r.Account @($r.Paths)); foreach ($x in $l) { Write-GmsaInfo "    $x" }
              $l += @(& $Provider.RestartServices $name @('Milestone XProtect Recording Server')); & $Provider.Sleep 20
              $after = @(Get-GmsaUnavailableBanks (& $Provider.RegistrationFacts $name))
              if ($after) { throw "still not loaded after the grant and restart: $(@($after | ForEach-Object { $_.Path }) -join ', ') -- check the folder's permissions and the disk" }
              Write-GmsaResult "storage:$name" $name "grant $($r.Account) Modify on local storage; restart Recording Server" 'OK' @{ detail = ($l -join '; ') }
              $r.Result = 'OK'; $r.Detail = "storage loaded after the grant and restart $(Format-GmsaUtc ([DateTime]::UtcNow)) (was: $($r.Detail))"; $r.Action = 'none'; Write-GmsaOk "  ${name}: storage loaded"; $fixed++ }
        catch { Write-GmsaResult "storage:$name" $name "grant $($r.Account) Modify on local storage; restart Recording Server" 'FAILED' @{ reason = $_.Exception.Message }; Write-GmsaFail "  $($_.Exception.Message)" }
      } else { Write-GmsaInfo "  ${name}: left as it is" }
      # a path whose write access was taken away on purpose: mark it once, never retried
      if ($r.Result -ne 'OK' -and $Interactive -and $script:GmsaProtectedFile -and (Confirm-GmsaAction "  Mark $(@($r.Paths) -join ', ') PROTECTED (write access removed on purpose; skipped from now on)?  Enter leaves it." -Word 'PROTECT')) {
        $m = @(Add-GmsaProtectedPath @($r.Paths) "marked in register on $name"); if ($m) { Write-GmsaOk "  PROTECTED: $($m -join ', ') ($($script:GmsaProtectedFile))"; $r.Result = 'OK'; $r.Action = 'none'; $r.Detail = "protected path(s), skipped (was: $($r.Detail))" } }
    }
    # 1. broken registration: /register, then restart what was broken (a standby recorder is left to its Failover Server)
    $broken = @($rows | Where-Object { $_.Action -eq 'register' })
    if ($broken) {
      $restart = @($broken | Where-Object { -not ($_.Role -eq 'failover recorder' -and $_.State -ne 'Running') } | ForEach-Object { $_.Service })
      $restart += @($rows | Where-Object { $_.Action -eq 'start' -and $restart -notcontains $_.Service } | ForEach-Object { $_.Service })
      Write-GmsaInfo "  fix: ServerConfigurator /register as the server admin, then restart: $(if ($restart) { $restart -join ', ' } else { 'nothing (the standby recorder is started by its Failover Server)' })"
      if (@($restart | Where-Object { $_ -match 'Recording Server' }) -and -not @($rows | Where-Object { $_.Role -eq 'failover recorder' })) { Write-GmsaWarn '  its Recording Server restarts: its failover (if any) records meanwhile' }
      if ($Yes -or ($Interactive -and (Confirm-GmsaAction "  Re-register $name now?  Enter leaves it as it is." -Word 'REGISTER'))) {
        Write-GmsaIntent "register:$name" $name 'ServerConfigurator /register' @{ restart = ($restart -join '; ') }
        try { Request-GmsaHostPasswordNow $Provider 'ServerConfigurator /register'; $lines = @(& $Provider.Register $name $restart); foreach ($l in $lines) { Write-GmsaInfo "    $l" }
              Write-GmsaResult "register:$name" $name 'ServerConfigurator /register' 'OK' @{ detail = ($lines -join ' | ') } }
        catch { Write-GmsaResult "register:$name" $name 'ServerConfigurator /register' 'FAILED' @{ reason = $_.Exception.Message }; Write-GmsaFail "  $($_.Exception.Message)" }
        $rows = @($lr) + @(Get-GmsaRegistrationVerdict -Facts (& $Provider.RegistrationFacts $name) -Server $name -ManagementHost:$mgmt)
        Write-GmsaInfo '  after:'; foreach ($r in @($rows | Where-Object Role -ne 'logon right')) { Write-GmsaRegRow $r }
        if (-not @($rows | Where-Object { $_.Action -eq 'register' })) { $fixed++ }
      } else { Write-GmsaInfo "  ${name}: left as it is" }
    }
    # 2. stopped services whose registration looks fine: ask to start them
    $stopped = @($rows | Where-Object { $_.Action -eq 'start' })
    if ($stopped) {
      $names = @($stopped | ForEach-Object { $_.Service })
      $go = $Yes -or ($Interactive -and ((Read-GmsaAnswer "  Start $(@($names | ForEach-Object { $_ -replace '^Milestone XProtect ', '' }) -join ', ') on $name now? (y/N)" 'n') -match '^(y|yes)$'))
      if ($go) {
        Write-GmsaIntent "start:$name" $name 'start stopped Milestone services' @{ services = ($names -join '; ') }
        $lines = @(& $Provider.StartServices $name $names); foreach ($l in $lines) { Write-GmsaInfo "    $l" }
        & $Provider.Sleep 60
        $rows = @($lr) + @(Get-GmsaRegistrationVerdict -Facts (& $Provider.RegistrationFacts $name) -Server $name -ManagementHost:$mgmt)
        $still = @($rows | Where-Object { $names -contains $_.Service -and $_.State -ne 'Running' })
        Write-GmsaResult "start:$name" $name 'start stopped Milestone services' $(if ($still) { 'FAILED' } else { 'OK' }) @{ detail = (@($rows | Where-Object { $names -contains $_.Service } | ForEach-Object { "$($_.Service)=$($_.State)/$($_.Result)" }) -join '; ') }
        Write-GmsaInfo '  after:'; foreach ($r in @($rows | Where-Object { $names -contains $_.Service })) { Write-GmsaRegRow $r }
        if ($still) { $why = Get-GmsaFailureCauseText $Provider $name @($still | ForEach-Object { $_.Service })
                      Write-GmsaFail "  still stopped a minute after start: $why"
                      foreach ($r in $still) { $r.Detail = "$($r.Detail) -- start attempted $(Format-GmsaUtc ([DateTime]::UtcNow)), still stopped: $(Get-GmsaFailureCauseText $Provider $name @($r.Service))" } } else { $fixed++ }
      } else { Write-GmsaInfo "  ${name}: left stopped" }
    }
    # 3. a standby recorder with no takeover since its registration: offer the takeover test
    $np = @($rows | Where-Object { $_.Action -eq 'test' })
    if ($np -and -not @($rows | Where-Object { $_.Role -eq 'failover' -and $_.Result -ne 'OK' })) {
      $cv = Get-GmsaCoveredPrimaries $Inventory $name
      if (-not $cv.Primaries) { Write-GmsaWarn "  no recorder in the inventory uses $name as its failover: the takeover test cannot run" }
      else {
        Write-GmsaInfo "  test: stop one recorder it covers ($(@($cv.Primaries | ForEach-Object { Get-GmsaShortName $_.Host }) -join ', ')) for up to 4 minutes; a failover records for it; then it is started again"
        if ($Interactive -and (Confirm-GmsaAction "  Run the takeover test for $name now?  Enter skips it." -Word 'TEST')) {
          $t = Invoke-GmsaTakeoverTest -Provider $Provider -Inventory $Inventory -Failover $name
          $lvl = if ($t.Result -eq 'PROVEN') { 'ok' } else { 'fail' }; Write-GmsaLine $lvl "  takeover test: $($t.Result): $($t.Detail)"
          if ($t.Result -eq 'PROVEN') {
            if ($t.By -eq $name) { foreach ($r in $np) { $r.Result = 'PROVEN'; $r.Detail = "standby; takeover test passed $(Format-GmsaUtc ([DateTime]::UtcNow)): $($t.Detail)"; $r.Action = 'none' }; $fixed++ }
            else { foreach ($r in $np) { $r.Detail += "; takeover test: $($t.Detail) -- $($t.By) took it, not $name (its failover group chose)" }
                   $o = @($all | Where-Object { $_.Server -eq $t.By -and $_.Role -eq 'failover recorder' }); foreach ($r in $o) { $r.Result = 'PROVEN'; $r.Detail = "standby; takeover test passed: $($t.Detail)"; $r.Action = 'none' } }
          } else { foreach ($r in $np) { $r.Result = 'FAILED'; $r.Detail = "takeover test: $($t.Detail)"; $r.Action = 'register' } }
        }
      }
    }
    $all += $rows
    $left += @($rows | Where-Object { $_.Action -ne 'none' }).Count
  }
  $path = Join-Path (Get-GmsaLogDir $WorkDir) 'gmsactl-registration.csv'
  $out = @($all | ForEach-Object { $_ | Add-Member -NotePropertyName ManagementServer -NotePropertyValue $ms -Force -PassThru })
  $p = Save-GmsaStatusRows -Path $path -Columns $script:GmsaRegColumns -Key @('ManagementServer', 'Server', 'Service') -Rows $out -SortBy @('ManagementServer', 'Server', 'Service')
  $cnt = @($out | Group-Object Result | ForEach-Object { "$($_.Count) $($_.Name)" }) -join ', '
  Write-GmsaInfo "registration report: $p ($cnt)"
  return [pscustomobject]@{ Rows = $out; Fixed = $fixed; Open = $left }
}
