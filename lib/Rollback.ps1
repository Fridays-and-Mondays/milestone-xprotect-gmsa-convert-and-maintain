# gmsactl -- rollback of a failed conversion.
#
# A host whose conversion failed with its services on the gMSA and stopped can be put back on its old
# account(s). Offered at the end of an interactive apply (Enter declines: the host stays as it is, for the next
# run or for troubleshooting by hand) and as the rollback command.
#
# What it does, per host:
#   1. over WinRM: stops the Milestone services on the gMSA, moves each back to the account it ran as before
#      (AccountBefore in the status report; its password typed and checked against the domain once, passed only
#      into the WinRM session), and sets the components' client secrets aside (<file>.gmsa-failed-<time>)
#   2. as the server admin, in the same scheduled task the conversion uses: ServerConfigurator /register, then
#      the automatic services started; each one's state, its new secret and the recorder's last log line reported
# The secret from before the conversion is NOT restored: in testing, a Recording Server put back on its old
# account with its old secret ran but stayed offline ("its registration to the management server is broken")
# -- the conversion's /register had replaced the registration. A fresh /register under the old account, run by
# the server admin, brought it back ("Recording server ... started"). The gMSA, its group and the file-server
# rights stay; the next apply converts the host again.

# Start settings (svc-startup step): what each service had before gmsactl first changed it, kept per host in the
# work folder (<host>.startup-before.json) so that a rollback puts it back. A later run never overwrites a service
# already recorded: the first values are the ones from before gmsactl.
function Get-GmsaStartupBeforePath { param([string]$WorkDir, [string]$Computer) return (Join-Path (Get-GmsaLogDir $WorkDir) ((Get-GmsaSafeName (Get-GmsaShortName $Computer)) + '.startup-before.json')) }
function Read-GmsaStartupBefore { param([string]$WorkDir, [string]$Computer)
  $p = Get-GmsaStartupBeforePath $WorkDir $Computer
  if (-not (Test-Path $p)) { return @() }
  # assigned first: Windows PowerShell 5.1's ConvertFrom-Json writes a JSON array to the pipeline as ONE object,
  # so piping it straight into Where-Object would return a single item holding every row
  try { $j = Get-Content -Raw $p | ConvertFrom-Json; return @($j | Where-Object { $_ }) } catch { return @() }
}
function Save-GmsaStartupBefore { param([string]$WorkDir, [string]$Computer, [object[]]$Rows)
  $have = @(Read-GmsaStartupBefore $WorkDir $Computer)
  $add = @(@($Rows) | Where-Object { $_ -and $_.Result -eq 'OK' -and $_.Before } | ForEach-Object {
      $b = $_.Before; [pscustomobject][ordered]@{ DisplayName = [string]$b.DisplayName; StartMode = [string]$b.StartMode; Delayed = [bool]$b.Delayed; Reset = [int64]$b.Reset; Actions = [string]$b.Actions } })
  $add = @($add | Where-Object { $n = $_.DisplayName; -not @($have | Where-Object { [string]$_.DisplayName -eq $n }).Count })
  if (-not $add) { return }
  ConvertTo-Json -InputObject @(@($have) + @($add)) -Depth 4 | Set-Content -Path (Get-GmsaStartupBeforePath $WorkDir $Computer) -Encoding UTF8
}
# Puts back the recorded start settings of a rolled-back host. Never fails the rollback: a problem is a warning.
function Restore-GmsaStartupIfSaved { param([hashtable]$Provider, [string]$WorkDir, [string]$Computer)
  $before = @(Read-GmsaStartupBefore $WorkDir $Computer)
  if (-not $before -or -not $Provider.ContainsKey('Startup')) { return }
  try {
    $rows = @(& $Provider.Startup $Computer 'restore' @($before | ForEach-Object { [string]$_.DisplayName }) $before)
    $bad = @($rows | Where-Object { $_.Result -eq 'FAILED' })
    if ($bad) { Write-GmsaWarn "  ${Computer}: start settings not all put back: $(@($bad | ForEach-Object { "$($_.DisplayName): $($_.Detail)" }) -join '; ')"; return }
    Remove-Item (Get-GmsaStartupBeforePath $WorkDir $Computer) -ErrorAction SilentlyContinue
    Write-GmsaInfo "  ${Computer}: start type and recovery actions put back as they were before gmsactl ($(@($rows | Where-Object { $_.Result -eq 'RESTORED' }).Count) service(s))"
  } catch { Write-GmsaWarn "  ${Computer}: start settings not put back: $($_.Exception.Message)" }
}

# Hosts whose conversion failed and left an automatic Milestone service stopped on the gMSA.
function Get-GmsaStoppedAfterFailure {
  param([hashtable]$Provider, [object]$Plan, [string]$WorkDir)
  $state = Get-GmsaStepState (Read-GmsaJournal (Get-GmsaJournalPath $WorkDir $Plan.ManagementServer)) $Plan.PlanId
  $out = @()
  foreach ($s in @($Plan.Steps | Where-Object { $_.Kind -in 'convert-failover', 'convert-wave' -and $state.ContainsKey($_.Id) -and $state[$_.Id] -eq 'FAILED' })) {
    $hs = if ($s.Kind -eq 'convert-wave') { @($s.Detail.Primaries | ForEach-Object { [pscustomobject]@{ Host = [string]$_.Host; Gmsa = [string]$_.Gmsa } }) } else { @([pscustomobject]@{ Host = [string]$s.Target; Gmsa = [string]$s.Detail.Gmsa }) }
    foreach ($h in $hs) {
      try { $acc = @(& $Provider.MilestoneAccounts $h.Host) } catch { continue }
      $down = @($acc | Where-Object { (Test-GmsaAccountIs ([string]$_.StartName) $h.Gmsa) -and $_.State -ne 'Running' -and (-not ($_.PSObject.Properties.Name -contains 'StartMode') -or [string]$_.StartMode -eq 'Auto') })
      if ($down) { $out += [pscustomobject]@{ Host = Get-GmsaShortName $h.Host; Gmsa = $h.Gmsa; Stopped = @($down | ForEach-Object { [string]$_.DisplayName }) } }
    }
  }
  return $out
}

# Put hosts back on their old accounts. -Ask: one typed ROLLBACK per host (Enter leaves it as it is).
# -OldCredential: credentials to use without asking (unattended, tests); others are asked for.
function Invoke-GmsaRollback {
  param([hashtable]$Provider, [object]$Plan, [object]$Inventory, [string]$WorkDir, [string[]]$Hosts, [switch]$Ask, [switch]$Yes, [pscredential[]]$OldCredential = @(), [switch]$NoAsk,
        [switch]$NetworkServiceFallback,
        [switch]$ForceNetworkService)      # rollback -RollbackToNetworkService: NETWORK SERVICE whatever passwords are known   # fire and forget: no password for the old account -> NETWORK SERVICE instead of staying stopped
  $ms = [string]$Inventory.ManagementServer
  $rows = @(Read-GmsaStatusRows (Get-GmsaStatusPath $WorkDir 'services') | Where-Object { (Get-GmsaServerKey ([string]$_.ManagementServer)) -eq (Get-GmsaServerKey $ms) })
  $creds = @{}; foreach ($c in @($OldCredential)) { $creds[$c.UserName.ToLowerInvariant()] = $c }
  $done = 0; $failed = 0; $res = @{}
  foreach ($h0 in @($Hosts)) {
    $h = Get-GmsaShortName $h0
    Write-GmsaHeading "Rollback: $h"
    $d = ($Plan.Decisions | Where-Object { (Get-GmsaShortName $_.Host) -eq $h } | Select-Object -First 1)
    $gmsa = if ($d -and $d.Gmsa) { [string]$d.Gmsa } else { '' }
    try { $acc = @(& $Provider.MilestoneAccounts $h) } catch { Write-GmsaFail "  ${h}: not read ($($_.Exception.Message)): nothing changed"; $failed++; continue }
    $items = @(); $missing = @()
    foreach ($a in $acc) {
      if (-not $gmsa -or -not (Test-GmsaAccountIs ([string]$a.StartName) $gmsa)) { continue }
      $row = ($rows | Where-Object { (Get-GmsaShortName ([string]$_.Server)) -eq $h -and [string]$_.Service -eq [string]$a.DisplayName } | Select-Object -First 1)
      $old = if ($row) { [string]$row.AccountBefore } else { '' }
      if (-not $old -or (Get-GmsaAccountKind $old $h) -notin 'DomainUser', 'LocalUser' -or (Test-GmsaAccountIs $old $gmsa)) { $missing += [string]$a.DisplayName; continue }
      $mode = if ($a.PSObject.Properties.Name -contains 'StartMode' -and $a.StartMode) { [string]$a.StartMode } else { 'Auto' }
      $items += [pscustomobject]@{ Service = [string]$a.DisplayName; Account = $old; State = [string]$a.State; StartMode = $mode }
    }
    # NETWORK SERVICE instead of the old account: when its password was not given, or its old
    # account is not known, running on Milestone's default account beats leaving the host stopped
    $noPw = @(@($items | ForEach-Object { $_.Account } | Sort-Object -Unique) | Where-Object { -not $creds.ContainsKey($_.ToLowerInvariant()) })
    if (($ForceNetworkService -or ($NetworkServiceFallback -and ($noPw -or $missing))) -and $Provider.ContainsKey('NetSvcFallback')) {
      $svcs = @($acc | Where-Object { $gmsa -and (Test-GmsaAccountIs ([string]$_.StartName) $gmsa) } | ForEach-Object { [string]$_.DisplayName })
      $rec = @($Inventory.Recorders | Where-Object { (Get-GmsaShortName $_.Host) -eq $h }) | Select-Object -First 1
      $paths = @(if ($rec) { @($rec.Storage) | Where-Object { $_.Path -and -not (Get-GmsaUncParts ([string]$_.Path)) } | ForEach-Object { ([string]$_.Path).TrimEnd('\') } | Sort-Object -Unique })
      $unc = @(if ($rec) { @($rec.Storage) | Where-Object { $_.Path -and (Get-GmsaUncParts ([string]$_.Path)) } | ForEach-Object { [string]$_.Path } })
      $why = if ($ForceNetworkService) { 'chosen with -RollbackToNetworkService' } elseif ($noPw) { "the password of $($noPw -join ', ') was not given" } else { "the old account of $($missing -join ', ') is not known" }
      Write-GmsaWarn "  ${h}: $why -- moving $($svcs -join ', ') to NETWORK SERVICE (Milestone's default account) instead of leaving them stopped"
      Write-GmsaIntent "rollback:$h" $h 'roll back to NETWORK SERVICE' @{ services = ($svcs -join '; '); why = $why }
      try {
        Request-GmsaHostPasswordNow $Provider 'the NETWORK SERVICE fallback (/register and start)'
        $lines = @(& $Provider.NetSvcFallback ([pscustomobject]@{ Host = $h; Services = $svcs; StoragePaths = $paths }) $Plan.Domain)
        foreach ($l in $lines) { Write-GmsaInfo "    $l" }
        $after = @(& $Provider.MilestoneAccounts $h)
        $isFo = [bool]@($after | Where-Object { $_.DisplayName -eq 'Milestone XProtect Failover Server' })
        $bad = @(foreach ($sv in $svcs) { $a = ($after | Where-Object { [string]$_.DisplayName -eq $sv } | Select-Object -First 1)
            $standby = $isFo -and $sv -match 'Recording Server'
            if (-not $a -or [string]$a.StartName -notmatch '(?i)networkservice|network service' -or (-not $standby -and $a.State -ne 'Running' -and -not ($a.PSObject.Properties.Name -contains 'StartMode' -and [string]$a.StartMode -ne 'Auto'))) { "$sv=$(if ($a) { "$($a.StartName)/$($a.State)" } else { 'missing' })" } })
        if ($bad) { throw "after the NETWORK SERVICE fallback: $($bad -join '; ')" }
        $tmp = ''
        if ($Provider.ContainsKey('LogonRightFacts')) { try { $lf = & $Provider.LogonRightFacts $h
          $pol = if ($lf.PSObject.Properties.Name -contains 'GpoAllow' -and @($lf.GpoAllow).Count) { @($lf.GpoAllow) } else { @() }
          if ($lf.AllowGpo -and $pol -and $pol -notcontains 'S-1-5-20' -and $pol -notcontains 'S-1-5-80-0') { $tmp = "Group Policy '$($lf.AllowGpo)' does not list NETWORK SERVICE for 'Log on as a service': the local grant lasts until its next refresh, and a later restart of these services fails -- convert the host again before then"; Write-GmsaWarn "  ${h}: $tmp" } } catch {} }
        $note = "NETWORK SERVICE ($why)$(if ($tmp) { "; $tmp" })$(if ($unc) { "; file-server archives $($unc -join ', ') need the computer account $h`$ -- not granted, unreachable until converted again" })"
        Write-GmsaResult "rollback:$h" $h 'roll back to NETWORK SERVICE' 'OK' @{ reason = $note; detail = (@($lines) -join ' | ') }
        Write-GmsaOk "  ${h}: running on NETWORK SERVICE"; if ($unc) { Write-GmsaWarn "  ${h}: archives on file servers ($($unc -join ', ')) are not reachable as its computer account until it is converted again" }
        Restore-GmsaStartupIfSaved $Provider $WorkDir $h
        $done++; $res[$h] = "OK (NETWORK SERVICE: $why)"
      } catch { Write-GmsaResult "rollback:$h" $h 'roll back to NETWORK SERVICE' 'FAILED' @{ reason = $_.Exception.Message }; Write-GmsaFail "  ${h}: $($_.Exception.Message)"; $failed++; $res[$h] = "NETWORK SERVICE fallback failed: $($_.Exception.Message)" }
      continue
    }
    if (-not $items) { Write-GmsaInfo "  ${h}: no Milestone service runs as its gMSA$(if ($missing) { " with a known old account ($($missing -join ', '))" }): nothing to roll back"; continue }
    Write-GmsaInfo ("  back to the old account(s): " + (@($items | ForEach-Object { "$($_.Service) ($($_.State)) -> $($_.Account)" }) -join '; '))
    Write-GmsaInfo '  then ServerConfigurator /register as the server admin, and the automatic services started (the recorder is offline for a few minutes)'
    if ($missing) { Write-GmsaWarn "  old account not known for: $($missing -join ', ') (left on the gMSA)" }
    $q = if ($Ask) { "  Roll $h back to its old account(s) now? Enter leaves it as it is (the next apply converts it again)." } else { "  Roll $h back to its old account(s)?" }
    if (-not $Yes -and -not (Confirm-GmsaAction $q -Word 'ROLLBACK')) { Write-GmsaInfo "  ${h}: left as it is"; continue }
    try {
      foreach ($acct in @($items | ForEach-Object { $_.Account } | Sort-Object -Unique)) {
        $k = $acct.ToLowerInvariant()
        if ($creds.ContainsKey($k)) { continue }
        if ($NoAsk -or -not (Test-GmsaInteractive)) { throw "the password of $acct was not given before the run: not rolled back, nothing changed" }
        $c = Read-GmsaAccountPassword "Password of $acct, the account $h ran as before (checked against the domain once)" $acct
        if (-not $c) { throw "no password for ${acct}: nothing changed" }
        $creds[$k] = Confirm-GmsaDomainPassword $c 'old service account'
      }
    } catch { Write-GmsaFail "  ${h}: $($_.Exception.Message)"; $failed++; $res[$h] = "not rolled back: $($_.Exception.Message)"
              Write-GmsaResult "rollback:$h" $h 'roll back to old account' 'FAILED' @{ reason = $_.Exception.Message }; continue }
    $spec = @($items | ForEach-Object { $i = $_; $c = $creds[$i.Account.ToLowerInvariant()]; [pscustomobject]@{ Service = $i.Service; Account = $c.UserName; Password = $c.GetNetworkCredential().Password; StartMode = $i.StartMode } })
    Write-GmsaIntent "rollback:$h" $h 'roll back to old account' @{ services = (@($items | ForEach-Object { "$($_.Service)=$($_.Account)" }) -join '; ') }
    try {
      Request-GmsaHostPasswordNow $Provider 'the rollback (/register and start)'
      $lines = @(& $Provider.Rollback $h $spec)
      $spec = $null
      foreach ($l in $lines) { Write-GmsaInfo "    $l" }
      $after = @(& $Provider.MilestoneAccounts $h)
      $bad = @(foreach ($i in $items) { $a = ($after | Where-Object { [string]$_.DisplayName -eq $i.Service } | Select-Object -First 1)
          if (-not $a -or -not (Test-GmsaAccountIs ([string]$a.StartName) $i.Account) -or ($i.StartMode -eq 'Auto' -and $i.Service -match 'Recording Server' -and $a.State -ne 'Running')) { "$($i.Service)=$(if ($a) { "$($a.StartName)/$($a.State)" } else { 'not read' })" } })
      if ($bad) { throw "after the rollback: $($bad -join '; ')" }
      $off = @($lines | Where-Object { $_ -match 'registration to the management server is broken' })
      if ($off) { throw "the Recording Server runs but reports its registration broken: run Server Configurator on $h (Register)" }
      Write-GmsaResult "rollback:$h" $h 'roll back to old account' 'OK' @{ detail = (@($lines) -join ' | ') }
      Restore-GmsaStartupIfSaved $Provider $WorkDir $h
      Write-GmsaOk "  ${h}: back on its old account(s)"; $done++; $res[$h] = 'OK'
    } catch { Write-GmsaResult "rollback:$h" $h 'roll back to old account' 'FAILED' @{ reason = $_.Exception.Message }; Write-GmsaFail "  ${h}: $($_.Exception.Message)"; $failed++; $res[$h] = "rollback failed: $($_.Exception.Message)" }
  }
  if ($done -or $failed) { Update-GmsaStatusReport -Provider $Provider -Plan $Plan -Inventory $Inventory -WorkDir $WorkDir }
  return [pscustomobject]@{ RolledBack = $done; Failed = $failed; Hosts = $res }
}

# ---------------------------------------------------------------------------------------------------
# Fire and forget (apply). Chosen once, after the accounts are checked and before anything changes:
#   * every phase is accepted without a question (-Yes), and a failed host never stops the others
#   * the old service accounts' passwords are asked for now (each checked against the domain once), so that a
#     conversion that fails and leaves a host's services stopped on its gMSA is rolled back to them at once,
#     without waiting for an answer
#   * at the end: verify, and the registration check (read only) on every host, then one summary
# A rolled-back host stays FAILED in the status report, with "rolled back" in its Detail, so it is converted
# again later. Step through is apply as before: a typed confirmation per phase, the rollback offered at the end.
# ---------------------------------------------------------------------------------------------------
function Read-GmsaApplyMode { param([string]$Given, [switch]$Interactive)
  if ($Given) { return $Given }
  if (-not $Interactive) { return 'StepThrough' }
  Write-GmsaHeading 'How to run apply'
  Write-GmsaInfo '1 = step through: you confirm each phase; a failed conversion is offered for rollback at the end (as before)'
  Write-GmsaInfo '2 = fire and forget: the old accounts'' passwords are asked for now, then no more questions. Every phase runs;'
  Write-GmsaInfo '    a failed host does not stop the others; a failed conversion that leaves a host stopped is rolled back to its'
  Write-GmsaInfo '    old account at once (to NETWORK SERVICE when that account''s password is not given); at the end verify and the'
  Write-GmsaInfo '    registration check run and one summary is printed.'
  Write-GmsaInfo '    Rolled-back hosts stay FAILED in the status report, to be converted again later.'
  $a = Read-GmsaAnswer 'Apply mode (1 or 2)' '1'
  if ($a -ne '2') { return 'StepThrough' }
  if (Confirm-GmsaAction 'Fire and forget: every phase of this plan runs without another question.' -Word 'GO') { return 'FireAndForget' }
  Write-GmsaInfo 'step through'; return 'StepThrough'
}
# The old accounts of the hosts this apply still converts (what a rollback would put back), with their hosts.
function Get-GmsaPendingOldAccounts { param([object]$Plan, [string]$WorkDir)
  $state = Get-GmsaStepState (Read-GmsaJournal (Get-GmsaJournalPath $WorkDir $Plan.ManagementServer)) $Plan.PlanId
  $hosts = @(foreach ($s in @($Plan.Steps | Where-Object { $_.Kind -in 'convert-failover', 'convert-wave' -and -not ($state.ContainsKey($_.Id) -and $state[$_.Id] -in 'OK', 'NO CHANGE') })) {
    if ($s.Kind -eq 'convert-wave') { @($s.Detail.Primaries | ForEach-Object { Get-GmsaShortName ([string]$_.Host) }) } else { Get-GmsaShortName ([string]$s.Target) } })
  $acc = @{}
  foreach ($d in @($Plan.Decisions | Where-Object { $hosts -contains (Get-GmsaShortName $_.Host) })) {
    foreach ($o in @($d.OldAccounts)) { if ((Get-GmsaAccountKind ([string]$o) (Get-GmsaShortName $d.Host)) -notin 'DomainUser', 'LocalUser') { continue }
      $k = ([string]$o).ToLowerInvariant(); if (-not $acc.ContainsKey($k)) { $acc[$k] = [pscustomobject]@{ Account = [string]$o; Hosts = @() } }
      $acc[$k].Hosts += Get-GmsaShortName $d.Host } }
  return @($acc.Values | Sort-Object Account)
}
# Asked once each; Enter (no password) skips the account: its hosts are then not rolled back automatically.
function Read-GmsaOldCredentials { param([object[]]$Accounts, [pscredential[]]$Given = @(), [switch]$Interactive)
  $out = @($Given | Where-Object { $_ })
  $have = @($out | ForEach-Object { $_.UserName.ToLowerInvariant() })
  $ask = @(@($Accounts) | Where-Object { $have -notcontains $_.Account.ToLowerInvariant() })
  # one question for all of them first (an Enter per old account is tedious; and a skipped account is still rolled
  # back, onto NETWORK SERVICE, so the choice is stated as that)
  if ($Interactive -and $ask) {
    Write-GmsaHeading 'Automatic rollback'
    Write-GmsaInfo "  if a conversion fails and leaves a host stopped, it is put back on an account that runs: $(@($ask).Count) old service account(s) ($(@($ask | ForEach-Object { $_.Account }) -join ', '))"
    Write-GmsaInfo "  n = NETWORK SERVICE for all of them: Milestone's built-in default account, no password (Enter)"
    Write-GmsaInfo '  p = their old accounts: one password per account, asked now (checked once, never stored)'
    $m = Read-GmsaAnswer '  Roll back onto (n/p)' 'n'
    if ($m -notmatch '^(p|password)') {
      Write-GmsaInfo "  rollback onto NETWORK SERVICE for $(@($ask | ForEach-Object { $_.Hosts }) | Sort-Object -Unique | Measure-Object | ForEach-Object Count) host(s) (none needed unless a conversion fails)"
      return $out }
  }
  foreach ($a in @($ask)) {
    if (-not $Interactive) { Write-GmsaWarn "no password for $($a.Account) (-OldCredential): if a conversion of $($a.Hosts -join ', ') fails and leaves it stopped, it is moved to NETWORK SERVICE instead"; continue }
    $c = Read-GmsaAccountPassword "$($a.Account) is the account $($a.Hosts -join ', ') ran as before (found by discover$(if (@($a.Hosts).Count -gt 1) { '; one password for all of them' })). Its password is used only to put them back on it if their conversion fails; checked once, never stored. Enter = no password: a rollback of them goes onto NETWORK SERVICE instead" $a.Account
    if (-not $c) { Write-GmsaInfo "  no password: a rollback of $($a.Hosts -join ', ') goes onto NETWORK SERVICE (Milestone's default account) instead of $($a.Account)"; continue }
    if ((Get-GmsaAccountKind $a.Account '') -eq 'DomainUser') { $c = Confirm-GmsaDomainPassword $c 'old service account' }
    $out += $c
  }
  return $out
}
# After a fire-and-forget apply: roll back what failed and stopped, verify, read every host's registration, summarize.
function Complete-GmsaFireAndForget {
  param([hashtable]$Provider, [object]$Plan, [object]$Inventory, [string]$WorkDir, [object]$Result, [pscredential[]]$OldCredential = @())
  $rb = $null
  if ($Result.failed) {
    $down = @(Get-GmsaStoppedAfterFailure -Provider $Provider -Plan $Plan -WorkDir $WorkDir)
    if ($down) {
      Write-GmsaHeading "Automatic rollback: $(@($down | ForEach-Object { $_.Host }) -join ', ')"
      $rb = Invoke-GmsaRollback -Provider $Provider -Plan $Plan -Inventory $Inventory -WorkDir $WorkDir -Hosts @($down | ForEach-Object { $_.Host }) -Yes -NoAsk -OldCredential $OldCredential -NetworkServiceFallback
    }
  }
  $v = Invoke-GmsaVerify -Provider $Provider -Plan $Plan -Inventory $Inventory -WorkDir $WorkDir
  $hosts = @($Plan.Decisions | Where-Object { $_.Action -in 'Convert', 'Done' } | ForEach-Object { Get-GmsaShortName $_.Host })
  $reg = Invoke-GmsaRegistration -Provider $Provider -Inventory $Inventory -WorkDir $WorkDir -Hosts $hosts -NoFix
  # summary
  $state = Get-GmsaStepState (Read-GmsaJournal (Get-GmsaJournalPath $WorkDir $Plan.ManagementServer)) $Plan.PlanId
  $why = Get-GmsaStepReasons (Read-GmsaJournal (Get-GmsaJournalPath $WorkDir $Plan.ManagementServer)) $Plan.PlanId
  Write-GmsaHeading 'Fire and forget: outcome'
  $failedSteps = @($state.Keys | Where-Object { $state[$_] -eq 'FAILED' -and $_ -notlike 'rollback:*' } | Sort-Object)
  Write-GmsaInfo "steps: $($Result.ok) changed, $($Result.nochange) already done, $($Result.skipped) not run, $($Result.failed) failed"
  foreach ($id in $failedSteps) { Write-GmsaFail "  FAILED $id$(if ($why[$id]) { ": $($why[$id])" })" }
  if ($rb) { foreach ($h in @($rb.Hosts.Keys | Sort-Object)) { $t = $rb.Hosts[$h]; if ($t -eq 'OK') { Write-GmsaOk "  ${h}: rolled back to its old account(s) and running; FAILED in the status report, convert it again later" } elseif ($t -like 'OK (NETWORK SERVICE*') { Write-GmsaWarn "  ${h}: running on NETWORK SERVICE -- $($t -replace '^OK \(NETWORK SERVICE: ', '' -replace '\)$', ''); FAILED in the status report, convert it again later" } else { Write-GmsaFail "  ${h}: $t -- CHECK IT NOW" } } }
  $bad = @($reg.Rows | Where-Object { $_.Result -notin 'OK', 'PROVEN', 'STARTING', 'DISABLED', 'NOT PROVEN' })
  # a service that was not running before gmsactl first changed its host is not a failure of the conversion
  # (otherwise already-stopped Data Collectors would be listed as needing attention, and counted as broken)
  $before = @{}
  $asFound = @($bad | Where-Object { $_.Result -eq 'STOPPED' -and $_.Service -notmatch 'Recording Server' } | Where-Object {
      $k = Get-GmsaShortName ([string]$_.Server); if (-not $before.ContainsKey($k)) { $b0 = Get-GmsaServicesBefore $k $Inventory; $before[$k] = @($b0) }
      $svc = [string]$_.Service; [bool]@($before[$k] | Where-Object { $_ -and $_.DisplayName -eq $svc -and $_.State -ne 'Running' }) })
  $bad = @($bad | Where-Object { $asFound -notcontains $_ })
  if ($asFound) {
    $grp = @($asFound | Group-Object { $_.Service -replace '^Milestone XProtect ', '' } | ForEach-Object { "$($_.Name) on $($_.Count) host(s)" })
    Write-GmsaInfo "  not running before the conversion, left as found (not counted as failures): $($grp -join '; ') -- hosts in $(Get-GmsaStatusPath $WorkDir 'services')" }
  $np = @($reg.Rows | Where-Object { $_.Result -eq 'NOT PROVEN' })
  if ($bad) { foreach ($r in $bad) { Write-GmsaFail "  needs attention: $($r.Server) $($r.Service -replace '^Milestone XProtect ', ''): $($r.Result) -- $($r.Detail)" } }
  if ($np) { Write-GmsaWarn "  failover standby not proven by a takeover since its registration: $(@($np | ForEach-Object { $_.Server } | Sort-Object -Unique) -join ', ') (menu 15 offers the takeover test)" }
  if (-not $bad) { Write-GmsaOk "every Milestone service on the plan's hosts is running and registered$(if ($failedSteps) { ' (the failed hosts on their old accounts, or untouched)' })" }
  Write-GmsaInfo "verify: $($v.Passed) passed, $($v.Failed) failed; status report: $(Get-GmsaStatusPath $WorkDir 'services')"
  return [pscustomobject]@{ Broken = $bad.Count; RolledBack = $(if ($rb) { $rb.RolledBack } else { 0 }); RollbackFailed = $(if ($rb) { $rb.Failed } else { 0 }) }
}
