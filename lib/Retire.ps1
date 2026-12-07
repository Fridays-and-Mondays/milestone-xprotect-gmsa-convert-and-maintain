# gmsactl -- retire: the old service accounts after the conversion.
#
# For every domain user account that a Milestone service ran as before gmsactl moved it (to a gMSA or to
# NETWORK SERVICE):
#   1. is it still configured anywhere gmsactl can see? (services, IIS app pools and scheduled tasks on
#      every Milestone server read now; servers not reachable now keep what they ran as when last read)
#   2. when did gmsactl last change a host that used it? (the journal: the conversion worker's or the
#      NETWORK SERVICE step's result)
#   3. has it logged on since? lastLogon and badPasswordTime are kept by each domain controller on its own
#      (not replicated), so every DC is read, read-only DCs included; lastLogonTimestamp is replicated but
#      lags by up to 14 days, so it is shown and not relied on
#   4. if it has, where from: the DCs' Security logs (4624/4625 logon, 4768/4771 Kerberos, 4776 NTLM) for
#      that account since then. That needs the DC auditing those events and the right to read the log
#      (Event Log Readers); otherwise the report says it was used, and on which DC, but not from where
#   5. if it has not, for at least -MinQuietDays (asked at the console): offer to disable it. The
#      accounts that qualify are listed together and asked once (DISABLE = all of them, or numbers to pick some;
#      not one typed DISABLE per account); a dated note goes into each one's description;
#      Enable-ADAccount undoes it
#   DCs that do not answer: an account no DC that answered has seen is still offered, as long as most DCs answered
#   and the replicated lastLogonTimestamp shows no logon since the change either. When more DCs
#   fail to answer than answer, the run itself is suspect (the console's network path, the time of the run): nothing
#   is offered. Every DC is probed and read at once, and each DC's Security log once for all the accounts.
# Report: gmsactl-logs\gmsactl-accounts.csv, one row per Management Server and account, merged across runs.

$script:GmsaAccountColumns = @('ManagementServer', 'Account', 'Enabled', 'ConvertedOn', 'LastGmsactlUtc', 'QuietDays', 'LastLogonUtc', 'LastLogonDc',
                               'LastBadPasswordUtc', 'LastLogonTimestampUtc', 'UsedFrom', 'StillConfigured', 'LeftoverGrants', 'DcsNotRead', 'Verdict', 'Detail', 'LastUpdateUtc', 'LastReachedUtc')
$script:GmsaBlockingKinds = @('service', 'iis-app-pool', 'scheduled-task')

function Format-GmsaUtc { param($T) if ($null -eq $T) { return '' }; return ([datetime]$T).ToUniversalTime().ToString('yyyy-MM-dd HH:mm') }

# The Management Servers with an inventory in the work folder (every one discovered so far), by name.
function Get-GmsaKnownManagementServers { param([string]$WorkDir)
  $d = Get-GmsaLogDir $WorkDir
  return @(Get-ChildItem -LiteralPath $d -Filter '*.inventory.json' -File -ErrorAction SilentlyContinue | ForEach-Object {
    try { [string]((Get-Content -Raw -LiteralPath $_.FullName -Encoding UTF8 | ConvertFrom-Json).ManagementServer) } catch { '' } } | Where-Object { $_ } |
    Group-Object { Get-GmsaShortName $_ } | ForEach-Object { $_.Group[0] } | Sort-Object)
}

# Old accounts and the hosts that used them: the status report (AccountBefore, kept across runs) and the
# current plan. Only domain user accounts: gMSAs, built-in and local accounts are not retired here.
function Get-GmsaRetireCandidates {
  param([object]$Plan, [string]$ManagementServer, [object[]]$StatusRows = @())
  $c = [ordered]@{}
  $add = { param([string]$acct, [string]$h)
    foreach ($a in @($acct -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
      if ((Get-GmsaAccountKind $a $h) -ne 'DomainUser') { continue }
      $k = $a.ToLowerInvariant()
      if (-not $c.Contains($k)) { $c[$k] = [pscustomobject]@{ Account = $a; Hosts = New-Object System.Collections.ArrayList } }
      $sh = Get-GmsaShortName $h; if ($sh -and -not ($c[$k].Hosts -contains $sh)) { [void]$c[$k].Hosts.Add($sh) } } }
  foreach ($r in @($StatusRows | Where-Object { (Get-GmsaServerKey ([string]$_.ManagementServer)) -eq (Get-GmsaServerKey $ManagementServer) })) {
    if ([string]$r.Expected -and [string]$r.AccountBefore -and -not (Test-GmsaAccountIs ([string]$r.AccountBefore) ([string]$r.Expected))) { & $add ([string]$r.AccountBefore) ([string]$r.Server) }
  }
  if ($Plan) {
    foreach ($d in @($Plan.Decisions | Where-Object { $_.Action -in 'Convert', 'Done' })) { foreach ($a in @($d.OldAccounts)) { & $add ([string]$a) ([string]$d.Host) } }
    foreach ($s in @($Plan.Steps | Where-Object { $_.Kind -eq 'svc-netsvc' })) { & $add ([string]$s.Detail.From) ([string]$s.Target) }
  }
  return @($c.Values)
}

# The last time gmsactl changed each host's services: a successful conversion worker or NETWORK SERVICE
# step, in any plan. Short host name -> UTC time.
function Get-GmsaLastChangeByHost {
  param([object[]]$Records)
  $last = @{}
  foreach ($r in @($Records)) {
    if ($r.event -ne 'result' -or [string]$r.status -ne 'OK') { continue }
    $act = if ($r.PSObject.Properties.Name -contains 'action') { [string]$r.action } else { '' }
    if ($act -notin 'run conversion worker', 'svc-netsvc') { continue }
    $h = Get-GmsaShortName ([string]$r.target)
    $t = [datetime]::Parse([string]$r.ts, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
    if (-not $last.ContainsKey($h) -or $t -gt $last[$h]) { $last[$h] = $t }
  }
  return $last
}

# A logon source from an event: the address, or the workstation name when there is none.
function Get-GmsaLogonSource { param([object]$E)
  $ip = ([string]$E.Ip) -replace '^::ffff:', ''
  if ($ip -and $ip -notin '-', '::1', '127.0.0.1') { return $ip }
  if ([string]$E.Workstation -and [string]$E.Workstation -ne '-') { return ([string]$E.Workstation).TrimStart('\') }
  return "$($E.Dc) (on the DC itself)"
}

# The accounts that qualify, listed together, and one question (not one typed DISABLE per account).
# DISABLE = every account listed; numbers (1,3 or 2-4) = only those, confirmed once more; Enter = none.
function Select-GmsaRetireDisable {
  param([object[]]$Offer, [int]$MinQuietDays)
  Write-GmsaHeading "Ready to disable: $($Offer.Count) account(s) with no logon for $MinQuietDays day(s) or more"
  for ($i = 0; $i -lt $Offer.Count; $i++) { Write-GmsaInfo ("  {0,2} = {1} (was on {2}; last gmsactl change {3})" -f ($i + 1), $Offer[$i].Account, ($Offer[$i].Hosts -join ', '), $Offer[$i].Row.LastGmsactlUtc) }
  Write-GmsaInfo '  each one is disabled in AD with a dated note in its description; Enable-ADAccount <name> undoes it'
  for ($t = 0; $t -lt 2; $t++) {
    Clear-GmsaTypeAhead
    $v = ([string](Read-Host "Type DISABLE to disable all $($Offer.Count), or numbers (like 1,3 or 2-4) to pick some, Enter for none")).Trim()
    if (-not $v) { Write-GmsaInfo '  none disabled'; return @() }
    if ($v -ieq 'DISABLE') { return $Offer }
    if ($v -match '^[\d,\s-]+$') {
      $n = @(); foreach ($part in ($v -split '[,\s]+' | Where-Object { $_ })) {
        if ($part -match '^(\d+)-(\d+)$') { $n += @([int]$Matches[1]..[int]$Matches[2]) } elseif ($part -match '^\d+$') { $n += [int]$part } }
      $bad = @($n | Where-Object { $_ -lt 1 -or $_ -gt $Offer.Count })
      if (-not $n -or $bad) { Write-GmsaWarn "  '$v': numbers 1 to $($Offer.Count) only$(if ($t -eq 0) { '; asked once more' } else { '; none disabled' })"; continue }
      $sel = @($n | Sort-Object -Unique | ForEach-Object { $Offer[$_ - 1] })
      if (Confirm-GmsaAction "  Disable $($sel.Count) account(s): $(@($sel | ForEach-Object { $_.Account }) -join ', ')?" -Word 'DISABLE') { return $sel }
      Write-GmsaInfo '  none disabled'; return @()
    }
    Write-GmsaWarn "  '$v' is not DISABLE or numbers$(if ($t -eq 0) { ': asked once more (Enter = none)' } else { ': none disabled' })"
  }
  return @()
}

function Invoke-GmsaRetire {
  param([hashtable]$Provider, [object]$Plan, [object]$Inventory, [string]$WorkDir, [int]$MinQuietDays = 7,
        [switch]$Interactive, [switch]$DisableUnused)   # DisableUnused: unattended, disable every account that qualifies
  $ms = [string]$Inventory.ManagementServer
  Write-GmsaHeading "Retire: old service accounts of $ms"
  # the mode, said first, so the screen shows whether retire audits or disables
  $mode = if ($DisableUnused) { 'DISABLE UNUSED: every account that qualifies (READY TO DISABLE) is disabled in AD without asking' }
          elseif ($Interactive) { "AUDIT, THEN ASK: read-only audit; the accounts that qualify (no logon for $MinQuietDays day(s) or more) are listed and asked once (type DISABLE for all, or pick by number), Enter leaves them" }
          else { 'AUDIT ONLY: read-only; nothing in AD is changed' }
  Write-GmsaInfo "ready to disable after: $MinQuietDays day(s) without a logon since the last gmsactl change"
  Write-GmsaLine $(if ($DisableUnused) { 'warn' } else { 'info' }) "mode: $mode"
  $statusRows = @(Read-GmsaStatusRows (Get-GmsaStatusPath $WorkDir 'services'))
  $cands = @(Get-GmsaRetireCandidates -Plan $Plan -ManagementServer $ms -StatusRows $statusRows)
  if (-not $cands) { Write-GmsaInfo 'no domain user account was replaced by gmsactl on this Management Server yet: nothing to retire'; return [pscustomobject]@{ Accounts = 0; Disabled = 0; Ready = 0 } }
  Write-GmsaInfo "$($cands.Count) old account(s): $(@($cands | ForEach-Object { $_.Account }) -join ', ')"
  $records = Read-GmsaJournal (Get-GmsaJournalPath $WorkDir $ms)
  $lastBy = Get-GmsaLastChangeByHost $records
  $names = @($cands | ForEach-Object { $_.Account })

  # 1. where is each still configured (every Milestone server reachable now, plus the last-known state of the others)
  Write-GmsaInfo 'reading services, IIS app pools, scheduled tasks and rights on every Milestone server...'
  $uses = @(); $notRead = @()
  if ($Provider.ContainsKey('Prefetch') -and @($Inventory.Hosts).Count -gt 1) { & $Provider.Prefetch @('Usage') @($Inventory.Hosts | ForEach-Object { if ($_.PSObject.Properties.Name -contains 'Fqdn' -and $_.Fqdn) { [string]$_.Fqdn } else { [string]$_.Host } }) @{ Usage = @(,@($names)) } }
  foreach ($h in @($Inventory.Hosts)) {
    $target = if ($h.PSObject.Properties.Name -contains 'Fqdn' -and $h.Fqdn) { [string]$h.Fqdn } else { [string]$h.Host }
    $u = @(& $Provider.Usage $target $names)
    $err = @($u | Where-Object { $_.Kind -eq 'error' })
    if ($err) { $notRead += [pscustomobject]@{ Host = Get-GmsaShortName $h.Host; Error = [string]$err[0].Detail }; continue }
    $uses += @($u | ForEach-Object { [pscustomobject]@{ Account = [string]$_.Account; Host = Get-GmsaShortName $h.Host; Kind = [string]$_.Kind; Item = [string]$_.Item } })
  }
  foreach ($n in $notRead) { Write-GmsaWarn "  $($n.Host): not read now ($($n.Error)); its services count as they were when last read (status report)" }

  $out = @(); $disabled = 0; $ready = 0; $offer = @()
  if ($Provider.ContainsKey('RetireAdMany')) { try { & $Provider.RetireAdMany @($cands | ForEach-Object { $_.Account }) } catch { Write-GmsaTrace "retire batch read: $($_.Exception.Message)" } }
  # pass 1: every account's AD facts and the time it was freed (read first, so the DC event logs are read once for all)
  $facts = @(foreach ($c in $cands) {
    $a = $c.Account; $sam = ($a -split '\\')[-1]
    $mine = @($uses | Where-Object { ($_.Account -split '\\')[-1] -ieq $sam })
    $block = @($mine | Where-Object { $_.Kind -in $script:GmsaBlockingKinds } | ForEach-Object { "$($_.Host) $($_.Kind) $($_.Item)" })
    foreach ($n in $notRead) {   # last known, for a server not reachable now
      $block += @($statusRows | Where-Object { (Get-GmsaShortName ([string]$_.Server)) -eq $n.Host -and ([string]$_.AccountAfter -split '\\')[-1] -ieq $sam } | ForEach-Object { "$($n.Host) service $($_.Service) (last read $($_.LastReachedUtc); not reachable now)" })
    }
    $left = @($mine | Where-Object { $_.Kind -notin $script:GmsaBlockingKinds } | ForEach-Object { "$($_.Host) $($_.Kind) $($_.Item)" })
    $times = @($c.Hosts | Where-Object { $lastBy.ContainsKey($_) } | ForEach-Object { $lastBy[$_] } | Sort-Object)
    $cut = if ($times) { $times[-1] } else { $null }
    $ad = $null; $adErr = ''; try { $ad = & $Provider.RetireAd $a } catch { $adErr = $_.Exception.Message }
    $okDcs = @(); $badDcs = @(); $since = @()
    if ($ad -and $ad.Found) {
      $okDcs = @($ad.Dcs | Where-Object { -not $_.Error }); $badDcs = @($ad.Dcs | Where-Object { $_.Error })
      if ($cut) { $since = @($okDcs | Where-Object { ($_.LastLogon -and $_.LastLogon -gt $cut) -or ($_.BadPasswordTime -and $_.BadPasswordTime -gt $cut) }) } }
    [pscustomobject]@{ C = $c; Account = $a; Sam = $sam; Block = $block; Left = $left; Cut = $cut; Ad = $ad; AdErr = $adErr; Ok = $okDcs; Bad = $badDcs; Since = $since } })
  # the DCs, said once: how many answered (DCs that are down must not stop disabling an account that no other DC
  # saw; but more DCs down than up says more about this run than about the DCs)
  $dcRead = @($facts | Where-Object { $_.Ad -and $_.Ad.Found } | Select-Object -First 1)
  if ($dcRead) { $nOk = $dcRead[0].Ok.Count; $nBad = $dcRead[0].Bad.Count
    if ($nBad -gt $nOk) { Write-GmsaWarn "DCs: only $nOk of $($nOk + $nBad) answered. More DCs did not answer than did: that points at this console's network path, or at the time of this run, more than at the DCs. No account is offered for disabling from this run; run retire again later, or from a console in the same site as most DCs." }
    elseif ($nBad) { Write-GmsaInfo "DCs: $nOk of $($nOk + $nBad) answered (the majority). An account no DC that answered has seen since its last change is still offered for disabling; the DCs that did not answer are named in the report." }
    else { Write-GmsaInfo "DCs: all $nOk answered" } }
  # the DC Security logs, once for all the accounts used since their last change, every DC at once
  $events = @{}
  $need = @($facts | Where-Object { $_.Since.Count })
  if ($need -and $Provider.ContainsKey('RetireEventsMany')) {
    $all = @(); try { $all = @(& $Provider.RetireEventsMany @($need | ForEach-Object { [pscustomobject]@{ Sam = $_.Sam; Since = $_.Cut; Dcs = @($_.Since | ForEach-Object { $_.Dc }) } })) } catch { $all = @([pscustomobject]@{ Dc = '*'; Sam = '*'; Error = $_.Exception.Message }) }
    foreach ($f in $need) { $events[$f.Sam.ToLowerInvariant()] = @($all | Where-Object { [string]$_.Sam -ieq $f.Sam -or ([string]$_.Sam -eq '*' -and ($_.Dc -eq '*' -or @($f.Since | ForEach-Object { $_.Dc }) -contains $_.Dc)) }) } }
  elseif ($need) {
    foreach ($f in $need) { try { $events[$f.Sam.ToLowerInvariant()] = @(& $Provider.RetireEvents $f.Sam $f.Cut @($f.Since | ForEach-Object { $_.Dc })) } catch { $events[$f.Sam.ToLowerInvariant()] = @([pscustomobject]@{ Dc = '*'; Error = $_.Exception.Message }) } } }
  $dns = @{}   # reverse lookups once per address
  # pass 2: report, verdict and the offer, per account
  foreach ($f in $facts) {
    $c = $f.C; $a = $f.Account; $sam = $f.Sam; $block = $f.Block; $left = $f.Left; $cut = $f.Cut; $ad = $f.Ad; $okDcs = $f.Ok; $badDcs = $f.Bad; $since = $f.Since
    $row = [ordered]@{ ManagementServer = $ms; Account = $a; ConvertedOn = (@($c.Hosts) -join ';') }
    Write-GmsaHeading "$a (was on $(@($c.Hosts) -join ', '))"
    if ($f.AdErr) { Write-GmsaFail "  AD: $($f.AdErr)" }
    $row.StillConfigured = ($block -join '; '); $row.LeftoverGrants = ($left -join '; ')
    $row.LastGmsactlUtc = Format-GmsaUtc $cut
    if ($ad -and $ad.Found) {
      $row.Enabled = [string]$ad.Enabled
      $row.DcsNotRead = (@($badDcs | ForEach-Object { "$($_.Dc): $($_.Error)" }) -join '; ')
      $ll = @($okDcs | Where-Object { $_.LastLogon } | Sort-Object LastLogon | Select-Object -Last 1)
      $bp = @($okDcs | Where-Object { $_.BadPasswordTime } | Sort-Object BadPasswordTime | Select-Object -Last 1)
      $row.LastLogonUtc = if ($ll) { Format-GmsaUtc $ll[0].LastLogon } else { '' }; $row.LastLogonDc = if ($ll) { [string]$ll[0].Dc } else { '' }
      $row.LastBadPasswordUtc = if ($bp) { Format-GmsaUtc $bp[0].BadPasswordTime } else { '' }
      $row.LastLogonTimestampUtc = Format-GmsaUtc $ad.LastLogonTimestamp
      Write-GmsaInfo ("  AD: {0}; read on {1} of {2} DC(s); last logon {3}{4}; last bad password {5}" -f $(if ($ad.Enabled) { 'enabled' } else { 'disabled' }), $okDcs.Count, @($ad.Dcs).Count,
                      $(if ($row.LastLogonUtc) { "$($row.LastLogonUtc)" } else { 'never' }), $(if ($row.LastLogonDc) { " on $($row.LastLogonDc)" }), $(if ($row.LastBadPasswordUtc) { "$($row.LastBadPasswordUtc)" } else { 'none' }))
      if ($badDcs) { Write-GmsaInfo "  not read on: $(@($badDcs | ForEach-Object { ($_.Dc -split '\.')[0] }) -join ', ')" }
      # used since the last change: where from (counted on each DC)
      if ($since) {
        $ev = @($events[$sam.ToLowerInvariant()])
        $evOk = @($ev | Where-Object { $_ -and -not ($_.PSObject.Properties.Name -contains 'Error' -and $_.Error) })
        $evErr = @($ev | Where-Object { $_ -and $_.PSObject.Properties.Name -contains 'Error' -and $_.Error })
        $cnt = { param($e) if ($e.PSObject.Properties.Name -contains 'Count' -and $e.Count) { [int]$e.Count } else { 1 } }
        $src = @($evOk | Group-Object { Get-GmsaLogonSource $_ } | ForEach-Object { [pscustomobject]@{ G = $_; N = (@($_.Group | ForEach-Object { & $cnt $_ }) | Measure-Object -Sum).Sum } } | Sort-Object N -Descending | ForEach-Object {
                 $g = $_.G; $l = ($g.Group | Sort-Object Time | Select-Object -Last 1 | Select-Object -First 1)
                 $nm = ''; if ($g.Name -match '^\d+\.\d+\.\d+\.\d+$|:') { if (-not $dns.ContainsKey($g.Name)) { $dns[$g.Name] = ''; try { $dns[$g.Name] = [Net.Dns]::GetHostEntry($g.Name).HostName } catch {} }; $nm = $dns[$g.Name] }
                 "$($g.Name)$(if ($nm) { " ($nm)" }): $($_.N) event(s), last $(Format-GmsaUtc $l.Time) ($(@($g.Group | ForEach-Object { [string]$_.EventId } | Sort-Object -Unique) -join '/'))" })
        $capped = @($evOk | Where-Object { ($_.PSObject.Properties.Name -contains 'Capped' -and $_.Capped) } | ForEach-Object { $_.Dc } | Sort-Object -Unique)
        $capped += @($evOk | Group-Object Dc | Where-Object { $_.Count -ge 500 -and -not ($_.Group[0].PSObject.Properties.Name -contains 'Capped') } | ForEach-Object { $_.Name })
        if ($capped -and $src) { $src += "(the event read was capped on $($capped -join ', '): there may be other sources)" }
        $row.UsedFrom = if ($src) { $src -join '; ' } elseif ($evErr) { "not found: $(@($evErr | ForEach-Object { "$($_.Dc): $($_.Error)" } | Sort-Object -Unique) -join '; ')" } else { 'no logon events for it in the DC Security logs (the DCs may not audit them)' }
      }
      # the replicated lastLogonTimestamp: a logon at a DC that was not read can show here (it lags up to 14 days, so
      # its absence proves nothing; its presence after the change does)
      $llts = $ad.LastLogonTimestamp
      $lltsAfter = ($cut -and $llts -and $llts -gt $cut -and -not $since)
      $quiet = if ($cut) { [math]::Floor(((Get-Date).ToUniversalTime() - $cut).TotalDays) } else { $null }
      $row.QuietDays = if ($null -ne $quiet -and -not $since -and -not $lltsAfter) { [string]$quiet } else { '' }
      $notReadTxt = if ($badDcs) { "; $($badDcs.Count) of $(@($ad.Dcs).Count) DC(s) not read ($(@($badDcs | ForEach-Object { ($_.Dc -split '\.')[0] }) -join ', ')): the $($okDcs.Count) that answered saw no logon, nor does the replicated lastLogonTimestamp" } else { '' }
      # verdict, in order of what stops retirement
      $v, $why = if (-not $ad.Enabled) { 'DISABLED', 'already disabled in AD' }
        elseif ($block) { 'STILL CONFIGURED', "still runs: $($block -join '; ') -- move these first" }
        elseif (-not $cut) { 'NO CONVERSION FOUND', 'no successful gmsactl change of its hosts in this journal: nothing to measure its use from' }
        elseif ($since) { 'IN USE', "logged on after the last gmsactl change ($($row.LastGmsactlUtc)) on $(@($since | ForEach-Object { $_.Dc }) -join ', '); from: $($row.UsedFrom)" }
        elseif ($lltsAfter) { 'IN USE', "the replicated lastLogonTimestamp ($(Format-GmsaUtc $llts)) is after the last gmsactl change ($($row.LastGmsactlUtc)): it logged on at a DC that was not read$(if ($badDcs) { " ($(@($badDcs | ForEach-Object { ($_.Dc -split '\.')[0] }) -join ', '))" })" }
        elseif ($badDcs.Count -gt $okDcs.Count) { 'NOT PROVEN', "not used since $($row.LastGmsactlUtc) on the DCs read, but only $($okDcs.Count) of $(@($ad.Dcs).Count) DC(s) answered: more did not answer than did, which points at this console's network path or the time of the run; run retire again when most DCs answer" }
        elseif ($quiet -lt $MinQuietDays) { 'QUIET (WAIT)', "no logon on any DC read since $($row.LastGmsactlUtc) ($quiet day(s))$notReadTxt; offered for disabling after $MinQuietDays day(s), so weekly or monthly jobs get a chance to show" }
        else { 'READY TO DISABLE', "no logon for $quiet day(s), since the last gmsactl change ($($row.LastGmsactlUtc))$notReadTxt" }
      if ($v -eq 'READY TO DISABLE') {
        $ready++
        if ($left) { Write-GmsaInfo "  leftover grants (harmless once it is disabled; clean up later): $($left -join '; ')" }
        $offer += [pscustomobject]@{ Account = $a; Sam = $sam; Hosts = @($c.Hosts); Row = $row; Why = $why
                                     Note = "Disabled by gmsactl $(Get-Date -Format 'yyyy-MM-dd') after its Milestone services moved to gMSAs ($(@($c.Hosts) -join ', ')); no logon since $($row.LastGmsactlUtc)$(if ($badDcs) { " on the $($okDcs.Count) of $(@($ad.Dcs).Count) DCs read" })" }
      }
    } else { $v, $why = 'NOT IN AD', 'no such user account in the domain (or AD not read)' }
    $row.Verdict = $v; $row.Detail = $why
    Write-GmsaFinding $(switch ($v) { 'READY TO DISABLE' { 'ok' } 'DISABLED BY GMSACTL' { 'ok' } 'DISABLED' { 'ok' } 'QUIET (WAIT)' { 'info' } default { 'warn' } }) $a "${v}: $why"
    $out += $row
  }
  # the offer: every account that qualifies, listed and asked once
  $pick = @()
  if ($offer -and $DisableUnused) { $pick = $offer }
  elseif ($offer -and $Interactive) { $pick = @(Select-GmsaRetireDisable -Offer $offer -MinQuietDays $MinQuietDays) }
  foreach ($o in $offer) {
    $row = $o.Row
    if ($pick -contains $o) {
      Write-GmsaIntent "retire:$($o.Sam)" $o.Account 'disable old account' @{ note = $o.Note }
      try { $r = & $Provider.RetireDisable $o.Sam $o.Note; Write-GmsaResult "retire:$($o.Sam)" $o.Account 'disable old account' 'OK' @{ detail = [string]$r }
            $row.Verdict = 'DISABLED BY GMSACTL'; $row.Detail = "$r"; $row.Enabled = 'False'; $disabled++
            Write-GmsaFinding 'ok' $o.Account "DISABLED BY GMSACTL: $r" }
      catch { Write-GmsaResult "retire:$($o.Sam)" $o.Account 'disable old account' 'FAILED' @{ reason = $_.Exception.Message }; $row.Detail = "$($o.Why); disabling failed: $($_.Exception.Message)"
              Write-GmsaFinding 'fail' $o.Account "disabling failed: $($_.Exception.Message)" }
    } else { $row.Detail = "$($o.Why); not disabled ($(if ($Interactive) { 'not chosen' } else { 'audit only' }); choose it at the retire question, or run retire -DisableUnused)" }
  }
  $out = @($out | ForEach-Object { [pscustomobject]$_ })
  $p = Save-GmsaStatusRows -Path (Join-Path (Get-GmsaLogDir $WorkDir) 'gmsactl-accounts.csv') -Columns $script:GmsaAccountColumns -Key @('ManagementServer', 'Account') -Rows $out -SortBy @('ManagementServer', 'Account')
  Write-GmsaInfo "account report: $p"
  Write-GmsaLine $(if ($disabled) { 'warn' } else { 'ok' }) "retire result for ${ms}: $($out.Count) account(s) audited, $ready ready to disable, $disabled disabled now$(if (-not $disabled) { ' -- nothing was changed in AD' })"
  return [pscustomobject]@{ Accounts = $out.Count; Disabled = $disabled; Ready = $ready; Rows = $out }
}
