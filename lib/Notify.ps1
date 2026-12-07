# Email notifications during apply. Read from gmsactl-notify.psd1 when the file is present and
# says Enabled = $true; nothing to pass on the command line. Searched in the work folder, then gmsactl-logs, then
# beside gmsactl.ps1. The relay is an internal SMTP server without authentication or encryption.
#
# What is sent (apply only, never on a dry run):
#   start     a wave / failover batch / Mobile Server step is about to stop services: hosts one per line, estimated
#             time stopped, with or without failover cover
#   complete  the group is back on primary recording (one per group)
#   FAILED    a recorder (or Mobile Server) did not come back: held by the spam trap like the rest (a network
#             outage fails many hosts in seconds; one summary beats a burst)
#   summary   verify finished: pass / fail / unverified matrix for recorders, failover recorders, Mobile Servers
#   complete  apply is about to return to the menu (the last email; carries anything still held)
# Spam trap: at most one email per MinIntervalMinutes (default 10). What comes sooner is held and sent as one email
# when the interval ends (checked at every wait), with a failure or the final email, whichever is first.
# Subjects: <emoji> <host> - gMSA - <wave or phase> - <event>; the emoji is a green check, a red X or a yellow
# warning triangle for the worst item in the email. Built from code points: the single file must stay ASCII.

$script:GmsaNotify = $null
$script:GmsaNotifyFileName = 'gmsactl-notify.psd1'
$script:GmsaNotifyEmoji = @{
  ok   = [char]::ConvertFromUtf32(0x2705)                          # green check mark
  fail = [char]::ConvertFromUtf32(0x274C)                          # red cross mark
  warn = [char]::ConvertFromUtf32(0x26A0) + [char]0xFE0F }         # warning sign, emoji presentation
$script:GmsaNotifyRank = @{ ok = 0; warn = 1; fail = 2 }

# The sample written by '.\gmsactl.ps1 notify' when no file exists (also samples\gmsactl-notify.psd1).
function Get-GmsaNotifySampleText {
@'
# gmsactl email notifications. gmsactl apply reads this file automatically when it is in the work folder (or in
# gmsactl-logs, or beside gmsactl.ps1) and Enabled is $true. Test it with: .\gmsactl.ps1 notify
@{
  Enabled            = $false                      # $true: apply sends the emails below
  SmtpServer         = 'smtp.example.internal'     # internal relay: no authentication, no encryption
  Port               = 25
  From               = 'gmsactl@example.internal'
  To                 = @('vms-operations@example.internal')   # one or more addresses
  BodyPrepend        = 'gMSA conversion of the Milestone servers (change record: CHG0000000).'
  BodyAppend         = 'Questions: VMS operations on-call. This message was sent by gmsactl.'
  MinIntervalMinutes = 10                          # spam trap: at most one email per this many minutes (failures too: a network outage would fail many hosts at once)
  SubjectHost        = ''                          # '' = the Management Server's short name; 'console' = this computer; or any text
  # estimates used until this run has timed a group of its own (minutes a host's services are stopped)
  EstimateMinutes    = @{ PrimaryWave = 20; FailoverRecorders = 15; MobileServer = 2 }
}
'@
}

function Get-GmsaNotifyPath { param([string]$WorkDir, [string]$ScriptDir = '')
  foreach ($d in @($WorkDir, (Join-Path $WorkDir 'gmsactl-logs'), $ScriptDir)) {
    if (-not $d) { continue }
    $f = Join-Path $d $script:GmsaNotifyFileName
    if (Test-Path -LiteralPath $f) { return $f } }
  return ''
}

# Reads and checks the file. Returns @{ Path; Enabled; Config; Problems }.
function Read-GmsaNotifyConfig { param([string]$Path)
  $r = @{ Path = $Path; Enabled = $false; Config = $null; Problems = @() }
  if (-not $Path) { return $r }
  try { $c = Import-PowerShellDataFile -LiteralPath $Path } catch { $r.Problems += "not readable: $($_.Exception.Message)"; return $r }
  $get = { param($k, $def) if ($c.ContainsKey($k) -and $null -ne $c[$k] -and "$($c[$k])" -ne '') { $c[$k] } else { $def } }
  $est = @{ PrimaryWave = 20; FailoverRecorders = 15; MobileServer = 2 }
  if ($c.ContainsKey('EstimateMinutes') -and $c.EstimateMinutes -is [hashtable]) { foreach ($k in @($c.EstimateMinutes.Keys)) { $est[$k] = [double]$c.EstimateMinutes[$k] } }
  $cfg = [pscustomobject]@{
    SmtpServer = [string](& $get 'SmtpServer' ''); Port = [int](& $get 'Port' 25); From = [string](& $get 'From' '')
    To = @(@(& $get 'To' @()) | ForEach-Object { [string]$_ } | Where-Object { $_ })
    BodyPrepend = [string](& $get 'BodyPrepend' ''); BodyAppend = [string](& $get 'BodyAppend' '')
    MinIntervalMinutes = [double](& $get 'MinIntervalMinutes' 10); SubjectHost = [string](& $get 'SubjectHost' ''); EstimateMinutes = $est }
  $r.Config = $cfg
  $r.Enabled = [bool](& $get 'Enabled' $false)
  if (-not $cfg.SmtpServer) { $r.Problems += 'SmtpServer is empty' }
  if (-not $cfg.From) { $r.Problems += 'From is empty' }
  if (-not $cfg.To.Count) { $r.Problems += 'To is empty' }
  if ($cfg.MinIntervalMinutes -lt 0) { $r.Problems += 'MinIntervalMinutes is negative' }
  return $r
}

function Get-GmsaNotifyNow { if ($script:GmsaNotify -and $script:GmsaNotify.Clock) { return (& $script:GmsaNotify.Clock) }; return (Get-Date) }

# Starts notifications for this apply when the file is present and enabled. -Sender (tests) replaces the SMTP send;
# -OutboxOnly (-Mock) writes each email to gmsactl-logs\notify-outbox instead of sending it.
function Start-GmsaNotify {
  param([string]$WorkDir, [string]$ScriptDir = '', [string]$ManagementServer = '', [hashtable]$Provider = $null, [scriptblock]$Sender = $null, [scriptblock]$Clock = $null, [switch]$OutboxOnly)
  Stop-GmsaNotify
  $path = Get-GmsaNotifyPath $WorkDir $ScriptDir
  if (-not $path) { Write-GmsaTrace "notify: no $($script:GmsaNotifyFileName) (emails off; '.\gmsactl.ps1 notify' writes a sample)"; return $false }
  $rc = Read-GmsaNotifyConfig $path
  if (-not $rc.Enabled) { Write-GmsaInfo "email notifications: off ($path has Enabled = `$false)"; return $false }
  if ($rc.Problems) { Write-GmsaWarn "email notifications: off -- $path`: $($rc.Problems -join '; ')"; return $false }
  $c = $rc.Config
  $subjHost = if ($c.SubjectHost -ieq 'console') { Get-GmsaShortName ([Environment]::MachineName) } elseif ($c.SubjectHost) { $c.SubjectHost } elseif ($ManagementServer) { Get-GmsaShortName $ManagementServer } else { Get-GmsaShortName ([Environment]::MachineName) }
  $script:GmsaNotify = [pscustomobject]@{
    Path = $path; Config = $c; Host = $subjHost; Pending = (New-Object System.Collections.ArrayList); LastSent = $null
    Sender = $Sender; Clock = $Clock; OutboxOnly = [bool]$OutboxOnly; Outbox = (Join-Path (Get-GmsaLogDir $WorkDir) 'notify-outbox')
    Timing = @{}; Sent = 0; Held = 0; Failed = 0; Provider = $Provider; Sleep = $null }
  # every wait of apply goes through the provider's Sleep: held emails go out there once the interval has passed
  if ($Provider -and $Provider.ContainsKey('Sleep')) { $script:GmsaNotify.Sleep = $Provider.Sleep; $Provider.Sleep = { param($Seconds) Invoke-GmsaNotifyTick; & $script:GmsaNotify.Sleep $Seconds } }
  Write-GmsaInfo ("email notifications: on ({0} -> {1} via {2}:{3}; at most one per {4} min, failures included){5}" -f $c.From, ($c.To -join ', '), $c.SmtpServer, $c.Port, $c.MinIntervalMinutes, $(if ($OutboxOnly) { ' -- simulated fleet: written to gmsactl-logs\notify-outbox, not sent' }))
  return $true
}

function Test-GmsaNotifyOn { return [bool]$script:GmsaNotify }

# Measured minutes stopped for a kind of group in this run (estimates for the next ones).
function Add-GmsaNotifyTiming { param([string]$Kind, [double]$Minutes)
  if (-not $script:GmsaNotify) { return }
  if (-not $script:GmsaNotify.Timing.ContainsKey($Kind)) { $script:GmsaNotify.Timing[$Kind] = New-Object System.Collections.ArrayList }
  [void]$script:GmsaNotify.Timing[$Kind].Add($Minutes) }

function Get-GmsaNotifyEstimate { param([string]$Kind)
  $t = @(if ($script:GmsaNotify -and $script:GmsaNotify.Timing.ContainsKey($Kind)) { $script:GmsaNotify.Timing[$Kind] })
  if ($t.Count) { $m = ($t | Measure-Object -Average).Average
                  return @{ Minutes = [int][math]::Max(1, [math]::Ceiling($m)); Source = "average of $($t.Count) earlier group(s) of this kind in this run" } }
  $d = if ($script:GmsaNotify) { $script:GmsaNotify.Config.EstimateMinutes } else { @{} }
  $m = if ($d.ContainsKey($Kind)) { [double]$d[$Kind] } else { 20 }
  return @{ Minutes = [int][math]::Max(1, [math]::Ceiling($m)); Source = 'the default in the notification file; no group of this kind timed yet in this run' } }

# Queues one notice. Level ok|warn|fail; Label = wave or phase; Event = start|complete|FAILED|summary; Lines = body.
# -Now: the final email goes at once, with anything held. Failures are held like the rest.
function Add-GmsaNotice {
  param([ValidateSet('ok', 'warn', 'fail')] [string]$Level, [string]$Label, [string]$Event, [string[]]$Lines, [switch]$Now, [switch]$Hold)
  if (-not $script:GmsaNotify) { return }
  [void]$script:GmsaNotify.Pending.Add([pscustomobject]@{ Level = $Level; Label = $Label; Event = $Event; Lines = @($Lines); At = (Get-GmsaNotifyNow) })
  if (-not $Hold) { Send-GmsaNotifyPending -Force:$Now }   # -Hold: the caller adds more of the same moment, then sends
}

# Called at every wait (provider Sleep, heartbeats): sends what is held once the interval has passed.
function Invoke-GmsaNotifyTick {
  if (-not $script:GmsaNotify -or -not $script:GmsaNotify.Pending.Count) { return }
  Send-GmsaNotifyPending }

function Send-GmsaNotifyPending { param([switch]$Force)
  $n = $script:GmsaNotify
  if (-not $n -or -not $n.Pending.Count) { return }
  $now = Get-GmsaNotifyNow
  if (-not $Force -and $n.LastSent -and ($now - $n.LastSent).TotalMinutes -lt $n.Config.MinIntervalMinutes) {
    $n.Held = $n.Pending.Count; return }
  $items = @($n.Pending); $n.Pending.Clear(); $n.Held = 0
  $m = Format-GmsaNotifyMessage -Items $items
  $n.LastSent = $now
  Send-GmsaNotifyMessage $m
}

function Format-GmsaNotifyMessage { param([object[]]$Items)
  $n = $script:GmsaNotify
  # the emoji follows where things stand: a start whose group completed in the same email no longer counts
  $done = @($Items | Where-Object { $_.Event -eq 'complete' } | ForEach-Object { $_.Label })
  $worst = 'ok'; foreach ($i in $Items) { if ($i.Event -eq 'start' -and $done -contains $i.Label) { continue }
                                          if ($script:GmsaNotifyRank[$i.Level] -gt $script:GmsaNotifyRank[$worst]) { $worst = $i.Level } }
  if ($Items.Count -eq 1) { $what = "$($Items[0].Label) - $($Items[0].Event)" }
  else {
    $labels = @($Items | ForEach-Object { $_.Label } | Select-Object -Unique)
    $events = @($Items | ForEach-Object { $_.Event } | Select-Object -Unique)
    $lt = if ($labels.Count -le 3) { $labels -join ', ' } else { "$($labels[0..1] -join ', ') + $($labels.Count - 2) more" }
    $what = "$lt - $($events -join ', ') ($($Items.Count) updates)" }
  $subject = "$($script:GmsaNotifyEmoji[$worst]) $($n.Host) - gMSA - $what"
  $L = New-Object System.Collections.Generic.List[string]
  if ($n.Config.BodyPrepend) { $L.Add($n.Config.BodyPrepend); $L.Add('') }
  if ($Items.Count -gt 1) { $L.Add("$($Items.Count) updates in one email (at most one email per $($n.Config.MinIntervalMinutes) minutes):"); $L.Add('') }
  foreach ($i in $Items) {
    if ($Items.Count -gt 1) { $L.Add(("[{0}] {1} - {2} ({3:HH:mm})" -f $i.Level.ToUpper(), $i.Label, $i.Event, $i.At)) }
    foreach ($x in @($i.Lines)) { $L.Add([string]$x) }
    $L.Add('') }
  if ($n.Config.BodyAppend) { $L.Add($n.Config.BodyAppend) }
  return [pscustomobject]@{ Subject = $subject; Body = ($L -join "`r`n"); Level = $worst }
}

function Send-GmsaNotifyMessage { param([object]$Message)
  $n = $script:GmsaNotify
  $ok = $false; $why = ''
  try {
    if ($n.Sender) { & $n.Sender $Message; $ok = $true }
    elseif ($n.OutboxOnly) { $ok = $true }
    else {
      $mm = New-Object System.Net.Mail.MailMessage
      $mm.From = New-Object System.Net.Mail.MailAddress($n.Config.From)
      foreach ($t in $n.Config.To) { $mm.To.Add($t) }
      $mm.Subject = $Message.Subject; $mm.SubjectEncoding = [Text.Encoding]::UTF8
      $mm.Body = $Message.Body; $mm.BodyEncoding = [Text.Encoding]::UTF8; $mm.IsBodyHtml = $false
      $sc = New-Object System.Net.Mail.SmtpClient($n.Config.SmtpServer, $n.Config.Port)
      $sc.EnableSsl = $false; $sc.UseDefaultCredentials = $false; $sc.Credentials = $null; $sc.Timeout = 15000
      try { $sc.Send($mm); $ok = $true } finally { $mm.Dispose(); if ($sc -is [IDisposable]) { $sc.Dispose() } } }
  } catch { $why = Get-GmsaNotifyError $_.Exception }
  # a copy of every email in gmsactl-logs\notify-outbox (the record when the relay refused it)
  try {
    if (-not (Test-Path $n.Outbox)) { New-Item -ItemType Directory -Path $n.Outbox -Force | Out-Null }
    $f = Join-Path $n.Outbox ("{0:yyyyMMdd-HHmmss}-{1}.txt" -f (Get-Date), $(if ($ok) { 'sent' } else { 'NOT-SENT' }))
    [IO.File]::WriteAllText($f, "Subject: $($Message.Subject)`r`n`r`n$($Message.Body)", [Text.Encoding]::UTF8) } catch {}
  if ($ok) { $n.Sent++; Write-GmsaTrace "notify: sent '$($Message.Subject)'" }
  else { $n.Failed++; Write-GmsaWarn "email not sent ($($n.Config.SmtpServer):$($n.Config.Port)): $why -- kept in $($n.Outbox); apply goes on" }
  Write-GmsaJournalRecord @{ event = 'notify'; level = $Message.Level; subject = $Message.Subject; result = $(if ($ok) { 'sent' } else { "not sent: $why" }) }
}
function Get-GmsaNotifyError { param([Exception]$E) $m = $E.Message; while ($E.InnerException) { $E = $E.InnerException; $m = "$m ($($E.Message))" }; return $m }

# ---- the notices apply sends ----------------------------------------------------------------------------------

function Get-GmsaNotifyWaveLabel { param([object]$Step) if ([string]$Step.Id -match '^wave:(.+)$') { return "wave $($Matches[1])" }; return [string]$Step.Id }

# A group is about to stop services. Kind: PrimaryWave | FailoverRecorders | MobileServer.
function Send-GmsaNoticeStart {
  param([string]$Label, [string]$Kind, [string[]]$Hosts, [string]$Cover, [string]$What = 'Recording Server')
  if (-not $script:GmsaNotify) { return }
  $e = Get-GmsaNotifyEstimate $Kind; $now = Get-GmsaNotifyNow
  $L = @("$Label is starting at $($now.ToString('HH:mm')). $What service(s) stop on these host(s):", '')
  $L += @($Hosts | ForEach-Object { Get-GmsaShortName $_ } | Sort-Object -Unique)
  $L += ''; $L += "Estimated time stopped: about $($e.Minutes) minute(s), until about $($now.AddMinutes($e.Minutes).ToString('HH:mm'))"
  $L += "  (estimate from $($e.Source))"
  $L += "Failover: $Cover"
  Add-GmsaNotice -Level warn -Label $Label -Event 'start' -Lines $L -Hold
}

# The group is back (one email per group); a host that is not gets its own FAILED notice (held by the spam trap).
function Send-GmsaNoticeBack {
  param([string]$Label, [string]$Kind, [string[]]$Back, [hashtable]$NotBack = @{}, [datetime]$Since, [string]$What = 'recording on their primary again',
        [hashtable]$Only = $null, [string]$Note = '')   # Only: the NotBack hosts still to report on their own (default all)
  if (-not $script:GmsaNotify) { return }
  $mins = [math]::Round(((Get-GmsaNotifyNow) - $Since).TotalMinutes, 1)
  if (@($Back).Count) { Add-GmsaNotifyTiming $Kind $mins }
  if (@($Back).Count) {
    $L = @("$Label is complete after $mins minute(s). $(@($Back).Count) host(s) $What`:", '') + @($Back | ForEach-Object { Get-GmsaShortName $_ } | Sort-Object -Unique)
    if ($NotBack.Count) { $L += ''; $L += "$($NotBack.Count) host(s) did NOT come back (each sent in its own email):"; $L += @($NotBack.Keys | ForEach-Object { Get-GmsaShortName $_ } | Sort-Object) }
    if ($Note) { $L += ''; $L += $Note }
    Add-GmsaNotice -Level $(if ($NotBack.Count -or $Note) { 'warn' } else { 'ok' }) -Label $Label -Event 'complete' -Lines $L -Hold }
  $todo = if ($null -ne $Only) { $Only } else { $NotBack }
  foreach ($h in @($todo.Keys)) { Send-GmsaNoticeFail -Label $Label -Computer $h -Reason $todo[$h] }
}

function Send-GmsaNoticeFail { param([string]$Label, [string]$Computer, [string]$Reason)
  if (-not $script:GmsaNotify) { return }
  Add-GmsaNotice -Level fail -Label $Label -Event "FAILED $(Get-GmsaShortName $Computer)" -Lines @(
    "$(Get-GmsaShortName $Computer) did not return to active during $Label.", '', "Reason: $Reason", '',
    'Check it now in the Management Client and on the host. gmsactl apply goes on with the other hosts.') }

# Verify summary: one matrix of recorders / failover recorders / Mobile Servers; only hosts that failed or could not
# be verified are named. Findings: the Write-GmsaFinding records collected while verify ran.
function Send-GmsaNoticeVerify {
  param([object]$Plan, [object]$Inventory, [object[]]$Findings)
  if (-not $script:GmsaNotify) { return }
  $rows = Get-GmsaNotifyVerifyRows -Plan $Plan -Inventory $Inventory -Findings $Findings
  $roles = @('Recording Server', 'Failover recorder', 'Mobile Server')
  $L = @("Verify finished at $((Get-GmsaNotifyNow).ToString('HH:mm')).", '')
  $L += ('{0,-20} {1,5} {2,5} {3,11} {4,14} {5,6}' -f 'Role', 'Pass', 'Fail', 'Unverified', 'Not converted', 'Total')
  foreach ($r in $roles) { $m = @($rows | Where-Object { $_.Role -eq $r })
    $L += ('{0,-20} {1,5} {2,5} {3,11} {4,14} {5,6}' -f $r, @($m | Where-Object { $_.Status -eq 'PASS' }).Count, @($m | Where-Object { $_.Status -eq 'FAIL' }).Count,
                                                   @($m | Where-Object { $_.Status -eq 'UNVERIFIED' }).Count, @($m | Where-Object { $_.Status -eq 'NOT CONVERTED' }).Count, $m.Count) }
  $bad = @($rows | Where-Object { $_.Status -in 'FAIL', 'UNVERIFIED' })
  if ($bad) { $L += ''; $L += 'Failed or not verified:'
              foreach ($b in $bad) { $L += "$($b.Host)  $($b.Status)  ($($b.Role)): $($b.Reason)" } }
  $lvl = if (@($bad | Where-Object { $_.Status -eq 'FAIL' })) { 'fail' } elseif ($bad) { 'warn' } else { 'ok' }
  Add-GmsaNotice -Level $lvl -Label 'verify' -Event 'summary' -Lines $L
}

function Get-GmsaNotifyVerifyRows { param([object]$Plan, [object]$Inventory, [object[]]$Findings)
  $role = [ordered]@{}
  foreach ($r in @($Inventory.Recorders)) { $role[(Get-GmsaShortName $r.Host)] = 'Recording Server' }
  foreach ($f in @($Inventory.Failovers)) { $role[(Get-GmsaShortName $f.Host)] = 'Failover recorder' }
  foreach ($s in @($Plan.Steps | Where-Object { $_.Kind -eq 'svc-netsvc' -and @($_.Detail.Services) -contains 'Milestone XProtect Mobile Server' })) { $role[(Get-GmsaShortName $s.Target)] = 'Mobile Server' }
  $inPlan = @{}
  foreach ($d in @($Plan.Decisions | Where-Object { $_.Action -in 'Convert', 'Done' })) { $inPlan[(Get-GmsaShortName $d.Host)] = $true }
  foreach ($s in @($Plan.Steps | Where-Object { $_.Kind -eq 'svc-netsvc' })) { $inPlan[(Get-GmsaShortName $s.Target)] = $true }
  $why = @{}; foreach ($d in @($Plan.Decisions)) { $why[(Get-GmsaShortName $d.Host)] = "$($d.Action)$(if ($d.Reason) { ": $($d.Reason)" })" }
  foreach ($h in @($role.Keys)) {
    $mine = @($Findings | Where-Object { (Get-GmsaShortName ([string]$_.Target)) -eq $h })
    if (-not $inPlan.ContainsKey($h)) { [pscustomobject]@{ Host = $h; Role = $role[$h]; Status = 'NOT CONVERTED'; Reason = $(if ($why.ContainsKey($h)) { $why[$h] } else { 'not in the plan' }) }; continue }
    $unread = @($mine | Where-Object { $_.Message -match '(?i)unreachable|not read|could not be read' })
    $failed = @($mine | Where-Object { ($_.Level -eq 'fail' -and $unread -notcontains $_) -or ($_.Level -eq 'warn' -and $_.Message -match 'NOT RUNNING') })
    if ($failed) { [pscustomobject]@{ Host = $h; Role = $role[$h]; Status = 'FAIL'; Reason = (@($failed | ForEach-Object { $_.Message }) -join ' | ') } }
    elseif ($unread -or -not $mine) { [pscustomobject]@{ Host = $h; Role = $role[$h]; Status = 'UNVERIFIED'; Reason = $(if ($unread) { @($unread | ForEach-Object { $_.Message }) -join ' | ' } else { 'no check answered' }) } }
    else { [pscustomobject]@{ Host = $h; Role = $role[$h]; Status = 'PASS'; Reason = '' } } }
}

# The last email of an apply, as it returns to the menu: always sent, with anything still held.
function Send-GmsaNoticeComplete { param([object]$Result, [hashtable]$Outcome = @{}, [string]$ErrorText = '')
  if (-not $script:GmsaNotify) { return }
  $L = @()
  if ($ErrorText) { $L += "Apply stopped with an error: $ErrorText" }
  if ($Result) { $L += ("Apply complete: {0} step(s) changed, {1} already done, {2} waiting on a failed step, {3} failed." -f $Result.ok, $Result.nochange, $Result.skipped, $Result.failed) }
  $fails = @($Outcome.Keys | Where-Object { $Outcome[$_].Status -eq 'FAILED' } | Sort-Object)
  if ($fails) { $L += ''; $L += 'Failed steps:'; foreach ($id in $fails) { $L += "$id`: $($Outcome[$id].Reason)" } }
  $L += ''; $L += 'Details: gmsactl-logs (journal, status reports) on the console that ran apply.'
  $lvl = if ($ErrorText -or ($Result -and $Result.failed)) { 'fail' } elseif ($Result -and $Result.skipped) { 'warn' } else { 'ok' }
  Add-GmsaNotice -Level $lvl -Label 'apply' -Event 'complete' -Lines $L -Now
  Stop-GmsaNotify }

# Notifications off; the provider's own Sleep back.
function Stop-GmsaNotify {
  $n = $script:GmsaNotify
  if ($n -and $n.Provider -and $n.Sleep) { $n.Provider.Sleep = $n.Sleep }
  $script:GmsaNotify = $null
}

# The cover of a wave, in words, for its start email.
function Get-GmsaNotifyCoverText { param([object]$D, [object[]]$Batch, [scriptblock]$PartnerOf)
  switch ([string]$D.Cover) {
    'pool'      { "WITH FAILOVER -- failover group '$($D.Pool)' ($(@(([string]$D.PoolMembers -split ';') | Where-Object { $_ } | ForEach-Object { Get-GmsaShortName $_ }) -join ', ')) records for them while they are stopped" }
    'dedicated' { "WITH FAILOVER -- each host's own failover recorder records for it: $(@($Batch | ForEach-Object { "$(Get-GmsaShortName $_.Host) -> $(Get-GmsaShortName (& $PartnerOf $_))" }) -join ', ')" }
    default     { 'NO FAILOVER -- these hosts do not record until their conversion ends' } }
}

# End of a round of waves: each wave's hosts read once more. Running = back on primary recording (one email per
# wave); a host not running that was not reported yet gets a FAILED notice.
function Send-GmsaWaveRoundNotices { param([hashtable]$Provider, [object[]]$Started)
  if (-not $script:GmsaNotify) { return }
  foreach ($c in @($Started)) {
    if (-not @($c.RoundHosts).Count) { continue }
    $back = @(); $notBack = @{}
    foreach ($h in @($c.RoundHosts)) {
      if (@($c.Notified) -contains $h) { $notBack[$h] = 'reported'; continue }
      try { $st = [string](& $Provider.ServiceState $h 'Milestone XProtect Recording Server') } catch { $st = "not read ($($_.Exception.Message))" }
      if ($st -eq 'Running') { $back += $h; continue }
      $why = @(@($c.Left) | Where-Object { "$_" -like "${h}:*" } | ForEach-Object { ("$_" -split ':\s*', 2)[1] }) -join '; '
      $notBack[$h] = "Recording Server is $(if ($st) { $st } else { 'in an unknown state' })$(if ($why) { " -- $why" })" }
    # hosts already reported on their own are named in the group email, not sent twice
    $new = @{}; foreach ($k in @($notBack.Keys)) { if ($notBack[$k] -ne 'reported') { $new[$k] = $notBack[$k] } }
    $label = if ($c.Label) { $c.Label } else { Get-GmsaNotifyWaveLabel $c.Step }
    $since = if ($c.StopAt) { [datetime]$c.StopAt } else { Get-Date }
    if ($back.Count) { Send-GmsaNoticeBack -Label $label -Kind 'PrimaryWave' -Back $back -NotBack $notBack -Since $since -Only $new -Note $(if ($c.Err) { "Stopped early: $($c.Err)" } else { '' }) }
    else { foreach ($k in @($new.Keys)) { Send-GmsaNoticeFail -Label $label -Computer $k -Reason $new[$k] } }
    $c.RoundHosts = @() }
  Send-GmsaNotifyPending
}
