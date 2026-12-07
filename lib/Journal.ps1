<#
  Journal.ps1 -- append-only JSON-lines journal: one INTENT line before each action
  that changes something, one RESULT line after it. A crash or a lost connection leaves the intent on
  disk, which is exactly what a reviewer needs to see.

  File: <work folder>\gmsactl-logs\<management server>.journal.jsonl. Each line is written and flushed
  before the action proceeds. Credentials are never journaled: only the user name of the account
  that ran the tool, and the account names being granted or converted.

  The journal is also the resume record: Get-GmsaStepState returns the last RESULT per step id, so a
  re-run skips steps that already succeeded for the same plan.
#>
Set-StrictMode -Version Latest

$script:JournalPath = $null
$script:JournalRun  = $null
$script:JournalOp   = $null
$script:GmsaRunMarker = $null      # this window's run marker (apply / prepare), removed as the run ends
$script:GmsaFindingSink = $null   # verify inside apply: findings collected for the summary email (lib\Notify.ps1)

function Get-GmsaLogDir {
  param([string]$WorkDir)
  $d = Join-Path $WorkDir 'gmsactl-logs'
  if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
  return $d
}

function Get-GmsaSafeName { param([string]$Name) return (($Name -replace '[^A-Za-z0-9._-]', '_').ToLower()) }

function Get-GmsaJournalPath {
  param([string]$WorkDir, [string]$ManagementServer)
  return Join-Path (Get-GmsaLogDir $WorkDir) ((Get-GmsaSafeName $ManagementServer) + '.journal.jsonl')
}

function Write-GmsaJournalRecord {
  param([hashtable]$Record)
  if (-not $script:JournalPath) { return }
  $rec = [ordered]@{ ts = (Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz'); run = $script:JournalRun }
  foreach ($k in $Record.Keys) { $rec[$k] = $Record[$k] }
  $line = ($rec | ConvertTo-Json -Compress -Depth 6)
  $fs = [System.IO.File]::Open($script:JournalPath, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
  try {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($line + "`n")
    $fs.Write($bytes, 0, $bytes.Length)
    $fs.Flush($true)
  } finally { $fs.Dispose() }
}

function Start-GmsaJournal {
  param([string]$Path, [string]$Op, [string[]]$Argv)
  $script:JournalPath = $Path
  $script:JournalRun  = ([guid]::NewGuid().ToString('N')).Substring(0, 12)
  $script:JournalOp   = $Op
  $user = try { [Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { $env:USERNAME }
  if (-not $user) { $user = 'unknown' }
  Write-GmsaJournalRecord @{ event = 'run-start'; op = $Op; argv = @($Argv); user = $user; workstation = [Environment]::MachineName }
  return $script:JournalRun
}

function Write-GmsaIntent {
  param([string]$Step, [string]$Target, [string]$Action, [hashtable]$Detail = @{})
  $r = @{ event = 'intent'; op = $script:JournalOp; step = $Step; target = $Target; action = $Action }
  foreach ($k in $Detail.Keys) { $r[$k] = $Detail[$k] }
  Write-GmsaJournalRecord $r
}

function Write-GmsaResult {
  param([string]$Step, [string]$Target, [string]$Action,
        [ValidateSet('OK','FAILED','SKIPPED','NO CHANGE','DRY RUN')] [string]$Status, [hashtable]$Detail = @{})
  $r = @{ event = 'result'; op = $script:JournalOp; step = $Step; target = $Target; action = $Action; status = $Status }
  foreach ($k in $Detail.Keys) { $r[$k] = $Detail[$k] }
  Write-GmsaJournalRecord $r
}

function Stop-GmsaJournal {
  param([hashtable]$Summary = @{})
  $r = @{ event = 'run-end'; op = $script:JournalOp }
  foreach ($k in $Summary.Keys) { $r[$k] = $Summary[$k] }
  Write-GmsaJournalRecord $r
}

function Read-GmsaJournal {
  param([string]$Path)
  $out = @()
  if (-not (Test-Path $Path)) { return ,$out }
  foreach ($ln in (Get-Content -Path $Path -Encoding UTF8)) {
    if (-not $ln.Trim()) { continue }
    try { $out += ($ln | ConvertFrom-Json) } catch { $out += [pscustomobject]@{ event = 'unreadable'; raw = $ln.Substring(0, [Math]::Min(200, $ln.Length)) } }
  }
  return ,$out
}

# Last RESULT per step id for one plan (plan id recorded on every apply result line).
function Get-GmsaStepState {
  param([object[]]$Records, [string]$PlanId)
  $state = @{}
  foreach ($r in $Records) {
    if ($r.event -ne 'result') { continue }
    $pid_ = if ($r.PSObject.Properties.Name -contains 'plan') { [string]$r.plan } else { '' }
    if ($PlanId -and $pid_ -ne $PlanId) { continue }
    if ($r.PSObject.Properties.Name -contains 'step' -and $r.step) { $state[[string]$r.step] = [string]$r.status }
  }
  return $state
}

# The latest reason (or detail) journaled per step of a plan: what the status report shows for a failed or
# skipped step, so another team can act on it without the journal.
function Get-GmsaStepReasons {
  param([object[]]$Records, [string]$PlanId)
  $why = @{}
  foreach ($r in $Records) {
    if ($r.event -ne 'result') { continue }
    $pid_ = if ($r.PSObject.Properties.Name -contains 'plan') { [string]$r.plan } else { '' }
    if (-not ($r.PSObject.Properties.Name -contains 'step' -and $r.step)) { continue }
    # a rollback runs outside the plan (fire and forget, or the rollback command): kept whatever the plan
    if ($PlanId -and $pid_ -ne $PlanId -and [string]$r.step -notlike 'rollback:*') { continue }
    $t = $null; if ($r.PSObject.Properties.Name -contains 'ts' -and $r.ts) { $t = if ($r.ts -is [datetime]) { [datetime]$r.ts } else { try { [DateTimeOffset]::Parse([string]$r.ts, [Globalization.CultureInfo]::InvariantCulture).LocalDateTime } catch { $null } } }
    if ($t) { $why["@ts:$([string]$r.step)"] = $t }
    $why[[string]$r.step] = if ([string]$r.step -like 'rollback:*') { "$([string]$r.status) $(if ($t) { $t.ToString('yyyy-MM-dd_HH:mm') })$(if ($r.PSObject.Properties.Name -contains 'reason') { ": $([string]$r.reason)" })" }
                            elseif ($r.PSObject.Properties.Name -contains 'reason') { [string]$r.reason } else { '' }
  }
  return $why
}

# Colorized journal listing (the 'journal' command).
function Show-GmsaJournal {
  param([string]$Path, [int]$Last = 0)
  $recs = Read-GmsaJournal $Path
  if (-not $recs -or $recs.Count -eq 0) { Write-GmsaInfo "${Path}: no journal yet"; return }
  if ($Last -gt 0 -and $recs.Count -gt $Last) { $recs = $recs[($recs.Count - $Last)..($recs.Count - 1)] }
  foreach ($r in $recs) {
    # PowerShell 7's ConvertFrom-Json turns ISO timestamps into DateTime; show them as written
    if ($r.PSObject.Properties.Name -contains 'ts' -and $r.ts -is [datetime]) { $r.ts = $r.ts.ToString('yyyy-MM-ddTHH:mm:ss') }
    switch ($r.event) {
      'run-start' { Write-GmsaHeading ("{0}  run {1}  {2}  by {3} on {4}" -f $r.ts, $r.run, $r.op, $r.user, $r.workstation) }
      'intent'    { Write-GmsaPlan ("{0}  {1}  {2}: {3}" -f $r.ts, $r.step, $r.target, $r.action) }
      'result'    {
        $st = [string]$r.status
        $why = if ($r.PSObject.Properties.Name -contains 'reason') { " - $($r.reason)" } else { '' }
        $msg = "{0}  {1}  {2}: {3} {4}{5}" -f $r.ts, $r.step, $r.target, $r.action, $st, $why
        switch ($st) { 'OK' { Write-GmsaOk $msg } 'NO CHANGE' { Write-GmsaOk $msg } 'SKIPPED' { Write-GmsaSkip $msg }
                       'DRY RUN' { Write-GmsaInfo $msg } default { Write-GmsaFail $msg } }
      }
      'finding'   {
        $lv = if ($r.PSObject.Properties.Name -contains 'level') { [string]$r.level } else { 'info' }
        if ($lv -notin 'ok','warn','fail','info','plan','skip') { $lv = 'info' }
        Write-GmsaLine $lv ("{0}  {1}: {2}" -f $r.ts, $r.target, $r.message)
      }
      'run-end'   {
        $parts = @(); foreach ($p in $r.PSObject.Properties) { if ($p.Name -notin 'ts','run','event','op') { $parts += "$($p.Name)=$($p.Value)" } }
        Write-GmsaInfo ("{0}  run {1} end: {2}" -f $r.ts, $r.run, ($parts -join ', '))
      }
      default     { Write-GmsaWarn ("unreadable journal line: {0}" -f $r.raw) }
    }
  }
}

# A finding (audit/verify observation) goes to the screen AND the journal.
function Write-GmsaFinding {
  param([ValidateSet('ok','warn','fail','info','plan','skip')] [string]$Level, [string]$Target, [string]$Message, [hashtable]$Detail = @{})
  Write-GmsaLine $Level "${Target}: $Message"
  if ($null -ne $script:GmsaFindingSink) { [void]$script:GmsaFindingSink.Add([pscustomobject]@{ Level = $Level; Target = $Target; Message = $Message }) }
  $r = @{ event = 'finding'; op = $script:JournalOp; level = $Level; target = $Target; message = $Message }
  foreach ($k in $Detail.Keys) { $r[$k] = $Detail[$k] }
  Write-GmsaJournalRecord $r
}

# ---------------------------------------------------------------------------------------------------------------
# Several gmsactl windows, one work folder (one window per Management Server, same logs).
# Per Management Server: journal, inventory, plan, change report, run marker -- nothing shared. Shared by all:
# the status CSVs (rows keyed by Management Server), merged under a lock so no window loses another's rows.
# ---------------------------------------------------------------------------------------------------------------
function Invoke-GmsaFileLock {
  param([string]$Path, [scriptblock]$Script, [int]$TimeoutSec = 120)
  $h = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes(([IO.Path]::GetFullPath($Path)).ToLowerInvariant()))).Replace('-', '').Substring(0, 24)
  $m = $null; $got = $false
  try { $m = New-Object System.Threading.Mutex($false, "Global\gmsactl-$h") } catch { try { $m = New-Object System.Threading.Mutex($false, "gmsactl-$h") } catch { $m = $null } }
  try {
    if ($m) { try { $got = $m.WaitOne($TimeoutSec * 1000) } catch [System.Threading.AbandonedMutexException] { $got = $true }   # abandoned: a window that was closed mid-write
              if (-not $got) { Write-GmsaWarn "$Path held by another gmsactl window for $TimeoutSec s: written without waiting longer" } }
    & $Script
  } finally { if ($got) { try { $m.ReleaseMutex() } catch {} }; if ($m) { $m.Dispose() } }
}

# Run marker: <work folder>\gmsactl-logs\<management server>.running.json, written when apply (or prepare) starts
# and removed when it ends, error or not. Left behind = that run did not end (window closed, process killed,
# console rebooted): the next launch offers to resume it. A marker whose process is still
# alive = that Management Server is being worked on in another window: a second apply of it is refused.
function Get-GmsaRunMarkerPath { param([string]$WorkDir, [string]$Key) return (Join-Path (Get-GmsaLogDir $WorkDir) ((Get-GmsaSafeName $Key) + '.running.json')) }
function Test-GmsaRunMarkerAlive { param([object]$Marker)
  try { $p = Get-Process -Id ([int]$Marker.pid) -ErrorAction Stop } catch { return $false }
  if ([string]$Marker.computer -and [string]$Marker.computer -ne [Environment]::MachineName) { return $true }   # another console: cannot tell, assume alive
  try { $st = $p.StartTime.ToUniversalTime().ToString('yyyyMMddHHmmss'); return ($st -eq [string]$Marker.processStart) }
  catch { return ($p.ProcessName -eq [string]$Marker.processName) }   # start time not readable: same program name counts as alive
}
function Read-GmsaRunMarker { param([string]$Path)
  try { $m = Get-Content -Raw -Path $Path -ErrorAction Stop | ConvertFrom-Json; $m | Add-Member -NotePropertyName Path -NotePropertyValue $Path -Force; return $m } catch { return $null } }
function Enter-GmsaRunMarker {
  param([string]$WorkDir, [string]$Key, [string]$ManagementServer, [string]$Op)
  $path = Get-GmsaRunMarkerPath $WorkDir $Key
  $old = if (Test-Path $path) { Read-GmsaRunMarker $path } else { $null }
  if ($old -and (Test-GmsaRunMarkerAlive $old)) {
    throw "$ManagementServer is already being worked on in another gmsactl window ($($old.op) since $($old.started) UTC, process $($old.pid) on $($old.computer)). One window per Management Server; wait for it, or close it first"
  }
  if ($old) { Write-GmsaWarn "the last $($old.op) of $ManagementServer (started $($old.started) UTC) did not end cleanly: resuming -- finished steps are skipped, the step that was running is checked and done again" }
  $me = Get-Process -Id $PID
  $st = try { $me.StartTime.ToUniversalTime().ToString('yyyyMMddHHmmss') } catch { '' }   # not an ISO date: PowerShell 7 would turn it into a DateTime
  $rec = [ordered]@{ managementServer = $ManagementServer; key = $Key; op = $Op; pid = $PID; processStart = $st; processName = $me.ProcessName
                     computer = [Environment]::MachineName; user = "$env:USERDOMAIN\$env:USERNAME"; started = [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm'); run = $script:JournalRun }
  [IO.File]::WriteAllText($path, ($rec | ConvertTo-Json -Compress))
  $script:GmsaRunMarker = $path
}
function Exit-GmsaRunMarker {
  if (-not $script:GmsaRunMarker) { return }
  try { $m = Read-GmsaRunMarker $script:GmsaRunMarker; if ($m -and [int]$m.pid -eq $PID) { Remove-Item -LiteralPath $script:GmsaRunMarker -Force -ErrorAction Stop } } catch {}
  $script:GmsaRunMarker = $null
}
# Runs that did not end: markers whose process is gone, newest first, each with the last step it began.
function Get-GmsaUnfinishedRuns { param([string]$WorkDir)
  $out = @()
  foreach ($f in @(Get-ChildItem -Path (Get-GmsaLogDir $WorkDir) -Filter '*.running.json' -File -ErrorAction SilentlyContinue)) {
    $m = Read-GmsaRunMarker $f.FullName
    if (-not $m -or (Test-GmsaRunMarkerAlive $m)) { continue }
    $last = ''
    try { $jp = Get-GmsaJournalPath $WorkDir ([string]$m.key)
          if (Test-Path $jp) { foreach ($ln in @(Get-Content -Path $jp -Tail 400 -Encoding UTF8)) {
              try { $r = $ln | ConvertFrom-Json } catch { continue }
              if ($r.PSObject.Properties.Name -contains 'run' -and [string]$r.run -eq [string]$m.run -and $r.PSObject.Properties.Name -contains 'step' -and $r.event -in 'intent', 'result') {
                $hm = if ($r.ts -is [datetime]) { $r.ts.ToString('HH:mm') } else { ([string]$r.ts).Substring(11, 5) }
                $last = "$($r.step) $(if ($r.event -eq 'intent') { 'started' } else { [string]$r.status }) at $hm" } } } } catch {}
    $out += [pscustomobject]@{ ManagementServer = [string]$m.managementServer; Key = [string]$m.key; Op = [string]$m.op; Started = [string]$m.started; User = [string]$m.user; LastStep = $last; Path = $f.FullName }
  }
  return @($out | Sort-Object Started -Descending)
}
