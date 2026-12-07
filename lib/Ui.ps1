<#
  Ui.ps1 -- gmsactl console output: bracketed, colored state tokens.

    [ ok ] good event        green
    [warn] needs attention   yellow
    [FAIL] bad event         red
    [info] information       cyan
    [plan] intended action   magenta
    [skip] not applicable    dark gray

  NO_COLOR (any value) or a redirected console gives plain text. Every line is also appended to the
  run's text log (Set-GmsaUiLog) without color codes, so the log reads the same as the screen.
#>
Set-StrictMode -Version Latest

$script:UiLog = $null
$script:UiTokens = @{ ok = ' ok '; warn = 'warn'; fail = 'FAIL'; info = 'info'; plan = 'plan'; skip = 'skip' }
$script:UiColors = @{ ok = 'Green'; warn = 'Yellow'; fail = 'Red'; info = 'Cyan'; plan = 'Magenta'; skip = 'DarkGray' }
# ANSI codes for the same colors. Each line is ONE Write-Host call: output captured with *>&1 would
# otherwise put each colored piece on its own line.
$script:UiAnsi = @{ ok = '32'; warn = '33'; fail = '31'; info = '36'; plan = '35'; skip = '90' }

function Set-GmsaUiLog { param([string]$Path) $script:UiLog = $Path }

function Test-GmsaUiColor {
  if ($env:NO_COLOR) { return $false }
  if ($Host.Name -ne 'ConsoleHost') { return $false }   # remoting and other hosts: plain text
  if (-not (Test-GmsaInteractive)) { return $false }     # scheduled task / service / redirected input: nobody is watching
  try { if (-not $Host.UI.SupportsVirtualTerminal) { return $false } } catch { return $false }
  try { if ([Console]::IsOutputRedirected) { return $false } } catch { return $false }
  return $true
}

function Write-GmsaLine {
  param([ValidateSet('ok','warn','fail','info','plan','skip')] [string]$State, [string]$Message)
  $tok = $script:UiTokens[$State]
  if (Test-GmsaUiColor) {
    $e = [char]27
    Write-Host ("[{0}[{1}m{2}{0}[0m] {3}" -f $e, $script:UiAnsi[$State], $tok, $Message)
  } else {
    Write-Host "[$tok] $Message"
  }
  if ($script:UiLog) {
    $stamp = (Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz')
    Add-Content -Path $script:UiLog -Value ("{0} [{1}] {2}" -f $stamp, $tok, $Message) -Encoding UTF8
  }
}
# One line per item under a finding, indented, cut to the console width (a long list such as the storage list on
# one line clutters the output). The log gets the full text.
function Get-GmsaConsoleWidth { try { $w = [int]$Host.UI.RawUI.WindowSize.Width; if ($w -ge 40) { return $w } } catch {}; return 120 }
function Write-GmsaSubLines { param([string[]]$Lines, [int]$Indent = 7)
  $max = (Get-GmsaConsoleWidth) - 8 - $Indent
  foreach ($l in @($Lines)) { if (-not $l) { continue }
    $t = if ($l.Length -gt $max -and $max -gt 10) { $l.Substring(0, $max - 3) + '...' } else { $l }
    Write-Host ((' ' * (7 + $Indent)) + $t)
    if ($script:UiLog) { Add-Content -Path $script:UiLog -Value ("{0} [sub ] {1}{2}" -f (Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz'), (' ' * $Indent), $l) -Encoding UTF8 } }
}
function Write-GmsaOk   { param([string]$Message) Write-GmsaLine ok   $Message }
function Write-GmsaWarn { param([string]$Message) Write-GmsaLine warn $Message }
function Write-GmsaFail { param([string]$Message) Write-GmsaLine fail $Message }
function Write-GmsaInfo { param([string]$Message) Write-GmsaLine info $Message }
function Write-GmsaPlan { param([string]$Message) Write-GmsaLine plan $Message }
function Write-GmsaSkip { param([string]$Message) Write-GmsaLine skip $Message }

function Write-GmsaHeading {
  param([string]$Message)
  Write-Host ''
  if (Test-GmsaUiColor) { Write-Host $Message -ForegroundColor White } else { Write-Host $Message }
  if ($script:UiLog) { Add-Content -Path $script:UiLog -Value "`r`n== $Message" -Encoding UTF8 }
}

function Test-GmsaInteractive {
  if ($env:GMSACTL_FORCE_INTERACTIVE -eq '1') { return $true }   # rehearsal/test hook: prompts read through Read-Host even when input is redirected
  try { return (-not [Console]::IsInputRedirected) -and [Environment]::UserInteractive } catch { return $false }
}

# Keys pressed while gmsactl was busy are discarded before every question (an Enter pressed during a long /register
# wait would otherwise answer the next typed confirmation before it was shown, declining the change).
function Clear-GmsaTypeAhead {
  try { if (-not [Console]::IsInputRedirected) { $n = 0; while ([Console]::KeyAvailable -and $n -lt 4096) { [void][Console]::ReadKey($true); $n++ }
          if ($n) { Write-GmsaTrace "dropped $n key(s) typed while gmsactl was busy" } } } catch {}
}
# QuickEdit off while gmsactl runs (a long run can otherwise stand still for hours with no output at all).
# A click in a QuickEdit console starts a selection, and Windows then holds the program at its next line of
# output until Esc or Enter. Restored as gmsactl ends.
function Disable-GmsaQuickEdit {
  try {
    if ([Environment]::OSVersion.Platform -ne 'Win32NT' -or [Console]::IsInputRedirected) { return $null }
    if (-not ('GmsaNative.ConsoleMode' -as [type])) {
      Add-Type -Namespace GmsaNative -Name ConsoleMode -ErrorAction Stop -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)] public static extern System.IntPtr GetStdHandle(int nStdHandle);
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetConsoleMode(System.IntPtr h, out uint mode);
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetConsoleMode(System.IntPtr h, uint mode);
'@ }
    $h = [GmsaNative.ConsoleMode]::GetStdHandle(-10); $m = [uint32]0
    if (-not [GmsaNative.ConsoleMode]::GetConsoleMode($h, [ref]$m)) { return $null }
    if (-not ($m -band 0x40)) { return $null }   # QuickEdit already off
    if ([GmsaNative.ConsoleMode]::SetConsoleMode($h, (($m -band (-bnot [uint32]0x40)) -bor 0x80))) { Write-GmsaTrace 'console QuickEdit off while gmsactl runs (a click in the window would otherwise pause it)'; return $m }
  } catch { Write-GmsaTrace "QuickEdit not changed: $($_.Exception.Message)" }
  return $null
}
function Restore-GmsaQuickEdit { param($Mode)
  if ($null -eq $Mode) { return }
  try { [void][GmsaNative.ConsoleMode]::SetConsoleMode([GmsaNative.ConsoleMode]::GetStdHandle(-10), [uint32]$Mode) } catch {}
}
function Read-GmsaAnswer {
  param([string]$Prompt, [string]$Default = '')
  $suffix = if ($Default) { " [$Default]" } else { '' }
  Clear-GmsaTypeAhead
  $v = Read-Host "$Prompt$suffix"
  if (-not $v) { return $Default }
  return $v.Trim()
}

# An account typed in the console. Get-Credential in Windows PowerShell 5.1 opens a separate window that
# often appears behind the console (RDP, Windows Terminal), so the run looks stalled; this never leaves
# the console. The password is read hidden into a SecureString and is never echoed, logged or stored.
function Read-GmsaCredential {
  param([string]$Prompt, [string]$UserName = '')
  Write-Host $Prompt
  Clear-GmsaTypeAhead
  $u = Read-Host "  user name$(if ($UserName) { " [$UserName]" })"
  if (-not $u) { $u = $UserName }
  if (-not $u) { return $null }
  $pw = Read-Host "  password for $($u.Trim())" -AsSecureString
  return New-Object Management.Automation.PSCredential($u.Trim(), $pw)
}

# The password of a known account (the account is not asked: a prompt that allowed another user name to be typed for
# a detected old account would collect an account the rollback never uses). Empty = skipped ($null).
function Read-GmsaAccountPassword {
  param([string]$Prompt, [string]$Account)
  Write-Host $Prompt
  Clear-GmsaTypeAhead
  $pw = Read-Host "  password for $Account" -AsSecureString
  if (-not $pw -or $pw.Length -eq 0) { return $null }
  return New-Object Management.Automation.PSCredential($Account, $pw)
}

# After a rejected password: the password typed twice, until both entries match, so a mistyped retry
# cannot add another failed logon toward the account's lockout. At most
# $script:GmsaMaxPasswordTries rejections per account in one run; then the run stops.
$script:GmsaMaxPasswordTries = 3
function Read-GmsaPasswordTwice {
  param([string]$UserName)
  while ($true) {
    $p1 = Read-Host "  re-enter the password for $UserName" -AsSecureString
    $p2 = Read-Host '  confirm the password' -AsSecureString
    $a = [Net.NetworkCredential]::new('', $p1).Password; $b = [Net.NetworkCredential]::new('', $p2).Password
    if (-not $a) { throw "no password typed for ${UserName}: stopping" }
    if ($a -ceq $b) { return $p1 }
    Write-GmsaWarn '  the two entries do not match: type the password twice again'
  }
}
# One rejected password: say so, stop when the run cannot ask or the limit is reached, else the password
# typed twice. Returns the new credential.
function Request-GmsaPasswordAgain {
  param([pscredential]$Credential, [string]$What, [int]$Try, [string]$Reason)
  Write-GmsaFail "the $What password for $($Credential.UserName) was refused$(if ($Reason) { " ($Reason)" })"
  if (-not (Test-GmsaInteractive)) { throw "the $What password for $($Credential.UserName) was refused and this run cannot ask again: give the correct one and run again. Nothing was changed by this check" }
  if ($Try -ge $script:GmsaMaxPasswordTries) { throw "the $What password for $($Credential.UserName) was refused $Try times: stopping before the account is locked out. Check the account (and whether it is already locked) and run again" }
  Write-GmsaInfo "  type it twice; the entries must match before it is tried again ($Try of $script:GmsaMaxPasswordTries refusals)"
  return New-Object Management.Automation.PSCredential($Credential.UserName, (Read-GmsaPasswordTwice $Credential.UserName))
}
# A domain account's password, checked against its domain once (one logon attempt): 'ok', 'bad', or
# 'unknown: <why>' (local accounts, no DC reachable: the first real use will tell).
function Test-GmsaDomainPassword {
  param([pscredential]$Credential)
  $u = $Credential.UserName
  if ($u -match '^([^\\]+)\\(.+)$') { $dom = $Matches[1]; $name = $Matches[2] } elseif ($u -match '^(.+)@(.+)$') { $dom = $Matches[2]; $name = $Matches[1] } else { return 'unknown: no domain in the user name' }
  if ($dom -eq '.' -or $dom -ieq $env:COMPUTERNAME) { return 'unknown: a local account' }
  try {
    Add-Type -AssemblyName System.DirectoryServices.AccountManagement
    $ctx = New-Object DirectoryServices.AccountManagement.PrincipalContext([DirectoryServices.AccountManagement.ContextType]::Domain, $dom)
    try { if ($ctx.ValidateCredentials($name, $Credential.GetNetworkCredential().Password, [DirectoryServices.AccountManagement.ContextOptions]::Negotiate)) { return 'ok' } else { return 'bad' } }
    finally { $ctx.Dispose() }
  } catch { return "unknown: $($_.Exception.Message)" }
}
# Ask until the domain accepts the password (or the run stops); 'unknown' is accepted as typed.
function Confirm-GmsaDomainPassword {
  param([pscredential]$Credential, [string]$What)
  for ($try = 1; ; $try++) {
    $r = Test-GmsaDomainPassword $Credential
    if ($r -eq 'ok') { Write-GmsaOk "$What password for $($Credential.UserName) accepted by the domain"; return $Credential }
    if ($r -ne 'bad') { Write-GmsaTrace "password check for $($Credential.UserName): $r"; return $Credential }
    $Credential = Request-GmsaPasswordAgain $Credential $What $try 'the domain refused it'
  }
}

# Heartbeat for long waits: one line about every $Every seconds, so a wait never looks like a hang.
# Usage: $hb = New-GmsaHeartbeat 'REC01 rebooting'; ... in the loop: Write-GmsaHeartbeat $hb
function New-GmsaHeartbeat { param([string]$What, [int]$Every = 60, [int]$LimitMin = 0)
  return @{ What = $What; Start = (Get-Date); Next = (Get-Date).AddSeconds($Every); Every = $Every; Limit = $LimitMin } }
function Write-GmsaHeartbeat { param([hashtable]$Hb)
  if (Get-Command Invoke-GmsaNotifyTick -ErrorAction SilentlyContinue) { Invoke-GmsaNotifyTick }   # held emails go out during long waits
  if ((Get-Date) -lt $Hb.Next) { return }
  $e = (Get-Date) - $Hb.Start; $Hb.Next = (Get-Date).AddSeconds($Hb.Every)
  Write-GmsaInfo ("  ... {0}: still waiting ({1}:{2:00}{3})" -f $Hb.What, [int][math]::Floor($e.TotalMinutes), $e.Seconds, $(if ($Hb.Limit) { " of up to $($Hb.Limit) min" }))
}

# Keep the console awake during a long command: the same Windows request a media player or a
# Teams/WebEx meeting makes (SetThreadExecutionState). Always: ES_SYSTEM_REQUIRED (no sleep while it works). With
# -Display (-KeepScreenOn, opt-in): also ES_DISPLAY_REQUIRED -- the display stays on and the screen saver and the
# idle lock (machine inactivity limit) are held off, which leaves an unattended console unlocked. Released when
# the command ends (-Off). Returns $true when Windows took the request. UNVERIFIED on the STIG baseline.
function Set-GmsaKeepAwake { param([switch]$Display, [switch]$Off)
  try {
    if (-not ('GmsaNative.Power' -as [type])) { Add-Type -Namespace GmsaNative -Name Power -MemberDefinition '[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint esFlags);' -ErrorAction Stop }
    $f = [uint32]2147483648   # ES_CONTINUOUS
    if (-not $Off) { $f = $f -bor [uint32]1; if ($Display) { $f = $f -bor [uint32]2 } }   # ES_SYSTEM_REQUIRED, ES_DISPLAY_REQUIRED
    return ([GmsaNative.Power]::SetThreadExecutionState($f) -ne 0)
  } catch { Write-GmsaTrace "keep-awake not set: $($_.Exception.Message)"; return $false }
}

# What could end this console session before a long command does: RDP time limits for idle and
# disconnected sessions (policy, then the RDP listener), and an idle-logoff scheduled task. Warnings only.
function Get-GmsaSessionRisks {
  $out = @()
  try {
    $rdp = [string]$env:SESSIONNAME -like 'RDP-*'
    $vals = @{}
    foreach ($k in 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services', 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp') {
      $i = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
      foreach ($n in 'MaxIdleTime', 'MaxDisconnectionTime') { if ($i -and -not $vals.ContainsKey($n) -and $i.PSObject.Properties.Name -contains $n -and [int64]$i.$n -gt 0) { $vals[$n] = [int64]$i.$n } } }
    if ($rdp -and $vals.ContainsKey('MaxIdleTime')) { $out += "RDP idle sessions are disconnected after $([int]($vals['MaxIdleTime'] / 60000)) min (policy 'Set time limit for active but idle Remote Desktop Services sessions')" }
    if ($rdp -and $vals.ContainsKey('MaxDisconnectionTime')) { $out += "disconnected RDP sessions are logged off after $([int]($vals['MaxDisconnectionTime'] / 60000)) min -- that ends gmsactl" }
    $t = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -match '(?i)idle.?log.?off' -and $_.State -ne 'Disabled' })
    if ($t) { $out += "scheduled task(s) $(@($t | ForEach-Object { $_.TaskName }) -join ', ') can log off an idle (or locked) session -- exempt this console for the change window" }
  } catch { Write-GmsaTrace "session limits not read: $($_.Exception.Message)" }
  return @($out)
}

# Typed confirmation for anything that changes a server. Non-interactive -> $false unless -Yes was given.
function Confirm-GmsaAction {
  param([string]$Prompt, [string]$Word = 'YES', [switch]$Yes)
  if ($Yes) { return $true }
  if (-not (Test-GmsaInteractive)) { return $false }
  # any case is accepted (yes = YES); Enter declines; another word is said back and asked once more (it used to be
  # taken silently as a no)
  for ($i = 0; $i -lt 2; $i++) {
    Clear-GmsaTypeAhead
    $v = ([string](Read-Host "$Prompt  Type $Word to continue")).Trim()
    if ($v -ieq $Word) { return $true }
    if (-not $v) { return $false }
    Write-GmsaWarn "  '$v' is not $Word$(if ($i -eq 0) { ': asked once more (Enter declines)' } else { ': declined' })"
  }
  return $false
}

# The scripted equivalent of an interactive choice, so a menu run can be repeated unattended.
function Write-GmsaEquivalent {
  param([string]$Command)
  Write-GmsaInfo "scripted equivalent: $Command"
}

# Debug detail for the run log only (not the screen): provider calls, timings, swallowed errors.
function Write-GmsaTrace {
  param([string]$Message)
  if (-not $script:UiLog) { return }
  Add-Content -Path $script:UiLog -Value ("{0} [dbg ] {1}" -f (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss.fffzzz'), $Message) -Encoding UTF8
}

# One failure, in full, for the run log and the journal; the screen gets the one-line message.
function Get-GmsaErrorDetail {
  param([System.Management.Automation.ErrorRecord]$ErrorRecord)
  $e = $ErrorRecord.Exception
  $chain = @(); $x = $e; while ($x) { $chain += "$($x.GetType().FullName): $($x.Message)"; $x = $x.InnerException }
  [ordered]@{
    message  = $e.Message
    type     = $e.GetType().FullName
    errorId  = [string]$ErrorRecord.FullyQualifiedErrorId
    category = [string]$ErrorRecord.CategoryInfo
    position = $(if ($ErrorRecord.InvocationInfo) { [string]$ErrorRecord.InvocationInfo.PositionMessage } else { '' })
    command  = $(if ($ErrorRecord.InvocationInfo -and $ErrorRecord.InvocationInfo.MyCommand) { [string]$ErrorRecord.InvocationInfo.MyCommand } else { '' })
    stack    = [string]$ErrorRecord.ScriptStackTrace
    chain    = $chain
  }
}
function Write-GmsaError {
  param([System.Management.Automation.ErrorRecord]$ErrorRecord, [string]$Context = '')
  $d = Get-GmsaErrorDetail $ErrorRecord
  Write-GmsaFail ("{0}{1}" -f $(if ($Context) { "${Context}: " } else { '' }), $d.message)
  Write-GmsaTrace ("ERROR {0} | type {1} | id {2} | category {3}" -f $Context, $d.type, $d.errorId, $d.category)
  foreach ($l in @(($d.position -split "`r?`n") + ($d.stack -split "`r?`n") + $d.chain)) { if ($l) { Write-GmsaTrace "  $l" } }
  if (Get-Command Write-GmsaJournalRecord -ErrorAction SilentlyContinue) { $r = @{ event = 'error'; context = $Context }; foreach ($k in $d.Keys) { $r[$k] = $d[$k] }; Write-GmsaJournalRecord $r }
}
