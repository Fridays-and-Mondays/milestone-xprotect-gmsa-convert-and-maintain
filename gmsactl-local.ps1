<#
  gmsactl-local.ps1 -- finish a gMSA conversion ON the Milestone server itself, without WinRM.

  For hosts that refuse remote administration from the gmsactl console (for example STIG WN22-MS-000080
  denies network logon to the console's administrator, and no other account is a local administrator over
  the network). The console run still does the domain part: it creates the gMSA, its retrieval group with
  this computer in it, the "Log on as a service" group joins and the file-server rights. This script, run in
  an elevated PowerShell on the Milestone server by a local administrator, does the rest:

    check            read only: the gMSA, whether this host can use it, "Log on as a service", local storage,
                     every Milestone service's account, state and registration
    convert          the conversion: local storage rights, then the same worker the console runs (service
                     accounts, URL reservations, certificate keys, ProgramData, client secrets,
                     ServerConfigurator /register, restart), then the checks again
    register         repair a broken registration on this host (for example "invalid key" / "decrypting secret"
                     after a conversion): stop the broken services, set aside the broken client secrets of the
                     Recording Server and Data Collector, ServerConfigurator /register, start them again, check
    networkservice   move the Milestone services on this host to NETWORK SERVICE (Mobile Server, Data
                     Collector, or a stopgap for a recorder): the same re-plumbing as the console's step

  Needs nothing beyond Windows PowerShell 5.1: no MilestonePSTools, no RSAT, no WinRM. It never needs a
  domain administrator. Every action is written to gmsactl-local-logs\ beside this script (a log and a JSON
  result), which the console's support bundle can be given.

  Without an interactive logon: it also runs as SYSTEM from a remote shell (a remote-support
  tool's command shell) or an endpoint-management package, which needs no network logon by an administrator. There:
    - no console to confirm on: run check, read it, then run the change with -Yes (without -Yes it is refused)
    - who ran it: SYSTEM is not a person, so a change needs -Operator (and -Ticket, optional); both go in the log,
      the JSON result and the Windows Application log
    - results: always also C:\ProgramData\gmsactl-local\latest.json (Administrators and SYSTEM only), for a
      endpoint-management sensor or a later read; logs default to C:\ProgramData\gmsactl-local\logs under SYSTEM
    - on the network SYSTEM is this computer's account: -GrantPath on a share works only if the computer may
      change that folder's permissions
    - ServerConfigurator /register does NOT work as SYSTEM (tested: exit 100, "does not have administrator
      permissions to the management server"; SYSTEM signs in as the computer account). convert, networkservice and
      register's secret repair all end in /register, so as SYSTEM they are refused before anything changes; check,
      -ProtectPath and register's local-storage grant work. -AllowSystemRegister overrides, for a computer account
      that has been given the Milestone rights (UNVERIFIED)
  Remote shell or package (one line):
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File gmsactl-local.ps1 check
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File gmsactl-local.ps1 register -Yes -Operator jdoe -Ticket CHG0012345
      (as SYSTEM: the local-storage grant only; the secret repair is refused, see above)

  Usage (elevated PowerShell on the Milestone server):
    .\gmsactl-local.ps1                       menu
    .\gmsactl-local.ps1 check
    .\gmsactl-local.ps1 convert [-Gmsa DOMAIN\name$ | -GmsaPrefix sa] [-Yes]
    .\gmsactl-local.ps1 register [-Force] [-Yes] [-GrantPath '\\server\share\folder']
    .\gmsactl-local.ps1 check -ProtectPath '\\server\share'   (mark it protected: skipped from now on)
    .\gmsactl-local.ps1 networkservice [-Services 'Milestone XProtect Mobile Server'] [-Yes]
#>
[CmdletBinding()]
param(
  [Parameter(Position = 0)] [ValidateSet('menu', 'check', 'convert', 'register', 'networkservice')] [string]$Command = 'menu',
  [string]$Gmsa = '',              # default: the name gmsactl gives this host (<GmsaPrefix><hostname>$) in this computer's domain
  [string]$GmsaPrefix = 'sa',      # gMSA name prefix: the one the console's plan uses (gmsactl-logs\<ms>.settings.json, GmsaPrefix)
  [string[]]$Services = @(),       # networkservice: which services (default: Mobile Server and Data Collector)
  [switch]$Yes,                    # no typed confirmation
  [switch]$Force,                  # register: re-register every Recording Server / Data Collector / Failover Server here, not only the broken ones
  [string[]]$ProtectPath = @(),    # storage path(s) to mark PROTECTED (write access removed on purpose): check/register skip them
  [string[]]$GrantPath = @(),      # register: storage folder(s) (often a subfolder of an archive share) the Recording Server's account gets Modify on, then a restart
  [string]$LogDir = '',
  [string]$Operator = '',          # the person behind the run (needed for a change when it runs as SYSTEM: remote shell, endpoint-management package)
  [string]$Ticket = '',            # change ticket, recorded with the result
  [switch]$AllowSystemRegister     # run ServerConfigurator /register as SYSTEM anyway: only once this computer's account has been given the Milestone rights it needs (without them it fails, exit 100)
)
$ErrorActionPreference = 'Stop'
# a 32-bit PowerShell on 64-bit Windows (an endpoint-management agent often does) sees the 32-bit registry and System32 redirection:
# start again in the 64-bit one (sysnative), with the same parameters
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess -and $PSCommandPath) {
  $ps64 = Join-Path $env:windir 'sysnative\WindowsPowerShell\v1.0\powershell.exe'
  if (Test-Path -LiteralPath $ps64) {
    # -File, not -EncodedCommand (-EncodedCommand writes every line to stderr again as CLIXML); a list goes
    # as one string joined by ';' and is split again below
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    foreach ($k in $PSBoundParameters.Keys) { $v = $PSBoundParameters[$k]
      if ($v -is [switch] -or $v -is [bool]) { if ($v) { $a += "-$k" } }
      elseif ([string](@($v) -join ';')) { $a += "-$k"; $a += [string](@($v) -join ';') } }
    $ErrorActionPreference = 'Continue'
    & $ps64 @a
    exit $LASTEXITCODE } }
# -File passes a list as one string: ';' separates paths (also from the 64-bit start above)
$GrantPath = @(@($GrantPath) | ForEach-Object { $_ -split ';' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$ProtectPath = @(@($ProtectPath) | ForEach-Object { $_ -split ';' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$here = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$script:GmsactlLocalVersion = '0.2.1'
$script:GmsaBuild = 'source'

#region gmsactl-libs (the single-file build replaces this region with the libraries and the worker)
foreach ($f in 'Ui', 'Journal', 'Planner', 'Brief', 'Connect', 'Support', 'Status', 'Provider.Live', 'Provider.Mock', 'Engine', 'Permissions', 'WinRmDiag', 'Retire', 'Rollback', 'Registration', 'Kerberos', 'Storage', 'Notify', 'Ntlm', 'Aliases') { . (Join-Path $here "lib\$f.ps1") }
$script:GmsaEmbeddedWorker = Get-Content -Raw (Join-Path $here 'worker\apply-gmsa-deltas.ps1')
#endregion gmsactl-libs

# Everything the console does "on the host" runs here, in this process: the host-side functions of the live
# provider call Invoke-GmsaRemote, which therefore runs its script block locally.
function Invoke-GmsaRemote { param([string]$Computer, [scriptblock]$Script, [object[]]$ArgumentList = @()) return (& $Script @ArgumentList) }
function Resolve-GmsaTarget { param([string]$Computer) return $env:COMPUTERNAME }

$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$isSystem = $me.User.Value -eq 'S-1-5-18'
# the fixed place for results (an endpoint-management sensor, a later read): readable by Administrators and SYSTEM only
$ResultDir = Join-Path $env:ProgramData 'gmsactl-local'
function Initialize-LocalResultDir {
  if (Test-Path -LiteralPath $ResultDir) { return }
  New-Item -ItemType Directory -Path $ResultDir -Force | Out-Null
  try { $acl = New-Object Security.AccessControl.DirectorySecurity; $acl.SetAccessRuleProtection($true, $false)
        foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))) }
        Set-Acl -LiteralPath $ResultDir -AclObject $acl } catch {}
}
try { Initialize-LocalResultDir } catch {}
if (-not $LogDir) { $LogDir = if ($isSystem) { Join-Path $ResultDir 'logs' } else { Join-Path $here 'gmsactl-local-logs' } }
New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$logFile = Join-Path $LogDir "gmsactl-local.$env:COMPUTERNAME.$stamp.log"
Set-GmsaUiLog $logFile
# protected storage paths (gmsactl-local-logs\gmsactl-protected-paths.csv): never repaired or counted as broken
Import-GmsaProtectedPaths $LogDir
$result = [ordered]@{ Tool = 'gmsactl-local'; Version = $script:GmsactlLocalVersion; Build = $script:GmsaBuild; Host = $env:COMPUTERNAME; Command = $Command
                      Started = (Get-Date).ToString('o'); User = "$env:USERDOMAIN\$env:USERNAME"; RunAs = $me.Name; Operator = $Operator; Ticket = $Ticket
                      Interactive = [bool](Test-GmsaInteractive); Launcher = ''; Steps = @(); Before = @(); After = @(); Registration = @(); Outcome = ''; Code = '' }
try { $pp = (Get-CimInstance Win32_Process -Filter "ProcessId=$PID").ParentProcessId; $result.Launcher = [string](Get-CimInstance Win32_Process -Filter "ProcessId=$pp").Name } catch {}
function Add-LocalStep { param([string]$Step, [string]$Result, [string]$Detail = '')
  $script:result.Steps += [pscustomobject]@{ Time = (Get-Date).ToString('o'); Step = $Step; Result = $Result; Detail = $Detail }
  Write-GmsaTrace "step $Step = $Result $Detail" }
# One word for the outcome (an endpoint-management sensor column, the event level): OK, CHANGED, NEEDS-ACTION, DECLINED, REFUSED, FAILED
function Get-LocalOutcomeCode { param([string]$Outcome, [object[]]$Steps)
  if ($Outcome -match '^(declined|not confirmed)') { return 'DECLINED' }
  if ($Outcome -match '^(refused|not elevated|no Milestone|nothing to do|no Recording|operator not named)') { return 'REFUSED' }
  if ($Outcome -match '^(nothing broken|already converted|checked)$') { return 'OK' }
  if ($Outcome -match '(?i)fail|broken|not available|not usable|not read|not loaded' -or @($Steps | Where-Object { $_.Result -eq 'FAILED' })) { return 'FAILED' }
  if (@($Steps | Where-Object { $_.Result -eq 'OK' })) { return 'CHANGED' }
  return 'OK'
}
function Save-LocalResult { param([string]$Outcome, [string]$Code = '')
  $script:result.Outcome = $Outcome; $script:result.Finished = (Get-Date).ToString('o')
  $script:result.Code = if ($Code) { $Code } else { Get-LocalOutcomeCode $Outcome @($script:result.Steps) }
  $j = ($script:result | ConvertTo-Json -Depth 6)
  $p = Join-Path $LogDir "gmsactl-local.$env:COMPUTERNAME.$stamp.json"
  $j | Set-Content -Path $p -Encoding UTF8
  try { Initialize-LocalResultDir; $j | Set-Content -Path (Join-Path $ResultDir 'latest.json') -Encoding UTF8
        $j | Set-Content -Path (Join-Path $ResultDir "latest-$($script:result.Command).json") -Encoding UTF8 } catch { Write-GmsaTrace "latest.json not written: $($_.Exception.Message)" }
  # the Windows Application log: who, what, the outcome (a remote shell or endpoint-management run leaves no console behind)
  try { if (-not [Diagnostics.EventLog]::SourceExists('gmsactl-local')) { New-EventLog -LogName Application -Source 'gmsactl-local' }
        $c = $script:result.Code
        $lvl, $id = switch ($c) { 'FAILED' { 'Error', 1002 } 'REFUSED' { 'Error', 1002 } 'NEEDS-ACTION' { 'Warning', 1001 } 'DECLINED' { 'Warning', 1001 } default { 'Information', 1000 } }
        Write-EventLog -LogName Application -Source 'gmsactl-local' -EventId $id -EntryType $lvl -Message ("gmsactl-local {0} {1}: {2} -- {3}`r`nrun as: {4}; operator: {5}; ticket: {6}; launched by: {7}`r`nresult: {8}" -f $script:result.Version, $script:result.Command, $c, $Outcome, $script:result.RunAs, $(if ($Operator) { $Operator } else { '(not given)' }), $(if ($Ticket) { $Ticket } else { '(none)' }), $script:result.Launcher, $p) } catch { Write-GmsaTrace "event log not written: $($_.Exception.Message)" }
  Write-GmsaInfo "log: $logFile"; Write-GmsaInfo "result: $p ($($script:result.Code))" }

function Get-LocalServices {
  @(Get-CimInstance Win32_Service -Filter "DisplayName like 'Milestone XProtect%'" | ForEach-Object {
      [pscustomobject]@{ DisplayName = [string]$_.DisplayName; Name = [string]$_.Name; State = [string]$_.State; StartMode = [string]$_.StartMode; StartName = [string]$_.StartName } })
}
# The recorder's own storage folders: every local (non-UNC) path its Recording Server log names
function Get-LocalStoragePaths {
  $p = 'C:\ProgramData\Milestone\XProtect Recording Server\Logs\RecorderEngine.log'
  if (-not (Test-Path -LiteralPath $p)) { return @() }
  @(Select-String -LiteralPath $p -Pattern 'Bank directory is (?:un)?available ".*?" \(path: (.*?)\)' -ErrorAction SilentlyContinue |
      ForEach-Object { $_.Matches[0].Groups[1].Value.TrimEnd('\') } | Where-Object { $_ -and $_ -notmatch '^\\\\' } | Sort-Object -Unique)
}
function Get-LocalDomainNetBios {
  try { $s = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://RootDSE"); $nc = [string]([adsi]'LDAP://RootDSE').Properties['defaultNamingContext'][0]
        $cfg = [string]([adsi]'LDAP://RootDSE').Properties['configurationNamingContext'][0]
        $f = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://CN=Partitions,$cfg", "(&(objectClass=crossRef)(nCName=$nc))", @('nETBIOSName'))
        $r = $f.FindOne(); if ($r) { return [string]$r.Properties['netbiosname'][0] } } catch {}
  return $env:USERDOMAIN
}
function Write-LocalRows { param([object[]]$Rows) foreach ($r in @($Rows)) { Write-GmsaRegRow $r } }

function Get-LocalChecks { param([string]$Gmsa)
  $out = [ordered]@{ Gmsa = $Gmsa; Exists = $false; Sid = ''; Ready = $null; LogonRight = @(); Storage = @(); StorageMissing = @(); Services = @(Get-LocalServices); Registration = @() }
  Write-GmsaHeading "gMSA $Gmsa"
  $sam = (($Gmsa -split '\\')[-1]).TrimEnd('$') + '$'
  try { $f = New-Object DirectoryServices.DirectorySearcher("(&(objectClass=msDS-GroupManagedServiceAccount)(sAMAccountName=$sam))"); $hit = $f.FindOne()
        $out.Exists = [bool]$hit } catch { Write-GmsaWarn "  AD not read for ${sam}: $($_.Exception.Message)" }
  if (-not $out.Exists) { Write-GmsaFail "  $Gmsa does not exist in AD (yet): run the console's apply or prepare first (phase 1 creates it), or give the name with -Gmsa"; return [pscustomobject]$out }
  Write-GmsaOk "  $Gmsa exists in AD"
  try { $out.Sid = (New-Object Security.Principal.NTAccount($Gmsa)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { Write-GmsaWarn "  $Gmsa not resolved here yet (replication): $($_.Exception.Message)" }
  $out.Ready = Test-GmsaLiveReady $env:COMPUTERNAME $Gmsa
  if (-not $out.Ready.Ready) {
    Write-GmsaInfo "  $($out.Ready.Detail) -- renewing the computer's Kerberos tickets (klist -li 0x3e7 purge)"
    & klist.exe -li 0x3e7 purge 2>&1 | Out-Null; Start-Sleep -Seconds 3
    $out.Ready = Test-GmsaLiveReady $env:COMPUTERNAME $Gmsa }
  Write-GmsaLine $(if ($out.Ready.Ready) { 'ok' } else { 'fail' }) "  $($out.Ready.Detail)"
  Write-GmsaHeading 'Log on as a service'
  try { $lf = Get-GmsaLogonRightFacts
        $pol = if ($lf.PSObject.Properties.Name -contains 'GpoAllow' -and @($lf.GpoAllow).Count) { @($lf.GpoAllow) } else { @($lf.Allow) }
        $gids = @(); if ($out.Sid) { try { $u = [adsi]"LDAP://<SID=$($out.Sid)>"; $u.RefreshCache(@('tokenGroups')); $gids = @($u.Properties['tokenGroups'] | ForEach-Object { (New-Object Security.Principal.SecurityIdentifier($_, 0)).Value }) } catch {} }
        $direct = $out.Sid -and ($pol -contains $out.Sid); $via = @($gids | Where-Object { $pol -contains $_ }); $all = $pol -contains 'S-1-5-80-0'
        $state = if ($direct -or $via -or $all) { if ($lf.AllowGpo) { "held from Group Policy '$($lf.AllowGpo)'$(if ($via) { ' through a group it is in' })" } else { 'held (local policy)' } }
                 elseif ($lf.AllowGpo) { "NOT in Group Policy '$($lf.AllowGpo)': the conversion grants it locally, and that policy removes it at its next refresh. Join the gMSA to a group the policy lists (the console's logon:$env:COMPUTERNAME step), then run check again" }
                 else { 'not held yet: the conversion grants it (local policy)' }
        $out.LogonRight = @($state)
        Write-GmsaLine $(if ($direct -or $via -or $all) { 'ok' } elseif ($lf.AllowGpo) { 'warn' } else { 'info' }) "  $Gmsa`: $state" }
  catch { Write-GmsaWarn "  not read: $($_.Exception.Message)" }
  Write-GmsaHeading 'Local storage'
  $out.Storage = @(Get-LocalStoragePaths)
  $onG = [bool]@($out.Services | Where-Object { $_.DisplayName -eq 'Milestone XProtect Recording Server' -and (Test-GmsaAccountIs ([string]$_.StartName) $Gmsa) })
  if (-not $out.Storage) { Write-GmsaInfo '  no local storage named in the Recording Server log (no Recording Server, or a fresh log)' }
  foreach ($p in $out.Storage) {
    $has = $false
    if ($out.Sid -and (Test-Path -LiteralPath $p)) { $has = [bool]@((Get-Acl -LiteralPath $p).Access | Where-Object { $ok = $false; try { $ok = $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq $out.Sid } catch {}; $ok -and $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Modify) -eq [Security.AccessControl.FileSystemRights]::Modify }) }
    Write-GmsaLine $(if ($has) { 'ok' } else { 'info' }) "  ${p}: $(if (-not (Test-Path -LiteralPath $p)) { 'not found' } elseif ($has) { "$Gmsa has Modify" } else { "$Gmsa has no Modify $(if ($onG) { "although the Recording Server already runs as it: register (menu 4) grants it" } else { 'yet (the conversion grants it)' })" })"
    if (-not $has -and $onG -and (Test-Path -LiteralPath $p)) { $out.StorageMissing += $p } }
  Write-GmsaHeading 'Milestone services'
  foreach ($s in $out.Services) { Write-GmsaInfo ("  {0,-45} {1,-8} {2,-9} {3}" -f ($s.DisplayName -replace '^Milestone XProtect ', ''), $s.State, $s.StartMode, $s.StartName) }
  Write-GmsaHeading 'Registration'
  try { $mgmt = [bool]@($out.Services | Where-Object { $_.DisplayName -eq 'Milestone XProtect Management Server' })
        $out.Registration = @(Get-GmsaRegistrationVerdict -Facts (Get-GmsaRegistrationFacts) -Server $env:COMPUTERNAME -ManagementHost:$mgmt); Write-LocalRows $out.Registration }
  catch { Write-GmsaWarn "  not read: $($_.Exception.Message)" }
  return [pscustomobject]$out
}

function Invoke-LocalWorker { param([string]$Content, [string]$Name, [string[]]$Arguments)
  $tmp = Join-Path $env:TEMP "gmsactl-local-$Name-$stamp.ps1"; $wlog = Join-Path $LogDir "gmsactl-local.$env:COMPUTERNAME.$stamp.$Name.log"
  Set-Content -Path $tmp -Value $Content -Encoding UTF8
  Write-GmsaInfo "  running the $Name worker (services restart; components register again) -- its log: $wlog"
  # an empty argument is dropped with its parameter name (-LeaveStopped '' would give "Missing an argument")
  $a2 = @(); for ($i = 0; $i -lt @($Arguments).Count; $i++) { $x = [string]$Arguments[$i]
    if ($x -like '-*' -and $i + 1 -lt @($Arguments).Count -and -not ([string]$Arguments[$i + 1]) -and -not ([string]$Arguments[$i + 1] -like '-*')) { $i++; continue }
    $a2 += $x }
  $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $tmp) + $a2
  # the worker's stderr must not stop this script ($ErrorActionPreference = Stop above)
  $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  try { & powershell.exe @argList *>&1 | ForEach-Object { [string]$_ } | Tee-Object -FilePath $wlog | ForEach-Object { Write-GmsaTrace "worker: $_" } | Out-Null; $rc = $LASTEXITCODE }
  finally { $ErrorActionPreference = $eap }
  Remove-Item $tmp -Force -ErrorAction SilentlyContinue
  return [pscustomobject]@{ Rc = $rc; Log = $wlog; Lines = @(Get-Content -LiteralPath $wlog -ErrorAction SilentlyContinue) }
}

function Test-LocalAdmin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }

# ---------------------------------------------------------------------------------------------------
Write-GmsaHeading "gmsactl-local $script:GmsactlLocalVersion on $env:COMPUTERNAME"
if (-not (Test-LocalAdmin)) { Write-GmsaFail 'run this in an elevated PowerShell (Run as administrator) by a local administrator of this server, or as SYSTEM (a remote shell or an endpoint-management package)'; Save-LocalResult 'not elevated'; exit 1 }
Write-GmsaInfo "run as $($me.Name)$(if ($Operator) { " for $Operator" })$(if ($Ticket) { " (ticket $Ticket)" })$(if (-not $result.Interactive) { '; no console (remote shell or package): changes need -Yes' })"

if (@($ProtectPath).Count) { $m = @(Add-GmsaProtectedPath $ProtectPath 'marked by the operator (-ProtectPath)'); Write-GmsaInfo "PROTECTED: $(if ($m) { $m -join ', ' } else { 'already listed' }) ($($script:GmsaProtectedFile); delete a row to undo)" }
if ($Command -eq 'menu' -and -not $result.Interactive) {
  Write-GmsaInfo 'no console to answer the menu: running check. For a change, run it by name with -Yes (and -Operator when run as SYSTEM)'
  $Command = 'check'; $result.Command = $Command }
if ($Command -eq 'menu') {
  Write-GmsaInfo '1 = check (read only)   2 = convert to the gMSA   3 = NETWORK SERVICE (Mobile Server / Data Collector / stopgap)   4 = repair registration'
  $a = Read-GmsaAnswer 'Choice' '1'
  $Command = switch ($a) { '2' { 'convert' } '3' { 'networkservice' } '4' { 'register' } default { 'check' } }
  $result.Command = $Command
}
# a change: someone named (SYSTEM is not a person), and confirmed (typed at a console, or -Yes)
$change = $Command -in 'convert', 'register', 'networkservice'
if ($change -and $isSystem -and -not $Operator) {
  if ($result.Interactive) { $Operator = Read-GmsaAnswer 'Running as SYSTEM: your name, recorded as the operator of this change'; $result.Operator = $Operator }
  if (-not $Operator) { Write-GmsaFail "running as SYSTEM: name the person behind this change with -Operator <name> (and -Ticket <change>); nothing was changed"; Save-LocalResult 'operator not named (SYSTEM run)'; exit 1 } }
if ($change -and -not $Yes -and -not $result.Interactive) {
  Write-GmsaFail "no console to confirm $Command on (remote shell or package): read the check output, then run '$Command -Yes'; nothing was changed"
  Save-LocalResult 'not confirmed: no console (add -Yes)'; exit 3 }
# ServerConfigurator /register as SYSTEM: tested, exit 100 "The user does not have administrator
# permissions to the management server" -- as SYSTEM it signs in as this computer's account, which is no Milestone
# administrator. convert and networkservice always end in /register: refused before anything changes
$sysRegNote = "ServerConfigurator /register does not work as SYSTEM: it signs in to the Management Server as $env:COMPUTERNAME`$, which is not a Milestone administrator (it exits 100, and the services stay down). Run this change from an elevated session of a person with Milestone administrator rights, or from the console where it reaches this server; -AllowSystemRegister only after this computer's account has been given those rights"
if ($isSystem -and -not $AllowSystemRegister -and $Command -in 'convert', 'networkservice') {
  Write-GmsaFail "$Command refused as SYSTEM: $sysRegNote. Nothing was changed"; Save-LocalResult 'refused: /register as SYSTEM'; exit 1 }
$svc0 = @(Get-LocalServices); $result.Before = $svc0
if (-not $svc0) { Write-GmsaFail 'no Milestone XProtect service on this host'; Save-LocalResult 'no Milestone services'; exit 1 }
if (@($svc0 | Where-Object { $_.DisplayName -eq 'Milestone XProtect Management Server' }) -and $Command -notin 'check', 'register') {
  Write-GmsaFail 'this is the Management Server host: its core services are not moved to a gMSA (the core client secret cannot be recovered). Use the console for its Mobile Server / Data Collector and Kerberos SPNs'
  Save-LocalResult 'refused: Management Server host'; exit 1 }
if (-not $Gmsa) {
  $GmsaPrefix = $GmsaPrefix.Trim().ToLower()
  if (-not (Test-GmsaNamePrefix $GmsaPrefix)) { Write-GmsaFail "-GmsaPrefix '$GmsaPrefix': 1 to 6 letters and digits, starting with a letter"; Save-LocalResult 'bad -GmsaPrefix'; exit 1 }
  $Gmsa = "$(Get-LocalDomainNetBios)\$((Get-GmsactlGmsaName $env:COMPUTERNAME $GmsaPrefix).TrimEnd('$'))`$" }

switch ($Command) {
  'check' {
    $c = Get-LocalChecks $Gmsa; $result.Registration = @($c.Registration); $result.After = @($c.Services)
    # broken storage or registration found by check (Enter at the menu): say what to run next
    $brk = @(@($c.Registration) | Where-Object { $_.Result -in 'BROKEN', 'NO EVIDENCE' })
    if ($brk -or @($c.StorageMissing).Count) {
      Write-GmsaHeading 'Next'
      Write-GmsaWarn "  to repair this host: .\gmsactl-local.ps1 register   (or 4 at the menu)$(if (@($c.StorageMissing).Count) { ' -- it also grants the local storage folder(s) above' })" }
    Save-LocalResult 'checked' $(if ($brk -or @($c.StorageMissing).Count) { 'NEEDS-ACTION' } elseif (-not $c.Exists -or ($c.Ready -and -not $c.Ready.Ready)) { 'NEEDS-ACTION' } else { 'OK' })
  }
  'convert' {
    $c = Get-LocalChecks $Gmsa
    if (-not $c.Exists -or -not $c.Sid) { Save-LocalResult 'gMSA not available'; exit 2 }
    if (-not $c.Ready.Ready) {
      Write-GmsaFail "this host cannot use $Gmsa yet: $($c.Ready.Detail)"
      Write-GmsaInfo '  usual cause: the computer joined the gMSA''s group after it started -- reboot this server, then run convert again'
      Save-LocalResult 'gMSA not usable yet (reboot)'; exit 2 }
    $todo = @($svc0 | Where-Object { -not (Test-GmsaAccountIs ([string]$_.StartName) $Gmsa) })
    if (-not $todo) { Write-GmsaOk "every Milestone service already runs as $Gmsa"; Save-LocalResult 'already converted'; exit 0 }
    $leave = @($svc0 | Where-Object { $_.State -ne 'Running' -and $_.DisplayName -notmatch 'Recording Server' } | ForEach-Object { $_.DisplayName })
    Write-GmsaHeading 'Conversion'
    Write-GmsaInfo "  $(@($todo | ForEach-Object { $_.DisplayName -replace '^Milestone XProtect ', '' }) -join ', ') -> $Gmsa$(if ($leave) { "; left stopped as found: $($leave -join ', ')" })"
    if (@($svc0 | Where-Object { $_.DisplayName -eq 'Milestone XProtect Recording Server' -and $_.State -eq 'Running' }) -and -not @($svc0 | Where-Object { $_.DisplayName -eq 'Milestone XProtect Failover Server' })) {
      Write-GmsaWarn '  this Recording Server restarts: its failover (if any) records meanwhile, otherwise recording stops for a few minutes' }
    if (-not (Confirm-GmsaAction '  Convert this host now?' -Word 'CONVERT' -Yes:$Yes)) { Write-GmsaInfo 'left as it is'; Save-LocalResult 'declined'; exit 0 }
    foreach ($p in @($c.Storage | Where-Object { Test-Path -LiteralPath $_ })) {
      # by SID, not icacls (icacls fails with 1332 while the host's DC does not know the new gMSA yet)
      try { $m = @(Set-GmsaFolderModifyBySid -Sid $c.Sid -Paths @($p) -Label $Gmsa); Add-LocalStep "storage $p" 'OK' ($m -join '; '); Write-GmsaOk "  $($m -join '; ')" }
      catch { Add-LocalStep "storage $p" 'FAILED' $_.Exception.Message; Write-GmsaFail "  $($_.Exception.Message)" } }
    $w = Invoke-LocalWorker $script:GmsaEmbeddedWorker 'convert' @('-Gmsa', $Gmsa, '-NoVmsAdmin', '-LeaveStopped', ($leave -join ';'))
    $bad = @($w.Lines | Where-Object { $_ -match 'REFUSING|FAILED|ERROR' })
    Add-LocalStep 'worker' $(if ($bad) { 'WARN' } else { 'OK' }) "rc=$($w.Rc); $(@($bad | Select-Object -First 5) -join ' | ')"
    foreach ($l in @($bad | Select-Object -First 10)) { Write-GmsaWarn "    $l" }
    Write-GmsaInfo '  waiting 60 s for the components to sign in'; Start-Sleep -Seconds 60
    $after = @(Get-LocalServices); $result.After = $after
    $wrong = @($after | Where-Object { -not (Test-GmsaAccountIs ([string]$_.StartName) $Gmsa) })
    $down = @($after | Where-Object { $_.State -ne 'Running' -and $_.StartMode -eq 'Auto' -and $leave -notcontains $_.DisplayName })
    Write-GmsaHeading 'After'
    foreach ($s in $after) { Write-GmsaInfo ("  {0,-45} {1,-8} {2,-9} {3}" -f ($s.DisplayName -replace '^Milestone XProtect ', ''), $s.State, $s.StartMode, $s.StartName) }
    if ($down) { foreach ($x in @(Get-GmsaServiceFailureFacts -Names @($down | ForEach-Object { $_.DisplayName }))) { Write-GmsaFail "  $($x.Service -replace '^Milestone XProtect ', '') not running: $(if ($x.Cause) { $x.Cause } else { 'no reason in the event logs of the last 72 hours' })" } }
    $mgmt = $false; $rows = @(Get-GmsaRegistrationVerdict -Facts (Get-GmsaRegistrationFacts) -Server $env:COMPUTERNAME -ManagementHost:$mgmt); $result.Registration = $rows
    Write-GmsaHeading 'Registration'; Write-LocalRows $rows
    $ub = @(Get-GmsaUnavailableBanks (Get-GmsaRegistrationFacts))
    if ($ub) { Write-GmsaFail "  storage NOT loaded: $(@($ub | ForEach-Object { $_.Path }) -join ', ')" }
    $outcome = if ($wrong) { "FAILED: not on $Gmsa`: $(@($wrong | ForEach-Object { $_.DisplayName }) -join ', ')" } elseif ($down -or $ub -or @($rows | Where-Object { $_.Result -eq 'BROKEN' })) { "converted, needs attention (see above)" } else { "converted: every Milestone service runs as $Gmsa and is registered" }
    Write-GmsaLine $(if ($outcome -like 'converted:*') { 'ok' } else { 'fail' }) $outcome
    Write-GmsaInfo 'then, from the console: discover and verify (this host is then Done; its SPN step runs from the console)'
    Save-LocalResult $outcome
  }
  'register' {
    # for a converted recorder that runs with "invalid key" in its event log and that the console cannot reach.
    # The client components (Recording Server, Data Collector) write a fresh secret under their own account when they
    # start after /register; an undecryptable secret must be set aside first (worker section 8: /register alone
    # leaves "decrypting secret"). The Failover Server's secret is never deleted: it is re-registered only.
    $mgmt = [bool]@($svc0 | Where-Object { $_.DisplayName -eq 'Milestone XProtect Management Server' })
    if ($mgmt) { Write-GmsaFail 'this is the Management Server host: its core cannot be repaired this way (Server Configurator there, or the installer)'; Save-LocalResult 'refused: Management Server host'; exit 1 }
    Write-GmsaHeading 'Registration now'
    $rows = @(Get-GmsaRegistrationVerdict -Facts (Get-GmsaRegistrationFacts) -Server $env:COMPUTERNAME); Write-LocalRows $rows; $result.Registration = $rows
    $want = @($rows | Where-Object { $_.Role -in 'recorder', 'failover recorder', 'failover', 'data collector' -and ($Force -or $_.Action -eq 'register' -or $_.Result -eq 'BROKEN') })
    if (@($GrantPath).Count) {
      # operator-named storage folder(s): Modify by SID for the Recording Server's account, then a restart
      $rsg = $svc0 | Where-Object { $_.DisplayName -eq 'Milestone XProtect Recording Server' } | Select-Object -First 1
      if (-not $rsg) { Write-GmsaFail 'no Recording Server on this host'; Save-LocalResult 'no Recording Server'; exit 2 }
      $acct = [string]$rsg.StartName; $sid = ''
      try { $hit = ([adsisearcher]"(sAMAccountName=$(($acct -split '\\')[-1]))").FindOne(); $sid = (New-Object Security.Principal.SecurityIdentifier($hit.Properties['objectsid'][0], 0)).Value } catch {}
      if (-not $sid) { Write-GmsaFail "  $acct not read from AD"; Save-LocalResult 'account not read from AD'; exit 2 }
      Write-GmsaHeading 'Storage grant'
      Write-GmsaInfo "  $acct gets Modify (inherited below) on: $(@($GrantPath) -join ', '); then the Recording Server restarts"
      if ($isSystem -and @($GrantPath | Where-Object { $_ -match '^\\\\' })) { Write-GmsaWarn "  run as SYSTEM: on a share this acts as $env:COMPUTERNAME`$, which changes the folder's permissions only if the file server lets it; otherwise the file-server team grants it" }
      if (-not (Confirm-GmsaAction '  Grant and restart now?' -Word 'REGISTER' -Yes:$Yes)) { Write-GmsaInfo 'left as it is'; Save-LocalResult 'declined'; exit 0 }
      try { foreach ($m in @(Set-GmsaFolderModifyBySid -Sid $sid -Paths @($GrantPath) -Label $acct)) { Write-GmsaOk "  $m"; Add-LocalStep 'storage grant' 'OK' $m } }
      catch { Write-GmsaFail "  $($_.Exception.Message)"; Add-LocalStep 'storage grant' 'FAILED' $_.Exception.Message; Save-LocalResult 'grant failed'; exit 2 }
      try { Restart-Service -DisplayName 'Milestone XProtect Recording Server' -Force -ErrorAction Stop; Add-LocalStep 'restart Recording Server' 'OK' } catch { Add-LocalStep 'restart Recording Server' 'FAILED' $_.Exception.Message; Write-GmsaFail "  $($_.Exception.Message)" }
      Write-GmsaInfo '  waiting 60 s for the storage to load'; Start-Sleep -Seconds 60
      $rows = @(Get-GmsaRegistrationVerdict -Facts (Get-GmsaRegistrationFacts) -Server $env:COMPUTERNAME); $result.Registration = $rows
      Write-GmsaHeading 'Registration'; Write-LocalRows $rows
      $left = @($rows | Where-Object { $_.Result -eq 'BROKEN' })
      $outcome = if ($left) { 'storage still not loaded (see above)' } else { 'storage loaded' }
      Write-GmsaLine $(if ($left) { 'fail' } else { 'ok' }) $outcome; Save-LocalResult $outcome; exit 0 }
    # storage the Recording Server could not open (so that "nothing is broken" is never said under a BROKEN storage row)
    $stor = @($rows | Where-Object { $_.Role -eq 'recorder storage' -and $_.Result -eq 'BROKEN' -and $_.PSObject.Properties.Name -contains 'Paths' })
    # local storage the Recording Server's gMSA has no Modify on (the conversion's icacls grant can fail with 1332 and leave it missing);
    # it may load today through another entry, so it is granted here without a restart
    $rsv0 = $svc0 | Where-Object { $_.DisplayName -eq 'Milestone XProtect Recording Server' } | Select-Object -First 1
    $grantLocal = @(if ($rsv0 -and [string]$rsv0.StartName -match '\$$') { Get-LocalStoragePaths | Where-Object { Test-Path -LiteralPath $_ } })
    if ($grantLocal -and -not $want -and -not $stor) {
      $acct = [string]$rsv0.StartName; $sid = ''
      try { $hit = ([adsisearcher]"(sAMAccountName=$(($acct -split '\\')[-1]))").FindOne(); $sid = (New-Object Security.Principal.SecurityIdentifier($hit.Properties['objectsid'][0], 0)).Value } catch { Write-GmsaWarn "  $acct not read from AD: $($_.Exception.Message)" }
      if (-not $sid) { Save-LocalResult 'account not read from AD'; exit 2 }
      Write-GmsaHeading 'Local storage'
      $msgs = @(Set-GmsaFolderModifyBySid -Sid $sid -Paths $grantLocal -Label $acct)
      $new = @($msgs | Where-Object { $_ -match 'granted Modify' })
      foreach ($m in $msgs) { Write-GmsaOk "  $m"; if ($m -match 'granted Modify') { Add-LocalStep 'storage grant' 'OK' $m } }
      if (-not $new) { Write-GmsaOk 'nothing is broken here (-Force re-registers anyway)'; Save-LocalResult 'nothing broken'; exit 0 }
      Save-LocalResult 'local storage granted (no restart needed: it was loaded)'; exit 0 }
    if ($stor -and -not $want) {
      $rsv = $svc0 | Where-Object { $_.DisplayName -eq 'Milestone XProtect Recording Server' } | Select-Object -First 1
      $acct = [string]$rsv.StartName; $sam = ($acct -split '\\')[-1]
      $sid = ''; $groups = @()
      try { $hit = ([adsisearcher]"(sAMAccountName=$sam)").FindOne(); $sid = (New-Object Security.Principal.SecurityIdentifier($hit.Properties['objectsid'][0], 0)).Value
            $u = [adsi]"LDAP://<SID=$sid>"; $u.RefreshCache(@('tokenGroups')); $groups = @($u.Properties['tokenGroups'] | ForEach-Object { (New-Object Security.Principal.SecurityIdentifier($_, 0)).Value }) }
      catch { Write-GmsaWarn "  $acct not read from AD: $($_.Exception.Message)" }
      Write-GmsaHeading 'Storage repair'
      $paths = @($stor | ForEach-Object { @($_.Paths) } | Sort-Object -Unique); $fixLocal = @(@($grantLocal | Where-Object { $paths -notcontains $_ })); $restart = $false; $unfix = @()
      foreach ($p in $paths) {
        if ($p -notmatch '^\\\\') { $fixLocal += $p; $restart = $true; Write-GmsaInfo "  ${p}: local -- $acct gets Modify (inherited below)"; continue }
        # a file-server path: which allowed entries on it are the account or a group it is in (as AD knows it now)
        try { $acl = Get-Acl -LiteralPath $p -ErrorAction Stop
              $allow = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Modify) -eq [Security.AccessControl.FileSystemRights]::Modify })
              $name = { param($x) try { (New-Object Security.Principal.SecurityIdentifier($x)).Translate([Security.Principal.NTAccount]).Value } catch { $x } }
              $via = @($allow | Where-Object { $_.IdentityReference.Value -eq $sid -or $groups -contains $_.IdentityReference.Value } | ForEach-Object { & $name $_.IdentityReference.Value } | Sort-Object -Unique)
              # the folders under it (when several recorders archive to the same share, the share root may grant Modify
              # to built-in groups only, so the access that matters is on the folders below)
              $subs = @(Get-ChildItem -LiteralPath $p -Directory -Force -ErrorAction SilentlyContinue | Select-Object -First 40)
              $subNo = @(); $subYes = 0
              foreach ($d in $subs) {
                try { $a2 = $d.GetAccessControl([Security.AccessControl.AccessControlSections]'Access, Owner')
                      $m2 = @($a2.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Modify) -eq [Security.AccessControl.FileSystemRights]::Modify })
                      if (@($m2 | Where-Object { $_.IdentityReference.Value -eq $sid -or $groups -contains $_.IdentityReference.Value })) { $subYes++; continue }
                      $own = try { & $name ($a2.GetOwner([Security.Principal.SecurityIdentifier]).Value) } catch { '?' }
                      $subNo += [pscustomobject]@{ Path = $d.FullName; Owner = $own; Blocked = $a2.AreAccessRulesProtected; Modify = @($m2 | ForEach-Object { & $name $_.IdentityReference.Value } | Sort-Object -Unique) } }
                catch { Write-GmsaWarn "  $($d.FullName): permissions not read ($($_.Exception.Message))" } }
              if ($via -and -not $subNo) { $restart = $true; Write-GmsaOk "  ${p}: $acct has Modify through $($via -join ', ') in AD now -- the Recording Server started before that reached its domain controller; a restart signs it in again with the group" }
              elseif ($subNo) {
                Write-GmsaFail "  ${p}: $acct has Modify on $subYes of $($subs.Count) folder(s) under it$(if ($via) { " (the share itself through $($via -join ', '))" }); not on:"
                foreach ($x in $subNo) { Write-GmsaSubLines @("$($x.Path)  owner $($x.Owner)$(if ($x.Blocked) { '; inheritance OFF' }); Modify: $(if ($x.Modify) { $x.Modify -join ', ' } else { 'nobody' })") 15 }
                Write-GmsaInfo "  a folder owned by this recorder's OLD account is most likely its storage: grant it with"
                Write-GmsaInfo "    .\gmsactl-local.ps1 register -GrantPath '<that folder>'   (this account needs the right to change its permissions), or on the file server give $acct's access group Modify there"
                $unfix += $p }
              else { $cand = @($allow | ForEach-Object { & $name $_.IdentityReference.Value } | Sort-Object -Unique)
                     Write-GmsaFail "  ${p}: $acct has no Modify there, directly or through a group it is in (Modify there: $(if ($cand) { $cand -join ', ' } else { 'nobody' }))$(if (@($cand | Where-Object { $_ -match '^BUILTIN' })) { '. A built-in group of the file server may hold your access group: check its members there' })"
                     if (-not @($cand | Where-Object { $_ -notmatch '^(BUILTIN|NT AUTHORITY|CREATOR)' })) { Write-GmsaInfo "  ${p}: no service account or group can write there: its write access looks removed on purpose (retained data)" }
                     $unfix += $p } }
        catch { Write-GmsaFail "  ${p}: permissions not read as $env:USERDOMAIN\$env:USERNAME ($($_.Exception.Message)): check them on the file server"; $unfix += $p } }
      # paths nothing here can repair: mark them protected once, so check/register skip them from now on
      if ($unfix -and (Test-GmsaInteractive) -and -not $Yes -and (Confirm-GmsaAction "  Mark $($unfix -join ', ') PROTECTED (write access removed on purpose; skipped from now on)?  Enter leaves it." -Word 'PROTECT')) {
        $m = @(Add-GmsaProtectedPath $unfix "marked in register on $env:COMPUTERNAME"); Write-GmsaOk "  PROTECTED: $($m -join ', ') ($($script:GmsaProtectedFile))"; Add-LocalStep 'protect' 'OK' ($m -join '; ') }
      if (-not $restart) {
        # nothing a restart fixes: still grant the loaded local folder(s), which needs no restart
        if ($fixLocal -and $sid) { foreach ($m in @(Set-GmsaFolderModifyBySid -Sid $sid -Paths $fixLocal -Label $acct)) { Write-GmsaOk "  $m"; if ($m -match 'granted Modify') { Add-LocalStep 'storage grant' 'OK' $m } } }
        Save-LocalResult 'storage not loaded: see above'; exit 2 }
      if (-not (Confirm-GmsaAction "  $(if ($fixLocal) { 'Grant the local folder(s) and ' })Restart the Recording Server now?" -Word 'REGISTER' -Yes:$Yes)) { Write-GmsaInfo 'left as it is'; Save-LocalResult 'declined'; exit 0 }
      if ($fixLocal -and $sid) { foreach ($m in @(Set-GmsaFolderModifyBySid -Sid $sid -Paths $fixLocal -Label $acct)) { Write-GmsaOk "  $m"; Add-LocalStep 'storage grant' 'OK' $m } }
      try { Restart-Service -DisplayName 'Milestone XProtect Recording Server' -Force -ErrorAction Stop; Add-LocalStep 'restart Recording Server' 'OK' } catch { Add-LocalStep 'restart Recording Server' 'FAILED' $_.Exception.Message; Write-GmsaFail "  $($_.Exception.Message)" }
      Write-GmsaInfo '  waiting 60 s for the storage to load'; Start-Sleep -Seconds 60
      $rows = @(Get-GmsaRegistrationVerdict -Facts (Get-GmsaRegistrationFacts) -Server $env:COMPUTERNAME); $result.Registration = $rows
      Write-GmsaHeading 'Registration'; Write-LocalRows $rows
      $left = @($rows | Where-Object { $_.Result -eq 'BROKEN' })
      $outcome = if ($left) { 'storage still not loaded (see above)' } else { 'storage loaded' }
      Write-GmsaLine $(if ($left) { 'fail' } else { 'ok' }) $outcome; Save-LocalResult $outcome; exit 0
    }
    if (-not $want) { Write-GmsaOk 'nothing is broken here (-Force re-registers anyway)'; Save-LocalResult 'nothing broken'; exit 0 }
    $isFo = [bool]@($svc0 | Where-Object { $_.DisplayName -eq 'Milestone XProtect Failover Server' })
    $names = @($want | ForEach-Object { [string]$_.Service } | Sort-Object -Unique)
    $wasRunning = @($svc0 | Where-Object { $names -contains $_.DisplayName -and $_.State -eq 'Running' } | ForEach-Object { $_.DisplayName })
    $secrets = @{ 'Milestone XProtect Recording Server' = 'C:\ProgramData\Milestone\XProtect Recording Server\Secure\idp.sec'
                  'Milestone XProtect Data Collector Server' = 'C:\ProgramData\Milestone\XProtect Data Collector Server\idp.sec' }
    if ($isSystem -and -not $AllowSystemRegister) { Write-GmsaFail "register refused as SYSTEM: $sysRegNote. Nothing was changed"; Save-LocalResult 'refused: /register as SYSTEM'; exit 1 }
    Write-GmsaHeading 'Repair'
    Write-GmsaInfo "  stop: $(@($names | ForEach-Object { $_ -replace '^Milestone XProtect ', '' }) -join ', ')"
    Write-GmsaInfo "  set aside (renamed, not deleted): $(@($names | Where-Object { $secrets.ContainsKey($_) } | ForEach-Object { $secrets[$_] }) -join ', ')"
    Write-GmsaInfo "  ServerConfigurator /register as $($me.Name)$(if ($isSystem) { ' (UNVERIFIED as SYSTEM)' }), then start them again (a standby recorder on a failover host is left to its Failover Server)"
    if (@($names | Where-Object { $_ -match 'Recording Server' }) -and -not $isFo) { Write-GmsaWarn '  this Recording Server stops for a few minutes: its failover (if any) records meanwhile, otherwise recording stops' }
    if (-not (Confirm-GmsaAction '  Repair the registration now?' -Word 'REGISTER' -Yes:$Yes)) { Write-GmsaInfo 'left as it is'; Save-LocalResult 'declined'; exit 0 }
    foreach ($n in $names) {
      $sv = Get-CimInstance Win32_Service -Filter "DisplayName='$n'"
      if ($sv -and $sv.State -ne 'Stopped') { try { Stop-Service -Name $sv.Name -Force -ErrorAction Stop } catch { Write-GmsaTrace "stop ${n}: $($_.Exception.Message)" }; Start-Sleep 3
        $sv = Get-CimInstance Win32_Service -Filter "Name='$($sv.Name)'"; if ($sv.State -ne 'Stopped' -and $sv.ProcessId) { Stop-Process -Id $sv.ProcessId -Force -ErrorAction SilentlyContinue; Start-Sleep 2 } }
      Add-LocalStep "stop $n" 'OK' }
    foreach ($n in @($names | Where-Object { $secrets.ContainsKey($_) })) { $f = $secrets[$n]
      if (Test-Path -LiteralPath $f) { $bak = "$f.broken-$stamp.bak"; Move-Item -LiteralPath $f -Destination $bak -Force; Add-LocalStep "secret $f" 'OK' "set aside as $bak"; Write-GmsaInfo "  $f -> $bak" } }
    $sc = 'C:\Program Files\Milestone\Server Configurator\ServerConfigurator.exe'
    if (-not (Test-Path -LiteralPath $sc)) { Write-GmsaFail "  $sc not found"; Add-LocalStep '/register' 'FAILED' 'ServerConfigurator not found' }
    else { Write-GmsaInfo '  ServerConfigurator /register (up to 150 s)'
      $p = Start-Process -FilePath $sc -ArgumentList '/register', '/quiet' -PassThru -NoNewWindow; $null = $p.Handle
      if (-not $p.WaitForExit(150000)) { $p.Kill(); Add-LocalStep '/register' 'FAILED' 'timed out'; Write-GmsaFail '  /register timed out' }
      else { $rc = $p.ExitCode; Add-LocalStep '/register' $(if ($rc -eq 0) { 'OK' } else { 'FAILED' }) "exit $rc"; Write-GmsaLine $(if ($rc -eq 0) { 'ok' } else { 'fail' }) "  /register exit $rc$(if ($rc -eq 50) { ' (registration on the Management Server failed: is the Management Server reachable from here?)' })" } }
    foreach ($o in 'Recording Server', 'Data Collector', 'Failover Server') { foreach ($n in @($names | Where-Object { $_ -match $o })) {
      # a failover host's Recording Server is the standby: started only if it was running (covering) before
      if ($isFo -and $n -match 'Recording Server' -and $wasRunning -notcontains $n) { Write-GmsaInfo "  ${n}: left stopped (standby; its Failover Server starts it)"; continue }
      $sv = Get-CimInstance Win32_Service -Filter "DisplayName='$n'"
      if ($sv.StartMode -eq 'Disabled' -or ($sv.StartMode -eq 'Manual' -and $wasRunning -notcontains $n)) { Write-GmsaInfo "  ${n}: left stopped ($($sv.StartMode))"; continue }
      try { Start-Service -DisplayName $n -ErrorAction Stop; Add-LocalStep "start $n" 'OK' } catch { Add-LocalStep "start $n" 'FAILED' $_.Exception.Message; Write-GmsaFail "  ${n}: $($_.Exception.Message)" }; Start-Sleep 5 } }
    Write-GmsaInfo '  waiting 60 s for the components to sign in'; Start-Sleep -Seconds 60
    $after = @(Get-LocalServices); $result.After = $after
    Write-GmsaHeading 'After'
    foreach ($s in $after) { Write-GmsaInfo ("  {0,-45} {1,-8} {2,-9} {3}" -f ($s.DisplayName -replace '^Milestone XProtect ', ''), $s.State, $s.StartMode, $s.StartName) }
    $rows = @(Get-GmsaRegistrationVerdict -Facts (Get-GmsaRegistrationFacts) -Server $env:COMPUTERNAME); $result.Registration = $rows
    Write-GmsaHeading 'Registration'; Write-LocalRows $rows
    $still = @($rows | Where-Object { $_.Result -eq 'BROKEN' })
    $down = @($after | Where-Object { $_.State -ne 'Running' -and $_.StartMode -eq 'Auto' -and -not ($isFo -and $_.DisplayName -match 'Recording Server') })
    if ($down) { foreach ($x in @(Get-GmsaServiceFailureFacts -Names @($down | ForEach-Object { $_.DisplayName }))) { Write-GmsaFail "  $($x.Service -replace '^Milestone XProtect ', '') not running: $(if ($x.Cause) { $x.Cause } else { 'no reason in the event logs of the last 72 hours' })" } }
    $outcome = if ($still -or $down) { 'still broken after /register (see above); the set-aside secrets are kept beside the originals' } else { 'registered: the repaired services run and signed in' }
    Write-GmsaLine $(if ($still -or $down) { 'fail' } else { 'ok' }) $outcome
    if ($isFo) { Write-GmsaInfo '  a standby recorder proves its registration only at its next takeover: run the console''s register (menu 15) takeover test' }
    Save-LocalResult $outcome
  }
  'networkservice' {
    # -File passes a list as one string: names separated by ; or , are split
    $Services = @(@($Services) | ForEach-Object { $_ -split '[;,]' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $names = if (@($Services)) { @($Services) } else { @($svc0 | Where-Object { $_.DisplayName -in 'Milestone XProtect Mobile Server', 'Milestone XProtect Data Collector Server' } | ForEach-Object { $_.DisplayName }) }
    if (-not $names) { Write-GmsaFail 'no service given (-Services) and no Mobile Server or Data Collector on this host'; Save-LocalResult 'nothing to do'; exit 1 }
    Write-GmsaHeading 'NETWORK SERVICE'
    Write-GmsaInfo "  $($names -join ', ') -> NETWORK SERVICE (Milestone's default account; no password). On the network it is this computer's account."
    if ($names -contains 'Milestone XProtect Mobile Server') { Write-GmsaWarn "  the Mobile Server's identity must be a Milestone user: from the console, menu 'NETWORK SERVICE' (phase 6) adds $env:COMPUTERNAME`$ to role 'Mobile Server service'" }
    if (-not (Confirm-GmsaAction '  Move them now?' -Word 'MOVE' -Yes:$Yes)) { Write-GmsaInfo 'left as it is'; Save-LocalResult 'declined'; exit 0 }
    try { Add-LocalStep 'logon right S-1-5-20' 'OK' (Grant-GmsaLiveServiceLogon $env:COMPUTERNAME 'S-1-5-20') } catch { Add-LocalStep 'logon right S-1-5-20' 'FAILED' $_.Exception.Message }
    $paths = if ($names -contains 'Milestone XProtect Recording Server') { @(Get-LocalStoragePaths) } else { @() }
    $w = Invoke-LocalWorker $script:GmsaNetSvcWorker 'netsvc' @('-Services', ($names -join ';'), '-StoragePaths', ($paths -join ';'))
    foreach ($l in @($w.Lines | Where-Object { $_ -match 'RESULT|FAILED|regist' })) { Write-GmsaInfo "    $l" }
    $after = @(Get-LocalServices); $result.After = $after
    $bad = @($after | Where-Object { $names -contains $_.DisplayName -and ([string]$_.StartName -notmatch '(?i)networkservice|network service' -or ($_.State -ne 'Running' -and $_.StartMode -eq 'Auto')) })
    $outcome = if ($bad) { "FAILED: $(@($bad | ForEach-Object { "$($_.DisplayName)=$($_.StartName)/$($_.State)" }) -join '; ')" } else { "on NETWORK SERVICE and running: $($names -join ', ')" }
    Write-GmsaLine $(if ($bad) { 'fail' } else { 'ok' }) $outcome
    Save-LocalResult $outcome
  }
}
# a failed change ends with a non-zero exit code too (a remote shell or an endpoint-management action reads it; otherwise a FAILED register would exit 0)
if ($result.Code -eq 'FAILED') { exit 2 }
