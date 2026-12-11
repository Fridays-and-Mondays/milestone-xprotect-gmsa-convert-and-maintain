<#
.SYNOPSIS
  gmsactl -- point at a Milestone XProtect Management Server, find every server and archive path,
  audit where each service account is used, and move Recording Servers and Failover Recorders that run
  as a user account onto per-host gMSAs without losing recording.

.DESCRIPTION
  Commands (no command = interactive menu):
    discover  connect to the Management Server; list recorders, failover recorders and groups, other
              registered servers; read every host's Milestone services and accounts over WinRM; read
              share and NTFS rights on every UNC storage/archive path from the file servers; the servers' other
              names (CNAMEs and A records in the AD DNS zone, the names in each recorder's RecorderConfig.xml,
              -AliasName '<alias>=<server>'): the plan registers SPNs for the ones in use
    audit     every place each user/managed service account is used (services, scheduled tasks, local
              groups, user rights, URL reservations, IIS pools, file shares, NTFS, VMS roles, AD facts),
              and every VideoOS Kerberos SPN: missing, on the wrong account, duplicated or malformed
    plan      decide per host, compute matching file-server rights, order the work:
              AD -> file servers -> failover recorders -> primaries in waves within failover capacity;
              writes the change-management report <ms>.change-report.md (+ a timestamped copy)
    apply     carry out the plan (typed confirmation per phase; -DryRun shows it only); resumable.
              After the accounts are checked it asks: step through (as before) or fire and forget (-ApplyMode):
              the old accounts' passwords are asked for up front, then every phase runs unasked, a failed host
              never stops the others, a failed conversion that leaves a host stopped is rolled back at once,
              and verify plus the registration check end the run with one summary. Rolled-back hosts stay
              FAILED in the status report.
              Its last change phase moves each converted host's Kerberos SPNs to its gMSA (AD
              account). Interactive apply runs the permissions step first
    verify    re-read hosts, file servers and Kerberos SPNs against the plan
    prepare   the steps that restart no Milestone service, ahead of the change window: AD groups and gMSAs,
              file-server rights (the NTFS copy onto every archive file is the slow part), failover
              gMSAs added to role 'Failover Server service'; then each recorder's DC is checked for its gMSA
              (and the gMSA replicated to it when allowed). apply later skips all of that
    permissions  the OU for new groups and gMSAs; the operator group's AD rights checked against
              what the plan touches (found in AD from the discovered hosts and accounts); missing
              rights set after a Domain Admin account is typed. Also offered before apply
    journal   show the journal, colorized
    rollback  put hosts whose conversion failed back on their old account(s) (-Hosts; default: the hosts a
              failed conversion left with a service stopped): services back, pre-conversion secrets restored,
              started. Asks for each old account's password and a typed ROLLBACK per host. An interactive
              apply offers it for such hosts at the end (Enter leaves them for the next run)
    retire    the old service accounts after the conversion: still configured anywhere? logged on since
              the last gmsactl change (lastLogon/badPasswordTime on every DC, RODCs included)? if so,
              from where (DC Security logs); if not for -MinQuietDays (asked; 7), lists them and asks once to disable in AD
              (-DisableUnused: without asking). Report gmsactl-logs\gmsactl-accounts.csv
    register  every Milestone server's registration with the Management Server, without a plan: each Recording
              Server, Failover Server and Data Collector judged from its client secret and its own log (running is
              not proof); a failover recorder's standby proven by a takeover since its last registration, or by the
              takeover test offered (one covered primary stopped up to 4 min, then started again). Offers per host:
              ServerConfigurator /register as the server admin (typed REGISTER), starting stopped services (y),
              the takeover test (typed TEST). Report gmsactl-logs\gmsactl-registration.csv. -CheckOnly: report only
    kerberos  every server whose services run as a gMSA, without a plan: clock against its DC, secure channel,
              gMSA password retrieval and use, groups joined after the services started (token lacks them),
              VideoOS SPNs, encryption types against the target (-KerberosEncryption: AES256 only, the default, or
              AES128,AES256; asked once and kept), each host's Kerberos policy value; offers each fix. Then the
              domain: each DC's policy and Kerberos auditing, tickets weaker than the target in the last
              -CipherDays (7) days (events 4768/4769), and accounts with SPNs allowing less; says when the GPO can
              be narrowed (gmsactl does not change it). Reports gmsactl-logs\gmsactl-kerberos.csv and
              gmsactl-kerberos-ciphers.csv
    ntlm      do Windows logons to the Management Server use Kerberos, or fall back to NTLM? Its Security log
              (network logons by package, account and source), Kerberos client errors, the NTLM audit log, the IDP
              log (C:\ProgramData\Milestone\IDP\Logs; -IdpLogPath) and IIS Windows authentication, over the last
              -NtlmDays (7) days but not before the last gmsactl change. A FAIL offers the troubleshooting path
              (-Troubleshoot: unattended): the names clients use, HTTP SPNs against the account that opens the
              tickets, and a Kerberos ticket test from each NTLM source that is a Milestone server (workstations:
              tools\Test-KerberosToMilestone.ps1). -NtlmCollector Install|Remove: an hourly SYSTEM task on the server
              that keeps the counts when the log rolls over (offered when it does). Reports gmsactl-ntlm-<ms>.csv
              and gmsactl-ntlm-history.csv. -CheckOnly: report only. After the troubleshooting, the HTTP SPN fix it
              finds is offered (typed FIX; -NtlmFix unattended). -NtlmRecorders: also each recorder's Security log,
              for Windows logons by the Milestone servers' own accounts
    storage   recorders blocked by a file server discover could not read: where Milestone uses it (recorder,
              live/archive storage, path, retention), whether it answers now; per server remove its archive
              storages from Milestone (typed REMOVE; for a server that is gone) or accept the risk (typed ACCEPT,
              or plan -AcceptFileServer): its recorders are then converted without access there checked, and
              the status report lists those paths as ACCEPTED RISK
    assess    discover + audit + plan in one go (changes nothing)
    support   sanitized zip of the logs, journal, inventory, audit and plan to share (also written
              after any failed run)

  Accounts (each asked for separately when not given; any of them may be the same account):
    -Credential            Milestone account: the Management Server login (VMS administrator; a
                           Windows/AD account)
    -HostCredential        server administrator account: local administrator on the Milestone hosts
                           (WinRM); default: the AD account
    -AdCredential          AD account that reads service accounts and creates the groups and gMSAs;
                           on a domain-joined console Enter keeps the logged-on user
    -FileServerCredential  account for the file servers holding UNC storage/archive paths (default:
                           the Milestone account; the menu offers the AD account or another)
    -SpnCredential         optional: a separate account for apply's Kerberos SPN phase (default: the
                           AD account, whose rights the permissions step checks). See KERBEROS-SPN.md
  The menu asks for every choice a run needs (the OU for new objects, recorders without a failover,
  built-in recorders, the operator group); the answers are kept in <ms>.settings.json and offered as
  the default next time. The switches below are for unattended runs.
  A console that is not in the domain is asked for a domain controller (or -AdServer); the domain's
  controllers are located through DNS and checked on ADWS (TCP 9389).

  Nothing is changed by discover, audit, plan, verify, journal or assess.
  Exit code: 0 done; 1 error; 2 finished, but not all is well: discover could not read every host,
  apply stopped at a failed step, or verify found a check that failed (see the output).
  Logs, inventory, audit, plan and journal: <WorkDir>\gmsactl-logs\. Create PAUSE or STOP there to
  pause or stop apply between steps.

.NOTES
  Execution policy: these scripts are not code-signed. After checking the zip's SHA-256, run
  Unblock-File on the zip BEFORE extracting it (RemoteSigned then runs the extracted scripts). If the
  policy is Restricted or AllSigned, allow scripts for this window only:
      Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
  or  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\gmsactl.ps1
  A Group Policy value (Get-ExecutionPolicy -List: MachinePolicy/UserPolicy) overrides both: ask for an
  exception or sign the scripts. Do not lower the LocalMachine policy on a STIG'd host.
  Prerequisites: .\Install-GmsactlPrerequisites.ps1 -CheckOnly   (pinned in requirements.psd1)

.EXAMPLE
  .\gmsactl.ps1 assess -ManagementServer ms01.corp.example
.EXAMPLE
  .\gmsactl.ps1 apply -ManagementServer ms01.corp.example -DryRun
.EXAMPLE
  .\gmsactl.ps1 -Mock .\samples\mock-fleet.json      # rehearse the menu against a simulated fleet
#>
[CmdletBinding()]
param(
  [Parameter(Position = 0)] [ValidateSet('menu','discover','audit','plan','apply','verify','journal','assess','support','winrm','permissions','prepare','retire','rollback','register','kerberos','storage','notify','ntlm')] [string]$Command = 'menu',
  [string]$ManagementServer,
  [pscredential]$Credential,            # Milestone account: the Management Server login (VMS administrator); prompted, never stored
  [pscredential]$AdCredential,          # AD account that creates groups and gMSAs; prompted (Enter = logged-on user on a joined console)
  [pscredential]$HostCredential,        # server admin account: local admin on the Milestone servers (WinRM, conversion task); prompted (default: the AD account)
  [pscredential]$FileServerCredential,  # file-server account for UNC storage/archive paths; prompted (default: the server admin account)
  [pscredential]$SpnCredential,         # optional separate account for the Kerberos SPN phase (default: the AD account); never stored
  [string]$AdServer,                    # domain controller (name or IP) or domain DNS name; located or prompted when not given
  [string]$OuDn,                        # optional: OU for new retrieval groups and gMSAs
  [string]$SqlServer = '',              # no longer used (phase 3 uses the Management Server API, not SQL); accepted so older command lines still run
  [string]$Domain = $env:USERDOMAIN,
  [string]$DnsDomain = $env:USERDNSDOMAIN,
  [string]$GroupPrefix,                 # per-host retrieval group prefix (default MilestoneHosts)
  [string]$GmsaPrefix,                  # gMSA account name prefix, 1-6 letters and digits (default sa; asked in the first interactive plan, kept)
  [string[]]$ExtraHosts = @(),
  [string[]]$FailoverMember = @(),      # discover: failover recorders of a group the Management Server returns empty, '<group>=<host>,<host>' (asked interactively; kept)          # hosts to include that the API does not list (e.g. a Mobile Server)
  [string[]]$Hosts = @(),               # winrm: hosts to diagnose (default: the hosts discover could not read); rollback: hosts to put back; register/kerberos: only these hosts
  [switch]$CheckOnly,                   # register/kerberos: report only, offer no fix
  [ValidateSet('AES256', 'AES128,AES256')] [string]$KerberosEncryption,   # gMSA encryption types (kerberos check, new gMSAs); asked once and kept, default AES256
  [string[]]$AcceptFileServer = @(),     # plan: file servers not read whose risk is accepted (their recorders converted anyway; kept in the settings)
  [string[]]$AcceptFileServerGroup = @(),   # plan: AD group(s) the gMSAs join on the -AcceptFileServer servers (DOMAIN\group; 'skip' = none, not recommended)
  [switch]$GapParallel,                 # plan: recorders without a failover convert together in one wave (asked once in an interactive plan, kept)
  [switch]$NoStartupSettings,           # plan: leave the Milestone services' start type and recovery actions as they are (kept; -NoStartupSettings:$false sets them again)
  [string]$LogonRightGroup = '',        # plan: the policy's group gMSAs join for "Log on as a service" when their old account is not known (asked once, kept)
  [switch]$RollbackToNetworkService,    # rollback: put the hosts' gMSA services on NETWORK SERVICE (Milestone's default) instead of their old accounts
  [int]$CipherDays = 7,                 # kerberos: days of DC ticket events searched for ciphers weaker than the target (0 = skip)
  [string]$Baseline,                    # winrm: a host where WinRM works, to compare with (default: one discover read)
  [switch]$IncludeBuiltIn,              # also convert recorders on NETWORK SERVICE / LocalSystem
  [int]$PoolReserve = -1,               # failovers kept free per pool (default: 1 when the pool has 2+ members)
  [int]$FailoverReserve = 0,            # apply: failover recorders per pool converted after the others (default 0: all together)
  [switch]$ParallelPools,               # apply: waves of different failover groups at the same time (asked in an interactive apply)
  [switch]$KeepScreenOn,                # while a command runs: display on, screen saver and idle lock held off (like a Teams meeting); logged
  [int]$MaxWave = 0,                    # cap on primaries offline at once per pool (0 = pool capacity)
  [switch]$AllowRecordingGap,           # include recorders that no failover covers (recording stops while they convert)
  [int]$SettleSec = 60,                 # wait after failback for buffered recordings to merge
  [int]$MinQuietDays = 7,               # retire: days without a logon before an old account is offered for disabling
  [switch]$DisableUnused,               # retire: disable every old account that qualifies, without asking
  [int]$NtlmDays = 7,                   # ntlm: days of logons audited (never before the last gmsactl change)
  [switch]$Troubleshoot,                # ntlm: run the troubleshooting checks after a FAIL without asking (read-only)
  [ValidateSet('Install', 'Remove')] [string]$NtlmCollector,   # ntlm: install or remove the hourly collector task on the Management Server(s)
  [switch]$NtlmFix,                     # ntlm: apply the HTTP SPN fix the troubleshooting proposes without asking (typed FIX otherwise)
  [switch]$NtlmRecorders,               # ntlm: also read the recorders' Security logs for logons by the Milestone servers' accounts
  [string[]]$AliasName = @(),           # discover: other names clients use for a server, '<alias>=<server>' (kept); the plan adds their SPNs
  [string]$IdpLogPath = '',             # ntlm: the IDP log folder on the Management Server (default C:\ProgramData\Milestone\IDP\Logs)
  [switch]$AllManagementServers,        # retire: every Management Server with an inventory in the work folder (asked when interactive)
  [string[]]$ProtectPath = @(),         # storage paths to mark PROTECTED (write access removed on purpose): skipped by plan/apply/verify/register
  [switch]$StopOnError,                 # apply: stop at the first failed step (default: go on with the hosts that do not depend on it)
  [ValidateSet('StepThrough', 'FireAndForget')] [string]$ApplyMode,   # apply: asked after the accounts are checked when not given (unattended: StepThrough)
  [pscredential[]]$OldCredential = @(), # apply FireAndForget / rollback: the old service accounts' passwords for automatic rollback (else asked)
  [int]$MaxUptimeDays = 30,             # recorders up longer are rebooted during their conversion and flagged in the status report (0 = off)
  [switch]$SkipPostTest,                # skip the failover/failback test after each converted primary
  [switch]$DryRun,
  [switch]$Yes,                         # accept every phase confirmation (unattended)
  [string]$WorkDir = (Get-Location).Path,
  [int]$Last = 0,                       # journal: show only the last N records
  [string]$Mock                         # path to a simulated fleet (samples/mock-fleet.json): no network, no AD
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$GmsactlVersion = '0.2.2'
$script:GmsaBuild = 'source'
$here = $PSScriptRoot
#region gmsactl-libs (the single-file build replaces this region with the libraries and the worker)
foreach ($f in 'Ui', 'Journal', 'Planner', 'Brief', 'Connect', 'Support', 'Status', 'Provider.Live', 'Provider.Mock', 'Engine', 'Permissions', 'WinRmDiag', 'Retire', 'Rollback', 'Registration', 'Kerberos', 'Storage', 'Notify', 'Ntlm', 'Aliases') { . (Join-Path $here "lib\$f.ps1") }
#endregion gmsactl-libs
$script:GmsaMaxUptimeDays = [math]::Max(0, $MaxUptimeDays)

if (-not $GroupPrefix) { $GroupPrefix = 'MilestoneHosts' }
$worker = @((Join-Path $here 'worker\apply-gmsa-deltas.ps1')) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (Get-Variable -Name GmsaEmbeddedWorker -Scope Script -ErrorAction SilentlyContinue) { $worker = '(embedded)' }

# protected storage paths (gmsactl-logs\gmsactl-protected-paths.csv): never granted, repaired or counted as broken
Import-GmsaProtectedPaths (Get-GmsaLogDir $WorkDir)
if (@($ProtectPath).Count) { $m = @(Add-GmsaProtectedPath $ProtectPath 'marked by the operator (-ProtectPath)'); Write-GmsaInfo "PROTECTED: $(if ($m) { $m -join ', ' } else { 'already listed' }) ($($script:GmsaProtectedFile); delete a row to undo)" }
$script:Provider = $null
$script:AdCred = $AdCredential; $script:HostCred = $HostCredential; $script:HostSource = ''; $script:FsCred = $FileServerCredential; $script:AdServer = $AdServer; $script:FsSource = ''
# plan runs without accounts; the AD group search (file server not read) gets them when it is used
$script:GmsaProviderFactory = { Get-Provider -NoMilestone -NoFileServer }
function Get-Provider {
  param([switch]$NoMilestone,   # winrm, retire, register, kerberos: the Management Server login is not needed
        [switch]$NoFileServer)  # register, kerberos: no file server is touched, so its account is not asked for
  if ($script:Provider) { return $script:Provider }
  if ($Mock) {
    $fleet = Get-Content -Raw -Path $Mock | ConvertFrom-Json
    $script:Provider = Get-GmsaMockProvider (New-GmsaMockState $fleet)
    if (-not $script:ManagementServer) { $script:ManagementServer = $fleet.ManagementServer }
    if (-not $script:Domain -or $script:Domain -eq $env:USERDOMAIN) { $script:Domain = $fleet.Domain; $script:DnsDomain = $fleet.DnsDomain }
    Write-GmsaWarn "MOCK fleet $Mock -- nothing real is contacted or changed"
    return $script:Provider
  }
  [void](Get-Ms)   # the Management Server first, then the accounts
  $interactive = Test-GmsaInteractive
  $joined = ''; if ($script:RunEnv['domainJoined'] -eq $true) { $joined = [string]$script:RunEnv['computerDomain'] }
  $me = [string]$script:RunEnv['user']
  # AD account and domain controller
  $nb = ''
  if (Get-Module -ListAvailable -Name ActiveDirectory) {
    $env:ADPS_LoadDefaultDrive = '0'   # no AD: drive at import: on a console outside the domain its default-server lookup fails
    Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue
    $conn = Connect-GmsaDomain -Server $script:AdServer -Credential $script:AdCred -JoinedDomain $joined -Interactive:$interactive -AskAccount -CurrentUser $me
    $script:AdServer = $conn.Server; $script:AdCred = $conn.Credential; $nb = $conn.NetBIOS
    if (-not $DomainGiven) { $script:Domain = $conn.NetBIOS; $script:DnsDomain = $conn.Domain }
  } elseif (-not $joined) {
    throw 'the ActiveDirectory module (RSAT) is not installed and this console is not in the domain: run .\Install-GmsactlPrerequisites.ps1 in an elevated window'
  } else {
    Write-GmsaWarn 'the ActiveDirectory module (RSAT) is not installed: the audit skips AD facts and apply cannot create groups or gMSAs (.\Install-GmsactlPrerequisites.ps1)'
    $nb = $script:Domain
  }
  # Milestone account
  if (-not $NoMilestone) {
    Write-GmsaHeading 'Milestone account'
    $script:Credential = Get-GmsaMilestoneCredential -Credential $script:Credential -NetBIOS $nb -Interactive:$interactive
  }
  # server admin account, then the file-server account
  $hc = Select-GmsaHostCredential -HostCredential $script:HostCred -Milestone $script:Credential -Ad $script:AdCred -NetBIOS $nb -Interactive:$interactive
  $script:HostCred = $hc.Credential; $script:HostSource = $hc.Source
  # left unset (not the server admin account): a later command in the same menu session still asks for it
  if ($NoFileServer -and -not $script:FsCred) { $fs = [pscustomobject]@{ Credential = $null; Source = 'not needed by this command' } }
  else { $fs = Select-GmsaFileServerCredential -FileServerCredential $script:FsCred -Milestone $script:Credential -Ad $script:AdCred -HostAccount $script:HostCred -NetBIOS $nb -Interactive:$interactive }
  $script:FsCred = $fs.Credential; $script:FsSource = $fs.Source
  $who = { param($c) if ($c) { $c.UserName } else { "$me (logged on)" } }
  Write-GmsaInfo "Management Server login (VMS): $(& $who $script:Credential)"
  Write-GmsaInfo "Active Directory: $(& $who $script:AdCred)$(if ($script:AdServer) { " through $($script:AdServer)" })"
  Write-GmsaInfo "Milestone servers (WinRM, conversion task): $($hc.Source)"
  Write-GmsaInfo "file servers: $($fs.Source)"
  $script:RunEnv['milestoneAccount'] = & $who $script:Credential; $script:RunEnv['adAccount'] = & $who $script:AdCred
  $script:RunEnv['hostAccount'] = & $who $script:HostCred
  $script:RunEnv['fileServerAccount'] = $(if ($NoFileServer -and -not $script:FsCred) { 'not needed' } else { & $who $script:FsCred }); $script:RunEnv['adServer'] = [string]$script:AdServer
  foreach ($k in 'milestoneAccount', 'adAccount', 'hostAccount', 'fileServerAccount', 'adServer') { Write-GmsaTrace ("env {0,-17} {1}" -f $k, $script:RunEnv[$k]) }
  if (-not $worker -and $Command -in 'menu','apply') { Write-GmsaWarn 'apply-gmsa-deltas.ps1 not found in worker\ beside gmsactl.ps1: apply cannot convert hosts' }
  $script:Provider = Get-GmsaLiveProvider -Credential $script:Credential -AdCredential $script:AdCred -FileServerCredential $script:FsCred -HostCredential $script:HostCred -AdServer $script:AdServer -OuDn $OuDn -SqlServer $SqlServer -WorkerPath $worker -DnsDomain $script:DnsDomain -SpnCredential $SpnCredential -NetBios $nb
  $script:LiveWorkDir = $WorkDir   # host-access report (gmsactl-hostaccess.csv)
  Update-GmsaHostAccessIds $WorkDir
  Use-GmsaKnownHostAccounts $WorkDir
  return $script:Provider
}
$DomainGiven = $PSBoundParameters.ContainsKey('Domain')
$QuietDaysGiven = $PSBoundParameters.ContainsKey('MinQuietDays')
$NoStartupGiven = $PSBoundParameters.ContainsKey('NoStartupSettings')
$script:ManagementServer = $ManagementServer; $script:Credential = $Credential; $script:Domain = $Domain; $script:DnsDomain = $DnsDomain
if ($Mock) {   # the simulated fleet names its own Management Server and domain
  $mf = Get-Content -Raw -Path $Mock | ConvertFrom-Json
  if (-not $script:ManagementServer) { $script:ManagementServer = $mf.ManagementServer }
  if (-not $PSBoundParameters.ContainsKey('Domain')) { $script:Domain = $mf.Domain; $script:DnsDomain = $mf.DnsDomain }
}

function Get-Ms {
  # the last name that logged in is remembered in the work folder and offered as the default
  $last = Join-Path (Get-GmsaLogDir $WorkDir) 'management-server.txt'
  if (-not $script:ManagementServer) {
    $d = ''; if (Test-Path $last) { $d = ([string](Get-Content -Raw $last)).Trim() }
    $script:ManagementServer = Read-GmsaAnswer 'Management Server (host name; the full DNS name is safest)' $d
  }
  if (-not $script:ManagementServer) { throw 'a Management Server is required' }
  return $script:ManagementServer
}
function Save-MsName { param([string]$Name) if ($Name -and -not $Mock) { try { Set-Content -Path (Join-Path (Get-GmsaLogDir $WorkDir) 'management-server.txt') -Value $Name -Encoding ASCII } catch {} } }
$script:RunEnv = @{}
$script:ExitCode = 0   # 2 when discover could not read every host or verify failed
function Start-GmsaLog { param([string]$Cmd)
  Set-GmsaUiLog (Join-Path (Get-GmsaLogDir $WorkDir) ("gmsactl.{0}.{1}.log" -f $Cmd, (Get-Date).ToString('yyyyMMdd-HHmmss')))
  $keep = @{}; foreach ($k in 'milestoneAccount', 'adAccount', 'hostAccount', 'fileServerAccount', 'adServer') { if ($script:RunEnv.Contains($k)) { $keep[$k] = $script:RunEnv[$k] } }
  $script:RunEnv = Get-GmsaEnvironment -Version $GmsactlVersion -Build $script:GmsaBuild -Run @{
    command = $Cmd; managementServer = [string]$script:ManagementServer; mock = $(if ($Mock) { $Mock } else { '' }); workDir = $WorkDir; script = [string]$PSCommandPath }
  foreach ($k in $keep.Keys) { $script:RunEnv[$k] = $keep[$k] }
  foreach ($k in $script:RunEnv.Keys) { Write-GmsaTrace ("env {0,-17} {1}" -f $k, $script:RunEnv[$k]) }
}
function Start-Run { param([string]$Op)
  $ms = Get-Ms
  $key = Get-GmsaShortName $ms
  [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $WorkDir $key) -Op $Op -Argv @($Op, $ms))
  $r = @{ event = 'environment' }; foreach ($k in $script:RunEnv.Keys) { $r[$k] = [string]$script:RunEnv[$k] }; Write-GmsaJournalRecord $r
  Initialize-GmsaNamePrefix -WorkDir $WorkDir -ManagementServer $key -Prefix $GmsaPrefix
  return $key
}
function Save-GmsaSupport {
  try {
    $spnc = if (Get-Variable -Name LiveSpnCred -Scope Script -ErrorAction SilentlyContinue) { $script:LiveSpnCred } else { $null }
    $users = @($script:Credential, $script:AdCred, $script:HostCred, $script:FsCred, $spnc | Where-Object { $_ } | ForEach-Object { $_.UserName })
    $z = New-GmsaSupportBundle -WorkDir $WorkDir -ScriptDir $here -Environment $script:RunEnv -Extra @{ Server = @($script:AdServer); Domain = $script:DnsDomain; NetBIOS = $script:Domain; ManagementServer = $script:ManagementServer; Users = $users }
    Write-GmsaInfo "sanitized support bundle: $z (review it before sharing: local folder names are not replaced; the token map stays in gmsactl-logs\support)"
    return $z
  } catch { Write-GmsaWarn "support bundle not written: $($_.Exception.Message)"; Write-GmsaTrace ($_ | Out-String) }
}
function Get-Inventory { param([string]$Key)
  $inv = Read-GmsaJson (Get-GmsaFile $WorkDir $Key '.inventory.json')
  if (-not $inv) { throw "no inventory for $Key yet: run discover first" }
  return $inv
}
function Get-Plan { param([string]$Key)
  $p = Read-GmsaJson (Get-GmsaFile $WorkDir $Key '.plan.json')
  if (-not $p) { throw "no plan for $Key yet: run plan first" }
  return $p
}
function Get-Echo { param([string]$Cmd, [string[]]$More = @())
  $parts = @(".\gmsactl.ps1 $Cmd -ManagementServer $script:ManagementServer") + $More
  if ($Mock) { $parts += "-Mock $Mock" }
  elseif ($Cmd -notin 'plan', 'journal', 'support') {
    if ($script:AdServer) { $parts += "-AdServer $($script:AdServer)" }
    $parts += '-Credential $milestone'; if ($script:AdCred) { $parts += '-AdCredential $ad' }
    $var = { param($c, $own) if (-not $c) { '' } elseif ($c -eq $script:Credential) { '$milestone' } elseif ($c -eq $script:AdCred) { '$ad' } elseif ($c -eq $script:HostCred) { '$server' } else { $own } }
    $hv = & $var $script:HostCred '$server'; if ($hv -and $hv -ne '$ad') { $parts += "-HostCredential $hv" }      # default: the AD account
    $fv = & $var $script:FsCred '$fs'; if ($fv -and $script:FsCred -ne $script:HostCred) { $parts += "-FileServerCredential $fv" }   # default: the server admin account
  }
  return ($parts -join ' ')
}

function Invoke-Command1 {
  param([string]$Cmd, [switch]$Nested)
  if (-not $Nested) { Start-GmsaLog $Cmd }
  Write-GmsaTrace "command $Cmd start$(if ($Nested) { ' (nested)' })"
  # no sleep while a command works; with -KeepScreenOn also no screen saver or idle lock
  $awake = $false; $t0 = Get-Date
  if (-not $Nested -and $Cmd -notin 'journal', 'support') {
    $awake = Set-GmsaKeepAwake -Display:$KeepScreenOn
    $script:RunEnv['keepAwake'] = $(if (-not $awake) { 'not set' } elseif ($KeepScreenOn) { 'system + display (screen saver and idle lock held off)' } else { 'system (no sleep; screen lock unchanged)' })
    if ($awake -and $KeepScreenOn) { Write-GmsaWarn "-KeepScreenOn: the display stays on and the screen does not lock while $Cmd runs -- this console is UNLOCKED while unattended; released when $Cmd ends" }
    elseif ($awake) { Write-GmsaTrace "keep-awake: no sleep while $Cmd runs (screen lock unchanged)" }
    if ($Cmd -in 'apply', 'retire', 'discover' -and -not $Mock) { foreach ($x in @(Get-GmsaSessionRisks)) { Write-GmsaWarn "this session: $x" } } }
  try {
  $opts = @(); if ($IncludeBuiltIn) { $opts += '-IncludeBuiltIn' }; if ($PoolReserve -ge 0) { $opts += "-PoolReserve $PoolReserve" }; if ($MaxWave) { $opts += "-MaxWave $MaxWave" }; if ($AllowRecordingGap) { $opts += '-AllowRecordingGap' }
  switch ($Cmd) {
    'discover' { $p = Get-Provider; $k = Start-Run 'discover'; $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer (Get-Ms) -WorkDir $WorkDir -Domain $script:Domain -DnsDomain $script:DnsDomain -ExtraHosts $ExtraHosts -FailoverMember $FailoverMember -AliasName $AliasName
                 Save-MsName $(if ((Get-Variable -Name LiveMsName -Scope Script -ErrorAction SilentlyContinue) -and $script:LiveMsName) { [string]$script:LiveMsName } else { Get-Ms })
                 $unread = @($inv.Hosts | Where-Object { -not $_.Reachable }).Count
                 if ($unread) { $script:ExitCode = 2 }
                 Stop-GmsaJournal @{ result = $(if ($unread) { "done; $unread host(s) not read" } else { 'done' }) } }
    'audit'    { $p = Get-Provider; $k = Start-Run 'audit'; [void](Invoke-GmsaAudit -Provider $p -Inventory (Get-Inventory $k) -WorkDir $WorkDir -GroupPrefix $GroupPrefix -ManagementServer (Get-Ms)); Stop-GmsaJournal @{ result = 'done' } }
    'plan'     { $k = Start-Run 'plan'; [void](Invoke-GmsaPlanCmd -Inventory (Get-Inventory $k) -WorkDir $WorkDir -GroupPrefix $GroupPrefix -IncludeBuiltIn:$IncludeBuiltIn -PoolReserve $PoolReserve -MaxWave $MaxWave -AllowRecordingGap:$AllowRecordingGap -Interactive:(Test-GmsaInteractive) -AcceptFileServer $AcceptFileServer -AcceptFileServerGroup $AcceptFileServerGroup -LogonRightGroup $LogonRightGroup -Provider $script:Provider -GapParallel:$GapParallel -NoStartupSettings $(if ($NoStartupGiven) { [bool]$NoStartupSettings } else { $null })); Stop-GmsaJournal @{ result = 'done' } }
    'permissions' { $p = Get-Provider
                 $kk = Get-GmsaShortName (Get-Ms)
                 if (-not (Test-Path (Get-GmsaFile $WorkDir $kk '.plan.json'))) {
                   if (-not (Test-Path (Get-GmsaFile $WorkDir $kk '.inventory.json'))) { throw "no inventory for $kk yet: run discover (1) first; the permissions step checks what the plan touches" }
                   Write-GmsaInfo 'no plan yet: making one first (plan changes nothing)'; [void](Invoke-Command1 'plan' -Nested) }
                 $k = Start-Run 'permissions'
                 $r = Invoke-GmsaPermissions -Provider $p -Plan (Get-Plan $k) -Inventory (Get-Inventory $k) -WorkDir $WorkDir -Interactive:(Test-GmsaInteractive) -OuDn $OuDn
                 if ($r.Missing) { $script:ExitCode = 2 }
                 Stop-GmsaJournal @{ group = $r.Group; missing = $r.Missing; granted = $r.Granted } }
    'assess'   { [void](Invoke-Command1 'discover' -Nested); [void](Invoke-Command1 'audit' -Nested); [void](Invoke-Command1 'plan' -Nested) }
    'prepare'  { $p = Get-Provider; $k = Start-Run 'prepare'; Enter-GmsaRunMarker -WorkDir $WorkDir -Key $k -ManagementServer (Get-Ms) -Op 'prepare'
                 if ($p.ContainsKey('SetKrbTarget')) { & $p.SetKrbTarget (Resolve-GmsaKrbTarget -WorkDir $WorkDir -ManagementServer $k -Given $KerberosEncryption -NoAsk) }
                 Invoke-GmsaPermissionGate -Provider $p -Plan (Get-Plan $k) -Inventory (Get-Inventory $k) -WorkDir $WorkDir -OuDn $OuDn -Interactive:(Test-GmsaInteractive)
                 $r = Invoke-GmsaApply -Provider $p -Plan (Get-Plan $k) -Inventory (Get-Inventory $k) -WorkDir $WorkDir -Yes:$Yes -MaxPhase 3 -StopOnError:$StopOnError
                 if (-not $r.failed) { Invoke-GmsaReplicationCheck -Provider $p -Plan (Get-Plan $k) }
                 if ($r.failed) { $script:ExitCode = 2 }
                 Stop-GmsaJournal @{ changed = $r.ok; already = $r.nochange; failed = $r.failed; leftForApply = $r.later } }
    'apply'    { $p = Get-Provider; $k = Start-Run $(if ($DryRun) { 'apply-dry-run' } else { 'apply' })
                 # one window per Management Server; a marker left by a run that did not end means this one resumes it
                 if (-not $DryRun) { Enter-GmsaRunMarker -WorkDir $WorkDir -Key $k -ManagementServer (Get-Ms) -Op 'apply' }
                 if ($p.ContainsKey('SetKrbTarget')) { & $p.SetKrbTarget (Resolve-GmsaKrbTarget -WorkDir $WorkDir -ManagementServer $k -Given $KerberosEncryption -NoAsk) }
                 if (-not $DryRun) { Invoke-GmsaPermissionGate -Provider $p -Plan (Get-Plan $k) -Inventory (Get-Inventory $k) -WorkDir $WorkDir -OuDn $OuDn -Interactive:(Test-GmsaInteractive)
                                     Request-GmsaHostPassword -Provider $p -Plan (Get-Plan $k) -WorkDir $WorkDir -Interactive:(Test-GmsaInteractive)
                                     $ex = Test-GmsaHostTasks -Provider $p -Plan (Get-Plan $k) -WorkDir $WorkDir -StopOnError:$StopOnError } else { $ex = @{} }
                 # step through (as before) or fire and forget: chosen once the accounts are checked, before any change
                 $mode = if ($DryRun) { 'StepThrough' } else { Read-GmsaApplyMode -Given $ApplyMode -Interactive:(Test-GmsaInteractive) }
                 $ff = ($mode -eq 'FireAndForget'); $oldCreds = @(); if ($ff) { $opts += '-ApplyMode FireAndForget -OldCredential $old' }
                 if ($ff) {
                   # fire and forget goes ahead past a file server that cannot be read: its risk is
                   # accepted for the recorders it blocked (kept in the settings, ACCEPTED RISK in the report) and the plan made again
                   $blockedFs = @((Get-Plan $k).Decisions | Where-Object { $_.Action -eq 'Blocked' -and [string]$_.Reason -match 'storage file server was not read' } | ForEach-Object { Get-GmsaShortName $_.Host })
                   $fsSrv = @(Get-GmsaUnreadStorage (Get-Inventory $k) | Where-Object { $blockedFs -contains $_.Recorder } | ForEach-Object { $_.Server } | Sort-Object -Unique)
                   if ($fsSrv) {
                     Write-GmsaWarn "fire and forget: $($blockedFs -join ', ') blocked only by file server(s) $($fsSrv -join ', ') that could not be read -- accepting that risk and planning again (their access there is neither prepared nor checked)"
                     Write-GmsaJournalRecord @{ event = 'finding'; level = 'warn'; message = "fire and forget: risk accepted for unread file server(s) $($fsSrv -join ', ')" }
                     [void](Invoke-GmsaPlanCmd -Inventory (Get-Inventory $k) -WorkDir $WorkDir -GroupPrefix $GroupPrefix -IncludeBuiltIn:$IncludeBuiltIn -PoolReserve $PoolReserve -MaxWave $MaxWave -AllowRecordingGap:$AllowRecordingGap -AcceptFileServer $fsSrv)
                     $ex = Test-GmsaHostTasks -Provider $p -Plan (Get-Plan $k) -WorkDir $WorkDir -StopOnError:$StopOnError
                   }
                   $oldCreds = @(Read-GmsaOldCredentials -Accounts (Get-GmsaPendingOldAccounts -Plan (Get-Plan $k) -WorkDir $WorkDir) -Given $OldCredential -Interactive:(Test-GmsaInteractive))
                            Write-GmsaJournalRecord @{ event = 'finding'; level = 'info'; message = "apply mode: fire and forget ($($oldCreds.Count) old account password(s) given for automatic rollback)" }
                            Write-GmsaOk 'fire and forget: no more questions from here; the outcome is summarized at the end' }
                 # waves of different failover groups at the same time: asked once when the plan has them
                 $pp = [bool]$ParallelPools
                 $wg = @((Get-Plan $k).Steps | Where-Object { $_.Kind -eq 'convert-wave' -and $_.Detail.Cover -in 'pool', 'dedicated' } | ForEach-Object { if ($_.Detail.Cover -eq 'pool') { "pool:$($_.Detail.Pool)" } else { 'dedicated' } } | Sort-Object -Unique)
                 if (-not $pp -and -not $ff -and -not $DryRun -and $wg.Count -gt 1 -and (Test-GmsaInteractive)) {
                   Write-GmsaHeading 'Waves of different failover groups'
                   Write-GmsaInfo "  the plan has primaries in $($wg.Count) failover groups ($($wg -join ', ')). Each group covers only its own primaries."
                   Write-GmsaInfo '  y = convert a wave of each group at the same time (faster; more primaries on their failovers at once)'
                   Write-GmsaInfo '  n = one wave after another, as before'
                   $pp = (Read-GmsaAnswer 'Waves of different groups together (y/n)' 'n') -match '^\s*y' }
                 if ($pp) { $opts += '-ParallelPools'; Write-GmsaInfo 'waves of different failover groups run at the same time' }
                 # email notifications: gmsactl-notify.psd1 read when present and Enabled; the last email as apply ends
                 if (-not $DryRun) { [void](Start-GmsaNotify -WorkDir $WorkDir -ScriptDir $here -ManagementServer $k -Provider $p -OutboxOnly:([bool]$Mock)) }
                 $script:GmsaLastOutcome = @{}
                 try {
                 $r = Invoke-GmsaApply -Provider $p -Plan (Get-Plan $k) -Inventory (Get-Inventory $k) -WorkDir $WorkDir -DryRun:$DryRun -Yes:($Yes -or $ff) -ParallelPools:$pp -PoolReserve $PoolReserve -MaxWave $MaxWave -SettleSec $SettleSec -SkipPostTest:$SkipPostTest -StopOnError:($StopOnError -and -not $ff) -Excluded $ex -FailoverReserve $FailoverReserve
                 if ($r.failed) { $script:ExitCode = 2 }
                 if ($ff) { $o = Complete-GmsaFireAndForget -Provider $p -Plan (Get-Plan $k) -Inventory (Get-Inventory $k) -WorkDir $WorkDir -Result $r -OldCredential $oldCreds
                            if ($o.Broken -or $o.RollbackFailed) { $script:ExitCode = 2 } }
                 elseif ($r.failed -and -not $DryRun) {
                   # a failed conversion that left a host's services stopped on the gMSA: offer to put it back (Enter: leave it)
                   $down = @(Get-GmsaStoppedAfterFailure -Provider $p -Plan (Get-Plan $k) -WorkDir $WorkDir)
                   foreach ($x in $down) { Write-GmsaFail "$($x.Host): $($x.Stopped -join ', ') stopped on $($x.Gmsa) after the failed conversion" }
                   if ($down -and (Test-GmsaInteractive)) { [void](Invoke-GmsaRollback -Provider $p -Plan (Get-Plan $k) -Inventory (Get-Inventory $k) -WorkDir $WorkDir -Hosts @($down | ForEach-Object { $_.Host }) -Ask) }
                   elseif ($down) { Write-GmsaInfo "to put them back on their old accounts: .\gmsactl.ps1 rollback -Hosts $(@($down | ForEach-Object { $_.Host }) -join ',')" }
                   if ($down) { Write-GmsaInfo "or keep them on the gMSA and repair the registration: menu 15 (register), .\gmsactl.ps1 register -Hosts $(@($down | ForEach-Object { $_.Host }) -join ',')" } }
                 } catch { Send-GmsaNoticeComplete -Result $null -Outcome $script:GmsaLastOutcome -ErrorText $_.Exception.Message; throw }
                 Send-GmsaNoticeComplete -Result $r -Outcome $script:GmsaLastOutcome
                 Stop-GmsaJournal @{ changed = $r.ok; already = $r.nochange; waiting = $r.skipped; failed = $r.failed } }
    'notify'   { # the email settings: writes a sample when none exists, else checks it and sends a test email
                 $path = Get-GmsaNotifyPath $WorkDir $here
                 if (-not $path) {
                   $f = Join-Path $WorkDir $script:GmsaNotifyFileName
                   [IO.File]::WriteAllText($f, ((Get-GmsaNotifySampleText) -replace "`r?`n", "`r`n"), [Text.Encoding]::ASCII)
                   Write-GmsaOk "wrote a sample: $f"
                   Write-GmsaInfo '  set SmtpServer, From, To (and the body text), then Enabled = $true; run notify again to send a test email. apply reads it by itself from then on' }
                 else {
                   $rc = Read-GmsaNotifyConfig $path
                   if ($rc.Problems) { Write-GmsaFail "${path}: $($rc.Problems -join '; ')"; $script:ExitCode = 2 }
                   elseif (-not $rc.Enabled) { Write-GmsaInfo "${path}: Enabled = `$false -- apply sends no email. Set Enabled = `$true and run notify again to send a test email" }
                   else {
                     $last = Join-Path (Get-GmsaLogDir $WorkDir) 'management-server.txt'
                     $ms = if ($script:ManagementServer) { [string]$script:ManagementServer } elseif (Test-Path $last) { ([string](Get-Content -Raw $last)).Trim() } else { '' }
                     [void](Start-GmsaNotify -WorkDir $WorkDir -ScriptDir $here -ManagementServer $ms -OutboxOnly:([bool]$Mock))
                     Add-GmsaNotice -Level ok -Label 'test' -Event 'notification' -Now -Lines @('Test email from gmsactl (notify). apply sends its notifications to these addresses.', '', "Settings: $path")
                     $sent = $script:GmsaNotify.Sent; Stop-GmsaNotify
                     if ($sent) { Write-GmsaOk "test email sent to $($rc.Config.To -join ', ') through $($rc.Config.SmtpServer):$($rc.Config.Port)" } else { $script:ExitCode = 2 } } } }
    'rollback' { $p = Get-Provider; $k = Start-Run 'rollback'
                 $todo = @($Hosts)
                 if (-not $todo) { $todo = @(Get-GmsaStoppedAfterFailure -Provider $p -Plan (Get-Plan $k) -WorkDir $WorkDir | ForEach-Object { $_.Host })
                                   if ($todo) { Write-GmsaInfo "hosts a failed conversion left with a service stopped: $($todo -join ', ')" } }
                 if (-not $todo -and (Test-GmsaInteractive)) { $t = Read-GmsaAnswer 'Hosts to roll back (comma-separated names)'; $todo = @($t -split '[,\s]+' | Where-Object { $_ }) }
                 if (-not $todo) { Write-GmsaInfo 'no host to roll back'; Stop-GmsaJournal @{ rolledBack = 0 } }
                 else { $r = Invoke-GmsaRollback -Provider $p -Plan (Get-Plan $k) -Inventory (Get-Inventory $k) -WorkDir $WorkDir -Hosts $todo -Yes:$Yes -OldCredential $OldCredential -ForceNetworkService:$RollbackToNetworkService
                        if ($r.Failed) { $script:ExitCode = 2 }; Stop-GmsaJournal @{ rolledBack = $r.RolledBack; failed = $r.Failed } } }
    'verify'   { $p = Get-Provider; $k = Start-Run 'verify'; $v = Invoke-GmsaVerify -Provider $p -Plan (Get-Plan $k) -Inventory (Get-Inventory $k) -WorkDir $WorkDir; if ($v.Failed) { $script:ExitCode = 2 }; Stop-GmsaJournal @{ passed = $v.Passed; failed = $v.Failed } }
    'retire'   { $msAsked = [bool]$script:Credential
                 # every Management Server converted so far, from the inventories in the work folder (the earlier runs'
                 # files name them all, so retire need not ask for one server)
                 $known = @(Get-GmsaKnownManagementServers $WorkDir)
                 $pick = @()
                 if ($ManagementServer) { $pick = @($ManagementServer) }
                 elseif ($AllManagementServers) { $pick = $known }
                 elseif ($known.Count -gt 1 -and (Test-GmsaInteractive)) {
                   Write-GmsaHeading 'Management Servers in this work folder'
                   for ($i = 0; $i -lt $known.Count; $i++) { Write-GmsaInfo ("  {0,2} = {1}" -f ($i + 1), $known[$i]) }
                   $a = Read-GmsaAnswer "Which (a = all $($known.Count), or numbers like 1,3)" 'a'
                   if ($a -match '^\s*a') { $pick = $known }
                   else { $pick = @($a -split '[,\s]+' | Where-Object { $_ -match '^\d+$' -and [int]$_ -ge 1 -and [int]$_ -le $known.Count } | ForEach-Object { $known[[int]$_ - 1] }) } }
                 elseif ($known.Count -eq 1 -and -not $script:ManagementServer) { $pick = $known }
                 if (-not $pick) { $pick = @(Get-Ms) }
                 $script:ManagementServer = $pick[0]; $p = Get-Provider -NoMilestone
                 $tot = @{ accounts = 0; ready = 0; disabled = 0 }
                 # audit or disable: asked once, said on screen
                 $offer = $false
                 if (-not $DisableUnused -and (Test-GmsaInteractive)) {
                   Write-GmsaHeading 'Retire mode'
                   Write-GmsaInfo '  a = audit only (read-only: reads services, DCs and logon events, writes the report, changes nothing in AD)'
                   Write-GmsaInfo '  d = audit, then list the accounts that qualify and ask once (DISABLE = all of them, or pick by number)'
                   $offer = (Read-GmsaAnswer 'Mode (a/d)' 'a') -match '^\s*d' }
                 # days without a logon before an account is ready to disable: asked, the last answer is the default
                 $set0 = Read-GmsaSettings $WorkDir $pick[0]
                 if (-not $QuietDaysGiven -and (Test-GmsaInteractive)) {
                   $def = if ([int]$set0.RetireQuietDays -gt 0) { [int]$set0.RetireQuietDays } else { $MinQuietDays }
                   Write-GmsaInfo 'An old account is ready to disable once it has had no logon for this many days since its last gmsactl change (longer catches weekly and monthly jobs).'
                   for ($t = 0; $t -lt 2; $t++) {
                     $d = Read-GmsaAnswer 'Days without activity before an account is ready to disable' ([string]$def)
                     if ($d -match '^\s*\d{1,4}\s*$') { $MinQuietDays = [int]$d; break }
                     Write-GmsaWarn "  '$d' is not a number of days$(if ($t -eq 0) { ': asked once more' } else { ": $def kept" })"; $MinQuietDays = $def }
                   foreach ($m in $pick) { $sx = Read-GmsaSettings $WorkDir $m; $sx.RetireQuietDays = $MinQuietDays; Save-GmsaSettings $WorkDir $m $sx } }
                 Write-GmsaEquivalent "gmsactl.ps1 retire -MinQuietDays $MinQuietDays$(if ($DisableUnused) { ' -DisableUnused' })"
                 foreach ($m in $pick) {
                   $script:ManagementServer = $m; $k = Start-Run 'retire'
                   $pl = Read-GmsaJson (Get-GmsaFile $WorkDir $k '.plan.json')
                   try { $inv = Get-Inventory $k } catch { Write-GmsaWarn "${m}: $($_.Exception.Message)"; Stop-GmsaJournal @{ accounts = 0 }; continue }
                   $r = Invoke-GmsaRetire -Provider $p -Plan $pl -Inventory $inv -WorkDir $WorkDir -MinQuietDays $MinQuietDays -Interactive:$offer -DisableUnused:$DisableUnused
                   Stop-GmsaJournal @{ accounts = $r.Accounts; ready = $r.Ready; disabled = $r.Disabled }
                   $tot.accounts += $r.Accounts; $tot.ready += $r.Ready; $tot.disabled += $r.Disabled }
                 if ($pick.Count -gt 1) { Write-GmsaHeading 'Retire: all'; Write-GmsaInfo "$($pick.Count) Management Server(s), $($tot.accounts) old account(s): $($tot.ready) ready to disable, $($tot.disabled) disabled now$(if (-not $tot.disabled) { ' (nothing changed in AD)' }); report: $(Join-Path (Get-GmsaLogDir $WorkDir) 'gmsactl-accounts.csv')" }
                 if (-not $msAsked -and -not $Mock) { $script:Provider = $null } }   # the next command asks for the Milestone account
    'register' { $msAsked = [bool]$script:Credential; $p = Get-Provider -NoMilestone -NoFileServer; $k = Start-Run 'register'
                 $r = Invoke-GmsaRegistration -Provider $p -Inventory (Get-Inventory $k) -WorkDir $WorkDir -Hosts $Hosts -Interactive:(Test-GmsaInteractive) -Yes:$Yes -NoFix:$CheckOnly
                 if ($r.Open) { $script:ExitCode = 2 }
                 Stop-GmsaJournal @{ fixed = $r.Fixed; open = $r.Open }
                 if (-not $msAsked -and -not $Mock) { $script:Provider = $null } }
    'kerberos' { $msAsked = [bool]$script:Credential; $p = Get-Provider -NoMilestone -NoFileServer; $k = Start-Run 'kerberos'
                 $kt = Resolve-GmsaKrbTarget -WorkDir $WorkDir -ManagementServer $k -Given $KerberosEncryption -Interactive:(Test-GmsaInteractive)
                 if ($p.ContainsKey('SetKrbTarget')) { & $p.SetKrbTarget $kt }
                 $r = Invoke-GmsaKerberos -Provider $p -Inventory (Get-Inventory $k) -WorkDir $WorkDir -Hosts $Hosts -Interactive:(Test-GmsaInteractive) -Yes:$Yes -NoFix:$CheckOnly -Target $kt -CipherDays $CipherDays
                 if ($r.Open) { $script:ExitCode = 2 }
                 Stop-GmsaJournal @{ fixed = $r.Fixed; open = $r.Open }
                 if (-not $msAsked -and -not $Mock) { $script:Provider = $null } }
    'ntlm'     { $msAsked = [bool]$script:Credential; $p = Get-Provider -NoMilestone -NoFileServer; $k = Start-Run 'ntlm'
                 $r = Invoke-GmsaNtlmAudit -Provider $p -Inventory (Get-Inventory $k) -WorkDir $WorkDir -Hosts $Hosts -Days $NtlmDays -Interactive:(Test-GmsaInteractive) -Troubleshoot:$Troubleshoot -NoFix:$CheckOnly -Collector $NtlmCollector -IdpLogPath $IdpLogPath -Fix:$NtlmFix -Recorders:$NtlmRecorders
                 if ($r.Open) { $script:ExitCode = 2 }
                 Stop-GmsaJournal @{ open = $r.Open }
                 if (-not $msAsked -and -not $Mock) { $script:Provider = $null } }
    'storage'  { $msAsked = [bool]$script:Credential; $p = Get-Provider -NoFileServer; $k = Start-Run 'storage'
                 $r = Invoke-GmsaStorageReview -Provider $p -Inventory (Get-Inventory $k) -WorkDir $WorkDir -Interactive:(Test-GmsaInteractive)
                 if ($r.Open) { $script:ExitCode = 2 }
                 Stop-GmsaJournal @{ removed = $r.Removed; accepted = $r.Accepted; open = $r.Open } }
    'journal'  { $k = Get-GmsaShortName (Get-Ms); Show-GmsaJournal -Path (Get-GmsaJournalPath $WorkDir $k) -Last $Last }
    'support'  { [void](Save-GmsaSupport) }
    'winrm'    { if ($Mock) { throw 'winrm diagnoses real hosts: it does not run with -Mock' }
                 $k = Start-Run 'winrm'
                 $inv = $null; $ip = Get-GmsaFile $WorkDir $k '.inventory.json'; if (Test-Path $ip) { $inv = Get-Content -Raw $ip | ConvertFrom-Json }
                 $todo = @($Hosts); $base = $Baseline
                 if (-not $todo -and $inv) { $todo = @($inv.Hosts | Where-Object { -not $_.Reachable } | ForEach-Object { if ($_.Fqdn) { [string]$_.Fqdn } else { [string]$_.Host } }) }
                 if (-not $todo) { $t = Read-GmsaAnswer 'Hosts to diagnose (comma-separated names)'; $todo = @($t -split '[,\s]+' | Where-Object { $_ }) }
                 if (-not $todo) { throw 'no hosts to diagnose: run discover first, or give -Hosts' }
                 if (-not $base -and $inv) { $b = @($inv.Hosts | Where-Object { $_.Reachable -and -not $_.ColocatedMgmt } | Select-Object -First 1); if ($b) { $base = if ($b[0].Fqdn) { [string]$b[0].Fqdn } else { [string]$b[0].Host } } }
                 $msAsked = [bool]$script:Credential
                 [void](Get-Provider -NoMilestone)
                 $script:LiveMsName = Get-Ms
                 $acct = if ($script:HostCred) { $script:HostCred.UserName } else { '' }
                 $todo = @($todo | ForEach-Object { Resolve-GmsaTarget $_ }); if ($base) { $base = Resolve-GmsaTarget $base }
                 $r = Invoke-GmsaWinRmDiag -Hosts $todo -Baseline $base -AccountName $acct -WorkDir $WorkDir -Key $k
                 Stop-GmsaJournal @{ result = 'done'; hosts = $todo.Count }
                 if (-not $msAsked) { $script:Provider = $null } }   # the next command asks for the Milestone account
  }
  } finally {
    if ($awake) { [void](Set-GmsaKeepAwake -Off); $m = [int]((Get-Date) - $t0).TotalMinutes
                  if ($KeepScreenOn) { Write-GmsaInfo "-KeepScreenOn released after $m min: the screen saver and the idle lock apply again" } else { Write-GmsaTrace "keep-awake released after $m min" } }
    if (-not $Nested) { Exit-GmsaRunMarker }   # ended, error or not: only a window closed or killed leaves the marker
  }
  Write-GmsaTrace "command $Cmd end"
  return $opts
}

$script:GmsaQuickEditMode = Disable-GmsaQuickEdit
if ($Command -ne 'menu') {
  $rc = 0
  try { [void](Invoke-Command1 $Command); $rc = $script:ExitCode }
  catch { Write-GmsaError $_ $Command; if ($Command -ne 'support') { [void](Save-GmsaSupport) }; $rc = 1 }
  try { Close-GmsaShares } catch { Write-GmsaTrace "share cleanup: $($_.Exception.Message)" }
  Restore-GmsaQuickEdit $script:GmsaQuickEditMode
  exit $rc
}

# ------------------------------------------------------------------ interactive menu
$menu = @'

gmsactl {0} -- Milestone service accounts to gMSA
  1  discover   find servers, accounts and archive paths      (read only)
  2  audit      where every service account is used           (read only)
  3  plan       decide, order, size; write the change report  (read only)
  4  dry run    show what apply would do                      (read only)
  5  apply      carry out the plan                            (changes servers)
  6  verify     check hosts and file servers against the plan (read only)
  7  journal    show what was done, colorized
  8  assess     1 + 2 + 3
  9  support    sanitized zip of logs, journal and outputs to share
 10  winrm      why WinRM fails on a host, and what to change   (read only)
 11  permissions  check the operator group's AD rights; set missing ones with a Domain Admin
 12  prepare    before the window: AD gMSAs, file-server rights, failover gMSA roles; then check
                that each recorder's DC knows its gMSA       (no Milestone service restarts)
 13  retire     old service accounts: still used? since when? from where? (asks: audit only, or offer to disable)
 14  rollback   put a host whose conversion failed back on its old account(s)
 15  register   check every server's Milestone registration; re-register, start, test failovers
 16  kerberos   check clocks, gMSA use, groups, SPNs, encryption; fix what is wrong
 17  storage    storage on file servers that could not be read: where used; remove or accept the risk
 18  ntlm       do logons to the Management Server use Kerberos or fall back to NTLM? troubleshoot why (read only)
  q  quit
'@
# A run that did not end (window closed, process killed, console restarted): offered for resuming once, at launch.
# Resuming is apply again: finished steps are skipped, the step that was running is done again.
$script:GmsaResume = ''
if (-not $Mock -and (Test-GmsaInteractive)) {
  $open = @(Get-GmsaUnfinishedRuns $WorkDir)
  if ($open) {
    Write-GmsaHeading 'Runs that did not end cleanly (the window was closed, the process stopped, or the console restarted)'
    for ($i = 0; $i -lt $open.Count; $i++) { $o = $open[$i]
      Write-GmsaWarn ("  {0}  {1}  {2} started {3} UTC by {4}{5}" -f ($i + 1), $o.ManagementServer, $o.Op, $o.Started, $o.User, $(if ($o.LastStep) { "; last step: $($o.LastStep)" })) }
    Write-GmsaInfo '  Resuming runs apply again for that Management Server: finished steps are skipped; the step that was running'
    Write-GmsaInfo '  (its recorders may still be on their failover servers, or stopped) is checked and done again.'
    $q = if ($open.Count -eq 1) { 'Resume it? 1 = yes, Enter = not now (asked again next launch), c = forget it' } else { "Resume which one? 1-$($open.Count), Enter = none now (asked again next launch), c = forget them all" }
    $a = Read-GmsaAnswer $q
    if ($a -match '^\s*c\s*$') { foreach ($o in $open) { Remove-Item -LiteralPath $o.Path -Force -ErrorAction SilentlyContinue }; Write-GmsaInfo 'forgotten: not offered again' }
    elseif ($a -match '^\s*(\d+)\s*$' -and [int]$Matches[1] -ge 1 -and [int]$Matches[1] -le $open.Count) {
      $o = $open[[int]$Matches[1] - 1]; $script:ManagementServer = $o.ManagementServer; $script:GmsaResume = $o.Op
      Write-GmsaOk "resuming $($o.Op) for $($o.ManagementServer)" }
  }
}
while ($true) {
  if ($script:GmsaResume) {
    $cmd = $script:GmsaResume; $script:GmsaResume = ''
    try { $opts = Invoke-Command1 $cmd; Write-GmsaEquivalent (Get-Echo $cmd @($opts)) }
    catch { Write-GmsaError $_ $cmd; [void](Save-GmsaSupport) }
  }
  Write-Host ($menu -f $GmsactlVersion)
  if ($script:ManagementServer) { Write-GmsaInfo "Management Server: $($script:ManagementServer)" }
  $c = Read-GmsaAnswer 'choice'
  $map = @{ '1' = 'discover'; '2' = 'audit'; '3' = 'plan'; '4' = 'apply'; '5' = 'apply'; '6' = 'verify'; '7' = 'journal'; '8' = 'assess'; '9' = 'support'; '10' = 'winrm'; '11' = 'permissions'; '12' = 'prepare'; '13' = 'retire'; '14' = 'rollback'; '15' = 'register'; '16' = 'kerberos'; '17' = 'storage'; '18' = 'ntlm' }
  if ($c -in 'q', 'Q', 'quit', 'exit') { break }
  if (-not $c) { continue }   # Enter: show the menu again
  if (-not $map.ContainsKey($c)) { Write-GmsaWarn "unknown choice '$c' (1-18 or q)"; continue }
  $DryRun = ($c -eq '4')
  try {
    $opts = Invoke-Command1 $map[$c]
    $more = @($opts); if ($c -eq '4') { $more += '-DryRun' }
    Write-GmsaEquivalent (Get-Echo $map[$c] $more)
  } catch { Write-GmsaError $_ $map[$c]; if ($map[$c] -ne 'support') { [void](Save-GmsaSupport) } }
  $DryRun = $false
}
try { Close-GmsaShares } catch { Write-GmsaTrace "share cleanup: $($_.Exception.Message)" }
Restore-GmsaQuickEdit $script:GmsaQuickEditMode
