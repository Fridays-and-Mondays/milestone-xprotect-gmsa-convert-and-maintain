<#
.SYNOPSIS
  Move a full Milestone XProtect install (Windows services + IIS app pools) onto a gMSA WITHOUT the
  GUI, reproducing the identity re-plumbing that a raw `sc.exe` / Win32_Service account change leaves
  behind. Derived from an instrumented before/after delta capture on an XProtect 2024 R2 host.

  WHY THIS EXISTS: the Milestone Server Configurator (ServerConfigurator.exe) has NO service-account
  function -- its CLI only does certificate encryption + IDP registration (verified: /help lists only
  /enableencryption /disableencryption /register /managementserveraddress /showpage). So there is no
  supported GUI/CLI utility that "changes the service account"; Milestone's own procedure is to re-run
  the installer. This script performs the identity migration directly and idempotently.

  WHAT IT RE-PLUMBS (the parts a bare logon-account change does NOT):
    1. http.sys URL ACLs  -- the 11 Milestone reservations reserved to NT AUTHORITY\NETWORK SERVICE
       (ports 8080/8081/8082/9000/9001, 22331/{Central,MapService,Transact,LPR}, 22332, 22337).
       A gMSA-run HttpListener is denied unless it holds a Listen (GX) ACE. Done by delete+re-add with
       a combined SDDL (NS ACE kept, gMSA ACE added with the same access mask).
    2. Certificate private-key file ACLs (LocalMachine\My) -- grant the gMSA Read so TLS/token-signing
       listeners can open the key.
    3. C:\ProgramData\Milestone ACLs -- ServerConfig.xml / RecorderConfig.xml are owned by NETWORK
       SERVICE with an NS-only write ACE (0x12019f); grant the gMSA Modify so the components can read
       AND rewrite their config + logs.
    4. Service logon accounts (6 Windows services) via Win32_Service.Change(StartPassword='').
       NOTE: sc.exe cannot pass an empty gMSA password reliably from PowerShell; CIM Change can.
       DesktopInteract MUST be cleared or the Management Server rejects the change (rc=21).
    5. IIS app pools (7 "VideoOS *" pools) -> SpecificUser gMSA, blank password.
    6. SeServiceLogonRight for the gMSA.
    7. Performance Monitor Users membership -- the Data Collector reads perf counters via the
       HKEY_PERFORMANCE_DATA 'Global' key; a non-NETWORK-SERVICE account is denied unless it is a
       member of BUILTIN\Performance Monitor Users. (Observed: UnauthorizedAccessException 'Access to
       the registry key Global is denied' in PerformanceCounterLib -> Data Collector exits.)
    8. Per-component client secret (idp.sec) -- each component's OAuth client secret is DPAPI-protected
       under CurrentUser scope WITH optional entropy, bound to the identity that registered it
       (NETWORK SERVICE). The gMSA cannot decrypt it -> Recording Server "An error occurred during
       decrypting secret" (CryptographicException: Key not valid for use in specified state) and exits.
       There is NO decrypt/re-encrypt bridge (the entropy is internal to VideoOS.Utilities). The fix
       for a CLIENT component (Recording Server, Data Collector): DELETE its idp.sec; the service, now
       running as the gMSA, self-registers on start (Recorder.EnsureRecorderRegistration) and rewrites
       idp.sec under the gMSA's own DPAPI profile.
       NOTE: this delete-and-self-register recipe does NOT extend
       to the Management Server *core* on an all-in-one host. The core has no self-registration path and
       ServerConfigurator /register cannot recreate its secret while the core is down, so deleting it is
       UNRECOVERABLE. An all-in-one Management-core host is therefore REFUSED by default (see the MAIN
       guard + section 8 below); IIS/management-side components do not all self-heal: the core does not.
    9. VMS administrator authorization for the gMSA and the license-row back-fill (8c), both direct SQL
       writes; with -NoVmsAdmin (gmsactl always passes it) neither runs and no database is written. The pre-gMSA
       account (NETWORK SERVICE) is a registered VMS admin in TWO lists the identity move does NOT
       replicate: (a) Surveillance_IDP.dbo.AdminIdentities (IDP allow-list for the 'windows_credentials'
       grant) and (b) the built-in Administrators SecurityRole in Surveillance.dbo.SecurityRolesIdentity
       (+ SecurityIdentity). Steady state uses client_credentials so this stays dormant; but the first IDP
       secret rotation (any iisreset / 2nd /register / device-pack event) forces the core onto the gMSA
       windows_credentials bootstrap, which the IDP rejects (invalid_client) and the VMO denies
       (VMO61008: insufficient permissions) because the gMSA is not an admin -> the Management Server
       crash-loops "Timeout waiting for VMO Server", hanging the API Gateway and all downstream ops. The script adds
       the gMSA SID to both lists, then recycle the Management Server + IDP app pools (the VMO caches the
       security config and will not honor the role change until the w3wp recycles).

  The Global\ shared-object DACL problem that broke a PARTIAL migration is avoided by moving ALL
  components to the SAME identity together: whichever gMSA-run component creates the Global\ object
  owns it, and every other component (same identity) can open it. No explicit object DACL edit needed.

.EXAMPLE
  .\apply-gmsa-deltas.ps1 -Gmsa 'corp\gmsa-milestone$'
.EXAMPLE
  .\apply-gmsa-deltas.ps1 -Gmsa 'corp\gmsa-milestone$' -WhatIfAcls   # show URL-ACL plan only
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string]$Gmsa,        # e.g. corp\gmsa-milestone$   (trailing $)
  [switch]$SkipServices,                        # only re-plumb ACLs/urlacls, do not change accounts
  [switch]$WhatIfAcls,                          # print the URL-ACL rebuild plan and exit
  [switch]$FailoverHost,                        # force the failover-recorder deltas (auto-detected below when a local Failover Server service exists)
  [switch]$NoVmsAdmin,                          # do not make the gMSA a VMS administrator (gmsactl: least privilege; a recorder's own sign-in uses its IDP client secret)
  [string]$LeaveStopped,                        # gmsactl: ';'-list of services that were not running before gmsactl first touched this host (left stopped); absent = decided from the state found now
  [switch]$KeepSessions,                        # do not sign out interactive users before the restart (default: they are signed out, so no tray or console process keeps the old account's handles)
  [switch]$AllowMgmtCoreConversion,             # OVERRIDE: attempt the (unsupported) gMSA move on an all-in-one Management Server core host. Default OFF -- the script refuses, because the core's idp.sec is unrecoverable once its identity changes (see section 8). Only pass this if you have an out-of-band plan (installer re-register) to recreate the core secret.
  [string]$SqlServer      = 'localhost',        # SQL instance hosting the Surveillance/Surveillance_IDP DBs
  [string]$SurveillanceDb = 'Surveillance',     # config DB (override if renamed at install)
  [string]$IdpDb          = 'Surveillance_IDP'  # Identity Provider DB
)
$ErrorActionPreference = 'Stop'
function Log($m){ Write-Host ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $m) }

# --- resolve the gMSA SID (used in URL-ACL SDDLs) --------------------------------------------------
$gmsaSid = (New-Object System.Security.Principal.NTAccount($Gmsa)).Translate(
             [System.Security.Principal.SecurityIdentifier]).Value
# Normalize to the canonical DOMAIN\sAMAccountName form. A gMSA SERVICE logon (Win32_Service.Change)
# and an IIS app-pool identity REQUIRE the domain-qualified name -- a bare 'gmsa-x$' is rejected by the
# Service Control Manager with rc=22 "the account name is invalid". A caller may pass only the bare
# sAMAccountName, so qualify it here via SID round-trip (idempotent: an already-qualified 'corp\gmsa-x$'
# comes back unchanged). icacls / net localgroup accept either form, so this is safe for every step.
$Gmsa = ([System.Security.Principal.SecurityIdentifier]$gmsaSid).Translate([System.Security.Principal.NTAccount]).Value
Log "gMSA = $Gmsa  SID = $gmsaSid"

# --- detect a hot-standby FAILOVER RECORDER host --------------------------------------------------
# A dedicated/pool Failover Recorder runs an extra "Milestone XProtect Failover Server" service that,
# under the gMSA, needs three deltas a PRIMARY recorder does not (verified in testing):
#   * it start/stops the local Recording Server + Data Collector services to take over/hand back ->
#     needs a service-control SDDL ACE (below, [F1]); without it: Win32Exception 'Access is denied'
#     opening the Recording Server service and the Failover Server crash-loops.
#   * it opens RecorderConfig.xml READ+WRITE (a primary only reads it) -> needs Modify on that file
#     ([F2]); without it: 'Access is denied' reading the recorder config.
#   * it authenticates to the MANAGEMENT server's VMO/IDP as the gMSA and must be a registered VMS
#     admin there (item 9 in the header) -> cleared VMO61008 'insufficient permissions'. That grant lives
#     in the MGMT-server SQL and is applied separately ON the mgmt server (a failover
#     host has no local SQL and cannot reach the mgmt SQL Express remotely), NOT here.
$isFailoverHost = $FailoverHost -or [bool](Get-Service -DisplayName 'Milestone XProtect Failover Server' -ErrorAction SilentlyContinue)
if($isFailoverHost){ Log "host role: FAILOVER RECORDER (a local Failover Server service is present) -> failover deltas [F1]/[F2] will run" }

# ==================================================================================================
# 0) SeServiceLogonRight  (idempotent)
# ==================================================================================================
function Grant-ServiceLogonRight($sid){
  $cfg = "$env:TEMP\slr_$([guid]::NewGuid().ToString('N')).cfg"
  secedit /export /cfg $cfg /areas USER_RIGHTS | Out-Null
  $c = Get-Content $cfg
  $line = ($c | Where-Object { $_ -match '^SeServiceLogonRight' })
  if ($line -notmatch [regex]::Escape($sid)) {
    # no SeServiceLogonRight line at all (nobody holds it): add one under [Privilege Rights]
    if ($line) { ($c) -replace '^SeServiceLogonRight.*', "$line,*$sid" | Set-Content $cfg }
    else { @($c | ForEach-Object { $_; if ($_ -match '^\[Privilege Rights\]') { "SeServiceLogonRight = *$sid" } }) | Set-Content $cfg }
    secedit /configure /db "$env:TEMP\slr.sdb" /cfg $cfg /areas USER_RIGHTS | Out-Null
    Log "Granted SeServiceLogonRight to $sid"
  } else { Log "SeServiceLogonRight already present" }
  Remove-Item $cfg -ErrorAction SilentlyContinue
}

# ==================================================================================================
# 1) http.sys URL ACLs -- add the gMSA to every reservation currently reserved to NETWORK SERVICE.
#    netsh cannot append an ACE, so rebuild: parse url->sddl, inject a gMSA ACE mirroring the NS
#    ACE's access mask, delete the reservation, re-add with the combined SDDL.
# ==================================================================================================
function Get-UrlAclMap {
  $map = @{}; $url = $null
  foreach($ln in (& netsh http show urlacl)){
    if($ln -match 'Reserved URL\s*:\s*(\S+)'){ $url = $Matches[1] }
    elseif($ln -match 'SDDL:\s*(\S+)' -and $url){ $map[$url] = $Matches[1]; $url = $null }
  }
  $map
}
function Replumb-UrlAcls($sid, [string[]]$oldSids){
  $map = Get-UrlAclMap
  # Which reservations are Milestone's to re-plumb? Those granted to NETWORK SERVICE (';;;NS)', the
  # all-in-one Management Server case) OR to the OUTGOING service account. A standalone Recording/
  # Failover server runs under a domain account (e.g. CORP\svc-milestone), so its listener reservation
  # (e.g. http://+:9001/) is owned by THAT account's SID, not NS -- miss it and the gMSA-run recorder
  # dies with HttpListenerException 'Access is denied'. Match NS or any outgoing SID.
  $ownerTokens = @('NS')
  foreach($os in $oldSids){ if($os){ $ownerTokens += $os } }
  $targets = $map.GetEnumerator() | Where-Object {
    $sddl = $_.Value
    ($ownerTokens | Where-Object { $sddl -match (';;;' + [regex]::Escape($_) + '\)') }).Count -gt 0
  }
  Log ("URL ACLs to re-plumb (NETWORK SERVICE or outgoing account): {0}" -f $targets.Count)
  foreach($t in $targets){
    $u = $t.Key; $sddl = $t.Value
    if($sddl -match "$([regex]::Escape($sid))\)"){ Log "  [skip already-gMSA] $u"; continue }
    # mirror the access mask (GX or GA) from whichever owner ACE was matched (NS first, else an old SID)
    $mask = 'GX'
    if($sddl -match '\(A;;(G[AX]);;;NS\)'){ $mask = $Matches[1] }
    else { foreach($os in $oldSids){ if($os -and $sddl -match ('\(A;;(G[AX]);;;' + [regex]::Escape($os) + '\)')){ $mask = $Matches[1]; break } } }
    $newSddl = $sddl -replace '(D:)', "`$1(A;;$mask;;;$sid)"   # prepend gMSA ACE inside the DACL (additive; old owner kept)
    if($WhatIfAcls){ Log "  PLAN $u : $sddl -> $newSddl"; continue }
    & netsh http delete urlacl url=$u | Out-Null
    $r = & netsh http add urlacl url=$u sddl=$newSddl 2>&1
    if($LASTEXITCODE -ne 0){
      Log "  !! add failed for $u ($r) -- restoring original"; & netsh http add urlacl url=$u sddl=$sddl | Out-Null
    } else { Log "  [ok] $u  +$mask;$sid" }
  }
}

# ==================================================================================================
# 2) Certificate private-key file ACLs -- grant the gMSA Read on each LocalMachine\My key.
# ==================================================================================================
function Replumb-CertKeys($account){
  foreach($c in (Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue)){
    $paths = @()
    try{ $rsa=[System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($c)
         if($rsa){ $un = $rsa.Key.UniqueName; if($un){ $paths += (Join-Path "$env:ProgramData\Microsoft\Crypto\Keys" $un) } } }catch{}
    try{ if($c.PrivateKey){ $un2=$c.PrivateKey.CspKeyContainerInfo.UniqueKeyContainerName
         if($un2){ $paths += (Join-Path "$env:ProgramData\Microsoft\Crypto\RSA\MachineKeys" $un2) } } }catch{}
    $done=$false
    foreach($p in ($paths | Select-Object -Unique)){
      if(Test-Path $p){ & icacls $p /grant "${account}:R" | Out-Null; Log "  cert key ACL: $($c.Subject) -> +R  ($p)"; $done=$true }
    }
    if(-not $done){ Log "  cert key ACL: $($c.Subject) -- key file not located (thumb $($c.Thumbprint)); skipped" }
  }
}

# ==================================================================================================
# 3) ProgramData\Milestone ACLs -- grant the gMSA Modify (config + secret read/write).
# ==================================================================================================
function Replumb-ProgramData($account){
  $p = 'C:\ProgramData\Milestone'
  if(Test-Path $p){
    & icacls $p /grant "${account}:(OI)(CI)M" /T /C /Q | Out-Null
    Log "  ProgramData\Milestone -> +Modify for $account (recursive)"
  }
}

# ==================================================================================================
# 4) Windows service logon accounts -> gMSA  (CIM Change, empty StartPassword)
# ==================================================================================================
$MilestoneServiceNames = @(
  'Milestone XProtect Data Collector Server',
  'Milestone XProtect Log Server',
  'Milestone XProtect Management Server',
  'Milestone XProtect Mobile Server',
  'Milestone XProtect Recording Server',
  'MilestoneEventServerService'      # display name: Milestone XProtect Event Server
)
function Set-ServicesToGmsa($account){
  foreach($disp in 'Milestone XProtect%'){}
  $svcs = Get-CimInstance Win32_Service -Filter "DisplayName like 'Milestone XProtect%'"
  foreach($s in $svcs){
    # DesktopInteract MUST be cleared: an interactive service can only run as LocalSystem, so
    # Change() returns rc=21 (invalid parameter) for e.g. the Management Server unless it is cleared.
    $r = Invoke-CimMethod -InputObject $s -MethodName Change -Arguments @{ StartName=$account; StartPassword=''; DesktopInteract=$false }
    Log ("  service {0}: Change -> {1} (rc={2}; 0=ok)" -f $s.Name, $account, $r.ReturnValue)
  }
}

# ==================================================================================================
# 5) IIS app pools -> gMSA  (SpecificUser, blank password)
# ==================================================================================================
function Set-AppPoolsToGmsa($account){
  # Recording/Failover servers have no IIS (no VideoOS app pools) -- only the Management Server hosts them.
  # Guard so this mgmt-server step is a safe no-op on a recorder instead of throwing on the missing module.
  if (-not (Get-Module -ListAvailable WebAdministration)) { Log "  no IIS/WebAdministration on this host -> no app pools to convert (recorder/failover)"; return }
  Import-Module WebAdministration -ErrorAction Stop
  $pools = Get-ChildItem IIS:\AppPools | Where-Object { $_.Name -like 'VideoOS*' }
  foreach($p in $pools){
    $n = $p.Name
    Set-ItemProperty "IIS:\AppPools\$n" -Name processModel.identityType -Value SpecificUser
    Set-ItemProperty "IIS:\AppPools\$n" -Name processModel.userName     -Value $account
    Set-ItemProperty "IIS:\AppPools\$n" -Name processModel.password     -Value ''
    Log "  app pool $n -> SpecificUser $account"
  }
}

# ==================================================================================================
# 7) Performance Monitor Users -- so the Data Collector can read the HKEY_PERFORMANCE_DATA 'Global' key
# ==================================================================================================
function Add-PerfCounterAccess($account){
  foreach($grp in 'Performance Monitor Users','Performance Log Users'){
    # net localgroup handles the trailing '$' of a gMSA that Add-LocalGroupMember can choke on.
    # cmd /c keeps native stderr from becoming a terminating error under ErrorAction=Stop.
    $r = & cmd /c "net localgroup `"$grp`" `"$account`" /add 2>&1"
    if($LASTEXITCODE -eq 0){ Log "  added $account to '$grp'" }
    elseif($r -match 'already a member|1378'){ Log "  $account already in '$grp'" }   # 1378 = already a member
    else { Log "  '$grp': $r" }
  }
}

# ==================================================================================================
# 8) Per-component client secrets (idp.sec) -- the entropy-protected DPAPI CurrentUser secret cannot be
#    bridged, so a CLIENT component whose secret is bound to the OUTGOING identity must obtain a FRESH
#    one under the gMSA. VERIFIED recipe FOR CLIENT COMPONENTS (Recording Server, Data
#    Collector): delete idp.sec -> ServerConfigurator /register (refreshes the SERVER-SIDE IDP client
#    registration) -> start the component, which SELF-REGISTERS (Recorder.EnsureRecorderRegistration)
#    and rewrites idp.sec under its own (gMSA) DPAPI profile. Deleting WITHOUT /register fails ("secret
#    not found"); an undecryptable secret fails ("decrypting secret"). /register is the catalyst.
#
#    ALL-IN-ONE MGMT HOST -- WHY THE MANAGEMENT SERVER *CORE* SECRET IS NOT IN THIS LIST (root-caused
#    in testing). The Management Server *core* service (VideoOS.Server.exe) holds its OWN
#    CurrentUser-DPAPI secret at 'XProtect Management Server\idp.sec', bound to the OLD identity, and it
#    authenticates to the IDP as its OWN dedicated client (a GUID client, e.g. 3d2ab0a7-..., DISTINCT
#    from the mgmt IIS module's "Management Server" client cfaef2e7-...). Unlike a recorder, the CORE
#    has NO self-registration path -- it only READS its secret and dies if it is missing/undecryptable:
#      * leave the OLD blob  -> CryptographicException "An error occurred during decrypting secret"
#      * DELETE the blob     -> FileNotFoundException  "The secret was not found"   (does NOT self-heal)
#      * copy another client's gMSA-readable blob in -> IDP "Client secret validation failed for client
#                                                       3d2ab0a7" -> 400 invalid_client -> core dies
#    And the ONLY tool that could regenerate it -- ServerConfigurator /register -- FAILS (exit 50,
#    "Server service(s) registration on the management server failed") because /register must connect to
#    a RUNNING Management Server, which is exactly what is down. That circular dependency (core needs a
#    gMSA-readable secret to start; only a running core lets /register mint one) has NO scripted break:
#    the plaintext secret is entropy-DPAPI-locked and provably un-bridgeable from ANY context (NETWORK
#    SERVICE, SYSTEM, or the gMSA -- see item 8 in the header). Deleting the core secret is therefore WORSE
#    than leaving it (turns a decrypt error into an unrecoverable missing-file error), so this list must
#    NOT include it. Converting the co-located Recording Server + Data Collector alone also cannot
#    succeed, because they self-register against the LOCAL mgmt/IDP which the dead core takes down with
#    it. CONCLUSION: an all-in-one Management Server core cannot be moved to a gMSA with this tooling
#    (Milestone's own supported path is to re-run the installer). The MAIN block below therefore REFUSES
#    the identity move on a co-located mgmt-core host unless -AllowMgmtCoreConversion is passed (in which
#    case the extra mgmt-side secrets ARE added to the reset list, for a caller who has an out-of-band
#    plan -- e.g. an installer re-register -- to recreate the core secret). Paths found on installed systems, kept
#    here for that override and for documentation (Mobile/Log Server have NO idp.sec on disk):
$MgmtOnlySecretFiles = @(
  'C:\ProgramData\Milestone\XProtect Management Server\idp.sec',                       # core service (UNRECOVERABLE if deleted)
  'C:\ProgramData\Milestone\XProtect Management Server\IIS\ManagementServer\idp.sec',  # mgmt-server IIS module
  'C:\ProgramData\Milestone\XProtect Event Server\security\idp.sec',                   # Event Server service
  'C:\ProgramData\Milestone\XProtect API Gateway\idp.sec'                              # API Gateway app pool
)
# ==================================================================================================
$ClientSecretFiles = @(
  # client services -- the ONLY components that provably self-register a fresh gMSA secret on start:
  'C:\ProgramData\Milestone\XProtect Recording Server\Secure\idp.sec',
  'C:\ProgramData\Milestone\XProtect Data Collector Server\idp.sec'
)
if($AllowMgmtCoreConversion){ $ClientSecretFiles += $MgmtOnlySecretFiles }   # opt-in only; see the note above
$ServerConfigurator = 'C:\Program Files\Milestone\Server Configurator\ServerConfigurator.exe'
$script:DeletedSecrets = @()
function Reset-ClientSecrets {
  foreach($f in $ClientSecretFiles){
    if(Test-Path $f){
      # Back up the ORIGINAL pre-conversion secret ONCE -- do not clobber an existing .pre-gmsa.bak on a
      # re-run (idempotent; the earliest backup is the meaningful one, and a VM snapshot or system backup is
      # the real rollback anyway).
      if(-not (Test-Path "$f.pre-gmsa.bak")){ Copy-Item $f "$f.pre-gmsa.bak" -Force -ErrorAction SilentlyContinue }
      Remove-Item $f -Force -ErrorAction SilentlyContinue
      $script:DeletedSecrets += $f
      Log "  deleted (backed up) $f"
    }
  }
}
function Invoke-Register {
  if(-not (Test-Path $ServerConfigurator)){ Log "  ServerConfigurator not found; skipping /register"; return }
  Log "  ServerConfigurator /register (refresh server-side IDP registrations)..."
  $p = Start-Process -FilePath $ServerConfigurator -ArgumentList '/register','/quiet' -NoNewWindow -PassThru
  if(-not $p.WaitForExit(150000)){ $p.Kill(); Log "  /register timed out (killed)" } else { Log "  /register returned" }
  Start-Sleep 3
}

# ==================================================================================================
# 8b) VMS administrator authorization for the gMSA -- add the gMSA SID everywhere the OLD service account
#     (NETWORK SERVICE, S-1-5-20) is already authorized, so the Management Server's windows_credentials
#     bootstrap is accepted if/when client_credentials ever desyncs. Two lists (see item 9 in the header):
#       - Surveillance_IDP.dbo.AdminIdentities         (IDP allow-list for the windows_credentials grant)
#       - Surveillance.dbo.SecurityRolesIdentity       (every SecurityRole the old account belongs to,
#         normally the built-in Administrators role) + a matching SecurityIdentity row.
#     Idempotent. Uses .NET SqlClient with Integrated Security (script runs elevated); no SQL module needed.
# ==================================================================================================
function Invoke-Sql($db, $sql, [switch]$Scalar){
  $cs = "Server=$SqlServer;Database=$db;Integrated Security=True;TrustServerCertificate=True"
  $cn = New-Object System.Data.SqlClient.SqlConnection $cs
  try{
    $cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandText = $sql
    if($Scalar){ return $cmd.ExecuteScalar() } else { return $cmd.ExecuteNonQuery() }
  } finally { $cn.Close() }
}
function Grant-VmsAdministrator($account, $sid){
  # split DOMAIN\name  (e.g. corp\gmsa-milestone$)
  $parts = $account -split '\\', 2
  $dom  = if($parts.Count -gt 1){ $parts[0] } else { $env:USERDOMAIN }
  $acct = if($parts.Count -gt 1){ $parts[1] } else { $parts[0] }
  $disp = ($acct -replace '\$$','')
  $s = $sid -replace "'","''"
  try{
    # (a) IDP AdminIdentities  ([Identity] is a reserved word -> bracket it)
    $r = Invoke-Sql $IdpDb "IF NOT EXISTS (SELECT 1 FROM dbo.AdminIdentities WHERE [Identity]='$s') INSERT INTO dbo.AdminIdentities ([Identity]) VALUES ('$s');"
    Log "  IDP AdminIdentities: gMSA present (rows changed=$r)"
  } catch { Log "  !! AdminIdentities insert failed ($($_.Exception.Message)) -- add the gMSA SID manually" }
  try{
    # (b) SecurityIdentity row for the gMSA (so joins/lookups resolve a friendly name)
    Invoke-Sql $SurveillanceDb ("IF NOT EXISTS (SELECT 1 FROM dbo.SecurityIdentity WHERE SID='$s') " +
      "INSERT INTO dbo.SecurityIdentity (SID,Type,DisplayName,Description,Domain,AccountName,DistinguishedName,Deleted,LastModified) " +
      "VALUES ('$s',2,'$disp','','$dom','$acct','',0,SYSUTCDATETIME());") | Out-Null
    # (c) mirror the OLD service account: add the gMSA to EVERY role NETWORK SERVICE (S-1-5-20) is in
    #     (falls back to the built-in Administrators role if S-1-5-20 is absent).
    $r2 = Invoke-Sql $SurveillanceDb (@"
DECLARE @sid nvarchar(200)='$s';
INSERT INTO dbo.SecurityRolesIdentity (IDRole, SID, LastModified, IsStatic, IsDynamic)
SELECT DISTINCT src.IDRole, @sid, SYSUTCDATETIME(), 1, 0
FROM dbo.SecurityRolesIdentity src
WHERE src.SID = 'S-1-5-20'
  AND NOT EXISTS (SELECT 1 FROM dbo.SecurityRolesIdentity x WHERE x.IDRole=src.IDRole AND x.SID=@sid);
IF @@ROWCOUNT = 0
  INSERT INTO dbo.SecurityRolesIdentity (IDRole, SID, LastModified, IsStatic, IsDynamic)
  SELECT r.IDRole, @sid, SYSUTCDATETIME(), 1, 0
  FROM dbo.SecurityRoles r
  WHERE r.Builtin = 1 AND (r.Name LIKE 'Administrator%' OR r.Type = 4)
    AND NOT EXISTS (SELECT 1 FROM dbo.SecurityRolesIdentity x WHERE x.IDRole=r.IDRole AND x.SID=@sid);
"@)
    Log "  VMS Administrators role: gMSA added (role memberships added=$r2)"
  } catch { Log "  !! SecurityRole grant failed ($($_.Exception.Message)) -- add the gMSA to the Administrators role in Management Client" }
}

# ==================================================================================================
# 8c) License-sync safety net (Milestone product bug, NOT gMSA-specific). If two or more
#     recording servers lack a LicenseRecorder row, admin_update_license_values crashes on an empty-
#     UniqueId PK collision in its TVP and the Management Server never starts. Back-fill the rows the
#     stored proc itself would insert. Harmless on a healthy box.
# ==================================================================================================
function Repair-LicenseRecorderRows {
  try{
    $r = Invoke-Sql $SurveillanceDb ("INSERT INTO dbo.LicenseRecorder (LastModified, IDRecorder) " +
      "SELECT SYSUTCDATETIME(), rc.IDRecorder FROM dbo.Recorders rc " +
      "WHERE NOT EXISTS (SELECT 1 FROM dbo.LicenseRecorder lr WHERE lr.IDRecorder = rc.IDRecorder);")
    Log "  LicenseRecorder back-fill: rows added=$r"
  } catch { Log "  (LicenseRecorder back-fill skipped: $($_.Exception.Message))" }
}

# ==================================================================================================
# F1) FAILOVER delta -- service-control SDDL. A hot-standby Failover Server (running as the gMSA)
#     start/stops the LOCAL Recording Server and Data Collector services to take over / hand back.
#     The Milestone installer grants the ORIGINAL service account (e.g. svc-milestone) SERVICE_START|
#     STOP|QUERY on those services via an explicit SDDL ACE (observed on a healthy failover:
#     (A;;LCRPWP;;;<oldServiceSid>)); the identity move does NOT replicate it, so the gMSA gets
#     Win32Exception 'Access is denied' opening the Recording Server service and the Failover Server
#     crash-loops (never leaves the 'Starting' state). Mirror the grant for the gMSA with a superset
#     access mask. Idempotent (skips if the gMSA SID is already in the service SD).
# ==================================================================================================
function Grant-FailoverServiceControl($sid){
  foreach($disp in 'Milestone XProtect Recording Server','Milestone XProtect Data Collector Server'){
    $s = Get-Service -DisplayName $disp -ErrorAction SilentlyContinue
    if(-not $s){ Log "  service-control SDDL: '$disp' not present -> skip"; continue }
    $n = $s.Name
    $cur = (& sc.exe sdshow "$n") -join ''
    if($cur -match [regex]::Escape($sid)){ Log "  service-control SDDL: $n already grants the gMSA"; continue }
    $ace = "(A;;CCLCSWRPWPDTLOCRRC;;;$sid)"           # query/start/stop/interrogate/etc. -- superset of the installer's LCRPWP
    if($cur -match 'S:'){ $new = $cur -replace '(S:)', "$ace`$1" } else { $new = $cur + $ace }   # ACE must precede the SACL (S:)
    $r = & sc.exe sdset "$n" "$new" 2>&1
    if($LASTEXITCODE -eq 0){ Log "  service-control SDDL: $n +start/stop for the gMSA" }
    else { Log "  !! service-control SDDL sdset failed for $n (rc=$LASTEXITCODE): $r" }
  }
}

# ==================================================================================================
# F2) FAILOVER delta -- RecorderConfig.xml write access. The file carries a PROTECTED ACL
#     {Administrators:F, Users:RX, <oldServiceAccount>:R,W}. A PRIMARY recorder only READS it
#     (Users:RX is enough -- a converted primary works with no gMSA ACE on the file). A hot-standby
#     Failover Server opens it READ+WRITE (it rewrites the recorder config while impersonating the
#     primary during takeover), which Users:RX cannot satisfy -> 'Access is denied' -> FatalError.
#     CRUCIAL TIMING (verified in testing): the Recording Server's FRESH start after the secret
#     reset + /register in [8] REBUILDS RecorderConfig.xml with its baseline protected ACL, DROPPING
#     any gMSA ACE granted earlier -> a grant applied before the restart is wiped and the Failover
#     Server FatalError's. So this grant runs AFTER [8] (see MAIN [F2]). A DIRECT per-file grant is
#     used because the bulk `icacls <dir> /T /C /Q` silently no-ops on the file while a service holds
#     it open. Once granted post-rebuild, the ACE SURVIVES subsequent NORMAL recorder restarts (only
#     the one-time post-registration rebuild clears it), so it holds in steady state.
# ==================================================================================================
function Grant-FailoverRecorderConfig($account){
  $dir = 'C:\ProgramData\Milestone\XProtect Recording Server'
  $cfg = Join-Path $dir 'RecorderConfig.xml'
  if(Test-Path $cfg){
    & icacls $cfg /grant "${account}:(M)" | Out-Null     # DIRECT per-file grant (reliable) -- the bulk /T grant no-ops on a locked file
    Log "  RecorderConfig.xml -> +Modify for $account"
  } else { Log "  RecorderConfig.xml not found -> skip" }
  if(Test-Path $dir){ & icacls $dir /grant "${account}:(OI)(CI)M" /C /Q | Out-Null }   # inheritable ACE on the dir for any sibling config the failover writes fresh
}

# ==================================================================================================
# F3) FAILOVER -- restart the Failover Server so it re-reads RecorderConfig.xml now that [F2] has
#     (re)granted the gMSA write access. Handles the observed STOP_PENDING hang (force-kill the
#     process) and re-asserts the ACE right before the start; retries once if it still FatalError's
#     (covers a late recorder rewrite racing the grant).
# ==================================================================================================
function Restart-FailoverServer($account){
  $s = Get-Service -DisplayName 'Milestone XProtect Failover Server' -ErrorAction SilentlyContinue
  if(-not $s){ Log "  no Failover Server service on this host -> skip restart"; return }
  $log = 'C:\ProgramData\Milestone\XProtect Failover Server\Logs\FailoverService.log'
  for($try=1; $try -le 2; $try++){
    try { Stop-Service $s.Name -Force -ErrorAction SilentlyContinue } catch {}
    try { $s.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30)) } catch {}
    $s.Refresh()
    if($s.Status -ne 'Stopped'){
      $c = Get-CimInstance Win32_Service -Filter "Name='$($s.Name)'" -ErrorAction SilentlyContinue
      if($c -and $c.ProcessId){ Log "  Failover Server stuck $($s.Status) -> force-killing PID $($c.ProcessId)"; Stop-Process -Id $c.ProcessId -Force -ErrorAction SilentlyContinue; Start-Sleep 3 }
    }
    Grant-FailoverRecorderConfig $account       # re-assert the ACE immediately before the failover re-reads it
    Start-Service $s.Name -ErrorAction SilentlyContinue
    Start-Sleep 35
    $state = ((Get-Content $log -ErrorAction SilentlyContinue | Where-Object { $_ -match 'New state' } | Select-Object -Last 1) -replace '.*New state: ','').Trim()
    Log "  Failover Server state after restart (try $try): $state"
    if($state -notmatch 'FatalError' -and $state){ return }
    Log "  Failover Server not yet healthy -> re-granting + retrying"
  }
}

# ==================================================================================================
# 9) Restart in dependency order. Management/IDP (IIS) must be up before /register and before the
#    client services self-register.
# ==================================================================================================
function Start-One($displayLike){
  $s = Get-Service -DisplayName $displayLike -ErrorAction SilentlyContinue
  if($s){ try{ Start-Service $s.Name -ErrorAction Stop }catch{} }
}
function Confirm-ClientsHealthy {
  $deadline = (Get-Date).AddSeconds(120)
  # a service left stopped writes no secret: its own is not waited for
  $skip = @(@($script:LeaveStopped) | ForEach-Object { '\\' + ($_ -replace '^Milestone ', '') + '\\' })
  $want = @($script:DeletedSecrets | Where-Object { $f = $_; -not @($skip | Where-Object { $f -match $_ }) })
  do { $missing = @($want | Where-Object { -not (Test-Path $_) }); if(-not $missing){ break }; Start-Sleep 5 } while((Get-Date) -lt $deadline)
  $out = @($missing | ForEach-Object { "secret not written: $_" })
  Start-Sleep 60
  $out += @(Get-Service -DisplayName 'Milestone XProtect*' -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Running' -and $_.StartType -ne 'Disabled' -and $_.DisplayName -notmatch 'Failover Server' -and @($script:LeaveStopped) -notcontains $_.DisplayName } | ForEach-Object { "$($_.DisplayName) $($_.Status) a minute after start" })
  if(-not $out){ Log "  healthy: every new secret written, services still running after a minute" }
  return $out
}
function Write-ComponentErrors {
  $ev = @(Get-WinEvent -FilterHashtable @{ LogName='Application'; ProviderName='.NET Runtime','Application Error'; StartTime=(Get-Date).AddMinutes(-15) } -ErrorAction SilentlyContinue | Select-Object -First 3)
  foreach($e in $ev){ Log ("  ERROR event {0} {1}: {2}" -f $e.TimeCreated.ToString('HH:mm:ss'), $e.ProviderName, (($e.Message -split "`r?`n" | Select-Object -First 6) -join ' | ')) }
  $rl = 'C:\ProgramData\Milestone\XProtect Recording Server\Logs\RecorderEngine.log'
  if(Test-Path $rl){ Get-Content $rl -Tail 400 | Where-Object { $_ -match 'ERROR|secret' } | Select-Object -Last 6 | ForEach-Object { Log "  ERROR recorder log: $_" } }
}
function Ensure-AllRunning {
  # The IDP client re-registration and iisreset can leave a service stopped on the first try; retry.
  # 'Failover Server' is LAST: on a hot-standby host the Recording Server starts and "waits for the
  # failover server to signal", then the Failover Server starts and drives it (Starting -> Waiting ->
  # HotStandbyStarting -> HotStandbyWatching). Absent from the old list, the converted Failover Server
  # was left Stopped and the per-device verify failed "not all services Running". No-op on a primary
  # recorder / mgmt server (Get-Service returns nothing for a Failover Server there).
  $order = 'Log Server','Management Server','Event Server','Mobile Server','Recording Server','Data Collector','Failover Server'
  for($attempt=1; $attempt -le 3; $attempt++){
    foreach($n in $order){
      $s = Get-Service -DisplayName "Milestone XProtect $n*" -ErrorAction SilentlyContinue
      if($s -and $s.Status -ne 'Running' -and @($script:LeaveStopped) -notcontains $s.DisplayName){ Start-One "Milestone XProtect $n*"; Start-Sleep 6 }
    }
    $stopped = Get-Service -DisplayName 'Milestone XProtect*' -ErrorAction SilentlyContinue |
               Where-Object { $_.Status -ne 'Running' -and @($script:LeaveStopped) -notcontains $_.DisplayName }
    if(-not $stopped){ Log "  all Milestone services Running (attempt $attempt)"; return }
    Log ("  still stopped after attempt {0}: {1}" -f $attempt, (($stopped.DisplayName) -join ', '))
    Start-Sleep 8
  }
  Log "  WARNING: some services still not Running -- check event log / component logs"
}
# Interactive sessions (console, RDP, disconnected) run the Milestone tray controllers under the logged-on
# user: they restart services and hold the old account's named objects. After the restart
# under the gMSA, a session's tray and a leftover driver host can keep the Recording Server from starting until a
# reboot. So before the restart every interactive session is signed out (Windows Terminal Services API, the
# same as logoff.exe, independent of the display language), and the tray must be gone before /register.
$script:WtsCs = (@(   # an array of lines, not a here-string: gmsactl embeds this worker inside one
  'using System; using System.Runtime.InteropServices; using System.Collections.Generic;',
  'public static class GmsaWts {',
  '  [StructLayout(LayoutKind.Sequential)] struct WTS_SESSION_INFO { public int SessionId; public IntPtr WinStationName; public int State; }',
  '  [DllImport("wtsapi32.dll", SetLastError=true)] static extern bool WTSEnumerateSessions(IntPtr h, int r, int v, out IntPtr p, out int c);',
  '  [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr p);',
  '  [DllImport("wtsapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool WTSQuerySessionInformation(IntPtr h, int id, int cls, out IntPtr b, out int n);',
  '  [DllImport("wtsapi32.dll", SetLastError=true)] public static extern bool WTSLogoffSession(IntPtr h, int id, bool wait);',
  '  static string Info(int id, int cls) { IntPtr b; int n; if (!WTSQuerySessionInformation(IntPtr.Zero, id, cls, out b, out n)) return ""; string s = Marshal.PtrToStringUni(b); WTSFreeMemory(b); return s ?? ""; }',
  '  // "id|domain\user|state" for every session with a user (state 0 active, 4 disconnected)',
  '  public static string[] Sessions() {',
  '    var o = new List<string>(); IntPtr p; int c;',
  '    if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out p, out c)) return o.ToArray();',
  '    int sz = Marshal.SizeOf(typeof(WTS_SESSION_INFO));',
  '    for (int i = 0; i < c; i++) {',
  '      var s = (WTS_SESSION_INFO)Marshal.PtrToStructure(new IntPtr(p.ToInt64() + i * sz), typeof(WTS_SESSION_INFO));',
  '      if (s.SessionId == 0) continue;',
  '      string u = Info(s.SessionId, 5), d = Info(s.SessionId, 7);   // WTSUserName, WTSDomainName',
  '      if (u.Length > 0) o.Add(s.SessionId + "|" + (d.Length > 0 ? d + "\\" : "") + u + "|" + s.State);',
  '    }',
  '    WTSFreeMemory(p); return o.ToArray();',
  '  }',
  '}'
) -join "`n")
function Close-InteractiveSessions {
  if($KeepSessions){ Log "  interactive sessions kept (-KeepSessions)"; return }
  if(-not ('GmsaWts' -as [type])){ Add-Type -TypeDefinition $script:WtsCs }
  $mine = (Get-Process -Id $PID).SessionId
  $list = @([GmsaWts]::Sessions() | Where-Object { $_ -and ([int](($_ -split '\|')[0])) -ne $mine })
  if(-not $list){ Log "  no interactive session signed in" }
  foreach($e in $list){
    $id, $who, $st = $e -split '\|'
    $ok = [GmsaWts]::WTSLogoffSession([IntPtr]::Zero, [int]$id, $true)
    Log ("  signed out {0} (session {1}, {2}){3}" -f $who, $id, $(if($st -eq '4'){ 'disconnected' } else { 'active' }), $(if(-not $ok){ " -- FAILED: error $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }))
  }
  # every tray controller / Milestone process in a user session must be gone; ended if still there
  $deadline = (Get-Date).AddSeconds(60)
  do {
    $left = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -ne 0 -and $_.ExecutablePath -match '\\Milestone\\' })
    if(-not $left){ break }; Start-Sleep 3
  } while((Get-Date) -lt $deadline)
  foreach($p in $left){ Log "  $($p.Name) (PID $($p.ProcessId), session $($p.SessionId)) still running -> ended"; Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
  if($left){ Start-Sleep 3 }
  $still = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -ne 0 -and $_.ExecutablePath -match '\\Milestone\\' })
  if($still){ throw "a Milestone process is still running in a user session ($(@($still | ForEach-Object { "$($_.Name) PID $($_.ProcessId)" }) -join ', ')): not registering under the gMSA while it holds the old account's handles" }
  Log "  no tray controller or other Milestone process left in a user session"
}
function Stop-MilestoneServices {
  # Stop every Milestone service, but the "Milestone XProtect Failover Server" can hang in
  # STOP_PENDING indefinitely (observed on a hot-standby during conversion) -- a plain
  # `Stop-Service -Force` then blocks the whole run. Bound each stop and force-kill the service's
  # process if it will not stop in time.
  foreach($s in (Get-Service -DisplayName 'Milestone XProtect*' -ErrorAction SilentlyContinue)){
    if($s.Status -eq 'Stopped'){ continue }
    try { Stop-Service $s.Name -Force -ErrorAction SilentlyContinue -WarningAction SilentlyContinue } catch {}
    try { $s.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(40)) } catch {}
    $s.Refresh()
    if($s.Status -ne 'Stopped'){
      $cim = Get-CimInstance Win32_Service -Filter "Name='$($s.Name)'" -ErrorAction SilentlyContinue
      if($cim -and $cim.ProcessId){
        Log "  $($s.DisplayName) stuck $($s.Status) -> force-killing PID $($cim.ProcessId)"
        Stop-Process -Id $cim.ProcessId -Force -ErrorAction SilentlyContinue; Start-Sleep 3
      }
    }
  }
  # Processes the services started that are not services themselves (native device-driver hosts, the tray)
  # keep running under the OLD account and hold named objects the gMSA is then refused: otherwise the
  # Recording Server can die at start with UnauthorizedAccessException in EventWaitHandle (InteropMediaStream)
  # until the host is rebooted. End every process still running from a Milestone program folder.
  $left = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    $_.ProcessId -ne $PID -and $_.ExecutablePath -and $_.ExecutablePath -match '\\Milestone\\' -and $_.Name -notmatch '^(ServerConfigurator|powershell)' })
  foreach($p in $left){
    $o = try { (Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop).User } catch { '?' }
    Log "  leftover process $($p.Name) (PID $($p.ProcessId), $o) -> ended"
    Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
  }
  if($left){ Start-Sleep 3 }
}
# ==================================================================================================
# 8d) ALL-IN-ONE MGMT post-restart: recycle the IIS app pools + verify the gateway/IDP are healthy.
#     The API Gateway app pool (ASP.NET Core, InProcess) blocks its startup on
#     http://<host>/managementserver/.well-known/uris. During Restart-Milestone the iisreset fires
#     BEFORE the Management Server core service starts, so the gateway pool can hit its 120 s ANCM-1007
#     "managed server didn't initialize" timeout and stay failed even after the core later comes up
#     healthy -- the "API Gateway won't come up under the gMSA" symptom.
#     Once every Windows service is Running (core included), recycle the VideoOS app pools so the gateway
#     + IDP + management-server modules re-attach to the now-healthy core (and re-read their fresh gMSA
#     secrets), then poll the two health endpoints. No-op on a recorder/failover host (no IIS / no
#     VideoOS pools).
# ==================================================================================================
function Restart-MgmtAppPools {
  if (-not (Get-Module -ListAvailable WebAdministration)) { return }   # recorder/failover: no IIS
  Import-Module WebAdministration -ErrorAction SilentlyContinue
  $pools = @(Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'VideoOS*' })
  if (-not $pools) { return }                                          # not a mgmt host
  Log "  [8d] recycling VideoOS app pools so the gateway/IDP re-attach to the healthy core..."
  # IDP + Management Server first (the gateway depends on them), then the rest incl. the gateway.
  foreach($ordered in 'VideoOS IDP AppPool','VideoOS Management Server AppPool'){
    if($pools.Name -contains $ordered){ try{ Restart-WebAppPool $ordered; Log "    recycled $ordered" }catch{ Log ("    recycle {0}: {1}" -f $ordered, $_.Exception.Message) } }
  }
  Start-Sleep 6
  foreach($p in $pools){
    if($p.Name -in 'VideoOS IDP AppPool','VideoOS Management Server AppPool'){ continue }
    try{ Restart-WebAppPool $p.Name; Log "    recycled $($p.Name)" }catch{ Log ("    recycle {0}: {1}" -f $p.Name, $_.Exception.Message) }
  }
  # Verify the two endpoints that prove the mgmt stack + gateway are healthy (retry: the pools need a
  # moment to warm up + the gateway re-queries the core on first request).
  $checks = @{ 'gateway (managementserver/.well-known/uris)' = 'http://localhost/managementserver/.well-known/uris';
               'IDP (.well-known/openid-configuration)'      = 'http://localhost/IDP/.well-known/openid-configuration' }
  foreach($name in $checks.Keys){
    $url=$checks[$name]; $code=0
    for($i=1;$i -le 12;$i++){
      try{ $code=[int](Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 15).StatusCode; if($code -eq 200){break} }catch{ $code = if($_.Exception.Response){[int]$_.Exception.Response.StatusCode}else{0} }
      Start-Sleep 8
    }
    if($code -eq 200){ Log "    [ok] $name -> 200" } else { Log "    !! $name -> $code (not 200) after recycle -- check ApiGateway/ANCM + Server.log" }
  }
}

function Restart-Milestone {
  Import-Module WebAdministration -ErrorAction SilentlyContinue
  Log "Signing out interactive users (the tray controllers run in their sessions)..."
  Close-InteractiveSessions
  Log "Stopping services..."
  Stop-MilestoneServices
  Reset-ClientSecrets
  # IIS is only present on the Management Server. On a recorder/failover there is no local IIS (the
  # recorder's /register talks to the Management Server's management API over the network), so skip iisreset.
  $hasIis = Test-Path "$env:SystemRoot\System32\iisreset.exe"
  if($hasIis){
    Log "Recycling IIS (iisreset)..."; & iisreset /restart | Out-Null
    Start-Sleep 8
    # iisreset occasionally leaves W3SVC/WAS Stopped (observed in testing); the whole management stack is then
    # unreachable on :80. Force them up before /register (which needs WAS to recycle the IDP app pool).
    foreach($svc in 'WAS','W3SVC'){ $s = Get-Service $svc -ErrorAction SilentlyContinue
      if($s -and $s.Status -ne 'Running'){ try{ Start-Service $svc; Log "  started $svc (was Stopped after iisreset)" }catch{} } }
    Start-Sleep 3
  } else { Log "  no local IIS (recorder/failover) -> skipping iisreset/WAS handling" }
  # /register talks to the IIS-hosted management API + IDP (up after iisreset), NOT the Windows
  # 'Management Server' service -- so run it FIRST, before starting any Windows service (starting the
  # Management Server service before /register left it Stopped in testing).
  Invoke-Register                       # <-- catalyst so the clients can self-register a gMSA secret
  Log "Starting all Milestone services (with retry)..."
  Ensure-AllRunning
  # /register /quiet returns before the registration is done ("registration ... succeeded" can be printed
  # after the services have already failed with "The secret was not found"); the services write their new
  # idp.sec themselves once it is. So: each deleted secret must be back, and every service still
  # running a minute later; otherwise register and start once more.
  for($round=1; $round -le 2; $round++){
    $bad = @(Confirm-ClientsHealthy)
    if(-not $bad){ break }
    Log ("  ERROR: not healthy after start (round {0}): {1}" -f $round, ($bad -join '; '))
    if($round -eq 2){ Write-ComponentErrors; break }
    Log "  registering again and restarting"
    Stop-MilestoneServices; Invoke-Register; Start-Sleep 20; Ensure-AllRunning
  }
  # All-in-one mgmt host: recycle the app pools + verify gateway/IDP now that the core service is up
  # (safe no-op on a recorder/failover host).
  Restart-MgmtAppPools
}

# ============================== MAIN ==============================
# ALL-IN-ONE MANAGEMENT-SERVER GUARD. A co-located Management Server *core* service cannot
# be moved to a gMSA with this tooling: its idp.sec is entropy-DPAPI-bound to the outgoing identity, the
# core has no self-registration path, and ServerConfigurator /register (the only regeneration tool)
# fails when the core is down -- a circular dependency with no scripted break (see
# section 8). Doing the identity move anyway leaves the core (and, cascading, the co-located Recording
# Server + Data Collector) crash-looping "secret not found" / "decrypting secret". So on such a host the
# script REFUSES by default -- no change is made -- unless explicitly overridden. A pure recorder /
# failover / dedicated-mgmt-without-local-recorder host has no such conflict and proceeds normally.
$hasMgmtCore = [bool](Get-Service -DisplayName 'Milestone XProtect Management Server' -ErrorAction SilentlyContinue)
$hasLocalRec = [bool](Get-Service -DisplayName 'Milestone XProtect Recording Server'  -ErrorAction SilentlyContinue)
if($hasMgmtCore -and $hasLocalRec -and -not $SkipServices -and -not $AllowMgmtCoreConversion){
  Log "REFUSING: this is an ALL-IN-ONE Management Server (co-located Management + Recording Server)."
  Log "  The Management Server core's idp.sec is DPAPI-bound to the current identity and CANNOT be"
  Log "  regenerated under a gMSA with the available tooling (ServerConfigurator /register needs a"
  Log "  RUNNING core; deleting the secret is unrecoverable). Converting it would crash-loop the core"
  Log "  and, cascading, the co-located Recording Server + Data Collector. Keep this host on its current"
  Log "  service account, or re-run the Milestone installer to change it."
  Log "  To attempt anyway (you must have an out-of-band plan to recreate the core secret), re-run with"
  Log "  -AllowMgmtCoreConversion. To only re-plumb ACLs without touching accounts, use -SkipServices."
  Log "No changes made. Exiting."
  return
}
if($hasMgmtCore -and $hasLocalRec -and $AllowMgmtCoreConversion){
  Log "WARNING: -AllowMgmtCoreConversion set on an all-in-one Management Server. The core idp.sec is"
  Log "  unrecoverable if its identity move fails; ensure you have a rollback (VM snapshot) + an"
  Log "  out-of-band core-secret recreation plan. Proceeding."
}
# Capture the OUTGOING service account(s) BEFORE any change, so the URL-ACL re-plumb can mirror their
# listener reservations too (a recorder/failover runs under a domain account, not NETWORK SERVICE).
$oldSids = @()
foreach($sn in @(Get-CimInstance Win32_Service -Filter "DisplayName like 'Milestone XProtect%'" | Select-Object -Expand StartName -Unique)){
  if($sn -and $sn -notmatch '^(LocalSystem|NT AUTHORITY\\)'){
    try { $oldSids += (New-Object System.Security.Principal.NTAccount($sn)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch {}
  }
}
if($oldSids){ Log "outgoing service account SID(s) to mirror in URL ACLs: $($oldSids -join ', ')" }
# Services that are not running when the worker starts are left as found: they change account, but are not
# started or required to run. For example, on a failover host the Data Collector may already be stopped
# (its .NET runtime missing) and the host's own Recording Server is Manual, started only by the Failover
# Server when it covers; starting and requiring both would mark a good conversion failed. Exception: a primary's
# automatic Recording Server, stopped by gmsactl to fail it over, is started again here.
# gmsactl passes the services that were stopped BEFORE its first attempt on this host (a failed
# attempt can leave the Data Collector stopped; a rerun would otherwise take that for "stopped before" and never start it again).
# A stopped manual-start service is always left: the Failover Server starts its host's Recording Server.
$given = $PSBoundParameters.ContainsKey('LeaveStopped')
$listed = @("$LeaveStopped" -split ';' | Where-Object { $_ })
$script:LeaveStopped = @(Get-Service -DisplayName 'Milestone XProtect*' -ErrorAction SilentlyContinue |
  Where-Object { $_.Status -ne 'Running' -and ($_.StartType -eq 'Manual' -or $(if ($given) { $listed -contains $_.DisplayName } else { -not ($_.DisplayName -match 'Recording Server' -and $_.StartType -eq 'Automatic') })) } |
  ForEach-Object { $_.DisplayName })
if($script:LeaveStopped){ Log "left as found (not running before the conversion, not started now): $($script:LeaveStopped -join ', ')" }
Grant-ServiceLogonRight $gmsaSid
Log "[1] URL ACL re-plumb"; Replumb-UrlAcls $gmsaSid $oldSids
if($WhatIfAcls){ Log "WhatIfAcls: stopping after plan."; return }
Log "[2] Cert private-key ACLs"; Replumb-CertKeys $Gmsa
Log "[3] ProgramData\Milestone ACLs"; Replumb-ProgramData $Gmsa
Log "[4] Performance Monitor Users"; Add-PerfCounterAccess $Gmsa
if(-not $SkipServices){
  Log "[5] Windows services -> gMSA"; Set-ServicesToGmsa $Gmsa
  Log "[6] IIS app pools -> gMSA";    Set-AppPoolsToGmsa $Gmsa
  # -NoVmsAdmin (always passed by gmsactl): no direct write to the Milestone databases at all; gmsactl makes its
  # VMS role changes through MilestonePSTools instead
  if($NoVmsAdmin){ Log "[7] VMS admin authorization and license-row back-fill: skipped (-NoVmsAdmin: no direct database writes)" }
  else {
    Log "[7] VMS admin authorization for gMSA (idp AdminIdentities + Administrators role)"; Grant-VmsAdministrator $Gmsa $gmsaSid
    Log "[7b] License-sync safety net (multi-recorder PK-collision guard)"; Repair-LicenseRecorderRows
  }
  # [7] runs BEFORE the restart so the iisreset inside Restart-Milestone recycles the VMO/IDP app pools
  # AFTER the security rows exist -- the VMO caches the security config and won't honor the role change
  # until its w3wp recycles.
  if($isFailoverHost){
    Log "[F1] Failover: service-control SDDL (gMSA can start/stop the local Recording Server + Data Collector)"; Grant-FailoverServiceControl $gmsaSid
    Log "     NOTE: VMS authorization of this failover gMSA (MANAGEMENT-server side) is applied separately ON the mgmt server -- the mgmt SQL is not reachable from a failover host."
  }
  Log "[8] Reset client secrets + restart"; Restart-Milestone
  if($isFailoverHost){
    # RecorderConfig.xml write access MUST be (re)granted AFTER [8] -- the recorder's post-registration
    # rebuild there recreates the file with a baseline ACL that drops the gMSA ACE, which would leave
    # the Failover Server FatalError'ing 'RecorderConfig.xml denied'. Grant now, then bounce the
    # Failover Server so it re-reads the config and reaches HotStandbyWatching.
    Log "[F2] Failover: (re)grant RecorderConfig.xml write access to the gMSA (after the recorder's post-registration rebuild)"; Grant-FailoverRecorderConfig $Gmsa
    Log "[F3] Failover: restart the Failover Server so it re-reads RecorderConfig.xml"; Restart-FailoverServer $Gmsa
  }
}
Log "DONE. Verify with: Get-CimInstance Win32_Service -Filter \"DisplayName like 'Milestone XProtect%'\" | ft DisplayName,State,StartName"
