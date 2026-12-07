<#
.SYNOPSIS
  Check and install gmsactl's prerequisites from requirements.psd1 (pinned versions).

.DESCRIPTION
  Running scripts downloaded from GitHub -- PowerShell execution policy
  ---------------------------------------------------------------------
  Windows blocks downloaded, unsigned scripts under the default policies. These scripts are not
  code-signed. Use the narrowest exception that works, in this order:

  1. Check the download, then remove the "downloaded from the internet" mark from the zip BEFORE
     extracting it (every extracted file inherits the mark otherwise):
       (Get-FileHash .\gmsactl-<version>.zip -Algorithm SHA256).Hash   # compare with the .sha256 file
       Unblock-File .\gmsactl-<version>.zip
       Expand-Archive .\gmsactl-<version>.zip -DestinationPath C:\Tools
     With the machine policy at RemoteSigned (the Windows Server default), unblocked local scripts run.

  2. If the policy is Restricted or AllSigned, allow scripts for THIS PowerShell window only. Nothing
     is changed on the machine, and the exception ends when the window closes:
       Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
     or start one command that way:
       powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-GmsactlPrerequisites.ps1
       powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\gmsactl.ps1

  3. Check what applies with  Get-ExecutionPolicy -List.  A MachinePolicy or UserPolicy value comes from
     Group Policy and overrides both options above. In that case ask the domain administrators for an
     exception for this workstation or for the tool's folder, or sign the scripts with the
     organization's code-signing certificate (Set-AuthenticodeSignature) and run under AllSigned.
     Do not lower the machine-wide policy (Set-ExecutionPolicy -Scope LocalMachine) on a STIG'd host.

  Modes:
    (default)        check, then install what is missing (asks before each install)
    -CheckOnly       report only, change nothing
    -Download <dir>  on a connected machine: save the pinned modules (with dependencies) to <dir>
    -FromPath <dir>  on an isolated machine: install the modules from a folder made by -Download
  Installing modules for all users and adding Windows capabilities needs an elevated window.

.EXAMPLE
  .\Install-GmsactlPrerequisites.ps1 -CheckOnly
.EXAMPLE
  .\Install-GmsactlPrerequisites.ps1 -Download D:\gmsactl-prereqs        # connected machine
  .\Install-GmsactlPrerequisites.ps1 -FromPath E:\gmsactl-prereqs        # isolated admin workstation
#>
[CmdletBinding()]
param(
  [switch]$CheckOnly,
  [string]$Download,
  [string]$FromPath,
  [ValidateSet('AllUsers', 'CurrentUser')] [string]$Scope = 'AllUsers',
  [string]$FeatureSource,          # optional Features on Demand / WinSxS source for the RSAT capability or feature
  [switch]$Yes                     # install without asking
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$req = Import-PowerShellDataFile -Path (Join-Path $PSScriptRoot 'requirements.psd1')

function Say { param([ValidateSet('ok', 'warn', 'FAIL', 'info')] [string]$State, [string]$Msg)
  $tok = @{ 'ok' = ' ok '; 'warn' = 'warn'; 'FAIL' = 'FAIL'; 'info' = 'info' }[$State]
  $c = @{ 'ok' = 'Green'; 'warn' = 'Yellow'; 'FAIL' = 'Red'; 'info' = 'Cyan' }[$State]
  if ($env:NO_COLOR) { Write-Host "[$tok] $Msg"; return }
  Write-Host '[' -NoNewline; Write-Host $tok -NoNewline -ForegroundColor $c; Write-Host "] $Msg" }
function Ask { param([string]$Q) if ($Yes) { return $true }; return ((Read-Host "$Q (y/N)") -match '^(y|yes)$') }
# PowerShellGet on Windows PowerShell 5.1 needs the NuGet package provider (2.8.5.201+) before
# Install-Module / Save-Module, and asks interactively for it otherwise ("NuGet provider is required to
# continue" when the answer is no or the prompt cannot be shown). PowerShell Gallery also needs TLS 1.2,
# which 5.1 does not offer by default. Install it up front, without a prompt.
function Initialize-NuGetProvider {
  param([string]$Scope)
  $have = @(Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue | Where-Object { $_.Version -ge [version]'2.8.5.201' })
  if ($have) { Say ok "NuGet package provider $($have[0].Version)"; return $true }
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  try {
    Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope $Scope -Force -ForceBootstrap -Confirm:$false | Out-Null
    Import-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force | Out-Null
    Say ok 'NuGet package provider installed'; return $true
  } catch {
    Say FAIL "NuGet package provider could not be installed: $($_.Exception.Message)"
    Say info 'Without internet access: on a connected machine run  .\Install-GmsactlPrerequisites.ps1 -Download <folder>  and install here with -FromPath <folder> (no NuGet needed), or copy %ProgramFiles%\PackageManagement\ProviderAssemblies\nuget from a machine that has it.'
    return $false
  }
}

$admin = $false
try { $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch {}

Say info "gmsactl $($req.GmsactlVersion) prerequisites"
Say info ("execution policy: " + ((Get-ExecutionPolicy -List | ForEach-Object { "$($_.Scope)=$($_.ExecutionPolicy)" }) -join ', '))

# --- download mode (connected machine) -------------------------------------------------------------
if ($Download) {
  New-Item -ItemType Directory -Path $Download -Force | Out-Null
  if (-not (Initialize-NuGetProvider 'CurrentUser')) { exit 1 }
  foreach ($m in $req.Modules) {
    Say info "saving $($m.Name) $($m.RequiredVersion) (with dependencies) to $Download"
    Save-Module -Name $m.Name -RequiredVersion $m.RequiredVersion -Repository $m.Repository -Path $Download -Force
  }
  Copy-Item (Join-Path $PSScriptRoot 'requirements.psd1') $Download -Force
  $files = Get-ChildItem -Path $Download -Recurse -File | Sort-Object FullName
  $lines = foreach ($f in $files) { "{0}  {1}" -f (Get-FileHash $f.FullName -Algorithm SHA256).Hash.ToLower(), $f.FullName.Substring($Download.TrimEnd('\').Length + 1) }
  Set-Content -Path (Join-Path $Download 'SHA256SUMS.txt') -Value $lines -Encoding ASCII
  Say ok "saved. Copy $Download to the admin workstation and run: .\Install-GmsactlPrerequisites.ps1 -FromPath <copy>"
  Say info 'The RSAT ActiveDirectory capability is not in this folder: install it from WSUS / Features on Demand media (-FeatureSource).'
  return
}

$missing = 0

# --- PowerShell ---------------------------------------------------------------------------------------
if ($PSVersionTable.PSVersion -ge [version]$req.PowerShell.MinimumVersion) { Say ok "PowerShell $($PSVersionTable.PSVersion)" }
else { Say FAIL "PowerShell $($PSVersionTable.PSVersion) is older than $($req.PowerShell.MinimumVersion)"; $missing++ }

# --- pinned modules -----------------------------------------------------------------------------------
foreach ($m in $req.Modules) {
  $have = @(Get-Module -ListAvailable -Name $m.Name | Where-Object { $_.Version -eq [version]$m.RequiredVersion })
  if ($have) { Say ok "$($m.Name) $($m.RequiredVersion) ($($m.Purpose))"; continue }
  $other = @(Get-Module -ListAvailable -Name $m.Name | ForEach-Object { $_.Version.ToString() })
  Say warn ("$($m.Name) $($m.RequiredVersion) not installed" + $(if ($other) { " (found $($other -join ', '))" } else { '' }))
  if ($CheckOnly) { $missing++; continue }
  if ($Scope -eq 'AllUsers' -and -not $admin) { Say FAIL 'installing for all users needs an elevated window (or use -Scope CurrentUser)'; $missing++; continue }
  if (-not (Ask "Install $($m.Name) $($m.RequiredVersion) for $($Scope)?")) { $missing++; continue }
  if ($FromPath) {
    $src = Join-Path $FromPath $m.Name
    if (-not (Test-Path (Join-Path $src $m.RequiredVersion))) { Say FAIL "$src\$($m.RequiredVersion) not found in $FromPath"; $missing++; continue }
    $sums = Join-Path $FromPath 'SHA256SUMS.txt'
    if (Test-Path $sums) {
      $bad = 0
      foreach ($ln in Get-Content $sums) { if ($ln -match '^([0-9a-f]{64})\s+(.+)$') { $p = Join-Path $FromPath $Matches[2]; if ((Test-Path $p) -and (Get-FileHash $p -Algorithm SHA256).Hash.ToLower() -ne $Matches[1]) { $bad++ } } }
      if ($bad) { Say FAIL "$bad file(s) in $FromPath do not match SHA256SUMS.txt -- not installing"; $missing++; continue }
      Say ok "$FromPath matches SHA256SUMS.txt"
    }
    $base = if ($Scope -eq 'AllUsers') { Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules' } else { Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WindowsPowerShell\Modules' }
    foreach ($d in Get-ChildItem -Path $FromPath -Directory) { Copy-Item -Path $d.FullName -Destination $base -Recurse -Force }
    Get-ChildItem -Path (Join-Path $base $m.Name) -Recurse -File | Unblock-File
  } else {
    if (-not (Initialize-NuGetProvider $Scope)) { $missing++; continue }
    if (-not (Get-PSRepository -Name $m.Repository -ErrorAction SilentlyContinue)) { Say FAIL "repository $($m.Repository) is not registered"; $missing++; continue }
    Install-Module -Name $m.Name -RequiredVersion $m.RequiredVersion -Repository $m.Repository -Scope $Scope -Force -AllowClobber -Confirm:$false
  }
  if (@(Get-Module -ListAvailable -Name $m.Name | Where-Object { $_.Version -eq [version]$m.RequiredVersion })) { Say ok "$($m.Name) $($m.RequiredVersion) installed" }
  else { Say FAIL "$($m.Name) $($m.RequiredVersion) still not found"; $missing++ }
}

# --- inbox modules ------------------------------------------------------------------------------------
foreach ($m in $req.InboxModules) {
  if (Get-Module -ListAvailable -Name $m.Name) { Say ok "$($m.Name) (inbox)" } else { Say FAIL "$($m.Name) missing ($($m.Purpose)) -- part of Windows; check the OS edition"; $missing++ }
}

# --- RSAT ActiveDirectory -----------------------------------------------------------------------------
foreach ($f in $req.WindowsFeatures) {
  if (Get-Module -ListAvailable -Name $f.Module) { Say ok "$($f.Name)"; continue }
  Say warn "$($f.Name) not installed (needed for the AD phase and the audit's AD facts)"
  if ($CheckOnly) { $missing++; continue }
  if (-not $admin) { Say FAIL 'adding a Windows capability/feature needs an elevated window'; $missing++; continue }
  if (-not (Ask "Install $($f.Name)?")) { $missing++; continue }
  $isServer = $false; try { $isServer = (Get-CimInstance Win32_OperatingSystem).ProductType -ne 1 } catch {}
  if ($isServer) {
    $a = @{ Name = $f.Server }; if ($FeatureSource) { $a.Source = $FeatureSource }
    Install-WindowsFeature @a | Out-Null
  } else {
    $a = @{ Online = $true; Name = $f.Client }; if ($FeatureSource) { $a.Source = $FeatureSource; $a.LimitAccess = $true }
    Add-WindowsCapability @a | Out-Null
  }
  if (Get-Module -ListAvailable -Name $f.Module) { Say ok "$($f.Name) installed" } else { Say FAIL "$($f.Name) still not available (a restart may be needed)"; $missing++ }
}

Say info ("network needed from this workstation: " + ($req.Network -join '; '))
if ($missing) { Say FAIL "$missing prerequisite(s) missing"; exit 1 }
Say ok 'all prerequisites present'
