<#
  New-GmsactlBundle.ps1 -- build the grab-and-go release: ONE gmsactl.ps1 with every lib\*.ps1 and the
  proven re-plumb worker (worker\apply-gmsa-deltas.ps1) inlined, so the tool cannot run with
  a missing or mismatched library or worker file.

  Output, under -OutDir (default .\dist beside this script):
    gmsactl-<version>\            gmsactl.ps1 (single file), README.md, CHANGE-MANAGEMENT.md, KERBEROS-SPN.md, MOBILE-SERVER-ACCOUNT.md, RELEASE-NOTES.md, docs\,
                                  requirements.psd1, Install-GmsactlPrerequisites.ps1, samples\ (-Mock),
                                  tools\Test-GmsaRetrieval.ps1, tools\Test-WinRmFleet.ps1, tools\Test-KerberosToMilestone.ps1, gmsactl-local.ps1 (single file, on-host)
    gmsactl-<version>.zip         the folder above
    gmsactl-<version>.zip.sha256  "<sha256>  gmsactl-<version>.zip"
  The build refuses a result that does not parse or is not pure ASCII (Windows PowerShell 5.1 reads a
  BOM-less file as ANSI).

  Usage: .\New-GmsactlBundle.ps1 [-OutDir .\dist]
#>
[CmdletBinding()]
param([string]$OutDir)   # default .\dist beside this script (set below: $PSScriptRoot is empty in a 5.1 param default)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot 'dist' }
$src = Get-Content -Raw (Join-Path $PSScriptRoot 'gmsactl.ps1')
if ($src -notmatch "(?m)^\`$GmsactlVersion = '([^']+)'") { throw 'version not found in gmsactl.ps1' }
$ver = $Matches[1]
$reqVer = (Import-PowerShellDataFile (Join-Path $PSScriptRoot 'requirements.psd1')).GmsactlVersion
if ($reqVer -ne $ver) { throw "requirements.psd1 GmsactlVersion $reqVer does not match gmsactl.ps1 $ver" }
$commit = 'nogit'; try { $c = (& git -C $PSScriptRoot rev-parse --short HEAD 2>$null); if ($LASTEXITCODE -eq 0 -and $c) { $commit = [string]$c } } catch {}

$libs = @('Ui', 'Journal', 'Planner', 'Brief', 'Connect', 'Support', 'Status', 'Provider.Live', 'Provider.Mock', 'Engine', 'Permissions', 'WinRmDiag', 'Retire', 'Rollback', 'Registration', 'Kerberos', 'Storage', 'Notify', 'Ntlm', 'Aliases')
$inline = New-Object System.Text.StringBuilder
[void]$inline.AppendLine("#region gmsactl-libs (inlined by New-GmsactlBundle.ps1 from lib\*.ps1 at $commit)")
foreach ($l in $libs) {
  [void]$inline.AppendLine("# ===== lib\$l.ps1 =====")
  [void]$inline.AppendLine((Get-Content -Raw (Join-Path $PSScriptRoot "lib\$l.ps1")).TrimEnd())
}
$worker = (Get-Content -Raw (Join-Path $PSScriptRoot 'worker\apply-gmsa-deltas.ps1')).TrimEnd()
if ($worker -match "(?m)^'@") { throw 'the worker contains a line starting with ''@ and cannot be embedded' }
[void]$inline.AppendLine('# ===== worker\apply-gmsa-deltas.ps1 (the conversion worker, copied to each target by apply) =====')
[void]$inline.AppendLine("`$script:GmsaEmbeddedWorker = @'")
[void]$inline.AppendLine($worker)
[void]$inline.AppendLine("'@")
[void]$inline.Append('#endregion gmsactl-libs')

$rx = [regex]'(?s)#region gmsactl-libs.*?#endregion gmsactl-libs'
if (-not $rx.IsMatch($src)) { throw 'gmsactl-libs region not found in gmsactl.ps1' }
$out = $rx.Replace($src, { param($m) $inline.ToString() }, 1)
$out = $out.Replace("`$script:GmsaBuild = 'source'", "`$script:GmsaBuild = 'single-file $ver $commit'")
$out = ($out -replace "`r?`n", "`r`n")
if ([Text.Encoding]::UTF8.GetBytes($out) | Where-Object { $_ -gt 127 } | Select-Object -First 1) { throw 'the single file is not pure ASCII' }
$err = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($out, [ref]$null, [ref]$err)
if ($err) { throw "the single file does not parse: $($err[0].Message) (line $($err[0].Extent.StartLineNumber))" }

$name = "gmsactl-$ver"
$dir = Join-Path $OutDir $name
if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }
New-Item -ItemType Directory -Path (Join-Path $dir 'samples') -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $dir 'gmsactl.ps1'), $out, [Text.Encoding]::ASCII)
foreach ($f in 'README.md', 'CHANGE-MANAGEMENT.md', 'KERBEROS-SPN.md', 'MOBILE-SERVER-ACCOUNT.md', 'RELEASE-NOTES.md', 'requirements.psd1', 'Install-GmsactlPrerequisites.ps1') { Copy-Item (Join-Path $PSScriptRoot $f) $dir }
Copy-Item (Join-Path $PSScriptRoot 'samples\*') (Join-Path $dir 'samples')
# docs\: the getting-started guide, the framework cross-reference and the feature-request letters
if (Test-Path (Join-Path $PSScriptRoot 'docs')) { Copy-Item (Join-Path $PSScriptRoot 'docs') (Join-Path $dir 'docs') -Recurse }
foreach ($f in 'LICENSE', 'SECURITY.md') { if (Test-Path (Join-Path $PSScriptRoot $f)) { Copy-Item (Join-Path $PSScriptRoot $f) $dir } }
New-Item -ItemType Directory -Path (Join-Path $dir 'tools') -Force | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'tools\Test-GmsaRetrieval.ps1') (Join-Path $dir 'tools')   # read-only check named by apply's gMSA messages
Copy-Item (Join-Path $PSScriptRoot 'tools\Test-WinRmFleet.ps1') (Join-Path $dir 'tools')     # WinRM readiness sweep over DCOM (read-only unless -Fix)
Copy-Item (Join-Path $PSScriptRoot 'tools\Test-KerberosToMilestone.ps1') (Join-Path $dir 'tools')   # ntlm troubleshooting on a workstation (read-only, no admin)
# gmsactl-local.ps1: the on-host tool (no WinRM, no modules), the same libraries and worker inlined
$lsrc = Get-Content -Raw (Join-Path $PSScriptRoot 'gmsactl-local.ps1')
if ($lsrc -notmatch "(?m)^\`$script:GmsactlLocalVersion = '([^']+)'" -or $Matches[1] -ne $ver) { throw "gmsactl-local.ps1 version does not match gmsactl.ps1 $ver" }
if (-not $rx.IsMatch($lsrc)) { throw 'gmsactl-libs region not found in gmsactl-local.ps1' }
$lout = $rx.Replace($lsrc, { param($m) $inline.ToString() }, 1).Replace("`$script:GmsaBuild = 'source'", "`$script:GmsaBuild = 'single-file $ver $commit'")
$lout = ($lout -replace "`r?`n", "`r`n")
if ([Text.Encoding]::UTF8.GetBytes($lout) | Where-Object { $_ -gt 127 } | Select-Object -First 1) { throw 'gmsactl-local.ps1 is not pure ASCII' }
$err = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($lout, [ref]$null, [ref]$err)
if ($err) { throw "gmsactl-local.ps1 does not parse: $($err[0].Message) (line $($err[0].Extent.StartLineNumber))" }
[IO.File]::WriteAllText((Join-Path $dir 'gmsactl-local.ps1'), $lout, [Text.Encoding]::ASCII)
$zip = Join-Path $OutDir "$name.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path $dir -DestinationPath $zip
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
Set-Content -Path "$zip.sha256" -Value "$hash  $name.zip" -Encoding ASCII
Write-Host "bundle: $zip ($commit)"
Write-Host "sha256: $hash"
[pscustomobject]@{ Version = $ver; Commit = $commit; Folder = $dir; Zip = $zip; Sha256 = $hash }
