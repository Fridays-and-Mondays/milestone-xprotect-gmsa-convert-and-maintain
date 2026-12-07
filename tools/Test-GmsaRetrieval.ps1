<#
.SYNOPSIS
  Read-only check: can each recorder in the gmsactl plan retrieve its gMSA password?

.DESCRIPTION
  For every recorder the plan converts, reads from Active Directory:
    - the gMSA, and who it allows to retrieve its password (PrincipalsAllowedToRetrieveManagedPassword);
    - the retrieval group and whether the recorder's computer account is a member;
  and reports whether the gMSA allows that group (or the computer directly).

  With -Computer, it also asks that recorder, over WinRM:
    - which domain controller it uses, and when it last booted;
    - the computer's security groups as Group Policy saw them at boot (gpresult);
    - NetQueryServiceAccount for the gMSA, run as SYSTEM (what gmsactl apply checks).

  Changes nothing. A scheduled task named gmsactl-diag runs for a few seconds on the recorder and is
  removed again.

.EXAMPLE
  .\tools\Test-GmsaRetrieval.ps1                      # every recorder in the plan, AD side only
  .\tools\Test-GmsaRetrieval.ps1 -Computer FO01  # plus the checks on that recorder

.NOTES
  Run on the gmsactl console from the gmsactl folder, as the AD account (or give -Credential).
  The output shows real host, account and group names: it is deployment-sensitive.
#>
param(
  [string]$Computer = '',                 # optional: also run the on-host checks on this recorder
  [string]$WorkDir = '',                  # default: the gmsactl folder (the parent of tools\)
  [string]$AdServer = '',                 # default: a writable DC of the console's domain
  [pscredential]$Credential               # default: the logged-on account
)
$ErrorActionPreference = 'Stop'
if (-not $WorkDir) { $WorkDir = Split-Path -Parent $PSScriptRoot }   # set here: $PSScriptRoot is empty in a 5.1 param default
Import-Module ActiveDirectory
$plan = Get-ChildItem (Join-Path $WorkDir 'gmsactl-logs') -Filter '*.plan.json' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $plan) { throw "no *.plan.json in $(Join-Path $WorkDir 'gmsactl-logs'): run this from the gmsactl folder, or give -WorkDir" }
$p = Get-Content -Raw $plan.FullName | ConvertFrom-Json
if (-not $AdServer) { $AdServer = (Get-ADDomainController -Discover -Writable -DomainName $p.Domain -ErrorAction SilentlyContinue).HostName | Select-Object -First 1 }
$a = @{}; if ($AdServer) { $a.Server = [string]$AdServer }; if ($Credential) { $a.Credential = $Credential }
"plan $($p.PlanId) from $($plan.Name); AD read from $(if ($AdServer) { $AdServer } else { 'the default DC' })"
""
$short = { param($h) (($h -split '\.')[0]).ToUpper() }
foreach ($d in @($p.Decisions | Where-Object { $_.Action -in 'Convert', 'Done' })) {
  if ($Computer -and (& $short $d.Host) -ne (& $short $Computer)) { continue }
  $h = & $short $d.Host; $name = ([string]$d.Gmsa).TrimEnd('$')
  "== $h  gMSA $name  group $($d.Group)"
  $verdict = @()
  try { $cmp = Get-ADComputer -Identity $h @a } catch { $cmp = $null; $verdict += "computer account $h not found" }
  try { $grp = Get-ADGroup -Identity $d.Group @a } catch { $grp = $null; $verdict += "group $($d.Group) not found" }
  try { $g = Get-ADServiceAccount -Identity $name -Properties PrincipalsAllowedToRetrieveManagedPassword, whenCreated, Enabled, DNSHostName @a } catch { $g = $null; $verdict += "gMSA $name not found" }
  if ($g) {
    "   gMSA      : $($g.DistinguishedName) (created $($g.whenCreated), enabled $($g.Enabled))"
    $allowed = @($g.PrincipalsAllowedToRetrieveManagedPassword)
    "   allowed   : $(if ($allowed) { ($allowed | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join '; ' } else { '(nobody)' })"
  }
  if ($grp -and $cmp) {
    $members = @(Get-ADGroupMember -Identity $grp @a)
    $in = @($members | Where-Object { $_.distinguishedName -eq $cmp.DistinguishedName }).Count -gt 0
    "   group     : $($grp.DistinguishedName); $($members.Count) member(s); $h`$ member: $in"
    if (-not $in) { $verdict += "$h`$ is not a member of $($d.Group)" }
  }
  if ($g) {
    $okGroup = $grp -and (@($g.PrincipalsAllowedToRetrieveManagedPassword) -contains $grp.DistinguishedName)
    $okDirect = $cmp -and (@($g.PrincipalsAllowedToRetrieveManagedPassword) -contains $cmp.DistinguishedName)
    if (-not $okGroup -and -not $okDirect) { $verdict += "the gMSA does not allow group $($d.Group) (nor $h`$ directly) to retrieve its password" }
  }
  "   VERDICT   : $(if ($verdict) { 'PROBLEM: ' + ($verdict -join '; ') } else { 'AD side OK' })"

  if ($Computer) {
    $inv = @{ ComputerName = $(if ($cmp -and $cmp.DNSHostName) { $cmp.DNSHostName } else { $h }); ErrorAction = 'Stop' }
    if ($Credential) { $inv.Credential = $Credential }
    try {
      Invoke-Command @inv -ArgumentList "$name`$" -ScriptBlock { param($acct)
        $dc = ((nltest /dsgetdc: 2>&1) | Out-String)
        "   host DC   : " + ((($dc -split "`r?`n") | Where-Object { $_ -match '^\s*(DC|Flags):' } | ForEach-Object { $_.Trim() }) -join '  ')
        "   last boot : " + (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
        $gp = (gpresult /scope computer /r 2>&1 | Out-String)
        $sec = if ($gp -match '(?s)following security groups\s*-+\s*(.*?)(\r?\n\s*\r?\n|$)') { ($Matches[1] -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -join '; ' } else { '(not read)' }
        "   boot groups (gpresult): $sec"
        $d = 'C:\Windows\Temp\gmsactl'; New-Item -ItemType Directory -Force $d | Out-Null; $out = "$d\diag.out"; Remove-Item $out -ErrorAction SilentlyContinue
        Set-Content "$d\diag.ps1" -Encoding UTF8 -Value (@'
Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class GmsaNetApi { [DllImport("netapi32.dll", CharSet=CharSet.Unicode)] static extern int NetQueryServiceAccount(string s, string a, int l, out IntPtr b); [DllImport("netapi32.dll")] static extern int NetApiBufferFree(IntPtr b); public static string State(string a) { IntPtr b; int rc = NetQueryServiceAccount(null, a, 0, out b); if (rc != 0) return "rc=0x" + rc.ToString("X8"); int s = Marshal.ReadInt32(b); NetApiBufferFree(b); return "state=" + s; } }'
'@ + "`n`$s = [GmsaNetApi]::State('$acct')`n" + @'
$b = 'not read'
try { $dc = (((& nltest /dsgetdc: 2>$null) | Select-String '^\s*DC: ') -replace '^\s*DC: \\\\', '').Trim()
  $f = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://$dc"); $f.Filter = "(sAMAccountName=__ACCT__)"; $hit = $f.FindOne()
  Add-Type -AssemblyName System.DirectoryServices.Protocols
  $c = New-Object DirectoryServices.Protocols.LdapConnection($dc); $c.AuthType = 'Negotiate'; $c.SessionOptions.Sealing = $true; $c.SessionOptions.Signing = $true; $c.Bind()
  $e = $c.SendRequest((New-Object DirectoryServices.Protocols.SearchRequest([string]$hit.Properties['distinguishedname'][0], '(objectClass=*)', 'Base', @('msDS-ManagedPassword')))).Entries[0]
  $b = if ($e.Attributes.Contains('msDS-ManagedPassword')) { "$($e.Attributes['msDS-ManagedPassword'][0].Length) bytes from $dc" } else { "0 bytes from $dc (not allowed)" }; $c.Dispose()
} catch { $b = "error: $($_.Exception.Message)" }
"$s|$b" | Set-Content '__OUT__'
'@.Replace('__ACCT__', $acct).Replace('__OUT__', $out))
        $t = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$d\diag.ps1`""
        Unregister-ScheduledTask -TaskName gmsactl-diag -Confirm:$false -ErrorAction SilentlyContinue
        Register-ScheduledTask -TaskName gmsactl-diag -Action $t -User SYSTEM -RunLevel Highest -Force | Out-Null; Start-ScheduledTask -TaskName gmsactl-diag
        $until = (Get-Date).AddSeconds(60); while (-not (Test-Path $out) -and (Get-Date) -lt $until) { Start-Sleep 2 }
        $s = if (Test-Path $out) { (Get-Content $out -Raw).Trim() } else { 'no answer' }
        Unregister-ScheduledTask -TaskName gmsactl-diag -Confirm:$false -ErrorAction SilentlyContinue; Remove-Item "$d\diag.ps1", $out -ErrorAction SilentlyContinue
        $nq, $pwd = $s -split '\|', 2
        "   NetQueryServiceAccount as SYSTEM: $nq  (3 = cannot install, 4 = can install, 5 = installed)"
        "   password read as SYSTEM: $pwd  (a blob of about 290 bytes = the host can use the gMSA)"
      }
    } catch { "   on-host checks failed: $($_.Exception.Message)" }
  }
  ""
}
