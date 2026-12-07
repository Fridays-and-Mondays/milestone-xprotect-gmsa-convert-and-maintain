<#
.SYNOPSIS
  Read-only WinRM readiness sweep of many Windows hosts, over DCOM (works where WinRM does not).

.DESCRIPTION
  For each host (a list, an OU, or every enabled Windows Server computer in the domain):
    - DNS name, and TCP 135 (RPC) and TCP 5985 (WinRM HTTP): Open, Refused (the host answered and
      nothing listens) or NoAnswer (dropped by a firewall, or the host is off);
    - Test-WSMan when 5985 is open;
    - over DCOM/CIM: OS, WinRM service state and start mode (Automatic, delayed or not), the WinRM
      policy values (AllowAutoConfig = the listener policy, IPv4Filter), the network profile(s),
      the inbound firewall rules that open TCP 5985 in the ACTIVE store (local and Group Policy),
      and whether the firewall policy lets local rules apply;
    - when the WinRM start mode is not Automatic: the last System event 7040 for WinRM (who changed
      the start type, from what to what, and when). No event means it was never changed through the
      Service Control Manager while the log retained it (an image default, or a log that rolled over).
  Writes one CSV row per host with a Verdict and a Fix, and prints a summary.

  -Fix (asks per host; -WhatIf shows the changes only): for hosts whose verdict is a stopped or
  non-automatic WinRM service, sets WinRM to Automatic (Delayed Start, the Windows Server default)
  and starts it; when no enabled firewall rule opens 5985 and local rules are allowed, enables the
  built-in rule WINRM-HTTP-In-TCP (Domain/Private). Then probes 5985 again. Everything over DCOM.
  A GPO is the durable fix (see NOTES); -Fix only brings hosts back now.

.EXAMPLE
  .\tools\Test-WinRmFleet.ps1 -ComputerName HOST-A, HOST-B
  .\tools\Test-WinRmFleet.ps1 -SearchBase 'OU=Servers,DC=example,DC=org'
  .\tools\Test-WinRmFleet.ps1                                   # every enabled Windows Server computer
  .\tools\Test-WinRmFleet.ps1 -ComputerName HOST-A -Fix -WhatIf
  .\tools\Test-WinRmFleet.ps1 -ComputerName HOST-A -Fix

.NOTES
  Needs local administrator rights on each host for the DCOM part (TCP 135 + dynamic RPC ports).
  ActiveDirectory module only for -SearchBase or the default host list.
  Durable fix, in a GPO linked to the server OUs (Computer Configuration > Policies):
    Windows Settings > Security Settings > System Services > Windows Remote Management (WS-Management) = Automatic
    Administrative Templates > Windows Components > Windows Remote Management (WinRM) > WinRM Service >
      Allow remote server management through WinRM = Enabled (IPv4 filter: the management subnets)
    Windows Settings > Security Settings > Windows Defender Firewall > Inbound Rules >
      predefined "Windows Remote Management", Domain profile, remote addresses = the management subnets
  The CSV shows real host names: it is deployment-sensitive.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [string[]]$ComputerName = @(),
  [string]$SearchBase = '',
  [string]$Server = '',                   # AD server for the host list
  [pscredential]$Credential,              # for DCOM/CIM and WSMan; default: the logged-on account
  [string]$OutCsv = '',
  [int]$TimeoutMs = 2000,
  [switch]$Fix
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
# -WhatIf would also reach the CIM cmdlets that only READ (Invoke-CimMethod on StdRegProv, Export-Csv)
# and stop them. Keep it for the changes only.
$script:WhatIfChanges = [bool]$WhatIfPreference; $WhatIfPreference = $false
if (-not $OutCsv) { $OutCsv = Join-Path (Get-Location) ("winrm-fleet-{0:yyyyMMdd-HHmmss}.csv" -f (Get-Date)) }

if (-not $ComputerName) {
  Import-Module ActiveDirectory
  $a = @{ Filter = "Enabled -eq 'True' -and OperatingSystem -like 'Windows Server*'"; Properties = 'DNSHostName', 'OperatingSystem' }
  if ($SearchBase) { $a.SearchBase = $SearchBase; $a.Filter = "Enabled -eq 'True' -and OperatingSystem -like 'Windows*'" }
  if ($Server) { $a.Server = $Server }
  $ComputerName = @(Get-ADComputer @a | ForEach-Object { if ($_.DNSHostName) { $_.DNSHostName } else { $_.Name } } | Sort-Object)
  Write-Host "$($ComputerName.Count) host(s) from AD$(if ($SearchBase) { " under $SearchBase" })"
}

function Test-Port { param([string]$HostName, [int]$Port)
  $c = New-Object Net.Sockets.TcpClient
  try { $ar = $c.BeginConnect($HostName, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return 'NoAnswer' }
        $c.EndConnect($ar); return 'Open' }
  catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
          if ($e -is [Net.Sockets.SocketException] -and $e.SocketErrorCode -eq 'ConnectionRefused') { return 'Refused' }; return 'NoAnswer' }
  finally { $c.Close() }
}
function New-DcomSession { param([string]$HostName)
  $a = @{ ComputerName = $HostName; SessionOption = (New-CimSessionOption -Protocol Dcom); OperationTimeoutSec = 30; ErrorAction = 'Stop' }
  if ($Credential) { $a.Credential = $Credential }
  New-CimSession @a
}
function Get-RegDword { param($S, [string]$Key, [string]$Name)
  $r = Invoke-CimMethod -CimSession $S -ClassName StdRegProv -MethodName GetDWORDValue -Arguments @{ hDefKey = [uint32]2147483650; sSubKeyName = $Key; sValueName = $Name }
  if ($r.ReturnValue -eq 0) { [int]$r.uValue } else { $null } }
function Get-RegString { param($S, [string]$Key, [string]$Name)
  $r = Invoke-CimMethod -CimSession $S -ClassName StdRegProv -MethodName GetStringValue -Arguments @{ hDefKey = [uint32]2147483650; sSubKeyName = $Key; sValueName = $Name }
  if ($r.ReturnValue -eq 0) { [string]$r.sValue } else { '' } }

function Get-HostFacts { param([string]$HostName)
  $f = [ordered]@{ Host = $HostName; Ip = ''; Tcp135 = ''; Tcp5985 = ''; WsMan = ''; Os = ''; WinRmState = ''; WinRmStartMode = ''
                   AllowAutoConfig = ''; IPv4Filter = ''; NetworkProfile = ''; Fw5985Rules = ''; FwAllowLocalRules = ''
                   StartTypeChange = ''; Dcom = ''; Verdict = ''; Fix = ''; FixResult = ''; CheckedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') }
  try { $f.Ip = (@([Net.Dns]::GetHostAddresses($HostName) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.IPAddressToString }) -join ' ') } catch {}
  if (-not $f.Ip) { $f.Verdict = 'name does not resolve'; $f.Fix = 'check DNS for the host'; return $f }
  $f.Tcp135 = Test-Port $HostName 135; $f.Tcp5985 = Test-Port $HostName 5985
  if ($f.Tcp5985 -eq 'Open') {
    try { $w = @{ ComputerName = $HostName; ErrorAction = 'Stop' }; if ($Credential) { $w.Credential = $Credential; $w.Authentication = 'Default' }
          [void](Test-WSMan @w); $f.WsMan = 'OK' } catch { $m = $_.Exception.Message; if ($m -match '<f:Message>(.*?)</f:Message>') { $m = $Matches[1] }; $f.WsMan = ($m -split "`n")[0].Trim() } }
  $s = $null
  if ($f.Tcp135 -eq 'Open') {
    try {
      $s = New-DcomSession $HostName
      $f.Dcom = 'OK'
      $os = Get-CimInstance -CimSession $s -ClassName Win32_OperatingSystem; $f.Os = [string]$os.Caption
      $svc = Get-CimInstance -CimSession $s -ClassName Win32_Service -Filter "Name='WinRM'"
      if ($svc) {
        $f.WinRmState = [string]$svc.State
        $delayed = Get-RegDword $s 'SYSTEM\CurrentControlSet\Services\WinRM' 'DelayedAutostart'
        $f.WinRmStartMode = if ($svc.StartMode -eq 'Auto' -and $delayed -eq 1) { 'Auto (delayed)' } else { [string]$svc.StartMode }
      } else { $f.WinRmState = 'not installed' }
      $pk = 'SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'
      $ac = Get-RegDword $s $pk 'AllowAutoConfig'; $f.AllowAutoConfig = if ($null -eq $ac) { 'not set' } else { [string]$ac }
      $f.IPv4Filter = Get-RegString $s $pk 'IPv4Filter'
      try { $f.NetworkProfile = (@(Get-NetConnectionProfile -CimSession $s | ForEach-Object { "$($_.InterfaceAlias)=$($_.NetworkCategory)" }) -join '; ') } catch { $f.NetworkProfile = "not read: $($_.Exception.Message)" }
      try {
        $pf = @(Get-NetFirewallPortFilter -CimSession $s -PolicyStore ActiveStore | Where-Object { $_.Protocol -eq 'TCP' -and @($_.LocalPort) -contains '5985' })
        $rules = @($pf | Get-NetFirewallRule | Where-Object { $_.Direction -eq 'Inbound' })
        $f.Fw5985Rules = (@($rules | ForEach-Object {
            $addr = @($_ | Get-NetFirewallAddressFilter).RemoteAddress -join ','
            "$($_.DisplayName) [$(if ($_.Enabled -eq 'True') { 'on' } else { 'off' }), $($_.Action), $($_.Profile), from $addr, $($_.PolicyStoreSourceType)]" }) -join '; ')
        if (-not $f.Fw5985Rules) { $f.Fw5985Rules = 'none' }
        $prof = @(Get-NetFirewallProfile -CimSession $s -PolicyStore ActiveStore)
        $f.FwAllowLocalRules = (@($prof | ForEach-Object { "$($_.Name)=$($_.AllowLocalFirewallRules)" }) -join ' ')
        $script:enabledRule = [bool]@($rules | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Allow' })
      } catch { $f.Fw5985Rules = "not read: $($_.Exception.Message)"; $script:enabledRule = $null }
      if ($f.WinRmStartMode -notlike 'Auto*') {
        try {
          $ev = @(Get-CimInstance -CimSession $s -ClassName Win32_NTLogEvent -Filter "Logfile='System' AND EventCode=7040" -OperationTimeoutSec 120 |
                  Where-Object { @($_.InsertionStrings)[-1] -eq 'WinRM' -or "$($_.Message)" -match 'Windows Remote Management' } |
                  Sort-Object TimeGenerated -Descending | Select-Object -First 1)
          $f.StartTypeChange = if ($ev) { $i = @($ev[0].InsertionStrings); "$($ev[0].TimeGenerated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm')) UTC: $($i[1]) -> $($i[2]) by $(if ($ev[0].User) { $ev[0].User } else { 'SYSTEM' })" }
                               else { 'no event 7040 for WinRM in the System log' }
        } catch { $f.StartTypeChange = "not read: $($_.Exception.Message)" }
      }
    } catch { $f.Dcom = ($_.Exception.Message -split "`n")[0].Trim() }
    finally { if ($s) { Remove-CimSession $s } }
  } else { $f.Dcom = "TCP 135 $($f.Tcp135)" }

  # verdict: the first cause that explains what was seen
  $svcBad = $f.WinRmState -and ($f.WinRmState -ne 'Running' -or $f.WinRmStartMode -notlike 'Auto*')
  if ($f.Tcp5985 -eq 'Open' -and $f.WsMan -eq 'OK') {
    $f.Verdict = if ($svcBad) { "OK now, but WinRM start mode is $($f.WinRmStartMode): it will not come back after a restart" } else { 'OK' }
    if ($svcBad) { $f.Fix = 'set WinRM to Automatic (GPO System Services, or -Fix)' }
  } elseif ($f.Tcp5985 -eq 'Open') { $f.Verdict = "5985 open, WSMan refused: $($f.WsMan)"; $f.Fix = 'run gmsactl winrm for this host (sign-in/rights diagnosis)' }
  elseif ($f.Tcp135 -ne 'Open' -and $f.Tcp5985 -eq 'NoAnswer') { $f.Verdict = 'no answer on 135 or 5985: host off, or a network/host firewall drops both'; $f.Fix = 'check the host is up; check the network path and the host firewall from its console' }
  elseif ($f.Dcom -ne 'OK') { $f.Verdict = "5985 $($f.Tcp5985); DCOM not usable ($($f.Dcom))"; $f.Fix = 'needs local admin over DCOM to read more; check on the host: Get-Service WinRM' }
  elseif ($f.WinRmState -eq 'not installed') { $f.Verdict = 'WinRM service missing'; $f.Fix = 'repair the OS' }
  elseif ($f.WinRmState -ne 'Running') { $f.Verdict = "WinRM service $($f.WinRmState), start mode $($f.WinRmStartMode): nothing listens on 5985"; $f.Fix = 'set WinRM to Automatic and start it (GPO System Services; -Fix now)' }
  elseif ($f.Tcp5985 -eq 'Refused') { $f.Verdict = "WinRM running but no HTTP listener (AllowAutoConfig $($f.AllowAutoConfig))"; $f.Fix = "enable 'Allow remote server management through WinRM' by GPO, or on the host: winrm quickconfig -q" }
  elseif ($script:enabledRule -eq $false) { $f.Verdict = 'WinRM running; no enabled firewall rule allows TCP 5985'; $f.Fix = "enable the 'Windows Remote Management' inbound rule (GPO, or -Fix)" }
  elseif ($f.Fw5985Rules -match 'LocalSubnet' -and $f.NetworkProfile -match 'Public') { $f.Verdict = 'network profile is Public and the WinRM rule there only allows the local subnet'; $f.Fix = 'find why the NIC is Public (NLA did not detect the domain: DNS/DC reachability at boot), then restart the NlaSvc service' }
  elseif ($f.IPv4Filter -and $f.IPv4Filter -ne '*') { $f.Verdict = "WinRM IPv4Filter is '$($f.IPv4Filter)': this console may be outside it"; $f.Fix = 'include the management subnets in the WinRM IPv4 filter policy' }
  else { $f.Verdict = 'WinRM running with a listener and a rule, but 5985 does not answer: a firewall between console and host, or a third-party host firewall'; $f.Fix = 'check the network path; check any non-Windows firewall agent on the host' }
  return $f
}

function Confirm-Change { param([string]$Target, [string]$Action)
  if ($script:WhatIfChanges) { Write-Host "What if: $Action on $Target"; return $false }
  return $PSCmdlet.ShouldProcess($Target, $Action)
}
function Invoke-HostFix { param([System.Collections.Specialized.OrderedDictionary]$F)
  $h = $F['Host']; $done = @()
  $s = New-DcomSession $h
  try {
    if ($F['WinRmState'] -and $F['WinRmState'] -ne 'not installed' -and ($F['WinRmState'] -ne 'Running' -or $F['WinRmStartMode'] -notlike 'Auto*')) {
      if (Confirm-Change $h 'set WinRM to Automatic (Delayed Start) and start it') {
        $svc = Get-CimInstance -CimSession $s -ClassName Win32_Service -Filter "Name='WinRM'"
        $r = Invoke-CimMethod -InputObject $svc -MethodName ChangeStartMode -Arguments @{ StartMode = 'Automatic' }
        if ($r.ReturnValue -ne 0) { throw "ChangeStartMode returned $($r.ReturnValue)" }
        [void](Invoke-CimMethod -CimSession $s -ClassName StdRegProv -MethodName SetDWORDValue -Arguments @{ hDefKey = [uint32]2147483650; sSubKeyName = 'SYSTEM\CurrentControlSet\Services\WinRM'; sValueName = 'DelayedAutostart'; uValue = [uint32]1 })
        if ($svc.State -ne 'Running') { $r = Invoke-CimMethod -InputObject $svc -MethodName StartService; if ($r.ReturnValue -notin 0, 10) { throw "StartService returned $($r.ReturnValue)" } }
        $done += 'WinRM Automatic (delayed) + started'
      }
    }
    if ($F['Fw5985Rules'] -eq 'none' -or ($F['Fw5985Rules'] -notmatch '\[on, Allow' -and $F['Fw5985Rules'] -notmatch '^not read')) {
      if ($F['FwAllowLocalRules'] -match '=False') { $done += 'firewall: local rules are not applied by policy here -- enable the WinRM rule in the GPO' }
      elseif (Confirm-Change $h 'enable inbound firewall rule WINRM-HTTP-In-TCP (Domain/Private)') {
        Enable-NetFirewallRule -CimSession $s -Name 'WINRM-HTTP-In-TCP'; $done += 'firewall rule WINRM-HTTP-In-TCP enabled' }
    }
  } finally { Remove-CimSession $s }
  if (-not $done) { return 'no change made' }
  Start-Sleep -Seconds 5
  $done += "TCP 5985 now $(Test-Port $h 5985)"
  return ($done -join '; ')
}

$rows = @(); $n = 0
foreach ($h in $ComputerName) {
  $n++; Write-Progress -Activity 'WinRM readiness' -Status $h -PercentComplete (100 * $n / [math]::Max(1, $ComputerName.Count))
  try { $f = Get-HostFacts $h } catch { $f = [ordered]@{ Host = $h; Verdict = "check failed: $($_.Exception.Message)" } }
  if ($Fix -and $f['Verdict'] -ne 'OK' -and $f['Dcom'] -eq 'OK') {
    try { $f['FixResult'] = Invoke-HostFix $f } catch { $f['FixResult'] = "FAILED: $($_.Exception.Message)" }
  }
  $o = [pscustomobject]$f; $rows += $o
  $c = if ($o.Verdict -eq 'OK') { 'Green' } elseif ($o.Verdict -like 'OK now*') { 'Yellow' } else { 'Red' }
  Write-Host ("{0,-28} {1}" -f $h, $o.Verdict) -ForegroundColor $c
  if ($o.PSObject.Properties.Name -contains 'StartTypeChange' -and $o.StartTypeChange) { Write-Host ("{0,-28}   start type: {1}" -f '', $o.StartTypeChange) }
  if ($o.PSObject.Properties.Name -contains 'FixResult' -and $o.FixResult) { Write-Host ("{0,-28}   fix: {1}" -f '', $o.FixResult) -ForegroundColor Cyan }
}
Write-Progress -Activity 'WinRM readiness' -Completed
$rows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $OutCsv
Write-Host ''
$rows | Group-Object Verdict | Sort-Object Count -Descending | ForEach-Object { Write-Host ("{0,5}  {1}" -f $_.Count, $_.Name) }
Write-Host "CSV: $OutCsv"
