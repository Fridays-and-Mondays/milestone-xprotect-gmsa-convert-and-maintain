<#
  Finds the Kerberos SPNs that client computers ask for and the domain does not have, for example
  VideoOS/<alias>:80 when clients reach a Management Server through a DNS alias.

  Why on the clients: a domain controller does not log a request for an SPN that does not exist (tested:
  a Server 2022 DC with Kerberos Service Ticket Operations audited for success and failure logged
  nothing). The client can log it. With Kerberos error logging on, it writes System event 3,
  KDC_ERR_S_PRINCIPAL_UNKNOWN, naming the SPN it asked for.

  What it changes: on each computer, for -Minutes only, it sets
  HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters\LogLevel = 1. It then puts back the
  previous value, or removes the value if there was none. Takes effect without a reboot (tested).
  While logging is on, Kerberos writes every Kerberos error to the System log, not only these.

  During the window, use Milestone on those computers the way users do: log in to the Smart Client
  and Management Client through the alias.

  Needs: local administrator on the computers, and WinRM to them.
  Example:
    .\Find-MissingKerberosSpn.ps1 -ComputerName ws-01, ws-02, ms01 -Minutes 15
#>
param(
  [Parameter(Mandatory)] [string[]]$ComputerName,
  [int]$Minutes = 15,
  [string]$Match = 'VideoOS/'      # only SPNs containing this; '' = every missing SPN
)
$ErrorActionPreference = 'Stop'
$u = Read-Host 'Account that is local administrator on those computers (DOMAIN\user)'
$cred = New-Object System.Management.Automation.PSCredential($u, (Read-Host "Password for $u" -AsSecureString))
$key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters'

$on = {
  param($Key)
  if (-not (Test-Path $Key)) { New-Item $Key -Force | Out-Null }
  $prev = (Get-ItemProperty $Key -Name LogLevel -ErrorAction SilentlyContinue).LogLevel
  Set-ItemProperty $Key -Name LogLevel -Value 1 -Type DWord
  [pscustomobject]@{ Previous = $prev; Start = (Get-Date) }
}
$off = {
  param($Key, $Previous, $Start, $Match)
  if ($null -eq $Previous) { Remove-ItemProperty $Key -Name LogLevel -ErrorAction SilentlyContinue } else { Set-ItemProperty $Key -Name LogLevel -Value $Previous -Type DWord }
  $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 3; StartTime = $Start } -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -match 'Kerberos' })
  foreach ($e in $ev) {
    $m = $e.Message
    if ($m -notmatch 'KDC_ERR_S_PRINCIPAL_UNKNOWN') { continue }
    $spn = if ($m -match 'Server Name:\s*(\S+)') { $Matches[1] } else { '?' }
    if ($Match -and $spn -notlike "*$Match*") { continue }
    [pscustomobject]@{ Spn = $spn; Time = $e.TimeCreated }
  }
}

$started = @{}
foreach ($c in $ComputerName) {
  try { $started[$c] = Invoke-Command -ComputerName $c -Credential $cred -ScriptBlock $on -ArgumentList $key; Write-Host "${c}: Kerberos error logging on" }
  catch { Write-Warning "${c}: not started: $($_.Exception.Message)" }
}
if (-not $started.Count) { throw 'no computer could be started' }
Write-Host "Logging is on for $Minutes minute(s). Use Milestone on those computers now (Smart Client / Management Client through the alias)."
Write-Host 'Ctrl+C ends the wait early; logging is still turned off and the results read.'
try { Start-Sleep -Seconds ($Minutes * 60) }
finally {
  $rows = foreach ($c in $started.Keys) {
    try {
      $s = $started[$c]
      $r = @(Invoke-Command -ComputerName $c -Credential $cred -ScriptBlock $off -ArgumentList $key, $s.Previous, $s.Start, $Match)
      Write-Host "${c}: logging restored; $($r.Count) missing-SPN request(s)"
      $r | ForEach-Object { [pscustomobject]@{ Computer = $c; Spn = $_.Spn; Time = $_.Time } }
    } catch { Write-Warning "${c}: NOT restored or not read: $($_.Exception.Message). Check $key\LogLevel on it." }
  }
  if ($rows) {
    $rows | Group-Object Spn | Sort-Object Count -Descending |
      Select-Object Count, @{ n = 'Missing SPN'; e = { $_.Name } }, @{ n = 'Computers'; e = { (@($_.Group.Computer | Sort-Object -Unique)) -join ',' } } | Format-Table -AutoSize -Wrap
    Write-Host 'Each name above was asked for and does not exist. Register it on the account that runs that service, short and full name: setspn -S <spn> <DOMAIN\account>'
  } else { Write-Host 'No missing SPN requests matched. Repeated requests for the same missing name can be answered from the client''s cache without a new error; test with a computer that has not tried that name recently.' }
}
