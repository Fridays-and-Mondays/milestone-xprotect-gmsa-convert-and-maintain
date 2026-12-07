<#
  Read-only. Reads Kerberos service-ticket events (4769) from every domain controller and shows
  which VideoOS names clients ask for.
    - A failed request (status 0x7 = no such SPN) shows the exact SPN the client asked for, for
      example VideoOS/<alias>:80. That means the name needs an SPN.
    - A successful request shows the ACCOUNT that holds the SPN (for example svc-milestone),
      not the SPN itself; -Account lists the accounts to show.
  Filtering runs on each DC (XPath), so only matching events cross the network.
  Needs: rights to read the Security log on the DCs (Domain Admin, or delegated). WinRM to the DCs,
  or, if WinRM is refused, Remote Event Log Management (RPC).
#>
param(
  [string]$Domain = $env:USERDNSDOMAIN,            # domain whose DCs are read
  [string]$Server,                                  # any DC, used to list the others (default: located)
  [string[]]$Account = @(),                         # service accounts whose successful tickets to show, e.g. svc-milestone
  [int]$Hours = 24,
  [string[]]$DomainController = @()                 # read only these DCs (default: all, read-only DCs included)
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory -WarningAction SilentlyContinue
# console prompt (Get-Credential's window can open behind the console in Windows PowerShell 5.1)
$u = Read-Host 'Account that can read the DC Security logs (DOMAIN\user)'
$cred = New-Object System.Management.Automation.PSCredential($u, (Read-Host "Password for $u" -AsSecureString))

$ad = @{ Credential = $cred }
if ($Server) { $ad.Server = $Server } elseif ($Domain) { $ad.Server = $Domain }
$dcs = if ($DomainController) { $DomainController } else { @(Get-ADDomainController -Filter * @ad | ForEach-Object { $_.HostName }) }
Write-Host "reading $($dcs.Count) DC(s), last $Hours h: $($dcs -join ', ')"

$ms = [int64]$Hours * 3600000
$acc = @($Account | ForEach-Object { "Data[@Name='ServiceName']='$($_.TrimEnd('$'))' or Data[@Name='ServiceName']='$($_.TrimEnd('$'))`$'" })
$or  = @("Data[@Name='Status']!='0x0'") + $acc
$xpath = "*[System[EventID=4769 and TimeCreated[timediff(@SystemTime) <= $ms]]] and *[EventData[$($or -join ' or ')]]"

$read = {
  param($XPath)
  try { $ev = @(Get-WinEvent -LogName Security -FilterXPath $XPath -ErrorAction Stop) }
  catch { if ($_.Exception.Message -match 'No events were found') { return @() } else { throw } }
  foreach ($e in $ev) {
    $x = [xml]$e.ToXml(); $d = @{}; foreach ($i in $x.Event.EventData.Data) { $d[$i.Name] = $i.'#text' }
    [pscustomobject]@{ Service = $d.ServiceName; Status = $d.Status; Client = $d.TargetUserName; From = ($d.IpAddress -replace '^::ffff:', '') }
  }
}
$rows = foreach ($dc in $dcs) {
  try { $r = @(Invoke-Command -ComputerName $dc -Credential $cred -ScriptBlock $read -ArgumentList $xpath -ErrorAction Stop); $how = 'WinRM' }
  catch {
    $why = $_.Exception.Message
    try {
      $r = @(Get-WinEvent -ComputerName $dc -Credential $cred -LogName Security -FilterXPath $xpath -ErrorAction Stop | ForEach-Object {
          $x = [xml]$_.ToXml(); $d = @{}; foreach ($i in $x.Event.EventData.Data) { $d[$i.Name] = $i.'#text' }
          [pscustomobject]@{ Service = $d.ServiceName; Status = $d.Status; Client = $d.TargetUserName; From = ($d.IpAddress -replace '^::ffff:', '') } })
      $how = 'RPC'
    } catch {
      if ($_.Exception.Message -match 'No events were found') { $r = @(); $how = 'RPC' }
      else { Write-Warning "${dc}: not read (WinRM: $why; RPC: $($_.Exception.Message))"; continue }
    }
  }
  Write-Host "  ${dc}: $($r.Count) matching event(s) ($how)"
  $r | ForEach-Object { $_ | Add-Member -NotePropertyName DC -NotePropertyValue $dc -PassThru }
}
$rows | Group-Object Service, Status | Sort-Object Count -Descending |
  Select-Object Count, @{ n = 'Service'; e = { $_.Group[0].Service } }, @{ n = 'Status'; e = { $_.Group[0].Status } },
    @{ n = 'Clients'; e = { (@($_.Group.From | Sort-Object -Unique) | Select-Object -First 5) -join ',' } },
    @{ n = 'DCs'; e = { (@($_.Group.DC | Sort-Object -Unique)) -join ',' } } | Format-Table -AutoSize -Wrap
Write-Host 'Status: 0x0 issued; 0x7 no such SPN (the Service column is the name the client asked for); 0x1b/0x1f/0x29 see Microsoft KDC error codes.'
