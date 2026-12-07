<#
.SYNOPSIS
  Test-KerberosToMilestone.ps1 -- on a client whose logons to the Milestone Management Server show as NTLM (gmsactl
  ntlm), find out whether this client can get a Kerberos ticket for the Management Server, and if not, why.

.DESCRIPTION
  Read-only; needs no administrator rights. Run it as a user whose logons were NTLM (the gmsactl ntlm report names
  the account and the source), in a normal PowerShell window on that client. It checks, in order:
    1. the name: does the name the client uses for the Management Server resolve, and is it a name (an IP address
       cannot use Kerberos)?
    2. the domain controller: which DC this client uses (nltest /dsgetdc), and whether TCP 88 to it opens
    3. the clock: the offset from that DC (Kerberos refuses more than 5 minutes)
    4. the ticket: klist get HTTP/<name> for this user. Success means this client can use Kerberos to that name;
       the error code otherwise says why (no SPN, no DC reachable, clock, encryption types)
  It writes a short report to the screen and to %TEMP%\Test-KerberosToMilestone-<time>.txt to send back.

.PARAMETER ManagementServer
  The name the client uses to reach the Management Server (as typed in the Smart Client or Management Client login,
  without http:// or a port). Give the alias too if one is used: -ManagementServer ms01.example.org,vms.example.org
.EXAMPLE
  .\Test-KerberosToMilestone.ps1 -ManagementServer ms01.example.org
#>
[CmdletBinding()]
param([Parameter(Mandatory)] [string[]]$ManagementServer)
$ErrorActionPreference = 'Continue'
$lines = New-Object System.Collections.ArrayList
function Say([string]$Level, [string]$Text) { $l = "[{0}] {1}" -f $Level, $Text; [void]$lines.Add($l)
  $c = switch ($Level) { 'OK' { 'Green' } 'FAIL' { 'Red' } 'WARN' { 'Yellow' } default { 'Gray' } }; Write-Host $l -ForegroundColor $c }
function Hint([string]$t) {
  switch -Regex ($t) {
    '0xc000018b|KDC_ERR_S_PRINCIPAL_UNKNOWN|0x7\b' { return 'no account holds this SPN (configuration): the name is an alias, or the SPN is missing; ask the AD team to register HTTP/<name> on the account that opens the tickets (gmsactl ntlm -Troubleshoot names it)' }
    'PRINCIPAL_NOT_UNIQUE' { return 'two accounts hold this SPN (configuration): the DC refuses the ticket' }
    '0xc000005e|0x51f|0x80090311|no logon servers' { return 'no domain controller answered (network): TCP/UDP 88 from this client to its DC, DNS SRV records, or the client''s AD site' }
    '0xc0000133|SKEW' { return 'the clocks differ by more than 5 minutes (time)' }
    '0xc00002fd|ETYPE' { return 'no encryption type in common (configuration): msDS-SupportedEncryptionTypes or the Kerberos policy' }
  }
  return ''
}
Say 'INFO' "client $env:COMPUTERNAME, user $env:USERDOMAIN\$env:USERNAME, $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') local"
$domain = $env:USERDNSDOMAIN
if (-not $domain) { Say 'FAIL' 'this session has no domain (USERDNSDOMAIN empty): signed in with a local account, so every logon is NTLM' }
# 2 + 3: DC, port 88, clock
$dc = ''
if ($domain) {
  $nl = @(& nltest.exe "/dsgetdc:$domain" 2>&1 | ForEach-Object { [string]$_ })
  if (($nl -join "`n") -match 'DC: \\\\(\S+)') { $dc = $Matches[1]; Say 'OK' "domain controller: $dc" } else { Say 'FAIL' "no domain controller found for ${domain}: $(@($nl | Where-Object { $_ -match '\S' } | Select-Object -First 2) -join ' ') (network or DNS)" }
}
if ($dc) {
  $c = New-Object Net.Sockets.TcpClient
  try { $ar = $c.BeginConnect($dc, 88, $null, $null); if ($ar.AsyncWaitHandle.WaitOne(3000) -and $c.Connected) { Say 'OK' "TCP 88 to $dc opens" } else { Say 'FAIL' "TCP 88 to $dc does not open (network: a firewall between this client and its DC)" } }
  catch { Say 'FAIL' "TCP 88 to ${dc}: $($_.Exception.Message)" } finally { $c.Close() }
  $w = (@(& w32tm.exe /stripchart "/computer:$dc" /samples:1 /dataonly 2>&1) -join "`n")
  if ($w -match ',\s*([+-]?\d+(\.\d+)?)s') { $off = [math]::Abs([double]$Matches[1]); Say $(if ($off -gt 300) { 'FAIL' } elseif ($off -gt 60) { 'WARN' } else { 'OK' }) ("clock {0:0.0} s from {1}" -f $off, $dc) } else { Say 'WARN' 'clock offset not measured' }
}
# 1 + 4: each name
foreach ($n in @($ManagementServer | ForEach-Object { ($_ -replace '^[a-z]+://', '' -replace '[:/].*$', '').Trim() } | Where-Object { $_ })) {
  if ($n -match '^\d{1,3}(\.\d{1,3}){3}$') { Say 'FAIL' "$n is an IP address: Windows does not use Kerberos for an address. Use the server's name in the client login"; continue }
  try { $ips = @([Net.Dns]::GetHostAddresses($n) | ForEach-Object { $_.IPAddressToString }); Say 'OK' "$n resolves to $($ips -join ', ')" } catch { Say 'FAIL' "$n does not resolve: $($_.Exception.Message)"; continue }
  $r = (@(& klist.exe get "HTTP/$n" 2>&1 | ForEach-Object { [string]$_ }) -join "`n")
  if ($r -match 'has been retrieved successfully') { $enc = if ($r -match 'KerbTicket Encryption Type:\s*(\S+)') { $Matches[1] } else { '' }
    Say 'OK' "ticket for HTTP/$n retrieved ($enc): this client can use Kerberos to $n. If its logons are still NTLM, the server cannot open the ticket (SPN on the wrong account: gmsactl ntlm -Troubleshoot), or the client connects by another name" }
  else { $code = if ($r -match '(0x[0-9a-fA-F]{8})') { $Matches[1] } else { '' }; $h = Hint $r
    Say 'FAIL' "no ticket for HTTP/${n}: $code $(@($r -split "`n" | Where-Object { $_ -match 'fail|error' } | Select-Object -First 1) -join '')$(if ($h) { " -- $h" })" }
}
$p = Join-Path $env:TEMP ("Test-KerberosToMilestone-{0:yyyyMMdd-HHmmss}.txt" -f (Get-Date))
$lines | Set-Content -LiteralPath $p -Encoding UTF8
Write-Host "report: $p"
