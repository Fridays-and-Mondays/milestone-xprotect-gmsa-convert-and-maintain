<#
  WinRmDiag.ps1 -- why WinRM to a host fails for the server admin account, and what to change.

  Read only. For each host it collects facts in stages, using channels other than WinRM where WinRM
  is refused, and compares the failing host with one that works (a "baseline"):
    1 name      DNS resolves the host name to an address
    2 ports     TCP 5985 (HTTP) / 5986 (HTTPS) accept a connection
    3 listener  Test-WSMan without authentication: a WinRM listener answers
    4 sign-in   Test-WSMan with authentication: the account is accepted by the listener
    5 session   Invoke-Command: the PowerShell endpoint lets the account in
    6 admin     DCOM/CIM and the admin$ share: is the account a local administrator by another path?
                when DCOM works it also reads the local Administrators and Remote Management Users
                members, the WinRM service, the root and endpoint security descriptors and the WinRM
                policy values
    7 account   AD: enabled, locked out, "log on to" workstation list, groups (tokenGroups)
    8 kerberos  AD: HTTP/WSMAN SPNs for the host registered on another account
    9 policy    the GPOs linked to the host's OU chain; from their reports: "Deny access to this
                computer from the network", "Access this computer from the network", Restricted
                Groups and Group Policy Preferences for Administrators, WinRM service policy
  Rules (Get-GmsaWinRmDiagnosis) turn the facts into findings, the most likely cause and the fix.

  The probes arrive in -Probe so the rules are unit-tested; the live probes are UNVERIFIED against a
  real domain. No credential is written anywhere.
#>
Set-StrictMode -Version Latest

# Named functions, not local variables: the probe scriptblocks run later, from another scope, where a
# local variable of Get-GmsaWinRmProbeLive no longer exists (the error would be "The variable ... has
# not been set").
# The SIDs in this sign-in's token as whoami lists them, "Group used for deny only" included. -Text: tests.
function Get-GmsaTokenSids { param([string[]]$Text = $null)
  try { $lines = if ($null -ne $Text) { $Text } else { @(& whoami.exe /groups /fo csv 2>$null) }
        return @($lines | ConvertFrom-Csv | ForEach-Object { [string]$_.SID } | Where-Object { $_ -match '^S-1-' }) }
  catch { return @() }
}
function Get-GmsaDiagCimArgs { param([string]$Computer)
  $a = @{ ComputerName = $Computer; ErrorAction = 'Stop' }
  if ((Get-Variable -Name LiveHostCred -Scope Script -ErrorAction SilentlyContinue) -and $script:LiveHostCred) { $a.Credential = $script:LiveHostCred }
  return $a
}
function Get-GmsaDiagAdArgs {
  $a = @{ ErrorAction = 'Stop' }
  if ((Get-Variable -Name LiveAdServer -Scope Script -ErrorAction SilentlyContinue) -and $script:LiveAdServer) { $a.Server = $script:LiveAdServer }
  if ((Get-Variable -Name LiveAdCred -Scope Script -ErrorAction SilentlyContinue) -and $script:LiveAdCred) { $a.Credential = $script:LiveAdCred }
  return $a
}

function Get-GmsaWinRmProbeLive {
  @{
    Resolve   = { param($h) try { @([Net.Dns]::GetHostAddresses($h) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.IPAddressToString }) } catch { @() } }
    Tcp       = { param($h, $p) Test-GmsaTcpPort $h $p 3000 }
    WsmanAnon = { param($h) try { $r = Test-WSMan -ComputerName $h -ErrorAction Stop; [pscustomobject]@{ Ok = $true; Detail = "stack $($r.ProductVersion)" } } catch { [pscustomobject]@{ Ok = $false; Detail = $_.Exception.Message } } }
    WsmanAuth = { param($h) try { $a = Get-GmsaDiagCimArgs $h; [void](Test-WSMan @a -Authentication Default); [pscustomobject]@{ Ok = $true; Detail = '' } } catch { [pscustomobject]@{ Ok = $false; Detail = $_.Exception.Message } } }
    # every account of this run on the host, not only the server admin account
    AccountTests = { param($h) if (Get-Command Get-GmsaHostAccountTests -ErrorAction SilentlyContinue) { @(Get-GmsaHostAccountTests $h) } else { @() } }
    Invoke    = { param($h) try { $a = Get-GmsaDiagCimArgs $h; $n = Invoke-Command @a -ScriptBlock { "$env:COMPUTERNAME as $([Security.Principal.WindowsIdentity]::GetCurrent().Name)" }; [pscustomobject]@{ Ok = $true; Detail = [string]$n } } catch { [pscustomobject]@{ Ok = $false; Detail = $_.Exception.Message } } }
    Dcom      = { param($h)
                  $s = $null
                  try {
                    $a = Get-GmsaDiagCimArgs $h; $a.SessionOption = (New-CimSessionOption -Protocol Dcom); $s = New-CimSession @a
                    $members = { param($sid)
                      $g = Get-CimInstance -CimSession $s -ClassName Win32_Group -Filter "LocalAccount=TRUE AND SID='$sid'" -ErrorAction Stop | Select-Object -First 1
                      if (-not $g) { return @() }
                      @(Get-CimAssociatedInstance -CimSession $s -InputObject $g -Association Win32_GroupUser -ErrorAction Stop | ForEach-Object { "$($_.Domain)\$($_.Name)" }) }
                    $reg = { param($key, $name) $r = Invoke-CimMethod -CimSession $s -ClassName StdRegProv -MethodName GetStringValue -Arguments @{ hDefKey = [uint32]2147483650; sSubKeyName = $key; sValueName = $name } -ErrorAction Stop; [string]$r.sValue }
                    $regNames = { param($key) $r = Invoke-CimMethod -CimSession $s -ClassName StdRegProv -MethodName EnumValues -Arguments @{ hDefKey = [uint32]2147483650; sSubKeyName = $key } -ErrorAction Stop; @($r.sNames) }
                    $svc = Get-CimInstance -CimSession $s -ClassName Win32_Service -Filter "Name='WinRM'" -ErrorAction Stop
                    $plugin = & $reg 'SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Plugin\microsoft.powershell' 'ConfigXML'
                    $psddl = if ($plugin -match 'Sddl="([^"]+)"') { $Matches[1] } else { '' }
                    [pscustomobject]@{ Ok = $true; Detail = ''; Administrators = @(& $members 'S-1-5-32-544'); RemoteManagementUsers = @(& $members 'S-1-5-32-580')
                                       WinRmService = $(if ($svc) { "$($svc.State), $($svc.StartMode)" } else { 'not found' })
                                       RootSddl = (& $reg 'SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service' 'rootSDDL'); EndpointSddl = $psddl
                                       WinRmPolicy = @(& $regNames 'SOFTWARE\Policies\Microsoft\Windows\WinRM\Service') }
                  } catch { [pscustomobject]@{ Ok = $false; Detail = $_.Exception.Message; Administrators = @(); RemoteManagementUsers = @(); WinRmService = ''; RootSddl = ''; EndpointSddl = ''; WinRmPolicy = @() } }
                  finally { if ($s) { Remove-CimSession $s } } }
    AdminShare = { param($h) $root = "\\$h\admin$"
                   try { $hc = (Get-GmsaDiagCimArgs 'x')['Credential']; if ($hc) { $d = New-PSDrive -Name ('GMSADIAG' + [guid]::NewGuid().ToString('N').Substring(0, 6)) -PSProvider FileSystem -Root $root -Credential $hc -ErrorAction Stop; Remove-PSDrive $d -ErrorAction SilentlyContinue; [pscustomobject]@{ Ok = $true; Detail = '' } }
                         elseif (Test-Path $root -ErrorAction Stop) { [pscustomobject]@{ Ok = $true; Detail = '' } } else { [pscustomobject]@{ Ok = $false; Detail = 'not accessible' } } }
                   catch { [pscustomobject]@{ Ok = $false; Detail = $_.Exception.Message } } }
    Computer  = { param($short) try { $a = Get-GmsaDiagAdArgs; $c = Get-ADComputer -Identity $short -Properties OperatingSystem, Enabled @a
                                      [pscustomobject]@{ Found = $true; DN = [string]$c.DistinguishedName; OU = ([string]$c.DistinguishedName -split ',', 2)[1]; OS = [string]$c.OperatingSystem; Enabled = [bool]$c.Enabled } }
                                catch { [pscustomobject]@{ Found = $false; DN = ''; OU = ''; OS = ''; Enabled = $false } } }
    Spns      = { param($short, $fqdn) try { $a = Get-GmsaDiagAdArgs
                    $f = "(|(servicePrincipalName=HTTP/$short)(servicePrincipalName=HTTP/$fqdn)(servicePrincipalName=WSMAN/$short)(servicePrincipalName=WSMAN/$fqdn)(servicePrincipalName=HTTP/${short}:5985)(servicePrincipalName=HTTP/${fqdn}:5985))"
                    @(Get-ADObject -LDAPFilter $f -Properties sAMAccountName, objectClass, servicePrincipalName @a | ForEach-Object { [pscustomobject]@{ Owner = [string]$_.sAMAccountName; Class = [string]@($_.objectClass)[-1] } }) } catch { @() } }
    Account   = { param($name) try { $a = Get-GmsaDiagAdArgs
                    if (-not $name) { $name = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
                    $sam = ($name -split '\\')[-1] -replace '@.*$', ''
                    $u = Get-ADUser -Identity $sam -Properties Enabled, LockedOut, userWorkstations @a
                    # tokenGroups is computed and returned only by a base search, which reading by DN performs
                    $tg = Get-ADObject -Identity $u.DistinguishedName -Properties tokenGroups @a
                    $u | Add-Member -NotePropertyName tokenGroups -NotePropertyValue @($tg.tokenGroups) -Force
                    $groups = @(foreach ($g in @($u.tokenGroups)) { try { [string]$g.Translate([Security.Principal.NTAccount]).Value } catch { [string]$g.Value } })   # $g, not $_: in catch, $_ is the error
                    # this sign-in's own token (only when the account is the logged-on user): groups joined after the sign-in are
                    # in AD but not in the token, and so not in any Kerberos ticket it sends (an account that is admin through
                    # such groups still gets "Access is denied")
                    $stale = @()
                    try { $me = [Security.Principal.WindowsIdentity]::GetCurrent()
                          if ((($me.Name -split '\\')[-1]) -ieq $sam) {
                            # every SID in the token, deny-only ones included (on a console that is not elevated,
                            # Domain Admins and the other admin groups are "used for deny only" and
                            # WindowsIdentity.Groups leaves them out -- they would be reported as missing from the sign-in)
                            $have = @(Get-GmsaTokenSids)
                            if (-not $have) { $have = @($me.Groups | ForEach-Object { $_.Value }) }
                            # only domain groups: BUILTIN\Administrators in tokenGroups is the domain controllers' own group
                            $stale = @(foreach ($g in @($u.tokenGroups)) { if ($g.Value -match '^S-1-5-21-' -and $have -notcontains $g.Value) { try { [string]$g.Translate([Security.Principal.NTAccount]).Value } catch { [string]$g.Value } } }) } }
                    catch { Write-GmsaTrace "winrm: this sign-in's token not read: $($_.Exception.Message)" }
                    [pscustomobject]@{ Found = $true; Name = $name; Enabled = [bool]$u.Enabled; LockedOut = [bool]$u.LockedOut; Workstations = [string]$u.userWorkstations; Groups = $groups; StaleGroups = $stale } }
                  catch { [pscustomobject]@{ Found = $false; Name = $name; Enabled = $true; LockedOut = $false; Workstations = ''; Groups = @(); Error = $_.Exception.Message } } }
    # Returns Read (whether the links could be read) and Links: an empty list returned bare would arrive
    # as $null and look like "not read".
    Gpos      = { param($ou) if (-not $ou -or -not (Get-Module -ListAvailable GroupPolicy)) { return [pscustomobject]@{ Read = $false; Links = @() } }
                  try { Import-Module GroupPolicy -ErrorAction Stop; $g = @{ Target = $ou; ErrorAction = 'Stop' }; $ad = Get-GmsaDiagAdArgs; if ($ad.ContainsKey('Server')) { $g.Server = $ad.Server }
                        [pscustomobject]@{ Read = $true; Links = @((Get-GPInheritance @g).InheritedGpoLinks | Where-Object { $_.Enabled } | ForEach-Object { [pscustomobject]@{ Name = [string]$_.DisplayName; Id = [string]$_.GpoId; Enforced = [bool]$_.Enforced; Order = [int]$_.Order } }) } }
                  catch { Write-GmsaTrace "winrm: GPO inheritance for ${ou}: $($_.Exception.Message)"; [pscustomobject]@{ Read = $false; Links = @() } } }
    GpoReport = { param($id) try { $g = @{ Guid = $id; ReportType = 'Xml'; ErrorAction = 'Stop' }; $ad = Get-GmsaDiagAdArgs; if ($ad.ContainsKey('Server')) { $g.Server = $ad.Server }; [string](Get-GPOReport @g) }
                  catch { Write-GmsaTrace "winrm: GPO report ${id}: $($_.Exception.Message)"; '' } }
  }
}

# The settings in a GPO report (XML) that decide a WinRM sign-in. Names as the report gives them
# (DOMAIN\name, or *S-1-... for an unresolved SID).
function Get-GmsaGpoWinRmSettings {
  param([string]$Xml)
  $out = [pscustomobject]@{ DenyNetwork = $null; AllowNetwork = $null; RestrictedAdmins = $null; GppAdmins = @(); WinRmPolicy = @() }
  if (-not $Xml) { return $out }
  try { $x = [xml]$Xml } catch { return $out }
  foreach ($r in @($x.SelectNodes("//*[local-name()='UserRightsAssignment']"))) {
    $n = [string]($r.SelectSingleNode("*[local-name()='Name']").InnerText)
    $m = @($r.SelectNodes("*[local-name()='Member']/*[local-name()='Name']") | ForEach-Object { [string]$_.InnerText })
    if ($n -eq 'SeDenyNetworkLogonRight') { $out.DenyNetwork = $m }
    elseif ($n -eq 'SeNetworkLogonRight') { $out.AllowNetwork = $m }
  }
  foreach ($g in @($x.SelectNodes("//*[local-name()='RestrictedGroups']"))) {
    $gn = [string]($g.SelectSingleNode("*[local-name()='GroupName']/*[local-name()='Name']").InnerText)
    if ($gn -match '(^|\\)Administrators$' -or $gn -match 'S-1-5-32-544') {
      $out.RestrictedAdmins = @($g.SelectNodes("*[local-name()='Member']/*[local-name()='Name']") | ForEach-Object { [string]$_.InnerText }) }
  }
  foreach ($g in @($x.SelectNodes("//*[local-name()='Group']"))) {
    $p = $g.SelectSingleNode("*[local-name()='Properties']"); if (-not $p) { continue }
    $gn = [string]$p.GetAttribute('groupName'); $sid = [string]$p.GetAttribute('groupSid')
    if ($gn -notmatch 'Administrators' -and $sid -ne 'S-1-5-32-544') { continue }
    $out.GppAdmins += [pscustomobject]@{ Action = [string]$p.GetAttribute('action'); DeleteAllUsers = ([string]$p.GetAttribute('deleteAllUsers') -eq '1')
      Add = @($p.SelectNodes(".//*[local-name()='Member']") | Where-Object { $_.GetAttribute('action') -eq 'ADD' } | ForEach-Object { [string]$_.GetAttribute('name') })
      Remove = @($p.SelectNodes(".//*[local-name()='Member']") | Where-Object { $_.GetAttribute('action') -eq 'REMOVE' } | ForEach-Object { [string]$_.GetAttribute('name') }) }
  }
  foreach ($k in @($x.SelectNodes("//*[local-name()='RegistrySetting' or local-name()='Policy']"))) {
    $t = $k.OuterXml; if ($t -match 'WinRM' -and $t -match 'Service') { $out.WinRmPolicy += (($k.SelectSingleNode("*[local-name()='Name' or local-name()='KeyPath']")).InnerText) }
  }
  return $out
}

function Get-GmsaShortPrincipal { param([string]$Name) return ((($Name -replace '^\*', '') -split '\\')[-1]).ToLower() }

# Does a list of principals from a GPO include the account (by name, one of its groups, or a group
# every account is in)?
function Test-GmsaPrincipalMatch {
  param([string[]]$List, [object]$Account)
  $mine = @((Get-GmsaShortPrincipal $Account.Name)) + @($Account.Groups | ForEach-Object { Get-GmsaShortPrincipal $_ }) + @('everyone', 'authenticated users', 'users', 's-1-1-0', 's-1-5-11', 's-1-5-32-545', 'domain users')
  return @($List | Where-Object { $mine -contains (Get-GmsaShortPrincipal $_) })
}

# Collect every fact for one host. -Account and the GPO report cache are shared across hosts.
function Get-GmsaWinRmFacts {
  param([string]$HostName, [hashtable]$Probe, [hashtable]$GpoCache = @{})
  $short = ($HostName -split '\.')[0]; $fqdn = $HostName
  $f = [ordered]@{ Host = $short.ToUpper(); Fqdn = $fqdn; Ips = @(& $Probe.Resolve $fqdn) }
  $f.Tcp5985 = if ($f.Ips) { [bool](& $Probe.Tcp $fqdn 5985) } else { $false }
  $f.Tcp5986 = if ($f.Ips) { [bool](& $Probe.Tcp $fqdn 5986) } else { $false }
  $na = [pscustomobject]@{ Ok = $false; Detail = 'not tried' }
  $f.WsmanAnon = if ($f.Tcp5985) { & $Probe.WsmanAnon $fqdn } else { $na }
  $f.WsmanAuth = if ($f.WsmanAnon.Ok) { & $Probe.WsmanAuth $fqdn } else { $na }
  $f.Invoke    = if ($f.WsmanAuth.Ok) { & $Probe.Invoke $fqdn } else { $na }
  $f.Dcom      = if ($f.Ips) { & $Probe.Dcom $fqdn } else { [pscustomobject]@{ Ok = $false; Detail = 'not tried'; Administrators = @(); RemoteManagementUsers = @(); WinRmService = ''; RootSddl = ''; EndpointSddl = ''; WinRmPolicy = @() } }
  $f.AdminShare = if ($f.Ips) { & $Probe.AdminShare $fqdn } else { $na }
  $f.Computer  = & $Probe.Computer $short
  $f.Spns      = @(& $Probe.Spns $short $fqdn | Where-Object { $_.Class -ne 'computer' -or $_.Owner.TrimEnd('$') -ine $short })
  $gl = & $Probe.Gpos $f.Computer.OU
  $f.GposRead = [bool]$gl.Read
  $f.Gpos = @()
  foreach ($g in @($gl.Links)) {
    if (-not $g) { continue }
    if (-not $GpoCache.ContainsKey($g.Id)) { $GpoCache[$g.Id] = Get-GmsaGpoWinRmSettings (& $Probe.GpoReport $g.Id) }
    $f.Gpos += [pscustomobject]@{ Name = $g.Name; Id = $g.Id; Order = $g.Order; Enforced = $g.Enforced; Settings = $GpoCache[$g.Id] }
  }
  return [pscustomobject]$f
}

# Rules: findings in stage order, the most likely cause, and the fix.
function Get-GmsaWinRmDiagnosis {
  param([object]$Facts, [object]$Account, [object]$Baseline)
  $F = New-Object System.Collections.ArrayList
  $add = { param($lvl, $stage, $msg) [void]$F.Add([pscustomobject]@{ Level = $lvl; Stage = $stage; Message = $msg }) }
  $set = { param($c, [string[]]$x) if (-not $script:__cause) { $script:__cause = $c; $script:__fix = $x } }
  $script:__cause = ''; $script:__fix = @()
  $h = $Facts.Host; $acct = $Account.Name
  $stale = @(if ($Account -and $Account.PSObject.Properties.Name -contains 'StaleGroups') { @($Account.StaleGroups) | Where-Object { $_ } })
  if ($stale) {
    & $add 'warn' 'account' "$acct is in $($stale -join ', ') in AD, but this sign-in's token does not carry $(if ($stale.Count -gt 1) { 'them' } else { 'it' }) (joined after the sign-in): no host sees those groups until $acct signs in again"
    if (-not $Facts.Invoke.Ok) { & $set "this console sign-in predates $acct's membership of $($stale -join ', '): the Kerberos ticket sent to $h does not carry $(if ($stale.Count -gt 1) { 'those groups' } else { 'that group' }), so a local Administrators entry granted through $(if ($stale.Count -gt 1) { 'them' } else { 'it' }) does not count" @(
        "Sign out of this console and sign in again (a new token with the groups), then run menu 10 again",
        "Or, in the PowerShell window that runs gmsactl: klist purge (new Kerberos tickets: they carry the groups only for logons made after the membership -- sign-in again is the sure way)",
        "Check after: whoami /groups lists $($stale -join ', ')") }
  }

  # 1-3 network and listener
  if (-not $Facts.Ips) { & $add 'fail' 'name' "$($Facts.Fqdn) does not resolve from this console"; & $set "the name $($Facts.Fqdn) does not resolve" @("Check DNS for $($Facts.Fqdn), or the console's DNS servers and suffix") }
  else { & $add 'ok' 'name' "$($Facts.Fqdn) -> $($Facts.Ips -join ', ')" }
  if ($Facts.Ips) {
    if ($Facts.Tcp5985) { & $add 'ok' 'ports' 'TCP 5985 open' } else { & $add 'fail' 'ports' "TCP 5985 closed$(if ($Facts.Tcp5986) { ' (5986 HTTPS open)' })"
      & $set 'TCP 5985 is not reachable' @("On ${h}: Get-Service WinRM; Get-NetFirewallRule -Name WINRM-HTTP-In-TCP* | Select Name, Enabled, Profile", 'Check the network path for TCP 5985 from this console') }
  }
  if ($Facts.Tcp5985) {
    if ($Facts.WsmanAnon.Ok) { & $add 'ok' 'listener' "WinRM listener answers ($($Facts.WsmanAnon.Detail))" }
    else { & $add 'fail' 'listener' "no WinRM answer: $($Facts.WsmanAnon.Detail)"
      $pol = if ($Facts.Dcom.Ok -and @($Facts.Dcom.WinRmPolicy) -contains 'IPv4Filter') { ' A WinRM policy sets IPv4Filter: this console may be outside it.' } else { '' }
      & $set 'the WinRM listener does not answer' @("On ${h}: winrm enumerate winrm/config/listener; Get-Service WinRM$pol", "Service state read over DCOM: $(if ($Facts.Dcom.Ok) { $Facts.Dcom.WinRmService } else { 'not readable' })") }
  }
  # account
  if (-not $Account.Found) { & $add 'warn' 'account' "account $acct not read from AD$(if ($Account.PSObject.Properties.Name -contains 'Error') { ": $($Account.Error)" })" }
  else {
    if (-not $Account.Enabled) { & $add 'fail' 'account' "$acct is disabled"; & $set "$acct is disabled" @("Enable-ADAccount $(Get-GmsaShortPrincipal $acct)") }
    if ($Account.LockedOut) { & $add 'fail' 'account' "$acct is locked out"; & $set "$acct is locked out" @("Unlock-ADAccount $(Get-GmsaShortPrincipal $acct)") }
    if ($Account.Workstations) {
      $ws = @($Account.Workstations -split ',' | ForEach-Object { $_.Trim().ToLower() })
      if ($ws -notcontains $h.ToLower()) { & $add 'fail' 'account' "$acct may log on only to: $($Account.Workstations) (not $h)"
        & $set "$acct is limited to other computers ('Log On To')" @("Add $h to the account's 'Log On To' list (userWorkstations), or clear it: Set-ADUser $(Get-GmsaShortPrincipal $acct) -LogonWorkstations '$($Account.Workstations),$h'") }
      else { & $add 'ok' 'account' "$h is in the account's 'Log On To' list" }
    }
  }
  # 4-5 sign-in and session
  if ($Facts.WsmanAnon.Ok) {
    if ($Facts.WsmanAuth.Ok) { & $add 'ok' 'sign-in' "the listener accepts $acct" } else { & $add 'fail' 'sign-in' "the listener refuses ${acct}: $($Facts.WsmanAuth.Detail)" }
    if ($Facts.WsmanAuth.Ok) { if ($Facts.Invoke.Ok) { & $add 'ok' 'session' "PowerShell session opens ($($Facts.Invoke.Detail))" } else { & $add 'fail' 'session' "PowerShell session refused: $($Facts.Invoke.Detail)" } }
  }
  # policy: deny / allow network logon, Administrators managed by policy
  $denyBy = @(); $allowMissing = @(); $admBy = @()
  foreach ($g in @($Facts.Gpos)) {
    $s = $g.Settings
    if ($null -ne $s.DenyNetwork) { $m = @(Test-GmsaPrincipalMatch $s.DenyNetwork $Account); if ($m) { $denyBy += "$($g.Name) (denies $($m -join ', '))" } }
    if ($null -ne $s.AllowNetwork) { if (-not @(Test-GmsaPrincipalMatch $s.AllowNetwork $Account) -and -not @($s.AllowNetwork | Where-Object { (Get-GmsaShortPrincipal $_) -in 'administrators', 's-1-5-32-544' })) { $allowMissing += $g.Name } }
    if ($null -ne $s.RestrictedAdmins) { $admBy += [pscustomobject]@{ Gpo = $g.Name; Kind = 'Restricted Groups (replaces the membership)'; Includes = @(Test-GmsaPrincipalMatch $s.RestrictedAdmins $Account); Members = $s.RestrictedAdmins } }
    foreach ($p in @($s.GppAdmins)) { $admBy += [pscustomobject]@{ Gpo = $g.Name; Kind = "Preferences ($($p.Action)$(if ($p.DeleteAllUsers) { ', removes all users first' }))"; Includes = @(Test-GmsaPrincipalMatch $p.Add $Account); Members = $p.Add } }
  }
  if (-not $Facts.GposRead) { & $add 'info' 'policy' 'GPOs not read (GroupPolicy module missing, or the OU could not be read): the policy checks are skipped' }
  foreach ($d in $denyBy) { & $add 'fail' 'policy' "'Deny access to this computer from the network' in GPO $d" }
  if ($denyBy) { $dn = (@($denyBy | ForEach-Object { ($_ -split ' [(]')[0] }) -join ', ')
                 & $set "a GPO denies $acct network logon on $h" @("Remove the account's group from 'Deny access to this computer from the network' in $dn, or use an account the tier policy allows on these servers. Then gpupdate /force on $h (or wait for the refresh).") }
  foreach ($a in $allowMissing) { & $add 'fail' 'policy' "'Access this computer from the network' in GPO $a lists neither the account, its groups, Users, Authenticated Users nor Administrators" }
  if ($allowMissing) { & $set "'Access this computer from the network' on $h excludes $acct" @("Add the account's admin group to 'Access this computer from the network' in $($allowMissing -join ', ')") }

  # Windows names the logon right directly: ERROR_LOGON_TYPE_NOT_GRANTED (1385) on any network channel
  # (WinRM, DCOM and SMB all use a network logon, type 3).
  $lt = @(@($Facts.WsmanAuth.Detail, $Facts.Invoke.Detail, $Facts.Dcom.Detail, $Facts.AdminShare.Detail) | Where-Object { $_ -match 'requested logon type|0x80070569|\b1385\b' })
  if ($lt) {
    & $add 'fail' 'logon' "$h refuses a network logon (type 3) for ${acct}: the user has not been granted the requested logon type"
    $gp = if ($denyBy) { " GPO(s) found above: $(@($denyBy) -join '; ')." } elseif ($allowMissing) { " GPO(s) found above: $($allowMissing -join ', ')." } else { '' }
    & $set "$h does not grant $acct network logon: 'Deny access to this computer from the network' includes the account or one of its groups, or 'Access this computer from the network' leaves it out" @(
      "On $h (its console, or a session as an account it allows): gpresult /scope computer /h gp.html; under User Rights Assignment, read both settings and the GPO that sets each.$gp",
      'Or on the host: secedit /export /cfg C:\Windows\Temp\ur.inf /areas USER_RIGHTS, then findstr /i "SeDenyNetworkLogonRight SeNetworkLogonRight" C:\Windows\Temp\ur.inf (SIDs; match them against whoami /groups of the account)',
      'Typical cause: a tiering or STIG GPO on these servers denies network logon to a group the account is in (for example Domain Admins or Enterprise Admins on member servers). Use an account that GPO allows on these servers, or change the GPO for them.',
      "Event 4625 on $h for the attempt shows Failure Reason 'The user has not been granted the requested logon type at this machine' and Logon Type 3.")
  }

  # 6 administrator evidence
  $isAdmin = $null; $why = ''
  if ($Facts.Dcom.Ok) {
    $inAdm = @(Test-GmsaPrincipalMatch $Facts.Dcom.Administrators $Account)
    $isAdmin = [bool]$inAdm
    & $add $(if ($isAdmin) { 'ok' } else { 'fail' }) 'admin' "local Administrators on ${h} (read over DCOM): $($Facts.Dcom.Administrators -join ', ')$(if ($isAdmin) { " -- includes $($inAdm -join ', ')" } else { " -- none of them is $acct or one of its groups" })"
    if (@($Facts.Dcom.RemoteManagementUsers)) { & $add 'info' 'admin' "Remote Management Users on ${h}: $($Facts.Dcom.RemoteManagementUsers -join ', ')" }
    & $add 'info' 'admin' "WinRM service: $($Facts.Dcom.WinRmService)$(if ($Facts.Dcom.EndpointSddl) { "; PowerShell endpoint SDDL $($Facts.Dcom.EndpointSddl)" })$(if (@($Facts.Dcom.WinRmPolicy)) { "; WinRM policy values: $($Facts.Dcom.WinRmPolicy -join ', ')" })"
  } else {
    & $add 'info' 'admin' "DCOM/CIM refused or blocked: $($Facts.Dcom.Detail)"
    if ($Facts.AdminShare.Ok) { $isAdmin = $true; & $add 'ok' 'admin' "admin`$ share opens: $acct is a local administrator on $h" }
    else { & $add 'info' 'admin' "admin`$ share: $($Facts.AdminShare.Detail)"
      if ($Facts.Dcom.Detail -match 'denied|0x80070005' -or $Facts.AdminShare.Detail -match 'denied|0x80070005') {
        $baseOk = $Baseline -and ($Baseline.Dcom.Ok -or $Baseline.AdminShare.Ok)
        if ($baseOk -or -not $Baseline) { $isAdmin = $false; $why = "DCOM and the admin`$ share are also refused$(if ($baseOk) { " (both work on $($Baseline.Host))" })" } } }
  }
  foreach ($m in $admBy) { & $add $(if ($m.Includes) { 'ok' } else { 'warn' }) 'policy' "local Administrators set by GPO $($m.Gpo), $($m.Kind): $($m.Members -join ', ')$(if (-not $m.Includes) { " -- does not include $acct or its groups" })" }
  if ($isAdmin -eq $false) {
    $gp = @($admBy | Where-Object { -not $_.Includes } | ForEach-Object { $_.Gpo })
    & $set "$acct is not a local administrator on $h$(if ($why) { " ($why)" })" @(
      $(if ($gp) { "GPO $($gp -join ', ') sets the local Administrators of $h without the account's admin group: add the group there (for example the group that grants admin on $(if ($Baseline) { $Baseline.Host } else { 'the working hosts' }))" } else { "Add the account's admin group to the local Administrators of $h (the GPO that manages it, or on the host: Add-LocalGroupMember -Group Administrators -Member <DOMAIN\group>)" }),
      'gmsactl needs local administrator rights on every Milestone server (services, URL reservations, certificates, scheduled task)')
  }
  # 8 Kerberos: ahead of the endpoint/listener conclusions, because a wrong SPN makes a working
  # administrator look refused (the HTTP ticket is made for the other account)
  foreach ($s in @($Facts.Spns)) { & $add 'warn' 'kerberos' "an HTTP/WSMAN SPN for $h is registered on $($s.Owner) ($($s.Class)): Kerberos tickets for WinRM would be made for that account" }
  if (@($Facts.Spns)) { & $set "an HTTP/WSMAN SPN for $h is registered on another account" @(@($Facts.Spns) | ForEach-Object { "setspn -L $($_.Owner); remove the HTTP/$h entries from it (setspn -D HTTP/$h $($_.Owner)) if nothing else needs them" }) }

  if ($isAdmin -eq $true -and $Facts.WsmanAuth.Ok -and -not $Facts.Invoke.Ok) {
    & $set "the PowerShell endpoint on $h does not admit $acct although it is a local administrator" @("On ${h}: Get-PSSessionConfiguration microsoft.powershell | Select Permission; restore the default with Enable-PSRemoting -Force, or add Administrators with Set-PSSessionConfiguration microsoft.powershell -ShowSecurityDescriptorUI")
  }
  if ($isAdmin -eq $true -and $Facts.WsmanAnon.Ok -and -not $Facts.WsmanAuth.Ok) {
    & $set "the WinRM listener on $h refuses $acct although it is a local administrator" @("On ${h}: winrm get winrm/config/service (RootSDDL); compare with $(if ($Baseline) { $Baseline.Host } else { 'a working host' })")
  }

  # baseline comparison
  if ($Baseline) {
    $bOu = [string]$Baseline.Computer.OU; $fOu = [string]$Facts.Computer.OU
    if ($bOu -and $fOu -and $bOu -ne $fOu) { & $add 'info' 'compare' "$h is in $fOu; $($Baseline.Host), which works, is in $bOu" }
    $bNames = @($Baseline.Gpos | ForEach-Object { $_.Name }); $fNames = @($Facts.Gpos | ForEach-Object { $_.Name })
    $only = @($fNames | Where-Object { $bNames -notcontains $_ }); $missing = @($bNames | Where-Object { $fNames -notcontains $_ })
    if ($only) { & $add 'warn' 'compare' "GPOs that apply to $h but not to $($Baseline.Host): $($only -join ', ')" }
    if ($missing) { & $add 'warn' 'compare' "GPOs that apply to $($Baseline.Host) but not to ${h}: $($missing -join ', ')" }
    if (-not $only -and -not $missing -and $Facts.GposRead) { & $add 'info' 'compare' "the same GPOs apply to $h and $($Baseline.Host): look at local settings on $h" }
  }
  if (-not $script:__cause) {
    if ($Facts.Invoke.Ok) { $script:__cause = 'none: WinRM works for this account now' }
    else { $script:__cause = 'not identified from here'
           $script:__fix = @("On ${h}, Security log: event 4625 (failure reason and logon type) at the time of the attempt", "On ${h}: Get-WinEvent Microsoft-Windows-WinRM/Operational -MaxEvents 30", "Compare with $(if ($Baseline) { $Baseline.Host } else { 'a working host' }): whoami /groups from a session there, gpresult /h") } }
  $r = [pscustomobject]@{ Host = $h; Findings = @($F); Cause = $script:__cause; Fix = @($script:__fix) }
  Remove-Variable -Name __cause, __fix -Scope Script -ErrorAction SilentlyContinue
  return $r
}

function Invoke-GmsaWinRmDiag {
  param([string[]]$Hosts, [string]$Baseline, [string]$AccountName, [string]$WorkDir, [string]$Key, [hashtable]$Probe = (Get-GmsaWinRmProbeLive))
  Write-GmsaHeading 'WinRM diagnosis (read only)'
  $acct = & $Probe.Account $AccountName
  Write-GmsaInfo "account tested: $($acct.Name)$(if ($acct.Found) { " ($(@($acct.Groups).Count) group(s))" })"
  $cache = @{}
  $base = $null
  if ($Baseline) { Write-GmsaInfo "baseline (a host where WinRM works): $Baseline"; $base = Get-GmsaWinRmFacts -HostName $Baseline -Probe $Probe -GpoCache $cache
                   if (-not $base.Invoke.Ok) { Write-GmsaWarn "WinRM does not work on the baseline $Baseline either: comparisons with it are less useful" } }
  $results = @()
  foreach ($h in $Hosts) {
    Write-GmsaHeading "WinRM to $h"
    $f = Get-GmsaWinRmFacts -HostName $h -Probe $Probe -GpoCache $cache
    $d = Get-GmsaWinRmDiagnosis -Facts $f -Account $acct -Baseline $base
    if (-not $f.Invoke.Ok -and $Probe.ContainsKey('AccountTests')) {
      $tests = @(& $Probe.AccountTests $f.Fqdn)
      foreach ($r in $tests) {
        $lvl = if ($r.Ok -and $r.Admin) { 'ok' } elseif ($r.Ok) { 'warn' } else { 'fail' }
        $d.Findings += [pscustomobject]@{ Level = $lvl; Stage = 'accounts'; Message = "$($r.Account): $($r.Detail)$(if ($r.Privileged) { " -- in $($r.Privileged): STIG WN22-MS-000080 is NOT in effect on $($f.Host)" })" } }
      $w = @($tests | Where-Object { $_.Ok -and $_.Admin }) | Select-Object -First 1
      if ($w) { $d.Cause = "$($d.Cause); $($w.Account) works there as a local administrator -- discover/apply/register switch to it for this host (gmsactl-hostaccess.csv)" }
      elseif ($tests -and -not @($tests | Where-Object { $_.Ok }) -and -not $f.Dcom.Ok -and -not $f.AdminShare.Ok) {
        # every account refused over WinRM, DCOM and admin$ alike (even accounts from different domains, one added to local
        # Administrators by name, after klist purge on both ends): the host refuses network logons, not WinRM
        $d.Cause = "$($f.Host) refuses network logons for every account of this run ($(@($tests | ForEach-Object { $_.Account }) -join ', ')), over WinRM, DCOM and admin`$ alike: the host's own logon, not its WinRM setup"
        $d.Fix = @("On $($f.Host), Security log, event 4625 at the time of an attempt: Failure Reason, Status/Sub Status and Authentication Package name the cause (0xC000015B = logon type not granted; 0xC000006D/0xC0000064 or 0xC000006A = the host cannot check the account with its domain)",
                   "On $($f.Host): Test-ComputerSecureChannel -Verbose (nltest /sc_verify:<domain>); System log NETLOGON 3210 / 5719 / 5722. A broken secure channel refuses every domain account: Test-ComputerSecureChannel -Repair -Credential <domain admin>, or rejoin",
                   "On $($f.Host): secedit /export /cfg C:\Windows\Temp\ur.inf /areas USER_RIGHTS; check SeNetworkLogonRight (must include the accounts or Authenticated Users/Administrators) and SeDenyNetworkLogonRight (must not include them, or a group they share)",
                   "On $($f.Host): the clock against its domain controller (w32tm /stripchart /computer:<dc> /samples:3): Kerberos fails beyond 5 minutes") }
      elseif ($tests) { $d.Fix += "none of this run's accounts ($(@($tests | ForEach-Object { $_.Account }) -join ', ')) opens a session there as a local administrator" }
    }
    foreach ($x in $d.Findings) { Write-GmsaLine $x.Level ("{0,-9} {1}" -f $x.Stage, $x.Message) }
    Write-GmsaLine $(if ($d.Cause -like 'none*') { 'ok' } else { 'warn' }) "most likely cause: $($d.Cause)"
    foreach ($x in $d.Fix) { Write-GmsaInfo "  fix: $x" }
    Write-GmsaFinding $(if ($d.Cause -like 'none*') { 'ok' } else { 'warn' }) $f.Host "WinRM diagnosis: $($d.Cause)"
    $results += $d
  }
  if ($WorkDir) {
    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine("# WinRM diagnosis for $($acct.Name)"); [void]$md.AppendLine()
    [void]$md.AppendLine("Produced $((Get-Date).ToString('yyyy-MM-dd HH:mm zzz')) by gmsactl (read only).$(if ($Baseline) { " Baseline: $Baseline." })")
    foreach ($d in $results) {
      [void]$md.AppendLine(); [void]$md.AppendLine("## $($d.Host)"); [void]$md.AppendLine()
      [void]$md.AppendLine("**Most likely cause:** $($d.Cause)"); [void]$md.AppendLine()
      foreach ($x in $d.Fix) { [void]$md.AppendLine("- Fix: $x") }
      [void]$md.AppendLine(); [void]$md.AppendLine('| Result | Stage | Finding |'); [void]$md.AppendLine('|---|---|---|')
      foreach ($x in $d.Findings) { [void]$md.AppendLine("| $($x.Level) | $($x.Stage) | $(($x.Message -replace '\|', '/')) |") }
    }
    $path = Get-GmsaFile $WorkDir $Key '.winrm-diagnosis.md'
    Set-Content -Path $path -Value $md.ToString() -Encoding UTF8
    Write-GmsaInfo "WinRM diagnosis report: $path"
  }
  return $results
}
