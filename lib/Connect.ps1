<#
  Connect.ps1 -- which domain controller and which accounts gmsactl uses.

  Four jobs, four accounts (any of them may be the same account):
    Milestone account    -Credential            the Management Server login (MilestonePSTools) only
    AD account           -AdCredential          read service accounts; create the per-host groups and
                                                gMSAs (domain controller from -AdServer or located)
    server admin account -HostCredential        local administrator on the Milestone servers: WinRM to
                                                every host, the scheduled task that runs the conversion
                                                worker, the VMS-administrator SQL step on the Management
                                                Server host (default: the AD account)
    file-server account  -FileServerCredential  read and grant share and NTFS rights on the file servers
                                                holding UNC storage and archive paths (default: the
                                                server admin account)
  Each is asked for separately when not given. Get-GmsaAccounts holds the rules.

  The ActiveDirectory module reaches AD through Active Directory Web Services (ADWS, TCP 9389) on a
  domain controller. A domain-joined console finds one through the DC locator; a workgroup console has
  no domain to ask, so the module fails with "Unable to find a default server with Active Directory Web
  Services running". The server is therefore resolved explicitly, before any read:
    * -AdServer given: a host answering on 9389 is used as given; otherwise the value is treated as the
      domain's DNS name (or a DC whose domain is looked up) and that domain's DCs are located
    * no -AdServer, domain-joined console: the DCs of the computer's domain are located
    * no -AdServer, workgroup console: a prompt asks for a domain controller (name or IP) or the domain
  Locating DCs uses the DNS SRV record _ldap._tcp.dc._msdcs.<domain> -- the record the DC locator uses
  -- asked of the workstation's DNS and, when a DC address was typed, of that DC (DCs normally host the
  domain's DNS zone). Every candidate is probed on 9389 (ADWS) and 389 (LDAP), so a firewall that
  passes LDAP but blocks ADWS is reported as that, not as "no server".

  The account: on a workgroup console (or a domain the console is not joined to) a console prompt asks
  for an account on the domain. The bind is tested before anything else runs; a rejected password is
  asked again, up to three times. The credential lives in memory for the run only and is never written
  to the log, the journal or the support bundle.

  The DNS lookup, port probe, bind and prompts arrive in -Net, so the selection rules are unit-tested
  (tests/Gmsactl.Tests.ps1). UNVERIFIED against a real domain: the live implementations in Get-GmsaNetLive.
#>
Set-StrictMode -Version Latest

# True when a rootDSE supportedCapabilities list holds the RODC "partial secrets" capability
# (LDAP_CAP_ACTIVE_DIRECTORY_PARTIAL_SECRETS_OID). Get-ADRootDSE returns each capability as an
# ADObjectIdentifier whose text is the OID followed by its name, e.g.
# '1.2.840.113556.1.4.1920 (LDAP_CAP_ACTIVE_DIRECTORY_PARTIAL_SECRETS_OID)', so only the OID part is compared.
function Test-GmsaRodcCapability { param([object[]]$Capabilities)
  return @(@($Capabilities) | Where-Object { ([string]$_).Trim() -match '^1\.2\.840\.113556\.1\.4\.1920(\s|$)' }).Count -gt 0 }

function Test-GmsaIpAddress { param([string]$Value) return ($Value -match '^\d{1,3}(\.\d{1,3}){3}$') -or ($Value -match ':' -and [Net.IPAddress]::TryParse($Value, [ref]$null)) }

function Test-GmsaTcpPort {
  param([string]$HostName, [int]$Port, [int]$TimeoutMs = 2000)
  $c = New-Object Net.Sockets.TcpClient
  try { $ar = $c.BeginConnect($HostName, $Port, $null, $null); if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $false }; $c.EndConnect($ar); return $true }
  catch { return $false } finally { $c.Close() }
}
# The same check for many hosts at once: every connection started together, one wait for all (probing domain
# controllers one after another costs 3 s for each one that does not answer). Host -> $true/$false.
function Test-GmsaTcpPorts {
  param([string[]]$HostNames, [int]$Port, [int]$TimeoutMs = 3000)
  $try = @{}; $out = @{}
  foreach ($h in @($HostNames | Where-Object { $_ } | Sort-Object -Unique)) {
    $c = New-Object Net.Sockets.TcpClient
    try { $try[$h] = @{ C = $c; A = $c.BeginConnect($h, $Port, $null, $null) } } catch { $out[$h] = $false; $c.Close() } }
  $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
  foreach ($h in @($try.Keys)) { $t = $try[$h]
    $left = [int][math]::Max(0, ($deadline - (Get-Date)).TotalMilliseconds)
    $ok = $false
    try { if ($t.A.AsyncWaitHandle.WaitOne($left)) { $t.C.EndConnect($t.A); $ok = $true } } catch { $ok = $false } finally { $t.C.Close() }
    $out[$h] = $ok }
  return $out
}
# Runs a script for each item in parallel runspaces of this process (not WinRM): for local cmdlets that wait on the
# network, such as Get-ADUser against each domain controller. The script gets (item, shared). Item -> @{ Value } or
# @{ Error }; an item without an answer in -TimeoutSec is reported, not waited for.
function Invoke-GmsaLocalParallel {
  param([object[]]$Items, [scriptblock]$Script, [hashtable]$Shared = @{}, [int]$Throttle = 16, [int]$TimeoutSec = 60, [string[]]$Modules = @())
  $out = @{}; if (-not @($Items).Count) { return $out }
  $iss = [initialsessionstate]::CreateDefault(); foreach ($m in $Modules) { [void]$iss.ImportPSModule($m) }
  $pool = [runspacefactory]::CreateRunspacePool(1, [math]::Max(1, [math]::Min($Throttle, @($Items).Count)), $iss, $Host); $pool.Open()
  $run = @(foreach ($it in @($Items)) { $ps = [powershell]::Create(); $ps.RunspacePool = $pool
    [void]$ps.AddScript($Script.ToString()).AddArgument($it).AddArgument($Shared); [pscustomobject]@{ Item = $it; Ps = $ps; H = $ps.BeginInvoke() } })
  $deadline = (Get-Date).AddSeconds($TimeoutSec); $hung = $false
  foreach ($r in $run) {
    $left = [int][math]::Max(0, ($deadline - (Get-Date)).TotalMilliseconds)
    if ($r.H.AsyncWaitHandle.WaitOne($left)) {
      try { $v = @($r.Ps.EndInvoke($r.H)); $e = @($r.Ps.Streams.Error)
            if ($e.Count -and -not $v.Count) { $out[$r.Item] = @{ Error = (($e[0].ToString()) -split "`n")[0] } } else { $out[$r.Item] = @{ Value = $v } } }
      catch { $m = $_.Exception.Message; if ($_.Exception.InnerException) { $m = $_.Exception.InnerException.Message }; $out[$r.Item] = @{ Error = (($m -split "`n")[0]) } }
      $r.Ps.Dispose() }
    else { $out[$r.Item] = @{ Error = "no answer in $TimeoutSec s" }; $hung = $true; try { [void]$r.Ps.BeginStop($null, $null) } catch {} } }
  if ($hung) { [void]$pool.BeginClose($null, $null) } else { $pool.Close(); $pool.Dispose() }   # a hung call must not hold the console
  return $out
}

# The live network operations. Each returns plain data; failures return empty rather than throw, except
# Bind, whose exception carries the reason (wrong password, server down) to the caller.
function Get-GmsaNetLive {
  @{
    # The Windows DC locator (DsGetDcName): a DC in this computer's site (or the next closest), with
    # ADWS, and the same one each run while it answers (the locator caches it). DNS SRV alone lists
    # every DC of the domain in round-robin order -- often a different, distant DC each run.
    # Writable only: at a site served by read-only DCs (RODCs) the nearest DC refuses every change with
    # "A referral was returned from the server"; the locator then returns the next closest writable DC.
    Locate   = { param($Domain)
                 try { Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue
                       $d = Get-ADDomainController -Discover -DomainName $Domain -Service ADWS -Writable -NextClosestSite -ErrorAction Stop   # changes need a writable DC: an RODC refers every write
                       [pscustomobject]@{ Host = [string]@($d.HostName)[0]; Site = [string]$d.Site } }
                 catch { Write-GmsaTrace "connect: DC locator for ${Domain}: $($_.Exception.Message)"; $null } }
    Srv      = { param($Domain, $DnsServer)
                 $q = @{ Name = "_ldap._tcp.dc._msdcs.$Domain"; Type = 'SRV'; DnsOnly = $true; QuickTimeout = $true; ErrorAction = 'Stop' }
                 if ($DnsServer) { $q.Server = $DnsServer }
                 try { @(Resolve-DnsName @q | Where-Object { [string]$_.Type -eq 'SRV' } | Sort-Object Priority, @{ e = { $_.Weight }; Descending = $true } | ForEach-Object { ([string]$_.NameTarget).TrimEnd('.') }) }
                 catch { Write-GmsaTrace "connect: SRV _ldap._tcp.dc._msdcs.$Domain via $(if ($DnsServer) { $DnsServer } else { 'workstation DNS' }): $($_.Exception.Message)"; @() } }
    Address  = { param($HostName, $DnsServer)
                 $q = @{ Name = $HostName; Type = 'A'; DnsOnly = $true; QuickTimeout = $true; ErrorAction = 'Stop' }
                 if ($DnsServer) { $q.Server = $DnsServer }
                 try { @(Resolve-DnsName @q | Where-Object { [string]$_.Type -eq 'A' } | ForEach-Object { [string]$_.IPAddress }) | Select-Object -First 1 }
                 catch { Write-GmsaTrace "connect: A $HostName via $(if ($DnsServer) { $DnsServer } else { 'workstation DNS' }): $($_.Exception.Message)"; '' } }
    Probe    = { param($HostName) [pscustomobject]@{ Adws = (Test-GmsaTcpPort $HostName 9389); Ldap = (Test-GmsaTcpPort $HostName 389) } }
    # rootDSE is readable without signing in; its defaultNamingContext names the domain of a DC. Read with
    # a 10 s limit (DirectoryEntry has none and can wait minutes on a DC that holds the connection open).
    DomainOf = { param($HostName)
                 $c = $null
                 try { Add-Type -AssemblyName System.DirectoryServices.Protocols
                       $c = New-Object DirectoryServices.Protocols.LdapConnection((New-Object DirectoryServices.Protocols.LdapDirectoryIdentifier($HostName, 389)))
                       $c.AuthType = [DirectoryServices.Protocols.AuthType]::Anonymous; $c.Timeout = [TimeSpan]::FromSeconds(10)
                       $q = New-Object DirectoryServices.Protocols.SearchRequest('', '(objectClass=*)', [DirectoryServices.Protocols.SearchScope]::Base, @('defaultNamingContext'))
                       $resp = $c.SendRequest($q, [TimeSpan]::FromSeconds(10))
                       $nc = [string]($resp.Entries[0].Attributes['defaultNamingContext'].GetValues([string]) | Select-Object -First 1)
                       (($nc -split ',') | ForEach-Object { $_ -replace '^DC=', '' }) -join '.' }
                 catch { Write-GmsaTrace "connect: anonymous rootDSE on ${HostName}: $($_.Exception.Message)"; '' }
                 finally { if ($c) { $c.Dispose() } } }
    Bind     = { param($Server, $Credential)
                 $a = @{ Server = $Server; ErrorAction = 'Stop' }; if ($Credential) { $a.Credential = $Credential }
                 $d = Get-ADDomain @a; $h = ''
                 $ro = $false
                 try { $rd = Get-ADRootDSE @a; $h = [string]$rd.dnsHostName
                       $ro = Test-GmsaRodcCapability $rd.supportedCapabilities }
                 catch { Write-GmsaTrace "connect: rootDSE on ${Server}: $($_.Exception.Message)" }
                 [pscustomobject]@{ DnsRoot = [string]$d.DNSRoot; NetBIOS = [string]$d.NetBIOSName; HostName = $h; ReadOnly = [bool]$ro } }
    Writable = { param($Domain)
                 try { [string]((Get-ADDomainController -Discover -DomainName $Domain -Service ADWS -Writable -NextClosestSite -ErrorAction Stop).HostName | Select-Object -First 1) }
                 catch { Write-GmsaTrace "connect: writable DC for ${Domain}: $($_.Exception.Message)"; '' } }
    Prompt   = { param($Text) Read-GmsaAnswer $Text }
    PromptCred = { param($Text, $UserName) Read-GmsaCredential $Text $UserName }
  }
}

# Pure selection: which host to use for -Target. Returns Server, Domain, Source, Checked (every probe),
# Error (why none was usable), DnsServer (the DC that answered DNS, when a typed address was used).
function Resolve-GmsaServer {
  param([string]$Target, [string]$JoinedDomain, [hashtable]$Net)
  $checked = New-Object System.Collections.ArrayList
  $probe = { param($h) $p = & $Net.Probe $h; [void]$checked.Add([pscustomobject]@{ Host = $h; Adws = [bool]$p.Adws; Ldap = [bool]$p.Ldap }); $p }
  $result = { param($srv, $dom, $src, $err, $dns) [pscustomobject]@{ Server = $srv; Domain = $dom; Source = $src; Error = $err; DnsServer = $dns; Checked = @($checked) } }
  $domains = @(); $dnsServer = ''
  if ($Target) {
    $p = & $probe $Target
    if ($p.Adws) { return (& $result $Target '' 'as given' '' '') }
    if (Test-GmsaIpAddress $Target) {
      if (-not $p.Ldap) { return (& $result '' '' '' "$Target answers neither ADWS (TCP 9389) nor LDAP (TCP 389): check the address, routing and firewall" '') }
      $d = & $Net.DomainOf $Target
      if (-not $d) { return (& $result '' '' '' "$Target answers LDAP (389) but not ADWS (9389), and its domain could not be read: start the Active Directory Web Services service on it or open TCP 9389" '') }
      $domains = @($d); $dnsServer = $Target
    } else {
      $domains = @($Target)
      if ($Target -match '^[^.]+\.(.+\..+)$') { $domains += $Matches[1] }   # a DC's FQDN: its domain is the rest
    }
  } elseif ($JoinedDomain) { $domains = @($JoinedDomain) }
  else { return (& $result '' '' '' 'need-target' '') }

  foreach ($dom in $domains) {
    if (-not $dnsServer -and $Net.ContainsKey('Locate')) {
      $l = & $Net.Locate $dom
      if ($l -and $l.Host) { $lp = & $probe $l.Host; if ($lp.Adws) { return (& $result $l.Host $dom "located by the Windows DC locator$(if ($l.Site) { " in site $($l.Site)" })" '' '') } }
    }
    $hosts = @(& $Net.Srv $dom '')
    if (-not $hosts -and $dnsServer) { $hosts = @(& $Net.Srv $dom $dnsServer) }
    foreach ($h in $hosts) {
      if (@($checked | Where-Object { $_.Host -ieq $h }).Count) { continue }
      $use = $h
      if ($dnsServer -and -not (& $Net.Address $h '')) { $ip = & $Net.Address $h $dnsServer; if ($ip) { $use = $ip } }   # name known only to the DC's DNS
      $hp = & $probe $use
      if ($hp.Adws) { return (& $result $use $dom "located through DNS SRV _ldap._tcp.dc._msdcs.$dom$(if ($use -ne $h) { " ($h, address from $dnsServer)" })" '' $dnsServer) }
    }
    if ($hosts) {
      $ldapOnly = @($checked | Where-Object { $_.Ldap -and -not $_.Adws })
      $why = if ($ldapOnly) { "domain controllers of $dom answer LDAP (389) but not ADWS (9389): open TCP 9389 from this workstation or start the Active Directory Web Services service" } else { "no domain controller of $dom answered on ADWS (TCP 9389)" }
      return (& $result '' $dom '' $why $dnsServer)
    }
  }
  $what = if ($Target) { "$Target does not answer ADWS (TCP 9389) and no domain controllers were found in DNS for $($domains -join ' or ')" } else { "no domain controllers were found in DNS for $JoinedDomain" }
  return (& $result '' '' '' "${what}: enter a domain controller's address, or point this workstation's DNS at a domain controller" '')
}

function Test-GmsaAuthError { param([object]$ErrorRecord)
  $e = $ErrorRecord.Exception; while ($e) { if ($e -is [Security.Authentication.AuthenticationException] -or $e -is [UnauthorizedAccessException] -or $e.Message -match 'rejected the client credentials|user name or password|logon failure|invalid credentials|unknown user name') { return $true }; $e = $e.InnerException }
  return $false
}

# Resolve the server, get and test the account. Returns Server, Credential, Domain, NetBIOS, Source.
function Connect-GmsaDomain {
  param([string]$Server, [pscredential]$Credential, [string]$JoinedDomain, [switch]$Interactive, [hashtable]$Net = (Get-GmsaNetLive), [int]$Tries = 3,
        [string]$CurrentUser = '', [switch]$AskAccount)   # AskAccount: on a joined console, offer the logged-on user or another account
  Write-GmsaHeading 'Domain connection'
  if (-not $JoinedDomain) { Write-GmsaInfo 'this workstation is not joined to a domain: a domain controller and an account on the domain are needed' }
  $target = $Server; $r = $null
  for ($i = 1; $i -le $Tries; $i++) {
    if (-not $target -and -not $JoinedDomain) {
      if (-not $Interactive) { throw 'not domain-joined and no -AdServer: run with -AdServer <domain controller or domain DNS name> -AdCredential (Get-Credential)' }
      $target = [string](& $Net.Prompt 'Domain controller (name or IP address) or the domain DNS name')
      if (-not $target) { continue }
    }
    Write-GmsaTrace "connect: resolving '$target' (joined domain '$JoinedDomain')"
    $r = Resolve-GmsaServer -Target $target -JoinedDomain $JoinedDomain -Net $Net
    foreach ($c in $r.Checked) { Write-GmsaLine $(if ($c.Adws) { 'ok' } else { 'info' }) ("{0}: ADWS 9389 {1}, LDAP 389 {2}" -f $c.Host, $(if ($c.Adws) { 'open' } else { 'closed' }), $(if ($c.Ldap) { 'open' } else { 'closed' })) }
    if ($r.Server) { break }
    Write-GmsaFail $r.Error
    if (-not $Interactive) { throw $r.Error }
    $target = ''; $JoinedDomain = ''
  }
  if (-not $r -or -not $r.Server) { throw "no usable domain controller after $Tries attempts (above)" }
  Write-GmsaOk "domain controller $($r.Server) ($($r.Source))"

  $dom = $r.Domain
  if (-not $dom) {   # a DC given by name or address: its domain, for the account prompt
    Write-GmsaInfo "reading the domain name from $($r.Server) (LDAP 389, up to 10 s)"
    $dom = [string](& $Net.DomainOf $r.Server)
    if (-not $dom -and -not (Test-GmsaIpAddress $r.Server) -and $r.Server -match '^[^.]+\.(.+\..+)$') { $dom = $Matches[1]; Write-GmsaInfo "using $dom, from the name $($r.Server)" }
  }
  $needCred = -not $Credential -and (-not $JoinedDomain -or ($dom -and $dom -ine $JoinedDomain -and -not $dom.EndsWith(".$JoinedDomain", 'OrdinalIgnoreCase')))
  $preUser = ''
  if (-not $needCred -and -not $Credential -and $Interactive -and $AskAccount) {
    $u = [string](& $Net.Prompt "AD account that creates the groups and gMSAs (Enter = $(if ($CurrentUser) { $CurrentUser } else { 'the logged-on user' }), or type DOMAIN\user)")
    if ($u -and $u -ine $CurrentUser) { $needCred = $true; $preUser = $u }
  }
  $info = $null
  for ($i = 1; $i -le $Tries; $i++) {
    if ($needCred) {
      if (-not $Interactive) { throw 'an account on the domain is needed: run with -AdCredential (Get-Credential)' }
      $hint = if ($dom) { "@$dom" } else { '' }
      $Credential = & $Net.PromptCred "AD account on $(if ($dom) { $dom } else { 'the domain' }) that creates the groups and gMSAs (DOMAIN\user or user@domain)" $preUser
      if (-not $Credential) { throw 'no account given' }
      if ($hint -and $Credential.UserName -notmatch '[\\@]') { $Credential = New-Object Management.Automation.PSCredential("$($Credential.UserName)$hint", $Credential.Password) }
    }
    Write-GmsaInfo "signing in to $($r.Server) (ADWS 9389) as $(if ($Credential) { $Credential.UserName } else { 'the logged-on user' })"
    Write-GmsaTrace "connect: bind $($r.Server) as $(if ($Credential) { $Credential.UserName } else { '(current user)' }) (try $i)"
    try { $info = & $Net.Bind $r.Server $Credential; break }
    catch {
      Write-GmsaTrace "connect: bind failed: $($_.Exception.GetType().FullName): $($_.Exception.Message)"
      if ((Test-GmsaAuthError $_) -and $Interactive -and $i -lt $Tries) {
        if ($Credential) { $Credential = Request-GmsaPasswordAgain $Credential 'AD account' $i $_.Exception.Message; $needCred = $false; continue }   # same account: the password typed twice
        Write-GmsaFail "the domain rejected the account: $($_.Exception.Message)"; $needCred = $true; continue }
      throw
    }
  }
  if (-not $info) { throw "the domain rejected the account $Tries times" }

  # A read-only DC (given with -Server, or the only one answering) cannot take the changes apply makes.
  if ($info.PSObject.Properties.Name -contains 'ReadOnly' -and $info.ReadOnly) {
    $w = if ($Net.ContainsKey('Writable')) { [string](& $Net.Writable $info.DnsRoot) } else { '' }
    if (-not $w) { throw "$($r.Server) is a read-only domain controller (RODC) and no writable DC was found: run with -Server <writable domain controller>" }
    Write-GmsaWarn "$($r.Server) is a read-only domain controller (RODC): it refuses changes, so $w (writable) is used"
    $info = & $Net.Bind $w $Credential
    $r.Server = $w
  }

  # A typed IP works (NTLM); the DC's DNS name also allows Kerberos, so it is preferred when this
  # workstation resolves it and it answers ADWS.
  $srv = $r.Server
  if ((Test-GmsaIpAddress $srv) -and $info.HostName) {
    if ((& $Net.Address $info.HostName '') -and (& $Net.Probe $info.HostName).Adws) { Write-GmsaTrace "connect: $srv is $($info.HostName); using the name"; $srv = $info.HostName }
    else { Write-GmsaInfo "$srv is $($info.HostName); this workstation does not resolve that name, so the address is used (NTLM). For Kerberos, add the DC as this workstation's DNS server" }
  }
  Write-GmsaOk "connected to $($info.DnsRoot) ($($info.NetBIOS)) through $srv as $(if ($Credential) { $Credential.UserName } else { 'the current user' })"
  return [pscustomobject]@{ Server = $srv; Credential = $Credential; Domain = $info.DnsRoot; NetBIOS = $info.NetBIOS; Source = $r.Source }
}

# ---------------------------------------------------------------------------------------------------
# The Milestone and file-server accounts
# ---------------------------------------------------------------------------------------------------
# A bare user name is qualified with the domain's NetBIOS name (WinRM, the Management Server login and
# Register-ScheduledTask all want DOMAIN\user).
function ConvertTo-GmsaQualifiedCredential {
  param([pscredential]$Credential, [string]$NetBIOS)
  if (-not $Credential -or -not $NetBIOS -or $Credential.UserName -match '[\\@]') { return $Credential }
  return New-Object Management.Automation.PSCredential("$NetBIOS\$($Credential.UserName)", $Credential.Password)
}

function Get-GmsaMilestoneCredential {
  param([pscredential]$Credential, [string]$NetBIOS, [switch]$Interactive, [hashtable]$Net = (Get-GmsaNetLive))
  if (-not $Credential) {
    if (-not $Interactive) { throw 'the Milestone account is needed: run with -Credential (Get-Credential)' }
    $Credential = & $Net.PromptCred 'Milestone account: logs in to the Management Server as a VMS administrator (DOMAIN\user; Windows account, not stored)' ''
    if (-not $Credential) { throw 'no Milestone account given' }
  }
  return (ConvertTo-GmsaQualifiedCredential $Credential $NetBIOS)
}

# Which account is local administrator on the Milestone servers (WinRM, the worker's scheduled task, the
# SQL step on the Management Server host). Returns Credential ($null = the logged-on user) and Source.
# Default: the AD account -- the Milestone login is often an account with VMS rights only.
function Select-GmsaHostCredential {
  param([pscredential]$HostCredential, [pscredential]$Milestone, [pscredential]$Ad, [string]$NetBIOS, [switch]$Interactive, [hashtable]$Net = (Get-GmsaNetLive))
  $name = { param($c) if ($c) { $c.UserName } else { 'the logged-on user' } }
  if ($HostCredential) { $c = ConvertTo-GmsaQualifiedCredential $HostCredential $NetBIOS; return [pscustomobject]@{ Credential = $c; Source = "given ($(& $name $c))" } }
  if (-not $Interactive) { return [pscustomobject]@{ Credential = $Ad; Source = "the AD account ($(& $name $Ad)); -HostCredential to use another" } }
  Write-GmsaHeading 'Server admin account (Windows administrator on the Milestone servers)'   # like the Domain and Milestone prompts
  # A typed account name is that account (its password asked), never the default (typing DOMAIN\user here instead
  # of 'o' must not fall through to the AD account, where no password is asked and every check runs as the logged-on user).
  # An answer that is neither a letter nor an account is asked again.
  for ($try = 0; $try -lt 3; $try++) {
    $a = ([string](& $Net.Prompt "Server admin account (local administrator on the Milestone servers; WinRM and the conversion task): a = AD account $(& $name $Ad) (Enter), m = Milestone account $(& $name $Milestone), o = another account, or type DOMAIN\user")).Trim()
    if ($a -match '^(a|ad)?$') { return [pscustomobject]@{ Credential = $Ad; Source = "the AD account ($(& $name $Ad))" } }
    if ($a -match '^(m|milestone)$') { return [pscustomobject]@{ Credential = $Milestone; Source = "the Milestone account ($(& $name $Milestone))" } }
    if ($a -match '^(o|other)$' -or $a -match '[\\@]' -or $a.Length -gt 2) {
      $c = & $Net.PromptCred 'Server admin account: local administrator on the Milestone servers (DOMAIN\user; not stored)' $(if ($a -match '^(o|other)$') { '' } else { $a })
      if (-not $c) { throw 'no server admin account given' }
      $c = Confirm-GmsaDomainPassword (ConvertTo-GmsaQualifiedCredential $c $NetBIOS) 'server admin'; return [pscustomobject]@{ Credential = $c; Source = "another account ($($c.UserName))" } }
    Write-GmsaWarn "  '$a' is not a, m, o or an account name: asked again"
  }
  throw 'no server admin account chosen'
}

# Which account reaches the file servers. Returns Credential ($null = the logged-on user) and Source.
# Default: the server admin account.
function Select-GmsaFileServerCredential {
  param([pscredential]$FileServerCredential, [pscredential]$Milestone, [pscredential]$Ad, [pscredential]$HostAccount, [string]$NetBIOS, [switch]$Interactive, [hashtable]$Net = (Get-GmsaNetLive))
  $name = { param($c) if ($c) { $c.UserName } else { 'the logged-on user' } }
  if ($FileServerCredential) { $c = ConvertTo-GmsaQualifiedCredential $FileServerCredential $NetBIOS; return [pscustomobject]@{ Credential = $c; Source = "given ($(& $name $c))" } }
  if (-not $Interactive) { return [pscustomobject]@{ Credential = $HostAccount; Source = "the server admin account ($(& $name $HostAccount)); -FileServerCredential to use another" } }
  Write-GmsaHeading 'File-server account (Windows administrator on the file servers)'
  for ($try = 0; $try -lt 3; $try++) {
    $a = ([string](& $Net.Prompt "Account for the file servers holding UNC storage/archive paths: s = server admin account $(& $name $HostAccount) (Enter), a = AD account $(& $name $Ad), m = Milestone account $(& $name $Milestone), o = another account, or type DOMAIN\user")).Trim()
    if ($a -match '^(s|server)?$') { return [pscustomobject]@{ Credential = $HostAccount; Source = "the server admin account ($(& $name $HostAccount))" } }
    if ($a -match '^(a|ad)$') { return [pscustomobject]@{ Credential = $Ad; Source = "the AD account ($(& $name $Ad))" } }
    if ($a -match '^(m|milestone)$') { return [pscustomobject]@{ Credential = $Milestone; Source = "the Milestone account ($(& $name $Milestone))" } }
    if ($a -match '^(o|other)$' -or $a -match '[\\@]' -or $a.Length -gt 2) {
      $c = & $Net.PromptCred 'File-server account: administrator on the file servers holding UNC storage/archive paths (DOMAIN\user; not stored)' $(if ($a -match '^(o|other)$') { '' } else { $a })
      if (-not $c) { throw 'no file-server account given' }
      $c = Confirm-GmsaDomainPassword (ConvertTo-GmsaQualifiedCredential $c $NetBIOS) 'file-server'; return [pscustomobject]@{ Credential = $c; Source = "another account ($($c.UserName))" } }
    Write-GmsaWarn "  '$a' is not s, a, m, o or an account name: asked again"
  }
  throw 'no file-server account chosen'
}
