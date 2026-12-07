<#
  Support.ps1 -- the environment record and the sanitized support bundle.

  Support bundle (`gmsactl support`, menu 9, also written after any failed run): the run logs,
  journals, inventory, audit and plan with every organization identifier replaced by a stable token
  (DOMAIN-n, NETBIOS-n, HOST-n, USER-n, NAME-n, OU-n, CN-n, DC-n, IP-n, MAC-n, EMAIL-n, SHARE-n, SITENAME-n,
  S-1-5-21-X-X-X-<rid>). The token map stays beside the logs and is NOT in the zip, so the zip can be
  shared and the tokens still traced back locally. A final pass refuses to leave any collected identifier
  in the output. Credentials are never logged, so none can reach the bundle; password-like "name = value"
  text is redacted anyway.

  What is replaced: every host, domain, account, group, OU and recorder or pool name the run's own files
  name (inventory, plan, settings, reports, logs); this computer, its domain and the signed-in user; the
  WinRM TrustedHosts list; the notification relay and addresses; any fully qualified name under a common
  top-level domain; IPv4 and IPv6 addresses, MAC addresses, email addresses, UNC share names, AD site
  names; and every folder under a user profile except the last segment.
  Also the storage and archive names and the folders of their paths, folders below a share, the AD groups
  the audit prints, groups given on the command line, certificate subject fields (O, L, ST, E) and the
  user and workstation fields of Windows event text.
  What is NOT replaced: other local folder names, AD group descriptions, scheduled task paths, IIS pool,
  GPO, SQL instance and database names, other free text in event messages, Milestone object GUIDs,
  service and product names. Review a bundle before it leaves the organization.
#>
Set-StrictMode -Version Latest

function Test-GmsaElevated {
  try { return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { return $false }
}

# The environment of this run, for the log and the support bundle.
function Get-GmsaEnvironment {
  param([string]$Version, [string]$Build, [hashtable]$Run = @{})
  $os = $null; try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch {}
  $cs = $null; try { $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop } catch {}
  $ep = @(); try { $ep = @(Get-ExecutionPolicy -List | ForEach-Object { "$($_.Scope)=$($_.ExecutionPolicy)" }) } catch {}
  $th = ''; try { $th = [string](Get-Item WSMan:\localhost\Client\TrustedHosts -ErrorAction Stop).Value } catch {}
  $mods = @('ActiveDirectory', 'MilestonePSTools', 'SmbShare', 'PowerShellGet', 'PackageManagement' | ForEach-Object {
    $m = @(Get-Module -ListAvailable -Name $_ -ErrorAction SilentlyContinue | Sort-Object Version -Descending); if ($m) { "$_ $($m[0].Version)" } else { "$_ (missing)" } })
  $e = [ordered]@{
    gmsactl    = $Version; build = $Build
    powershell = "$($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition)"; host = [string]$Host.Name
    os         = $(if ($os) { "$($os.Caption) $($os.Version) (ProductType $($os.ProductType))" } else { [Environment]::OSVersion.VersionString })
    domainJoined = $(if ($cs) { [bool]$cs.PartOfDomain } else { $null }); computerDomain = $(if ($cs) { [string]$cs.Domain } else { '' })
    computer   = [Environment]::MachineName; user = $(try { [Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { $env:USERNAME })
    elevated   = (Test-GmsaElevated); culture = [string](Get-Culture).Name; executionPolicy = ($ep -join ', ')
    trustedHosts = $th; modules = ($mods -join ', ')
  }
  foreach ($k in $Run.Keys) { $e[$k] = $Run[$k] }
  return $e
}

# ---------------------------------------------------------------------------------------------------
# Sanitizer (pure). New-GmsaSanitizer collects the identifiers to hide; ConvertTo-GmsaSanitized
# replaces them with stable tokens; the map is kept for the local copy only.
# ---------------------------------------------------------------------------------------------------
$script:GmsaKeepNames = @('Domain Controllers', 'Computers', 'Users', 'Builtin', 'System', 'Program Data', 'Policies', 'Schema', 'Configuration',
  'Microsoft', 'ForeignSecurityPrincipals', 'Managed Service Accounts', 'Keys', 'LostAndFound', 'Infrastructure', 'NTDS Quotas', 'TPM Devices',
  'Password Settings Container', 'Sites', 'Services', 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators',
  'Domain Users', 'Domain Computers', 'SYSTEM', 'SELF', 'NT AUTHORITY', 'BUILTIN', 'Authenticated Users', 'Everyone', 'CREATOR OWNER',
  'ENTERPRISE DOMAIN CONTROLLERS', 'NetworkService', 'NETWORK SERVICE', 'LocalSystem', 'LocalService', 'LOCAL SERVICE', 'NT SERVICE',
  'ApplicationPoolIdentity', 'Performance Monitor Users', 'Remote Management Users', 'Domain Admins', 'Archive', 'Local', 'MediaDatabase')

# Top-level domains whose names are replaced even when no run file names them (file extensions such as .zip,
# .app or .mov are left out on purpose), and public names that are kept.
$script:GmsaTlds = 'com|net|org|gov|mil|edu|int|local|lan|corp|internal|intranet|home|private|us|uk|ca|au|nz|ie|de|dk|se|no|fi|nl|be|fr|es|it|ch|at|pl|eu|jp|sg|in|br|mx|za|ae|biz|info|io|co|ad|lab|test|cloud|online|site|tech|network|systems|services|city|county|state|police|army|navy|af|health|bank'
$script:GmsaKeepDomains = @('microsoft.com', 'windows.com', 'windowsupdate.com', 'live.com', 'office.com', 'msft.net', 'milestonesys.com',
  'github.com', 'githubusercontent.com', 'powershellgallery.com', 'nuget.org', 'w3.org', 'xmlsoap.org', 'dmtf.org', 'openxmlformats.org',
  'ietf.org', 'example.com', 'example.net', 'example.org', 'example.local', 'contoso.com', 'fabrikam.com', 'localhost.localdomain')

function New-GmsaSanitizer {
  param([string[]]$Domains = @(), [string[]]$NetBIOS = @(), [string[]]$Hosts = @(), [string[]]$Users = @(), [hashtable]$Paths = @{}, [string[]]$OUs = @(), [string[]]$Names = @())
  $clean = { param($a) @($a | Where-Object { $_ -and $_.Length -ge 2 } | ForEach-Object { [string]$_ } | Sort-Object -Unique | Sort-Object Length -Descending) }
  [pscustomobject]@{
    # @(): a single value must stay a list (the final pass adds the lists together)
    Domains = @(& $clean $Domains); NetBIOS = @(& $clean $NetBIOS); Hosts = @(& $clean $Hosts)
    Users = @(& $clean @($Users | ForEach-Object { $u = ($_ -split '\\')[-1]; $u; if ($u.EndsWith('$')) { $u.TrimEnd('$') } } | Where-Object { $script:GmsaKeepNames -notcontains $_ }))
    OUs = @(& $clean @($OUs | Where-Object { $script:GmsaKeepNames -notcontains $_ }))
    Names = @(& $clean @($Names | Where-Object { $script:GmsaKeepNames -notcontains $_ }))
    Paths = @($Paths.Keys | Where-Object { $_ -and $_.Length -ge 4 } | Sort-Object Length -Descending | ForEach-Object { [pscustomobject]@{ Path = $_.TrimEnd('\', '/'); Token = $Paths[$_] } })
    Map = [ordered]@{}; Count = @{}
  }
}

function Get-GmsaToken {
  param([object]$S, [string]$Kind, [string]$Value)
  $key = "$Kind|$($Value.ToLower())"
  if (-not $S.Map.Contains($key)) { if (-not $S.Count.ContainsKey($Kind)) { $S.Count[$Kind] = 0 }; $S.Count[$Kind]++; $S.Map[$key] = "$Kind-$($S.Count[$Kind])" }
  return $S.Map[$key]
}

function ConvertTo-GmsaSanitized {
  param([object]$S, [string]$Text)
  if (-not $Text) { return $Text }
  $t = $Text
  # the tool's own folders (work folder, script folder) first, in plain and JSON-escaped form
  foreach ($p in @($S.Paths)) { foreach ($form in @($p.Path, ($p.Path -replace '\\', '\\'))) { $t = [regex]::Replace($t, [regex]::Escape($form), $p.Token, 'IgnoreCase') } }
  $t = [regex]::Replace($t, '(?i)(?<![\w-])(password|passwd|pwd|pass|secret|token|apikey|api_key)(\s*["'']?\s*[:=]\s*)("[^"]*"|''[^'']*''|\S+)', '$1$2<redacted>')
  $t = [regex]::Replace($t, '(?i)(-(?:Password|Secret|Token|ApiKey|AccountPassword)\s+)("[^"]*"|''[^'']*''|\S+)', '$1<redacted>')
  # labelled fields of Windows event text: user and workstation names nothing else collects
  $t = [regex]::Replace($t, '(?im)\b(Account Name|User Name|Target User Name|Subject User Name|Workstation Name|Source Workstation|Workstation|Client Name|Caller Computer Name|Calling Station ID)(:[ \t]*)([^\s,;|"'']+)', { param($m)
    $v = $m.Groups[3].Value; if ($v -in '-', 'SYSTEM', 'ANONYMOUS', 'LOGON', 'N/A') { return $m.Value }
    $k = if ($m.Groups[1].Value -match '(?i)work|computer|station|client') { 'HOST' } else { 'USER' }
    "$($m.Groups[1].Value)$($m.Groups[2].Value)$(Get-GmsaToken $S $k ($v.TrimEnd('$')))" })
  # email addresses (before the domains, so a local part such as a person's name goes with them)
  $t = [regex]::Replace($t, '(?i)(?<![\w.%+-])[a-z0-9._%+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,}\b', { param($m) Get-GmsaToken $S 'EMAIL' $m.Value })
  # FQDNs under a known domain, then the domain itself
  foreach ($d in $S.Domains) {
    $de = [regex]::Escape($d)
    $t = [regex]::Replace($t, "(?i)\b((?:[a-z0-9-]+\.)+)$de\b", { param($m) $h = $m.Groups[1].Value.TrimEnd('.'); "$(Get-GmsaToken $S 'HOST' (($h -split '\.')[0])).$(Get-GmsaToken $S 'DOMAIN' $d)" })
    $t = [regex]::Replace($t, "(?i)\b$de\b", { param($m) Get-GmsaToken $S 'DOMAIN' $d })
  }
  # any other fully qualified name under a common top-level domain (a relay, a file server in another domain,
  # an alias), except public vendor and documentation names and .NET namespaces
  $t = [regex]::Replace($t, "(?i)(?<![\w.-])((?:[a-z0-9-]+\.)+)($script:GmsaTlds)(?![\w-]|\.[a-z0-9])", { param($m)
    $full = $m.Value; $lower = $full.ToLower()
    if ($lower -match '^(system|microsoft|videoos|asp|milestonepstools)\.' -or $lower -match '\.ps1$') { return $full }
    foreach ($k in $script:GmsaKeepDomains) { if ($lower -eq $k -or $lower.EndsWith(".$k")) { return $full } }
    $labels = @($full -split '\.')
    if ($labels.Count -eq 2) { return Get-GmsaToken $S 'DOMAIN' $full }
    "$(Get-GmsaToken $S 'HOST' $labels[0]).$(Get-GmsaToken $S 'DOMAIN' (($labels[1..($labels.Count - 1)]) -join '.'))" })
  # AD site names ("located by the Windows DC locator in site <name>")
  $t = [regex]::Replace($t, '(?i)\b(in site|site:|Site=)(\s*)([^\s,;)''"|]+)', { param($m) "$($m.Groups[1].Value)$($m.Groups[2].Value)$(Get-GmsaToken $S 'SITENAME' $m.Groups[3].Value)" })
  # names that embed host names (groups, failover groups, recorder names) before the hosts themselves
  foreach ($n in $S.Names) { $t = [regex]::Replace($t, "(?i)(?<![\w-])$([regex]::Escape($n))(?![\w-])", { param($m) Get-GmsaToken $S 'NAME' $n }) }
  # distinguished-name components
  # certificate subject fields that can name the organization or its town
  $t = [regex]::Replace($t, '(?i)(?<![\w-])(O|L|ST|S|E)=((?:\\.|[^,=\\"\r\n|`;)\]])+?)(?=\s*,\s*[A-Z]{1,2}=|$|["\r\n|`;)\]])', { param($m)
    "$($m.Groups[1].Value)=$(Get-GmsaToken $S 'ORG' $m.Groups[2].Value.Trim())" })
  $t = [regex]::Replace($t, '(?i)\b(?:(DC)=([a-z0-9-]+)|(OU|CN)=((?:\\\\.|\\.|[^,=\\"\r\n|`:;)\]])+))', { param($m)
    if ($m.Groups[1].Success) { return "DC=$(Get-GmsaToken $S 'DC' $m.Groups[2].Value)" }
    $k = $m.Groups[3].Value.ToUpper(); $raw = $m.Groups[4].Value; $v = $raw.Trim(); $pad = $raw.Substring($raw.TrimEnd().Length)
    if ($script:GmsaKeepNames -contains $v) { return $m.Value }
    if ($k -eq 'CN' -and @($S.Hosts | Where-Object { $_ -ieq $v }).Count) { return "CN=$(Get-GmsaToken $S 'HOST' $v)$pad" }
    "$k=$(Get-GmsaToken $S $k $v)$pad" })
  # DOMAIN\name (one or two backslashes: plain text and JSON)
  foreach ($n in $S.NetBIOS) {
    $ne = [regex]::Escape($n)
    $keep = (@($script:GmsaKeepNames | Sort-Object Length -Descending | ForEach-Object { [regex]::Escape($_) }) -join '|')
    $t = [regex]::Replace($t, "(?i)\b$ne(\\{1,2})((?:$keep)(?![\w-])|[^\s'"",;:\]\)\|]+)", { param($m)
      $who = $m.Groups[2].Value; $nb = Get-GmsaToken $S 'NETBIOS' $n
      if (@($script:GmsaKeepNames | Where-Object { $_ -ieq $who }).Count) { return "$nb$($m.Groups[1].Value)$who" }
      "$nb$($m.Groups[1].Value)$(Get-GmsaToken $S 'USER' $who)" })
  }
  # hosts before the bare NetBIOS name: a host named <NETBIOS>-REC-01 must be replaced whole
  foreach ($h in $S.Hosts) { $t = [regex]::Replace($t, "(?i)(?<![\w-])$([regex]::Escape($h))(?![\w-])", { param($m) Get-GmsaToken $S 'HOST' $h }) }
  foreach ($n in $S.NetBIOS) { $t = [regex]::Replace($t, "(?i)(?<![a-z0-9])$([regex]::Escape($n))(?![a-z0-9])", { param($m) Get-GmsaToken $S 'NETBIOS' $n }) }
  foreach ($o in $S.OUs) { $t = [regex]::Replace($t, "(?i)(?<![\w-])$([regex]::Escape($o))(?![\w-])", { param($m) Get-GmsaToken $S 'OU' $o }) }
  foreach ($u in $S.Users) { $t = [regex]::Replace($t, "(?i)(?<![\w-])$([regex]::Escape($u))(?![\w-])", { param($m) Get-GmsaToken $S 'USER' $u }) }
  $t = [regex]::Replace($t, '\bS-1-5-21-\d+-\d+-\d+', 'S-1-5-21-X-X-X')
  $t = [regex]::Replace($t, '(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|[1-9])\.)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){2}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.]*\d)', { param($m)
    if ($m.Value -in '0.0.0.0', '127.0.0.1', '255.255.255.255') { return $m.Value }; Get-GmsaToken $S 'IP' $m.Value })
  # IPv6 (full or compressed; loopback kept) and MAC addresses
  $t = [regex]::Replace($t, '(?i)(?<![\w:.])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,7}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6})?|::(?:[0-9a-f]{1,4}:){0,6}[0-9a-f]{1,4})(?:%\w+)?(?![\w:])', { param($m)
    if ($m.Value -eq '::1') { return $m.Value }; Get-GmsaToken $S 'IP' $m.Value })
  $t = [regex]::Replace($t, '(?i)(?<![\w:-])[0-9a-f]{2}([:-])[0-9a-f]{2}(?:\1[0-9a-f]{2}){4}(?![\w:-])', { param($m) Get-GmsaToken $S 'MAC' $m.Value })
  $t = [regex]::Replace($t, '(?i)(?<![\w:\\])(\\{4}|\\{2})([a-z0-9][a-z0-9.-]*)(\\{1,2})', { param($m) if ($m.Groups[2].Value -match '^(HOST|DOMAIN|IP)-\d+') { return $m.Value }; "$($m.Groups[1].Value)$(Get-GmsaToken $S 'HOST' $m.Groups[2].Value)$($m.Groups[3].Value)" })
  # the share name after a server (\\HOST-n\<share>): share names often carry the organization or a site
  $t = [regex]::Replace($t, '(?i)(?<![\w:\\])(\\{4}|\\{2})((?:HOST|IP)-\d+(?:\.DOMAIN-\d+)?)(\\{1,2})([^\\/\r\n"''|,;:)\]<>*?]+?(?=\\)|[^\\/\s"''|,;:)\]<>*?]+)', { param($m)
    $sh = $m.Groups[4].Value
    if ($sh -match '^([a-z]\$|ADMIN\$|IPC\$|print\$|SYSVOL|NETLOGON)$') { return $m.Value }
    "$($m.Groups[1].Value)$($m.Groups[2].Value)$($m.Groups[3].Value)$(Get-GmsaToken $S 'SHARE' $sh)" })
  # folders below a share, one at a time (a folder name with spaces only when another separator follows)
  $rxFolder = '(?i)((?:HOST|IP)-\d+(?:\.DOMAIN-\d+)?(\\{1,2})SHARE-\d+(?:\2(?:HOST|IP|FOLDER|NAME|USER)-\d+)*)\2(?!(?:HOST|IP|FOLDER|NAME|USER)-\d+(?:\\|$|[\s"''|,;:)\]]))([^\\/\r\n"''|,;:<>*?]+?(?=\\)|[^\\/\s"''|,;:)\]<>*?]+)'
  for ($i = 0; $i -lt 32 -and [regex]::IsMatch($t, $rxFolder); $i++) {
    $t = [regex]::Replace($t, $rxFolder, { param($m) "$($m.Groups[1].Value)$($m.Groups[2].Value)$(Get-GmsaToken $S 'FOLDER' $m.Groups[3].Value)" })
  }
  # anything under a user profile: folder names there can name the organization (a OneDrive business
  # folder is "OneDrive - <organization>"). Keep only the last segment (the file).
  $t = [regex]::Replace($t, '(?i)OneDrive - [^\\/"''\r\n|]+', 'OneDrive - ORG')
  $t = [regex]::Replace($t, '(?i)[a-z]:(\\{1,2})Users\1[^"''\r\n|<>]*', { param($m)
    $sep = $m.Groups[1].Value; $parts = @($m.Value -split [regex]::Escape($sep))
    $last = $parts[-1]; if ($parts.Count -le 4) { return "<PROFILE>$sep$last" }
    "<PROFILE>$sep...$sep$last" })
  $t = [regex]::Replace($t, '(/home/|/Users/)([^/\s"'']+)', '$1USER')
  # final pass: no collected identifier may survive
  foreach ($v in @($S.Domains + $S.NetBIOS + $S.Hosts + $S.Users + $S.OUs + $S.Names)) {
    if ($v.Length -ge 3) { $t = [regex]::Replace($t, "(?i)(?<![a-z0-9])$([regex]::Escape($v))(?![a-z0-9])", '[REDACTED]') }
  }
  return $t
}

# Identifiers to hide: every host, account, group and name in the run outputs, plus this machine.
$script:GmsaIdHosts = @('Host', 'ManagementServer', 'Failover', 'Partner', 'Recorder', 'Covers', 'Members', 'PoolMembers', 'Computer', 'Target', 'Server', 'FileServer', 'Dc')
$script:GmsaIdFqdns = @('ManagementFqdn', 'Fqdn')
$script:GmsaIdUsers = @('StartName', 'Identity', 'Account', 'From', 'Gmsa', 'OldAccounts', 'NetworkIdentities', 'User')
$script:GmsaIdNames = @('Group', 'Groups', 'Pool', 'OperatorGroup', 'LogonRightGroup', 'Grantee', 'Share')
$script:GmsaKeepFolders = @('MediaDatabase', 'Milestone', 'ProgramData', 'Program Files', 'Program Files (x86)', 'Windows', 'Video', 'Videos',
  'Storage', 'Archive', 'Archives', 'Recordings', 'Recording', 'Data', 'Local', 'Live', 'Default', 'Temp', 'Users', 'Public', 'Shared')
$script:GmsaIdAliases = @('Aliases', 'Alias', 'AliasNames', 'Spns', 'Spn')
# a name that may be a full name: its first label is a host, the rest a domain
function Add-GmsaHostName { param([hashtable]$Bag, [string]$Name)
  $n = $Name.Trim().TrimStart('\').TrimEnd('$')
  if (-not $n -or $n -match '[:\\/ *]' -or (Test-GmsaIpAddress $n)) { return }
  $Bag.Hosts += ($n -split '\.')[0]; if ($n -match '^[^.]+\.(.+\..+)$') { $Bag.Domains += $Matches[1] }
}
function Add-GmsaIdentifiers {
  param([object]$Node, [hashtable]$Bag, [string]$Parent = '')
  if ($null -eq $Node) { return }
  if ($Node -is [string]) { return }
  if ($Node -is [System.Collections.IEnumerable] -and $Node -isnot [System.Collections.IDictionary]) { foreach ($x in $Node) { Add-GmsaIdentifiers $x $Bag $Parent }; return }
  if ($Node -isnot [pscustomobject]) { return }
  foreach ($p in $Node.PSObject.Properties) {
    $vals = @(); foreach ($v in @($p.Value)) { if ($v -is [string] -and $v) { $vals += $v } }
    $name = $p.Name
    if ($name -eq 'Name' -and $Parent -in 'Pools', 'Recorders', 'Storage', 'Archives') { $Bag.Names += $vals }
    elseif ($name -eq 'Path' -and $Parent -in 'Storage', 'Archives') {
      # the folders of a recording or archive path (E:\<org>\<site>\...), except the usual ones
      foreach ($v in $vals) { foreach ($seg in @($v -split '[\\/]')) { if ($seg.Length -ge 3 -and $seg -notmatch '^[a-z]:$|\$$' -and $script:GmsaKeepFolders -notcontains $seg) { $Bag.Names += $seg } } } }
    elseif ($name -eq 'Domain') { $Bag.NetBIOS += $vals }
    elseif ($name -eq 'DnsDomain') { $Bag.Domains += $vals }
    elseif ($script:GmsaIdFqdns -contains $name) { foreach ($v in $vals) { $Bag.Hosts += ($v -split '\.')[0]; if ($v -match '^[^.]+\.(.+\..+)$') { $Bag.Domains += $Matches[1] } } }
    elseif ($script:GmsaIdHosts -contains $name) { foreach ($v in $vals) { foreach ($h in ($v -split '[;,]')) { $h = $h.Trim().TrimStart('\').TrimEnd('$'); if ($h -and $h -notmatch '[:\\/ ]') { $Bag.Hosts += ($h -split '\.')[0] } } } }
    elseif ($script:GmsaIdAliases -contains $name) {
      # 'alias=server', 'HTTP/alias.domain:80', or a plain name
      foreach ($v in $vals) { foreach ($part in @($v -split '=')) { $n = (($part -split '/')[-1] -split ':')[0]; Add-GmsaHostName $Bag $n } } }
    elseif ($script:GmsaIdUsers -contains $name) { foreach ($v in $vals) { if ($v -match '^([^\\]+)\\(.+)$' -and $Matches[1] -notmatch '^(NT AUTHORITY|NT SERVICE|BUILTIN|IIS APPPOOL|\.)$') { $Bag.NetBIOS += $Matches[1] }; $Bag.Users += $v } }
    elseif ($script:GmsaIdNames -contains $name) { $Bag.Names += $vals }
    if ($p.Value -and $p.Value -isnot [string]) { Add-GmsaIdentifiers $p.Value $Bag $name }
  }
}
function Get-GmsaKnownIdentifiers {
  param([string]$LogDir, [hashtable]$Extra = @{}, [hashtable]$Paths = @{})
  $bag = @{ Domains = @(); NetBIOS = @(); Hosts = @(); Users = @(); Names = @() }
  foreach ($pat in '*.inventory.json', '*.plan.json') {
    foreach ($f in @(Get-ChildItem -Path $LogDir -Filter $pat -File -ErrorAction SilentlyContinue)) {
      try { Add-GmsaIdentifiers (Get-Content -Raw $f.FullName | ConvertFrom-Json) $bag } catch { Write-GmsaTrace "identifiers: $($f.Name) unreadable: $($_.Exception.Message)" }
    }
  }
  # remembered choices: the operator and logon-right groups, accepted file servers, failover members, aliases
  foreach ($f in @(Get-ChildItem -Path $LogDir -Filter '*.settings.json' -File -ErrorAction SilentlyContinue)) {
    try { $j = Get-Content -Raw $f.FullName | ConvertFrom-Json
      foreach ($k in 'OperatorGroup', 'LogonRightGroup') { if ($j.PSObject.Properties[$k] -and $j.$k) { $bag.Names += (([string]$j.$k) -split '\\')[-1] } }
      foreach ($k in 'AcceptedFileServers', 'GapHosts', 'BuiltInHosts', 'NetSvc', 'FailoverMembers') { if ($j.PSObject.Properties[$k]) { foreach ($v in @($j.$k)) { foreach ($n in @(([string]$v) -split '[=;,]')) { Add-GmsaHostName $bag $n } } } }
      if ($j.PSObject.Properties['AliasNames']) { foreach ($v in @($j.AliasNames)) { foreach ($n in @(([string]$v) -split '=')) { Add-GmsaHostName $bag $n } } }
    } catch { Write-GmsaTrace "identifiers: $($f.Name) unreadable: $($_.Exception.Message)" }
  }
  # the notification relay, and the WinRM TrustedHosts list of this computer
  foreach ($n in @($Extra['SmtpServer'])) { if ($n) { Add-GmsaHostName $bag ([string]$n) } }
  foreach ($n in @(([string]$Extra['TrustedHosts']) -split ',')) {
    $n = $n.Trim(); if (-not $n -or $n -eq '*' -or $n -eq '<local>') { continue }
    if ($n -match '^\*\.(.+\..+)$') { $bag.Domains += $Matches[1] } elseif ($n -notmatch '\*') { Add-GmsaHostName $bag $n }
  }
  $bag.Domains += @($env:USERDNSDOMAIN, $Extra['Domain']); $bag.NetBIOS += @($env:USERDOMAIN, $Extra['NetBIOS'])
  $bag.Hosts += @($env:COMPUTERNAME, [Environment]::MachineName, $Extra['ManagementServer'])
  # Every server name in its short form too, and the names the work folder's own files carry (a journal is
  # created before any inventory exists, so its file name and contents name the Management Server)
  $named = @($Extra['ManagementServer'])
  $msFile = Join-Path $LogDir 'management-server.txt'
  if (Test-Path $msFile) { $named += @(Get-Content $msFile -ErrorAction SilentlyContinue | Where-Object { $_ }) }
  foreach ($f in @(Get-ChildItem -Path $LogDir -File -ErrorAction SilentlyContinue)) {
    if ($f.Name -match '^(.+?)\.(journal\.jsonl|inventory\.json|plan\.json|audit\.csv|settings\.json|winrm-diagnosis\.md|change-report\.md|\d{8}-\d{6}\.change-report\.md)$' -and $Matches[1] -notmatch '^gmsactl') { $named += $Matches[1] }
  }
  foreach ($n in @($named | Where-Object { $_ -and -not (Test-GmsaIpAddress ([string]$_)) })) {
    $bag.Hosts += (([string]$n) -split '\.')[0]
    if (([string]$n) -match '^[^.]+\.(.+\..+)$') { $bag.Domains += $Matches[1] }
  }
  # the registration and Kerberos reports name servers and accounts the inventory does not know: domain
  # controllers, accounts with SPNs, ticket clients
  # the ntlm reports name NTLM sources (workstations) and accounts nothing else knows
  $ntlmCsv = @(Get-ChildItem -Path $LogDir -Filter 'gmsactl-ntlm-*.csv' -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'gmsactl-ntlm-history.csv' } | ForEach-Object { $_.Name })
  foreach ($csv in @('gmsactl-kerberos.csv', 'gmsactl-registration.csv', 'gmsactl-kerberos-ciphers.csv', 'gmsactl-accounts.csv', 'gmsactl-hostaccess.csv') + $ntlmCsv) {
    $cp = Join-Path $LogDir $csv; if (-not (Test-Path $cp)) { continue }
    try { foreach ($r in @(Import-Csv $cp)) {
      foreach ($col in 'Server', 'Dc') { if ($r.PSObject.Properties.Name -contains $col) { $v = [string]$r.$col; if ($v -and $v -notmatch '^\(' -and -not (Test-GmsaIpAddress $v)) { $bag.Hosts += ($v -split '\.')[0] } } }
      if ($csv -like 'gmsactl-ntlm-*' -and $r.PSObject.Properties.Name -contains 'Source') { foreach ($v in @(([string]$r.Source) -split '[;,]\s*|\s+\(|\)')) { $v = $v.Trim(); if ($v -and $v -match '^[A-Za-z][A-Za-z0-9.-]*$' -and $v -notmatch '^(itself|source)$') { $bag.Hosts += ($v -split '\.')[0]; if ($v -match '^[^.]+\.(.+\..+)$') { $bag.Domains += $Matches[1] } } } }
      foreach ($col in 'Account', 'OldAccount', 'UsedAccount') { if ($r.PSObject.Properties.Name -contains $col) { $v = ([string]$r.$col -split '@')[0]
        if ($v -match '^([^\\]+)\\(.+)$') { $bag.NetBIOS += $Matches[1]; $v = $Matches[2] }
        if ($v) { $bag.Users += $v } } }
    } } catch { Write-GmsaTrace "identifiers: $csv unreadable: $($_.Exception.Message)" }
  }
  # every host a run contacted is traced as "target: <name> -> <full name>" (a discover that stopped before writing
  # the inventory has no other record of them)
  foreach ($lf in @(Get-ChildItem -Path $LogDir -Filter 'gmsactl.*.log' -File -ErrorAction SilentlyContinue)) {
    foreach ($m in @(Select-String -LiteralPath $lf.FullName -Pattern 'target: (\S+) -> (\S+)' -AllMatches -ErrorAction SilentlyContinue)) {
      foreach ($g in @($m.Matches)) { foreach ($n in @($g.Groups[1].Value, $g.Groups[2].Value)) {
        if ($n -and -not (Test-GmsaIpAddress $n)) { $bag.Hosts += ($n -split '\.')[0]; if ($n -match '^[^.]+\.(.+\..+)$') { $bag.Domains += $Matches[1] } } } } }
  }
  # AD group memberships printed by audit ("AD: ...; groups=a,b"), and groups given on the command line
  foreach ($lf in @(Get-ChildItem -Path $LogDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'gmsactl.*.log' -or $_.Name -like '*.journal.jsonl' })) {
    foreach ($m in @(Select-String -LiteralPath $lf.FullName -Pattern 'groups=([^;\r\n"]+)' -AllMatches -ErrorAction SilentlyContinue)) {
      foreach ($g in @($m.Matches)) { foreach ($n in @($g.Groups[1].Value -split ',')) { $n = ($n.Trim() -split '\\')[-1]; if ($n) { $bag.Names += $n } } } }
    foreach ($m in @(Select-String -LiteralPath $lf.FullName -Pattern '"-(LogonRightGroup|AcceptFileServerGroup|OperatorGroup)",\s*"([^"]+)"' -AllMatches -ErrorAction SilentlyContinue)) {
      foreach ($g in @($m.Matches)) { foreach ($n in @($g.Groups[2].Value -split ',')) { $n = (($n.Trim() -replace '\\\\', '\') -split '\\')[-1]; if ($n -and $n -ne 'skip') { $bag.Names += $n } } } }
  }
  foreach ($srv in @($Extra['Server'])) { if ($srv -and -not (Test-GmsaIpAddress ([string]$srv))) { $bag.Hosts += (([string]$srv) -split '\.')[0]; if (([string]$srv) -match '^[^.]+\.(.+\..+)$') { $bag.Domains += $Matches[1] } } }
  $bag.Users += @($env:USERNAME, $env:USER) + @($Extra['Users'])
  foreach ($u in @($Extra['Users'])) { if ($u -and ([string]$u) -match '^([^\\]+)\\') { $bag.NetBIOS += $Matches[1] } elseif ($u -and ([string]$u) -match '@(.+\..+)$') { $bag.Domains += $Matches[1] } }
  $hosts = @($bag.Hosts | Where-Object { $_ -and -not (Test-GmsaIpAddress ([string]$_)) })
  $users = @($bag.Users | Where-Object { $_ } | ForEach-Object { ([string]$_ -split '@')[0] })
  return New-GmsaSanitizer -Domains @($bag.Domains | Where-Object { $_ }) -NetBIOS @($bag.NetBIOS | Where-Object { $_ -and $_ -ne $env:COMPUTERNAME }) -Hosts $hosts -Users $users -Paths $Paths -Names @($bag.Names | Where-Object { $_ })
}

# Zip of sanitized copies; returns the zip path. The token map is written beside it, outside the zip.
function New-GmsaSupportBundle {
  param([string]$WorkDir, [System.Collections.IDictionary]$Environment = @{}, [hashtable]$Extra = @{}, [int]$Logs = 10, [string]$ScriptDir = '')
  $logDir = Get-GmsaLogDir $WorkDir
  $out = Join-Path $logDir 'support'; if (-not (Test-Path $out)) { New-Item -ItemType Directory $out -Force | Out-Null }
  $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
  $stage = Join-Path ([IO.Path]::GetTempPath()) ("gmsactl-support-" + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory $stage | Out-Null
  try {
    $paths = @{}; $paths[(Resolve-Path $WorkDir).Path] = '<WORKDIR>'; if ($ScriptDir) { $paths[$ScriptDir] = '<SCRIPTDIR>' }
    $x = @{} + $Extra
    if ($Environment.Contains('trustedHosts')) { $x['TrustedHosts'] = [string]$Environment['trustedHosts'] }
    foreach ($d in @($WorkDir, $logDir, $ScriptDir)) {
      if (-not $d) { continue }; $nf = Join-Path $d 'gmsactl-notify.psd1'
      if (Test-Path $nf) { try { $x['SmtpServer'] = @($x['SmtpServer']) + @([string](Import-PowerShellDataFile $nf).SmtpServer) } catch { Write-GmsaTrace "identifiers: notify settings unreadable: $($_.Exception.Message)" } }
    }
    $s = Get-GmsaKnownIdentifiers -LogDir $logDir -Extra $x -Paths $paths
    $files = @()
    $files += @(Get-ChildItem $logDir -Filter '*.log' -File | Sort-Object LastWriteTime -Descending | Select-Object -First $Logs)
    foreach ($pat in '*.journal.jsonl', '*.inventory.json', '*.audit.csv', '*.plan.json', '*.change-report.md', 'gmsactl-status.csv', 'gmsactl-fileservers.csv', 'gmsactl-accounts.csv', 'gmsactl-registration.csv', 'gmsactl-kerberos.csv', 'gmsactl-kerberos-ciphers.csv', 'gmsactl-hostaccess.csv', 'gmsactl-ntlm-*.csv') { $files += @(Get-ChildItem $logDir -Filter $pat -File) }
    foreach ($f in $files) {
      Set-Content -Path (Join-Path $stage (ConvertTo-GmsaSanitized $s $f.Name)) -Value (ConvertTo-GmsaSanitized $s (Get-Content -Raw $f.FullName)) -Encoding UTF8
    }
    $envText = (@($Environment.Keys | ForEach-Object { "{0,-16} {1}" -f $_, $Environment[$_] }) -join "`r`n")
    Set-Content -Path (Join-Path $stage 'environment.txt') -Value (ConvertTo-GmsaSanitized $s $envText) -Encoding UTF8
    Set-Content -Path (Join-Path $stage 'README.txt') -Value @"
gmsactl support bundle, $stamp. Organization identifiers are replaced by tokens (DOMAIN-n, NETBIOS-n,
HOST-n, USER-n, NAME-n, OU-n, ORG-n, IP-n, MAC-n, EMAIL-n, SHARE-n, FOLDER-n, SITENAME-n). The token map is
on the computer that made this bundle: gmsactl-logs\support\gmsactl-support-$stamp.map.json (not
included). No credential is ever logged. Not replaced, so review before sharing: local folder names
other than recording and archive paths, AD group descriptions, scheduled task paths, IIS application
pool names, GPO names, SQL instance and database names, and free text in Windows event messages.
"@ -Encoding UTF8
    $zip = Join-Path $out "gmsactl-support-$stamp.zip"
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force
    $map = [ordered]@{}; foreach ($k in $s.Map.Keys) { $map[$s.Map[$k]] = ($k -split '\|', 2)[1] }
    $map | ConvertTo-Json | Set-Content -Path (Join-Path $out "gmsactl-support-$stamp.map.json") -Encoding UTF8
    return $zip
  } finally { Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue }
}
