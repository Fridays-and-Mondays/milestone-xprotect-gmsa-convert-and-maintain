<#
  Planner.ps1 -- gmsactl's decision logic. PURE: no network, AD, WinRM or file-system calls, so every
  rule here is unit-tested (tests/Gmsactl.Tests.ps1) without a Milestone deployment.

  Input is the inventory object written by 'discover' (see README "Inventory"); output is the plan:
  per-host decisions, file-server grants that MATCH the outgoing account's existing rights, and an
  ordered step list.

  Rules encoded here:
    * Only Recording Servers and Failover Recorders are converted. Every other role (Management Server,
      Event/Log Server, Mobile Server, API Gateway, ...) is audited only.
    * A recorder that shares a host with the Management Server is never converted (the management
      core cannot run as a gMSA; a co-located recorder cannot self-register under one).
    * A host is converted only when its Milestone services run as a USER account (domain or local).
      Built-in accounts (NETWORK SERVICE, LocalSystem) are reported, unless -IncludeBuiltIn.
    * File-server rights are granted BEFORE any service changes, and mirror what the outgoing account
      already has on that share and folder (the outgoing account's rights are kept).
    * Failover recorders are converted before the primaries they cover.
    * Pool-covered primaries are taken offline in waves no larger than the pool can cover
      (pool members minus a reserve kept for real outages).
#>
Set-StrictMode -Version Latest

$script:MilestoneServicePattern = 'Milestone XProtect*'
$script:ConvertRoles = @('RecordingServer', 'FailoverRecorder')

# ---------------------------------------------------------------------------------------------------
# gMSA naming. MUST stay stable: a host converted by an earlier run must get the same account again, so the
# prefix is saved per Management Server (<ms>.settings.json, GmsaPrefix) and earlier prefixes are kept.
#   <prefix><hostname, letters and digits only, lowercase>$   when <= 15 chars (the AD sAMAccountName cap),
#   else <prefix><first 11-len(prefix) chars><4 hex of SHA-256(full hostname)>$
# Separators in host names (- _ .) are dropped. The prefix is 1-6 lowercase letters and digits, starting
# with a letter (default 'sa').
# ---------------------------------------------------------------------------------------------------
$script:GmsaNamePrefix = 'sa'
$script:GmsaEarlierPrefixes = @()
function Test-GmsaNamePrefix { param([string]$Prefix) return ([string]$Prefix -cmatch '^[a-z][a-z0-9]{0,5}$') }
function Get-GmsactlGmsaName {
  param([string]$Server, [string]$Prefix = $script:GmsaNamePrefix)
  if (-not (Test-GmsaNamePrefix $Prefix)) { throw "gMSA name prefix '$Prefix': 1 to 6 lowercase letters and digits, starting with a letter" }
  $short = ($Server -split '\.')[0].ToLower()
  $san   = $short -replace '[^a-z0-9]', ''
  $name  = "$Prefix$san"
  if ($name.Length -le 15) { return "$name`$" }
  $full = $Server.ToLower()
  $sha  = [System.Security.Cryptography.SHA256]::Create()
  try   { $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($full)) } finally { $sha.Dispose() }
  $hash4 = (($bytes | ForEach-Object { $_.ToString('x2') }) -join '').Substring(0, 4)
  $part  = $san.Substring(0, [Math]::Min(11 - $Prefix.Length, $san.Length))
  return "$Prefix$part$hash4`$"
}
function Get-GmsactlGroupName { param([string]$Server, [string]$Prefix) return "$Prefix-$(($Server -split '\.')[0])" }

function Get-GmsaShortName { param([string]$Name) return (($Name -split '\.')[0]).ToUpper() }
# Key for a UNC server name: \\FS01 and \\fs01.corp.example are the same file server; an IP address stays whole.
function Get-GmsaServerKey { param([string]$Name) $ip = $null; if ([Net.IPAddress]::TryParse($Name, [ref]$ip)) { return $Name }; return (Get-GmsaShortName $Name) }

# ---------------------------------------------------------------------------------------------------
# Account classification of a service StartName.
#   BuiltIn    LocalSystem, NT AUTHORITY\SYSTEM|NETWORK SERVICE|LOCAL SERVICE
#   Virtual    NT SERVICE\<name>
#   Managed    <domain>\<name>$  (gMSA or sMSA)
#   LocalUser  .\user or <thishost>\user
#   DomainUser <domain>\user or user@domain
# ---------------------------------------------------------------------------------------------------
function Get-GmsaAccountKind {
  param([string]$StartName, [string]$HostName = '')
  if (-not $StartName) { return 'Unknown' }
  $s = $StartName.Trim()
  if ($s -match '^(LocalSystem|NetworkService|LocalService|ApplicationPoolIdentity|\.\\LocalSystem)$') { return 'BuiltIn' }
  if ($s -match '^NT AUTHORITY\\(SYSTEM|NETWORK ?SERVICE|LOCAL ?SERVICE)$') { return 'BuiltIn' }
  if ($s -match '^NT SERVICE\\') { return 'Virtual' }
  if ($s -match '\$$') { return 'Managed' }
  if ($s -match '^\.\\') { return 'LocalUser' }
  if ($s -match '^([^\\]+)\\') {
    $dom = $Matches[1]
    if ($HostName -and ($dom -ieq (Get-GmsaShortName $HostName))) { return 'LocalUser' }
    return 'DomainUser'
  }
  if ($s -match '@') { return 'DomainUser' }
  return 'Unknown'
}
function Test-GmsaUserKind { param([string]$Kind) return ($Kind -in 'DomainUser', 'LocalUser') }

# The identity a file server sees when this service account reaches a share: a user account is itself;
# NETWORK SERVICE / LocalSystem reach the network as the computer account DOMAIN\HOST$.
function Get-GmsaNetworkIdentity {
  param([string]$StartName, [string]$HostName, [string]$Domain)
  $kind = Get-GmsaAccountKind $StartName $HostName
  if ($kind -eq 'BuiltIn' -and $StartName -notmatch 'LOCAL ?SERVICE') { return "$Domain\$(Get-GmsaShortName $HostName)`$" }
  return $StartName
}

function Get-GmsaMilestoneServices {
  param([object]$HostRec)
  if (-not $HostRec -or -not ($HostRec.PSObject.Properties.Name -contains 'Services')) { return @() }
  return @($HostRec.Services | Where-Object { $_.DisplayName -like $script:MilestoneServicePattern })
}

# Kerberos service principal names (SPNs) the Milestone services use, per the XProtect administrator
# manual ("Kerberos authentication (explained)"): VideoOS/<host name>:<port> and VideoOS/<FQDN>:<port>,
# registered on the account that runs the service. Ports are Milestone's defaults. The Management Server's
# IIS port (80) belongs to the IIS application pool identity and is reported by audit only.
$script:GmsaSpnPorts = [ordered]@{
  'Milestone XProtect Management Server'     = 8080
  'Milestone XProtect Data Collector Server' = 7609
  'Milestone XProtect Failover Server'       = 8990
  'Milestone XProtect Event Server'          = 22331
  'Milestone XProtect LPR Server'            = 22334
}

# The VideoOS SPNs one host needs, one entry per Milestone service that has a port in the table:
# [pscustomobject]@{ Service; Port; Account (StartName); Spns = @(short, fqdn) }, names in lower case.
function Get-GmsaHostSpns {
  param([object]$HostRec, [string]$DnsDomain)
  $short = (Get-GmsaShortName ([string]$HostRec.Host)).ToLower()
  $fqdn = ''
  if ($HostRec.PSObject.Properties.Name -contains 'Fqdn' -and [string]$HostRec.Fqdn -like '*.*' -and -not (Test-GmsaLooksLikeIp ([string]$HostRec.Fqdn))) { $fqdn = ([string]$HostRec.Fqdn).ToLower() }
  elseif ([string]$HostRec.Host -like '*.*' -and -not (Test-GmsaLooksLikeIp ([string]$HostRec.Host))) { $fqdn = ([string]$HostRec.Host).ToLower() }
  elseif ($DnsDomain) { $fqdn = "$short.$($DnsDomain.ToLower())" }
  $out = @()
  foreach ($svc in @(Get-GmsaMilestoneServices $HostRec)) {
    if (-not $script:GmsaSpnPorts.Contains([string]$svc.DisplayName)) { continue }
    $port = $script:GmsaSpnPorts[[string]$svc.DisplayName]
    $names = @("VideoOS/${short}:$port"); if ($fqdn) { $names += "VideoOS/${fqdn}:$port" }
    # the host's other names in use (discover, lib/Aliases.ps1): clients that reach it by an alias ask for that name
    foreach ($a in @(Get-GmsaAliasSpnNames $HostRec)) { $names += "VideoOS/${a}:$port" }
    $out += [pscustomobject]@{ Service = [string]$svc.DisplayName; Port = $port; Account = [string]$svc.StartName; Spns = $names }
  }
  return $out
}
# "Log on as a service" for a host's gMSA (a GPO defining the right without the gMSA takes the worker's local
# grant away at the next refresh; every later start then fails, event 7041). Pure: from the inventory's
# LogonRight facts (discover). Returns $null when nothing is needed (no GPO defines the right, the list holds NT
# SERVICE\ALL SERVICES, or the gMSA is already covered), else how the old account holds it:
#   Groups  domain groups in the policy's list the old account is in -> the plan adds the gMSA to them
#   Direct  the old account is listed by name -> only the policy's owner can add the gMSA (warning)
# a dedicated wave's failovers: "PARTNER" for one primary, "A -> AF, B -> BF" for several (pairs share a wave)
function Get-GmsaWavePartners { param([object]$Detail)
  $l = @(@($Detail.Primaries) | ForEach-Object { $pt = if ($_ -is [Collections.IDictionary]) { if ($_.Contains('Partner') -and $_['Partner']) { [string]$_['Partner'] } else { [string]$Detail.Partner } } elseif ($_.PSObject.Properties.Name -contains 'Partner' -and $_.Partner) { [string]$_.Partner } else { [string]$Detail.Partner }; "$($_.Host) -> $pt" })
  if ($l.Count -le 1 -and $Detail.Partner) { return [string]$Detail.Partner }
  return ($l -join ', ')
}
function Get-GmsaLogonRightNeed { param([object]$HostRec, [string]$Gmsa, [string[]]$OldAccounts)
  if (-not $HostRec -or $HostRec.PSObject.Properties.Name -notcontains 'LogonRight' -or -not $HostRec.LogonRight) { return $null }
  $lr = $HostRec.LogonRight
  if (-not $lr.AllowGpo) { return $null }
  # the policy's own list when known (a local grant shows in the effective list only until the next refresh)
  $allow = if ($lr.PSObject.Properties.Name -contains 'GpoAllow' -and @($lr.GpoAllow).Count) { @($lr.GpoAllow) } else { @($lr.Allow) }
  if ($allow -contains 'S-1-5-80-0') { return $null }
  $ids = { param($x) @(@([string]$x.Sid) + @(if ($x.PSObject.Properties.Name -contains 'GroupSids') { @($x.GroupSids) }) | Where-Object { $_ }) }
  $g = @(@($lr.Accounts) | Where-Object { Test-GmsaAccountIs ([string]$_.Account) $Gmsa }) | Select-Object -First 1
  if ($g -and @(& $ids $g | Where-Object { $allow -contains $_ })) { return $null }
  $olds = @(@($lr.Accounts) + @(if ($lr.PSObject.Properties.Name -contains 'Old') { @($lr.Old) }) | Where-Object { $a = [string]$_.Account; @($OldAccounts | Where-Object { Test-GmsaAccountIs $a $_ }).Count })
  $domainGroups = @(if ($lr.PSObject.Properties.Name -contains 'AllowGroups') { @($lr.AllowGroups) })
  $groups = @(); $direct = $false
  foreach ($o in $olds) {
    if ($allow -contains [string]$o.Sid) { $direct = $true }
    foreach ($sid in @(if ($o.PSObject.Properties.Name -contains 'GroupSids') { @($o.GroupSids) })) { $dg = $domainGroups | Where-Object { $_.Sid -eq $sid } | Select-Object -First 1; if ($dg -and $allow -contains $sid -and -not @($groups | Where-Object { $_.Sid -eq $sid })) { $groups += $dg } }
  }
  return [pscustomobject]@{ Gpo = [string]$lr.AllowGpo; Groups = $groups; Direct = $direct; From = @($olds | ForEach-Object { [string]$_.Account }) -join ';'; OldKnown = [bool]$olds }
}
function Test-GmsaLooksLikeIp { param([string]$Value) return ($Value -match '^\d{1,3}(\.\d{1,3}){3}$') }

# A VideoOS SPN whose host part repeats the DNS domain (VideoOS/host.corp.example.corp.example:80): a
# typing error when the SPN was registered. Nothing ever asks for it; it is safe to remove.
function Test-GmsaMalformedSpn {
  param([string]$Spn)
  if ($Spn -notmatch '^VideoOS/([^:/]+)(:\d+)?$') { return $false }
  $labels = $Matches[1].ToLower().Split('.')
  for ($n = 2; $n -le [math]::Floor(($labels.Count - 1) / 2); $n++) {
    $tail = $labels[($labels.Count - $n)..($labels.Count - 1)] -join '.'; $before = $labels[($labels.Count - 2 * $n)..($labels.Count - $n - 1)] -join '.'
    if ($tail -eq $before) { return $true }
  }
  return $false
}

# ---------------------------------------------------------------------------------------------------
# Per-host decision for a Recording Server / Failover Recorder host.
#   Action: Convert | Done | Report | Skip | Blocked
# ---------------------------------------------------------------------------------------------------
function Get-GmsaHostDecision {
  param([object]$HostRec, [string]$Domain, [string]$GroupPrefix, [switch]$IncludeBuiltIn)
  $h = $HostRec.Host
  $gmsa  = Get-GmsactlGmsaName $h
  $group = Get-GmsactlGroupName $h $GroupPrefix
  $d = [ordered]@{ Host = $h; Roles = @($HostRec.Roles); Action = ''; Reason = ''; Gmsa = $gmsa; Group = $group;
                   OldAccounts = @(); OldKinds = @(); NetworkIdentities = @() }
  if ($HostRec.ColocatedMgmt) {
    $d.Action = 'Skip'; $d.Reason = 'shares the host with the Management Server: stays on its current account'
    return [pscustomobject]$d
  }
  if (-not $HostRec.Reachable) { $d.Action = 'Blocked'; $d.Reason = 'not reachable over WinRM'; return [pscustomobject]$d }
  $svcs = Get-GmsaMilestoneServices $HostRec
  if (-not $svcs) { $d.Action = 'Blocked'; $d.Reason = 'no Milestone XProtect services found on the host'; return [pscustomobject]$d }

  $names = @($svcs | ForEach-Object { [string]$_.StartName } | Sort-Object -Unique)
  $kinds = @($names | ForEach-Object { Get-GmsaAccountKind $_ $h })
  $d.OldKinds = @($kinds | Sort-Object -Unique)
  $mine = @($names | Where-Object { $_ -match ('\\' + [regex]::Escape($gmsa) + '$') -or $_ -ieq $gmsa })
  if ($mine.Count -eq $names.Count) {
    $d.Action = 'Done'; $d.Reason = "every Milestone service already runs as $gmsa"
    return [pscustomobject]$d
  }
  # converted under an earlier prefix (the prefix was changed later): still this tool's account, left as is
  foreach ($ep in @($script:GmsaEarlierPrefixes | Where-Object { $_ -and $_ -ne $script:GmsaNamePrefix })) {
    $alt = Get-GmsactlGmsaName $h $ep
    if (@($names | Where-Object { $_ -match ('\\' + [regex]::Escape($alt) + '$') -or $_ -ieq $alt }).Count -eq $names.Count) {
      $d.Gmsa = $alt; $d.Action = 'Done'; $d.Reason = "every Milestone service already runs as $alt (earlier gMSA name prefix '$ep')"
      return [pscustomobject]$d
    }
  }
  $users = @(); for ($i = 0; $i -lt $names.Count; $i++) { if (Test-GmsaUserKind $kinds[$i]) { $users += $names[$i] } }
  $others = @($names | Where-Object { $mine -notcontains $_ })
  if ($users.Count -gt 0) {
    $d.Action = 'Convert'; $d.Reason = "runs as user account(s): $($users -join ', ')"
    $d.OldAccounts = @($others)
  } elseif (@($kinds | Where-Object { $_ -eq 'Managed' }).Count -gt 0 -and $mine.Count -eq 0) {
    $d.Action = 'Report'; $d.Reason = "already on a managed account not named by this tool ($($names -join ', ')); left as is"
  } elseif ($IncludeBuiltIn) {
    $d.Action = 'Convert'; $d.Reason = "built-in account(s) $($names -join ', ') (included by -IncludeBuiltIn)"
    $d.OldAccounts = @($others)
  } else {
    $d.Action = 'Report'; $d.Reason = "built-in account(s) $($names -join ', '): no password to manage"
  }
  $d.NetworkIdentities = @($d.OldAccounts | ForEach-Object { Get-GmsaNetworkIdentity $_ $h $Domain } | Sort-Object -Unique)
  return [pscustomobject]$d
}

# ---------------------------------------------------------------------------------------------------
# UNC helpers
# ---------------------------------------------------------------------------------------------------
function Get-GmsaUncParts {
  param([string]$Path)
  if ($Path -notmatch '^\\\\([^\\]+)\\([^\\]+)(\\.*)?$') { return $null }
  [pscustomobject]@{ Server = $Matches[1]; Share = $Matches[2]; ShareUnc = "\\$($Matches[1])\$($Matches[2])"; Path = $Path.TrimEnd('\') }
}

# ---------------------------------------------------------------------------------------------------
# Matching permissions. Given the ACEs read from the file server, compute what the gMSA needs so it has
# the SAME access the outgoing identity has today. Only ALLOW entries are mirrored; a DENY on the
# outgoing identity is reported, never copied.
#   share right: highest of Read < Change < Full among the outgoing identity's allow entries
#   NTFS rights: union of the outgoing identity's allow rights seen on the folder (explicit or inherited),
#                granted to the gMSA as ONE explicit entry on that folder, inherited by files and folders
# When the outgoing identity has NO entry of its own (access through a group), the grant falls back to
# share Change + NTFS Modify and the step is flagged for review.
# ---------------------------------------------------------------------------------------------------
$script:ShareRank = @{ 'Read' = 1; 'Change' = 2; 'Full' = 3 }

function Test-GmsaIdentityMatch {
  param([string]$AceIdentity, [string[]]$Identities)
  foreach ($i in $Identities) {
    if (-not $i) { continue }
    if ($AceIdentity -ieq $i) { return $true }
    $a = ($AceIdentity -split '\\')[-1]; $b = ($i -split '\\')[-1]
    if ($a -ieq $b -and ($AceIdentity -notmatch '\\' -or $i -notmatch '\\')) { return $true }
  }
  return $false
}

# File-server access through AD groups (FileAccess = 'group'): the domain groups named in a path's share and
# NTFS Allow entries, other than the old account itself, well-known principals and privileged groups. apply
# then adds the gMSA only to those the old account is really a member of (its tokenGroups). This suits
# sites where a process outside Milestone creates the archive shares with rights for a recorder group: the
# gMSA joins that group instead of getting rights of its own.
$script:GmsaNeverJoin = '(?i)\\(domain users|domain computers|domain guests|domain admins|enterprise admins|schema admins|administrators|account operators|server operators|backup operators|print operators|group policy creator owners|dnsadmins|key admins|enterprise key admins|protected users|cert publishers)$'
# Groups of an ad-groupjoin step the operator chose (for a file server that was not read): joined without the old
# account's membership as a condition. The step detail is a dictionary when planned, an object when read from the plan.
function Get-GmsaChosenGroups { param([object]$Detail)
  $v = try { $Detail.Chosen } catch { $null }
  return @(@($v) | Where-Object { $_ } | ForEach-Object { [string]$_ })
}
function Get-GmsaAccessGroups {
  param([string[]]$OldIdentities, [string]$Gmsa, [object[]]$ShareAces = @(), [object[]]$NtfsAces = @())
  # an empty list can arrive as $null, and @($null) is one $null entry: StrictMode then refuses .Type
  $ShareAces = @($ShareAces | Where-Object { $null -ne $_ }); $NtfsAces = @($NtfsAces | Where-Object { $null -ne $_ })
  $names = @(@($ShareAces | Where-Object { [string]$_.Type -ne 'Deny' } | ForEach-Object { [string]$_.Account }) +
             @($NtfsAces | Where-Object { [string]$_.Type -ne 'Deny' } | ForEach-Object { [string]$_.Identity }))
  return @($names | Where-Object { $_ -match '^[^\\]+\\[^\\]+$' -and $_ -notmatch '^(?i)(BUILTIN|NT AUTHORITY|NT SERVICE|NT VIRTUAL MACHINE|IIS APPPOOL|APPLICATION PACKAGE AUTHORITY)\\' -and
    $_ -notmatch '\$$' -and $_ -notmatch $script:GmsaNeverJoin -and -not (Test-GmsaIdentityMatch $_ $OldIdentities) -and -not (Test-GmsaIdentityMatch $_ @($Gmsa)) } | Sort-Object -Unique)
}
function Get-GmsaMirrorGrant {
  param([string]$Gmsa, [string[]]$OldIdentities, [object[]]$ShareAces = @(), [object[]]$NtfsAces = @())
  $ShareAces = @($ShareAces | Where-Object { $null -ne $_ }); $NtfsAces = @($NtfsAces | Where-Object { $null -ne $_ })
  $flags = @(); $notes = @()
  $shareBest = 0; $ntfsRights = @()
  foreach ($a in @($ShareAces)) {
    if (-not (Test-GmsaIdentityMatch ([string]$a.Account) $OldIdentities)) { continue }
    if ([string]$a.Type -eq 'Deny') { $flags += 'old-account-share-deny'; $notes += "share DENY for $($a.Account) not copied"; continue }
    $r = $script:ShareRank[[string]$a.Right]; if ($r -and $r -gt $shareBest) { $shareBest = $r }
  }
  foreach ($a in @($NtfsAces)) {
    if (-not (Test-GmsaIdentityMatch ([string]$a.Identity) $OldIdentities)) { continue }
    if ([string]$a.Type -eq 'Deny') { $flags += 'old-account-ntfs-deny'; $notes += "NTFS DENY for $($a.Identity) not copied"; continue }
    foreach ($part in (([string]$a.Rights) -split ',\s*')) { if ($part -and $ntfsRights -notcontains $part) { $ntfsRights += $part } }
  }
  $shareRight = $null
  foreach ($k in $script:ShareRank.Keys) { if ($script:ShareRank[$k] -eq $shareBest) { $shareRight = $k } }
  if (-not $shareRight) {
    $shareRight = 'Change'; $flags += 'no-share-entry-for-old-account'
    $notes += 'outgoing account has no share entry of its own (access through a group?); granting Change -- review'
  }
  if (-not $ntfsRights) {
    $ntfsRights = @('Modify', 'Synchronize'); $flags += 'no-ntfs-entry-for-old-account'
    $notes += 'outgoing account has no NTFS entry of its own (access through a group?); granting Modify -- review'
  }
  # Already granted? (idempotent re-run)
  $haveShare = 0; $haveNtfs = @()
  foreach ($a in @($ShareAces)) { if ((Test-GmsaIdentityMatch ([string]$a.Account) @($Gmsa)) -and [string]$a.Type -ne 'Deny') { $r = $script:ShareRank[[string]$a.Right]; if ($r -gt $haveShare) { $haveShare = $r } } }
  foreach ($a in @($NtfsAces))  { if ((Test-GmsaIdentityMatch ([string]$a.Identity) @($Gmsa)) -and [string]$a.Type -ne 'Deny') { $haveNtfs += (([string]$a.Rights) -split ',\s*') } }
  $needShare = $haveShare -lt $script:ShareRank[$shareRight]
  $missing = @($ntfsRights | Where-Object { $haveNtfs -notcontains $_ -and $haveNtfs -notcontains 'FullControl' })
  [pscustomobject]@{
    Gmsa = $Gmsa; ShareRight = $shareRight; NtfsRights = ($ntfsRights -join ', ');
    NeedShare = $needShare; NeedNtfs = ($missing.Count -gt 0); Flags = @($flags | Sort-Object -Unique); Notes = @($notes)
  }
}

# ---------------------------------------------------------------------------------------------------
# Pool capacity: how many pool-covered primaries may be offline at once.
#   members - reserve, at least 1, never above -MaxWave. The default reserve keeps one failover free
#   for a real outage whenever the pool has two or more members.
# ---------------------------------------------------------------------------------------------------
function Get-GmsaPoolCapacity {
  param([int]$Members, [int]$Reserve = -1, [int]$MaxWave = 0, [int]$AlreadyDown = 0)
  if ($Members -le 0) { return 0 }
  if ($Reserve -lt 0) { $Reserve = if ($Members -ge 2) { 1 } else { 0 } }
  $cap = $Members - $Reserve - $AlreadyDown
  if ($cap -lt 1) { $cap = if ($AlreadyDown -gt 0) { 0 } else { 1 } }
  if ($MaxWave -gt 0 -and $cap -gt $MaxWave) { $cap = $MaxWave }
  return $cap
}

function Split-GmsaWaves {
  param([object[]]$Items, [int]$Size)
  $waves = @(); if ($Size -lt 1) { $Size = 1 }
  for ($i = 0; $i -lt @($Items).Count; $i += $Size) {
    $end = [Math]::Min($i + $Size, @($Items).Count) - 1
    $waves += ,@($Items[$i..$end])
  }
  return ,$waves
}

# ---------------------------------------------------------------------------------------------------
# The plan. Steps run in this order:
#   1 ad-gmsa          create the retrieval group + gMSA for each host being converted
#   2 fs-grant         matching share + NTFS rights for each converting recorder's UNC storage paths
#   3 mgmt-vmsrole     add each failover gMSA to Milestone role 'Failover Server service' (Management Server Connect only)
#   4 convert-failover failover recorders (dedicated first, then pool members one at a time)
#   5 convert-wave     primaries: one wave per dedicated pair; pool primaries in capacity-sized waves
#   6 verify           re-read every host and file server
# ---------------------------------------------------------------------------------------------------
# Milestone services that need no domain identity: on a host that is not converted to a gMSA (the Management
# Server host, a separate Mobile Server host), these should run as NETWORK SERVICE (Milestone's default).
# On a converted recorder they move to its gMSA with the rest.
$script:GmsaNetSvcServices = @('Milestone XProtect Mobile Server', 'Milestone XProtect Data Collector Server')
function Get-GmsaNetSvcCandidates {
  param([object]$Inventory, [object[]]$Decisions)
  $conv = @($Decisions | Where-Object { $_.Action -in 'Convert', 'Done' } | ForEach-Object { Get-GmsaShortName $_.Host })
  @(foreach ($h in @($Inventory.Hosts | Where-Object { $_.Reachable })) {
      $c = Get-GmsaShortName $h.Host
      if ($conv -contains $c) { continue }
      foreach ($s in @($h.Services | Where-Object { $script:GmsaNetSvcServices -contains $_.DisplayName })) {
        if (Test-GmsaUserKind (Get-GmsaAccountKind ([string]$s.StartName) $h.Host)) {
          [pscustomobject]@{ Host = "$c/$((([string]$s.DisplayName) -replace '^Milestone XProtect ', ''))"; Computer = $c; Service = [string]$s.DisplayName; Account = [string]$s.StartName
                             Reason = "runs as $($s.StartName); NETWORK SERVICE needs no password and no domain account" } } } })
}

# Start settings (svc-startup step): the automatic Milestone services of a host that runs, or is about to run, on
# its gMSA -- those on the gMSA or on one of the old accounts the conversion moves. Manual and Disabled ones are
# left alone (a failover host's Recording Server is Manual: its Failover Server starts it).
$script:GmsaStartupActions = 'restart/60000/restart/120000/restart/300000'   # sc.exe failure actions= (Invoke-GmsaStartupOnHost uses the same default)
function Get-GmsaStartupServices {
  param([object]$HostRec, [object]$Decision)
  $accts = @(@($Decision.OldAccounts) + @([string]$Decision.Gmsa) | Where-Object { $_ })
  return @(Get-GmsaMilestoneServices $HostRec | Where-Object {
      $m = if ($_.PSObject.Properties.Name -contains 'StartMode' -and $_.StartMode) { [string]$_.StartMode } else { 'Auto' }
      $a = [string]$_.StartName
      $m -eq 'Auto' -and @($accts | Where-Object { Test-GmsaAccountIs $a $_ }).Count } | ForEach-Object { [string]$_.DisplayName } | Sort-Object -Unique)
}

# The plan id with what it covers, for people: "11bbc5c0ebf1 (6 recorders to convert, made yyyy-MM-dd HH:mm)".
# The id itself is the first 12 hex digits of a SHA-256 over every step: the same plan always has the same
# id, any change to what apply would do gives a new one, and the journal records finished steps per id.
function Format-GmsaPlanLabel {
  param([object]$Plan)
  $n = @($Plan.Decisions | Where-Object { $_.Action -eq 'Convert' }).Count
  $what = if ($n -eq 0) { 'nothing to convert' } elseif ($n -eq 1) { '1 recorder to convert' } else { "$n recorders to convert" }
  $when = ''
  $c = if ($Plan.PSObject.Properties.Name -contains 'Created') { $Plan.Created } else { $null }
  if ($c -is [datetime]) { $when = $c.ToString('yyyy-MM-dd HH:mm') }
  elseif ($c) { $o = [datetimeoffset]::MinValue; if ([datetimeoffset]::TryParse([string]$c, [ref]$o)) { $when = $o.ToString('yyyy-MM-dd HH:mm') } else { $when = [string]$c } }
  return "$($Plan.PlanId) ($what$(if ($when) { ", made $when" }))"
}

function New-GmsaPlan {
  param([object]$Inventory, [string]$GroupPrefix = 'MilestoneHosts', [switch]$IncludeBuiltIn,
        [int]$PoolReserve = -1, [int]$MaxWave = 0, [switch]$AllowRecordingGap,
        [string[]]$GapHosts = @(), [string[]]$BuiltInHosts = @(),   # per-host versions of the two switches (menu choices)
        [string[]]$NetSvc = @(),                                    # HOST/Service keys to move to NETWORK SERVICE (menu choice)
        [ValidateSet('direct', 'group')] [string]$FileAccess = 'direct',  # file servers: per-share grants, or the old account's AD groups
        [hashtable]$PriorOld = @{},                                 # host -> old network identities from an earlier plan (hosts already converted)
        [switch]$GapParallel,                                       # recorders without a failover convert in one wave, not one by one
        [object[]]$AcceptedFileServers = @(),                       # file servers not read whose risk the operator accepted (storage, menu 17): {Server; Accepted; By}
        [string]$LogonRightGroup = '',                              # the policy's group a gMSA joins for "Log on as a service" when its old account is not known (asked once)
        [switch]$NoStartupSettings)                                 # leave the services' start type and recovery actions as they are
  $GapHosts = @($GapHosts | ForEach-Object { Get-GmsaShortName $_ }); $BuiltInHosts = @($BuiltInHosts | ForEach-Object { Get-GmsaShortName $_ })
  $domain = [string]$Inventory.Domain
  $hosts  = @{}; foreach ($h in @($Inventory.Hosts)) { $hosts[(Get-GmsaShortName $h.Host)] = $h }
  $decisions = @{}; $warnings = @(); $steps = New-Object System.Collections.ArrayList
  $add = { param($id, $phase, $kind, $target, $detail, $after)
    [void]$steps.Add([pscustomobject][ordered]@{ Id = $id; Phase = $phase; Kind = $kind; Target = $target; Detail = $detail; After = @($after) }) }

  foreach ($h in @($Inventory.Hosts)) {
    $roles = @($h.Roles)
    if (-not ($roles | Where-Object { $script:ConvertRoles -contains $_ })) { continue }
    $decisions[(Get-GmsaShortName $h.Host)] = Get-GmsaHostDecision -HostRec $h -Domain $domain -GroupPrefix $GroupPrefix -IncludeBuiltIn:($IncludeBuiltIn -or $BuiltInHosts -contains (Get-GmsaShortName $h.Host))
    # a host already on its gMSA keeps its old account from the earlier plan, so every later plan still knows it
    $dd = $decisions[(Get-GmsaShortName $h.Host)]
    if ($dd.Action -eq 'Done' -and -not @($dd.NetworkIdentities).Count -and $PriorOld.ContainsKey((Get-GmsaShortName $h.Host))) { $dd.NetworkIdentities = @($PriorOld[(Get-GmsaShortName $h.Host)]) }
  }
  # A host Milestone lists as a failover recorder but that runs no Failover Server service (and runs a Recording
  # Server) records cameras itself: it is planned as a primary, and dropped from its failover group here.
  # Otherwise such a host would be converted as a failover while recording, with no standby, and stop.
  $staleFo = @(foreach ($f in @($Inventory.Failovers)) { $hr = $hosts[(Get-GmsaShortName $f.Host)]
      if ($hr -and $hr.Reachable -and @($hr.Services | Where-Object { [string]$_.DisplayName -eq 'Milestone XProtect Recording Server' }) -and
          -not @($hr.Services | Where-Object { [string]$_.DisplayName -eq 'Milestone XProtect Failover Server' })) { Get-GmsaShortName $f.Host } })
  foreach ($x in $staleFo) { $warnings += "${x}: Milestone lists it as a failover recorder$(if ((($Inventory.Failovers | Where-Object { (Get-GmsaShortName $_.Host) -eq $x } | Select-Object -First 1)).Pool) { " (group '$((($Inventory.Failovers | Where-Object { (Get-GmsaShortName $_.Host) -eq $x } | Select-Object -First 1)).Pool)')" }), but it runs no Failover Server service and runs a Recording Server: planned as a primary; it covers no one. Check the failover group in the Management Client" }
  # failover recorders the operator entered (discover -FailoverMember) count only when read and running a Failover Server
  $badEntered = @(foreach ($f in @($Inventory.Failovers | Where-Object { $_.PSObject.Properties.Name -contains 'Source' -and $_.Source -eq 'entered' })) {
      $hr = $hosts[(Get-GmsaShortName $f.Host)]
      if (-not $hr -or -not $hr.Reachable -or -not @($hr.Services | Where-Object { [string]$_.DisplayName -eq 'Milestone XProtect Failover Server' })) { Get-GmsaShortName $f.Host } })
  foreach ($x in $badEntered) { $warnings += "${x}: entered as a failover recorder, but not read or running no Failover Server: not counted as a standby" }
  $poolMembers = { param($pool) @(@($Inventory.Pools | Where-Object { $_.Name -eq $pool } | ForEach-Object { @($_.Members) }) | Where-Object { $staleFo -notcontains (Get-GmsaShortName $_) -and $badEntered -notcontains (Get-GmsaShortName $_) }) }
  # A primary that no failover covers stops recording while it converts: blocked unless -AllowRecordingGap.
  $foHosts = @(@($Inventory.Failovers) | ForEach-Object { Get-GmsaShortName $_.Host } | Where-Object { $staleFo -notcontains $_ })
  foreach ($r in @($Inventory.Recorders)) {
    $c = Get-GmsaShortName $r.Host
    if (-not $decisions.ContainsKey($c) -or $decisions[$c].Action -ne 'Convert' -or $foHosts -contains $c) { continue }
    # its failover group exists but none of its failover recorders were read (a Milestone login can see the groups
    # but none of their failover recorders; the plan would then put every recorder in one wave without a
    # failover). Blocked whatever the gap choice: the standby exists, it was only not seen
    if ($r.FailoverPool) { $pl = @($Inventory.Pools | Where-Object { [string]$_.Name -eq [string]$r.FailoverPool }) | Select-Object -First 1
      if ($pl -and -not @(@($pl.Members) | Where-Object { $_ }).Count) {
        $decisions[$c].Action = 'Blocked'
        $decisions[$c].Reason = "$($decisions[$c].Reason); its failover group '$($r.FailoverPool)' was read with no failover recorders in it, so its standby is not known -- not converted without one: check what the Milestone login can see (discover) and run discover again"
        continue } }
    $covered = ($r.FailoverPartner -and $staleFo -notcontains (Get-GmsaShortName ([string]$r.FailoverPartner))) -or ($r.FailoverPool -and @(& $poolMembers ([string]$r.FailoverPool)).Count)
    if (-not $covered -and -not $AllowRecordingGap -and $GapHosts -notcontains $c) {
      $decisions[$c].Action = 'Blocked'
      $decisions[$c].Reason = "$($decisions[$c].Reason); no failover covers it, so recording would stop while it converts (-AllowRecordingGap to include it)"
    }
  }
  # A recorder whose storage file server was not read: its gMSA's share access cannot be prepared, so converting
  # it would leave archiving failing. Blocked (listed as missed) until discover reads that file server.
  $readPaths = @{}; $accepted = @(); $chosenJoins = [ordered]@{}
  # a share the file server says does not exist (read, not refused): the recorder cannot archive there before or
  # after converting, so it does not block; a warning says so
  $missingShare = @{}
  foreach ($fs in @($Inventory.FileServers)) { foreach ($p in @($fs.Paths)) { $pk = ([string]$p.Path).TrimEnd('\').ToLower()
    if ($p.PSObject.Properties.Name -contains 'AclFrom' -and $p.AclFrom) { $readPaths[$pk] = $true }
    elseif ($p.PSObject.Properties.Name -contains 'ShareMissing' -and $p.ShareMissing) { $readPaths[$pk] = $true; $missingShare[$pk] = [string]$fs.Host } } }
  foreach ($r in @($Inventory.Recorders)) {
    $c = Get-GmsaShortName $r.Host
    if (-not $decisions.ContainsKey($c) -or $decisions[$c].Action -ne 'Convert') { continue }
    foreach ($st in @($r.Storage)) { $u = Get-GmsaUncParts ([string]$st.Path)
      if ($u -and $missingShare.ContainsKey($u.Path.ToLower())) { $warnings += "${c}: $($st.Kind) path $($u.Path): that share does not exist on $($missingShare[$u.Path.ToLower()]), so the recorder cannot archive there today; converting does not change that -- create the share (granting the same group as its other shares) or correct the storage path in the Management Client" } } }
  foreach ($r in @($Inventory.Recorders)) {
    $c = Get-GmsaShortName $r.Host
    if (-not $decisions.ContainsKey($c) -or $decisions[$c].Action -ne 'Convert') { continue }
    $unread = @(foreach ($st in @($r.Storage)) { $u = Get-GmsaUncParts ([string]$st.Path); if ($u -and -not $readPaths.ContainsKey($u.Path.ToLower()) -and -not (Test-GmsaPathProtected $u.Path)) { $u } })
    if (-not $unread) { continue }
    $srv = @($unread | ForEach-Object { $_.Server } | Sort-Object -Unique)
    # accepted (storage, menu 17): converted anyway; that server's access is neither prepared nor checked
    $accKeys = @(@($AcceptedFileServers) | ForEach-Object { Get-GmsaServerKey ([string]$_.Server) })
    if (-not @($srv | Where-Object { $accKeys -notcontains (Get-GmsaServerKey $_) })) {
      foreach ($u in $unread) { $a = @($AcceptedFileServers) | Where-Object { (Get-GmsaServerKey ([string]$_.Server)) -eq (Get-GmsaServerKey $u.Server) } | Select-Object -First 1
        $ag = @(if ($a -and $a.PSObject.Properties.Name -contains 'Groups') { @($a.Groups) | Where-Object { $_ } })
        $accepted += [pscustomobject]@{ Recorder = $c; Server = Get-GmsaServerKey $u.Server; Path = [string]$u.Path; Gmsa = "$domain\$($decisions[$c].Gmsa)"; Old = (@($decisions[$c].OldAccounts) -join ';'); Accepted = [string]$a.Accepted; By = [string]$a.By; Groups = @($ag) }
        # groups the operator chose for this file server: joined like group mode's, without the
        # old account's membership as a condition, since the permissions that would show it were not read
        if ($ag) { if (-not $chosenJoins.Contains($c)) { $chosenJoins[$c] = @{ Groups = @(); Paths = @() } }
                   $chosenJoins[$c].Groups = @(@($chosenJoins[$c].Groups) + $ag | Sort-Object -Unique); $chosenJoins[$c].Paths += [string]$u.Path } }
      $gtxt = @($accepted | Where-Object { $_.Recorder -eq $c -and @($_.Groups).Count } | ForEach-Object { $_.Groups } | Sort-Object -Unique)
      $warnings += if ($gtxt) { "${c}: storage on $($srv -join ', ') was not read; converting anyway (risk accepted): the gMSA joins $($gtxt -join ', '), chosen for that file server -- that the server grants this group is not checked" }
                   else { "${c}: storage on $($srv -join ', ') was not read; converting anyway (risk accepted, no group chosen): the gMSA's access there is neither prepared nor checked -- it works only if the gMSA is in a group that file server already grants" }
      continue
    }
    $why = @(foreach ($n in $srv) { $f = @($Inventory.FileServers) | Where-Object { (Get-GmsaServerKey ([string]$_.Host)) -eq (Get-GmsaServerKey $n) } | Select-Object -First 1
             if ($f -and $f.PSObject.Properties.Name -contains 'Error' -and $f.Error) { "${n}: $((([string]$f.Error) -split '\.')[0])" } else { "${n}: not read" } })
    $decisions[$c].Action = 'Blocked'
    $decisions[$c].Reason = "$($decisions[$c].Reason); its storage file server was not read ($($why -join '; ')), so the gMSA's share access cannot be prepared: fix access and run discover again"
  }
  $converting = @($decisions.Values | Where-Object { $_.Action -eq 'Convert' } | ForEach-Object { Get-GmsaShortName $_.Host })

  # 1 AD
  foreach ($c in ($converting | Sort-Object)) {
    $d = $decisions[$c]
    & $add "ad:$c" 1 'ad-gmsa' $c ([ordered]@{ Gmsa = $d.Gmsa; Group = $d.Group; Computer = "$c`$" }) @()
  }

  # 2 file-server grants (primaries' live + archive paths that are UNC)
  $joins = [ordered]@{}
  $fsIndex = @{}
  foreach ($fs in @($Inventory.FileServers)) { foreach ($p in @($fs.Paths)) { $fsIndex[([string]$p.Path).TrimEnd('\').ToLower()] = @{ Server = $fs; Entry = $p } } }
  foreach ($r in @($Inventory.Recorders)) {
    $c = Get-GmsaShortName $r.Host
    $d = $decisions[$c]
    # group mode also covers recorders already on their gMSA (shares made later grant only the group); their
    # old account comes from the earlier plan
    $done = $FileAccess -eq 'group' -and $d -and $d.Action -eq 'Done' -and $PriorOld.ContainsKey($c)
    if ($converting -notcontains $c -and -not $done) { continue }
    $old = if ($done) { @($PriorOld[$c]) } else { @($d.NetworkIdentities) }
    foreach ($st in @($r.Storage)) {
      $u = Get-GmsaUncParts ([string]$st.Path)
      if (-not $u) { continue }
      $key = $u.Path.ToLower()
      # protected (gmsactl-protected-paths.csv): no grant, no block, no retry
      $prot = Test-GmsaPathProtected $u.Path
      if ($prot) { if ($converting -contains $c) { $warnings += "${c}: $($st.Kind) path $($u.Path): PROTECTED ($($prot.Reason)): skipped" }; continue }
      if (-not $fsIndex.ContainsKey($key)) {
        $warnings += "${c}: $($st.Kind) path $($u.Path) was not read from its file server; no grant planned -- run discover again"
        continue
      }
      $fsRec = $fsIndex[$key].Server; $entry = $fsIndex[$key].Entry
      # listed but its rights not read (no share, server down): nothing to mirror, and a grant would fail at apply
      # (otherwise an accepted unread path would get a default Change/Modify grant planned)
      if (-not ($entry.PSObject.Properties.Name -contains 'AclFrom' -and $entry.AclFrom)) {
        if ($entry.PSObject.Properties.Name -contains 'ShareMissing' -and $entry.ShareMissing) { continue }   # warned above
        if ($converting -contains $c -and $d.Action -eq 'Convert') { $warnings += "${c}: $($st.Kind) path $($u.Path): its rights could not be read; no grant planned" }
        continue
      }
      $shareAces = if ($entry.PSObject.Properties.Name -contains 'ShareAces') { @($entry.ShareAces) } else { @() }
      $ntfsAces  = if ($entry.PSObject.Properties.Name -contains 'NtfsAces')  { @($entry.NtfsAces) }  else { @() }
      $g = Get-GmsaMirrorGrant -Gmsa "$domain\$($d.Gmsa)" -OldIdentities $old -ShareAces $shareAces -NtfsAces $ntfsAces
      # does the old account have entries of its own on this path (not only through groups)?
      $own = -not (@($g.Flags) -contains 'no-share-entry-for-old-account' -and @($g.Flags) -contains 'no-ntfs-entry-for-old-account')
      if ($FileAccess -eq 'group') {
        $grp = @(Get-GmsaAccessGroups -OldIdentities $old -Gmsa "$domain\$($d.Gmsa)" -ShareAces $shareAces -NtfsAces $ntfsAces)
        if ($grp) { if (-not $joins.Contains($c)) { $joins[$c] = @{ Groups = @(); Paths = @(); GroupOnly = @(); From = @($old); Done = $done } }
                    $joins[$c].Groups = @(@($joins[$c].Groups) + $grp | Sort-Object -Unique); $joins[$c].Paths += $u.Path
                    if (-not $own) { $joins[$c].GroupOnly += $u.Path } }
        # group mode makes no per-share or NTFS grant (an icacls grant would otherwise be attempted on archive shares
        # whose share rights could not be read, such as the recorders' drive roots, reached through built-in groups)
        if (-not $grp) {
          $wk = @($ntfsAces | Where-Object { [string]$_.Type -ne 'Deny' -and [string]$_.Identity -match '(?i)^(Everyone|NT AUTHORITY\\Authenticated Users|BUILTIN\\Users)$' -and
                  [string]$_.Rights -match '(?i)FullControl|Modify|Write|AppendData|CreateFiles' } | ForEach-Object { [string]$_.Identity } | Sort-Object -Unique)
          if ($wk -and -not $own) { $warnings += "${c}: $($u.Path): reached through $($wk -join ', '), which include $($d.Gmsa)`$ as well: nothing to grant$(if (-not @($shareAces).Count) { ' (share permissions not read: they must allow the same)' })" }
          elseif (-not $done) { $warnings += "${c}: $($u.Path): no AD group of $($old -join ', ') grants access there$(if ($own) { ' (rights of its own only)' }); group mode makes no per-share grant -- add $($d.Gmsa)`$ to a group with rights on that share, or plan with file-server access 'd' (direct) for it" }
        } elseif ($own -and -not $done) { $warnings += "${c}: $($u.Path): $($old -join ', ') also has rights of its own there; group mode grants only through $($grp -join ', ')" }
        continue
      }
      $windowsFs = -not ($fsRec.PSObject.Properties.Name -contains 'Windows') -or [bool]$fsRec.Windows
      $detail = [ordered]@{ Recorder = $c; Kind = [string]$st.Kind; Path = $u.Path; ShareUnc = $u.ShareUnc; Share = $u.Share;
                            Gmsa = "$domain\$($d.Gmsa)"; From = ($d.NetworkIdentities -join ';'); ShareRight = $g.ShareRight;
                            NtfsRights = $g.NtfsRights; NeedShare = $g.NeedShare; NeedNtfs = $g.NeedNtfs;
                            Flags = ($g.Flags -join ';'); Notes = ($g.Notes -join ' | '); WindowsFileServer = $windowsFs }
      if (-not $windowsFs) { $warnings += "$($u.Server) was not reached over CIM/WinRM: share rights for $($d.Gmsa) on $($u.ShareUnc) must be set on that server by hand (Grant-SmbShareAccess); NTFS rights are applied over SMB" }
      & $add "fs:${c}:$($u.Path.ToLower())" 2 'fs-grant' $u.Server $detail @("ad:$c")
    }
  }

  # 2b the recorder's own local storage (live database, local archives). The old account created those folders and
  # owns them; the gMSA got only what BUILTIN\Users has, so its bank failed to load at every start after the
  # conversion (observed in testing: "Adding bank ... failed", 'Bank directory is unavailable "Local default"'). Granted
  # before the failover while the old account still records (inheritance through a large database takes a while),
  # and again on every apply for hosts already converted, whose Recording Server is restarted if its storage is down.
  foreach ($r in @($Inventory.Recorders)) {
    $c = Get-GmsaShortName $r.Host; $d = $decisions[$c]
    if (-not $d -or $d.Action -notin 'Convert', 'Done' -or -not $d.Gmsa) { continue }
    $paths = @(@($r.Storage) | Where-Object { $_.Path -and -not (Get-GmsaUncParts ([string]$_.Path)) } | ForEach-Object { ([string]$_.Path).TrimEnd('\') } | Sort-Object -Unique)
    if (-not $paths) { continue }
    & $add "local:$c" 2 'host-storage' $c ([ordered]@{ Recorder = $c; Gmsa = "$domain\$($d.Gmsa)"; Paths = @($paths); Converted = ($d.Action -eq 'Done') }) @(if ($d.Action -eq 'Convert') { "ad:$c" })
  }

  foreach ($c in @($chosenJoins.Keys)) {
    if (-not $joins.Contains($c)) { $joins[$c] = @{ Groups = @(); Paths = @(); GroupOnly = @(); From = @($decisions[$c].NetworkIdentities); Done = $false } }
    if (-not $joins[$c].ContainsKey('Chosen')) { $joins[$c].Chosen = @() }
    $joins[$c].Groups = @(@($joins[$c].Groups) + @($chosenJoins[$c].Groups) | Sort-Object -Unique)
    $joins[$c].Chosen = @(@($joins[$c].Chosen) + @($chosenJoins[$c].Groups) | Sort-Object -Unique)
    $joins[$c].Paths = @(@($joins[$c].Paths) + @($chosenJoins[$c].Paths))
  }
  foreach ($c in @($joins.Keys)) {
    $d = $decisions[$c]
    $chosen = @(if ($joins[$c].ContainsKey('Chosen')) { $joins[$c].Chosen })
    & $add "grp:$c" 2 'ad-groupjoin' $c ([ordered]@{ Recorder = $c; Gmsa = "$domain\$($d.Gmsa)"; From = (@($joins[$c].From) -join ';');
      Groups = @($joins[$c].Groups); Paths = @($joins[$c].Paths); GroupOnly = @($joins[$c].GroupOnly); Chosen = @($chosen) }) @("ad:$c" | Where-Object { -not $joins[$c].Done })
  }

  # 3/4 failovers first
  $failovers = @($Inventory.Failovers | Where-Object { $staleFo -notcontains (Get-GmsaShortName $_.Host) })
  $foConvert = @($failovers | Where-Object { $converting -contains (Get-GmsaShortName $_.Host) })
  $dedicated = @($foConvert | Where-Object { -not $_.Pool }) | Sort-Object Host
  $pooled    = @($foConvert | Where-Object { $_.Pool }) | Sort-Object Pool, Host
  $foStep = @{}
  # 3: every failover gMSA, including failovers already on their gMSA (an earlier version made those VMS
  # administrators; this puts them in the narrow role, and verify then warns about the Administrators entry)
  $foDone = @($failovers | Where-Object { $d0 = $decisions[(Get-GmsaShortName $_.Host)]; $d0 -and $d0.Action -eq 'Done' }) | Sort-Object Host
  foreach ($f in @($dedicated) + @($pooled) + @($foDone)) {
    $c = Get-GmsaShortName $f.Host; $d = $decisions[$c]
    & $add "vmsrole:$c" 3 'mgmt-vmsrole' $Inventory.ManagementServer ([ordered]@{ Failover = $c; Gmsa = "$domain\$($d.Gmsa)" }) @("ad:$c" | Where-Object { $d.Action -eq 'Convert' })
  }
  foreach ($f in @($dedicated)) {
    $c = Get-GmsaShortName $f.Host; $d = $decisions[$c]
    $primary = @($Inventory.Recorders | Where-Object { (Get-GmsaShortName ([string]$_.FailoverPartner)) -eq $c } | ForEach-Object { Get-GmsaShortName $_.Host })
    & $add "fo:$c" 4 'convert-failover' $c ([ordered]@{ Gmsa = "$domain\$($d.Gmsa)"; Group = $d.Group; Pool = ''; Covers = ($primary -join ';');
      Note = 'its primary records without a standby while this failover converts' }) @("ad:$c", "vmsrole:$c")
    $foStep[$c] = "fo:$c"
  }
  $prev = @{}
  foreach ($f in @($pooled)) {
    $c = Get-GmsaShortName $f.Host; $d = $decisions[$c]
    $pool = [string]$f.Pool
    $members = @(& $poolMembers $pool)
    $after = @("ad:$c", "vmsrole:$c"); if ($prev.ContainsKey($pool)) { $after += $prev[$pool] }   # one pool member at a time
    $note = if (@($members).Count -le 1) { 'single-member pool: its primaries have no standby while it converts' } else { 'converted one member at a time; the other members keep covering' }
    & $add "fo:$c" 4 'convert-failover' $c ([ordered]@{ Gmsa = "$domain\$($d.Gmsa)"; Group = $d.Group; Pool = $pool; Members = (@($members) -join ';'); Note = $note }) $after
    $prev[$pool] = "fo:$c"; $foStep[$c] = "fo:$c"
    if (@($members).Count -le 1) { $warnings += "pool '$pool' has one member: its primaries have no standby while $c converts" }
  }

  # 5 primaries
  $recs = @($Inventory.Recorders | Where-Object { $converting -contains (Get-GmsaShortName $_.Host) -and $foHosts -notcontains (Get-GmsaShortName $_.Host) })
  # 1b "Log on as a service" through the group the old account holds it from (converting hosts, and hosts already
  #    converted whose gMSA is not covered: those are given the right now and their stopped services started)
  foreach ($h in @($Inventory.Hosts)) {
    $c = Get-GmsaShortName $h.Host
    $d = $decisions[$c]
    if (-not $d -or $d.Action -notin 'Convert', 'Done' -or -not $d.Gmsa) { continue }
    $olds = if ($d.Action -eq 'Done') { @(if ($PriorOld.ContainsKey($c)) { @($PriorOld[$c]) }) + @(if ($h.PSObject.Properties.Name -contains 'LogonRight' -and $h.LogonRight -and $h.LogonRight.PSObject.Properties.Name -contains 'Old') { @($h.LogonRight.Old | ForEach-Object { [string]$_.Account }) }) } else { @($d.OldAccounts) }
    $need = Get-GmsaLogonRightNeed -HostRec $h -Gmsa "$domain\$($d.Gmsa)" -OldAccounts @($olds)
    if (-not $need) { continue }
    # old account not known (hosts converted before gmsactl recorded it): the group the operator chose, when that policy lists it
    if (-not @($need.Groups) -and -not $need.Direct -and $LogonRightGroup -and $h.LogonRight.PSObject.Properties.Name -contains 'AllowGroups') {
      $pick = @($h.LogonRight.AllowGroups | Where-Object { ([string]$_.Name -split '\\')[-1] -ieq ($LogonRightGroup -split '\\')[-1] }) | Select-Object -First 1
      if ($pick) { $need.Groups = @($pick); $need.From = "(the group chosen for 'Log on as a service')" }
    }
    if (@($need.Groups)) {
      & $add "logon:$c" 1 'ad-logonright' $c ([ordered]@{ Recorder = $c; Gmsa = "$domain\$($d.Gmsa)"; Groups = @($need.Groups | ForEach-Object { $_.Name }); GroupSids = @($need.Groups | ForEach-Object { $_.Sid })
                                                          From = $need.From; Gpo = $need.Gpo; Converted = ($d.Action -eq 'Done') }) @(if ($d.Action -eq 'Convert') { "ad:$c" })
    } elseif ($need.Direct) {
      $warnings += "${c}: Group Policy '$($need.Gpo)' grants 'Log on as a service' to $($need.From) by name, not through a group: $($d.Gmsa)`$ gets the right only from the conversion's local grant, which that policy removes at its next refresh -- add $($d.Gmsa)`$ (or NT SERVICE\ALL SERVICES) to it; until then menu 15 grants it again"
    } else {
      $warnings += "${c}: Group Policy '$($need.Gpo)' sets 'Log on as a service' without $($d.Gmsa)`$$(if ($need.OldKnown) { " and without $($need.From) or a domain group it is in" } else { ' (the old account is not known here)' }): the conversion's local grant lasts only until that policy's next refresh -- add $($d.Gmsa)`$ to it"
    }
  }

  $noCover = @()
  $fsAfter = { param($c) @($steps | Where-Object { $_.Kind -in 'fs-grant', 'ad-groupjoin' -and $_.Detail.Recorder -eq $c } | ForEach-Object { $_.Id }) }
  $waveNo = 0
  # every primary with its own (1:1) failover in one wave: each failover covers only its own primary, so the pairs
  # convert at the same time; apply's -MaxWave still limits how many at once
  $dedi = @($recs | Where-Object { $_.FailoverPartner } | Sort-Object Host)
  if ($dedi) {
    $waveNo++; $after = @(); $members = @()
    foreach ($r in $dedi) {
      $c = Get-GmsaShortName $r.Host; $d = $decisions[$c]; $p = Get-GmsaShortName ([string]$r.FailoverPartner)
      $after += "ad:$c"; $after += (& $fsAfter $c); if ($foStep.ContainsKey($p)) { $after += $foStep[$p] }
      $members += [ordered]@{ Host = $c; Gmsa = "$domain\$($d.Gmsa)"; Group = $d.Group; Partner = $p }
    }
    $tgt = (@($members | ForEach-Object { $_.Host }) -join ',')
    & $add "wave:$waveNo" 5 'convert-wave' $tgt ([ordered]@{ Cover = 'dedicated'; Partner = $(if ($members.Count -eq 1) { $members[0].Partner } else { '' }); Pool = ''; Capacity = $members.Count; Primaries = $members }) @($after | Select-Object -Unique)
  }
  foreach ($pool in @($recs | Where-Object { $_.FailoverPool -and -not $_.FailoverPartner } | ForEach-Object { [string]$_.FailoverPool } | Sort-Object -Unique)) {
    $poolRecs = @($recs | Where-Object { [string]$_.FailoverPool -eq $pool -and -not $_.FailoverPartner } | Sort-Object Host)
    $members = @(& $poolMembers $pool)
    $cap = Get-GmsaPoolCapacity -Members @($members).Count -Reserve $PoolReserve -MaxWave $MaxWave
    if ($cap -lt 1) {
      # no working member (for example, the group's only member runs as a primary): its primaries are converted
      # like recorders without a failover -- only those the operator chose to convert anyway reach here (others are
      # Blocked). Without this they would get no wave at all and stay PENDING without a step.
      $listed = @(@($Inventory.Pools | Where-Object { $_.Name -eq $pool } | ForEach-Object { @($_.Members) }) | Where-Object { $_ })
      $why = if (-not $listed) { 'the Management Server returned no failover recorders in it (not read: see discover)' } else { "its member(s) $(@($listed | ForEach-Object { Get-GmsaShortName $_ }) -join ', ') run a Recording Server, not a Failover Server" }
      $warnings += "pool '$pool' has no working member ($why): its primaries $(@($poolRecs | ForEach-Object { Get-GmsaShortName $_.Host }) -join ', ') convert without a failover (recording stops while each converts)"
      foreach ($r in $poolRecs) { $noCover += [pscustomobject]@{ Rec = $r; Note = "failover group '$pool' has no working member: recording stops while it converts" } }
      continue
    }
    $poolFo = @($members | ForEach-Object { Get-GmsaShortName $_ } | Where-Object { $foStep.ContainsKey($_) } | ForEach-Object { $foStep[$_] })
    $prevWave = $null
    foreach ($w in (Split-GmsaWaves -Items $poolRecs -Size $cap)) {
      $waveNo++
      $after = @($poolFo)
      $list = @()
      foreach ($r in @($w)) {
        $c = Get-GmsaShortName $r.Host; $d = $decisions[$c]
        $after += "ad:$c"; $after += (& $fsAfter $c)
        $list += [ordered]@{ Host = $c; Gmsa = "$domain\$($d.Gmsa)"; Group = $d.Group }
      }
      if ($prevWave) { $after += $prevWave }
      $tgt = (@($list | ForEach-Object { $_.Host }) -join ',')
      & $add "wave:$waveNo" 5 'convert-wave' $tgt ([ordered]@{ Cover = 'pool'; Partner = ''; Pool = $pool; Capacity = $cap; PoolMembers = (@($members) -join ';'); Primaries = $list }) $after
      $prevWave = "wave:$waveNo"
    }
  }
  foreach ($r in @($recs | Where-Object { -not $_.FailoverPartner -and -not $_.FailoverPool } | Sort-Object Host)) {
    $c = Get-GmsaShortName $r.Host
    $warnings += "${c}: no failover covers it; recording stops while it converts (-AllowRecordingGap)"
    $noCover += [pscustomobject]@{ Rec = $r; Note = 'no failover: recording stops while it converts' }
  }
  # recorders without a failover: one per wave (one off at a time), or all in one wave when the operator chose
  # 'together'; apply's -MaxWave still limits how many at once
  if ($GapParallel -and @($noCover).Count -gt 1) {
    $waveNo++; $after = @(); $list = @()
    foreach ($x in $noCover) { $c = Get-GmsaShortName $x.Rec.Host; $d = $decisions[$c]; $after += "ad:$c"; $after += (& $fsAfter $c); $list += [ordered]@{ Host = $c; Gmsa = "$domain\$($d.Gmsa)"; Group = $d.Group } }
    & $add "wave:$waveNo" 5 'convert-wave' (@($list | ForEach-Object { $_.Host }) -join ',') ([ordered]@{ Cover = 'none'; Partner = ''; Pool = ''; Capacity = $list.Count
      Primaries = $list; Note = 'no failover, converted together: none of them records until its conversion ends' }) @($after | Select-Object -Unique)
  } else {
    foreach ($x in $noCover) { $c = Get-GmsaShortName $x.Rec.Host; $d = $decisions[$c]; $waveNo++
      & $add "wave:$waveNo" 5 'convert-wave' $c ([ordered]@{ Cover = 'none'; Partner = ''; Pool = ''; Capacity = 1
        Primaries = @([ordered]@{ Host = $c; Gmsa = "$domain\$($d.Gmsa)"; Group = $d.Group }); Note = $x.Note }) (@("ad:$c") + (& $fsAfter $c)) }
  }

  # 6 Milestone services that need no domain identity -> NETWORK SERVICE, on hosts not converted
  if ($NetSvc) {
    $cands = @(Get-GmsaNetSvcCandidates -Inventory $Inventory -Decisions @($decisions.Values))
    foreach ($c in @($cands | Where-Object { $NetSvc -contains $_.Host } | Group-Object Computer)) {
      & $add "netsvc:$($c.Name)" 6 'svc-netsvc' $c.Name ([ordered]@{ Host = $c.Name; Services = @($c.Group | ForEach-Object { $_.Service }); From = (@($c.Group | ForEach-Object { $_.Account } | Sort-Object -Unique) -join ';') }) @()
    }
  }

  # 6 start settings: each automatic Milestone service on a host that runs on its gMSA starts as soon as Windows
  # starts services (not delayed: with no domain controller, the cached logon worked only in the first minutes
  # after boot) and is restarted after 1, 2 and 5 minutes, then every 5 minutes, when it fails -- including a
  # failed logon at start (Invoke-GmsaStartupOnHost)
  if (-not $NoStartupSettings) {
    foreach ($d in @($decisions.Values | Where-Object { $_.Action -in 'Convert','Done' -and $_.Gmsa } | Sort-Object Host)) {
      $c = Get-GmsaShortName $d.Host; $hr = $hosts[$c]
      if (-not $hr -or -not $hr.Reachable) { continue }
      $names = @(Get-GmsaStartupServices -HostRec $hr -Decision $d); if (-not $names) { continue }
      $conv = @($steps | Where-Object { ($_.Kind -eq 'convert-failover' -and $_.Target -eq $c) -or ($_.Kind -eq 'convert-wave' -and @($_.Detail.Primaries | ForEach-Object { $_.Host }) -contains $c) } | ForEach-Object { $_.Id })
      & $add "startup:$c" 6 'svc-startup' $c ([ordered]@{ Host = $c; Services = $names; Gmsa = "$domain\$($d.Gmsa)" }) $conv
    }
  }

  # 7 Kerberos SPNs: after a host runs as its gMSA, the VideoOS SPNs of its services move to (or are
  # created on) the gMSA. Hosts already on their gMSA get the step too (converted by an earlier run).
  # Needs a Domain Admin (or delegated Write servicePrincipalName): a separate account, asked for at
  # this phase only.
  $spnHosts = @($decisions.Values | Where-Object { $_.Action -in 'Convert','Done' } | ForEach-Object { Get-GmsaShortName $_.Host } | Sort-Object)
  foreach ($c in $spnHosts) {
    $d = $decisions[$c]; $hr = $hosts[$c]
    $set = @(Get-GmsaHostSpns -HostRec $hr -DnsDomain ([string]$Inventory.DnsDomain))
    if (-not $set) { continue }
    $conv = @($steps | Where-Object { ($_.Kind -eq 'convert-failover' -and $_.Target -eq $c) -or ($_.Kind -eq 'convert-wave' -and @($_.Detail.Primaries | ForEach-Object { $_.Host }) -contains $c) } | ForEach-Object { $_.Id })
    $spns = @($set | ForEach-Object { $_.Spns } | ForEach-Object { $_ })
    $from = @($set | ForEach-Object { $_.Account } | Where-Object { $_ -and ($_ -split '\\')[-1] -ine $d.Gmsa } | Sort-Object -Unique)
    & $add "spn:$c" 7 'ad-spn' $c ([ordered]@{ Host = $c; Gmsa = "$domain\$($d.Gmsa)"; Spns = $spns; Ports = (@($set | ForEach-Object { "$($_.Port) $($_.Service)" }) -join '; '); From = ($from -join ';') }) (@("ad:$c" | Where-Object { $d.Action -eq 'Convert' }) + $conv)
  }

  # 7 HTTP SPNs for the Management Server's other names in use: IIS (the IDP, the API) opens HTTP
  # tickets with one account (Get-GmsaHttpTicketAccount: the computer account with the default kernel-mode
  # authentication). Its real names are covered by HOST/<name> on the computer account; an alias is not, so
  # HTTP/<alias> goes on that account (and off any other). Needs the SPN step's account, like ad-spn.
  foreach ($c in @($hosts.Keys | Sort-Object)) {
    $hr = $hosts[$c]
    if (-not $hr -or -not $hr.Reachable -or -not @($hr.Services | Where-Object { [string]$_.DisplayName -eq 'Milestone XProtect Management Server' }).Count) { continue }
    $names = @(Get-GmsaAliasSpnNames $hr); if (-not $names) { continue }
    $iis = @(if ($hr.PSObject.Properties.Name -contains 'Iis') { @($hr.Iis | Where-Object { $_ -and [string]$_.App -eq '/IDP' }) }) | Select-Object -First 1
    $ta = Get-GmsaHttpTicketAccount $iis $c
    $al = @($hr.Aliases | Where-Object { $_.InUse } | ForEach-Object { "$($_.Name) ($($_.Kind))" }) -join ', '
    & $add "spnhttp:$c" 7 'ad-spn-http' $c ([ordered]@{ Host = $c; Account = [string]$ta.Account; Spns = @($names | ForEach-Object { "HTTP/$_" }); Aliases = $al; Why = [string]$ta.Why }) @()
  }

  # 8 verify
  & $add 'verify' 8 'verify' $Inventory.ManagementServer ([ordered]@{}) @($steps | ForEach-Object { $_.Id })

  # steps run in phase order; within a phase, in the order added (logon:<host> steps, phase 1, are added
  # after the failover conversions, phase 4; without the sort, failovers would convert before their gMSA joined the
  # policy's group)
  $ix = 0; $steps = @($steps | ForEach-Object { [pscustomobject]@{ K = ([int]$_.Phase * 100000) + $ix; S = $_ }; $ix++ } | Sort-Object K | ForEach-Object { $_.S })
  $json = ($steps | ForEach-Object { "$($_.Id)|$($_.Target)|" + ($_.Detail | ConvertTo-Json -Compress -Depth 6) }) -join "`n"
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try { $hb = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($json)) } finally { $sha.Dispose() }
  $planId = (($hb | ForEach-Object { $_.ToString('x2') }) -join '').Substring(0, 12)

  [pscustomobject][ordered]@{
    PlanId = $planId; ManagementServer = $Inventory.ManagementServer; Domain = $domain; GroupPrefix = $GroupPrefix
    Created = (Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz')
    Options = [ordered]@{ IncludeBuiltIn = [bool]$IncludeBuiltIn; PoolReserve = $PoolReserve; MaxWave = $MaxWave; AllowRecordingGap = [bool]$AllowRecordingGap; GapHosts = @($GapHosts); BuiltInHosts = @($BuiltInHosts); NetSvc = @($NetSvc); FileAccess = $FileAccess; StartupSettings = (-not $NoStartupSettings) }
    Decisions = @($decisions.Values | Sort-Object Host); Steps = @($steps); Warnings = @($warnings); AcceptedRisks = @($accepted)
  }
}
