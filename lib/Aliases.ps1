# gmsactl -- other names of the Milestone servers: CNAME and other alias use is found during discover, so that plan
# adds both the real names and the aliases to the planned actions.
#
# Discover reads, with the AD account:
#   DNS        the A and CNAME records of the AD-integrated zone of the domain (LDAP, dnsNode objects in
#              DomainDnsZones, ForestDnsZones and the legacy CN=MicrosoftDNS,CN=System). Readable by every
#              authenticated user by default; a zone that is not stored in AD is not seen (UNVERIFIED on a production deployment).
#              An alias is a CNAME whose target (followed through up to five CNAMEs) is a Milestone server, or an A
#              record with another name and the same address as a Milestone server.
#   in use     the names the recorders and failover servers use for the Management Server (RecorderConfig.xml:
#              server address and authorization server address). A name there that is not in the AD zone but
#              resolves to the Management Server's address (a hosts file, another zone) is an alias too.
#   given      -AliasName '<alias>=<server>' (names only clients use: Smart Client logins, a hosts file), kept in
#              <ms>.settings.json and reused, like -FailoverMember.
# The plan adds SPNs for the aliases IN USE or given (a name only in DNS changes nothing for Kerberos, so it is shown,
# not added): VideoOS/<alias>:<port> next to the real names' on the gMSA (ad-spn), and on a Management Server
# HTTP/<alias> on the account that opens IIS tickets (ad-spn-http; Get-GmsaHttpTicketAccount).
# Observed in testing (.NET Framework client, as SYSTEM, IIS on the Management Server): given a CNAME the client asked
# for HTTP/<the CNAME's target> and used Kerberos with no SPN for the alias; given a second A record (same address,
# other name) it got no ticket and used NTLM. So a CNAME needs no HTTP SPN for Milestone's .NET clients, an A-record
# alias does. HTTP/<cname> is still added for an alias in use: it is harmless and covers clients that do not follow
# the CNAME. Whether Milestone builds VideoOS SPNs from the CNAME or its target is UNVERIFIED, so both are registered.

# One dnsRecord value (MS-DNSP DNS_RPC_RECORD as stored in AD): [pscustomobject]@{ Type = 'A'|'CNAME'; Data } or $null
# for any other type. Pure.
function ConvertFrom-GmsaDnsRecord { param([byte[]]$Bytes)
  if (-not $Bytes -or $Bytes.Length -lt 24) { return $null }
  $len = [BitConverter]::ToUInt16($Bytes, 0); $type = [BitConverter]::ToUInt16($Bytes, 2)
  if ($Bytes.Length -lt 24 + $len) { return $null }
  if ($type -eq 1 -and $len -ge 4) { return [pscustomobject]@{ Type = 'A'; Data = ('{0}.{1}.{2}.{3}' -f $Bytes[24], $Bytes[25], $Bytes[26], $Bytes[27]) } }
  if ($type -eq 5 -and $len -ge 2) {
    # DNS_COUNT_NAME: total length, label count, then length-prefixed labels
    $n = [int]$Bytes[25]; $i = 26; $labels = @()
    for ($k = 0; $k -lt $n -and $i -lt $Bytes.Length; $k++) { $l = [int]$Bytes[$i]; if ($l -eq 0) { break }
      $labels += [Text.Encoding]::UTF8.GetString($Bytes, $i + 1, $l); $i += 1 + $l }
    return [pscustomobject]@{ Type = 'CNAME'; Data = (($labels -join '.').TrimEnd('.')).ToLower() } }
  return $null
}

# The aliases of each host from the zone's records. $Records: @{ Name (FQDN); Type; Data }. Returns
# @{ Host (short); Name (FQDN, lower case); Kind = 'CNAME'|'A'; Target }. Pure.
function Get-GmsaDnsAliases { param([object[]]$Records, [object[]]$Hosts, [string]$DnsDomain)
  $dd = ([string]$DnsDomain).ToLower().Trim('.')
  $hostOf = @{}
  foreach ($h in @($Hosts)) { $s = (Get-GmsaShortName ([string]$h.Host)).ToLower(); if (-not $s) { continue }
    $hostOf[$s] = $s
    $fq = if ($h.PSObject.Properties.Name -contains 'Fqdn' -and [string]$h.Fqdn -like '*.*') { ([string]$h.Fqdn).ToLower() } elseif ($dd) { "$s.$dd" } else { '' }
    if ($fq) { $hostOf[$fq] = $s } }
  $norm = { param($n) $n = ([string]$n).ToLower().TrimEnd('.'); if ($n -and $n -notmatch '\.' -and $dd) { "$n.$dd" } else { $n } }
  $which = { param($n) $n = & $norm $n; if ($hostOf.ContainsKey($n)) { $hostOf[$n] } elseif ($dd -and $n -like "*.$dd" -and $hostOf.ContainsKey($n.Substring(0, $n.Length - $dd.Length - 1)) -and $n.Substring(0, $n.Length - $dd.Length - 1) -notmatch '\.') { $hostOf[$n.Substring(0, $n.Length - $dd.Length - 1)] } else { '' } }
  $cn = @{}; foreach ($r in @($Records | Where-Object { $_ -and $_.Type -eq 'CNAME' })) { $cn[(& $norm $r.Name)] = & $norm $r.Data }
  $ipOf = @{}
  foreach ($r in @($Records | Where-Object { $_ -and $_.Type -eq 'A' })) { $h = & $which $r.Name; if ($h) { $ipOf[[string]$r.Data] = $h } }
  $out = @(); $seen = @{}
  foreach ($k in @($cn.Keys | Sort-Object)) {
    if (& $which $k) { continue }   # a CNAME named like a server: not an alias of it
    $t = $cn[$k]; $hops = 0
    while ($cn.ContainsKey($t) -and $hops -lt 5) { $t = $cn[$t]; $hops++ }
    $h = & $which $t
    if ($h -and -not $seen.ContainsKey($k)) { $seen[$k] = 1; $out += [pscustomobject]@{ Host = $h; Name = $k; Kind = 'CNAME'; Target = $t } } }
  foreach ($r in @($Records | Where-Object { $_ -and $_.Type -eq 'A' })) { $n = & $norm $r.Name
    if (-not $n -or $n -like '@*' -or (& $which $n) -or $seen.ContainsKey($n)) { continue }
    if ($ipOf.ContainsKey([string]$r.Data)) { $seen[$n] = 1; $out += [pscustomobject]@{ Host = $ipOf[[string]$r.Data]; Name = $n; Kind = 'A'; Target = [string]$r.Data } } }
  return $out
}

# '-AliasName vms.example.org=ms01' entries -> @{ alias (lower) = server short name }. Pure.
function ConvertFrom-GmsaAliasSpec { param([string[]]$Spec)
  $m = [ordered]@{}
  foreach ($e in @($Spec | ForEach-Object { [string]$_ -split '[;,]' } | Where-Object { $_ -match '=' })) {
    $a, $h = $e -split '=', 2; $a = $a.Trim().ToLower().TrimEnd('.'); $h = (Get-GmsaShortName $h.Trim()).ToLower()
    if ($a -and $h) { $m[$a] = $h } }
  return $m
}

# The aliases of the inventory's hosts, marked in use (config names, -AliasName). $Dns: Get-GmsaDnsAliases' output.
# $ConfigNames: host (short) -> names in its RecorderConfig.xml. $MsHost: the Management Server's short host name.
# $Resolve: { param($name) addresses } (the console's resolver; names that are not in the AD zone). $MsIps: its
# addresses. Returns host (short) -> @( @{ Name; Kind; Target; InUse; UsedBy } ). Pure apart from $Resolve.
function Merge-GmsaHostAliases { param([object[]]$Dns, [hashtable]$ConfigNames = @{}, [string]$MsHost = '', [string[]]$MsIps = @(), [scriptblock]$Resolve = $null,
                                       [Collections.IDictionary]$Given = @{}, [object[]]$Hosts = @(), [string]$DnsDomain = '')
  $dd = ([string]$DnsDomain).ToLower()
  $real = @{}; foreach ($h in @($Hosts)) { $s = (Get-GmsaShortName ([string]$h.Host)).ToLower(); $real[$s] = 1; if ($h.PSObject.Properties.Name -contains 'Fqdn' -and $h.Fqdn) { $real[([string]$h.Fqdn).ToLower()] = 1 }; if ($dd) { $real["$s.$dd"] = 1 } }
  $by = @{}
  $find = { param($h, $n) @($by[$h] | Where-Object { $_ -and ($_.Name -eq $n -or (Get-GmsaShortName $_.Name) -eq $n) }) | Select-Object -First 1 }
  $put = { param($h, $n, $kind, $target) if (-not $by.ContainsKey($h)) { $by[$h] = @() }
    $x = & $find $h $n
    if (-not $x) { $x = [pscustomobject]@{ Name = $n; Kind = $kind; Target = $target; InUse = $false; UsedBy = @() }; $by[$h] = @($by[$h]) + @($x) }
    return $x }
  foreach ($a in @($Dns | Where-Object { $_ })) { [void](& $put ([string]$a.Host) ([string]$a.Name) ([string]$a.Kind) ([string]$a.Target)) }
  $ms = ([string]$MsHost).ToLower()
  foreach ($src in @($ConfigNames.Keys | Sort-Object)) {
    foreach ($n in @($ConfigNames[$src] | ForEach-Object { ([string]$_).ToLower().TrimEnd('.') } | Where-Object { $_ } | Sort-Object -Unique)) {
      if ((Test-GmsaLooksLikeIp $n) -or $real.ContainsKey($n) -or -not $ms) { continue }
      $x = & $find $ms $n
      if (-not $x) {
        # not in the AD zone: an alias of the Management Server when it resolves to the server's address
        $ips = @(); if ($Resolve) { try { $ips = @(& $Resolve $n) } catch {} }
        if (-not @($ips | Where-Object { $MsIps -contains $_ }).Count) { continue }
        $x = & $put $ms $n 'other' (@($ips) -join ',') }
      $x.InUse = $true; if ($x.UsedBy -notcontains $src) { $x.UsedBy = @($x.UsedBy) + @($src) } } }
  foreach ($a in @($Given.Keys)) { $h = [string]$Given[$a]; $x = & $put $h $a 'given' ''; $x.InUse = $true; if ($x.UsedBy -notcontains 'given') { $x.UsedBy = @($x.UsedBy) + @('given') } }
  return $by
}

# The alias names a host's SPNs are registered for: each alias in use, by its full name and its first label. Pure.
function Get-GmsaAliasSpnNames { param([object]$HostRec)
  if (-not $HostRec -or $HostRec.PSObject.Properties.Name -notcontains 'Aliases') { return @() }
  $o = @(); foreach ($a in @($HostRec.Aliases | Where-Object { $_ -and $_.InUse })) { $n = ([string]$a.Name).ToLower(); if (-not $n) { continue }
    $o += $n; if ($n -match '\.') { $o += ($n -split '\.')[0] } }
  return @($o | Sort-Object -Unique)
}

# One line per alias for discover and the plan. Pure.
function Format-GmsaAlias { param([object]$Alias)
  $k = switch ([string]$Alias.Kind) { 'CNAME' { "CNAME of $($Alias.Target)" } 'A' { "A record $($Alias.Target)" } 'other' { "resolves to $($Alias.Target), not in the AD zone" } default { 'given' } }
  $u = if ($Alias.InUse) { $by = @($Alias.UsedBy | Where-Object { $_ -ne 'given' }); if ($by) { "in use by $($by.Count): $(@($by | Select-Object -First 4) -join ', ')$(if ($by.Count -gt 4) { ', ...' })" } else { 'given (-AliasName)' } } else { 'DNS only: no SPN added' }
  return "$($Alias.Name) ($k; $u)"
}

# Discover's part: reads DNS, the recorders' configuration and the Management Server's IIS settings, then puts
# Aliases (and Iis, on a Management Server) on the host records. Every read is optional: a failure is said and the
# inventory is written without it.
function Invoke-GmsaAliasDiscovery { param([hashtable]$Provider, [object[]]$Hosts, [string]$DnsDomain, [string]$MsHost, [string]$WorkDir, [string[]]$AliasName = @())
  $ms = (Get-GmsaShortName $MsHost).ToLower()
  $set = Read-GmsaSettings $WorkDir $ms
  $given = ConvertFrom-GmsaAliasSpec @(@($set.AliasNames) + @($AliasName))
  if (@($AliasName).Count) { $set.AliasNames = @($given.Keys | ForEach-Object { "$_=$($given[$_])" }); Save-GmsaSettings $WorkDir $ms $set }
  $read = @($Hosts | Where-Object { $_.Reachable })
  $msRecs = @($read | Where-Object { @($_.Services | Where-Object { [string]$_.DisplayName -eq 'Milestone XProtect Management Server' }).Count })
  # IIS: which account opens HTTP tickets on a Management Server
  if ($Provider.ContainsKey('IisAuth')) {
    foreach ($h in $msRecs) { try { $h | Add-Member -NotePropertyName Iis -NotePropertyValue @(& $Provider.IisAuth ([string]$(if ($h.Fqdn) { $h.Fqdn } else { $h.Host }))) -Force }
                              catch { Write-GmsaTrace "$($h.Host): IIS settings not read: $($_.Exception.Message)" } } }
  # DNS
  $dns = @()
  if ($Provider.ContainsKey('DnsRecords') -and $DnsDomain) {
    try { $recs = @(& $Provider.DnsRecords $DnsDomain); $dns = @(Get-GmsaDnsAliases -Records $recs -Hosts $Hosts -DnsDomain $DnsDomain)
          Write-GmsaInfo "DNS: $(@($recs).Count) A/CNAME record(s) read from the AD zone $DnsDomain; $($dns.Count) other name(s) of the Milestone servers" }
    catch { Write-GmsaWarn "DNS zone $DnsDomain not read from AD ($(($_.Exception.Message -split "`n")[0])): aliases come only from the recorders' configuration and -AliasName" } }
  # the names the recorders use for the Management Server
  $cfg = @{}
  if ($Provider.ContainsKey('ClientConfig')) {
    $rs = @($read | Where-Object { (Get-GmsaShortName $_.Host).ToLower() -ne $ms -and @($_.Services | Where-Object { [string]$_.DisplayName -match 'Recording Server|Failover Server' }).Count } | ForEach-Object { if ($_.Fqdn) { [string]$_.Fqdn } else { [string]$_.Host } })
    if ($rs.Count -gt 1 -and $Provider.ContainsKey('Prefetch')) { [void](& $Provider.Prefetch @('ClientConfig') $rs @{}) }
    foreach ($r in $rs) { try { $cfg[(Get-GmsaShortName $r).ToUpper()] = @(& $Provider.ClientConfig $r) } catch { Write-GmsaTrace "${r}: RecorderConfig.xml not read: $($_.Exception.Message)" } } }
  $msRec = @($Hosts | Where-Object { (Get-GmsaShortName $_.Host).ToLower() -eq $ms }) | Select-Object -First 1
  $msIps = @(); $msName = if ($msRec -and $msRec.Fqdn) { [string]$msRec.Fqdn } else { $MsHost }
  try { $msIps = @([Net.Dns]::GetHostAddresses($msName) | ForEach-Object { $_.IPAddressToString }) } catch {}
  $res = { param($n) @([Net.Dns]::GetHostAddresses($n) | ForEach-Object { $_.IPAddressToString }) }
  $by = Merge-GmsaHostAliases -Dns $dns -ConfigNames $cfg -MsHost $ms -MsIps $msIps -Resolve $res -Given $given -Hosts $Hosts -DnsDomain $DnsDomain
  foreach ($h in @($Hosts)) { $k = (Get-GmsaShortName $h.Host).ToLower()
    $al = @(if ($by.ContainsKey($k)) { $by[$k] })
    $h | Add-Member -NotePropertyName Aliases -NotePropertyValue $al -Force
    if ($al) { Write-GmsaInfo "$($h.Host): other names: $(@($al | ForEach-Object { Format-GmsaAlias $_ }) -join '; ')" } }
  $lost = @($given.Keys | Where-Object { -not $by.ContainsKey($given[$_]) -or -not @($Hosts | Where-Object { (Get-GmsaShortName $_.Host).ToLower() -eq $given[$_] }) })
  foreach ($a in $lost) { Write-GmsaWarn "-AliasName ${a}=$($given[$a]): no such server in this inventory" }
}
