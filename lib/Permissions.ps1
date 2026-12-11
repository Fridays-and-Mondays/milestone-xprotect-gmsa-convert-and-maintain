<#
  Permissions.ps1 -- the Active Directory rights the gmsactl operator needs, checked against a group
  and, with a Domain Admin account, granted. Pure rules first (tested), live AD access after.

  Rights, each on the place where gmsactl actually works (found from the inventory, not guessed):
    create-group  create/delete groups          on the OU (or container) for the new groups
    create-gmsa   create/delete gMSAs           on the OU (or container) for the new gMSAs
    member        write 'member' of groups      inherited by the groups in that OU
    spn-gmsa      write servicePrincipalName    inherited by the gMSAs in the OU that holds them
    spn-user      write servicePrincipalName    inherited by the users in the OU of an account that holds
                                                one of a converted host's VideoOS SPNs (the old account)
    spn-computer  write servicePrincipalName    the same for a computer account that holds one
    spn-object    write servicePrincipalName    on that one account only: when it sits in a container
                                                (CN=Users) or does not inherit (protected account)
    member-group  write 'member' of one group   a group outside that OU that a gMSA joins: a group the
                                                old account is in that holds file-server rights, a group
                                                chosen for a file server, or the 'Log on as a service' group
                                                (without it the operator group can create gMSAs but not add
                                                them to those groups, and a second person has to sign in)
  Reading (KDS key, computers, SPNs, groups) needs no extra right.
#>
Set-StrictMode -Version Latest

$script:GmsaAdGuid = @{
  group     = 'bf967a9c-0de6-11d0-a285-00aa003049e2'
  gmsa      = '7b8b558a-93a5-4af7-adca-c017e67f1057'   # msDS-GroupManagedServiceAccount
  user      = 'bf967aba-0de6-11d0-a285-00aa003049e2'
  computer  = 'bf967a86-0de6-11d0-a285-00aa003049e2'
  ou        = 'bf967aa5-0de6-11d0-a285-00aa003049e2'   # organizationalUnit
  container = 'bf967a8b-0de6-11d0-a285-00aa003049e2'
  member    = 'bf9679c0-0de6-11d0-a285-00aa003049e2'   # attribute
  spn       = 'f3a64788-5306-11d1-a9c5-0000f80367c1'   # servicePrincipalName attribute
}
$script:GmsaRightCreate = 0x3      # CreateChild | DeleteChild
$script:GmsaRightWriteProp = 0x20  # WriteProperty

# The DN of an object's parent: everything after the first comma that is not escaped.
function Get-GmsaParentDn { param([string]$Dn)
  if ($Dn -match '^(?:[^,\\]|\\.)+,(.+)$') { return $Matches[1] }
  return ''
}

# One required right. Scope: 'this' (the target object itself), 'descendants' (inherited by objects of
# InheritedType below it), 'object' (that one object).
function New-GmsaRightSpec {
  param([string]$Kind, [string]$Target, [string]$Why, [string]$TargetClass = '')
  $g = $script:GmsaAdGuid
  $s = switch ($Kind) {
    'create-group' { @{ Rights = $script:GmsaRightCreate;    Object = $g.group;  Scope = 'this';        Inherited = ''; Text = 'create and delete groups here' } }
    'create-gmsa'  { @{ Rights = $script:GmsaRightCreate;    Object = $g.gmsa;   Scope = 'this';        Inherited = ''; Text = 'create and delete gMSAs here' } }
    'member'       { @{ Rights = $script:GmsaRightWriteProp; Object = $g.member; Scope = 'descendants'; Inherited = $g.group;    Text = 'write members of the groups here' } }
    'spn-gmsa'     { @{ Rights = $script:GmsaRightWriteProp; Object = $g.spn;    Scope = 'descendants'; Inherited = $g.gmsa;     Text = 'write servicePrincipalName of the gMSAs here' } }
    'spn-user'     { @{ Rights = $script:GmsaRightWriteProp; Object = $g.spn;    Scope = 'descendants'; Inherited = $g.user;     Text = 'write servicePrincipalName of the user accounts here' } }
    'spn-computer' { @{ Rights = $script:GmsaRightWriteProp; Object = $g.spn;    Scope = 'descendants'; Inherited = $g.computer; Text = 'write servicePrincipalName of the computer accounts here' } }
    'spn-object'   { @{ Rights = $script:GmsaRightWriteProp; Object = $g.spn;    Scope = 'object';      Inherited = ''; Text = 'write servicePrincipalName of this account' } }
    'member-group' { @{ Rights = $script:GmsaRightWriteProp; Object = $g.member; Scope = 'object';      Inherited = ''; Text = 'write members of this group' } }
    default { throw "unknown right '$Kind'" }
  }
  return [pscustomobject]@{ Kind = $Kind; Target = $Target; Why = $Why; Rights = $s.Rights; Object = $s.Object; Scope = $s.Scope
                            Inherited = $s.Inherited; Text = $s.Text; TargetClass = $TargetClass }
}

# Does one access-control entry list (normalized: Sid, Allow, Rights, ObjectType, InheritedType,
# InheritOnly, ContainerInherit) give one of $Sids the right? Deny entries are not evaluated (an
# explicit deny is reported by the effective-rights check that follows a grant).
function Test-GmsaRightGranted {
  param([object]$Spec, [object[]]$Rules, [string[]]$Sids)
  $empty = '00000000-0000-0000-0000-000000000000'
  foreach ($r in @($Rules)) {
    if (-not $r.Allow -or $Sids -notcontains [string]$r.Sid) { continue }
    if (([int64]$r.Rights -band [int64]$Spec.Rights) -ne [int64]$Spec.Rights) { continue }
    $ot = ([string]$r.ObjectType).ToLower(); if ($ot -and $ot -ne $empty -and $ot -ne $Spec.Object) { continue }
    $it = ([string]$r.InheritedType).ToLower(); $hasIt = $it -and $it -ne $empty
    if ($Spec.Scope -eq 'descendants') {
      if (-not $r.ContainerInherit) { continue }
      if ($hasIt -and $it -ne $Spec.Inherited) { continue }
    } else {
      if ($r.InheritOnly) { continue }
      if ($hasIt -and $Spec.TargetClass -and $it -ne $Spec.TargetClass) { continue }
      if ($hasIt -and -not $Spec.TargetClass) { continue }
    }
    return $true
  }
  return $false
}

# The rights this plan needs.
#   GroupContainer / GmsaContainer: where new groups and gMSAs are created (the chosen OU, or the
#   domain's default containers). Hosts: [pscustomobject]@{ Host; Convert (bool); GmsaDn (existing
#   gMSA, or ''); Holders = @( @{ Dn; Class (user|computer); Account; Spn; Protected } ) } -- the
#   accounts other than the gMSA that hold one of the host's VideoOS SPNs.
function Get-GmsaRequiredAdRights {
  param([string]$GroupContainer, [string]$GmsaContainer, [object[]]$Hosts)
  $out = New-Object System.Collections.ArrayList; $seen = @{}
  $add = { param($kind, $target, $why, $cls = '')
    $k = "$kind|$($target.ToLower())"
    if ($seen.ContainsKey($k)) { $seen[$k].Why = "$($seen[$k].Why), $why"; return }
    $s = New-GmsaRightSpec -Kind $kind -Target $target -Why $why -TargetClass $cls; $seen[$k] = $s; [void]$out.Add($s) }
  # NeedGroup / NeedMember / NeedGmsa (optional, default true): what AD still lacks for a converted host,
  # read before asking. A right whose work is already done in AD is not asked for again.
  $need = { param($h, $n) -not ($h.PSObject.Properties.Name -contains $n) -or [bool]$h.$n }
  $conv = @($Hosts | Where-Object { $_.Convert })
  $cls = { param($dn) if ($dn -match '^OU=') { $script:GmsaAdGuid.ou } else { $script:GmsaAdGuid.container } }
  $ng = @($conv | Where-Object { & $need $_ 'NeedGroup' }); $nm = @($conv | Where-Object { & $need $_ 'NeedMember' }); $ns = @($conv | Where-Object { & $need $_ 'NeedGmsa' })
  if ($ng) { & $add 'create-group' $GroupContainer "new groups for $(@($ng | ForEach-Object { $_.Host }) -join ', ')" (& $cls $GroupContainer) }
  if ($ns) { & $add 'create-gmsa'  $GmsaContainer  "new gMSAs for $(@($ns | ForEach-Object { $_.Host }) -join ', ')" (& $cls $GmsaContainer) }
  if ($nm) { & $add 'member'       $GroupContainer "computer accounts into their groups ($(@($nm | ForEach-Object { $_.Host }) -join ', '))" }
  foreach ($h in @($Hosts)) {
    $hasSpns = ($h.PSObject.Properties.Name -contains 'Spns') -and @($h.Spns).Count
    if (-not $hasSpns) { continue }
    $where = if ($h.GmsaDn) { Get-GmsaParentDn $h.GmsaDn } else { $GmsaContainer }
    & $add 'spn-gmsa' $where "VideoOS SPNs onto the gMSA of $($h.Host)"
    foreach ($o in @($h.Holders)) {
      $parent = Get-GmsaParentDn $o.Dn
      $why = "VideoOS SPNs off $($o.Account) ($($h.Host))"
      if ($o.Protected -or $parent -notmatch '^OU=' -or $o.Class -notin 'user', 'computer') { & $add 'spn-object' $o.Dn $why $(if ($o.Class -eq 'computer') { $script:GmsaAdGuid.computer } else { $script:GmsaAdGuid.user }) }
      elseif ($o.Class -eq 'computer') { & $add 'spn-computer' $parent $why }
      else { & $add 'spn-user' $parent $why }
    }
  }
  return @($out)
}

# The groups this plan adds gMSAs to, besides their own host groups: the file-access groups (ad-groupjoin)
# and the 'Log on as a service' groups (ad-logonright). Names as the plan holds them, unique.
function Get-GmsaPlanJoinGroups { param([object]$Plan)
  $seen = @{}
  @(foreach ($st in @($Plan.Steps | Where-Object { $_.Kind -in 'ad-groupjoin', 'ad-logonright' })) {
      foreach ($n in @($st.Detail.Groups)) { $k = ([string]$n -split '\\')[-1].ToLower(); if ($k -and -not $seen.ContainsKey($k)) { $seen[$k] = $true; [string]$n } } })
}

# ---------------------------------------------------------------------------------------------------
# Choices remembered per Management Server in the work folder (<ms>.settings.json): the gMSA OU, the
# operator group, recorders included without a failover, built-in recorders included, the gMSA name prefix.
# ---------------------------------------------------------------------------------------------------
function Read-GmsaSettings { param([string]$WorkDir, [string]$ManagementServer)
  $p = Get-GmsaFile $WorkDir $ManagementServer '.settings.json'
  $s = [ordered]@{ GmsaOu = ''; OperatorGroup = ''; GapHosts = @(); BuiltInHosts = @(); NetSvc = @(); FileAccess = ''; KerberosEncryption = ''; AcceptedFileServers = @(); LogonRightGroup = ''; GapParallel = $false; FailoverMembers = @(); AliasNames = @(); RetireQuietDays = 0; GmsaPrefix = ''; EarlierGmsaPrefixes = @(); StartupSettings = $true }
  if (Test-Path $p) { try { $j = Get-Content -Raw $p | ConvertFrom-Json; foreach ($k in @($s.Keys)) { if ($j.PSObject.Properties.Name -contains $k -and $null -ne $j.$k) { $s[$k] = $j.$k } } } catch { Write-GmsaTrace "settings not read: $($_.Exception.Message)" } }
  $s.AcceptedFileServers = @($s.AcceptedFileServers | Where-Object { $_ })
  $s.GapHosts = @($s.GapHosts | Where-Object { $_ }); $s.BuiltInHosts = @($s.BuiltInHosts | Where-Object { $_ }); $s.NetSvc = @($s.NetSvc | Where-Object { $_ })
  return $s
}
function Save-GmsaSettings { param([string]$WorkDir, [string]$ManagementServer, [object]$Settings)
  $p = Get-GmsaFile $WorkDir $ManagementServer '.settings.json'
  [pscustomobject]$Settings | ConvertTo-Json -Depth 4 | Set-Content -Path $p -Encoding UTF8
  Write-GmsaTrace "settings saved: $p"
}

# A numbered choice of hosts: Enter keeps the default, 'a' all, 'n' none, or numbers (1,3).
function Select-GmsaHosts {
  param([string]$Title, [object[]]$Items, [string[]]$Default = @())
  if (-not $Items) { return @() }
  Write-GmsaHeading $Title
  for ($i = 0; $i -lt $Items.Count; $i++) { Write-Host ("  {0,2}  {1}  -- {2}{3}" -f ($i + 1), $Items[$i].Host, $Items[$i].Reason, $(if ($Default -contains $Items[$i].Host) { '  [chosen before]' })) }
  $d = if ($Default) { 'keep the earlier choice' } else { 'none' }
  while ($true) {
    $a = Read-GmsaAnswer "Include which? a = all, n = none, numbers like 1,3 (Enter = $d)"
    if (-not $a) { return @($Default | Where-Object { @($Items.Host) -contains $_ }) }
    if ($a -in 'n', 'N', 'none') { return @() }
    if ($a -in 'a', 'A', 'all') { return @($Items | ForEach-Object { $_.Host }) }
    $nums = @($a -split '[,\s]+' | Where-Object { $_ })
    if (@($nums | Where-Object { $_ -notmatch '^\d+$' -or [int]$_ -lt 1 -or [int]$_ -gt $Items.Count })) { Write-GmsaWarn "use numbers 1-$($Items.Count), a or n"; continue }
    return @($nums | ForEach-Object { $Items[[int]$_ - 1].Host } | Sort-Object -Unique)
  }
}

# ---------------------------------------------------------------------------------------------------
# The permissions phase (menu 11; offered before apply)
# ---------------------------------------------------------------------------------------------------
function Select-GmsaOperatorGroup {
  param([hashtable]$Provider, [string]$Current)
  $me = & $Provider.PermAccount
  $groups = @(& $Provider.PermAccountGroups | Sort-Object Name)
  Write-GmsaHeading "Operator group: the group whose members run gmsactl ($me)"
  Write-GmsaInfo 'The rights are given to a group, not a person. Pick the group the gmsactl operators are in.'
  for ($i = 0; $i -lt $groups.Count; $i++) { Write-Host ("  {0,2}  {1}{2}" -f ($i + 1), $groups[$i].Name, $(if ($groups[$i].Name -ieq $Current) { '  [chosen before]' })) }
  Write-Host '   t  type a group name (for example when this account is a Domain Admin outside that group)'
  while ($true) {
    $a = Read-GmsaAnswer 'Group' $(if ($Current) { $Current } else { '' })
    if (-not $a) { continue }
    if ($a -match '^\d+$' -and [int]$a -ge 1 -and [int]$a -le $groups.Count) { return $groups[[int]$a - 1] }
    $name = if ($a -in 't', 'T') { Read-GmsaAnswer 'Group name' } else { $a }
    if (-not $name) { continue }
    $g = & $Provider.PermFindGroup $name
    if ($g) { return $g }
    Write-GmsaWarn "no group named '$name' in the domain"
  }
}

function Select-GmsaOu {
  param([hashtable]$Provider, [object]$Inventory, [object]$Plan, [string]$Current)
  $dom = & $Provider.PermDomain
  $cands = [ordered]@{}
  foreach ($d in @($Plan.Decisions | Where-Object { $_.Action -in 'Convert', 'Done' })) {
    $g = & $Provider.PermObject 'gmsa' (([string]$d.Gmsa).TrimEnd('$')); if ($g) { $p = Get-GmsaParentDn $g.Dn; if (-not $cands.Contains($p)) { $cands[$p] = 'holds gMSAs made before' } }
    foreach ($a in @($d.OldAccounts)) { $u = & $Provider.PermObject 'user' $a; if ($u) { $p = Get-GmsaParentDn $u.Dn; if (-not $cands.Contains($p)) { $cands[$p] = "holds service account $(($a -split '\\')[-1])" } } }
  }
  Write-GmsaHeading 'OU for the new groups and gMSAs'
  Write-GmsaInfo 'gmsactl creates one group and one gMSA per converted recorder there. A dedicated OU is best: the operator group gets create and delete rights on it.'
  $keys = @($cands.Keys)
  for ($i = 0; $i -lt $keys.Count; $i++) { Write-Host ("  {0,2}  {1}  ({2}){3}" -f ($i + 1), $keys[$i], $cands[$keys[$i]], $(if ($keys[$i] -ieq $Current) { '  [chosen before]' })) }
  Write-Host "   d  the domain's default containers (groups in $($dom.Users), gMSAs in $($dom.Msa)); not recommended"
  Write-Host '   t  type the distinguished name of another OU'
  while ($true) {
    $a = Read-GmsaAnswer 'OU' $(if ($Current) { $Current } else { '' })
    if (-not $a) { continue }
    if ($a -match '^\d+$' -and [int]$a -ge 1 -and [int]$a -le $keys.Count) { return $keys[[int]$a - 1] }
    if ($a -in 'd', 'D', 'default') { return 'default' }
    $dn = if ($a -in 't', 'T') { Read-GmsaAnswer 'Distinguished name (OU=...,DC=...)' } else { $a }
    if ($dn -and (& $Provider.PermExists $dn)) { return $dn }
    Write-GmsaWarn "'$dn' was not found in the domain"
  }
}

# Check (and, interactively, grant) the rights the plan needs for the operator group.
# Returns [pscustomobject]@{ Group; Missing (count after any grant); Granted; MemberOk; Specs }.
function Invoke-GmsaPermissions {
  param([hashtable]$Provider, [object]$Plan, [object]$Inventory, [string]$WorkDir, [switch]$Interactive, [string]$OuDn = '')
  Write-GmsaHeading 'Permissions: Active Directory rights for the gmsactl operator'
  $set = Read-GmsaSettings $WorkDir $Plan.ManagementServer
  $dom = & $Provider.PermDomain

  # where the Milestone computers are (for the record: computers need no right of their own)
  foreach ($h in @($Inventory.Hosts)) {
    $c = & $Provider.PermObject 'computer' (Get-GmsaShortName $h.Host)
    Write-GmsaInfo ("  {0,-16} {1}  [{2}]" -f (Get-GmsaShortName $h.Host), $(if ($c) { Get-GmsaParentDn $c.Dn } else { '(not found in AD)' }), (@($h.Roles) -join ','))
  }

  # the OU for new groups and gMSAs
  $ou = if ($OuDn) { $OuDn } elseif ($set.GmsaOu) { [string]$set.GmsaOu } else { '' }
  if ($Interactive -and (-not $OuDn)) { $ou = Select-GmsaOu -Provider $Provider -Inventory $Inventory -Plan $Plan -Current $ou }
  if (-not $ou) { throw 'no OU chosen for the new groups and gMSAs: run the permissions step (menu 11) interactively, or give -OuDn' }
  $set.GmsaOu = $ou
  $grpC = if ($ou -eq 'default') { $dom.Users } else { $ou }; $msaC = if ($ou -eq 'default') { $dom.Msa } else { $ou }
  & $Provider.SetOu $(if ($ou -eq 'default') { '' } else { $ou })
  Write-GmsaOk "groups go to $grpC; gMSAs go to $msaC"

  # the operator group
  $grp = $null
  if ($Interactive) { $grp = Select-GmsaOperatorGroup -Provider $Provider -Current ([string]$set.OperatorGroup) }
  elseif ($set.OperatorGroup) { $grp = & $Provider.PermFindGroup ([string]$set.OperatorGroup) }
  if (-not $grp) { throw 'no operator group chosen: run the permissions step (menu 11) interactively' }
  $set.OperatorGroup = $grp.Name
  Save-GmsaSettings $WorkDir $Plan.ManagementServer $set

  # what this plan touches
  $hosts = @()
  foreach ($d in @($Plan.Decisions | Where-Object { $_.Action -in 'Convert', 'Done' })) {
    $hr = $Inventory.Hosts | Where-Object { (Get-GmsaShortName $_.Host) -eq (Get-GmsaShortName $d.Host) } | Select-Object -First 1
    $spns = @(if ($hr) { Get-GmsaHostSpns -HostRec $hr -DnsDomain ([string]$Inventory.DnsDomain) | ForEach-Object { $_.Spns } | ForEach-Object { $_ } })
    $g = & $Provider.PermObject 'gmsa' (([string]$d.Gmsa).TrimEnd('$'))
    $holders = @()
    foreach ($spn in $spns) {
      foreach ($o in @(& $Provider.SpnOwners $spn)) {
        if ([string]$o.Account -ieq [string]$d.Gmsa) { continue }
        $cls = switch -Regex ([string]$o.Class) { '^computer$' { 'computer' } '^user$' { 'user' } 'ManagedServiceAccount' { 'gmsa' } default { 'user' } }
        $info = & $Provider.PermObject $cls ([string]$o.Account)
        $holders += [pscustomobject]@{ Dn = $(if ($info) { $info.Dn } else { [string]$o.Dn }); Class = $cls; Account = [string]$o.Account; Spn = $spn; Protected = [bool]($info -and $info.Protected) }
      }
    }
    # what AD already holds for this host: rights for work that is done are not asked for again
    $st = $null
    if ($d.Action -eq 'Convert' -and $Provider.ContainsKey('PermAdState')) { try { $st = & $Provider.PermAdState ([string]$d.Group) (Get-GmsaShortName $d.Host) ([string]$d.Gmsa) } catch { Write-GmsaTrace "$($d.Host): AD state not read: $($_.Exception.Message)" } }
    $hosts += [pscustomobject]@{ Host = Get-GmsaShortName $d.Host; Convert = ($d.Action -eq 'Convert'); GmsaDn = $(if ($g) { $g.Dn } else { '' }); Spns = $spns; Holders = $holders
                                 NeedGroup = -not ($st -and $st.GroupExists); NeedMember = -not ($st -and $st.ComputerMember); NeedGmsa = -not ($st -and $st.GmsaExists -and $st.GmsaAllowsGroup) }
  }
  $doneAd = @($hosts | Where-Object { $_.Convert -and -not $_.NeedGroup -and -not $_.NeedMember -and -not $_.NeedGmsa } | ForEach-Object { $_.Host })
  if ($doneAd) { Write-GmsaOk "already in AD, no right needed: group with its computer, and gMSA, for $($doneAd -join ', ')" }
  $specs = @(Get-GmsaRequiredAdRights -GroupContainer $grpC -GmsaContainer $msaC -Hosts $hosts)
  $groupGap = { param($n) if ($n) { Invoke-GmsaJoinGroupRights -Provider $Provider -Plan $Plan -OperatorGroup $grp -Interactive:$Interactive } else { [pscustomobject]@{ Missing = 0; Granted = 0 } } }
  if (-not $specs) {
    Write-GmsaOk 'this plan needs no right in the OU'
    $jg = & $groupGap $true
    return [pscustomobject]@{ Group = $grp.Name; Missing = $jg.Missing; Granted = $jg.Granted; MemberOk = $true; Specs = @() } }

  $check = {
    $acl = @{}; $miss = @()
    foreach ($s in $specs) {
      if (-not $acl.ContainsKey($s.Target)) { $acl[$s.Target] = @(& $Provider.PermAcl $s.Target) }
      $ok = Test-GmsaRightGranted -Spec $s -Rules $acl[$s.Target] -Sids @([string]$grp.Sid)
      Write-GmsaLine $(if ($ok) { 'ok' } else { 'warn' }) ("  {0}: {1} -- {2}{3}" -f $s.Target, $s.Text, $s.Why, $(if (-not $ok) { '  [MISSING]' }))
      if (-not $ok) { $miss += $s }
    }
    return , $miss
  }
  Write-GmsaInfo "rights of group $($grp.Name):"
  $missing = & $check
  foreach ($s in @($specs | Where-Object { $_.Scope -eq 'object' })) { Write-GmsaWarn "  $($s.Target): a single account (not in an OU, or it does not inherit). A protected account (adminCount) can lose this right when AD resets its permissions every hour" }
  if (@($specs | Where-Object { $_.Kind -eq 'spn-user' })) { Write-GmsaInfo '  write servicePrincipalName on user accounts applies to every user in that OU: keep service accounts in their own OU' }

  $granted = 0
  if ($missing.Count -and $Interactive) {
    # An empty line (a stray Enter typed ahead during an earlier prompt) is asked again, and any answer
    # but YES or NO is asked again, so a buffered Enter cannot silently decline.
    Write-GmsaWarn "$($missing.Count) right(s) missing for $($grp.Name). They can be set now with a Domain Admin account (asked for next, used for this change only, never stored)."
    $ans = ''
    while ($ans -cne 'YES' -and $ans -notin 'NO', 'no', 'n', 'N') { $ans = Read-GmsaAnswer 'Set them now? Type YES to set them, or NO to leave them unchanged' }
    Write-GmsaTrace "permissions: grant answer '$ans'"
    if ($ans -cne 'YES') { Write-GmsaInfo 'rights left unchanged; run the permissions step (menu 11) again to set them'; Write-GmsaResult 'permissions' $grp.Name 'grant AD rights' 'SKIPPED' @{ reason = 'operator answered NO'; missing = $missing.Count } }
    else {
      $da = Read-GmsaCredential "Domain Admin account to set the rights (Enter = $(& $Provider.PermAccount))"
      & $Provider.PermGrant $missing ([string]$grp.Sid) $da
      $granted = $missing.Count
      Write-GmsaResult 'permissions' $grp.Name 'grant AD rights' 'OK' @{ rights = (@($missing | ForEach-Object { "$($_.Kind)@$($_.Target)" }) -join '; ') }
      Write-GmsaInfo 'checking again:'
      $missing = & $check
    }
  }
  if ($missing.Count) { Write-GmsaFinding 'fail' 'permissions' "$($missing.Count) right(s) missing for $($grp.Name); apply stops at the first step that needs one" }
  else { Write-GmsaFinding 'ok' 'permissions' "group $($grp.Name) has every right this plan needs" }

  # the groups outside the OU that the gMSAs join
  $jg = & $groupGap $true

  # is the account running gmsactl in that group, and do its rights work now?
  $mine = @(& $Provider.PermAccountGroups | ForEach-Object { [string]$_.Sid })
  $member = $mine -contains [string]$grp.Sid
  if (-not $member) { Write-GmsaWarn "$(& $Provider.PermAccount) is not a member of $($grp.Name): add it (or run gmsactl as a member), or its own rights must cover the plan" }
  $needCreate = [bool]@($hosts | Where-Object { $_.Convert -and ($_.NeedGroup -or $_.NeedGmsa) }).Count
  $eff = @(& $Provider.PermEffective $(if ($needCreate) { $grpC } else { '' }) $(if ($needCreate) { $msaC } else { '' }) @($hosts | ForEach-Object { $_.Holders } | ForEach-Object { $_.Dn } | Sort-Object -Unique) @($hosts | Where-Object { $_.GmsaDn } | ForEach-Object { $_.GmsaDn }))
  foreach ($e in $eff) { Write-GmsaLine $(if ($e.Ok) { 'ok' } else { 'warn' }) ("  {0} can {1}: {2}" -f (& $Provider.PermAccount), $e.What, $(if ($e.Ok) { 'yes' } else { 'NOT YET' })) }
  if (@($eff | Where-Object { -not $_.Ok }) -and -not $missing.Count -and $member) {
    Write-GmsaWarn "the group has the rights but this account cannot use them yet. A domain controller's AD Web Services keeps an account's group list from its first use there: wait, sign in again, use another writable DC (-AdServer), or restart ADWS on $(& $Provider.PermServer)"
  }
  return [pscustomobject]@{ Group = $grp.Name; Missing = $missing.Count + $jg.Missing; Granted = $granted + $jg.Granted; MemberOk = $member; Specs = $specs }
}

# Write Members on each group a gMSA of this plan joins (Get-GmsaPlanJoinGroups). A group is ready when the
# account running gmsactl can write its members now (allowedAttributesEffective, nested groups and Domain
# Admins included), or when the operator group (or the principal granted here) holds the right on it. When one
# is not, the interactive step offers to grant it to the operator group or another user or group, with an
# account that may change the groups' permissions (asked, used for this change only, never stored).
function Invoke-GmsaJoinGroupRights {
  param([hashtable]$Provider, [object]$Plan, [object]$OperatorGroup, [switch]$Interactive)
  $names = @(Get-GmsaPlanJoinGroups $Plan)
  if (-not $names.Count -or -not $Provider.ContainsKey('PermGroupAccess')) { return [pscustomobject]@{ Missing = 0; Granted = 0 } }
  $holders = @([string]$OperatorGroup.Sid)
  $acct = & $Provider.PermAccount
  $check = {
    $miss = @()
    foreach ($ga in @(& $Provider.PermGroupAccess $names)) {
      if (-not $ga.Found) { Write-GmsaInfo "  $($ga.Name): not a group of this domain -- gmsactl skips it when the gMSA joins"; continue }
      $spec = New-GmsaRightSpec -Kind 'member-group' -Target $ga.Dn -Why "gMSAs join $($ga.Name)" -TargetClass $script:GmsaAdGuid.group
      $byAcl = Test-GmsaRightGranted -Spec $spec -Rules @(& $Provider.PermAcl $ga.Dn) -Sids $holders
      $ok = [bool]$ga.CanWrite -or $byAcl
      $how = if ($ga.CanWrite) { "$acct can write its members" } elseif ($byAcl) { 'granted to the operator group (this account gets it as a member)' } else { "$acct cannot write its members  [MISSING]" }
      Write-GmsaLine $(if ($ok) { 'ok' } else { 'warn' }) ("  {0}: {1}" -f $ga.Name, $how)
      if (-not $ok) { $miss += [pscustomobject]@{ Name = $ga.Name; Dn = $ga.Dn; Spec = $spec } }
    }
    return , $miss
  }
  Write-GmsaInfo 'groups the gMSAs join (file-server access, Log on as a service): Write Members is needed on each'
  $miss = & $check
  $granted = 0
  if ($miss.Count -and $Interactive) {
    Write-GmsaWarn "$($miss.Count) group(s) whose members $acct cannot change: $(@($miss | ForEach-Object { $_.Name }) -join ', '). Apply would stop when a gMSA joins one, and another person would have to add it."
    Write-GmsaInfo 'Write Members can be granted now on these groups, by an account that may change their permissions (a Domain Admin, or the groups'' owner).'
    $ans = ''
    while ($ans -cne 'YES' -and $ans -notin 'NO', 'no', 'n', 'N') { $ans = Read-GmsaAnswer 'Grant it now? Type YES to grant, or NO to leave the groups unchanged' }
    Write-GmsaTrace "permissions: group grant answer '$ans'"
    if ($ans -cne 'YES') { Write-GmsaResult 'permissions' 'join groups' 'grant Write Members' 'SKIPPED' @{ reason = 'operator answered NO'; groups = (@($miss | ForEach-Object { $_.Name }) -join '; ') } }
    else {
      $to = $null
      while (-not $to) {
        $who = Read-GmsaAnswer "Grant Write Members to which user or group? (Enter = the operator group $($OperatorGroup.Name))"
        if (-not $who) { $to = $OperatorGroup; break }
        $to = & $Provider.PermFindPrincipal $who
        if (-not $to) { Write-GmsaWarn "  '$who' is not a user or group in this domain: asked again" }
      }
      $da = Read-GmsaCredential "Account to grant Write Members (Domain Admin or the groups' owner; Enter = $acct)"
      & $Provider.PermGrant @($miss | ForEach-Object { $_.Spec }) ([string]$to.Sid) $da
      $granted = $miss.Count
      if ([string]$to.Sid -ne [string]$OperatorGroup.Sid) { $holders += [string]$to.Sid }
      Write-GmsaResult 'permissions' ([string]$to.Name) 'grant Write Members' 'OK' @{ groups = (@($miss | ForEach-Object { $_.Dn }) -join '; ') }
      Write-GmsaInfo 'checking again:'
      $miss = & $check
    }
  }
  if ($miss.Count) { Write-GmsaFinding 'fail' 'permissions' "$($miss.Count) group(s) a gMSA joins whose members cannot be written: $(@($miss | ForEach-Object { $_.Name }) -join ', ')" }
  else { Write-GmsaFinding 'ok' 'permissions' "every group the gMSAs join can take them ($($names.Count))" }
  return [pscustomobject]@{ Missing = $miss.Count; Granted = $granted }
}

# ---------------------------------------------------------------------------------------------------
# Live AD access for the permissions phase (reads with the AD account; grants with the account typed
# for the grant)
# ---------------------------------------------------------------------------------------------------
function Get-GmsaPermAdArgs { param([pscredential]$Credential)
  $a = @{ ErrorAction = 'Stop' }; if ($script:LiveAdServer) { $a.Server = $script:LiveAdServer }
  $c = if ($Credential) { $Credential } else { $script:LiveAdCred }; if ($c) { $a.Credential = $c }
  return $a
}
function Get-GmsaLivePermAccount {
  if ($script:LiveAdCred) { return $script:LiveAdCred.UserName }
  return [Security.Principal.WindowsIdentity]::GetCurrent().Name
}
function Get-GmsaLivePermDomain {
  $a = Get-GmsaPermAdArgs; $d = Get-ADDomain @a
  [pscustomobject]@{ Dn = $d.DistinguishedName; Users = $d.UsersContainer; Msa = "CN=Managed Service Accounts,$($d.DistinguishedName)"; Sid = [string]$d.DomainSID }
}
function Get-GmsaLivePermAccountGroups {
  $a = Get-GmsaPermAdArgs
  $sam = ((Get-GmsaLivePermAccount) -split '\\')[-1] -replace '@.*$', ''
  $u = Get-ADUser -Identity $sam @a
  $tg = Get-ADObject -Identity $u.DistinguishedName -Properties tokenGroups @a   # computed: base search only
  @(foreach ($sid in @($tg.tokenGroups)) {
      $g = Get-ADObject -LDAPFilter "(objectSid=$sid)" -Properties sAMAccountName, groupType @a
      if ($g) { [pscustomobject]@{ Name = [string]$g.sAMAccountName; Sid = [string]$sid; Dn = [string]$g.DistinguishedName } } })
}
function Find-GmsaLivePermGroup { param([string]$Name)
  $n = ($Name -split '\\')[-1]
  $a = Get-GmsaPermAdArgs
  # Select-Object -First 1, never @(...)[0]: under StrictMode an empty result indexed [0] throws
  $g = Get-ADGroup -Filter "Name -eq '$($n -replace "'", "''")' -or SamAccountName -eq '$($n -replace "'", "''")'" @a | Select-Object -First 1
  if ($g) { [pscustomobject]@{ Name = [string]$g.SamAccountName; Sid = [string]$g.SID; Dn = [string]$g.DistinguishedName } }
}
function Get-GmsaLivePermObject { param([string]$Kind, [string]$Name)
  $a = Get-GmsaPermAdArgs
  $n = (($Name -split '\\')[-1] -replace '@.*$', '').TrimEnd('$')
  $f = switch ($Kind) { 'computer' { "(&(objectCategory=computer)(sAMAccountName=$n`$))" } 'gmsa' { "(&(objectClass=msDS-GroupManagedServiceAccount)(sAMAccountName=$n`$))" } default { "(&(objectCategory=person)(sAMAccountName=$n))" } }
  $o = Get-ADObject -LDAPFilter $f -Properties nTSecurityDescriptor, adminCount @a | Select-Object -First 1   # a gMSA not created yet: none
  if (-not $o) { return $null }
  [pscustomobject]@{ Dn = [string]$o.DistinguishedName; Protected = [bool]($o.nTSecurityDescriptor -and $o.nTSecurityDescriptor.AreAccessRulesProtected); AdminCount = $o.adminCount }
}
# What AD holds for one converted host: its group (with the computer in it) and its gMSA (allowing the group).
function Get-GmsaLivePermAdState { param([string]$Group, [string]$Computer, [string]$Gmsa)
  $a = Get-GmsaPermAdArgs
  $esc = { param($v) $v -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29' }   # RFC 4515
  $g = Get-ADGroup -LDAPFilter "(|(name=$(& $esc $Group))(sAMAccountName=$(& $esc $Group)))" -Properties member @a | Select-Object -First 1
  $c = Get-ADComputer -LDAPFilter "(sAMAccountName=$(& $esc ($Computer.TrimEnd('$')))`$)" @a | Select-Object -First 1
  $m = Get-ADServiceAccount -LDAPFilter "(sAMAccountName=$(& $esc ((($Gmsa -split '\\')[-1]).TrimEnd('$')))`$)" -Properties PrincipalsAllowedToRetrieveManagedPassword @a | Select-Object -First 1
  [pscustomobject]@{ GroupExists = [bool]$g; ComputerMember = [bool]($g -and $c -and @($g.member) -contains $c.DistinguishedName)
                     GmsaExists = [bool]$m; GmsaAllowsGroup = [bool]($m -and $g -and @($m.PrincipalsAllowedToRetrieveManagedPassword) -contains $g.DistinguishedName) }
}
function Test-GmsaLivePermExists { param([string]$Dn) $a = Get-GmsaPermAdArgs; try { [void](Get-ADObject -Identity $Dn @a); return $true } catch { return $false } }
function Get-GmsaLivePermAcl { param([string]$Dn)
  $a = Get-GmsaPermAdArgs
  $o = Get-ADObject -Identity $Dn -Properties nTSecurityDescriptor @a
  @(foreach ($r in $o.nTSecurityDescriptor.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
      [pscustomobject]@{ Sid = [string]$r.IdentityReference.Value; Allow = ($r.AccessControlType -eq 'Allow'); Rights = [int64]$r.ActiveDirectoryRights
        ObjectType = [string]$r.ObjectType; InheritedType = [string]$r.InheritedObjectType
        InheritOnly = (($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0)
        ContainerInherit = (($r.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ContainerInherit) -ne 0) } })
}
function Grant-GmsaLivePerm { param([object[]]$Specs, [string]$GroupSid, [pscredential]$Credential)
  $cred = if ($Credential) { $Credential } else { $script:LiveAdCred }
  $srv = if ($script:LiveAdServer) { $script:LiveAdServer } else { (Get-ADDomainController -Discover -Writable -Service ADWS -ForceDiscover).HostName | Select-Object -First 1 }
  $d = @{ Name = 'GMSAPERM'; PSProvider = 'ActiveDirectory'; Server = $srv; Root = '//RootDSE/'; ErrorAction = 'Stop' }; if ($cred) { $d.Credential = $cred }
  New-PSDrive @d | Out-Null
  try {
    $sid = New-Object Security.Principal.SecurityIdentifier($GroupSid)
    foreach ($t in @($Specs | ForEach-Object { $_.Target } | Sort-Object -Unique)) {
      $acl = Get-Acl "GMSAPERM:\$t"
      foreach ($s in @($Specs | Where-Object { $_.Target -eq $t })) {
        $inh = if ($s.Scope -eq 'descendants') { [DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents } else { [DirectoryServices.ActiveDirectorySecurityInheritance]::None }
        $it = if ($s.Inherited) { [guid]$s.Inherited } else { [guid]::Empty }
        $acl.AddAccessRule((New-Object DirectoryServices.ActiveDirectoryAccessRule $sid, ([DirectoryServices.ActiveDirectoryRights]$s.Rights), ([Security.AccessControl.AccessControlType]::Allow), ([guid]$s.Object), $inh, $it))
      }
      Set-Acl "GMSAPERM:\$t" $acl
      Write-GmsaOk "  rights set on $t"
    }
  } finally { Remove-PSDrive GMSAPERM -ErrorAction SilentlyContinue }
}
# Groups by name: found, DN, SID, and whether the account running gmsactl can write their members now.
function Get-GmsaLivePermGroupAccess { param([string[]]$Names)
  $a = Get-GmsaPermAdArgs
  $esc = { param($v) $v -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29' }   # RFC 4515
  @(foreach ($n in @($Names)) {
      $sam = ([string]$n -split '\\')[-1]
      $g = Get-ADGroup -LDAPFilter "(sAMAccountName=$(& $esc $sam))" -Properties allowedAttributesEffective @a | Select-Object -First 1
      if (-not $g) { [pscustomobject]@{ Name = [string]$n; Found = $false; Dn = ''; Sid = ''; CanWrite = $false }; continue }
      [pscustomobject]@{ Name = [string]$n; Found = $true; Dn = [string]$g.DistinguishedName; Sid = [string]$g.SID.Value; CanWrite = (@($g.allowedAttributesEffective) -contains 'member') } })
}
# A user or group of this domain by name (DOMAIN\name, name, or UPN).
function Find-GmsaLivePermPrincipal { param([string]$Name)
  $a = Get-GmsaPermAdArgs
  $esc = { param($v) $v -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29' }
  $n = (([string]$Name -split '\\')[-1] -replace '@.*$', '').Trim(); if (-not $n) { return $null }
  $o = Get-ADObject -LDAPFilter "(&(|(objectCategory=person)(objectCategory=group))(|(sAMAccountName=$(& $esc $n))(name=$(& $esc $n))))" -Properties objectSid, sAMAccountName @a | Select-Object -First 1
  if ($o) { [pscustomobject]@{ Name = [string]$o.sAMAccountName; Sid = [string]$o.objectSid.Value; Dn = [string]$o.DistinguishedName } }
}
# What the account running gmsactl can do now (constructed attributes, read with that account).
function Get-GmsaLivePermEffective { param([string]$GroupContainer, [string]$GmsaContainer, [string[]]$SpnHolders, [string[]]$Gmsas)
  $a = Get-GmsaPermAdArgs; $out = @()
  if ($GroupContainer) { try { $cc = @((Get-ADObject -Identity $GroupContainer -Properties allowedChildClassesEffective @a).allowedChildClassesEffective); $out += [pscustomobject]@{ What = "create groups in $GroupContainer"; Ok = ($cc -contains 'group') } } catch { $out += [pscustomobject]@{ What = "read $GroupContainer"; Ok = $false } } }
  if ($GmsaContainer) { try { $cc = @((Get-ADObject -Identity $GmsaContainer -Properties allowedChildClassesEffective @a).allowedChildClassesEffective); $out += [pscustomobject]@{ What = "create gMSAs in $GmsaContainer"; Ok = ($cc -contains 'msDS-GroupManagedServiceAccount') } } catch { $out += [pscustomobject]@{ What = "read $GmsaContainer"; Ok = $false } } }
  foreach ($dn in @(@($SpnHolders) + @($Gmsas) | Where-Object { $_ })) {
    try { $aa = @((Get-ADObject -Identity $dn -Properties allowedAttributesEffective @a).allowedAttributesEffective); $out += [pscustomobject]@{ What = "write servicePrincipalName of $(($dn -split ',')[0] -replace '^CN=')"; Ok = ($aa -contains 'servicePrincipalName') } }
    catch { $out += [pscustomobject]@{ What = "read $dn"; Ok = $false } }
  }
  return $out
}
