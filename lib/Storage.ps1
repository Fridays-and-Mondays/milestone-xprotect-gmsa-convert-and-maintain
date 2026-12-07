# gmsactl -- storage on file servers that could not be read (menu 17, command `storage`). Needs the inventory.
#
# A recorder whose live or archive storage sits on a file server discover could not read is blocked: its gMSA's
# access there cannot be prepared or checked (for example an archive server that has been offline for a long time).
# Per such file server this shows:
#   * whether it answers now (DNS, ping, SMB TCP 445, from this console)
#   * every place Milestone uses it: recorder, live or archive storage, its name and path, retention (read from the
#     Management Server)
# and offers, per file server:
#   r  remove its ARCHIVE storages from the Milestone configuration (typed REMOVE per archive): for a server that
#      is gone. Remove-VmsArchiveStorage; read back to confirm. The recorder then keeps recordings only as long as
#      its live storage's retention (shown before the question). A LIVE storage is never removed here: the cameras
#      recording to it must first be moved to another storage in the Management Client
#   a  accept the risk (typed ACCEPT): the next plan converts its recorders anyway; that server's access is neither
#      prepared nor checked. It works only if the gMSA ends up in a group that server already grants. Kept in
#      <ms>.settings.json with the date and the operator; the status report lists those paths as ACCEPTED RISK
#      Then the AD group(s) its recorders' gMSAs join for access there: by default the groups that
#      give the old accounts their access on the file servers that WERE read (likely the same group), or a group found
#      by searching AD and picked from the matches. Skipping group membership is possible (typed SKIP), not
#      recommended. Kept with the acceptance; plan then adds an ad-groupjoin step for those groups, verify checks it
#   Enter  leave it: its recorders stay blocked
# Then: discover and plan again (menu 8) so the plan sees the change.

# Record the group choice for an accepted file server: Choice 'groups' (Groups joined) or 'skip'. Pure.
function Set-GmsaAcceptedFileServerGroups { param([object[]]$Existing = @(), [string]$Server, [string]$Choice, [string[]]$Groups = @())
  $k = Get-GmsaServerKey $Server
  @(foreach ($e in @($Existing | Where-Object { $_ })) {
      $h = [ordered]@{}; foreach ($pp in $e.PSObject.Properties) { $h[$pp.Name] = $pp.Value }
      if ((Get-GmsaServerKey ([string]$e.Server)) -eq $k) { $h.GroupChoice = $Choice; $h.Groups = @($Groups | Where-Object { $_ }) }
      [pscustomobject]$h })
}
# The group choice already made for an accepted file server ('' = none yet). Pure.
function Get-GmsaAcceptedGroupChoice { param([object]$Entry)
  if (-not $Entry -or $Entry.PSObject.Properties.Name -notcontains 'GroupChoice') { return '' }; return [string]$Entry.GroupChoice
}
# Groups that give the old service accounts their access on the file servers discover DID read (group mode's own
# finding), with how many recorders and which servers: the likely group for a server that could not be read. Pure.
function Get-GmsaReadServerGroups { param([object]$Inventory)
  $p = New-GmsaPlan -Inventory $Inventory -FileAccess 'group'
  $by = [ordered]@{}
  foreach ($st in @($p.Steps | Where-Object { $_.Kind -eq 'ad-groupjoin' })) {
    $chosen = @(Get-GmsaChosenGroups $st.Detail)
    foreach ($g in @($st.Detail.Groups | Where-Object { $chosen -notcontains $_ })) {
      if (-not $by.Contains($g)) { $by[$g] = @{ Recorders = @(); Servers = @() } }
      $by[$g].Recorders = @(@($by[$g].Recorders) + [string]$st.Detail.Recorder | Sort-Object -Unique)
      $by[$g].Servers = @(@($by[$g].Servers) + @(@($st.Detail.Paths) | ForEach-Object { Get-GmsaServerKey (Get-GmsaUncServer $_) }) | Sort-Object -Unique) } }
  @($by.Keys | ForEach-Object { [pscustomobject]@{ Name = $_; Recorders = @($by[$_].Recorders); Servers = @($by[$_].Servers) } } | Sort-Object { -@($_.Recorders).Count }, Name)
}
# Ask which AD group(s) the gMSAs join for a file server that was not read. Returns @{ Choice = 'groups'|'skip'|'';
# Groups }, '' when the operator left it undecided.
function Select-GmsaFileServerGroups { param([hashtable]$Provider, [string]$Server, [object[]]$Candidates = @(), [string[]]$Recorders = @())
  $none = [pscustomobject]@{ Choice = ''; Groups = @() }
  if (-not (Test-GmsaInteractive)) { return $none }
  $w = [math]::Max(40, (Get-GmsaConsoleWidth) - 1)
  $cut = { param($t) if ($t.Length -gt $w) { $t.Substring(0, $w - 3) + '...' } else { $t } }
  Write-GmsaInfo "  ${Server}: its permissions were not read, so the AD group that gives $(if ($Recorders) { $Recorders -join ', ' } else { 'its recorders' }) access there is not known. Their gMSAs can join a group chosen here:"
  if ($Candidates) {
    Write-GmsaInfo '  groups that give the old accounts their access on the file servers that were read (likely the same here):'
    for ($i = 0; $i -lt $Candidates.Count; $i++) { $c = $Candidates[$i]; Write-GmsaInfo (& $cut ("    {0} = {1} ({2} recorder(s); on {3})" -f ($i + 1), $c.Name, @($c.Recorders).Count, (@($c.Servers) -join ', '))) }
  } else { Write-GmsaInfo '  no file server was read in this run, so no group is known from one: search AD for it (s)' }
  Write-GmsaInfo "  $(if ($Candidates) { 'numbers (1, or 1,2) = join those; ' })s = search AD for a group by name; k = skip group membership (NOT recommended); Enter = $(if ($Candidates) { '1' } else { 's' })"
  $confirm = { param($g) Write-GmsaInfo "  the gMSAs of $(if ($Recorders) { $Recorders -join ', ' } else { "the recorders using $Server" }) will join: $($g -join ', ')"
               return (Confirm-GmsaAction "  Use $(if (@($g).Count -gt 1) { 'these groups' } else { 'this group' }) for ${Server}?") }
  $pick = { param([string]$a, [object[]]$list) if ($a -notmatch '^\s*\d+(\s*,\s*\d+)*\s*$') { return $null }
            $n = @($a -split ',' | ForEach-Object { [int]$_.Trim() }); if (@($n | Where-Object { $_ -lt 1 -or $_ -gt $list.Count }).Count) { return $null }
            return @($n | Sort-Object -Unique | ForEach-Object { [string]$list[$_ - 1].Name }) }
  for ($round = 0; $round -lt 10; $round++) {
    $ans = [string](Read-GmsaAnswer "  ${Server}: group(s)" $(if ($Candidates) { '1' } else { 's' }))
    if ($Candidates -and ($g = & $pick $ans $Candidates)) { if (& $confirm $g) { return [pscustomobject]@{ Choice = 'groups'; Groups = @($g) } }; continue }
    if ($ans -match '^(s|search)$') {
      # plan alone runs without accounts: the AD account is asked for now (gmsactl.ps1 sets the factory)
      if (-not $Provider -and (Get-Variable -Name GmsaProviderFactory -Scope Script -ErrorAction SilentlyContinue) -and $script:GmsaProviderFactory) {
        try { $Provider = & $script:GmsaProviderFactory } catch { Write-GmsaFail "  AD not reached: $($_.Exception.Message)"; continue } }
      if (-not $Provider -or -not $Provider.ContainsKey('FindGroups')) { Write-GmsaWarn '  AD search is not available in this run'; continue }
      $t = [string](Read-GmsaAnswer '  part of the group name to search for (Enter = back)')
      if (-not $t) { continue }
      $found = @(); try { $found = @(& $Provider.FindGroups $t) } catch { Write-GmsaFail "  AD search failed: $($_.Exception.Message)"; continue }
      if (-not $found) { Write-GmsaWarn "  no AD group name contains '$t'"; continue }
      for ($i = 0; $i -lt $found.Count; $i++) { $f = $found[$i]; Write-GmsaInfo (& $cut ("    {0} = {1}{2}" -f ($i + 1), $f.Name, $(if ($f.Description) { " -- $($f.Description)" }))) }
      if ($found.Count -ge 50) { Write-GmsaWarn '  only the first 50 matches are listed: search with more of the name' }
      $a2 = [string](Read-GmsaAnswer '  numbers from this list (1, or 1,2; Enter = back)')
      if (-not $a2) { continue }
      $g = & $pick $a2 $found
      if (-not $g) { Write-GmsaWarn "  '$a2' is not a number from the list"; continue }
      if (& $confirm $g) { return [pscustomobject]@{ Choice = 'groups'; Groups = @($g) } }
      continue
    }
    if ($ans -match '^(k|skip)$') {
      Write-GmsaWarn "  skipping: the gMSAs join no group for $Server; archiving there fails after the conversion unless they are already in a group that server grants (NOT recommended)"
      if (Confirm-GmsaAction "  Skip group membership for ${Server}?" -Word 'SKIP') { return [pscustomobject]@{ Choice = 'skip'; Groups = @() } }
      continue
    }
    Write-GmsaWarn "  '$ans' not understood"
  }
  return $none
}

function Add-GmsaAcceptedFileServer { param([object[]]$Existing = @(), [string[]]$Servers = @(), [string]$By = '')
  if (-not $By) { $By = try { [Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { "$env:USERDOMAIN\$(if ($env:USERNAME) { $env:USERNAME } else { $env:USER })" } }
  $out = @($Existing | Where-Object { $_ })
  foreach ($s in @($Servers | Where-Object { $_ })) {
    $k = Get-GmsaServerKey $s
    if (@($out | Where-Object { (Get-GmsaServerKey ([string]$_.Server)) -eq $k })) { continue }
    $out += [pscustomobject]@{ Server = $k; Accepted = (Get-Date).ToString('yyyy-MM-dd'); By = $By }
  }
  return $out
}

# Every storage path on a file server whose paths discover did not read. Pure.
function Get-GmsaUnreadStorage { param([object]$Inventory)
  $readPaths = @{}
  foreach ($fs in @($Inventory.FileServers)) { foreach ($p in @($fs.Paths)) { if ($p.PSObject.Properties.Name -contains 'AclFrom' -and $p.AclFrom) { $readPaths[([string]$p.Path).TrimEnd('\').ToLower()] = $true } } }
  @(foreach ($r in @($Inventory.Recorders)) {
      foreach ($st in @($r.Storage)) {
        $u = Get-GmsaUncParts ([string]$st.Path); if (-not $u -or $readPaths.ContainsKey($u.Path.ToLower())) { continue }
        $f = @($Inventory.FileServers) | Where-Object { (Get-GmsaServerKey ([string]$_.Host)) -eq (Get-GmsaServerKey $u.Server) } | Select-Object -First 1
        $pe = if ($f) { @($f.Paths) | Where-Object { ([string]$_.Path).TrimEnd('\') -ieq $u.Path -and $_.PSObject.Properties.Name -contains 'Error' -and $_.Error } | Select-Object -First 1 } else { $null }
        $why = if ($pe) { [string]$pe.Error } elseif ($f -and $f.PSObject.Properties.Name -contains 'Error' -and $f.Error) { [string]$f.Error } elseif ($f -and -not $f.Reachable) { 'not reachable' } else { 'path not read' }
        [pscustomobject]@{ Server = Get-GmsaServerKey $u.Server; ServerName = [string]$u.Server; Recorder = Get-GmsaShortName ([string]$r.Host); RecorderName = [string]$r.Name
                           Kind = [string]$st.Kind; Name = [string]$st.Name; Path = [string]$st.Path; Why = $why }
      } })
}

# Observed in testing (XProtect 2024 R2): the Management Server removes, moves or edits an archive storage only
# while its path answers -- "VMO61110: The archive is unavailable" (unmount is allowed, but the removal is still refused). With an
# empty folder shared again at the same path (and the archive mounted), the removal went through.
function Show-GmsaArchivePlaceholderHelp { param([object]$Item)
  $u = Get-GmsaUncParts ([string]$Item.Path); $rest = if ($u) { $u.Path.Substring($u.ShareUnc.Length).TrimStart('\') } else { '' }
  Write-GmsaWarn '  Milestone removes an archive only while its path answers (otherwise removal, move and path change are all refused with VMO61110).'
  Write-GmsaInfo "  To remove it: make $($Item.Path) answer with an EMPTY folder for a few minutes, run storage again and answer r:"
  Write-GmsaInfo "    1. on a Windows file server: create an empty folder and share it as '$(if ($u) { $u.Share } else { '<share>' })', with the folder $(if ($rest) { "'$rest' " })inside;"
  Write-GmsaInfo "       give the recorder's service account (and its gMSA) Modify on it"
  Write-GmsaInfo "    2. the name $(if ($u) { $u.Server } else { '<server>' }) must reach that share: a DNS record (A or CNAME) for it, and on that file server"
  Write-GmsaInfo '       acceptance of the extra name (SMB rejects an alias otherwise: register it with netdom computername /add, or set'
  Write-GmsaInfo '       DisableStrictNameChecking -- a security setting: undo it afterwards); Kerberos to the alias also needs its SPN'
  Write-GmsaInfo '    3. storage, r, REMOVE; then delete the DNS record, the share and the folder'
  Write-GmsaInfo '  Or accept the risk instead (a): the recorder is converted, and this archive keeps failing as it does now.'
}

function Invoke-GmsaStorageReview {
  param([hashtable]$Provider, [object]$Inventory, [string]$WorkDir, [switch]$Interactive)
  $ms = [string]$Inventory.ManagementServer
  Write-GmsaHeading "Storage on file servers that could not be read: $ms"
  $refs = @(Get-GmsaUnreadStorage $Inventory)
  if (-not $refs) { Write-GmsaOk 'discover read every file server path the recorders use: nothing to review'; return [pscustomobject]@{ Removed = 0; Accepted = 0; Open = 0 } }
  $set = Read-GmsaSettings $WorkDir $ms
  try { & $Provider.Connect $(if ($Inventory.ManagementFqdn) { [string]$Inventory.ManagementFqdn } else { $ms }) } catch { Write-GmsaWarn "Management Server not reached ($($_.Exception.Message)): storage details and removal unavailable" }
  $removed = 0; $acceptedN = 0; $open = 0; $script:GmsaReadGroupsCache = $null
  foreach ($g in @($refs | Group-Object Server)) {
    $srv = $g.Name; $items = @($g.Group)
    $probe = $null; try { $probe = & $Provider.FileServerProbe ([string]$items[0].ServerName) } catch {}
    Write-GmsaInfo ''
    Write-GmsaFail "file server ${srv}: $($items[0].Why)"
    if ($probe) { Write-GmsaInfo "  now, from this console: DNS $(if ($probe.Resolves) { "resolves ($($probe.Address))" } else { 'does not resolve' }); ping $(if ($probe.Ping) { 'answers' } else { 'no answer' }); SMB 445 $(if ($probe.Smb) { 'open' } else { 'no answer' })" }
    $acc = @($set.AcceptedFileServers) | Where-Object { $_ -and (Get-GmsaServerKey ([string]$_.Server)) -eq $srv } | Select-Object -First 1
    if ($acc) { $gc = Get-GmsaAcceptedGroupChoice $acc
                Write-GmsaWarn "  risk already accepted $($acc.Accepted) by $($acc.By): $(switch ($gc) { 'groups' { "its recorders' gMSAs join $(@($acc.Groups) -join ', ')" } 'skip' { 'group membership skipped' } default { 'no group chosen yet' } }) (a = choose again)" }
    # where Milestone uses it, with the Management Server's details
    $live = @()
    foreach ($it in $items) {
      $det = $null; try { $det = @(& $Provider.RecorderStorage $it.RecorderName) | Where-Object { ([string]$_.Path).TrimEnd('\') -ieq ([string]$it.Path).TrimEnd('\') } | Select-Object -First 1 } catch { Write-GmsaTrace "storage details for $($it.RecorderName): $($_.Exception.Message)" }
      $it | Add-Member -NotePropertyName Detail -NotePropertyValue $det -Force
      $ret = if ($det -and $det.RetainMinutes) { "{0:N1} days" -f ([double]$det.RetainMinutes / 1440) } else { '?' }
      if ($it.Kind -eq 'archive') {
        $lr = if ($det -and $det.LiveRetainMinutes) { "{0:N1} days" -f ([double]$det.LiveRetainMinutes / 1440) } else { '?' }
        Write-GmsaLine 'warn' ("  {0}: ARCHIVE '{1}' {2} (keeps {3}; archived from live storage '{4}', which keeps {5})" -f $it.Recorder, $it.Name, $it.Path, $ret, $(if ($det) { $det.Storage } else { '?' }), $lr)
      } else { $live += $it; Write-GmsaLine 'fail' ("  {0}: LIVE storage '{1}' {2} (keeps {3}): its cameras record there" -f $it.Recorder, $it.Name, $it.Path, $ret) }
    }
    if (-not $Interactive) { $open++; Write-GmsaInfo "  (unattended: nothing changed; plan -AcceptFileServer $srv converts its recorders anyway)"; continue }
    $archives = @($items | Where-Object { $_.Kind -eq 'archive' })
    $menu = @(); if ($archives) { $menu += 'r = remove its archive storage(s) from Milestone (the server is gone)' }; $menu += $(if ($acc) { 'a = choose the AD group(s) their gMSAs join for access there' } else { 'a = accept the risk, convert its recorders anyway, and choose the AD group(s) their gMSAs join there' }); $menu += 'Enter = leave it (its recorders stay blocked)'
    foreach ($m in $menu) { Write-GmsaInfo "  $m" }
    if ($live) { Write-GmsaWarn "  a live storage is not removed here: move its cameras to another storage in the Management Client first" }
    $ans = [string](Read-GmsaAnswer "  ${srv}: r, a or Enter")
    if ($ans -match '^r' -and $archives) {
      foreach ($it in $archives) {
        $lr = if ($it.Detail -and $it.Detail.LiveRetainMinutes) { "{0:N1} days" -f ([double]$it.Detail.LiveRetainMinutes / 1440) } else { 'its live retention' }
        Write-GmsaWarn "  removing '$($it.Name)' from $($it.Recorder): recordings are then kept for $lr on its live storage and deleted after that (nothing can reach the archive on $srv now)"
        if (-not (Confirm-GmsaAction "  Remove archive '$($it.Name)' ($($it.Path)) from $($it.Recorder)?" -Word 'REMOVE')) { Write-GmsaInfo '  left as it is'; $open++; continue }
        Write-GmsaIntent "storage:$($it.Recorder)/$($it.Name)" $it.Recorder 'remove archive storage' @{ path = $it.Path; storage = $(if ($it.Detail) { [string]$it.Detail.Storage } else { '' }) }
        try { $l = & $Provider.RemoveArchive $it.RecorderName $(if ($it.Detail) { [string]$it.Detail.Storage } else { '' }) $it.Name
              Write-GmsaResult "storage:$($it.Recorder)/$($it.Name)" $it.Recorder 'remove archive storage' 'OK' @{ detail = [string]$l }; Write-GmsaOk "  $l"; $removed++ }
        catch { $m = $_.Exception.Message
                Write-GmsaResult "storage:$($it.Recorder)/$($it.Name)" $it.Recorder 'remove archive storage' 'FAILED' @{ reason = $m }; Write-GmsaFail "  $m"; $open++
                if ($m -match 'VMO61110|archive is unavailable') { Show-GmsaArchivePlaceholderHelp $it } }
      }
      if ($live) { $open++ }
    } elseif ($ans -match '^a') {
      $recs = @($items | ForEach-Object { $_.Recorder } | Sort-Object -Unique)
      $ok = [bool]$acc
      if (-not $ok) {
        Write-GmsaWarn "  accepting: $($recs -join ', ') will be converted without $srv's permissions read. Next, choose the AD group their gMSAs join for access there"
        if (Confirm-GmsaAction "  Accept the risk for ${srv}?" -Word 'ACCEPT') {
          $set.AcceptedFileServers = @(Add-GmsaAcceptedFileServer @($set.AcceptedFileServers) @($srv)); Save-GmsaSettings $WorkDir $ms $set
          Write-GmsaJournalRecord @{ event = 'finding'; level = 'warn'; target = $srv; message = "file server $srv not read: risk accepted; its recorders are converted without their access there checked" }
          $acceptedN++; $ok = $true; Write-GmsaOk "  accepted (kept in the settings; the status report lists its paths as ACCEPTED RISK)"
        } else { Write-GmsaInfo '  left as it is'; $open++ } }
      if ($ok) {
        if (-not $script:GmsaReadGroupsCache) { $script:GmsaReadGroupsCache = @{ Groups = @(Get-GmsaReadServerGroups $Inventory) } }
        $sel = Select-GmsaFileServerGroups -Provider $Provider -Server $srv -Candidates @($script:GmsaReadGroupsCache.Groups) -Recorders $recs
        if ($sel.Choice) { $set.AcceptedFileServers = @(Set-GmsaAcceptedFileServerGroups @($set.AcceptedFileServers) $srv $sel.Choice @($sel.Groups)); Save-GmsaSettings $WorkDir $ms $set
          $msg = if ($sel.Choice -eq 'groups') { "file server $srv not read: its recorders' gMSAs join $(@($sel.Groups) -join ', ') (operator's choice)" } else { "file server $srv not read: group membership skipped by the operator" }
          Write-GmsaJournalRecord @{ event = 'finding'; level = 'warn'; target = $srv; message = $msg }
          if ($sel.Choice -eq 'groups') { Write-GmsaOk "  kept: plan adds the gMSAs of $($recs -join ', ') to $(@($sel.Groups) -join ', '); verify checks the membership" } else { Write-GmsaWarn '  kept: no group membership for this file server' }
        } else { Write-GmsaWarn "  no group chosen yet: plan asks again (interactive)" } }
    } else { Write-GmsaInfo "  ${srv}: left as it is"; $open++ }
  }
  if ($removed -or $acceptedN) { Write-GmsaInfo 'next: discover and plan again (menu 8, assess), so the plan sees the change' }
  return [pscustomobject]@{ Removed = $removed; Accepted = $acceptedN; Open = $open }
}
