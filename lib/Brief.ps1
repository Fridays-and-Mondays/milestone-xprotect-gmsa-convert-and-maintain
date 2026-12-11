<#
  Brief.ps1 -- the change-management report: what the plan changes, in plain English first, then one
  table per change with the operation, scope, impact on recording, back-out and verification.

  Pure: built from the inventory, the plan, the audit rows and (optionally) the journal's step states,
  so it is unit-tested and the same text is produced on every run of `plan`. Written by plan (and so by
  assess) as <ms>.change-report.md plus a timestamped copy; apply and verify never rewrite it, so the
  copy attached to the change request stays the before-change record.
#>
Set-StrictMode -Version Latest

function ConvertTo-GmsaMd { param([string]$Text) if ($null -eq $Text) { return '' }; return ($Text -replace '\|', '\|' -replace '<', '&lt;' -replace "`r?`n", ' ') }
function ConvertTo-GmsaMdCode { param([string]$Text) return ('`' + ($Text -replace '\|', '\|') + '`') }

$script:GmsaPhaseNames = [ordered]@{
  '1' = 'Active Directory: retrieval groups and gMSAs'
  '2' = 'File servers: access for the gMSAs (the old account''s AD groups, or matching share and NTFS rights)'
  '3' = "Management Server: add each failover gMSA with least permissions (role 'Failover Server service': Management Server Connect only, no client logon, not an administrator)"
  '4' = 'Failover recorders, before their primaries'
  '5' = 'Primary recorders, in waves within failover capacity'
  '6' = 'Milestone services: NETWORK SERVICE (hosts not converted); recovery restarts (hosts on their gMSA)'
  '7' = 'Active Directory: Kerberos SPNs to the gMSAs'
  '8' = 'Verify'
}

# Per-host decision -> what the report says apply does about it.
function Get-GmsaDecisionEffect {
  param([object]$Decision)
  switch ($Decision.Action) {
    'Convert' { return "converted to $($Decision.Gmsa)" }
    'Done'    { return 'none: already on its gMSA' }
    'Skip'    { return 'not changed: shares the host with the Management Server' }
    'Report'  { return 'not changed: reported only' }
    'Blocked' { return 'not changed until the cause is fixed and plan is run again' }
    default   { return 'not changed' }
  }
}

function Get-GmsaRecordingImpact {
  param([object]$Step)
  $d = $Step.Detail
  switch ($Step.Kind) {
    'convert-failover' {
      if ($d.Pool) {
        if (@(([string]$d.Members) -split ';' | Where-Object { $_ }).Count -le 1) { return "None while the recording servers run, but failover group $($d.Pool) has only this member: its recording servers have no standby until $($Step.Target) is back (a few minutes)." }
        return "None expected: the other members of failover group $($d.Pool) keep covering while $($Step.Target) converts (members are converted one at a time)." }
      return "$($d.Covers) keeps recording but has no standby while $($Step.Target) converts (minutes; longer if a reboot is needed)."
    }
    'convert-wave' {
      $hs = @($d.Primaries | ForEach-Object { $_.Host }) -join ', '
      switch ([string]$d.Cover) {
        'dedicated' { return "$(if (@($d.Primaries).Count -gt 1) { "Each recorder fails over to its own failover ($(Get-GmsaWavePartners $d)), all at the same time, while converting, then fails back." } else { "$hs fails over to $(Get-GmsaWavePartners $d) while it converts, then fails back." }) The hand-over in each direction is the same as any failover (UNVERIFIED duration: measure in rehearsal). Recordings made on the failover are merged back after fail-back." }
        'pool'      { return "$hs fails over to failover group $($d.Pool) (at most $($d.Capacity) primary offline at once), converts, then fails back. Hand-over as for any failover (UNVERIFIED duration). Recordings made on the failover are merged back after fail-back." }
        default     { return "RECORDING STOPS on $hs for the whole conversion (no failover covers it; included by -AllowRecordingGap)." }
      }
    }
    default { return 'None.' }
  }
}

# Plain-English and reference text for one plan step.
function Get-GmsaChangeBrief {
  param([object]$Step, [object]$Plan)
  $d = $Step.Detail; $t = $Step.Target
  $worker = 'runs the conversion worker on the host as a scheduled task under the server admin account. The worker gives the gMSA the local rights the Milestone components need when they do not run as NETWORK SERVICE: http.sys URL reservations, certificate private-key read, Modify on C:\ProgramData\Milestone, Log on as a service, Performance Monitor Users; then switches every Milestone XProtect service and VideoOS IIS application pool to the gMSA (no password) and removes the per-component client secret so each component registers again under the gMSA. gmsactl then confirms every Milestone service runs as the gMSA.'
  $reboot = 'If the host cannot yet use the gMSA (its new group membership is not in its Kerberos ticket), it is rebooted first.'
  $backoutHost = 'Set each Milestone XProtect service and VideoOS application pool back to the previous account (Services console or Win32_Service Change with that account''s password; IIS Manager for the pools) and start them. The previous account is not changed or disabled by gmsactl and keeps its rights, so it can run the services again. The rights added for the gMSA are additive and can stay. Needs the previous account''s password. UNVERIFIED: no automated back-out command; rehearse it.'
  switch ($Step.Kind) {
    'ad-gmsa' {
      return [pscustomobject]@{
        Plain     = "Create the managed service account $($d.Gmsa) for $t, and the group whose members may use its password."
        Operation = "Create global security group $($d.Group) if it does not exist, add computer $($d.Computer) to it, and create gMSA $($d.Gmsa) with PrincipalsAllowedToRetrieveManagedPassword = $($d.Group). Checks first that the domain has a KDS root key. Run with the AD account."
        Scope     = "Active Directory: 1 group, 1 computer membership, 1 gMSA."
        Impact    = 'None on running services: new objects only. Active Directory changes the gMSA password automatically from now on (default every 30 days); no person knows or stores it.'
        Recording = 'None.'
        Backout   = "Remove-ADServiceAccount $($d.Gmsa.TrimEnd('$')); Remove-ADGroupMember $($d.Group) $($d.Computer); Remove-ADGroup $($d.Group) (only when gmsactl created them; the journal says)."
        Verify    = "Get-ADServiceAccount $($d.Gmsa.TrimEnd('$')) -Properties PrincipalsAllowedToRetrieveManagedPassword; on $t after its next reboot: Test-ADServiceAccount $($d.Gmsa.TrimEnd('$')) returns True."
      }
    }
    'fs-grant' {
      $need = @(); if ($d.NeedShare) { $need += "share right $($d.ShareRight) on $($d.ShareUnc)" }; if ($d.NeedNtfs) { $need += "NTFS $($d.NtfsRights) on $($d.Path) (this folder, subfolders and files)" }
      $op = if ($need) { "Grant $($d.Gmsa) $($need -join ' and '): the same rights $($d.From) has there now. Share: Grant-SmbShareAccess on $t; NTFS: icacls /grant. Run with the file-server account." } else { "Nothing: $($d.Gmsa) already has the rights $($d.From) has." }
      $notes = if ($d.Notes) { " Notes: $($d.Notes)" } else { '' }
      return [pscustomobject]@{
        Plain     = "Let recorder $($d.Recorder)'s new account write its $($d.Kind) storage on file server $t, exactly as the current account does.$notes"
        Operation = $op
        Scope     = "File server $t, path $($d.Path)$(if (-not $d.WindowsFileServer) { ' (not reached over CIM/WinRM: share rights are set on that server by its administrator)' })."
        Impact    = "Additive: the existing rights of $($d.From) are kept, so the recorder keeps writing before and after its conversion."
        Recording = 'None.'
        Backout   = "Revoke-SmbShareAccess -Name $($d.Share) -AccountName $($d.Gmsa) (on $t); icacls `"$($d.Path)`" /remove $($d.Gmsa)."
        Verify    = "Get-SmbShareAccess -Name $($d.Share) (on $t) and Get-Acl `"$($d.Path)`" list $($d.Gmsa) with the same rights as $($d.From); gmsactl verify."
      }
    }
    'host-storage' {
      return [pscustomobject]@{
        Plain     = "Let $($d.Gmsa) use the recorder's own storage on ${t}: Modify on $(@($d.Paths) -join ', '), as the old account has as the folders' owner."
        Operation = "On ${t}: icacls <path> /grant <gMSA SID>:(OI)(CI)M (inherited by every folder and file below).$(if ($d.Converted) { ' The host already runs as the gMSA: if its Recording Server could not open that storage at its last start, it is restarted.' })"
        Scope     = "NTFS permissions on ${t}: $(@($d.Paths) -join ', ')."
        Impact    = "Additive. Without it the Recording Server runs and registers but cannot open that storage: nothing is recorded there."
        Recording = $(if ($d.Converted) { 'A Recording Server restart only when its storage is not loaded (its failover covers it meanwhile).' } else { 'None: done before the failover, while the old account records.' })
        Backout   = "icacls <path> /remove $($d.Gmsa) (on $t)."
        Verify    = "gmsactl register (menu 15): no 'recorder storage' row; RecorderEngine.log shows 'Bank directory is available' for each storage."
      }
    }
    'ad-logonright' {
      return [pscustomobject]@{
        Plain     = "Give $($d.Gmsa) 'Log on as a service' on $t the way $($d.From) has it: through Group Policy '$($d.Gpo)', by adding it to $(@($d.Groups) -join ', ')."
        Operation = "With the AD account: add $($d.Gmsa) to $(@($d.Groups) -join ', '). $(if ($d.Converted) { "The host already runs as the gMSA: the right is also granted locally (secedit) and the Milestone services that ran before gmsactl and are stopped now are started." } else { 'The conversion grants the right locally as well; the group keeps it after the next policy refresh.' })"
        Scope     = "Active Directory: group membership of $($d.Gmsa)$(if ($d.Converted) { "; on ${t}: the local 'Log on as a service' list and stopped Milestone services" })."
        Impact    = "Without it, that policy removes the right at its next refresh and every later start of the gMSA's services fails (event 7041)."
        Recording = $(if ($d.Converted) { 'None: only stopped services are started.' } else { 'None.' })
        Backout   = "Remove-ADGroupMember -Identity <group> -Members $($d.Gmsa)."
        Verify    = "gmsactl verify: 'Log on as a service' held from the policy; or gpresult /h on $t."
      }
    }
    'ad-groupjoin' {
      return [pscustomobject]@{
        Plain     = "Give $($d.Gmsa) the file-server access $($d.From) has, by adding it to the same AD group(s): $(@($d.Groups) -join ', ')."
        Operation = "With the AD account: for each group named in the share and NTFS permissions of $(@($d.Paths) -join ', '), check that $($d.From) is a member (directly or nested, from its tokenGroups), then add $($d.Gmsa) to it. Groups the old account is not in are skipped; privileged and built-in groups are never joined. No share or folder permission is changed."
        Scope     = "Active Directory: group membership of $($d.Gmsa)."
        Impact    = "None until the gMSA's services start: a service logon picks up the new group. The host's DC (a read-only DC too) must have the membership by then."
        Recording = 'None.'
        Backout   = "Remove-ADGroupMember -Identity <group> -Members '$($d.Gmsa)' for each group above."
        Verify    = "gmsactl verify checks that $($d.Gmsa) is in each group the old account is in."
      }
    }
    'mgmt-vmsrole' {
      return [pscustomobject]@{
        Plain     = "Add failover recorder $($d.Failover)'s new account (gMSA) to the Management Server with least permissions: a Milestone role with Management Server Connect only, no client logon, not an administrator."
        Operation = "Through the Management Server API (MilestonePSTools, Milestone account): create the role 'Failover Server service' if missing (Management Server Connect only; Smart Client, Mobile and Web logon off), then add $($d.Gmsa) by SID. If the role already allows more, or the gMSA is also in Administrators, the step reports it and leaves it. Tested with XProtect 2024 R2: a Failover Server signs in with its own IDP client secret; it watched, re-registered, took over and failed back with its gMSA in this role and also in no role, so the role is a safeguard, not an observed requirement."
        Scope     = "Milestone configuration: one role (created once) and one role member, $($d.Gmsa)."
        Impact    = 'No restart and no application-pool recycle.'
        Recording = 'None.'
        Backout   = "In the Management Client, Security > Roles > Failover Server service: remove $($d.Gmsa) (or delete the role once it has no members)."
        Verify    = "gmsactl verify lists $($d.Gmsa) in role 'Failover Server service' and warns if it is also in Administrators; after the failover converts, the Failover Server reports that it is enabled."
      }
    }
    'convert-failover' {
      $guard = if ($d.Pool) { "Before starting: another member of failover group $($d.Pool) must be running and the Management Server must be up." } else { "Before starting: $($d.Covers) must be recording and $t must not be covering it at that moment." }
      return [pscustomobject]@{
        Plain     = "Move failover recorder $t from its user account to $($d.Gmsa). Failover recorders are converted before the primaries they cover, so a primary always fails over to a standby that already runs on the new account type."
        Operation = "$guard $reboot gmsactl then $worker"
        Scope     = "Host $t$(if ($d.Pool) { " (failover group $($d.Pool))" }): Milestone services, IIS application pools, local rights listed above."
        Impact    = "Every user signed in to $t (console, remote desktop, disconnected) is signed out first, so no tray controller holds the old account. The Milestone services on $t restart under the new account; $t may be rebooted once. Management Client shows the failover server briefly unavailable."
        Recording = (Get-GmsaRecordingImpact $Step)
        Backout   = $backoutHost
        Verify    = "gmsactl verify; on ${t}: Get-CimInstance Win32_Service -Filter `"DisplayName like 'Milestone XProtect%'`" shows StartName $($d.Gmsa) and State Running; Management Client shows the failover server enabled."
      }
    }
    'convert-wave' {
      $hs = @($d.Primaries | ForEach-Object { $_.Host }); $gs = @($d.Primaries | ForEach-Object { "$($_.Host) -> $($_.Gmsa)" })
      $cover = switch ([string]$d.Cover) { 'dedicated' { "dedicated failover $(Get-GmsaWavePartners $d)" } 'pool' { "failover group $($d.Pool) ($($d.Capacity) at a time)" } default { 'no failover' } }
      return [pscustomobject]@{
        Plain     = "Move primary recorder$(if ($hs.Count -gt 1) { 's' }) $($hs -join ', ') to $(if ($hs.Count -gt 1) { 'their own gMSAs' } else { 'its own gMSA' }) while $cover records in $(if ($hs.Count -gt 1) { 'their' } else { 'its' }) place."
        Operation = "For each primary ($($gs -join '; ')): check it is recording and the failover is ready; stop its Recording Server so the failover takes over. $reboot gmsactl then $worker Then start the Recording Server (fail back, always, even if the conversion failed), wait for the failover's recordings to merge back, and run a short failover/fail-back test on the new account (skipped with -SkipPostTest)."
        Scope     = "Host$(if ($hs.Count -gt 1) { 's' }) $($hs -join ', '): Milestone services, IIS application pools, local rights."
        Impact    = "Every user signed in to each host (console, remote desktop, disconnected) is signed out first, so no tray controller holds the old account. The Milestone services on each host restart under the new account; a host may be rebooted once while it is failed over. Operators may see the cameras reconnect or a failover indication."
        Recording = (Get-GmsaRecordingImpact $Step)
        Backout   = $backoutHost
        Verify    = "gmsactl verify; per host: Milestone services run as the gMSA and are Running; Management Client shows the recorder connected; Smart Client plays live and recorded video from its cameras, including the conversion window."
      }
    }
    'svc-netsvc' {
      return [pscustomobject]@{
        Plain     = "Run $(@($d.Services) -join ' and ') on $t as NETWORK SERVICE, Milestone's default, instead of $($d.From): no password to store or rotate, no domain account to retire later."
        Operation = "First, for the Mobile Server: its sign-in identity (NETWORK SERVICE on the Management Server host, the host's computer account elsewhere) is added to the Milestone role 'Mobile Server service', created if missing with Management Server Connect, Read and Edit only and no client logon. It is not made a VMS administrator: each client user signs in through the Mobile Server with the user's own credentials, and the Mobile Server's own sign-in needs only that role. Then on ${t}, as a scheduled task under the server admin account: give NETWORK SERVICE what $($d.From) had for these services (URL reservations and certificate keys it held, Modify on the component's ProgramData folder, Performance Monitor Users for the Data Collector), switch the services to NETWORK SERVICE, reset the Data Collector's client secret (backed up) and run ServerConfigurator /register so it registers again, start them. Afterwards the step waits until the Mobile Server listens on its ports."
        Scope     = "Host ${t}: these services only. The Management Server, Event Server and Log Server are not changed."
        Impact    = 'The services restart: the Mobile Server is unavailable for about a minute (mobile and web clients reconnect); the Data Collector''s system-monitor data pauses. The Management Server, its application pools and Smart Client / Management Client sessions are not touched (the application pools are recycled only as a fallback, if the Management Server still refuses the Mobile Server''s sign-in after 4 minutes).'
        Recording = 'None.'
        Backout   = "Set the services back to $($d.From) (Services console, with its password) and restore the Data Collector's idp.sec from idp.sec.pre-netsvc.bak, then restart them. The rights added for NETWORK SERVICE can stay; the member of role 'Mobile Server service' can be removed in the Management Client (Roles)."
        Verify    = "gmsactl verify (NETWORK SERVICE line for $t); the Mobile Server answers its clients; the Management Client's System Monitor shows $t."
      }
    }
    'svc-startup' {
      return [pscustomobject]@{
        Plain     = "Keep $(@($d.Services) -join ' and ') on $t from staying stopped after a failed start: restart them when they fail, also when the gMSA logon fails because no domain controller answered, and keep trying until one does."
        Operation = "For each automatic service: recovery actions restart after 1, 2 and 5 minutes, then every 5 minutes, failure count reset after one day (sc.exe failure reset= 86400 actions= restart/60000/restart/120000/restart/300000); a service set to Automatic (Delayed Start) is set to Automatic (sc.exe config start= auto), because with no domain controller the cached logon worked only in the first minutes after boot. Manual and Disabled services are not changed. The values found are kept in the work folder (<host>.startup-before.json)."
        Scope     = "Host ${t}: these services only."
        Impact    = 'Nothing restarts now. The settings take effect at the next failure or boot.'
        Recording = 'None.'
        Backout   = "gmsactl rollback of this host puts the recorded values back. By hand: sc.exe failure <service> with the reset and actions recorded in <host>.startup-before.json (and sc.exe config <service> start= delayed-auto where it was delayed)."
        Verify    = "gmsactl verify (start settings line for $t); sc.exe qc and sc.exe qfailure on each service."
      }
    }
    'ad-spn' {
      $from = if ($d.From) { $d.From } else { 'no other account' }
      return [pscustomobject]@{
        Plain     = "Let Kerberos work for $t's Milestone services under $($d.Gmsa): move their VideoOS service principal names (SPNs) to the gMSA."
        Operation = "For each of $(@($d.Spns) -join ', ') ($($d.Ports)): remove it from any other account that holds it (now: $from, if registered there), then add it to $($d.Gmsa). Every account is checked for the right to write servicePrincipalName before anything changes. Run with the AD account (or -SpnCredential). It needs Write servicePrincipalName on the gMSA and on the old account: an account that only created the gMSA cannot write these SPNs, so the permissions step (menu 11) checks the operator group for that right and sets it with a Domain Admin account when it is missing."
        Scope     = "Active Directory: servicePrincipalName on $($d.Gmsa) and on the account(s) that held these SPNs."
        Impact    = "No restart. Clients that ask for a Kerberos ticket for these services get one the gMSA can decrypt. Until this step runs, a converted host's services use NTLM (as they do today when no SPN exists); if an old account still holds an SPN, Kerberos for that service fails until the SPN moves. A client holding a ticket made before the move keeps using it until it expires (up to 10 hours by default) or klist purge clears it."
        Recording = 'None.'
        Backout   = "setspn -D <spn> $($d.Gmsa) for each SPN above, and setspn -S <spn> <previous account> for each one the journal shows was removed from it."
        Verify    = "setspn -L $($d.Gmsa) lists the SPNs above; setspn -Q <spn> shows one account; gmsactl verify (Kerberos line for $t)."
      }
    }
    'ad-spn-http' {
      return [pscustomobject]@{
        Plain     = "Let Kerberos work when clients reach the Management Server $t by another name ($($d.Aliases)): register HTTP SPNs for those names on the account that opens its IIS tickets."
        Operation = "For each of $(@($d.Spns) -join ', '): remove it from any other account that holds it, then add it to $($d.Account). $($d.Why). Every account is checked for the right to write servicePrincipalName before anything changes; run with the AD account (or -SpnCredential). Adding a name the computer does not carry is not covered by the computer's own validated write, so a Domain Admin or a delegated Write servicePrincipalName is usually needed."
        Scope     = "Active Directory: servicePrincipalName on $($d.Account) and on any account that held these SPNs."
        Impact    = "No restart. A client that reaches $t by one of these names can get a ticket that IIS can open, instead of falling back to NTLM. A client keeps a ticket (or the failure to get one) until it expires (up to 10 hours by default) or klist purge clears it."
        Recording = 'None.'
        Backout   = "setspn -D <spn> $($d.Account) for each SPN above, and setspn -S <spn> <previous account> for each one the journal shows was removed from another account."
        Verify    = "setspn -Q <spn> shows $($d.Account) only; gmsactl verify (HTTP SPN line for $t); gmsactl ntlm after user activity."
      }
    }
    'verify' {
      return [pscustomobject]@{
        Plain = 'Read every converted host and file server again and compare with the plan.'; Operation = 'Read-only checks (the same as gmsactl verify).'
        Scope = 'All hosts in the plan.'; Impact = 'None.'; Recording = 'None.'; Backout = 'Not applicable.'; Verify = 'Its own output; the journal records the result.'
      }
    }
  }
}

# The report, as Markdown lines.
function Get-GmsaChangeReportLines {
  param([object]$Plan, [object]$Inventory, [object[]]$Audit = @(), [hashtable]$StepState = @{}, [string]$Version = '', [string]$Generated = (Get-Date).ToString('yyyy-MM-dd HH:mm'))
  $md = { param($x) ConvertTo-GmsaMd ([string]$x) }
  $Audit = @($Audit | Where-Object { $null -ne $_ })
  $L = New-Object System.Collections.Generic.List[string]
  $dec = @($Plan.Decisions)
  $conv = @($dec | Where-Object { $_.Action -eq 'Convert' })
  $steps = @($Plan.Steps)
  $waves = @($steps | Where-Object { $_.Kind -eq 'convert-wave' })
  $fos = @($steps | Where-Object { $_.Kind -eq 'convert-failover' })
  $old = @($conv | ForEach-Object { @($_.OldAccounts) } | Sort-Object -Unique)
  $gap = @($waves | Where-Object { [string]$_.Detail.Cover -eq 'none' })

  $L.Add("# Change report: Milestone service accounts to gMSA ($($Plan.ManagementServer))")
  $L.Add('')
  $L.Add("Plan $(Format-GmsaPlanLabel $Plan), $(@($steps).Count) steps. Generated $Generated by gmsactl $Version from the inventory of $(if ($Inventory.Discovered -is [datetime]) { $Inventory.Discovered.ToString('yyyy-MM-dd HH:mm') } else { [string]$Inventory.Discovered }). Nothing has been changed by producing this report.")
  $L.Add('')
  $L.Add('## In plain English')
  $L.Add('')
  if (-not $conv) {
    $L.Add('No recorder needs converting: there is nothing to change. The sections below list what was found.')
  } else {
    $L.Add("$($conv.Count) Milestone server(s) run their services under user account(s) $(& $md ($old -join ', ')) whose password a person sets and has to change by hand on every server. The change moves each of them to its own **group managed service account (gMSA)**: an Active Directory account whose password Active Directory sets and rotates by itself, that no person knows, and that only that one server can use.")
    $L.Add('')
    $L.Add('What changes, in order:')
    $L.Add('')
    $L.Add("1. **Active Directory** (no effect on running systems): one gMSA and one small group per server.")
    $L.Add("2. **File servers** (no effect on running systems): each new account gets the same rights on the recording and archive folders that the current account has. Nothing is removed.")
    if ($fos) { $L.Add("3. **Failover recorders first** ($($fos.Count)): each switches to its new account while its primaries keep recording.") }
    if ($waves) { $L.Add("$(if ($fos) { '4' } else { '3' }). **Primary recorders** ($(@($waves | ForEach-Object { @($_.Detail.Primaries) }).Count)): each fails over to its standby, switches account, and fails back. Never more at once than the failover recorders can cover.") }
    $L.Add('')
    $L.Add("**What people notice:** recording continues through failover; operators may see a camera reconnect or a failover indication while a recorder hands over and back. A server may be restarted once so it can use its new account.$(if ($gap) { " **$(@($gap | ForEach-Object { @($_.Detail.Primaries) | ForEach-Object { $_.Host } }) -join ', ') stop(s) recording during conversion: no failover covers it.**" })")
    $L.Add('')
    $L.Add('**What does not change:** the cameras, recordings, retention, users and their rights, and the Management Server host''s own services. The old account is not disabled or deleted; it keeps its rights until it is retired separately (see "Not changed by apply").')
  }
  $L.Add('')
  $L.Add('## Servers and what happens to each')
  $L.Add('')
  $L.Add('| Server | Role | Now runs as | Decision | Effect of apply |')
  $L.Add('|---|---|---|---|---|')
  foreach ($d in ($dec | Sort-Object Host)) {
    $now = if ($d.PSObject.Properties.Name -contains 'OldAccounts' -and @($d.OldAccounts)) { @($d.OldAccounts) -join ', ' } else { '' }
    if (-not $now) { $h = @($Inventory.Hosts | Where-Object { $_.Host -eq $d.Host }); if ($h) { $now = (@($h[0].Services | Where-Object { $_.DisplayName -like 'Milestone XProtect*' } | ForEach-Object { [string]$_.StartName } | Sort-Object -Unique) -join ', ') } }
    $L.Add("| $(& $md $d.Host) | $(& $md (@($d.Roles) -join ', ')) | $(& $md $now) | $(& $md $d.Action): $(& $md $d.Reason) | $(& $md (Get-GmsaDecisionEffect $d)) |")
  }
  if (@($Plan.Warnings)) { $L.Add(''); $L.Add('**Warnings from the plan:**'); $L.Add(''); foreach ($w in @($Plan.Warnings)) { $L.Add("- $(& $md $w)") } }

  $L.Add('')
  $L.Add('## Recording during the change')
  $L.Add('')
  $L.Add('| Recorder | Covered by | At most offline at once | Effect on recording |')
  $L.Add('|---|---|---|---|')
  foreach ($w in $waves) {
    $cov = switch ([string]$w.Detail.Cover) { 'dedicated' { Get-GmsaWavePartners $w.Detail } 'pool' { "group $($w.Detail.Pool)" } default { 'nothing' } }
    $L.Add("| $(& $md (@($w.Detail.Primaries | ForEach-Object { $_.Host }) -join ', ')) | $(& $md $cov) | $(& $md $w.Detail.Capacity) | $(& $md (Get-GmsaRecordingImpact $w)) |")
  }
  foreach ($f in $fos) { $L.Add("| (failover) $(& $md $f.Target) | - | 1 | $(& $md (Get-GmsaRecordingImpact $f)) |") }

  $L.Add('')
  $L.Add('## How the account audit relates to the changes')
  $L.Add('')
  $L.Add('The audit lists every place each service account is used. Each use falls in one of these groups:')
  $L.Add('')
  $groups = [ordered]@{ 'moves' = 'Moves to the gMSA (the change itself)'; 'kept' = 'Kept; the gMSA gets the same right alongside (additive)'; 'stays' = 'Not changed by apply: review' }
  $L.Add('| Group | Uses | Meaning |')
  $L.Add('|---|---|---|')
  foreach ($k in $groups.Keys) { $n = @($Audit | Where-Object { [string]$_.AfterConversion -like "$k*" }).Count; $L.Add("| $($groups[$k]) | $n | $(switch ($k) { 'moves' { 'Milestone services on the servers being converted.' } 'kept' { 'Share, NTFS, URL reservation, user right and local group entries: the old account keeps them so back-out works.' } 'stays' { 'Uses outside the Milestone services being converted (other services, scheduled tasks, VMS roles, other hosts). They keep working on the old account; it cannot be retired until they move.' } }) |") }

  $L.Add('')
  $L.Add('## Change details')
  $L.Add('')
  $L.Add('Each change below is one plan step. apply runs them in this order, asks for a typed confirmation before each phase, stops at the first failure, journals every action, and on the next run skips what is done. Create PAUSE or STOP in gmsactl-logs to pause or stop between steps.')
  $n = 0; $lastPhase = 0
  foreach ($s in $steps) {
    $n++
    if ([int]$s.Phase -ne $lastPhase) { $lastPhase = [int]$s.Phase; $L.Add(''); $L.Add("### Phase $lastPhase. $($script:GmsaPhaseNames["$lastPhase"])") }
    $b = Get-GmsaChangeBrief -Step $s -Plan $Plan
    if (-not $b) { continue }
    $status = if ($StepState.ContainsKey($s.Id) -and [string]$StepState[$s.Id] -ne 'DRY RUN') { [string]$StepState[$s.Id] } else { 'not started' }
    if ($s.Kind -eq 'fs-grant' -and -not $s.Detail.NeedShare -and -not $s.Detail.NeedNtfs -and $status -eq 'not started') { $status = 'none needed: already in place' }
    $L.Add('')
    $L.Add("#### $n. $(& $md $s.Id)")
    $L.Add('')
    $L.Add('| | |')
    $L.Add('|---|---|')
    $L.Add("| What | $(& $md $b.Plain) |")
    $L.Add("| Operation | $(& $md $b.Operation) |")
    $L.Add("| Scope | $(& $md $b.Scope) |")
    $L.Add("| Impact | $(& $md $b.Impact) |")
    $L.Add("| Recording | $(& $md $b.Recording) |")
    $L.Add("| Back-out | $(& $md $b.Backout) |")
    $L.Add("| Verify | $(& $md $b.Verify) |")
    $L.Add("| Needs first | $(if (@($s.After)) { & $md (@($s.After) -join ', ') } else { 'nothing' }) |")
    $L.Add("| Status | $(& $md $status) |")
  }

  $L.Add('')
  $L.Add('## Not changed by apply')
  $L.Add('')
  $nc = @($dec | Where-Object { $_.Action -ne 'Convert' })
  if ($nc) { foreach ($d in ($nc | Sort-Object Host)) { $L.Add("- **$(& $md $d.Host)**: $(& $md $d.Reason)") } }
  $stays = @($Audit | Where-Object { [string]$_.AfterConversion -like 'stays*' })
  if ($stays) {
    $L.Add('')
    $L.Add('Uses of the old account(s) that apply does not move (the account cannot be retired until each is moved or removed):')
    $L.Add('')
    $L.Add('| Account | Where | Kind | Item |')
    $L.Add('|---|---|---|---|')
    foreach ($r in $stays) { $L.Add("| $(& $md $r.Account) | $(& $md $r.Host) | $(& $md $r.Kind) | $(& $md $r.Item) |") }
  }
  if (-not $nc -and -not $stays) { $L.Add('Nothing.') }

  $L.Add('')
  $L.Add('## Before the change window')
  $L.Add('')
  $L.Add('- [ ] Active Directory has a KDS root key (created at least 10 hours before first use; Get-KdsRootKey).')
  $L.Add('- [ ] Accounts available: the Milestone login (VMS administrator), the AD account (creates groups and gMSAs), the server admin account (local administrator on the Milestone servers), the file-server account; and the password of the current service account, for back-out.')
  $L.Add('- [ ] Permissions step (menu 11) run: the operator group has every Active Directory right this plan needs (create groups and gMSAs in the chosen OU, add computers to the groups, write servicePrincipalName on the gMSAs and the old service accounts). Missing rights are set there with a Domain Admin account, once.')
  $L.Add('- [ ] Kerberos findings from the audit (VideoOS SPNs missing, duplicated or on the wrong account) reviewed; see KERBEROS-SPN.md.')
  $L.Add('- [ ] Backups: Management Server configuration and SQL databases; a snapshot or backup of each recorder host if available.')
  $L.Add('- [ ] Every failover recorder healthy and every primary recording at the start (apply checks this again before each step).')
  $L.Add('- [ ] Operators told that cameras may show a failover indication or reconnect during the window.')
  $L.Add('- [ ] Dry run (menu 4) reviewed: it lists exactly the steps above.')
  $L.Add('')
  $L.Add('## Verification status of this tool')
  $L.Add('')
  $L.Add('Planner rules, ordering, pool capacity and the apply sequence are tested against a simulated fleet. The conversion worker was proven on a test deployment. UNVERIFIED on a real deployment: converting failover recorders before their primaries, hand-over durations, waves larger than one, the file-server permission writes, the back-out steps above, and discovery of Mobile and other registered servers. Rehearse on a non-production pool before the first production window.')
  return $L
}

function Write-GmsaChangeReport {
  param([object]$Plan, [object]$Inventory, [string]$WorkDir, [string]$Version = '')
  $auditPath = Get-GmsaFile $WorkDir $Inventory.ManagementServer '.audit.csv'
  $audit = if (Test-Path $auditPath) { @(Import-Csv $auditPath) } else { @() }
  $state = @{}; try { $state = Get-GmsaStepState (Read-GmsaJournal (Get-GmsaJournalPath $WorkDir $Plan.ManagementServer)) $Plan.PlanId } catch { Write-GmsaTrace "report: journal state unreadable: $($_.Exception.Message)" }
  $lines = Get-GmsaChangeReportLines -Plan $Plan -Inventory $Inventory -Audit $audit -StepState $state -Version $Version
  $path = Get-GmsaFile $WorkDir $Inventory.ManagementServer '.change-report.md'
  $stamped = Get-GmsaFile $WorkDir $Inventory.ManagementServer (".{0}.change-report.md" -f (Get-Date).ToString('yyyyMMdd-HHmmss'))
  $text = ($lines -join "`r`n") + "`r`n"
  Set-Content -Path $path -Value $text -Encoding UTF8 -NoNewline
  Set-Content -Path $stamped -Value $text -Encoding UTF8 -NoNewline
  if (-not $audit) { Write-GmsaWarn 'no audit yet: the report''s audit sections are empty (run audit, or assess, first)' }
  Write-GmsaInfo "change report written: $path (copy for the change request: $(Split-Path $stamped -Leaf))"
  return $path
}
