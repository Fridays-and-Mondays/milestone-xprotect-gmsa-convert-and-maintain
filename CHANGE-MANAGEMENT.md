# gmsactl: presenting the change to change management

This guide is for change boards and for the administrators who bring a gmsactl conversion before them.
It explains the change in plain English, then how the report that gmsactl writes maps to each
change, with reference detail and examples. Values in angle brackets are per-organization:
`<ms>` the Management Server, `<host>` a recorder, `<DOMAIN>` the NetBIOS domain name, `<old account>`
the user account the services run under today.

## 1. In plain English

The Milestone XProtect servers run their services under a user account. A person set its password,
the same password is typed on every server, and changing it means touching every server. The change
moves each recording server and failover recorder to **its own group managed service account
(gMSA)**: an Active Directory account whose password Active Directory sets and rotates by itself
(every 30 days by default), that no person knows, and that only that one server can use.

There are two kinds of change:

1. **Preparation, no effect on running systems:** new Active Directory objects (one gMSA and one small
   group per server), extra rights on the file servers that hold recordings and archives (the new
   account gets the same rights the current account has; nothing is removed), and, for each failover
   recorder, permission for its new account to sign in to the Management Server.
2. **The switch, one server at a time:** each server's Milestone services restart under the new
   account. A primary recorder hands its cameras to its failover recorder while it switches, then takes
   them back. Failover recorders are switched first, so every primary later fails over to a standby that
   already runs the new way. Never more primaries are switched at once than their failover recorders can
   cover.

**What operators notice:** a camera may reconnect, or Smart Client may show a failover indication,
while a recorder hands over and back. A server may restart once so it can use its new account.

**What does not change:** cameras, recordings, retention, users and their rights, and the Management
Server host's own services. The old account is not changed, disabled or removed. It keeps its rights
so the change can be backed out, and it is retired later as a separate change, once the audit shows
nothing else uses it.

## 2. When the report is produced, and re-running it

| Menu | Command | Writes the report? | Changes anything? |
|---|---|---|---|
| 1 | discover | no (inventory) | no |
| 2 | audit | no (where each account is used) | no |
| 3 | plan | **yes**: `<ms>.change-report.md` + `<ms>.<yyyyMMdd-HHmmss>.change-report.md` | no |
| 8 | assess (1 + 2 + 3) | **yes** | no |
| 4 | dry run | no (lists the steps on screen and in the journal) | no |
| 5 | apply | no | **yes** |
| 6 | verify | no | no |
| 13 | retire | no (`gmsactl-accounts.csv`) | only `Disable-ADAccount` of an unused old account, after one typed DISABLE for the listed accounts (or `-DisableUnused`) |
| 18 | ntlm | no (`gmsactl-ntlm-<ms>.csv`) | only with `-NtlmCollector Install`, or a typed YES to the offer: the hourly collector task on the Management Server (below); and, after the troubleshooting, a typed FIX (or `-NtlmFix`): `servicePrincipalName` of the account that opens IIS tickets (`HTTP/<name>` added there and removed from any other account; the previous owners are journaled, undo with `setspn -D` / `setspn -S`) |

Re-running does not start over. `plan` reads the saved inventory and audit and writes a fresh report in
seconds; `assess` reads the servers again first. The report's **Status** row shows, per change, what the
journal records for the same plan (`not started`, `OK`, `NO CHANGE`, `FAILED`), so a report produced in
the middle of a change window shows how far it got.

```powershell
.\gmsactl.ps1 plan   -ManagementServer <ms>      # report from the saved inventory and audit
.\gmsactl.ps1 assess -ManagementServer <ms>      # read everything again, then report
```

The plan id (in the report title line) is a hash of the steps. If the servers change between the
report and the window (a recorder added, a failover reassigned), the plan id changes: produce and attach
a new report.

**Suggested sequence for a change window**

1. Before the change board: `assess`; attach the **timestamped** report to the change request.
2. At the start of the window: `assess` (or dry run, menu 4) again; confirm the plan id is the one
   approved.
3. `apply`. It asks for a typed `YES` before each phase.
4. After: `verify`; run `plan` again (the report's Status column now shows each change's result) and
   attach it with the journal (menu 7) to close the change.

## 3. How the report's sections relate to the changes

| Report section | What it tells the board | Does apply act on it? |
|---|---|---|
| In plain English | the summary above, with this fleet's numbers | - |
| Servers and what happens to each | every Milestone server, its current account, and the decision: **Convert** (changed), **Done** (already on its gMSA), **Skip** (shares the Management Server host), **Report** (built-in account, no password to manage), **Blocked** (a reason in the row; nothing done until it is fixed and plan is run again) | only **Convert** rows |
| Recording during the change | per primary: which failover covers it and how many go offline at once; per failover: whether its primaries keep a standby while it switches | describes apply's behavior |
| How the account audit relates | every use of the old account, in three groups: **moves** (the Milestone services being converted), **kept** (rights the old account keeps; the gMSA is added alongside), **stays** (other uses apply does not touch) | moves and kept: yes; stays: no |
| Change details | one table per step, in the order apply runs them | yes, exactly these |
| Not changed by apply | servers not converted and uses of the old account that remain | no: these decide when the old account can be retired |
| Before the change window | prerequisites | no: checked by people (apply re-checks recording and failover health itself) |

A **Blocked** recorder with no failover is converted only when `-AllowRecordingGap` is given; the report
then says in bold that its recording stops during its conversion.

## 4. Each kind of change, in reference detail

Each step in the report has the rows **What, Operation, Scope, Impact, Recording, Back-out, Verify,
Needs first, Status**. The kinds are:

### Phase 1: `ad:<host>`, group and gMSA

- **Operation:** create global security group `<prefix>-<host>` (if absent), add computer `<host>$`,
  create gMSA `<prefix><host>$` (prefix default `sa`) with `PrincipalsAllowedToRetrieveManagedPassword` = that group. Checks that
  the domain has a KDS root key. Uses the AD account.
- **Example:**
  ```powershell
  New-ADGroup -Name MilestoneHosts-REC01 -GroupScope Global -GroupCategory Security -Path '<OU DN>'
  Add-ADGroupMember -Identity MilestoneHosts-REC01 -Members (Get-ADComputer REC01)
  New-ADServiceAccount -Name sarec01 -DNSHostName sarec01.<dns domain> `
    -PrincipalsAllowedToRetrieveManagedPassword MilestoneHosts-REC01 -Path '<OU DN>'
  ```
- **Back-out:** `Remove-ADServiceAccount sarec01`; remove the membership and the group when gmsactl
  created them (the journal records `group ... created`).

### Phase 2 (group mode): `grp:<host>`, the gMSA joins the old account's file-server groups

- **When:** the plan's file-server access is `g` (AD groups). That is for shares that a process outside
  Milestone creates with rights for a recorder group.
- **Operation:**
  1. Take the groups named in the share and NTFS Allow entries of the recorder's storage paths. Built-in,
     well-known and privileged groups are never joined.
  2. With the AD account, check in AD which of those groups the old service account is in (tokenGroups).
  3. Add the gMSA to those groups.

  Recorders already converted get the step too. No share or folder permission changes.
- **Rights:** Write Members on each group, for the AD account. The permissions step (menu 11, and an
  interactive apply before it starts) checks each group. When one is missing, it offers to grant
  Write Members on that group to the operator group or another named user or group, using an account
  typed for that change (a Domain Admin or the group's owner). apply stops and names the group when
  the right is still missing.
- **Back-out of a Write Members grant:** remove the Allow entry "Write Members" for the grantee on the
  group (Active Directory Users and Computers, group, Security, Advanced), or
  `dsacls "<group DN>" /R <DOMAIN>\<grantee>` (this removes every entry of that grantee on the group).
- **Impact:** none until the gMSA's services next start and pick up the group. A read-only DC must have
  the membership by then (normal replication).
- **Back-out:** `Remove-ADGroupMember -Identity <group> -Members '<DOMAIN>\<gMSA>$'`.
- **Per-share grants:** still planned for paths where no group grants access, and where the old account
  also has entries of its own (next section).

### Phase 2: `fs:<host>:<path>`, matching file-server rights

- **Operation:** the gMSA gets the share right and NTFS rights `<old account>` has on that share and
  folder (computed by plan from what discover read). Additive; nothing is removed. Uses the file-server
  account.
- **Example:**
  ```powershell
  Grant-SmbShareAccess -Name Archive -AccountName '<DOMAIN>\sarec01$' -AccessRight Change -Force   # on the file server
  icacls '\\fs01\Archive\REC01' /grant '<DOMAIN>\sarec01$:(OI)(CI)M'
  ```
- **Back-out:** `Revoke-SmbShareAccess -Name Archive -AccountName '<DOMAIN>\sarec01$'`;
  `icacls '\\fs01\Archive\REC01' /remove '<DOMAIN>\sarec01$'`.
- A file server that is not Windows: the report says so; its administrator sets the share right.

### Phase 3: `vmsrole:<failover>`, failover gMSA added to the Management Server with least permissions

- **Why:** the failover gMSA is made a VMS user with the least Milestone rights, as a safeguard in case
  the Failover Server signs in with its Windows account.
- **What the failover actually uses (tested on Windows Server 2022 with XProtect 2024 R2):** a Failover Server signs in with its own
  IDP client secret (`client_credentials`, client "Failover Server"), not with role membership. With its
  gMSA in this role, and also in no role at all, it:
  - watched its primaries;
  - re-registered (secret deleted, then `ServerConfigurator /register` by the server admin);
  - took over a primary, loading its complete configuration and devices from the Management Server;
  - failed back.

  So membership of the Administrators role is not needed.
- **Operation:**
  1. Through the Management Server API (MilestonePSTools, Milestone account), create the role
     `Failover Server service` if missing: Management Server Connect only; Smart Client, Mobile and
     Web logon off.
  2. Add the gMSA by SID. Idempotent.
  3. If the role allows more, or the gMSA is also in Administrators, the step reports it and leaves it.
- **Impact:** no restart, no application-pool recycle.
- **Back-out:** Management Client, Security > Roles > Failover Server service: remove the gMSA.
- **Failover gMSAs already in Administrators** (for example from an earlier setup): run apply, then
  remove them from Administrators in the Management Client. verify warns while they are still there.
- **UNVERIFIED:** a failover group with several members; other XProtect versions; a Failover Server
  that falls back to its Windows account.

### Phase 4: `fo:<failover>`, switch a failover recorder

- **Guards:** for a failover group, the Management Server must be up and, if the group has other members, one of
  them must be running (a single-member group is converted with a plan warning); for a
  dedicated failover, its primary must be recording and not failed over at that moment.
- **Operation:**
  1. Check that a task can be started on the host under the server admin account, with a Kerberos
     ticket. If not, stop before any reboot.
  2. Make the gMSA allow its retrieval group, and check that the computer is in that group. Both are
     additive; principals already allowed stay allowed.
  3. Check whether the host can use the gMSA. Either test counts:
     - `NetQueryServiceAccount`, run as SYSTEM;
     - the computer reads the gMSA password from its own DC over a sealed LDAP connection.
  4. If it cannot, renew the computer's Kerberos tickets (`klist -li 0x3e7 purge`) and check again.
     Reboot only if that does not help: a new group membership reaches the host's ticket at boot.
  5. Run the conversion worker on the host. A SYSTEM task logs the server admin on and starts it; no
     password is stored in Task Scheduler.

  The worker:
  1. adds the gMSA to the Milestone http.sys URL reservations,
  2. grants it read on the certificate private keys,
  3. grants it Modify on `C:\ProgramData\Milestone`,
  4. grants Log on as a service and Performance Monitor Users membership,
  5. switches every Milestone XProtect service and VideoOS IIS application pool to the gMSA (no
     password),
  6. signs out every user signed in to the host (console, remote desktop, disconnected), waits for
     the Milestone tray controller and any other Milestone process in a user session to end, and
     stops if one is still running;
  7. stops the services, ends any Milestone process left from the old account, removes each client
     component's secret, registers again and starts the services under the gMSA. It then waits for
     every new secret and checks the services still run a minute later.
  gmsactl then checks every Milestone service runs as the gMSA and is running.
- **Impact on people:** anyone signed in to the host is signed out without a prompt, and unsaved work
  in that session is lost. Tell the server administrators before the window.
- **Recording:** a failover-group member: none (the other members cover); the only member of a group: none,
  but the group's recording servers have no standby for those minutes. A dedicated failover: its
  primary keeps recording but has no standby for the minutes the switch takes.

### Phase 5: `wave:<n>`, switch primary recorders

- **Operation, per primary:** check it is recording and its failover is ready; stop its Recording
  Server (the failover takes over); switch it as in phase 4; start it again (fail back, always, even if
  the switch failed); wait for the failover's recordings to merge back (`-SettleSec`, default 60 s);
  run a short failover and fail-back test on the new account (`-SkipPostTest` skips it).
- **Capacity:** for a failover group, at most (ready members - 1 kept in reserve when the group has 2 or more - primaries already
  failed over) at once, capped by `-MaxWave`. A dedicated failover covers one.
- **Recording:** continues on the failover; the hand-over in each direction is the same as any
  failover. Duration UNVERIFIED: measure it in a rehearsal and put the figure in the change request.

### Phase 6: `netsvc:<host>`, Milestone services to NETWORK SERVICE (when chosen)

- **What:** on a host that is not converted, the Mobile Server and/or Data Collector move from a user
  account to NETWORK SERVICE, Milestone's default. That removes a domain account (often another server's
  service account) and its password.
- **How:** the same re-plumbing as a conversion, run on the host as a scheduled task under the server admin
  account: URL reservations and certificate keys the old account held, the component's ProgramData folder,
  Performance Monitor Users (Data Collector). Then the services switch, the Data Collector's client secret
  is reset (backed up) and it registers again through ServerConfigurator /register. For the Mobile Server,
  its identity on the Management Server is added to the Milestone role `Mobile Server service`:
  NETWORK SERVICE on the Management Server host, the computer account elsewhere.
  - **What the role allows:** Management Server Connect, Read and Edit only, and no client logon.
    gmsactl creates the role if it is missing.
  - **Not an administrator:** client users sign in through the Mobile Server with their own
    credentials.
  - **Background:** `MOBILE-SERVER-ACCOUNT.md`.
- **Impact:** the services restart; the Mobile Server is unavailable for about a minute. The Management
  Server and its application pools are not touched; they are recycled only as a fallback if the Mobile
  Server's sign-in is still refused after 4 minutes.
- **Back-out:** set the services back to the old account and restore `idp.sec.pre-netsvc.bak`. The role
  member can be removed in the Management Client (Roles).

### Phase 6: `startup:<host>`, start settings (hosts on their gMSA)

- **What:** each automatic Milestone service on a host that runs on its gMSA is restarted after 1, 2 and 5
  minutes, then every 5 minutes, when it fails, including a failed logon at start; the failure count resets
  after one day. A service set to Automatic (Delayed Start) is set back to Automatic. With no domain
  controller at boot, the cached logon worked only in the first minutes after boot (README, "Starting when no
  domain controller answers"); the restarts also start a service that missed that window once a domain
  controller answers again.
- **How:** over WinRM, `sc.exe failure <service> reset= 86400 actions=
  restart/60000/restart/120000/restart/300000`, and `sc.exe config <service> start= auto` where it was
  delayed. Manual and Disabled services (a failover host's Recording Server) are not changed. The values
  found are kept in the work folder (`<host>.startup-before.json`); a later run does not overwrite them.
- **Reported, not changed:** a host with cached logons off (`CachedLogonsCount` 0), where its gMSA
  services cannot start while no domain controller answers.
- **Impact:** nothing restarts now. The settings take effect at the next failure or boot.
- **Back-out:** a rollback of the host puts the recorded values back; by hand, `sc.exe failure` with the
  recorded reset and actions (and `sc.exe config <service> start= delayed-auto` where it was delayed).
  `-NoStartupSettings` at plan leaves the step out.

### Phase 7: `spn:<host>`, Kerberos SPNs to the gMSA

- **What:** the VideoOS service principal names of the host's Milestone services
  (`VideoOS/<host>:<port>` and `VideoOS/<fqdn>:<port>`; Data Collector 7609, Failover Server 8990) are
  removed from any other account that holds them and added to the host's gMSA.
- **Why:** a Kerberos ticket for a service is sealed with the key of the account that holds its SPN.
  Once the services run as the gMSA, the SPN must be on the gMSA, or Kerberos fails (SPN on the old
  account) or falls back to NTLM (SPN missing). Background: `KERBEROS-SPN.md`.
- **Account:** the AD account (or `-SpnCredential`). It needs `Write servicePrincipalName` on the gMSA
  and the old account. An account that can create gMSAs cannot write these SPNs on its own: Windows
  lets it write only SPNs that match the gMSA's own DNS name (tested on a Windows Server 2022 domain).
  The permissions step (menu 11) gives the operator group that right, with a Domain Admin account
  typed once.
- **Safety:** every affected account is checked for the right before the first write; a missing right
  stops the step with nothing changed. Removal comes before the add, because the domain controller
  refuses a duplicate SPN.
- **Impact:** no restart. Clients holding a ticket from before the move use it until it expires (up to
  10 hours) or their cache is cleared.
- **Back-out:** `setspn -D <spn> <gMSA>$`, then `setspn -S <spn> <previous account>` for each SPN the
  journal shows was removed from it.
- **If it fails for a missing right:** the converted hosts keep running; services use NTLM where no SPN
  exists. Run the permissions step, then apply again; finished steps are skipped.

### Phase 8: `verify`

Read-only: re-reads every converted host, its VideoOS SPNs and every file server, and compares with the
plan.

### Back-out of a switched server (phases 4 and 5)

The old account is untouched and keeps every right, so a server goes back by setting its Milestone
services and VideoOS application pools to the old account and starting them. The rights added for the
gMSA can stay. This needs the old account's password. UNVERIFIED: rehearse before the first
production window.

```powershell
# on <host>, as an administrator (UNVERIFIED)
$old = Get-Credential '<DOMAIN>\<old account>'
Get-CimInstance Win32_Service -Filter "DisplayName like 'Milestone XProtect%'" | ForEach-Object {
  Invoke-CimMethod -InputObject $_ -MethodName Change -Arguments @{
    StartName = $old.UserName; StartPassword = $old.GetNetworkCredential().Password } }
Import-Module WebAdministration
Get-ChildItem IIS:\AppPools | Where-Object Name -like 'VideoOS*' | ForEach-Object {
  Set-ItemProperty "IIS:\AppPools\$($_.Name)" -Name processModel -Value @{
    userName = $old.UserName; password = $old.GetNetworkCredential().Password; identityType = 3 } }
Get-Service -DisplayName 'Milestone XProtect*' | Restart-Service
```

The worker also removed each client component's secret so it could register under the gMSA. After
going back, the components register again under the old account on start, as they do after any
account change.

### Optional: the ntlm collector task on a Management Server

- **What changes:** a folder, `C:\ProgramData\gmsactl\auth-audit`. It and its parent are owned by
  Administrators, and only SYSTEM and Administrators have rights. In it go one script,
  `Collect-AuthAudit.ps1`, and one scheduled task, `\gmsactl\gmsactl auth audit`, which runs hourly as
  SYSTEM.
- **What it does:** it reads the server's Security, System, NTLM and IDP logs. It writes hourly counts to
  `<yyyyMMdd>.jsonl` in that folder and deletes files older than 90 days. It changes nothing else, and no
  Milestone service is touched.
- **Back-out:** `.\gmsactl.ps1 ntlm -ManagementServer <ms> -NtlmCollector Remove` removes the task and
  the folder. Both actions are journaled.
- **Why:** the Security log of a busy server rolls over. The collector keeps the evidence for an audit
  that must cover weeks.

## 5. Checklist for the change request

- [ ] Timestamped change report attached; plan id noted.
- [ ] KDS root key present in the domain (at least 10 hours old).
- [ ] Permissions step (menu 11) shows every right present for the operator group (or a Domain Admin is
      available to set the missing ones once).
- [ ] Audit's Kerberos findings reviewed (missing, misplaced, duplicate or malformed VideoOS SPNs).
- [ ] The accounts available (Milestone login, AD, server admin, file servers) and the old account's password held
      for back-out.
- [ ] Management Server configuration and SQL databases backed up; recorder hosts snapshotted if
      possible.
- [ ] Window long enough for: per server, a possible reboot plus the switch, plus `-SettleSec`, plus the
      post-test; failover recorders one at a time, then primaries in waves.
- [ ] Operators informed.
- [ ] After: verify passed, re-run plan attached with the journal.

## 6. Verification status

Tested in CI against a simulated fleet: the planner rules, matching rights, ordering, pool capacity,
resume, dry run, journal and this report. Tested on Windows Server 2022 with XProtect 2024 R2: the
conversion worker, and failover by stopping the Recording Server service. Used on a production
installation (XProtect 2024 R2, recorders with failover recorders, archive storage on file servers):
failover recorders converted before their primaries, primaries in waves, the file-server permission
writes, the SPN phase, then verify passed on every service. UNVERIFIED: hand-over durations on other
fleets, waves of several 1:1 pairs at once, and the back-out steps above. Rehearse on a test
installation and measure the hand-over times before the first production window.
