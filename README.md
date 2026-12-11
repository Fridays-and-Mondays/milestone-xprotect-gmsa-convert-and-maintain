# gmsactl: Milestone XProtect service accounts to per-host gMSAs

## What this is

`gmsactl` is a PowerShell tool for Milestone XProtect VMS administrators. It moves the Milestone
services that run under an ordinary user account (a "service account" with a password someone has to
manage) onto **group Managed Service Accounts (gMSAs)**: Active Directory accounts whose passwords
Windows generates and rotates by itself. Each recording server gets its own gMSA that only that
computer can use. After the conversion, gmsactl keeps checking and repairing the result.

- **Get it:** the latest `gmsactl-<version>.zip` from the
  [Releases](https://github.com/Fridays-and-Mondays/milestone-xprotect-gmsa-convert-and-maintain/releases/latest)
  page; compare it with its `.sha256` file before use.
- **Start here:** [docs/GETTING-STARTED.md](docs/GETTING-STARTED.md), beginning with a rehearsal
  against a simulated installation that contacts nothing.
- **Questions and ideas:** the repository's
  [Discussions](https://github.com/Fridays-and-Mondays/milestone-xprotect-gmsa-convert-and-maintain/discussions);
  bugs as Issues (without logs: see [SECURITY.md](SECURITY.md)); vulnerabilities privately through
  the Security tab.
- gmsactl is not a Milestone Systems product and is not supported by Milestone Systems.

Pointed at a Milestone XProtect Management Server, it:

- finds every Recording Server, Failover Recorder, failover group and other registered server;
- reads each host's Milestone services and their logon accounts over WinRM;
- reads share and NTFS rights on every UNC storage and archive path from the file servers;
- audits every place each service account is used;
- moves Recording Servers and Failover Recorders that run as a **user account** onto their own gMSA,
  using the failover recorders so that recording continues while each primary converts;
- afterwards checks and repairs registrations (`register`), Kerberos (`kerberos`), NTLM fallback
  (`ntlm`), and retires the old accounts (`retire`), and can roll a failed host back (`rollback`).

It is one interactive tool (a numbered menu) that also runs unattended (subcommands). It prints
colored `[ ok ]`/`[warn]`/`[FAIL]`/`[info]`/`[plan]`/`[skip]` lines and keeps an append-only JSON-lines
journal of every change.

## Who it is for

Windows and VMS administrators of a domain-joined Milestone XProtect installation who:

- run Recording Servers (and, ideally, Failover Recorders) under domain or local user accounts;
- can get, or work with someone who has, rights to create groups and gMSAs in Active Directory;
- want the conversion planned, reviewed by change management, carried out in waves, and verified.

## What it changes, in short

- **Reading** (`discover`, `audit`, `plan`, `assess`, `verify`, `journal`, the dry run) changes
  nothing anywhere.
- **apply** (and `prepare`, which runs only its first three phases) creates, per converted server, an
  AD group and a gMSA; gives the gMSA the old account's access on the archive file servers; adds
  failover gMSAs to a least-privilege Milestone role; switches the Milestone services of each recorder
  to its gMSA (stopping, re-registering and starting them); and moves the VideoOS Kerberos SPNs to the
  gMSA. Every phase asks for a typed confirmation.
- **Never changed:** the old user accounts are not disabled, deleted or re-passworded by apply (only
  `retire` offers to disable them, after asking); the Management Server's own core services are never
  converted; Group Policy is never edited.

The table under "What it does and does not change" below has the details.

**New to gmsactl?** Start with [docs/GETTING-STARTED.md](docs/GETTING-STARTED.md): a step-by-step
walkthrough from download to the first conversion, beginning with a rehearsal against a simulated
installation (`-Mock`) that contacts nothing. [CHANGE-MANAGEMENT.md](CHANGE-MANAGEMENT.md) explains
the change report, [KERBEROS-SPN.md](KERBEROS-SPN.md) the SPN phase, and
[MOBILE-SERVER-ACCOUNT.md](MOBILE-SERVER-ACCOUNT.md) the Mobile Server's account.

## Terms used in this document

| Term | Meaning |
|---|---|
| console | the admin workstation (or server) where `gmsactl.ps1` runs |
| work folder | the folder gmsactl runs from (`-WorkDir`, default the current folder); its outputs go to `<work folder>\gmsactl-logs\` |
| gMSA | group Managed Service Account. gmsactl names each one `<prefix><hostname>$`: the host name lowercased, its separators (`-`, `_`, `.`) dropped, letters and digits only. The prefix (default `sa`, 1-6 letters and digits) is asked once by the first interactive plan and kept per Management Server (`-GmsaPrefix` sets it unattended). A name longer than 15 characters becomes the prefix + the first characters of the host name + 4 hex characters of a hash of the full host name, 15 in all. Example: `REC-01.example.local` with prefix `sa` -> `sarec01$` |
| retrieval group | the AD group `<GroupPrefix>-<host>` whose only member is that server's computer account; only its members may retrieve the gMSA's password |
| KDS root key | the forest key Windows uses to generate gMSA passwords. It must exist before any gMSA can be created (`Add-KdsRootKey`, by a Domain Admin; gmsactl does not create it) |
| primary | a Recording Server that records cameras |
| failover recorder | a standby Recording Server that takes over a primary's cameras while it is down. **Dedicated**: one failover for one primary. **Pool**: a Milestone failover group whose members cover several primaries |
| wave | a set of primaries converted at the same time while their failovers record for them |
| phase / step | the plan is a list of steps grouped in numbered phases (1-8, below); apply asks a typed confirmation per phase |
| VideoOS SPN | a Kerberos service principal name (`VideoOS/<host>:<port>`) that Milestone clients use to get Kerberos tickets for a Milestone service |
| registration | a Milestone server's enrollment with the Management Server (`ServerConfigurator /register`), stored as a client secret on the server |
| operator group | the AD group whose members run gmsactl; the permissions step checks and grants its AD rights |
| Management Server host | the computer that runs the Management Server; a Recording Server on the same computer is never converted |

## What it does and does not change

| Server | Action |
|---|---|
| Recording Server or Failover Recorder running as a domain or local **user** account | converted to its own gMSA, `<prefix><hostname>$` (see Terms) |
| Recording Server or Failover Recorder on NETWORK SERVICE / LocalSystem | reported; converted only with `-IncludeBuiltIn` |
| Recorder on the **Management Server host** | never converted (the management core cannot run as a gMSA, and a co-located recorder cannot self-register under one) |
| Recorder that no failover covers | blocked: recording would stop while it converts (`-AllowRecordingGap` includes it) |
| Management, Event, Log, Mobile Server, API Gateway, Data Collector on other hosts | audited only |
| File servers | the gMSA is **added**: either with the same share right and NTFS rights the outgoing account has on that share and folder, or (chosen in plan) as a member of the AD group(s) through which the outgoing account has its access. The outgoing account's rights are kept |
| The outgoing user account | never disabled or removed, and its password and rights are untouched. The one change: the VideoOS Kerberos SPNs of a converted host's services move from it to the gMSA (phase 7). The audit lists what still uses it |
| Kerberos SPNs (`VideoOS/<host>:<port>`) | phase 7 moves each converted host's SPNs to its gMSA with the AD account; audit reports missing, misplaced, duplicate and malformed SPNs everywhere. See `KERBEROS-SPN.md` |
| AD permissions of the operator group | checked by the permissions step (menu 11, also before apply); missing rights are set only after a Domain Admin account is typed and YES confirmed |

## Order of work (plan phases)

1. **AD**: per host, a retrieval group (`<GroupPrefix>-<host>`, the computer as its only member) and a
   gMSA only that host can read. A KDS root key must already exist. When the servers' Group Policy
   grants "Log on as a service" through a domain group the old account is in, the gMSA joins that
   group too (step `logon:<host>`; see `register` below).
2. **File servers**: access for each converting recorder's UNC paths, before any service changes. An
   interactive plan asks which kind (kept in the settings):
   - `d` (default), **matching rights**: read from the server, the outgoing identity's highest share
     right and the union of its NTFS allow rights become one explicit entry for the gMSA on that
     folder, inherited by files and folders.
   - `g`, **AD groups**: the gMSA joins the domain group(s) through which the old account has its
     share and NTFS access (for shares created outside Milestone that grant a recorder group). No
     share or NTFS entry is made; privileged and built-in groups are never joined.

   For matching rights:
   - The outgoing identity is the user account, or `DOMAIN\HOST$` for NETWORK SERVICE.
   - A DENY entry is reported, never copied.
   - When the outgoing account has no entry of its own (access through a group), the plan falls back
     to share Change + NTFS Modify and flags the path for review.
3. **Management server, least permissions**: each failover gMSA is added to the Milestone role
   `Failover Server service` (Management Server Connect only, no client logon, not an administrator),
   created if missing, through the Management Server API. No restart.
4. **Failover recorders first**: dedicated failovers, then pool members one at a time.
   - A pool member is converted only while the Management Server is running and, when the pool has
     other members, while at least one of them is ready to cover. A pool with a single member is
     still converted (the plan warns): its recording servers have no standby for those minutes.
   - A dedicated failover is converted only while its primary is recording.
   - During that time, that primary has no standby.
5. **Primaries in waves**:
   - **Dedicated pair:** one primary at a time.
   - **Pool:** waves no larger than the pool can cover. Capacity is the number of members ready,
     minus a reserve kept for real outages (default 1 when the pool has 2+ members; `-PoolReserve`),
     minus primaries of that pool already failed over for other reasons, capped by `-MaxWave`.
     Capacity is re-checked live before every wave.
   - **Each wave:**
     1. Stop the Recording Server (the failover takes over).
     2. Convert the idle primary, rebooting it first if its new group membership is not yet in its
        Kerberos ticket.
     3. Start it again (fail back).
     4. Wait for the merge (`-SettleSec`).
     5. Run a short failover/failback test on the new account (`-SkipPostTest` skips it).
6. **Milestone services to NETWORK SERVICE** (only when chosen in plan): on hosts that are not converted
   (the Management Server host, a separate Mobile Server host), a Mobile Server or Data Collector that
   runs as a user account is moved to NETWORK SERVICE, Milestone's default. Discover/plan list them; plan
   asks which to include. Same re-plumbing as a conversion; the Data Collector registers again.
   The Mobile Server's own sign-in identity goes into the Milestone role `Mobile Server service`:
   - **What the role allows:** Management Server Connect, Read and Edit; no client logon. gmsactl
     creates it if missing.
   - **Not an administrator:** users sign in through the Mobile Server with their own credentials (see
     `MOBILE-SERVER-ACCOUNT.md`).

   The Management, Event and Log Server are not changed.

   **Start settings** (on every host that runs on its gMSA, unless `-NoStartupSettings`): each automatic
   Milestone service gets recovery actions that restart it after 1, 2 and 5 minutes, then every 5 minutes,
   and starts without delay (a Delayed Start service is set back to Automatic). Manual and Disabled services
   are left alone. Nothing restarts. See "Starting when no domain controller answers".
7. **Kerberos SPNs**: for each host now on its gMSA, the VideoOS SPNs of its services (Data Collector
   7609; Failover Server 8990 on failover recorders) are removed from any other account and added to
   the gMSA, with the AD account (`-SpnCredential` gives another). Rights to write
   `servicePrincipalName` are checked on every affected account before anything changes. An account
   that can only create gMSAs cannot write these SPNs (observed in testing); the permissions step gives
   the operator group that right. Hosts already on their gMSA whose SPNs were never moved (converted
   by hand, or by an older gmsactl release) get the step too. See `KERBEROS-SPN.md`.
8. **Verify**: every converted host runs every Milestone service as its gMSA, its VideoOS SPNs are on
   the gMSA and on no other account, and every file-server path grants the gMSA the outgoing
   account's rights.

Phases 1-3 restart no Milestone service: **prepare** (menu 12) runs only them ahead of the change
window (the NTFS copy onto every archive file is the slow part; it runs on each file server, all file
servers at once), then checks that each recorder's domain controller knows its gMSA. apply later skips
what prepare finished.

**On failure:**
- By default a failed step stops only the steps that depend on it (that host, or the primaries its
  failover covers); the other hosts go ahead, and each failure's reason goes to the status report.
  `-StopOnError` stops at the first failed step instead.
- A primary that fails is always started again on whatever account it has.
- Running apply again skips steps the journal records as done for the same plan.
- A host left with its services stopped can be put back on its old account (`rollback`, menu 14) or
  repaired on its gMSA (`register`, menu 15).

## Accounts

gmsactl uses four accounts for its regular work (Milestone, AD, server admin, file server), an
optional fifth for the Kerberos SPN phase, and a Domain Admin only once, when rights are missing. Any
of them may be the same account; each is asked for separately when it is not given on the command
line, and every prompt is typed in the console (user name, then a hidden password). None is written to
disk, the log, the journal or the support bundle; only user names are recorded.

| Account | Option | Used for | Needs |
|---|---|---|---|
| Milestone account | `-Credential` | the Management Server login (MilestonePSTools): topology, storage, failover settings, VMS roles | VMS administrator. A Windows account; it may be in another domain and need no rights on the servers |
| AD account | `-AdCredential` | reading the service accounts for the audit; creating the per-host groups and gMSAs | rights to create groups and gMSAs in the target OU (`-OuDn`) and to change group membership |
| Server admin account | `-HostCredential` | WinRM to every Milestone server; the logon that runs the conversion worker (and the NETWORK SERVICE step) on each host | local administrator on the Milestone servers, with "Log on as a batch job" (local Administrators hold it by default). Default: the AD account |
| SPN account (optional) | `-SpnCredential` | apply phase 7: moving the converted hosts' VideoOS SPNs to their gMSAs | default: the AD account. Needs `Write servicePrincipalName` on the gMSAs and the old service accounts (the permissions step sets it for the operator group) |
| Domain Admin (once, only when rights are missing) | typed in the permissions step | setting the operator group's missing AD rights, and Write Members on the groups the gMSAs join | Domain Admin (or, for a group, its owner); used for that change only, never stored |
| File-server account | `-FileServerCredential` | reading and granting share and NTFS rights on the file servers that hold UNC storage and archive paths | administrator on those file servers (share rights) and rights to change the folders' ACLs. Default: the server admin account. A file server that refuses it is tried with the other accounts of the run (server admin, AD, Milestone, logged-on user), logged in `gmsactl-hostaccess.csv`; a path SMB refuses is read over WinRM on the server itself |

**Without a Domain Admin: the permissions step (menu 11).**
It needs discover's inventory (run discover, menu 1, first); when there is no plan yet it makes one
(plan changes nothing).
1. It asks for the operator group: a numbered list of the groups the AD account is in, or a name typed
   when the account running it is a Domain Admin outside that group.
2. It asks for the OU for the new groups and gMSAs, listing the OUs that already hold this site's
   gMSAs and service accounts.
3. It finds in AD where each right is needed: the hosts from discover, the accounts that run their
   services, and the gMSAs.
4. It checks the group's permissions there, and shows each right as present or missing.
5. It sets the missing ones after a Domain Admin account is typed and YES confirmed.
6. It checks the groups outside the OU that the gMSAs will join: the file-access groups of the old
   account and the group chosen for "Log on as a service". For each group it shows whether the AD
   account can write its members. When it cannot, it offers to grant Write Members on that group to
   the operator group, or to a user or group named at the prompt. This needs an account that may change the group's
   permissions: a Domain Admin or the group's owner, typed and used for that change only. So a later
   run by any member of the operator group does not need a second person to add the gMSAs.

The answers are saved in the work folder (`<ms>.settings.json`) and offered next time. An interactive
apply runs the same step first. The menu asks for every choice a run needs, so no switch is required
there:
- the OU;
- recorders without a failover (recording stops while each converts);
- recorders on a built-in account;
- the operator group.

`tools/Grant-GmsactlDelegation.ps1` (in the source repository; not in the release zip) does the same
grant from the command line, for the OUs named on its command line. It gives a group exactly the AD rights gmsactl uses:
- create and delete groups and gMSAs in the `-OuDn` OU;
- write group membership and gMSA SPNs inside it;
- write SPNs of the user accounts in the OU that holds the old service accounts.

Put the operator account in that group; it is then the AD account for every step. Tested: an account
with only these rights ran apply end to end, the Kerberos SPN phase included. Add the account to the
group before its first use against a domain controller (see the script's notes).

Order of the prompts on a live run: the Management Server, then the domain connection and AD account,
then the Milestone account, then the server admin account, then the file-server account.

- **AD account.** On a domain-joined console the prompt offers the logged-on user (press Enter) or
  another account (type `DOMAIN\user`, then its password). On a console that is not in the domain,
  gmsactl asks for a domain controller (name or IP address) or the domain's DNS name, locates the
  domain controllers through DNS (`_ldap._tcp.dc._msdcs.<domain>`), checks each on ADWS (TCP 9389)
  and LDAP (389), then asks for the account and tests it; a rejected password is asked again, up to
  three times. `-AdServer` skips the domain-controller prompt. The domain's NetBIOS and DNS names come
  from this connection, so gMSA names are right on a console outside the domain.
- **Milestone account.** A bare user name is qualified with the domain (`DOMAIN\user`). Used only to
  log in to the Management Server.
- **Server admin account.** The prompt offers `a` the AD account (Enter), `m` the Milestone account, or
  `o` another account. Unattended runs use the AD account unless `-HostCredential` is given. The
  conversion worker runs on the host under this account, started by a SYSTEM task that logs it on
  (no stored password, so hosts with the STIG setting "Do not allow storage of passwords and credentials"
  work), so apply needs a typed account here, not the logged-on user.
- **File-server account.** The prompt offers `s` the server admin account (Enter), `a` the AD account,
  `m` the Milestone account, or `o` another account. Unattended runs use the server admin account
  unless `-FileServerCredential` is given. Each share is connected with that account for the session, so the NTFS reads and `icacls`
  grants use it too. If the console already has a connection to that file server as another user
  (`net use`), Windows refuses a second one: disconnect it first.
- **Console outside the domain.** WinRM cannot use Kerberos from there; NTLM needs the Milestone hosts
  and file servers in the console's TrustedHosts, or WinRM over HTTPS. Short host names registered in
  Milestone are completed with the Management Server's DNS suffix, so a domain wildcard matches; when
  hosts are refused, discover prints the command with their names:
  `Set-Item WSMan:\localhost\Client\TrustedHosts -Value 'rec01.example.local,rec02.example.local' -Concatenate`
  (a change to this console's WinRM client; check it against local policy first).

Unattended example (a Milestone-only login, and one admin account for AD, the servers and the file
servers). The accounts are built in the console; `Get-Credential` in Windows PowerShell 5.1 opens a
window that can appear behind the console:

```powershell
$milestone = New-Object PSCredential('EXAMPLE\vms-login', (Read-Host 'Milestone password' -AsSecureString))
$ad        = New-Object PSCredential('EXAMPLE\admin',     (Read-Host 'Admin password' -AsSecureString))
.\gmsactl.ps1 assess -ManagementServer ms01.example.local -AdServer dc01.example.local `
  -Credential $milestone -AdCredential $ad
# separate server or file-server admins: add -HostCredential $server -FileServerCredential $fs
```

## Change management

`plan` (and so `assess`) writes `<ms>.change-report.md` and a timestamped copy
`<ms>.<yyyyMMdd-HHmmss>.change-report.md`. The report starts in plain English (what changes, in what
order, what operators notice, what does not change), then lists every server and its decision, the
recording impact per recorder, how the account audit relates to the changes, and one table per plan
step: what, operation, scope, impact, recording, back-out, verify, prerequisites and status. Attach the
timestamped copy to the change request: apply never rewrites it. `CHANGE-MANAGEMENT.md` explains how
to read and present it.

## Commands

Started with no command, `gmsactl.ps1` shows this menu (the number is typed at the `choice` prompt;
Enter shows the menu again, `q` quits). Each menu entry prints the equivalent command line when it ends.

| Menu | Command | What it does | Changes |
|---|---|---|---|
| 1 | `discover` | find servers, accounts and archive paths | nothing |
| 2 | `audit` | where every service account is used | nothing |
| 3 | `plan` | decide per host, order the work, write the change report | nothing (settings file only) |
| 4 | `apply -DryRun` | show what apply would do | nothing |
| 5 | `apply` | carry out the plan | servers, AD, file servers |
| 6 | `verify` | check hosts, file servers and SPNs against the plan | nothing |
| 7 | `journal` | show what was done, colorized | nothing |
| 8 | `assess` | 1 + 2 + 3 | nothing |
| 9 | `support` | sanitized zip of logs, journal and outputs to share | nothing |
| 10 | `winrm` | why WinRM fails on a host, and what to change | nothing |
| 11 | `permissions` | check the operator group's AD rights; set missing ones with a Domain Admin | AD rights, after typed YES |
| 12 | `prepare` | phases 1-3 ahead of the change window (no Milestone service restarts) | AD, file servers, Milestone roles |
| 13 | `retire` | old service accounts: still used? since when? from where? offer to disable | AD, after typed DISABLE |
| 14 | `rollback` | put a host whose conversion failed back on its old account(s) | that host, after typed ROLLBACK |
| 15 | `register` | check every server's Milestone registration; re-register, start, test failovers | per fix, after a typed word |
| 16 | `kerberos` | check clocks, gMSA use, groups, SPNs, encryption; fix what is wrong | per fix, after a typed word |
| 17 | `storage` | storage on file servers that could not be read: remove it or accept the risk | after typed REMOVE or ACCEPT |
| 18 | `ntlm` | do logons to the Management Server use Kerberos or NTLM? troubleshoot why | nothing, unless a fix or the collector is accepted |
| - | `notify` | email settings: write a sample, or send a test email (command line only) | writes a sample file |

```powershell
.\gmsactl.ps1                                              # menu
.\gmsactl.ps1 assess  -ManagementServer ms01.example.local # discover + audit + plan; changes nothing
.\gmsactl.ps1 apply   -ManagementServer ms01.example.local -DryRun
.\gmsactl.ps1 apply   -ManagementServer ms01.example.local # typed YES per phase
.\gmsactl.ps1 verify  -ManagementServer ms01.example.local
.\gmsactl.ps1 journal -ManagementServer ms01.example.local [-Last 50]
.\gmsactl.ps1 support -ManagementServer ms01.example.local # sanitized zip of logs and outputs to share
.\gmsactl.ps1 -Mock .\samples\mock-fleet.json              # rehearse against a simulated installation
```

**Exit codes** (command line): `0` done; `1` error; `2` finished, but not all is well (discover could
not read every host, apply had a failed step, verify or a check found something open).

| Option | Meaning |
|---|---|
| `-ManagementServer` | the Management Server (the full DNS name is safest). Asked for when not given; the last one used is offered |
| `-Credential`, `-AdCredential`, `-HostCredential`, `-FileServerCredential`, `-SpnCredential` | the accounts (see Accounts) |
| `-AdServer` | domain controller (name or IP) or the domain's DNS name; located, or asked for on a console outside the domain |
| `-Domain`, `-DnsDomain` | the domain's NetBIOS and DNS names (default: the logged-on user's; on a live run they are read from the domain connection) |
| `-OuDn` | OU for the new groups and gMSAs (asked by the permissions step and kept; default containers otherwise) |
| `-SqlServer` | No longer used; accepted so older command lines still run. |
| `-ExtraHosts` | Hosts the API does not list (e.g. a Mobile Server); they are scanned and audited. |
| `-GroupPrefix` | Retrieval-group prefix (default `MilestoneHosts`). |
| `-GmsaPrefix` | gMSA name prefix, 1-6 letters and digits starting with a letter (default `sa`). Asked once by the first interactive plan, then kept in `<ms>.settings.json`. Changing it later applies to hosts not converted yet; converted hosts keep their accounts and are still recognized |
| `-Hosts` | winrm: hosts to diagnose; rollback: hosts to put back; register/kerberos/ntlm: only these hosts |
| `-Baseline` | winrm: a host where WinRM works, to compare with (default: one discover read) |
| `-CheckOnly` | register/kerberos/ntlm: report only; no fix, troubleshooting or collector is offered |
| `-ApplyMode`, `-OldCredential` | apply: `StepThrough` or `FireAndForget` (asked when not given; unattended default `StepThrough`); the old accounts' passwords for automatic rollback |
| `-ParallelPools` | apply: waves of different failover groups run at the same time (asked by an interactive apply when the plan has several groups) |
| `-FailoverReserve` | apply: failover recorders per pool converted after the others (default 0: all together) |
| `-RollbackToNetworkService` | rollback: put the hosts' gMSA services on NETWORK SERVICE (Milestone's default) instead of their old accounts |
| `-LogonRightGroup` | plan: the policy's domain group that gMSAs join for "Log on as a service" when their old account is not known (asked once in the menu and kept) |
| `-AcceptFileServer` | plan: file servers not read whose risk is accepted (their recorders are converted anyway; see `storage`) |
| `-AcceptFileServerGroup` | plan: AD group(s) the gMSAs join on the `-AcceptFileServer` servers (`DOMAIN\group`; `skip` = none, not recommended) |
| `-ProtectPath` | storage paths to mark PROTECTED (write access removed on purpose): skipped by plan, apply, verify and register. Kept in `gmsactl-logs\gmsactl-protected-paths.csv`; delete a row to undo |
| `-AliasName` | discover: other names clients use for a server, `'<alias>=<server>'` (kept in the settings). The plan registers their SPNs (see "Other names of the servers") |
| `-FailoverMember` | discover: failover recorders of a failover group the Management Server returns with no members, `'<group>=<host>,<host>'` (asked interactively; kept in the settings). Each is read like any other host and must run a Failover Server |
| `-NoStartupSettings` | plan: leave the Milestone services' start type and recovery actions as they are (no `startup:<host>` steps). Kept in the settings; `-NoStartupSettings:$false` plans them again |
| `-GapParallel` | plan: recorders converted without a failover go in one wave, all at once (`-MaxWave` limits it), instead of one at a time. Asked by an interactive plan when there are several; kept in the settings |
| `-KerberosEncryption`, `-CipherDays` | kerberos: gMSA encryption target `AES256` (default) or `AES128,AES256`; days of DC ticket events to search (7; 0 = skip) |
| `-NtlmDays`, `-Troubleshoot`, `-NtlmCollector`, `-IdpLogPath` | ntlm: days of logons audited (7; never before the last gmsactl change); run the troubleshooting after a FAIL without asking; `Install` or `Remove` the hourly collector task; the IDP log folder (default `C:\ProgramData\Milestone\IDP\Logs`) |
| `-NtlmFix` | ntlm: apply the HTTP SPN fix the troubleshooting proposes without the typed FIX |
| `-NtlmRecorders` | ntlm: also read each recorder's Security log for logons by the Milestone servers' accounts |
| `-MinQuietDays`, `-DisableUnused`, `-AllManagementServers` | retire: days without a logon before an account is ready to disable (the console asks when not given; the last answer is the default, else 7); disable every account that qualifies without asking; every Management Server with an inventory in the work folder |
| `-StopOnError` | apply/prepare stop at the first failed step. Default: a failed step stops only the steps that need it (that host, or the primaries its failover covers); the other hosts go ahead, and each failure's reason goes to the status report. |
| `-MaxUptimeDays` | Recorders up longer than this (default 30; 0 = off) are rebooted during their conversion, while idle. Every recorder's uptime is in the status report (`UptimeDays`, `RebootDue`); one gmsactl does not convert (done already, blocked, not in scope) is flagged for a maintenance window, never rebooted. |
| `-IncludeBuiltIn` | also convert recorders on NETWORK SERVICE / LocalSystem (the menu asks per recorder instead) |
| `-AllowRecordingGap` | include recorders that no failover covers: recording stops on each while it converts (the menu asks per recorder instead) |
| `-PoolReserve` | failover recorders kept free per pool for real outages (default 1 when the pool has 2+ members) |
| `-MaxWave` | cap on primaries offline at once per pool (0 = the pool's capacity) |
| `-SettleSec` | seconds to wait after failback for buffered recordings to merge (default 60) |
| `-SkipPostTest` | skip the short failover/failback test after each converted primary |
| `-DryRun` | apply: show every step, change nothing |
| `-Yes` | accept every phase confirmation (unattended). Use only after a reviewed dry run |
| `-KeepScreenOn` | while a command runs, keep the display on and hold off the screen saver and idle lock (the console is then left unlocked; logged). Without it, only system sleep is held off |
| `-WorkDir` | the work folder (default: the current folder) |
| `-Last` | journal: show only the last N records |
| `-Mock` | path to a simulated installation (`samples\mock-fleet.json`): nothing real is contacted or changed |

Files go to `<WorkDir>\gmsactl-logs\`:
- `<ms>.inventory.json`
- `<ms>.audit.csv`
- `<ms>.plan.json`
- `<ms>.change-report.md` and `<ms>.<time>.change-report.md` (the change-management report)
- `<ms>.journal.jsonl` (intent before and result after every change)
- `gmsactl-status.csv` and `gmsactl-fileservers.csv`: the status reports (below)
- `gmsactl-registration.csv` and `gmsactl-kerberos.csv`: the `register` and `kerberos` reports (below)
- `gmsactl-ntlm-<ms>.csv` and `gmsactl-ntlm-history.csv`: the `ntlm` report and its trend (below)
- `gmsactl.<command>.<time>.log` (the screen output, plus debug detail: environment, accounts by name, errors with their stack)
- `support\gmsactl-support-<time>.zip` (from `support`, menu 9, and after any failed run): the logs,
  journal, inventory, audit, plan and report with every domain, host, account, group and IP replaced by
  a token (`HOST-3`, `USER-1`, ...). The token map stays in `support\` and is not in the zip.

Create `PAUSE` or `STOP` in that folder to pause or stop apply between steps. With several windows open,
`PAUSE` and `STOP` act on every window. `PAUSE-<server>` and `STOP-<server>` act on one window only, where
`<server>` is the short Management Server name (for example `PAUSE-MS01`).

### Several windows, one work folder

One gmsactl window per Management Server can run at the same time from the same folder.
- **Kept apart:** each Management Server has its own journal, inventory, plan, change report and run marker.
- **Shared:** the status CSVs. Their rows carry the Management Server's name, and each window reads, merges
  and writes them under a lock, so no window loses another window's rows.
- **Refused:** a second apply (or prepare) of the same Management Server while one is running. The second
  window stops and says which process holds it.
- **Emails:** each window sends its own, at most one per `MinIntervalMinutes`. The subject names the
  Management Server.

### A run that did not end (resume)

apply and prepare write `<server>.running.json` in `gmsactl-logs` as they start, and remove it as they end,
whether they succeed or fail. The marker stays only when the window was closed, the process was stopped or
the console restarted.
- **At the next launch of the menu,** gmsactl lists every such run: Management Server, start time, who ran it,
  and the last step it began.
- **The answer:** a number resumes that one; Enter leaves them for the next launch; `c` forgets them.
- **Resuming is apply again** for that Management Server. Finished steps are skipped. The step that was
  running (whose recorders may still be on their failover servers, or stopped) is checked and done again.
- **Scripted:** `.\gmsactl.ps1 apply -ManagementServer <server>` resumes the same way and says so.
- UNVERIFIED on a real installation: resuming after a run stopped mid-wave is tested on the simulated installation (`-Mock`) only.

### Status reports (CSV, across every run)

Two files in `gmsactl-logs\`, one row per item, for sorting and filtering in Excel:

| File | One row per | Columns |
|---|---|---|
| `gmsactl-status.csv` | Milestone service per server | ManagementServer, Server, Role, Service, AccountBefore, AccountAfter, Expected, State, Result, Step, Detail, UptimeDays, RebootDue, LastUpdateUtc, LastReachedUtc |
| `gmsactl-fileservers.csv` | storage path per recorder (archive file servers) | ManagementServer, FileServer, Path, Recorder, Gmsa, OldAccount, Access (per-share grant or AD group), Rights, Result, Step, Detail, LastUpdateUtc, LastReachedUtc |

- **When they are written:** `verify` writes both from what it reads on the servers. `apply` writes them
  at the end of every run, including a run that stopped early. When apply did not reach its verify step,
  its rows come from the services read then and, for the file servers, from the journal.
- **One file for everything:** rows of every run, plan and Management Server are kept. A row with the
  same key is replaced (services: Management Server + server + service; file servers: Management
  Server + file server + path + recorder + access). So the file has no duplicates.
- **Result values:**
  - `PASS`: on the account it should be on, and running (or a manual-start service).
  - `FAIL`: the step failed, or the account is right but the service is not running. Detail gives
    the reason from the run (the error, or the step it needed), so another team can act on it without
    the journal.
  - `PENDING`: not changed yet. A recorder blocked when the plan was made (offline, or no failover)
    is listed as missed.
  - `UNREACHABLE`: the server did not answer this time. Its row keeps the last values read, and
    `LastReachedUtc` says when that was. A server never reached has one row,
    `(server not reached)`, until it answers.
  - `NOT IN SCOPE`: the plan leaves it on its current account (Detail says why).
- **Missed actions** for servers that were offline: filter `Result` on `UNREACHABLE` and `PENDING`.
- **Excel lock:** if a file is open in Excel, that run's report goes to a dated copy beside it, and the
  next run merges into the main file again.
- The reports hold host, account and path names: treat them as deployment-sensitive, like the rest of
  `gmsactl-logs\`. `support` includes them sanitized.

**Stopped services.** A stopped service's Detail gives the reason from the host's event logs: the
service's own .NET or application crash, or the Service Control Manager's logon or start failure.
`StateBefore` records its state before gmsactl first changed the host. **FAIL-NoWorse** means the
account is right and the service is not running, but it was not running before gmsactl either: a
problem that predates the conversion.

## Why WinRM fails on a host (`winrm`, menu 10)

Read only. Discover lists hosts it could not read over WinRM; `winrm` works out why, for the server
admin account, and compares each failing host with one that works (`-Baseline`, default: a host
discover read). It needs the domain connection, not the Milestone login.

```powershell
.\gmsactl.ps1 winrm -ManagementServer ms01.example.local          # the hosts discover could not read
.\gmsactl.ps1 winrm -ManagementServer ms01.example.local -Hosts rec03,rec04f -Baseline rec01
```

| Stage | Check | What a failure points to |
|---|---|---|
| name | DNS resolves the host | DNS, or the console's DNS suffix |
| ports | TCP 5985 / 5986 accept a connection | network path, host firewall, WinRM service |
| listener | `Test-WSMan` without authentication | no listener, service stopped, `IPv4Filter` policy |
| sign-in | `Test-WSMan` with the account | the listener refuses the account |
| session | `Invoke-Command` | the PowerShell endpoint refuses the account |
| admin | DCOM/CIM and `admin$` with the same account; over DCOM, the local Administrators and Remote Management Users members, the WinRM service, the endpoint SDDL, WinRM policy values | **"Access is denied" on WinRM, DCOM and `admin$` together: the account is not a local administrator on that host** |
| account | AD: enabled, locked out, "Log On To" list, groups | the account cannot log on to that host |
| kerberos | AD: HTTP/WSMAN SPNs for the host on another account | Kerberos tickets made for the wrong account |
| policy | GPOs linked to the host's OU chain: "Deny access to this computer from the network", "Access this computer from the network", Restricted Groups and Preferences for Administrators, WinRM policy | a GPO denies the account, or sets the local Administrators without its group |
| compare | OU and GPOs of the failing host and the baseline | the GPOs that differ are where to look |

Each host ends with the **most likely cause** and the **fix**. Everything is written to
`gmsactl-logs\<ms>.winrm-diagnosis.md`. When nothing is identified, the report says what to read on
the host: Security event 4625 with its failure reason, and the WinRM Operational log. The live
probes are UNVERIFIED against a real domain.

### Many hosts at once: `tools\Test-WinRmFleet.ps1`

This tool sweeps a list of hosts, an OU, or every enabled Windows Server computer in the domain. It
reads each host over DCOM, so it works where WinRM is down. It writes one CSV row per host, with a
verdict and a fix.

```powershell
.\tools\Test-WinRmFleet.ps1 -SearchBase 'OU=Servers,DC=example,DC=local'          # read only
.\tools\Test-WinRmFleet.ps1 -ComputerName rec03 -Fix -WhatIf                       # show the changes
.\tools\Test-WinRmFleet.ps1 -ComputerName rec03 -Fix                               # asks per host
```

**Telling the causes apart:**

- **A stopped WinRM service gives no answer on 5985, not a refusal.** Windows drops a connection to a
  port with no listener. A host that is up, with WinRM stopped, looks the same from the network as a
  firewall that drops 5985.
- **The sweep reads the service directly**, so it can tell these apart.
- **When WinRM is not Automatic**, the sweep shows the last System event 7040 for it: who changed
  the start type, from what, and when.

**The durable fix is a GPO on the server OUs.** "Allow remote server management through WinRM" and a
firewall rule are not enough: neither one starts the service. The GPO needs all three of these
settings:

- *Security Settings > System Services > Windows Remote Management (WS-Management)*: **Automatic**.
- *Administrative Templates > Windows Components > Windows Remote Management > WinRM Service >
  Allow remote server management through WinRM*: **Enabled**, with an IPv4 filter for the management
  subnets.
- *Windows Defender Firewall > Inbound Rules*: the predefined **Windows Remote Management** rule, for
  the Domain profile.

`-Fix` brings a host back now; the GPO keeps it that way.

## Finishing a conversion on the host itself (`gmsactl-local.ps1`)

Some Milestone servers refuse remote administration from the console. A STIG that denies network logon
to privileged accounts (WN22-MS-000080) is one cause, together with a server admin account that is not a
local administrator on that host. For those hosts:

1. **On the console:** run `apply` (or `prepare`) as usual. Phase 1 creates the gMSA, its retrieval
   group with the computer in it, and the "Log on as a service" group join; phase 2 sets the file-server
   rights. The conversion step fails for that host, and `gmsactl-hostaccess.csv` says why.
2. **Copy `gmsactl-local.ps1` to the host.** It is one file from the release zip and needs no
   MilestonePSTools, RSAT, WinRM, or domain administrator.
3. **In an elevated PowerShell on the host,** as a local administrator, run:

| Command | What it does |
|---|---|
| `.\gmsactl-local.ps1 check` | Read only. Shows: the gMSA (exists in AD; this host can use it, with a reboot named when it cannot yet); "Log on as a service" (from Group Policy, or only a local grant the policy removes); the local storage folders and whether the gMSA has Modify; every Milestone service's account and state; the registration of each component, with its storage loaded or not. |
| `.\gmsactl-local.ps1 convert` | The conversion. It grants local storage, then runs the same worker the console uses: service accounts, URL reservations, certificate keys, ProgramData, client secrets with `ServerConfigurator /register`, and the restart. Then it runs the checks again and gives the cause of any service that does not start. A typed CONVERT confirms (`-Yes` unattended). `-Gmsa DOMAIN\name$` names another gMSA. The default is the name gmsactl gives this host. |
| `.\gmsactl-local.ps1 register` | Repairs a broken registration on this host (for example "invalid key" or "decrypting secret" after a conversion): stops the broken services, sets aside the broken client secrets of the Recording Server and Data Collector, runs `ServerConfigurator /register`, starts them again and checks. `-Force` re-registers every Recording Server, Data Collector and Failover Server here, not only the broken ones. `-GrantPath '\\server\share\folder'` gives the Recording Server's account Modify on a storage folder, then restarts it. |
| `.\gmsactl-local.ps1 networkservice` | The Mobile Server and Data Collector (or `-Services "a;b"`) to NETWORK SERVICE, with the same re-plumbing as the console's step. A recorder's local storage is included. The Mobile Server's Milestone role is still set from the console. |

### Without an interactive logon: a SYSTEM remote shell or a package

An interactive logon to the server is not needed for the read-only check. A tool that runs commands
as SYSTEM on the server needs no network logon by an administrator, so the hardening does not block it.
Examples are a remote-support tool's SYSTEM command shell and an endpoint-management package. One line:

```
powershell.exe -NoProfile -ExecutionPolicy Bypass -File gmsactl-local.ps1 check
```

| Topic | Behavior |
|---|---|
| What works as SYSTEM | `check`, `-ProtectPath`, and `register`'s local-storage grant. Tested. |
| What is refused as SYSTEM | `convert`, `networkservice` and `register`'s secret repair. All three end in `ServerConfigurator /register`. As SYSTEM, that signs in to the Management Server as the computer's account, which is not a Milestone administrator: in testing it failed with exit 100 and left the services down. gmsactl-local therefore refuses these as SYSTEM before anything changes. Run them in an elevated session of a person with Milestone administrator rights, or from the console where it reaches the server. `-AllowSystemRegister` overrides the refusal only for a computer account that has been given those rights (UNVERIFIED). |
| Confirmation | With no console, a typed confirmation cannot be answered. A change runs only with `-Yes`; without it, it is refused (exit 3). `menu` runs `check`. |
| Who ran it | SYSTEM is not a person, so a change as SYSTEM needs `-Operator <name>` (exit 1 without it). `-Ticket <change>` is optional. Both are recorded in the log, the JSON result and the Windows Application log. |
| Results | Every run also writes `C:\ProgramData\gmsactl-local\latest.json` and `latest-<command>.json`, readable by Administrators and SYSTEM only. The `Code` field is OK, CHANGED, NEEDS-ACTION, DECLINED, REFUSED or FAILED, for an endpoint-management sensor or a later read. Under SYSTEM the logs default to `C:\ProgramData\gmsactl-local\logs`. |
| Event log | Application log, source `gmsactl-local`: event 1000 (OK or CHANGED), 1001 (NEEDS-ACTION or DECLINED), 1002 (FAILED or REFUSED). Each event gives the command, outcome, run-as account, operator, ticket and launching process. |
| Exit codes | 0 = done or nothing to do; 1 = refused; 2 = failed or not ready; 3 = not confirmed (no console, no `-Yes`). |
| 32-bit PowerShell | Some endpoint-management tools start 32-bit PowerShell by default. gmsactl-local starts again in 64-bit PowerShell with the same parameters. A list parameter is passed as one string separated by `;`. |

Each run writes a log and a JSON result to `gmsactl-local-logs\` beside the script. Afterwards, run
`discover` and `verify` from the console: the host shows as converted, and its Kerberos SPN step runs
from the console as usual.

**Not on the Management Server host:** the script refuses to move its core services, as the console
does.

## Apply: step through or fire and forget

After the accounts are checked, and before anything changes, apply asks how to run
(`-ApplyMode StepThrough|FireAndForget` unattended):

- **Step through** (1, the default): a typed confirmation per phase. A failed conversion is offered
  for rollback at the end.
- **Fire and forget** (2, then a typed GO):
  - **Up front:** what a failed host is rolled back onto. `n` (Enter) = NETWORK SERVICE, Milestone's
    built-in default account, no password needed; `p` = the old service accounts, one password per
    account asked now and checked against the domain once (never stored). An account whose password
    is not given (Enter at its prompt, or missing from `-OldCredential`) has its hosts rolled back
    onto NETWORK SERVICE instead. The next plan converts such hosts again.
  - **Then no more questions:**
    1. every phase runs, and a failed host never stops the others;
    2. a failed conversion that leaves a host's services stopped on its gMSA is rolled back at once
       (to its old account, or to NETWORK SERVICE as above);
    3. verify and the registration check (read only) run on every host;
    4. one summary: what converted, what failed, what was rolled back, and anything that still needs
       attention.
  - **Status report:** a rolled-back host stays **FAIL** in `gmsactl-status.csv`, its Detail ending
    *"ROLLED BACK to the old account(s) at <time>: running as before; convert it again later"*. A
    failed rollback reads *"rollback FAILED … check it now"*.

```powershell
$old = Get-Credential EXAMPLE\svc-milestone     # one per old account; or answer the prompts in the menu
.\gmsactl.ps1 apply -ManagementServer ms01.example.local -ApplyMode FireAndForget -OldCredential $old
```

## Email notifications during apply (`gmsactl-notify.psd1`)

apply emails its progress through an internal SMTP relay. It does so when `gmsactl-notify.psd1` is present
and says `Enabled = $true`, so there is nothing to pass on the command line.
- **Where the file is read from:** the work folder first, then `gmsactl-logs`, then the folder that holds
  gmsactl.ps1.
- **Getting a file:** `.\gmsactl.ps1 notify` writes a disabled sample when there is none. The same sample
  ships as `samples\gmsactl-notify.psd1`.
- **Testing it:** once the file is enabled, `.\gmsactl.ps1 notify` sends a test email.

| Setting | Meaning |
|---|---|
| `Enabled` | `$true`: apply sends the emails below |
| `SmtpServer`, `Port` | the internal relay, used without authentication and without encryption (default port 25) |
| `From`, `To` | sender, and one or more recipients |
| `BodyPrepend`, `BodyAppend` | free text placed before and after every email body (change record, on-call contact) |
| `MinIntervalMinutes` | spam trap: at most one email per this many minutes (default 10) |
| `SubjectHost` | `''` = the Management Server's short name; `console` = this computer; or any text |
| `EstimateMinutes` | `PrimaryWave`, `FailoverRecorders`, `MobileServer`: minutes stopped, used until this run has timed a group of that kind |

**What is sent** (apply only, never on a dry run):

| When | Subject (example) | Body |
|---|---|---|
| a wave, failover batch or Mobile Server step is about to stop services | warning: `MS01 - gMSA - wave 3 - start` | the hosts, one per line, without the domain suffix. The estimated time stopped, with the clock time it should end and where the estimate came from: this run's earlier groups of the same kind, else `EstimateMinutes`. **WITH FAILOVER** (the group, or each host's own failover recorder), **NO FAILOVER**, or **NO STANDBY** for the failover recorders |
| the group is back on primary recording | check mark: `... - wave 3 - complete` | one email per group: the hosts back, the minutes taken, and any host that did not come back |
| a recorder (or the Mobile Server) does not return to active | red X: `... - wave 3 - FAILED REC09` | one notice per host, with the reason; held by the spam trap like the rest (a network outage fails many hosts in seconds) |
| verify finished | `... - verify - summary` | pass / fail / unverified / not converted counts for Recording Servers, failover recorders and Mobile Servers. Only hosts that failed or could not be verified are named, with the reason |
| apply is about to return to the menu (or stops on an error) | `... - apply - complete` | the step counts and the failed steps. Always sent, together with anything still held. It ends notifications for the run |

**The emoji** is a green check, a red X or a yellow warning triangle, matching the worst item in the
email. A start notice whose group completed in the same email no longer counts.

**The spam trap:** an email due less than `MinIntervalMinutes` after the last one is held. Everything held
is then sent as one email, marked "N updates", at the first of these:
- the interval ends (checked at every wait of apply);
- the final email is sent.

Failures are held too, so an outage that fails many hosts at once makes one email, not one per host.

Waves that start together (`-ParallelPools`) always share one start email.

**Records:**
- A copy of every email is written to `gmsactl-logs\notify-outbox`.
- When the relay refuses an email, the copy is named `...-NOT-SENT.txt`, a warning is printed and apply
  goes on.
- Each send is a `notify` record in the journal.
- On `-Mock`, the emails are written to the outbox and not sent.

**Security note:** the emails carry host names and failover group names in clear text to the internal relay
(no TLS, no authentication). Use a relay on a trusted management network, or leave notifications off.
The emails never carry account passwords.

## Checking and repairing registrations (`register`, menu 15)

This needs only discover's inventory, not a plan. It changes nothing without an answer.

```powershell
.\gmsactl.ps1 register -ManagementServer ms01.example.local              # every server; offers each fix
.\gmsactl.ps1 register -ManagementServer ms01.example.local -Hosts rec03 # one server
.\gmsactl.ps1 register -ManagementServer ms01.example.local -CheckOnly   # report only
```

**How it judges each server.** A running service is not proof of registration: in testing, a Recording
Server kept running while its log said *"offline because its registration to the management server is
broken"*. So each component is judged from its client secret and its own log:

| Component | OK when | BROKEN when |
|---|---|---|
| Recording Server | its last *"Recording server '…' started"* comes after any broken-registration or secret error | one of those comes after it |
| Failover Server | it signed in to the identity provider (*"Token successfully obtained"*) since it started | it is in FatalError, its secret is missing, or it has not signed in since it started |
| Data Collector | *"Successfully maintained live counters"* within 15 minutes, after any *"Retrying: RegisterDataCollectorServerCommand"* | the retry comes last |

**A failover recorder's own Recording Server.** It is the standby: Manual, started by the Failover
Server when the host takes over. It may also keep running after a takeover ends (observed in testing). Either way, its
state proves nothing.
- **PROVEN:** the host took over a recorder after its last registration (its secret's time). Its log
  shows *"New state: Failover"*, then *"Recording server '<primary>' started"*, with no broken line
  after it.
- **NOT PROVEN:** no such takeover. The takeover test is offered (typed TEST):
  1. one recorder this host covers has its Recording Server stopped;
  2. within 4 minutes a failover must log that it started recording for it;
  3. the recorder is started again, whatever happened.

  In a failover group, the group picks the member that takes over. That member is the one proven, and
  the report says so.

**Log on as a service.** Each account the host's Milestone services run as must hold this right,
directly, through `NT SERVICE\ALL SERVICES`, or through a group. Without it every start fails
(*"Cannot start service"*; System event 7041). When a Group Policy defines the right without the gMSA, the
conversion's local grant lasts only until the next policy refresh. The row names that GPO; typed GRANT
grants the right locally and the stopped services are started, marked TEMPORARY until the gMSA (or a group
it is in) is added to that policy. apply warns about this before it converts a host.

The right comes from the servers' policy, never from the OU the account sits in. When that policy grants it
through a domain group the old service account is in, gmsactl puts the gMSA in the same group:
- **plan** (step `logon:<host>`, phase 1) and **apply**, in step-through and fire-and-forget alike. A
  host already converted is also given the right locally, and its services that ran before gmsactl are
  started.
- **register** offers it per host (typed YES).

A policy that names the old account directly can only be changed by its owner; the plan warns about it.
verify fails a gMSA that holds the right only from a local grant.

**Fixes, per server:**
- **BROKEN:** `ServerConfigurator /register` as the server admin, in the same scheduled task as the
  conversion, then the broken services restarted (typed REGISTER). A primary's restart is covered by
  its failover. It is never offered on the Management Server host: its core cannot be re-registered by
  a script.
- **STOPPED** (registration looks fine): start it (`y`). A failover's standby is not counted as stopped.
- **NOT PROVEN:** the takeover test (typed TEST).

Each fix is journaled. The server is read again afterwards and the result printed. Report:
`gmsactl-logs\gmsactl-registration.csv`, one row per server and service, kept across runs: State,
StartMode, Account, Secret, Result, Detail and the Action still open.

## Checking and repairing Kerberos (`kerberos`, menu 16)

This needs only discover's inventory, not a plan. It reads every server whose Milestone services run as
a gMSA; the services are read live, so hosts converted by hand count too.

| Check | Wrong when | Fix offered |
|---|---|---|
| clock | more than 1 minute from its domain controller (`w32tm /stripchart`); Kerberos refuses over 5 | `w32tm /resync /force` on the host (`y`) |
| secure channel | `Test-ComputerSecureChannel` fails: no computer ticket, so no gMSA | `-Repair` with the AD account (typed REPAIR) |
| password | the host may not retrieve the gMSA's password, or cannot use it now | the computer added to the gMSA's one allowed group, replicated to the host's DC, then its tickets renewed (`klist -li 0x3e7 purge`; no restart). Still not usable after that: a reboot, which apply does (typed YES; renewal alone `y`) |
| service token | the gMSA joined a group after its services started (the member link's replication metadata). A service's token keeps the groups it had at start | restart those services (typed RESTART; a primary's recorder is briefly offline, and its failover may take over) |
| SPNs | a VideoOS SPN of the host's services is missing, or on another account | moved to the gMSA, with the apply SPN step's account and rights checks (typed YES) |
| SPNs (current account) | a service that stays on its own account (the Management Server's host, which gmsactl never converts; built-in accounts) lacks its VideoOS SPNs there: on its domain account, or on the computer account for NETWORK SERVICE / LocalSystem. Clients then fall back to NTLM | registered on that account and removed from any other (typed YES). Writing a computer object's SPNs usually needs a Domain Admin or a delegated right |
| encryption (current account) | a domain account that holds SPNs (above) has no encryption types set, or other than the target. In testing, such an account with none set got RC4 service tickets | set to the target (typed AES), then a ticket for one of its SPNs is requested from the host. If that fails, the old value is put back, and the account's password needs changing first (a password set before the domain supported AES has no AES key) |
| encryption | `msDS-SupportedEncryptionTypes` is not the target: AES256 only (default) or AES128 + AES256, the STIG baseline (`-KerberosEncryption`, asked once and kept; new gMSAs are created with it) | set to the target (typed AES), offered where the host's policy allows AES256 |
| host policy | "Configure encryption types allowed for Kerberos" allows DES/RC4, lacks AES256, or is not set (Windows then allows RC4). AES128 still allowed under an AES256 target is a warning | none: Group Policy |

**The domain, after the servers.** Each DC is read over WinRM with the AD account, which needs Event Log
Readers or Domain Admins there:
- its policy value, and the KDC default for accounts that have no types of their own;
- whether it audits Kerberos tickets (Success, for events 4768 and 4769);
- every ticket weaker than the target it issued in the last `-CipherDays` (7) days, by account,
  service and client;
- the accounts with SPNs whose types allow less than the target.

When every DC was read and audits tickets and none weaker was issued, the report says the Group Policy
can be narrowed, to `0x7ffffff0` (AES256 + future types) for an AES256 target. Do that on a test OU
first; gmsactl does not change Group Policy.

Reports: `gmsactl-logs\gmsactl-kerberos.csv`, one row per server, account and check, and
`gmsactl-kerberos-ciphers.csv`, the weaker tickets and account settings from this run.

## Kerberos or NTLM: auditing the fallback (`ntlm`, menu 18)

Run `ntlm` once Kerberos is expected to work: after the conversion and any SPN or Kerberos fixes, and
after users have signed in and the recorders have connected. It answers one question per Management
Server: **do Windows logons to it use Kerberos, or fall back to NTLM?** It is read-only, apart from the
optional collector task, which is asked for.

```powershell
.\gmsactl.ps1 ntlm -ManagementServer ms01.example.local                  # report; a FAIL offers troubleshooting
.\gmsactl.ps1 ntlm -ManagementServer ms01.example.local -Troubleshoot     # unattended: troubleshoot after a FAIL
.\gmsactl.ps1 ntlm -ManagementServer ms01.example.local -NtlmDays 14
.\gmsactl.ps1 ntlm -ManagementServer ms01.example.local -NtlmCollector Install   # keep hourly counts on the server
```

**What is read** on each Management Server host, over WinRM with the server admin account:

| Source | What it gives |
|---|---|
| Security log, events 4624 / 4625, logon type 3 | every network logon by package (Kerberos, NTLM, NTLM V1 apart), account and source. The deciding evidence; needs "Audit Logon" success, which the Windows STIG requires |
| System log, Kerberos client | Kerberos errors such as `KRB_AP_ERR_MODIFIED`, explained |
| `Microsoft-Windows-NTLM/Operational` | NTLM audit events, when NTLM auditing is on (counted) |
| IDP log, `C:\ProgramData\Milestone\IDP\Logs` (`-IdpLogPath`) | Windows logins that failed without a success right after, and every line naming Kerberos, NTLM, Negotiate or an SSPI error |
| IIS, `/IDP` and `/API` | the Windows authentication providers, and which account opens HTTP tickets |

- **The window:** the last `-NtlmDays` (7) days, but never before the last gmsactl change (conversion,
  NETWORK SERVICE move, SPN or Kerberos fix). A client keeps a ticket, or its failure to get one, for
  up to 10 hours, so logons in the hours right after an SPN change can still be NTLM.
- **What counts:** domain accounts, computers and gMSAs included. Anonymous logons and the server's
  own local accounts cannot use Kerberos and are listed but not counted.
- **The IDP log:** Milestone XProtect 2024 R2, as tested, logs each Windows login as a failed grant
  followed within a second by a success. This is read as the Negotiate challenge (**UNVERIFIED**), so
  only a failure without a success within 10 seconds counts. The tested log never names Kerberos or
  NTLM. The wording of Kerberos lines in other versions is **UNVERIFIED**, so those lines are counted
  and shown with a sample, not interpreted.

**Verdict per server:**

| Verdict | Meaning |
|---|---|
| PASS | network logons by domain accounts in the window, all Kerberos |
| PASS (PART OF THE WINDOW) | the same, but the Security log does not reach back to the window's start |
| FAIL | any NTLM network logon by a domain account, or a Kerberos error event |
| NOT PROVEN | no network logon by a domain account yet: wait for user activity and run it again |

**The troubleshooting path** is offered after a FAIL (`-Troubleshoot` runs it unattended). It is read-only
and ends with the likely cause: configuration, the network or clocks.

1. **Who opens the tickets.** With IIS kernel-mode authentication on and `useAppPoolCredentials`
   off (the IIS defaults), the **computer account** opens HTTP tickets for `/IDP`, although the pool
   runs as the Management Server's service account. Otherwise, the pool's account opens them.
2. **The names clients use.** The server's short and full names, and the names in each recorder's
   `RecorderConfig.xml`. A recorder configured with an IP address cannot use Kerberos.
3. **HTTP SPNs for each name** against that account:
   - **On another account** (for example, the service account): every ticket fails to open
     (`KRB_AP_ERR_MODIFIED`) and the logon falls back to NTLM.
   - **On two accounts:** the DC refuses the ticket.
   - **On no account,** for a second A record or another name the computer does not carry: no ticket,
     so NTLM.
   - **A CNAME is judged by its target.** Tested: a .NET Framework client (as Milestone's
     clients are) given a CNAME asks for `HTTP/<the CNAME's target>`, so a CNAME of the server works with
     no SPN of its own. A second A record (another name, same address) is used as given and needs
     `HTTP/<that name>`.
   - **No explicit HTTP SPN is needed for the computer's own names:** `HOST/<name>` on the computer
     account covers HTTP.
4. **From each NTLM source that is a Milestone server,** over WinRM:
   - a ticket for `HTTP/<name>` as the computer (`klist -li 0x3e7 get`);
   - its DC (`nltest /dsgetdc`), TCP 88 to that DC, and its clock against the DC.

   The error code then says which kind of fault it is:
   - **network:** no KDC answered;
   - **configuration:** no SPN (in testing: `0xc000018b`), or the encryption types;
   - **clock:** the clock is off.

   A source that gets a ticket but still logs on with NTLM points back at step 3, or at a client that
   connects by another name.
5. **Sources that are not Milestone servers** (Smart Client workstations): run
   `tools\Test-KerberosToMilestone.ps1 -ManagementServer <name>` there, as a user whose logon was
   NTLM. It needs no admin rights and makes the same checks for that user.
6. **The fix, offered as the next step.** For each HTTP SPN row the script can mend, the proposed change
   is listed: register `HTTP/<name>` on the account that opens the tickets, and remove it from any
   other account. A typed **FIX** applies it (`-NtlmFix`: unattended) with the SPN step's account (the
   AD account or `-SpnCredential`; a Domain Admin or a delegated Write servicePrincipalName). The
   previous owners go in the journal, and the undo commands are printed. The client ticket test is
   then run again from the Milestone sources. The next `ntlm` window starts at the fix. Not mended by
   script: an IP address in a recorder's configuration (the Server Configurator on that recorder), and
   a HOST SPN on two computers (AD review).
7. **Then:** `kerberos` (menu 16) for clocks, secure channels, VideoOS SPNs and encryption types.

**Recorders (`-NtlmRecorders`).** Also reads each recorder's and failover server's Security log, counting
only network logons by the Milestone servers' own accounts (each host's computer account and every
domain account a Milestone service runs as). The verdict is NONE when there are none: the Milestone
servers do not use Windows logons to that recorder, so its names and aliases need no SPN for them. In
testing, 10 days on a recorder held no logon by the Management Server's service account.

**The collector task (optional).** The Security log of a busy server can roll over within days, and the
IDP log keeps about 20 files. An on-demand audit reads what the logs still hold, so for most checks no
task is needed: run `ntlm` a day after the change. To cover weeks, or to watch a trend, install the
collector:

- **What it is:** `-NtlmCollector Install`, or the offer made when the log does not reach back to the
  window's start. It puts `C:\ProgramData\gmsactl\auth-audit\Collect-AuthAudit.ps1` on the server
  and registers an hourly SYSTEM task, `\gmsactl\gmsactl auth audit`.
- **What it does:** each hour it writes the same counts to `<yyyyMMdd>.jsonl` and deletes files older
  than 90 days.
- **Protection:** the folder and its parent are owned by Administrators, and only SYSTEM and
  Administrators may change them, because SYSTEM runs the script found there.
- **How the audit uses it:** it reads those hours, then the live logs after them.
- **Removal:** `-NtlmCollector Remove` takes the task and the folder away.
- **Records:** both actions go in the journal and are listed in CHANGE-MANAGEMENT.md.

**Reports:**
- `gmsactl-logs\gmsactl-ntlm-<ms>.csv`: this run's findings and troubleshooting rows.
- `gmsactl-logs\gmsactl-ntlm-history.csv`: one line per run and server (Kerberos count, NTLM count,
  NTLM V1, Kerberos errors, IDP failures, verdict), to show the trend after each fix.

**Tested** (Milestone XProtect 2024 R2, servers converted to gMSAs):
- **The reader:** the real facts reader on the Management Server, 3 seconds for 2 days of logs.
  - It told a recorder's computer account reaching the server **by address** (NTLM V2) apart from the
    same account **by name** (Kerberos).
  - It counted the recorders' gMSAs as Kerberos and read the IIS settings above.
- **The client test** from a recorder: tickets for the server's names (AES-256), TCP 88, the clock, and
  `0xc000018b` for a missing alias.
- **The collector:** installed (owner and access checked), ran as SYSTEM, read back, and removed.
- **UNVERIFIED:** the IDP log wording of other Milestone versions, and a server where NTLM comes from a
  misplaced HTTP SPN.

## Other names of the servers: CNAMEs and aliases (discover, plan)

Clients that reach a server by another name ask Kerberos for a ticket for that name. Discover finds the
other names, and the plan registers SPNs for the ones in use.

**What discover reads** (with the AD account; each read is optional, and a failure is said):
- **DNS:** the A and CNAME records of the domain's AD-integrated zone, over LDAP (DomainDnsZones,
  ForestDnsZones and the legacy System container). An alias is a CNAME whose target, followed through
  up to five CNAMEs, is a Milestone server, or an A record with another name and the same address. A
  zone that is not stored in AD is not seen. Readable by authenticated users by default (**UNVERIFIED**
  with a non-administrator account; tested as a Domain Admin: 49 records in under a second).
- **In use:** the names in each recorder's `RecorderConfig.xml` (the Management Server and
  authorization server addresses). A name there that is not in the AD zone but resolves to the
  Management Server's address (a hosts file, another zone) counts too.
- **Given:** `-AliasName '<alias>=<server>'` for names only clients use (Smart Client logins, a hosts
  file). Kept in `<ms>.settings.json` and reused, like `-FailoverMember`.
- **IIS on the Management Server:** which account opens HTTP tickets (above, `ntlm`).

Discover prints each server's other names: CNAME or A record, in use (by which recorders) or **DNS
only**. A name only in DNS gets no SPN: nothing changes for Kerberos until a client uses it. Old A
records that share a server's address (a renamed or rebuilt host) show up here as DNS only.

**What the plan adds** (phase 7, the SPN step's account):

| Step | For | What |
|---|---|---|
| `spn:<host>` | a converted host with an alias in use | `VideoOS/<alias>:<port>` and `VideoOS/<alias's first label>:<port>` next to the real names', on its gMSA |
| `spnhttp:<ms>` | a Management Server with an alias in use | `HTTP/<alias>` and `HTTP/<first label>` on the account that opens IIS tickets (the computer account with the default kernel-mode authentication), and off any other account |

- **A CNAME:** `HTTP/<cname>` is not needed for Milestone's .NET clients (tested, above). It is
  added for a CNAME in use anyway: it is harmless and covers clients that do not follow the CNAME.
- **VideoOS SPNs:** whether Milestone builds them from a CNAME or from its target is **UNVERIFIED**, so
  both names are registered.
- **verify** checks the `spnhttp` SPNs as it checks the VideoOS ones, and the change brief gives the
  back-out (`setspn -D`).

**Tested** (Milestone XProtect 2024 R2; a .NET Framework client as SYSTEM on a recorder, requests
to `/ServerAPI` on the Management Server):
- **CNAME of the server:** ticket `HTTP/<server's real name>`, logon **Kerberos**.
- **Second A record, no SPN:** no ticket, logon **NTLM V2**.
- **The same name after `HTTP/<name>` was registered on the computer account** (with the tool's SPN
  function): ticket `HTTP/<name>`, logon **Kerberos**.
- **The DNS read** returned the CNAMEs and A records of both servers.
- **A DC's Security log does not show the missing name.** "Kerberos Service Ticket Operations" failure
  auditing was on, and the KDC logged the successful ticket (4769) but not the request for the name no
  account held. So the DC cannot list the names clients ask for, and the tool does not try.

## A file server that cannot be read (`storage`, menu 17)

A recorder whose live or archive storage is on a file server discover could not read is blocked:
its gMSA's access there cannot be prepared or checked. `storage` shows, for each such file server:
- whether it answers now (DNS, ping, SMB 445);
- every place Milestone uses it: the recorder, live or archive storage, name, path, and retention.

It then asks:

| Answer | What happens |
|---|---|
| `r` + typed REMOVE | each archive storage on that server is removed from the recorder's Milestone configuration (`Remove-VmsArchiveStorage`), then read back. The recorder then keeps recordings only for its live storage's retention, shown before the question. For a server that is gone |
| `a` + typed ACCEPT | the risk is accepted (kept in `<ms>.settings.json` with the date and the operator; unattended: `plan -AcceptFileServer <server>`). The next plan converts its recorders anyway, and warns. `gmsactl-fileservers.csv` lists the paths as ACCEPTED RISK: access there is neither prepared nor checked, and it works only if the gMSA is in a group that server already grants |
| `a`, then the group | after ACCEPT, the AD group(s) the recorders' gMSAs join for access there. The default is the group(s) that give the old accounts their access on the file servers that were read in the same run (likely the same group). With none read, search AD by part of the name and pick from the matches. Confirm with YES. `k` + typed SKIP joins no group (not recommended: archiving there then fails unless the gMSA is already in a group that server grants). Kept with the acceptance; asked by the next interactive plan if not chosen yet. Unattended: `plan -AcceptFileServer <server> -AcceptFileServerGroup <DOMAIN\group>` |
| Enter | nothing changes; its recorders stay blocked |

A live storage on such a server is never removed by gmsactl: move its cameras to another storage in the
Management Client first. After a change, run discover and plan again (menu 8).

**Milestone removes an archive only while its path answers.** In testing (2024 R2), removing, moving or
re-pathing an unreachable archive was refused with *"VMO61110: The archive is unavailable"*. Unmounting it
was allowed, but the removal was still refused. With an empty folder shared again at the same path, the
removal went through. So for a server that is gone, gmsactl prints these steps when Milestone refuses:
1. Share an empty folder with the same share and folder names on a Windows file server.
2. Make the old server name reach it: a DNS record, plus that server accepting the extra name. SMB refuses
   an alias otherwise: use `netdom computername /add`, or `DisableStrictNameChecking` and undo it
   afterwards. Kerberos to the alias also needs its SPN.
3. Run `storage`, answer `r` and type REMOVE; then delete the record, the share and the folder.

Accepting the risk (`a`) is the alternative.

## Starting when no domain controller answers

A service on a gMSA signs in to the domain each time it starts. When no domain controller answers, Windows
can still sign it in from the host's cached logon, the same way a laptop signs a user in off the network.
Observed in testing (Windows 11, XProtect 2024 R2, every domain controller blocked from the recorder at boot,
several boots):

| Host settings | Result |
|---|---|
| cached logons on (`CachedLogonsCount` 10, the Windows default), Automatic start (as installed) | both services ran. A logon about 25 s after boot failed (7038, "the specified domain either does not exist or could not be contacted"); logons 40-90 s after boot succeeded from the cached logon, and the recovery restart one minute after the failed one did too |
| cached logons on, Automatic (Delayed Start) | both services stayed stopped: the first attempt came about 2.5 minutes after boot, and every logon from then on failed until a domain controller answered |
| cached logons off (`CachedLogonsCount` 0) | both services stayed stopped until a domain controller answered |
| cached logons off, gmsactl start settings, domain controller back after 7 minutes, nothing done by hand | the restarts failed while no domain controller answered; the next 5-minute restart after it answered started both services |

In every boot, logons later than about 2.5 minutes after boot failed while no domain controller answered,
including starts by hand. Why the cached logon stops working then is not known (UNVERIFIED).

So, for a recorder to record after a reboot while its domain controllers are out of reach:

- **Cached logons must be on.** Some hardening baselines set `CachedLogonsCount` to 0 on servers. The DISA
  STIGs require 4 or fewer on domain-joined Windows Server member servers (WN22-MS-000050) and 10 or fewer on
  Windows 10/11 (WN11-SO-000085), not 0, so a value from 1 to 4 meets both. With 0, a gMSA service cannot start until a domain controller answers.
  gmsactl does not change this policy setting: apply and verify report each converted host where it is 0.
  The cache holds one entry per account that signed in, so a recorder where many different people sign in
  interactively can push the service's entry out of a small cache.
- **The services must start right after boot, not delayed.** gmsactl's start settings (plan step
  `startup:<host>`) set an Automatic (Delayed Start) Milestone service back to Automatic.
- **A failed start must be retried.** The XProtect installer's recovery actions restart a service twice and
  then stop. gmsactl's start settings restart it after 1, 2 and 5 minutes, then every 5 minutes (a failed
  logon counts as a failure), so the first retry still falls in the window after boot, and a service that
  missed the window starts by itself once a domain controller answers again.

The values each service had are kept in the work folder (`<host>.startup-before.json`); a rollback of the
host puts them back. UNVERIFIED: a boot with no domain controller after the gMSA's password changed and
before the service signed in again with the new one; other Windows versions.

## Rolling back a failed conversion (`rollback`, menu 14)

When a conversion fails and leaves a host's services stopped on its gMSA, an interactive apply lists
the host at the end. It then offers to put the host back on its old account(s): type ROLLBACK for each
host, or press Enter to leave it as it is, for the next run or for troubleshooting by hand. The same is
available at any time:

```powershell
.\gmsactl.ps1 rollback -ManagementServer ms01.example.local                    # hosts a failed conversion left stopped
.\gmsactl.ps1 rollback -ManagementServer ms01.example.local -Hosts rec03
.\gmsactl.ps1 rollback -ManagementServer ms01.example.local -Hosts rec03 -RollbackToNetworkService
```

With no `-Hosts` and no host left stopped by a failed conversion, an interactive run asks for the host
names. `-RollbackToNetworkService` puts the services on NETWORK SERVICE (Milestone's default account)
instead of the old accounts, so no old password is needed; the next plan converts the host again.

**Steps, per host:**

1. **Back to the old accounts:** the services on the gMSA move back to the accounts they ran as before
   (`AccountBefore` in `gmsactl-status.csv`). Each old account's password is asked for and checked
   against the domain once.
2. **Secrets:** the components' failed secrets are set aside (`idp.sec.gmsa-failed-<time>`).
3. **Register:** `ServerConfigurator /register` runs as the server admin, in the conversion's
   scheduled task.
4. **Start:** the automatic services start. Each one's state, its new secret and the recorder's last
   log line are reported.

**Why the old secret is not restored:** the conversion's registration replaced it, so a Recording
Server given its old secret back reports its registration broken.

**What stays:** the gMSA, its group and the file-server rights. The next apply converts the host again.

**To keep the host on its gMSA instead:** run `register` (menu 15). The end of a failed apply names it
too.

## Retiring the old service accounts (`retire`, menu 13)

Run `retire` once every host that used an old account has been converted. It answers three
questions for each old domain account, and disables it only after a typed confirmation.

An interactive run first asks the mode: `a` (default) = audit only, read-only, writes the report and
changes nothing in AD; `d` = audit, then list the accounts that qualify and ask once before disabling.
With several Management Servers' inventories in the work folder, it asks which to include (`a` = all,
or numbers; `-AllManagementServers` unattended).

```powershell
.\gmsactl.ps1 retire -ManagementServer ms01.example.local                 # asks the mode and the quiet days; report
.\gmsactl.ps1 retire -ManagementServer ms01.example.local -MinQuietDays 14
.\gmsactl.ps1 retire -ManagementServer ms01.example.local -DisableUnused  # unattended: disable all that qualify
```

1. **Is it still configured anywhere?**
   - **What is read:** every Milestone server's services, IIS app pools and scheduled tasks, read now.
     A server that does not answer counts with what it ran as when last read.
   - **Any of these blocks retirement.** NOT IN SCOPE services count too; for example, a Management
     Server that still runs as the account.
   - **Leftover grants do not block:** URL reservations, user rights, local groups. They are listed
     for clean-up.
2. **Has it logged on since gmsactl last changed a host that used it?**
   - **The start time:** the journal gives the time of gmsactl's last change to such a host.
   - **What is read:** `lastLogon` and `badPasswordTime` on **every domain controller, read-only DCs
     included**. Each DC keeps these values for itself; they are not replicated.
   - **`lastLogonTimestamp` as a backstop:** it is replicated, but can lag by up to 14 days. Its
     absence proves nothing; a value after the change means a logon at some DC, including one that
     was not read, so the account is IN USE.
   - **DCs that cannot be read do not block disabling** while most DCs answer: an account that no DC
     that answered has seen since the change, and whose `lastLogonTimestamp` shows none either, is
     still offered. The DCs that did not answer are named in the report and in the disable note.
   - **More DCs not answering than answering** points at the console's network path, or at the time
     of the run, more than at the DCs. Retire says so once and offers no account from that run
     (NOT PROVEN). Equal numbers still count as a majority answering.
   - **Speed:** every DC's ADWS port is probed at once, the DCs that answer are queried at once (one
     query per DC for all the accounts), and the replicated values come from one query.
3. **If it has logged on: where from?**
   - **What is read:** the Security log of those DCs, for events 4624/4625 (logon),
     4768/4771 (Kerberos) and 4776 (NTLM) about that account since that time.
   - **How:** over WinRM to the DC, otherwise the remote event log (RPC). Reading it needs Event Log
     Readers or Domain Admins on the DC. Each DC's log is read once for every account used since its
     change, all DCs at once, and the events are counted on the DC (one line per account, source and
     event id comes back).
   - **What is reported:** sources by address or workstation, with counts and the last time.
   - **If the logs cannot be read, or the DCs do not audit those events,** the report still says the
     account was used, and on which DC.

**Verdicts in `gmsactl-logs\gmsactl-accounts.csv`** (one row per Management Server and account,
merged across runs):

| Verdict | Meaning |
|---|---|
| STILL CONFIGURED | still runs somewhere: listed |
| IN USE | logged on after gmsactl's last change: on which DC, and from where |
| NOT PROVEN | not used on the DCs read, but more DCs did not answer than answered |
| QUIET (WAIT) | no logon yet, for fewer than the quiet days (asked; default 7), so weekly jobs get a chance to show |
| READY TO DISABLE | no logon for at least the quiet days; listed with the others and asked once (see below) |
| DISABLED BY GMSACTL / DISABLED | disabled now, or already disabled |

**Quiet days:** an interactive retire asks how many days without activity make an account ready to
disable, unless `-MinQuietDays` is given. The answer is kept in the work folder's settings and is the
default next time (7 the first time).

**Disabling:**

- **One question for all of them:** the accounts that are READY TO DISABLE are listed together,
  numbered. Type `DISABLE` to disable all of them; type numbers (`1,3` or `2-4`) to disable only
  those, confirmed once with `DISABLE`; press Enter to disable none. `-DisableUnused` disables all of
  them without asking.
- **Recorded:** each disable goes in the journal, and a dated note is put before the account's
  existing description.
- **Undone with:** `Enable-ADAccount <name>`.
- **Rights needed:** disabling and writing the description need the AD account's rights on that
  user.

## Account usage audit

For every user or managed account that runs a Milestone service or IIS pool, the audit lists each use
on every discovered host:
- services of any kind
- scheduled tasks
- local group memberships
- user rights
- http.sys URL reservations
- IIS app pools
- share and NTFS entries on the archive paths
- VMS role membership
- AD facts: enabled, password age and never-expires, last logon, SPNs, groups, adminCount

Each use is marked `moves to <gMSA>`, `kept; gMSA added alongside`, or `stays -- review`. An account
can be retired only when no `stays` rows remain. The audit covers only the discovered Milestone hosts
and their file servers: other systems that use the same account are not seen.

## Download, execution policy and prerequisites

Releases are on this repository's GitHub Releases page, tagged `gmsactl-v<version>`. Each release has
`gmsactl-<version>.zip` and `gmsactl-<version>.zip.sha256` (one line: `<sha256>  gmsactl-<version>.zip`).
The zip holds one folder, `gmsactl-<version>\`, with: `gmsactl.ps1` (single file, every library and the
conversion worker inlined), `gmsactl-local.ps1` (single file), `README.md`, `CHANGE-MANAGEMENT.md`,
`KERBEROS-SPN.md`, `MOBILE-SERVER-ACCOUNT.md`, `RELEASE-NOTES.md`, `requirements.psd1`,
`Install-GmsactlPrerequisites.ps1`, `docs\` (including `GETTING-STARTED.md`), `LICENSE` and
`SECURITY.md` when the repository has them, `samples\` (the simulated installation for `-Mock` and the
notification sample) and `tools\` (`Test-GmsaRetrieval.ps1`, `Test-WinRmFleet.ps1`,
`Test-KerberosToMilestone.ps1`). The other scripts in this repository's `tools\` folder are not in
the zip.

```powershell
# 1. check the download, then unblock the zip BEFORE extracting it (extracted files inherit the
#    'downloaded from the internet' mark otherwise)
$v = '0.2.2'                                              # the release being installed
(Get-FileHash ".\gmsactl-$v.zip" -Algorithm SHA256).Hash.ToLower()
Get-Content ".\gmsactl-$v.zip.sha256"                      # the first word must be the same hash
Unblock-File ".\gmsactl-$v.zip"
Expand-Archive ".\gmsactl-$v.zip" -DestinationPath C:\Tools
cd "C:\Tools\gmsactl-$v"

# 2. execution policy: the scripts are not code-signed. Under RemoteSigned (Windows Server default) the
#    unblocked scripts run as they are. Under Restricted or AllSigned, allow scripts for THIS window only
#    (no machine change; ends when the window closes):
Get-ExecutionPolicy -List
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
#    or, per command:  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\gmsactl.ps1
#    A MachinePolicy/UserPolicy value is set by Group Policy and overrides both: ask the domain
#    administrators for an exception, or sign the scripts with the organization's code-signing
#    certificate (Set-AuthenticodeSignature) and run under AllSigned. Do not lower the LocalMachine
#    policy (Set-ExecutionPolicy -Scope LocalMachine), least of all on a hardened (STIG) host.

# 3. prerequisites (pinned in requirements.psd1)
.\Install-GmsactlPrerequisites.ps1 -CheckOnly
.\Install-GmsactlPrerequisites.ps1                       # elevated: installs what is missing
#    isolated network: on a connected machine
.\Install-GmsactlPrerequisites.ps1 -Download D:\gmsactl-prereqs
#    copy the folder across, then on the admin workstation
.\Install-GmsactlPrerequisites.ps1 -FromPath E:\gmsactl-prereqs   # verifies SHA256SUMS.txt first
```

## Requirements (admin workstation)

- Windows PowerShell 5.1 or PowerShell 7
- MilestonePSTools 25.2.61 (pinned in `requirements.psd1`; installed by `Install-GmsactlPrerequisites.ps1`)
- RSAT ActiveDirectory module (for the AD phase, the audit's AD facts, and the domain connection;
  required on a console outside the domain)
- HTTPS (TCP 443) or HTTP (TCP 80) to the Management Server, whichever its address uses
- ADWS (TCP 9389) and LDAP (TCP 389) to a domain controller; DNS (53) to locate one; Kerberos (88)
- WinRM (TCP 5985) to every Milestone host and Windows file server; for `kerberos` and `retire`, also
  to the domain controllers whose logs are read (`retire` falls back to the remote event log over RPC)
- SMB (445) to the file servers
- Optional, for `winrm` only: DCOM/RPC (135 + dynamic) and SMB (445) to the hosts being diagnosed;
  GroupPolicy module (RSAT) for the GPO comparison
- The tool never stores a credential

`docs/GETTING-STARTED.md` lists the accounts and rights as well.

## Building a release (maintainers)

Build the release with `.\New-GmsactlBundle.ps1`. It writes `dist\gmsactl-<version>\` with ONE
`gmsactl.ps1` (every `lib\*.ps1` and the conversion worker `worker\apply-gmsa-deltas.ps1` inlined, pure
ASCII, checked to parse), the same for `gmsactl-local.ps1`, the documents (with `docs\`), `samples\` and three
`tools\` scripts, plus `dist\gmsactl-<version>.zip` and its `.sha256`. The build refuses to run when
`$GmsactlVersion` in `gmsactl.ps1`, `GmsactlVersion` in `requirements.psd1` and the version in
`gmsactl-local.ps1` differ. Publish the zip and its `.sha256` on the GitHub Releases page under the tag
`gmsactl-v<version>`.

## Verification status

- **Automated tests:** the planner rules, matching permissions, ordering, pool capacity, resume, dry run
  and journal are covered by `tests/Gmsactl.Tests.ps1` (Pester 5, against the simulated installation).
- **Tested on a test installation (Milestone XProtect 2024 R2):** the per-host conversion worker and
  failover via the Recording Server service. Other features say "tested" or "UNVERIFIED" where they are
  described.
- **UNVERIFIED on a real installation:**
  - MilestonePSTools discovery of Mobile Servers and other registered servers (falls back to service
    scans and `-ExtraHosts`)
  - live reads and writes of share and NTFS rights
  - converting failovers **before** their primaries
  - wave sizes above one against a real pool
  - the IIS identity and audit scans on a real host
  - the domain connection from a console outside the domain (DNS SRV lookup, port probe, bind), the
    share connection with the file-server account, and WinRM with NTLM through TrustedHosts
  - the back-out steps in the change report

Rehearse on a test installation before the first production run.

## License

MIT. See [LICENSE](LICENSE). gmsactl is not a Milestone Systems product and is not supported by
Milestone Systems. MilestonePSTools is distributed by Milestone Systems under its own terms.
