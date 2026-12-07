# Getting started with gmsactl

This walkthrough takes an administrator who has never used gmsactl from the download to a verified
conversion, and then through the maintenance commands. Follow the steps in order. Every step gives its
purpose, the exact command or menu number, what success looks like, and what to do when it fails.

The examples use neutral names: domain `example.local` (NetBIOS `EXAMPLE`), Management Server
`MS01.example.local`, recorders `REC01`, `REC02`, failover recorder `REC01F`, file server `FS01`,
domain controller `DC01`, old service account `EXAMPLE\svc-milestone`, operator group
`EXAMPLE\VMS-Operators`. Replace them with the real names.

The [README](../README.md) is the reference for every command and option. [CHANGE-MANAGEMENT.md](../CHANGE-MANAGEMENT.md)
explains the change report.

## Contents

1. [What gmsactl does, in one paragraph](#1-what-gmsactl-does-in-one-paragraph)
2. [What is needed](#2-what-is-needed)
3. [Download and verify the zip](#3-download-and-verify-the-zip)
4. [Unblock the zip and allow the scripts to run](#4-unblock-the-zip-and-allow-the-scripts-to-run)
5. [Install the prerequisites](#5-install-the-prerequisites)
6. [Rehearse against the simulated installation (`-Mock`)](#6-rehearse-against-the-simulated-installation--mock)
7. [First live run: the accounts it asks for](#7-first-live-run-the-accounts-it-asks-for)
8. [Assess: discover, audit, plan (changes nothing)](#8-assess-discover-audit-plan-changes-nothing)
9. [The permissions step](#9-the-permissions-step)
10. [Read the plan](#10-read-the-plan)
11. [Dry run](#11-dry-run)
12. [The change-management report](#12-the-change-management-report)
13. [Optional: prepare ahead of the window, and email notifications](#13-optional-prepare-ahead-of-the-window-and-email-notifications)
14. [Apply](#14-apply)
15. [Verify](#15-verify)
16. [Maintenance](#16-maintenance)
17. [Where the files are, and exit codes](#17-where-the-files-are-and-exit-codes)

## 1. What gmsactl does, in one paragraph

Milestone XProtect Recording Servers and Failover Recorders often run under a domain user account whose
password must be managed by hand. gmsactl moves each of those servers onto its **own group Managed
Service Account (gMSA)**, an Active Directory account whose password Windows creates and rotates and
that only that server can use. It reads the installation through the Management Server, plans the work,
writes a change report, and then converts the failover recorders first and the primary recorders in
waves, so a failover records while each primary converts. Reading commands change nothing; every
changing phase asks for a typed confirmation. The old accounts are left in place until the `retire`
command shows they are no longer used.

## 2. What is needed

**Purpose:** gather the accounts, rights, software and network access before the first run. Missing
items are the most common cause of a failed first run.

### 2.1 The Milestone installation

- Milestone XProtect with a Management Server and Recording Servers in an Active Directory domain.
  Tested with XProtect 2024 R2; other versions are **UNVERIFIED**.
- **Failover recorders are strongly recommended.** A recorder that no failover covers stops recording
  for a few minutes while it converts; gmsactl blocks such recorders unless they are chosen explicitly.
- A recorder on the same computer as the Management Server is never converted.

### 2.2 Active Directory

- A **KDS root key** must exist in the forest (Windows needs it to generate gMSA passwords). Check as a
  Domain Admin with `Get-KdsRootKey`. If there is none, a Domain Admin creates one with
  `Add-KdsRootKey -EffectiveImmediately`; allow up to 10 hours for it to replicate before creating
  gMSAs. gmsactl does not create it, and stops with a clear message when none is found.
- An **OU** for the new groups and gMSAs (gmsactl asks for it; a dedicated OU is recommended).
- An **operator group** (for example `EXAMPLE\VMS-Operators`) whose members run gmsactl. Step 9 checks
  its rights and can grant the missing ones once, with a Domain Admin's help.

### 2.3 Accounts

gmsactl asks for each account separately; any of them may be the same account. Passwords are typed into
the console, held in memory for the run, and never written to disk, logs, the journal or the support
bundle.

| Account | Option | Used for | Needs |
|---|---|---|---|
| Milestone account | `-Credential` | logging in to the Management Server (MilestonePSTools): servers, storage, failover groups, Milestone roles | Milestone VMS administrator. A Windows account |
| AD account | `-AdCredential` | reading the service accounts; creating the per-server groups and gMSAs; moving SPNs | create groups and gMSAs in the OU, write group members, write `servicePrincipalName` on the gMSAs and old service accounts (step 9 checks these). On a domain-joined console, Enter keeps the logged-on user |
| Server admin account | `-HostCredential` | WinRM to every Milestone server; runs the conversion on each server | local Administrator on every Milestone server, with "Log on as a batch job" (local Administrators have it by default). Default: the AD account. **apply needs a typed password here**, not the logged-on user |
| File-server account | `-FileServerCredential` | reading and granting share and NTFS rights on the file servers holding UNC storage and archive paths | Administrator on those file servers. Default: the server admin account |
| SPN account (optional) | `-SpnCredential` | the Kerberos SPN phase only | Write `servicePrincipalName`. Default: the AD account |
| Domain Admin (once) | typed in step 9 | granting the operator group's missing AD rights | Domain Admin (or the owner of a group, for that group); used for that change only |

For `kerberos` and `retire`, the AD account also needs **Event Log Readers** (or Domain Admins) on the
domain controllers to read their Security logs; without it those parts of the report are incomplete,
not wrong.

### 2.4 Software on the admin workstation (the "console")

From `requirements.psd1`:

| Item | Version | Notes |
|---|---|---|
| PowerShell | Windows PowerShell 5.1 or PowerShell 7.x | |
| MilestonePSTools | 25.2.61 (pinned) | from the PowerShell Gallery, or an offline folder (step 5) |
| ActiveDirectory module (RSAT) | inbox feature | client: capability `Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0`; server: feature `RSAT-AD-PowerShell`. Required on a console outside the domain |
| SmbShare, CimCmdlets | inbox | checked, never installed (Windows 10/11, Windows Server 2016 and later) |
| GroupPolicy module (RSAT) | optional | only for the GPO comparison in `winrm` |

A domain-joined console is simplest. A console outside the domain works, but WinRM then needs the
servers in its TrustedHosts list or WinRM over HTTPS (**UNVERIFIED** on a real installation).

### 2.5 Network access from the console

| To | Port | Why |
|---|---|---|
| Management Server | TCP 443 (HTTPS) or 80 (HTTP), whichever its address uses | MilestonePSTools login and API |
| Every Milestone server and Windows file server | TCP 5985 (WinRM over HTTP) | reading services, running the conversion |
| File servers with UNC storage or archive paths | TCP 445 (SMB) | reading and granting share and NTFS rights |
| A domain controller | TCP 9389 (ADWS), TCP 389 (LDAP), 53 (DNS), 88 (Kerberos) | AD reads and writes; locating domain controllers |
| Domain controllers (for `kerberos`, `retire`) | TCP 5985; for `retire` also RPC (135 + dynamic) as a fallback | reading their Security logs |
| Hosts being diagnosed (only for `winrm`) | TCP 135 + dynamic RPC, TCP 445 | DCOM/CIM and `admin$` checks |

WinRM over HTTPS (TCP 5986) is only probed by the `winrm` diagnosis; its use for the conversion is
**UNVERIFIED**.

**If something is missing:** collect it before going on. The firewall rows above can be handed to the
network team as they are.

## 3. Download and verify the zip

**Purpose:** get the release and prove it is the file that was published.

1. Open this repository's **Releases** page on GitHub and download, for the latest release
   `gmsactl-v<version>`, both `gmsactl-<version>.zip` and `gmsactl-<version>.zip.sha256`, into the
   same folder.
2. In PowerShell, in that folder:

```powershell
$v = '0.2.0'                                               # the version being installed
(Get-FileHash ".\gmsactl-$v.zip" -Algorithm SHA256).Hash.ToLower()
Get-Content ".\gmsactl-$v.zip.sha256"
```

**Success:** the hash printed by `Get-FileHash` is identical to the first word of the `.sha256` file
(the file reads `<sha256>  gmsactl-<version>.zip`).

**If it fails:** the download is incomplete or altered. Delete both files and download them again. Do
not run a zip whose hash does not match.

## 4. Unblock the zip and allow the scripts to run

**Purpose:** the scripts are not code-signed. Windows marks downloaded files, and some execution
policies refuse unsigned scripts. Use the narrowest exception that works; never lower the machine-wide
policy.

```powershell
Unblock-File ".\gmsactl-$v.zip"                 # BEFORE extracting: extracted files inherit the mark otherwise
Expand-Archive ".\gmsactl-$v.zip" -DestinationPath C:\Tools
cd "C:\Tools\gmsactl-$v"
Get-ExecutionPolicy -List
```

- **RemoteSigned** (the Windows Server default) as the effective policy: the unblocked scripts run as
  they are. Nothing else to do.
- **Restricted** or **AllSigned**: allow scripts for this PowerShell window only. Nothing changes on the
  machine, and the exception ends when the window closes:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
# or, for one command:
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\gmsactl.ps1
```

- **MachinePolicy** or **UserPolicy** set (Group Policy): it overrides both options above. Ask the
  domain administrators for an exception for this workstation or folder, or sign the scripts with the
  organization's code-signing certificate (`Set-AuthenticodeSignature`) and run under AllSigned.

Do **not** run `Set-ExecutionPolicy -Scope LocalMachine` to lower the machine policy, least of all on
a hardened (STIG) host.

**Success:** `.\Install-GmsactlPrerequisites.ps1 -CheckOnly` (next step) starts and prints its checks.

**If it fails:** "is not digitally signed" or "running scripts is disabled" means the zip was extracted
before it was unblocked (run `Get-ChildItem -Recurse | Unblock-File` in the extracted folder), or a
Group Policy setting applies (see above).

## 5. Install the prerequisites

**Purpose:** install the pinned MilestonePSTools version and the ActiveDirectory module.

```powershell
.\Install-GmsactlPrerequisites.ps1 -CheckOnly     # report only, changes nothing
.\Install-GmsactlPrerequisites.ps1                # in an ELEVATED window: installs what is missing (asks before each)
```

Without internet access on the console:

```powershell
# on a connected machine
.\Install-GmsactlPrerequisites.ps1 -Download D:\gmsactl-prereqs
# copy the folder across, then on the console (elevated)
.\Install-GmsactlPrerequisites.ps1 -FromPath E:\gmsactl-prereqs   # verifies SHA256SUMS.txt first
```

Other options: `-Scope CurrentUser` (modules for this user only, no elevation for them),
`-FeatureSource <path>` (Features on Demand or WinSxS source for the RSAT capability), `-Yes` (no
questions).

**Success:** `-CheckOnly` reports every item as `[ ok ]`.

**If it fails:** run the install from an elevated window. When RSAT cannot be added, Windows Update or
WSUS may be blocked: give `-FeatureSource` with the Features on Demand media, or ask the desktop team
to add the capability.

## 6. Rehearse against the simulated installation (`-Mock`)

**Purpose:** try every menu entry, including apply, without touching anything real. `-Mock` loads a
simulated installation from `samples\mock-fleet.json`: no network, no AD, no Milestone login, no
account prompts. It has a Management Server with its own recorder, a dedicated recorder/failover pair,
a two-member failover group covering three primaries, a recorder on NETWORK SERVICE, a recorder without
a failover, a Mobile Server and one archive file server, in the domain `example.local`.

Use a separate work folder, so the rehearsal's files stay apart from real runs:

```powershell
New-Item -ItemType Directory C:\Temp\gmsactl-rehearsal -Force | Out-Null
.\gmsactl.ps1 -Mock .\samples\mock-fleet.json -WorkDir C:\Temp\gmsactl-rehearsal
```

**Success:** a yellow line `MOCK fleet .\samples\mock-fleet.json -- nothing real is contacted or
changed` appears with the first command, and the menu shows `Management Server: MS10`.

Suggested order, in one menu session: `8` (assess) and answer the plan's questions, `11`
(permissions), `4` (dry run), `5` (apply; type YES at each phase), `6` (verify), `7` (journal), then
`15`, `16`, `13` and `9`. The simulated servers live in memory: quitting the menu resets them, while
the journal in the work folder remains. To start the rehearsal over, delete
`C:\Temp\gmsactl-rehearsal\gmsactl-logs`.

Notes: `winrm` (menu 10) does not run with `-Mock`. Notification emails are written to
`gmsactl-logs\notify-outbox` and never sent.

**If it fails:** an error at start usually means the execution policy (step 4) or a wrong path to the
JSON file; run from the extracted folder.

## 7. First live run: the accounts it asks for

**Purpose:** connect to the real installation and check that each account works. Start the menu from a
work folder that will hold the run's files (for example `C:\gmsactl-work`), or pass `-WorkDir`:

```powershell
.\gmsactl.ps1 -WorkDir C:\gmsactl-work
```

then choose `1` (discover). The prompts come in this order:

1. **Management Server**: `Management Server (host name; the full DNS name is safest)`. Type
   `MS01.example.local`. The name is remembered in the work folder and offered next time.
2. **Domain and AD account.** On a domain-joined console: Enter keeps the logged-on user, or type
   `EXAMPLE\user` and its password. On a console outside the domain: gmsactl first asks for a domain
   controller (name or IP) or the domain's DNS name, locates the domain controllers through DNS and
   checks ADWS (9389) and LDAP (389). A rejected password is asked again, up to three times.
3. **Milestone account**: the Management Server login. A bare user name is completed with the domain.
4. **Server admin account**: `a` the AD account (Enter), `m` the Milestone account, or `o` another.
5. **File-server account**: `s` the server admin account (Enter), `a` the AD account, `m` the Milestone
   account, or `o` another.

`register`, `kerberos` and `ntlm` do not ask for the file-server account, and `winrm`, `retire`,
`register`, `kerberos` and `ntlm` do not ask for the Milestone account. Accounts given once stay for
the rest of the menu session.

**Success:** gmsactl prints which account is used for each job, for example
`Management Server login (VMS): EXAMPLE\vms-admin`, `Active Directory: EXAMPLE\vms-admin through DC01.example.local`,
and discover then lists the servers it found.

**If it fails:**

- *"the ActiveDirectory module (RSAT) is not installed"*: step 5.
- Domain controller not reachable: open TCP 9389 and 389 from the console, or give `-AdServer DC01.example.local`.
- Milestone login refused: the Milestone account must be a VMS administrator; check the Management
  Server name and that TCP 443 or 80 reaches it.
- When the window that asks for a password does not appear: gmsactl asks in the console itself; look
  for the prompt there.

## 8. Assess: discover, audit, plan (changes nothing)

**Purpose:** find everything, show where each service account is used, and decide what to convert.
None of the three changes anything on servers or in AD.

**Menu `8`** (assess = `1` discover + `2` audit + `3` plan), or:

```powershell
.\gmsactl.ps1 assess -ManagementServer MS01.example.local
```

- **discover** reads the Management Server, every server's Milestone services and accounts over WinRM,
  the share and NTFS rights of every UNC storage and archive path, and other names of the servers
  (CNAMEs and A records). When a failover group comes back from the Management Server with no members,
  it asks for that group's failover recorders (host names, comma-separated).
- **audit** lists every place each service account is used: services, scheduled tasks, local groups,
  user rights, URL reservations, IIS pools, file shares, NTFS, Milestone roles, AD facts, and every
  VideoOS Kerberos SPN.
- **plan** decides per server and orders the work. An interactive plan asks (and remembers the
  answers in `<ms>.settings.json`):
  - **gMSA name prefix** (asked once; Enter = `sa`): each gMSA is named `<prefix><host name>$`, with the
    host name's `-`, `_` and `.` dropped (for example `REC-01` -> `sarec01$`), 15 characters at most.
    Choose the prefix the organization's account-naming standard calls for (1-6 letters and digits,
    starting with a letter). Unattended: `-GmsaPrefix <prefix>`.
  - **File-server access**: `d` (default) = rights of its own on each share and folder, matching the
    old account; `g` = add each gMSA to the AD group(s) through which the old account has its access.
  - **Services to move to NETWORK SERVICE**: a Mobile Server or Data Collector on a user account, on a
    server that is not converted (`a` = all, `n` = none, or numbers).
  - **Recorders that no failover covers**: listed for inclusion; recording stops on each while it
    converts.
  - **Recorders on a built-in account** (NETWORK SERVICE / LocalSystem): listed for inclusion.
  - When several recorders without a failover are included: `1` one at a time, or `t` together.
  - When Group Policy grants "Log on as a service" through domain groups and an old account is not
    known: which group the gMSAs join.

**Success:** discover ends `done` with every server read; plan prints the decisions and writes the
change report.

**If it fails:**

- **Servers not read** (discover ends with "N host(s) not read", exit code 2): run **menu `10`**
  (`winrm`). It finds the cause per host (DNS, port, listener, sign-in, local administrator rights,
  account restrictions, Group Policy) and the fix, in `gmsactl-logs\<ms>.winrm-diagnosis.md`. For many
  hosts at once: `.\tools\Test-WinRmFleet.ps1`.
- **A file server could not be read**: its recorders are blocked. **Menu `17`** (`storage`) shows where
  it is used and offers to remove an archive storage on a server that is gone (typed REMOVE) or to
  accept the risk (typed ACCEPT).
- Console outside the domain: discover prints the `Set-Item WSMan:\localhost\Client\TrustedHosts ...`
  command for the hosts it could not reach; check it against local policy before running it.

## 9. The permissions step

**Purpose:** make sure the operator group has exactly the AD rights the plan needs, so that later runs
need no Domain Admin.

**Menu `11`**, or `.\gmsactl.ps1 permissions -ManagementServer MS01.example.local`. It needs discover's
inventory (step 8); it makes a plan first when there is none. An interactive apply runs the same step
first.

1. **Operator group**: pick from the numbered list of the AD account's groups, or type a name.
2. **OU** for the new groups and gMSAs: pick from the OUs that already hold this installation's gMSAs
   and service accounts, or type a distinguished name (`OU=Milestone gMSAs,DC=example,DC=local`).
3. gmsactl finds in AD where each right is needed (the servers, the accounts their services run as, the
   gMSAs) and shows each right as present or missing.
4. **Missing rights**: `Set them now? Type YES to set them, or NO to leave them unchanged`. YES asks for
   a Domain Admin account, used for this change only.
5. **Groups the gMSAs will join** outside the OU (file-access groups, the "Log on as a service" group):
   for each group the AD account cannot change, it offers to grant Write Members to the operator group
   or a named user or group (typed YES, then an account allowed to change that group).

**Success:** every right shows as present.

**If it fails:** without a Domain Admin, hand the list of missing rights to the AD team. The same grant
can be scripted with `tools\Grant-GmsactlDelegation.ps1` from this repository (not in the release zip).
apply can still start with rights missing, after a typed YES, and stops at the first step that needs
one.

## 10. Read the plan

**Purpose:** check what will happen before anything does. Run plan (`3`) again after any change to
the answers or to the installation.

Look at:

- **Each server's decision**: Convert, Done (already on its gMSA), Blocked (with the reason: no
  failover, offline, file server not read), Report (built-in account), or not in scope (the Management
  Server host).
- **The order**: phase 1 AD groups and gMSAs; 2 file-server access; 3 failover gMSAs into the Milestone
  role "Failover Server service"; 4 failover recorders; 5 primary recorders in waves; 6 services moved to
  NETWORK SERVICE (when chosen); 7 Kerberos SPNs to the gMSAs; 8 verify.
- **Wave sizes**: for a failover group, no larger than the members ready, minus a reserve (default 1
  when the group has 2 or more members; `-PoolReserve`), capped by `-MaxWave`.
- **Warnings**: paths whose rights come only through a group, DENY entries, Group Policy that names
  the old account directly, recorders without a standby.

The plan is in `gmsactl-logs\<ms>.plan.json`; the readable form is the change report (step 12).

**If the plan is not what is wanted:** change the answers (plan asks again), use the options in the
README (`-MaxWave`, `-PoolReserve`, `-AllowRecordingGap`, `-IncludeBuiltIn`), and plan again.

## 11. Dry run

**Purpose:** see every step apply would take, with the same checks, and change nothing.

**Menu `4`**, or:

```powershell
.\gmsactl.ps1 apply -ManagementServer MS01.example.local -DryRun
```

**Success:** every phase and step is listed with its target, in order, ending without errors. Nothing is
written to servers or AD.

**If it fails:** a step the dry run cannot plan points at missing data (run assess again) or a blocked
server (step 8).

## 12. The change-management report

**Purpose:** give the change board a document that says what changes, in what order, what users
notice, and how to back out.

plan (and so assess) writes, in `gmsactl-logs\`:

- `<ms>.change-report.md`: the latest report;
- `<ms>.<yyyyMMdd-HHmmss>.change-report.md`: a timestamped copy that apply never rewrites. **Attach
  this copy to the change request.**

The report starts in plain English, then lists every server and its decision, the recording impact per
recorder, how the audit relates to the changes, and one table per step: operation, scope, impact,
recording, back-out, verification, prerequisites and status. [CHANGE-MANAGEMENT.md](../CHANGE-MANAGEMENT.md)
explains each section and has a checklist for the change request. The back-out steps in the report are
**UNVERIFIED** on a real installation; rehearse them on a test installation.

The report names servers, accounts and paths: share it only inside the organization.

## 13. Optional: prepare ahead of the window, and email notifications

### prepare (menu `12`)

**Purpose:** do phases 1-3 before the change window. They restart no Milestone service: AD groups and
gMSAs, file-server access (the NTFS update on every archive file can take hours), failover gMSAs added
to the Milestone role. It then checks that each recorder's domain controller knows its gMSA.

```powershell
.\gmsactl.ps1 prepare -ManagementServer MS01.example.local
```

**Success:** every step `[ ok ]`; apply later skips them. **If it fails:** the reason is printed and in
`gmsactl-status.csv`; fix it and run prepare again (finished steps are skipped).

### Email notifications

**Purpose:** progress emails during apply (each wave's start and end, failures, a final summary)
through an internal SMTP relay (no authentication, no TLS).

```powershell
.\gmsactl.ps1 notify     # writes a disabled sample gmsactl-notify.psd1 in the work folder
# edit SmtpServer, From, To, then Enabled = $true
.\gmsactl.ps1 notify     # sends a test email
```

apply then reads the file by itself. Emails carry server and failover group names, never passwords.

## 14. Apply

**Purpose:** carry out the plan. This changes AD, file servers and the Milestone servers. Run it in the
approved change window, after a reviewed dry run.

**Menu `5`**, or:

```powershell
.\gmsactl.ps1 apply -ManagementServer MS01.example.local
```

What happens, in order:

1. **Accounts** are asked for as in step 7. The server admin account needs a typed password (the
   conversion runs as a scheduled task that logs on with it); a logged-on user is asked for its
   password here.
2. **The permissions step** (step 9). With rights still missing: `Start apply anyway? Type YES`.
3. **A short check on every server** that the conversion task can start there. A refusal stops apply
   before any change.
4. **How to run**:
   - `1` (default) **step through**: a typed confirmation per phase; a failed conversion is offered for
     rollback at the end.
   - `2` **fire and forget**, then typed `GO`: no more questions. It then asks what a failed server is
     rolled back onto: `n` (Enter) NETWORK SERVICE, or `p` the old accounts (one password each, checked
     once, never stored). Every phase runs, a failed server never stops the others, a failed conversion
     that leaves a server stopped is rolled back at once, and verify plus a registration check end the
     run with one summary.
5. **Waves of different failover groups** (when the plan has several): `y` = at the same time, `n`
   (default) = one after another.
6. **Each phase**: `Phase N, <name>: <n> step(s).  Type YES to continue`. Any letter case is accepted;
   Enter declines and stops apply there. `-Yes` accepts every phase unattended.
7. **Waves (phase 5)**: for each wave the primaries' Recording Server services stop, their failovers
   take over, the primaries convert (rebooting first when needed), start again, wait `-SettleSec`
   (60 s) for buffered recordings to merge, and run a short failover/failback test.

While apply runs, create a file named `PAUSE` or `STOP` in `gmsactl-logs\` to pause or stop between
steps (`PAUSE-MS01` / `STOP-MS01` for one Management Server's window only).

**Success:** the run ends with the step counts and no failed steps; verify (step 15) passes.

**If it fails:**

- A failed step stops only what depends on it; the other servers go ahead (`-StopOnError` stops at the
  first failure instead). The reason is in `gmsactl-status.csv` (`Detail`) and the log.
- A server left with services stopped on its gMSA: in step-through mode apply lists it and offers
  rollback (type `ROLLBACK` per server; Enter leaves it). Or repair it on its gMSA with `register`
  (menu `15`).
- **Running apply again resumes:** finished steps are skipped. If the window was closed or the console
  restarted mid-run, the menu offers to resume at its next launch.
- A sanitized support bundle is written after any failed run (step 16.7).

## 15. Verify

**Purpose:** confirm the result from the servers themselves.

**Menu `6`**, or `.\gmsactl.ps1 verify -ManagementServer MS01.example.local`.

It checks that every converted server runs every Milestone service as its gMSA, that its VideoOS SPNs
are on the gMSA and on no other account, and that every file-server path gives the gMSA the old
account's access. It writes two status reports in `gmsactl-logs\` (open them in Excel):

- `gmsactl-status.csv`: one row per Milestone service per server;
- `gmsactl-fileservers.csv`: one row per storage path per recorder.

`Result` is `PASS`, `FAIL` (with `Detail`), `PENDING` (not changed yet), `UNREACHABLE` (last values
kept) or `NOT IN SCOPE`. `FAIL-NoWorse` marks a service that was not running before gmsactl either.

**Success:** every row in scope is `PASS`; exit code 0.

**If it fails:** read `Detail`, then use the maintenance commands below (`register` for registration
problems, `kerberos` for gMSA use and SPNs).

## 16. Maintenance

These commands need only discover's inventory, not a plan, and change nothing without a typed answer.
Each writes a CSV report in `gmsactl-logs\`. `-CheckOnly` makes `register`, `kerberos` and `ntlm`
report only; `-Hosts REC01,REC02` limits them to some servers.

### 16.1 register (menu `15`): Milestone registrations

**Purpose:** a running service is not proof that a server is registered with the Management Server.
register judges each Recording Server, Failover Server and Data Collector from its client secret and its
own log, and proves each failover recorder's standby by a takeover since its last registration.

```powershell
.\gmsactl.ps1 register -ManagementServer MS01.example.local
```

Fixes offered per server: re-register with `ServerConfigurator /register` (typed `REGISTER`), start a
stopped service (`y`), run a takeover test on a failover (typed `TEST`; one covered primary is stopped
for up to 4 minutes, then started again), grant "Log on as a service" locally (typed `GRANT`, marked
TEMPORARY until the gMSA is in the Group Policy).
Report: `gmsactl-registration.csv`. **Success:** every row OK or PROVEN.

### 16.2 kerberos (menu `16`): gMSA use, SPNs, encryption

**Purpose:** check what a gMSA needs to work: the clock against the domain controller, the secure
channel, password retrieval, groups joined after the services started, VideoOS SPNs, and encryption
types (target AES256, or AES128 + AES256 with `-KerberosEncryption`; asked once and kept). Then the
domain controllers: Kerberos auditing, and tickets weaker than the target in the last 7 days.

```powershell
.\gmsactl.ps1 kerberos -ManagementServer MS01.example.local
```

Each fix is offered with its own typed word (`REPAIR`, `RESTART`, `AES`, `YES`, or `y`). gmsactl never
changes Group Policy; it says when the policy can be narrowed. Reports: `gmsactl-kerberos.csv`,
`gmsactl-kerberos-ciphers.csv`.

### 16.3 ntlm (menu `18`): do logons use Kerberos?

**Purpose:** after the conversion and any SPN fixes, and once users have signed in, check whether
Windows logons to the Management Server use Kerberos or fall back to NTLM. Read-only, apart from an
optional collector task and an optional SPN fix.

```powershell
.\gmsactl.ps1 ntlm -ManagementServer MS01.example.local
```

Verdict per server: `PASS`, `PASS (PART OF THE WINDOW)`, `FAIL` or `NOT PROVEN` (no domain logon yet:
run it again later). A FAIL offers the troubleshooting path, which ends with the likely cause and, when
an HTTP SPN is wrong, the fix (typed `FIX`). For Smart Client workstations, run
`tools\Test-KerberosToMilestone.ps1 -ManagementServer MS01.example.local` on the workstation as the
affected user (no admin rights needed). Reports: `gmsactl-ntlm-<ms>.csv`, `gmsactl-ntlm-history.csv`.

### 16.4 retire (menu `13`): the old service accounts

**Purpose:** decide when an old account can be disabled. Run it once every server that used the account
is converted.

```powershell
.\gmsactl.ps1 retire -ManagementServer MS01.example.local
```

It asks the mode (`a` audit only, the default; `d` audit then offer to disable) and the days without a
logon that make an account ready (default 7; longer catches weekly and monthly jobs). For each old
account it reports whether it is still configured on any Milestone server, whether it has logged on
since gmsactl's last change (read on every domain controller, read-only ones included), and from
where. Verdicts in `gmsactl-accounts.csv`: STILL CONFIGURED, IN USE, NOT PROVEN, QUIET (WAIT), READY TO
DISABLE. In mode `d`, type `DISABLE` for all of them, or numbers first; Enter disables none. Undo with
`Enable-ADAccount <name>`.

The audit sees only the Milestone servers and their file servers: before disabling, confirm that no
other system uses the account.

### 16.5 rollback (menu `14`): back to the old account

**Purpose:** put a server whose conversion failed back on its old account(s).

```powershell
.\gmsactl.ps1 rollback -ManagementServer MS01.example.local -Hosts REC02
```

Without `-Hosts`, it takes the servers a failed conversion left with a service stopped. Each old
account's password is asked for and checked; each server needs a typed `ROLLBACK`.
`-RollbackToNetworkService` uses NETWORK SERVICE instead (no password). The gMSA, its group and the
file-server access stay; the next apply converts the server again.

### 16.6 Servers that refuse remote administration: gmsactl-local.ps1

**Purpose:** finish a conversion on a server that the console cannot administer remotely (for example
a hardening rule that denies network logon to administrators). The console's apply still does the AD
and file-server work.

Copy `gmsactl-local.ps1` from the zip to the server and, in an elevated PowerShell there:

```powershell
.\gmsactl-local.ps1 check                 # read only
.\gmsactl-local.ps1 convert               # typed CONVERT
.\gmsactl-local.ps1 register              # repair a broken registration on this server
```

It also runs as SYSTEM from an endpoint-management tool: `check` works; changes need `-Yes` and
`-Operator <name>`, and `convert`, `networkservice` and the registration repair are refused as SYSTEM
because `ServerConfigurator /register` fails under the computer account. See the README section
"Finishing a conversion on the host itself".

### 16.7 support (menu `9`): a sanitized bundle to share

**Purpose:** collect what is needed to investigate a problem, without exposing the organization's
names.

```powershell
.\gmsactl.ps1 support -ManagementServer MS01.example.local
```

It is also written automatically after any failed command. It writes
`gmsactl-logs\support\gmsactl-support-<time>.zip` with sanitized copies of the latest logs, the
journals, inventory, audit, plan, change reports and status reports, plus the run environment.

- **What is replaced:** every domain name, NetBIOS name, host name, account and group name, other
  learned name, IPv4 address and domain SID is replaced by a stable token (`DOMAIN-1`, `NETBIOS-1`,
  `HOST-3`, `USER-1`, `NAME-2`, `IP-4`, ...); the work and script folders become `<WORKDIR>` and
  `<SCRIPTDIR>`; text that looks like `password = ...` or `secret: ...` is redacted. Passwords are never
  logged in the first place.
- **The token map stays local:** `gmsactl-logs\support\gmsactl-support-<time>.map.json` is not in the
  zip. Keep it, so the tokens in a reply can be traced back to the real names.
- **Review the zip before sharing it.** The sanitizer replaces the names gmsactl knows about; a name
  that appears only in free text (an error message from another system, a path) can slip through.
  Open the files and search for the organization's names before sending it.

### 16.8 Other commands

- **journal** (menu `7`): the journal, colorized. `-Last 50` shows the last 50 records.
- **winrm** (menu `10`): why WinRM fails on a server (step 8).
- **storage** (menu `17`): file servers that could not be read (step 8).

## 17. Where the files are, and exit codes

Everything goes to `<work folder>\gmsactl-logs\`:

| File | Content |
|---|---|
| `<ms>.inventory.json`, `<ms>.audit.csv`, `<ms>.plan.json` | discover, audit, plan |
| `<ms>.change-report.md`, `<ms>.<time>.change-report.md` | change report (step 12) |
| `<ms>.journal.jsonl` | every change: intent before, result after |
| `<ms>.settings.json` | the answers to the menu's questions, offered next time |
| `gmsactl-status.csv`, `gmsactl-fileservers.csv` | status reports (step 15) |
| `gmsactl-registration.csv`, `gmsactl-kerberos.csv`, `gmsactl-ntlm-<ms>.csv`, `gmsactl-accounts.csv` | maintenance reports |
| `gmsactl-hostaccess.csv` | which account reached each server and file server |
| `gmsactl.<command>.<time>.log` | the screen output plus debug detail |
| `support\` | support bundles and their token maps |

These files name servers, accounts and paths: keep the work folder access-controlled.

Exit codes on the command line: `0` done; `1` error; `2` finished, but not all is well (a server not
read, a failed step, a failed check, or something left open).
