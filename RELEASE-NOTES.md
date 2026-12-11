# gmsactl release notes

gmsactl moves the services of a Milestone XProtect VMS from user accounts to per-host group Managed
Service Accounts (gMSAs), and maintains them afterwards. Point it at a Management Server; it discovers
the servers, audits where each service account is used, plans the change, applies it in an order that
keeps cameras recording, and checks the result. Details: `README.md`, `CHANGE-MANAGEMENT.md`,
`KERBEROS-SPN.md` and `MOBILE-SERVER-ACCOUNT.md` in the zip.

## Changes in 0.2.2

- Corrected the DISA STIG limit for cached logons quoted in the cached-logons warning and the README: 4 or
  fewer on Windows Server member servers (WN22-MS-000050), 10 or fewer on Windows 10/11 (WN11-SO-000085).
  0.2.1 said 10 for all.

## Changes in 0.2.1

**Recorders start after a reboot while no domain controller answers.** Observed in testing (Windows 11,
XProtect 2024 R2, every domain controller blocked from the recorder at boot): a service on a gMSA signs in
from the host's cached logon, but only in roughly the first two minutes after boot. A logon in the first
seconds fails (7038), and every logon from about 2.5 minutes on fails until a domain controller answers. The
XProtect installer's recovery actions restart a service twice and then stop.

- **New plan step `startup:<host>` (phase 6)** on every host that runs on its gMSA: each automatic Milestone
  service is restarted after 1, 2 and 5 minutes, then every 5 minutes, when it fails (failure count reset
  after one day), and a service set to Automatic (Delayed Start) is set back to Automatic (delayed start kept
  the services stopped in testing). Manual and Disabled services are left alone; nothing restarts. The
  values found are kept in the work folder (`<host>.startup-before.json`) and a rollback of the host puts
  them back. `-NoStartupSettings` at plan leaves the step out (kept in the settings).
- **Cached logons off reported:** apply and verify warn on each converted host where `CachedLogonsCount` is
  0. There, in testing, the gMSA services could not start (at boot, by the recovery restarts or by hand)
  until a domain controller answered. gmsactl does not change this policy setting.
- **verify** checks that the start settings are still in place.
- README: "Starting when no domain controller answers".

## Changes in 0.2.0

First public release.

### What it does

**Read-only assessment**
- **discover** (menu 1): every Recording Server, Failover Server, failover group, Mobile Server, Data
  Collector and storage path from the Management Server, then each host's services, IIS application
  pools and "Log on as a service" holders, read in parallel. Failover groups the API returns empty are
  read two more ways, or can be entered by hand (`-FailoverMember`). Archive shares that do not exist,
  and file servers that cannot be read, are reported with the reason instead of stopping the run.
- **audit** (menu 2): every use of each service account on the discovered hosts and their file servers
  (services, scheduled tasks, local groups, user rights, URL reservations, IIS pools, share and NTFS
  entries, VMS roles, AD facts), marked `moves`, `kept` or `stays`. Also every VideoOS SPN in the domain:
  missing, on the wrong account, duplicate or malformed.
- **plan** (menu 3) and **assess** (menu 8): an ordered plan and a change-management report
  (`<ms>.change-report.md`, plain English first, then operation, impact, recording, back-out and verify
  per step). The plan id is a fingerprint of the steps; re-planning carries over finished work.
- **gMSA names:** `<prefix><host name>$`, host-name separators dropped, 15 characters at most (longer
  names end in a 4-character hash). The prefix (default `sa`) is asked once by the first interactive
  plan, or set with `-GmsaPrefix`, and kept per Management Server. Host names follow no required pattern:
  each server's role comes from the Milestone configuration.
- **Other names of the servers:** CNAMEs and A records from the AD DNS zone, names in each recorder's
  configuration, and `-AliasName`. Names in use get their SPNs planned.
- **winrm** (menu 10): why WinRM fails on a host, stage by stage, compared with a host that works. Names
  "deny network logon" policies (for example STIG WN22-MS-000080), tokens that predate a group join, and
  broken secure channels. `tools\Test-WinRmFleet.ps1` sweeps many hosts over DCOM, with an optional fix.

**Before the change window**
- **permissions** (menu 11): checks that an operator group holds every AD right the plan needs (create
  groups and gMSAs, add members, write `servicePrincipalName`, Write Members on the file-access and
  logon-right groups the gMSAs join). Missing rights are granted only after a typed YES and an account
  typed for that change (a Domain Admin or the group's owner); never stored.
- **prepare** (menu 12): phases 1 to 3, which touch no Milestone server: AD groups and gMSAs, file-server
  rights (NTFS copies run on the file server itself, in parallel), and the failover gMSAs' Milestone role.
- **storage** (menu 17): for a file server discover could not read, remove its archives from the
  configuration or accept the risk, with an AD group for the gMSAs to join there.

**The change**
- **apply** (menu 5; dry run menu 4): phases in order: AD groups and gMSAs; file-server access (join the
  old account's AD groups, or per-share least-privilege grants by SID); local storage rights; the failover
  gMSAs' least-privilege role `Failover Server service`; failover recorders; primaries in waves; optional
  Mobile Server and Data Collector to NETWORK SERVICE; Kerberos SPNs; verify.
  - **Failover first:** failover recorders convert before their primaries, so each primary later fails
    over to a standby that already runs the new way. Primaries go in waves their failover group can cover
    (`-PoolReserve`, `-MaxWave`); 1:1 pairs convert together; waves of different groups may run together
    (`-ParallelPools`).
  - **Per host:** a pre-check before any failover or reboot; the gMSA made usable (ticket purge before
    any reboot); signed-in users signed out; services, IIS pools, URL reservations, certificate keys and
    folders switched; client secrets re-registered; every new secret and running service checked a minute
    later.
  - **Step through or fire and forget** (`-ApplyMode`). Fire and forget asks everything up front, goes on
    past failed hosts, and rolls a failed host back to its old account (or to NETWORK SERVICE when no
    password is given).
  - Waits follow the failover's own log ("returned from failover state"), not a fixed time.
  - Works on hosts hardened to the Windows STIG: the worker starts from a SYSTEM task with no stored
    password (`DisableDomainCreds`), with a network-logon fallback where batch logon is denied.
  - A host that refuses the server admin account is tried with the run's other accounts; each switch is
    recorded in `gmsactl-hostaccess.csv` and flagged when a privileged account got in.
  - The host's own domain controller (often an RODC) must know the gMSA first; gmsactl replicates it
    there or waits.
  - Recorders up longer than `-MaxUptimeDays` (30) are rebooted while idle during their conversion.
  - `PAUSE`/`STOP` files, resume after an interrupted run, one window per Management Server.
- **verify** (menu 6): services, logon right (from policy, not only a local grant), storage, group
  memberships, SPNs and Milestone roles, compared with the plan. A service stopped before the conversion
  is reported as found, not as a failure.

**After the change, and at any time**
- **register** (menu 15): judges each server's registration from its client secret and its own log, not
  from whether it runs; repairs with `ServerConfigurator /register` (typed REGISTER); proves a failover
  standby by a logged takeover or offers a takeover test (typed TEST); repairs storage that did not load.
- **kerberos** (menu 16): clock, secure channel, gMSA retrieval, groups joined after a service start,
  VideoOS SPNs (also for services that stay on their own account), and encryption types (AES256 only by
  default, or AES128 + AES256). Reports tickets weaker than the target issued by every DC. Offers each fix.
- **ntlm** (menu 18): do Windows logons to the Management Server use Kerberos or fall back to NTLM? Reads
  the Security, NTLM and IDP logs and IIS settings; PASS, FAIL or NOT PROVEN. After a FAIL, a read-only
  troubleshooting path finds the account that opens HTTP tickets and the names in use, then offers the
  HTTP SPN fix (typed FIX or `-NtlmFix`). Optional hourly collector task keeps 90 days of counts.
  `-NtlmRecorders` reads recorders' logs for logons by the Milestone servers' accounts.
- **retire** (menu 13): is each old service account still configured anywhere, or used at any DC since
  the last gmsactl change (`lastLogon`/`badPasswordTime` on every DC, RODCs included, plus the replicated
  `lastLogonTimestamp`; sources from the DCs' Security logs)? Accounts quiet for `-MinQuietDays` are
  offered for disabling together (typed DISABLE, or `-DisableUnused`). Covers every Management Server in
  the work folder.
- **rollback** (menu 14): puts a failed host's services back on the old account (or NETWORK SERVICE),
  sets the failed secrets aside and registers again. Also offered at the end of an interactive apply.
- **gmsactl-local.ps1**: on the Milestone server itself, with no WinRM, MilestonePSTools or RSAT: `check`,
  `convert`, `networkservice`, `register`, `-ProtectPath`. Runs as SYSTEM from a remote shell or a
  software-distribution package; results in `C:\ProgramData\gmsactl-local` and the Application log.
- **Notifications** (`gmsactl-notify.psd1`; `notify` writes a sample or sends a test): an email before
  services stop and when recording is back, one per failed host, a verify matrix and a final summary, with
  at most one email per 10 minutes (failures and the final email are never held).
- **Status reports** across every run: `gmsactl-status.csv` (per service: account before and after,
  PASS/FAIL/PENDING/UNREACHABLE, cause of a stopped service from the event logs) and
  `gmsactl-fileservers.csv`. **Protected paths** (`gmsactl-protected-paths.csv`) are never granted or
  repaired.
- **support** (menu 9, and after any failed run): a zip of logs, journal, inventory, audit, plan and
  reports with domains, hosts, accounts, groups and IP addresses replaced by tokens. The token map stays
  on the console.
- **journal** (menu 7): intent before and result after every change.
- The console stays awake during long commands; `-KeepScreenOn` also holds off the screen lock (record its
  acceptance as a deviation from the session-lock control).
- Tools in `tools\`: read-only `Test-GmsaRetrieval.ps1`, `Find-MissingKerberosSpn.ps1`,
  `Get-KerberosTicketRequests.ps1` and `Test-KerberosToMilestone.ps1`; `Grant-GmsactlDelegation.ps1`
  delegates the AD rights to an operator group once, as an alternative to the permissions step.

### Milestone databases

gmsactl makes no direct write to the Milestone databases. VMS role changes (the `Failover Server
service` and `Mobile Server service` roles) go through MilestonePSTools. The conversion worker's two
SQL steps (VMS administrator rows and a license-row back-fill) run only when the worker is used on
its own without `-NoVmsAdmin`; gmsactl always passes `-NoVmsAdmin`.

### Accounts

Four roles, each asked for separately and never stored: the Milestone login (VMS only), the AD account,
the server admin account and the file-server account. A refused password is typed twice before it is
tried again, at most 3 times, to avoid lockout. A console outside the domain is supported; the DC
locator picks a writable DC in the console's site.

### Proven by testing

Tested on Windows Server 2022 with XProtect 2024 R2, with Windows Server 2022 domain controllers
including an RODC, unless noted:
- The conversion worker end to end, including on a host with `DisableDomainCreds` = 1 and on one that
  denies batch logon; sign-out of sessions holding the tray controller; leftover processes ended.
- gMSA readiness behind an RODC (sealed password read); ticket purge instead of reboot; repair of an
  existing gMSA's allowed principals.
- Failover by stopping the Recording Server service, the takeover test and the hand-back wait (takeover
  about 8 s after the stop, hand-back 8 to 12 s after the start).
- The failover gMSA in the narrow role `Failover Server service` (and in no role): watch, re-register,
  take over, fail back. Administrators membership is not needed.
- Mobile Server on NETWORK SERVICE with the `Mobile Server service` role (Connect, Read, Edit), on the
  Management Server host and on a separate host; per-service SID refused.
- Local storage grants and the storage repair in `register`; group-mode file-server access; the
  "Log on as a service" group join surviving a policy refresh.
- SPN rules: a gMSA's creator cannot write VideoOS SPNs for the recorder; a CNAME needs no SPN of its own
  for .NET Framework clients, a second A record does; a DC does not log requests for a missing SPN.
- `register`, `kerberos`, `rollback`, AES256-only gMSAs, the `retire` per-DC reads and disable, the
  `ntlm` reader, client ticket test and collector, `Test-WinRmFleet.ps1`, and `gmsactl-local` as SYSTEM
  (`check`, `-ProtectPath`, local storage grant).
- `ServerConfigurator /register` run by a local administrator outside every Milestone role gave a
  recorder a new secret: it does not need a Milestone administrator (SYSTEM is different; see below).
- **A production installation** (XProtect 2024 R2, recorders with failover recorders, archive storage on
  file servers): failover recorders converted before their primaries, primaries converted in waves,
  the file-server rights and group joins, the Kerberos SPN phase and the Mobile Server / Data Collector
  phase, then verify passed on every service.
- The Pester suite runs in CI against a simulated fleet: planner rules, rights matching, ordering, pool
  capacity, resume, dry run, journal, report and the interactive prompts.

### UNVERIFIED

- Other XProtect versions; a failover group with several members in the narrow role; a Failover Server
  that falls back to its Windows account.
- Hand-over durations on a production fleet; measure them in a rehearsal for the change request.
- Several 1:1 pairs converting at once (only the order is tested, on the simulated fleet).
- Converting to the end behind a read-only DC; group mode with groups in another domain; privileged
  groups read across domains of a forest.
- Speed and robustness changes for large fleets (parallel reads, role cache, read timeouts, QuickEdit
  off), several windows per work folder, and resume: tested on the simulated fleet only.
- Email notifications against a real relay (mock and local SMTP sink only).
- `-KeepScreenOn` holding off the idle lock under the STIG baseline.
- The `ntlm` HTTP SPN fix and `-NtlmRecorders` outside testing; the DNS read with a non-administrator
  account; whether Milestone builds VideoOS SPNs from a CNAME or its target.
- `-AllowSystemRegister` for a computer account given Milestone administrator rights.
- Live and recorded video through the Mobile Server with the narrow role; push notifications, Smart
  Connect, exports and two-step verification there; a gMSA for the Mobile Server.
- A separate SQL Server; hosts where WDAC or Constrained Language Mode blocks `Add-Type`.
- The manual back-out steps in `CHANGE-MANAGEMENT.md`.

### Known limitations

- **A recorder computer missing from AD** fails its `ad:<host>` step and skips its whole wave; a failover
  recorder missing from AD skips every wave of its group. Remove or fix the computer and plan again.
- **The permissions step may ask for Write Members on a file-access group the old account is not in.**
  apply joins the gMSA only to the groups the old account is really in, so such a grant goes unused;
  decline it when the group is known not to matter.
- **SYSTEM cannot run `ServerConfigurator /register`** (exit 100, "The user does not have administrator
  permissions to the management server"). As SYSTEM, gmsactl-local refuses `convert`, `networkservice`
  and `register`'s secret repair before changing anything; run them from an elevated session of a
  Milestone administrator.
- **The Management Server host is never converted**; its services and SPNs are reported only.
- **A file server that is not Windows** gets no share grant; its administrator sets the share right.
- **"Log on as a service" from a policy that names the old account directly** cannot be fixed by a group
  join; the GPO owner must add the gMSA.
- **Milestone cannot remove an archive whose path does not answer** (VMO61110); `storage` prints the
  placeholder-share steps.
- **Clients holding a Kerberos ticket from before an SPN move** keep using it until it expires (up to
  10 hours) or their cache is cleared.
- **Installing or upgrading a Mobile Server on a converted recorder** moves its Data Collector to
  NETWORK SERVICE without a prompt; run verify, then apply again.
- Recorders without a failover stop recording while they convert; they are converted only when chosen
  (or with `-AllowRecordingGap`).

Versions before 0.2.0 were internal pre-releases.
