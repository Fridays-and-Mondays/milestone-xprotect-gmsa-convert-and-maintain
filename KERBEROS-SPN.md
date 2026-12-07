# Kerberos service principal names (SPNs) for Milestone XProtect

This note is for Milestone XProtect and Active Directory administrators who need Kerberos to work
for XProtect services, with or without gmsactl. It explains what the VideoOS SPNs are, why Milestone
XProtect needs them, why they are set by hand, what breaks them, and what gmsactl does about them.

## In one paragraph

Kerberos is how Windows proves who is talking to whom without sending passwords. Before a client
connects to a service with Kerberos, it asks a domain controller for a **ticket** to that service. The
client names the service with a **service principal name (SPN)**, for example
`VideoOS/rec-01.example.org:7609`. The domain controller looks up which account holds that name and
seals the ticket with that account's key, which comes from the account's password. Only the account
that holds the SPN can open the ticket. If the SPN is missing, the client cannot get a ticket and falls
back to the older NTLM protocol. If the SPN is on the wrong account, the service cannot open the
ticket and Kerberos fails. If the SPN is on two accounts, the domain controller cannot decide which one
to use and refuses the ticket.

## What "VideoOS" is

`VideoOS` is the name Milestone uses inside its own software: the program files are called
`VideoOS.*.exe`, for example `VideoOS.Server.Service.exe` and `VideoOS.Recorder.Service.exe`. In an
SPN, the part before the slash is the **service class**. Windows' own services use classes such as
`HOST`, `HTTP` and `MSSQLSvc`. Milestone chose `VideoOS` for its services, so its client code asks for
tickets named `VideoOS/<server>:<port>`. The class has to match exactly what the client asks for.

## Which services need one

From the XProtect administrator manual (section "Kerberos authentication (explained)"):

| Service | Windows service | Default port | Where it runs |
|---|---|---|---|
| Management Server - IIS | IIS application pool on the Management Server | 80 (configurable) | Management Server |
| Management Server - Internal | Milestone XProtect Management Server | 8080 | Management Server |
| Recording Server - Data Collector | Milestone XProtect Data Collector Server | 7609 | every Management, Recording, Event and Failover server |
| Failover Server | Milestone XProtect Failover Server | 8990 | failover recorders |
| Event Server | Milestone XProtect Event Server | 22331 | Event Server (often on the Management Server) |
| LPR Server | Milestone XProtect LPR Server | 22334 | LPR servers |

Each service needs **two** SPNs, one with the short host name and one with the full DNS name:

```
VideoOS/rec-01:7609
VideoOS/rec-01.example.org:7609
```

Both are registered on **the account that runs the service on that host**. When the service runs as
NETWORK SERVICE, that account is the host's computer account (`REC-01$`). When it runs as a domain user
or a gMSA, it is that account.

Which client opens each connection is **UNVERIFIED**; the manual lists ports only. The Management
Server reads system-monitor data from every Data Collector (7609), and failover recorders and the
Management Server exchange state on 8990. The Recording Server's own video ports (for example 7563)
are not in Milestone's list. Those connections use Milestone's own tokens, not Kerberos tickets
(**UNVERIFIED**).

## Why the installer does not do it

- **It needs Active Directory rights the installer does not have.** An SPN is an attribute of an
  account in AD. To write a `VideoOS/...` SPN on a domain user or a gMSA, an account needs a Domain
  Admin's rights or an explicit delegation ("Write servicePrincipalName"). The person running the
  installer is usually a local administrator on the server, not an AD administrator. Least-privilege
  separation of these roles is normal and often required.
- **Ordinary rights are limited to the account's own name.** Windows lets an account (or the person
  who created it) write SPNs that match the account's **own** DNS host name, through a rule called
  validated write. A computer account can register `HOST/rec-01.example.org`. A gMSA's own name is the
  gMSA's DNS host name, for example `sarec01.example.org`, so its creator can register SPNs for that
  name only. `VideoOS/rec-01:7609` names the **recorder**, not the gMSA, so the validated write
  refuses it. Tested on a Windows Server 2022 domain: an account delegated to create gMSAs created one,
  added `HOST/<gMSA DNS name>` to it, was refused `VideoOS/<recorder>:7609` ("The attribute syntax specified
  to the directory service is invalid"), and could not change the old service account at all.
- **The account can change after installation.** The Server Configurator, a move to a gMSA, or a
  rebuild can each change which account runs a service. An SPN registered at install time would then be
  wrong.
- **Many sites never need Kerberos to work.** Without SPNs, Milestone still works over NTLM. Kerberos is
  stronger, and hardened baselines restrict NTLM, so a site that needs Kerberos sets the SPNs on
  purpose. Milestone provides a separate tool for that.

## What breaks them, and when to register again

The SPN stays valid as long as the **same account** runs the **same service** on the **same host name**
and **port**. Register again, or move it, after any of these:

| Change | Why the SPN is wrong afterwards |
|---|---|
| The service account changes (for example to a gMSA, or back) | The SPN still names the old account; the new one cannot open the tickets |
| The host is renamed or rebuilt under a new name | The SPN names the old host |
| A port is changed in Milestone | The SPN names the old port |
| The service account is deleted and created again | SPNs are attributes of the deleted object; they go with it |
| The host is joined to the domain again as a new computer object | SPNs on the old computer object are gone (NETWORK SERVICE case) |
| Clients connect through a DNS alias (CNAME) or a load-balanced name | Tickets are asked for the alias; it needs its own SPN |
| A second registration of the same SPN on another account (by hand, by a tool, or a replication conflict object) | Duplicate: the domain controller refuses tickets for it |

**Not** a reason to register again: password changes, including a gMSA's automatic password change
(every 30 days by default). The SPN names the account, not the password. The ticket keys follow the
new password automatically.

**Cached tickets.** A client keeps a ticket until it expires (10 hours by default). After an SPN moves, a
client that still holds an old ticket keeps presenting it and fails until the ticket expires, the
client's cache is cleared (`klist purge` in that logon session), or the client process's logon session
restarts.

## How it shows up

| Symptom | Likely cause |
|---|---|
| Milestone logs say Kerberos failed and NTLM was used | SPN missing, or duplicated |
| System log on the client: Kerberos event 4, `KRB_AP_ERR_MODIFIED` | SPN on an account that does not run the service (wrong key) |
| Domain controller System log: KDC event 11 (more than one entry for a name) | Duplicate SPN |
| `klist get VideoOS/rec-01.example.org:7609` on a client fails | No usable SPN for that name |
| System log on the client: Kerberos event 3, `KDC_ERR_S_PRINCIPAL_UNKNOWN`, Server Name = the SPN asked for (written only while Kerberos error logging is on) | That SPN does not exist, for example a DNS alias with no SPN of its own |

**A domain controller does not record a request for a missing SPN.** Tested on a Windows Server 2022
domain controller that audits Kerberos Service Ticket Operations for success and failure: a client asking for
a nonexistent SPN was refused, and nothing appeared in the DC's Security or System log. Successful
requests are logged (event 4769), but they show the account that holds the SPN, not the SPN itself.
So the names clients ask for, aliases included, are found on the clients:
`tools/Find-MissingKerberosSpn.ps1` turns Kerberos error logging on for a set time on chosen computers
(`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters\LogLevel = 1`, no reboot needed),
reads event 3, then puts the setting back. `tools/Get-KerberosTicketRequests.ps1` reads event 4769 from
every DC from another computer, to show which service accounts are issued tickets.

**DNS aliases.** Some client code turns a DNS alias (CNAME) into the real host name before asking for
a ticket. Other client code asks for the alias as given. Which one each Milestone client does is
**UNVERIFIED**; the client-side check shows what is actually asked for. A name that is asked for needs
two SPNs, `VideoOS/<alias>:<port>` and `VideoOS/<alias FQDN>:<port>`, on the account that runs the
service behind it. An SPN can be on only one account, so an alias shared by servers whose services run
as different accounts can carry Kerberos for only one of them.

Read-only checks:

```
setspn -L <account>                       # SPNs on one account
setspn -Q VideoOS/*                       # every VideoOS SPN in the domain and its account
setspn -X -F                              # duplicate SPNs in the forest
klist get VideoOS/<host fqdn>:<port>      # can this client get a ticket?
.\gmsactl.ps1 audit ...                   # VideoOS SPNs against the services that use them
```

A duplicate whose second entry looks like `CN=NAME\0ACNF:<GUID>` is a **replication conflict object**.
Two domain controllers created an object with the same name before they replicated, and AD kept both,
renaming one. The conflict object often carries the same `HOST/` SPNs as the real one. After confirming
which object the machine actually uses (its objectGUID and SID), deleting the conflict object removes
the duplicate.

## HTTP tickets for the Management Server's IIS applications

Windows logins from the Smart Client and the Management Client go to IIS applications on the
Management Server, such as `/IDP` and `/API`. They use the `HTTP/<name>` service class. **Which account
must hold that SPN depends on IIS, not on the account the application pool runs as:**

| IIS setting (Windows authentication) | Account that opens HTTP tickets |
|---|---|
| kernel-mode authentication **on**, `useAppPoolCredentials` **off** (the IIS default, as found on the XProtect 2024 R2 install tested) | the **computer account**. `HOST/<computer name>` covers HTTP, so no explicit HTTP SPN is needed for the computer's own names |
| kernel-mode authentication off, or `useAppPoolCredentials` on | the application pool's account (the Management Server's service account) |

So with the default setting, an `HTTP/<ms name>` SPN registered on the Management Server's **service
account** makes every ticket for that name unreadable to IIS (`KRB_AP_ERR_MODIFIED`), and the login
falls back to NTLM. A client that uses an IP address never uses Kerberos.

**Other names (tested with a .NET Framework client against XProtect 2024 R2 on Windows Server 2022):**

| Name the client uses | Ticket it asks for | SPN needed |
|---|---|---|
| a **CNAME** of the server | `HTTP/<the CNAME's target>` (the real name) | none of its own: the real name's (`HOST/<name>` on the computer account) |
| a **second A record** (other name, same address) | `HTTP/<that name>` | `HTTP/<that name>` on the account that opens the tickets |

Discover finds both kinds, and the plan registers SPNs for the ones in use (README, "Other names of the
servers"). `gmsactl ntlm` measures the fallback
from the server's Security log, and its troubleshooting checks these points (README, `ntlm`).

## What gmsactl does

- **audit** reads every `VideoOS/*` SPN in the domain and compares it with the services on each
  Milestone host. It reports each SPN as:
  - **missing**: the service uses NTLM.
  - **elsewhere**: it is on an account that does not run the service, so Kerberos fails.
  - **duplicate**: tickets are refused.
  - **malformed**: the DNS domain is repeated, so nothing ever asks for it.
  - On a host **not in the inventory**: another site, or a server that is gone.
- **plan / apply, phase 7** (after the host conversions):
  - **Which SPNs:** for each host that now runs as its gMSA, the VideoOS SPNs of its services. Data
    Collector 7609 on every recorder, and Failover Server 8990 on failover recorders.
  - **Other names in use** (discover: CNAMEs and A records of the server, the names in the recorders'
    configuration, `-AliasName`): their VideoOS SPNs go on the gMSA too, and on a Management Server
    `HTTP/<alias>` goes on the account that opens IIS tickets (`spnhttp:<ms>`).
  - **How they move:** each SPN is removed from any other account and added to the gMSA. Every
    affected account is first checked for the right to write `servicePrincipalName`, so a missing right
    stops the step before anything changes.
  - **Which account:** the AD account (`-SpnCredential` gives another). It needs Write
    servicePrincipalName on the gMSAs and on the old service accounts; the permissions step (menu 11)
    checks that for the operator group and sets it with a Domain Admin account when it is missing.
  - **If the right is missing:** the step stops before changing anything. The converted hosts keep
    working (NTLM where no SPN exists); run the permissions step, then apply again.
- **verify** checks that each converted host's VideoOS SPNs are on its gMSA and on no other account.

gmsactl never converts the Management Server host, so it does not move the Management Server's SPNs
(80, 8080, 22331). audit reports their state.

**UNVERIFIED:**
- Whether each Milestone component actually requests Kerberos for each port, in every XProtect
  version.
- Which IIS application pool identity holds port 80 when the IIS port is not 80.
- The KDC and client event numbers above, on every Windows version.
