# XProtect Mobile Server: service account and VMS rights

This note is for Milestone XProtect administrators choosing the account an XProtect Mobile Server runs
as, and the Milestone rights that account needs, with or without gmsactl. It covers:
- how the XProtect Mobile Server signs in to the Management Server;
- which identity it uses and which Milestone rights that identity needs;
- what gmsactl (apply phase 6) sets up.

The findings come from Milestone's documentation and from tests on Windows Server 2022 with XProtect
2024 R2 (Management Server, Mobile Server 24.2). They cover a Mobile Server on the Management Server
host and one on a separate host.

## Two sign-ins, not one

A Mobile Server signs in to the Management Server in two different ways:

1. **For each client user.** When someone logs in to the Web Client or the Mobile app, the Mobile Server
   signs that user in to the Management Server with the user's own credentials. The Mobile Server log
   names the call: `MultiUserEnvironment.LoginUserContext`. The Management Server's audit log records
   the login under the user's name. What the user can see and do comes from **the user's** roles. In
   testing, one user with camera rights saw the camera and one without saw none. That held whichever
   role the Mobile Server's own identity was in.
2. **For itself.** The Mobile Server also signs in **as its own service identity**. It uses that
   sign-in to:
   - load the system;
   - write its own registration (its addresses, so the Management Client lists it);
   - read the server-log settings.

   The Mobile Server has no client secret of its own in the IDP. Recording Servers, Data Collectors and
   Event Servers have one; the Mobile Server does not. So this identity must be a **VMS user**, a
   member of a Milestone role. If it is not one, the Mobile Server never opens its ports. The MIPSDK
   log shows `VMO61008` and the IDP log shows `invalid_client`.

The installer does not make the identity a VMS user. In testing, a Mobile Server installed on a separate
host as NETWORK SERVICE finished with exit code 0 and then sat refused (VMO61008). It worked as soon as
its identity was added to a role. The installer's manual says the same in other words: the account
used to connect must be a VMS user whose role has the Management Server rights Connect, Read and
Edit.

## Which identity

| Mobile Server runs as | Identity the Management Server sees | Test result |
|---|---|---|
| NETWORK SERVICE, on the Management Server host | `NT AUTHORITY\NETWORK SERVICE` (S-1-5-20; local only) | works |
| NETWORK SERVICE, on a separate host | that host's computer account, `DOMAIN\HOST$` | works |
| Its per-service SID (`NT SERVICE\Milestone XProtect Mobile Server`, service SID type unrestricted) | refused: VMO61008 / `invalid_client` | **does not work** |
| A domain user | that user | works (not recommended: a password to store and rotate) |
| A basic user (installer option `MOSVMSUSEBASICUSER`) | the basic user | not tested; a stored password |
| A gMSA | the gMSA | not tested; see below |

Computer accounts and NETWORK SERVICE identities from other hosts never match the S-1-5-20 entry: that
SID only exists on the local host.

## Which rights

Test results for the identity's role, each followed by a Mobile Server restart and logins by three
users (an administrator, a user with camera rights, a user without):

| Management Server permissions in the role | Users log in and see their own cameras | Mobile Server log |
|---|---|---|
| Administrators role | yes | clean |
| Connect only (a new role's default) | yes | errors: `RegisterMobileService: Could not set service data`; `GetServerLogOptions` failed, defaults used |
| Connect + Read | yes | error: `Could not set service data` |
| **Connect + Read + Edit** (Milestone's documented set) | **yes** | **clean** (same warnings as with the Administrators role) |

- **Without Edit:** the Mobile Server cannot write its row in the Management Server's
  `RegisteredServers` table. A new Mobile Server is then never listed in the Management Client and
  cannot be configured there. In testing, the separate host's row appeared only after its identity had
  Edit.
- **Without Read:** the Mobile Server cannot read the server-log options and uses defaults. A site's
  user-access logging settings may then not apply to the Mobile Server (**UNVERIFIED**).

What the three rights allow, according to Milestone's Overall Security documentation:
- **Read** is "a highly privileged administrative permission". Among other things, it can reveal camera
  credentials and external IDP credentials. It does not reveal user credentials.
- **Edit** changes Options, License Management and similar system settings.
- The role does **not** get:
  - Manage security, so it cannot change roles, including its own;
  - Authorize users;
  - Backup configuration;
  - Status API;
  - any camera, hardware or recording-server rights;
  - any client logon (Smart Client, Mobile, Web).

So the narrow role is far below the Administrators role, but it is not harmless. Keep the identity in
it as narrow as possible.

**No application-pool recycle is needed.** Adding the identity to this role took effect at once (tested
on both layouts). The IDP and Management Server application pools were not recycled, so Smart Client and
Management Client sessions were not touched. Only the Administrators path needed a recycle, because
the IDP caches its administrator list (`AdminIdentities`). That table followed the Administrators role
automatically: when NETWORK SERVICE left the role, its row was removed.

## Who else holds the identity

- **On the Management Server host:**
  - **Who:** every process running as NETWORK SERVICE holds S-1-5-20. Those are several Windows
    services.
  - **Why it matters less there:** those processes hold SeImpersonatePrivilege, which on Windows is a
    well-known route to SYSTEM. SYSTEM on that host already controls the Management Server's
    configuration, and its databases when SQL is local.
  - **Narrower identities:** a gMSA, or a per-service SID (refused, see above), would not reduce what a
    compromised NETWORK SERVICE process on that host can reach. SYSTEM on that host can also obtain a
    gMSA's password, because the host's computer account retrieves it.
- **On a separate host:**
  - **Who:** the computer account `HOST$` represents everything on that host running as SYSTEM or
    NETWORK SERVICE. A gMSA that only that host can retrieve represents the same set.
  - **The one difference (analysis, UNVERIFIED by testing):** a computer account can be coerced into
    authenticating to an attacker. Its NTLM authentication could then be relayed to the Management
    Server's IDP over plain HTTP. A gMSA is not exposed to that coercion.
  - **Mitigations:** HTTPS with Extended Protection for Authentication on the Management Server, or
    restricting NTLM. A dedicated gMSA for the Mobile Server is the alternative.

**Not required:** a dedicated gMSA. NETWORK SERVICE with the narrow role works on both layouts, needs no
password and adds no AD object.

**Optional hardening on a separate host:** a dedicated gMSA for the Mobile Server. It has not been tested
for the Mobile Server: changing the account outside the installer needs the URL reservations,
certificate keys and folder rights re-plumbed, the same as a conversion.

## Installer side effect on the Data Collector

The Mobile Server installer's `SERVICEACCOUNT` argument is described as "the service account for the
Mobile Server **and Data Collector** services". In testing, installing a Mobile Server on a recorder whose
Data Collector ran as the recorder's gMSA switched that Data Collector to NETWORK SERVICE without any
prompt. The Recording Server itself was unchanged.

After a Mobile Server is installed or upgraded on a converted recorder:
1. Run `gmsactl verify`.
2. If verify reports the Data Collector off the gMSA, run `gmsactl apply` again.

## What gmsactl does (apply phase 6, Mobile Server)

1. **Find or create the role.** It finds or creates the Milestone role **`Mobile Server service`** with:
   - Management Server Connect, Read and Edit;
   - nothing else;
   - client logon off.

   If the role already exists with more Management Server rights, it reports them and leaves them as
   found.
2. **Add the identity.** It adds the Mobile Server's identity to that role: NETWORK SERVICE on the
   Management Server host, `DOMAIN\HOST$` elsewhere. If the identity is also in the Administrators role,
   it reports that and leaves it. Other services on that host may sign in as the same identity.
3. **Switch the services.** It moves the Mobile Server (and the Data Collector, when chosen) to NETWORK
   SERVICE on the host.
4. **Restart and wait.** It restarts the Mobile Server and waits for its log line "Initialized HTTP
   communication channel on port". If the sign-in is still refused after 4 minutes, it recycles the IDP
   and Management Server application pools once, as a fallback, and waits again.
5. **verify** checks that the identity is in the role. It warns if the identity is also in
   Administrators.

If the identity is already in the Administrators role (for example from an earlier setup):
1. Run `apply` (or the phase 6 step) to add the narrow role.
2. Then remove NETWORK SERVICE (or `HOST$`) from Administrators in the Management Client, if nothing
   else on that host needs it there.

**UNVERIFIED:**
- **Live and recorded video** through the Mobile Server with the narrow role. The test camera had no
  video source. Camera lists, logins and per-user filtering were tested.
- **Other XProtect versions.**
- **Push notifications, Smart Connect, investigations/exports and two-step verification** with the
  narrow role.
- **The gMSA option for the Mobile Server.**
