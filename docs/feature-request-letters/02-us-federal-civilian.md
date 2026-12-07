# Sample feature-request letter: US federal civilian agencies

> Template. Replace every [BRACKETED] placeholder, delete requests that do not apply, and remove
> this note before sending. See [README.md](README.md).

---

[ORGANIZATION NAME]\
[STREET ADDRESS]\
[CITY, STATE OR REGION, POSTAL CODE]

[DATE]

Milestone Systems\
Attn: Product Management, XProtect VMS\
Sent via: [Milestone partner / account manager / support case number]

**Subject: Feature request: support for group Managed Service Accounts (gMSAs) in XProtect**

Dear Milestone Product Management,

[ORGANIZATION NAME] runs Milestone XProtect as [a core part of / the video platform for]
[SHORT DESCRIPTION OF USE]. We ask Milestone to support group Managed Service Accounts (gMSAs) as the
identity of every XProtect service, and to document the service-account security around them.

**Our deployment**

- Product and version: [XProtect Corporate / Expert / Professional+ / other] [VERSION]
- Size: [N] Management Servers, [N] Recording Servers, [N] failover servers, [N] cameras, [N] sites
- Milestone partner or reseller: [PARTNER / RESELLER NAME]; Care agreement: [AGREEMENT NUMBER]
- Driver and date: [AUDIT, ASSESSMENT, POLICY OR CONTRACT REQUIREMENT, AND ITS DATE]

## Why this matters to us

Our XProtect deployment is part of a system operated under the Federal Information Security
Modernization Act (FISMA) and assessed against NIST SP 800-53 Rev. 5. A static password on a VMS
service account is a recurring finding against authenticator management (IA-5, IA-5(1)), and a
service identity placed in the VMS Administrators role or the local Administrators group is a finding
against least privilege (AC-6). gMSAs answer both: Active Directory generates and rotates the password,
only named servers can retrieve it, and the account cannot log on interactively. Today the
non-converted XProtect services are carried as [a plan of action and milestones (POA&M) item / an
accepted risk] in our [SYSTEM NAME] authorization package.

The requests below map to these controls: account management (AC-2), least privilege (AC-6),
identification and authentication (IA-2), service identification and authentication (IA-9),
authenticator management (IA-5, IA-5(1)), configuration settings (CM-6), configuration change control
(CM-3), event logging (AU-2) and audit record generation (AU-12). The categorization of our system and the controls that apply
are our decision; the product's support for gMSAs determines whether we can meet them without an
exception.

## What we are asking for

1. **A gMSA as a supported identity for every XProtect service.** Accept a gMSA (`DOMAIN\name$`, no
   password) in the installer, the Server Configurator and every upgrade, repair and add-on install,
   for the Management Server, Recording Server, Failover Server, Event Server, Log Server, Data
   Collector, Mobile Server, API Gateway and the IIS application pools, as applicable to our product
   tier. An upgrade or the installer of another component should never silently change a service's
   account (installing a Mobile Server on a recorder is known to move that host's Data Collector to
   NETWORK SERVICE).
2. **A supported "change service account" operation.** A documented, scriptable Server Configurator
   command or tool that moves a server's services to a new account and does all the dependent work:
   http.sys URL reservations, certificate private-key permissions, file permissions under
   `C:\ProgramData\Milestone`, required local group memberships, and re-protecting each component's
   client secret for the new identity. It should run across many servers, include the Management
   Server and the components on its host, and have a documented rollback. Changing only the Windows
   logon account leaves XProtect services unable to start, and the client secrets are protected to the
   installing identity, so only the product can re-key them safely.
3. **Registration that works with a gMSA.** `ServerConfigurator /register` and the client secrets it
   creates must work for a server whose services run as a gMSA, with no user password anywhere. Please
   return an exit code only after registration has completed, and document which account
   `/register` needs, including whether it can run from a management agent that runs as SYSTEM.
4. **Documented least privilege per service.** For each service, document the Windows user rights
   ("Log on as a service"), local group memberships, share and NTFS rights on recording and archive
   storage, SQL Server database roles, and the minimum Management Server permissions (VMS role) it
   needs, so that no service identity needs the Administrators role or local administrator rights.
   Please confirm and document the minimum role for failover servers and for the Mobile Server's own
   sign-in.
5. **Kerberos first, with no NTLM fallback required.** Keep the Kerberos SPN documentation current for
   every service and port, state which client requests a ticket for each, and cover DNS aliases and
   the HTTP SPNs of the IIS applications. Provide guidance or tooling that registers the SPNs on the
   account actually chosen. Confirm and document operation with AES-only Kerberos encryption types
   (no RC4 or DES) and with NTLM restricted or disabled in the domain.
6. **Mobile Server and IIS identities documented.** Document which identity the Mobile Server uses to
   sign in to the Management Server for itself (separate from the per-user sign-ins it makes for
   clients), which rights that identity needs, whether a gMSA is supported for it, and which identity
   the IIS application pools and Windows authentication use.
7. **Audit logging of service authentication.** Record which account each service signs in as,
   whether Kerberos or NTLM was used, registration events, and every change of service account, in a
   log that can be forwarded to our log management system.
8. **Test matrix and support statement.** Add gMSAs to the XProtect test and support matrix for the
   current and future releases, and publish a support statement that customers can give to auditors.

## Also important to us

9. **Operation on hardened Windows baselines.** Confirm and document that XProtect, including
   installation, registration and an account change, works on servers configured to the DISA Windows
   Server STIG and Microsoft security baselines (for example NTLM restricted, Kerberos limited to AES,
   and storage of network credentials disabled).
10. **Evidence for our authorization package.** A short security statement per release that names the
    supported service identities, their required rights, SPNs and encryption types, suitable to cite
    in a System Security Plan.

## What we do today

Until XProtect supports this, we [use / are evaluating] a community tool that converts XProtect
services to per-host gMSAs and maintains them ([link to tool repository]). It re-creates the dependent
configuration on each server, re-registers each component, grants storage permissions and narrow VMS
roles, moves Kerberos SPNs to the gMSAs, and rolls a server back if a conversion fails. This works, but
it is not supported by Milestone, every XProtect upgrade has to be checked against it, and it cannot
safely convert the Management Server or the services on that host, which still run as
[NETWORK SERVICE / a domain user account with a stored password]. [Optional: The attached assessment
and change-management reports from that tool show our current service accounts and the changes
involved.]

## What we ask of Milestone

Please tell us by [DATE FOR A RESPONSE]:

- which of the requests above are on the XProtect roadmap, and in which release;
- any interim guidance Milestone supports for running XProtect services as gMSAs;
- a contact in product management for follow-up.

We are willing to test pre-release builds and to share our findings. [Optional: We have raised this
with our Milestone partner, [PARTNER / RESELLER NAME], under [CASE OR OPPORTUNITY NUMBER].]

Sincerely,

[NAME]\
[TITLE]\
[ORGANIZATION NAME]\
[EMAIL] | [PHONE]

cc: [MILESTONE ACCOUNT MANAGER], [PARTNER / RESELLER CONTACT]
