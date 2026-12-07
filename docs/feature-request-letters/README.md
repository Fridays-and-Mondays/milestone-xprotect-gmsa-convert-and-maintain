# Feature-request letters to Milestone Systems

Milestone XProtect does not support group Managed Service Accounts (gMSAs) as a service identity
out of the box. The installer and the Server Configurator do not accept one, and there is no supported
way to change the account of an installed XProtect service. gmsactl exists to work around that. The
lasting fix has to come from the product, and vendors decide what to build partly by how many
customers ask for it.

This folder has sample business letters that any XProtect customer can adapt and send to Milestone
Systems. Each one asks for first-class gMSA support and the service-account security around it. The
letters are written in the customer's voice ("we"), so they can be sent with few changes.

## Choosing a letter

Every letter carries the same eight core requests. Each segment letter adds its own reasons, cites
the benchmark that applies to that segment, and adds two or three requests of its own. Choose the
letter whose benchmark your auditors or assessors use. If none applies, use the general letter: it
does not rely on any mandate, because a VMS service account with a stored password is a risk in any
network.

| Segment | Letter | Benchmarks cited |
|---|---|---|
| General commercial and enterprise | [01-general-commercial-enterprise.md](01-general-commercial-enterprise.md) | CIS Critical Security Controls v8 (Safeguards 4.7, 5.2, 5.4, 5.5, 6.8); ISO/IEC 27001:2022 Annex A (5.17, 5.18, 8.2, 8.5) |
| US federal civilian | [02-us-federal-civilian.md](02-us-federal-civilian.md) | FISMA; NIST SP 800-53 Rev. 5 (AC-2, AC-6, IA-2, IA-5, IA-5(1), IA-9, CM-3, CM-6, AU-2, AU-12); DISA Windows Server STIG |
| US defense and defense industrial base | [03-us-defense-industrial-base.md](03-us-defense-industrial-base.md) | DISA STIGs (Windows Server, Active Directory); NIST SP 800-171 Rev. 2 (3.1.5, 3.3.1, 3.4.2, 3.5.1, 3.5.2, 3.5.10) and CMMC Level 2; NIST SP 800-53 Rev. 5 |
| State and local government, law enforcement | [04-state-local-government-law-enforcement.md](04-state-local-government-law-enforcement.md) | FBI CJIS Security Policy (Identification and Authentication, Access Control policy areas) |
| Healthcare | [05-healthcare.md](05-healthcare.md) | HIPAA Security Rule, 45 CFR 164.312(a)(1), (a)(2)(i), (b), (d) and 164.308(a)(5)(ii)(D) |
| Retail, banking and payments | [06-retail-banking-payments.md](06-retail-banking-payments.md) | PCI DSS v4.0.1 Requirements 7.2.5, 7.2.5.1, 8.6.1, 8.6.2, 8.6.3, 9.2.1.1 |
| Energy, utilities, critical infrastructure (OT) | [07-energy-utilities-ot.md](07-energy-utilities-ot.md) | NERC CIP-007-6 R5, CIP-004, CIP-010; IEC 62443-3-3 (SR 1.2, 1.3, 1.5, 2.1, 2.8), IEC 62443-4-2, IEC 62443-4-1 |
| European Union organizations | [08-european-union.md](08-european-union.md) | NIS2 Directive (EU) 2022/2555 Article 21(2)(d), (e), (g), (h), (i) and 21(3); GDPR Article 32; ISO/IEC 27001:2022 Annex A (5.17, 8.2, 8.5); Cyber Resilience Act (EU) 2024/2847 (Annex I) |

The core requests in every letter:

1. a gMSA as a supported identity for every XProtect service, in the installer, the Server
   Configurator and every upgrade;
2. a supported, scriptable "change service account" operation, with rollback;
3. registration (`ServerConfigurator /register` and the component client secrets) that works with a
   gMSA and reports completion reliably;
4. documented least-privilege rights per service, so no service identity needs an administrator role;
5. Kerberos first: documented SPNs, AES-only encryption types, and no NTLM fallback required;
6. documentation of the Mobile Server's and the IIS components' identities;
7. audit logging of service authentication and of service-account changes;
8. gMSAs in Milestone's test and support matrix, with a published support statement.

Requests where XProtect may already behave as asked are phrased "confirm and document" rather than
stated as a gap.

## Customizing a letter

1. **Fill every `[BRACKETED]` placeholder.** Organization, contact, address, date, product tier and
   version, deployment size, Milestone partner or reseller, Care agreement number, the driver (audit,
   assessment, policy or contract) and its date, and the date by which a response is wanted. Where a
   placeholder offers choices (`[a / b]`), keep one. Search for `[` before sending.
2. **Delete what does not apply.** Remove services the product tier does not have, requests already
   met in the installed version, and any framework the organization is not measured against. Keep
   the numbering continuous.
3. **Check the framework references.** Confirm each cited control against the edition the
   organization is assessed on. Whether a framework applies, and the system's categorization, are the
   organization's decisions; the letters state them as placeholders where they vary.
4. **Attach evidence, if useful.** gmsactl's `assess` command writes a change-management report
   (`<ms>.change-report.md`) and an account-usage audit without changing anything. Either shows
   Milestone the current service accounts and the work involved. Review attachments for host names,
   account names and addresses before sending, and remove anything that should not leave the
   organization.
5. **Replace `[link to tool repository]`** with this repository's address, or delete the sentence.
6. **Remove the template note** at the top of the letter.

## Sending

Send the letter through the channel Milestone already knows the organization by:

- the Milestone account manager, if one is assigned;
- the Milestone partner or reseller, asking that it be logged as a feature request;
- a Milestone support case, asking that it be forwarded to product management.

Copy the partner and the account manager. Ask for a written answer on the roadmap and a named contact.
A request from several customers in the same segment carries more weight than one, so sharing the
letter with peer organizations is worthwhile.

See also [../SECURITY-FRAMEWORKS.md](../SECURITY-FRAMEWORKS.md) for what converting XProtect services to
gMSAs addresses in each framework.
