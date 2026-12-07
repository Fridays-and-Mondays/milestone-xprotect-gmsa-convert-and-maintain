# Security frameworks: what gMSA conversion addresses

Converting Milestone XProtect services from user accounts to per-host group Managed Service Accounts
(gMSAs) changes five properties of the service identities. This page maps those properties to common
security frameworks. It is an informative cross-reference, not an assessment. Whether a framework
applies, how a system is categorized, and how each control is met are each adopter's decision.

## What changes

| Property | Before (domain user account) | After (gMSA, as gmsactl sets it up) |
|---|---|---|
| **No static password** | A password chosen by a person, stored and typed into each service | No password known to anyone; Active Directory generates it |
| **Automatic rotation** | Changed by hand, if at all | Changed by Active Directory, every 30 days by default |
| **No interactive use** | The account can log on to any computer that allows it | Only the hosts in its retrieval group can obtain the password; a gMSA cannot be used for interactive logon |
| **Least privilege** | Often local administrator, VMS Administrators role, broad storage rights | One gMSA per host; storage rights copied from the old account per path; failover servers in a VMS role with Management Server Connect only; the Mobile Server's identity in a role with Connect, Read and Edit; no VMS administrator |
| **Kerberos with AES** | SPNs often missing or on the wrong account, so clients fall back to NTLM; RC4 tickets where encryption types are unset | VideoOS SPNs moved to the gMSA; gMSA encryption types set to AES (AES256 only by default); NTLM fallback measured with `gmsactl ntlm` |

Supporting properties: the account-usage audit and `retire` give an inventory of service accounts and
their use; the plan's change-management report and the journal record every change; `rollback` and
`verify` support controlled change.

Not addressed by gmsactl: the Management Server and the services on its host are not converted (see
README), and XProtect's own support for gMSAs is not established by Milestone. The letters in
[feature-request-letters/](feature-request-letters/README.md) ask Milestone for that.

## Cross-reference

| Framework | Static password removed, rotation | No interactive use | Least privilege | Kerberos / AES, no NTLM | Inventory, audit, change control |
|---|---|---|---|---|---|
| CIS Critical Security Controls v8 | 5.2 Use unique passwords | 4.7 Manage default accounts | 5.4 Restrict administrator privileges; 6.8 Role-based access control | 3.10 Encrypt sensitive data in transit | 5.5 Inventory of service accounts; 8.2 Collect audit logs |
| ISO/IEC 27001:2022 Annex A | 5.17 Authentication information | 8.5 Secure authentication | 5.18 Access rights; 8.2 Privileged access rights | 8.5 Secure authentication; 8.24 Use of cryptography | 5.16 Identity management; 8.15 Logging; 8.32 Change management |
| NIST SP 800-53 Rev. 5 | IA-5, IA-5(1) Authenticator management | AC-2 Account management | AC-6 Least privilege | IA-2 Identification and authentication; IA-9 Service identification and authentication; SC-13 Cryptographic protection | AC-2; AU-2 Event logging; AU-12 Audit record generation; CM-3 Configuration change control; CM-6 Configuration settings |
| NIST SP 800-171 Rev. 2 (CMMC Level 2) | 3.5.10 Cryptographically protected passwords | 3.5.1, 3.5.2 Identify and authenticate processes | 3.1.5 Least privilege | 3.5.2 | 3.3.1 Audit records; 3.4.2 Security configuration settings |
| DISA Windows Server STIG | Removes manually managed application account passwords (length and change rules) | Service accounts not used interactively | Service accounts out of local Administrators | Kerberos limited to AES; NTLM restricted | Audit logon events |
| FBI CJIS Security Policy | Identification and Authentication: authenticator management | Identification and Authentication | Access Control: least privilege | Identification and Authentication | Auditing and Accountability |
| HIPAA Security Rule (45 CFR) | 164.308(a)(5)(ii)(D) Password management | 164.312(a)(2)(i) Unique user identification | 164.312(a)(1) Access control | 164.312(d) Person or entity authentication | 164.312(b) Audit controls |
| PCI DSS v4.0.1 | 8.6.2 Not hard-coded; 8.6.3 Protected against misuse and changed | 8.6.1 Interactive use managed | 7.2.5 Least privilege for system and application accounts | 8.3.2 Strong cryptography for authentication factors | 7.2.5.1 Access review; Requirement 10 Log and monitor all access |
| NERC CIP | CIP-007-6 R5 password management for generic and shared accounts | CIP-007-6 R5 | CIP-004 access management | No direct requirement (CIP-007-6 R5 covers passwords, not cryptography) | CIP-007-6 R5 account inventory; CIP-010 change management |
| IEC 62443-3-3 (and 4-2) | SR 1.5 Authenticator management | SR 1.2 Software process and device identification and authentication | SR 2.1 Authorization enforcement | SR 1.2; SR 4.3 Use of cryptography | SR 1.3 Account management; SR 2.8 Auditable events |
| NIS2 Directive Art. 21(2) | (g) Basic cyber hygiene | (i) Access control | (i) Access control | (h) Cryptography | (e) Acquisition, development and maintenance |
| GDPR | Art. 32 Security of processing | Art. 32 | Art. 32 | Art. 32 | Art. 32 |

Control numbers and titles were checked in December 2026 against: CIS Controls v8; ISO/IEC
27001:2022 Annex A (titles as in ISO/IEC 27002:2022); NIST SP 800-53 Rev. 5; NIST SP 800-171 Rev. 2 (the
edition CMMC Level 2 assesses under 32 CFR Part 170); 45 CFR 164.308 and 164.312; PCI DSS v4.0.1;
NERC CIP-007-6, CIP-004-7 and CIP-010-4 (CIP-007-7, approved by FERC Order No. 919 in 2026,
replaces CIP-007-6 on its effective date); IEC 62443-3-3:2013; Directive (EU) 2022/2555; Regulation (EU) 2016/679; and the CJIS
Security Policy policy-area names (cited without a version or section number; v6.x restructures
sections to follow NIST SP 800-53). The mappings themselves are informative. Confirm each against the
edition the organization is assessed on.
