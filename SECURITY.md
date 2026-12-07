# Security policy

## Reporting a vulnerability

Report a suspected vulnerability privately through this repository's **Security** tab
("Report a vulnerability"). Do not open a public issue for it. Include the gmsactl version
(shown at the top of every run, and in the release zip name), what was run, and what was observed.

Do not attach logs or a support bundle to a public issue. The support bundle (`gmsactl support`)
replaces organization identifiers with tokens, but local folder names outside a user profile are
not replaced. Review its files before sharing them with anyone.

## What gmsactl changes

gmsactl changes Active Directory (groups, gMSAs, SPNs, delegated rights), Windows services, user
rights, file and share permissions, and Milestone XProtect roles. Every change is journaled in the
work folder, and `rollback` restores hosts that a failed conversion left stopped. Run `assess` and
`apply -DryRun` first, and present the change-management report (CHANGE-MANAGEMENT.md) to the
change board before any production change.

gmsactl makes no direct write to the Milestone databases: VMS role changes go through Milestone's
MilestonePSTools module. The conversion worker (`worker/apply-gmsa-deltas.ps1`) contains SQL steps that
run only when the worker is used on its own without `-NoVmsAdmin`; gmsactl always passes it.

## Credentials

gmsactl never writes a password to disk or to a log. Accounts are asked for at the console when
needed and kept in memory only for the run.

## Verifying a release

Each release has a `.sha256` file. Compare it with the zip before use:

    (Get-FileHash .\gmsactl-<version>.zip -Algorithm SHA256).Hash
