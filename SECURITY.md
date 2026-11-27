# Security policy

## Reporting a vulnerability

Please report vulnerabilities in the pack, the installer or the Threat Brief API privately, by email to **brief@tlpclear.fr**, with "security" in the subject. Do not open a public issue for a vulnerability.

Include what you found, how to reproduce it, and its impact. You will get an answer within five working days. Please give us a reasonable delay to fix the issue before any publication.

## Supported versions

Only the latest release is supported. The installer upgrades an existing installation in place.

## Scope

| In scope | Out of scope |
| --- | --- |
| The content pack (integrations, playbooks) | Cortex XSIAM itself: report to Palo Alto Networks |
| The installer | The accuracy of the threat intelligence content: write to the same address, without "security" |
| The Threat Brief API on tlpclear.fr (`/api/v1/xsiam/*`, accounts, keys) | Denial of service and volume testing |

The security design of the pack is described in [docs/security.md](docs/security.md).
