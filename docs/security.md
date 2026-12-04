# Security guarantees

[Français](security.fr.md) · [Back to README](../README.md)

The design rule is simple: **the tenant pulls, Threat Brief never reaches in**. This page lists what that means in practice, and the limits.

## Network

| Flow | Direction | Authentication |
| --- | --- | --- |
| Datasets, indicators, rules | Tenant to `https://tlpclear.fr`, HTTPS | `tbk_` key, `Authorization: Bearer` |
| Rule management, alert comments | Tenant to its own public API | Cortex XSIAM key stored in the Detection Manager instance |
| Installer | Your computer to the tenant API and to `tlpclear.fr` | The keys you type in the assistant |

- tlpclear.fr **never connects to a tenant** and stores **no Cortex XSIAM key**. There is no webhook, no push, no remote command.
- Inbound traffic to your tenant: none.
- The Event Collector, Feed and Detection Manager honor the *Trust any certificate* and *Use system proxy* settings of their instance. Leave certificate checking on.

## Detection rules

- Every rule is **created disabled**. Nothing in the pack ever enables a rule.
- An **enabled** rule is never updated: a new version upstream is only reported (*update available*). The single exception is metadata: an enabled correlation rule without MITRE ATT&CK mapping receives it, and nothing else.
- A rule whose **query you edited** is never updated, disabled or deleted: it is yours, and it is only reported (*modified locally*).
- Objects without the Threat Brief marker (your own rules) are never read, changed or deleted.
- Two cases **disable** an enabled correlation rule, never more: the rule was withdrawn upstream (it is disabled, not deleted), or the false positive threshold, only if you turn on `auto_disable_noisy` (off by default).
- Rules are experimental and must be tested before you enable them. See [detection-rules.md](detection-rules.md).

## Your data stays in your tenant

- Reputation lookups (`!ip`, `!domain`…) read the local Threat Intel Management. **The values you look up are never sent to tlpclear.fr.**
- Alert enrichment runs XQL in your tenant and writes a comment on your alert. Nothing about the alert leaves the tenant.
- tlpclear.fr only sees, per key: which endpoint was called, when, and how many rows were returned (kept 90 days), plus the IP address of the caller in its web server logs (14 days). From pack 1.2.3 the Detection Manager also sends its pack version (`User-Agent: ThreatBrief-Pack/<version>`), kept with the key to know which versions are in use.
- **The pack is never updated remotely.** tlpclear.fr publishes the latest version number; the integration reports it and an administrator runs the installer. No integration downloads or installs code.

## No false indicators from the source

Threat Brief content links to tlpclear.fr and to source articles everywhere. To keep these links from becoming indicators with the verdict of what they describe:

- every command output of the pack sets `ignore_auto_extract`;
- the installer adds `tlpclear.fr` to the indicator exclusion list (domain, and a regex for its URLs).

## Keys

| Key | Where it is stored | Advice |
| --- | --- | --- |
| `tbk_` (Threat Brief) | Hashed (SHA-256) on tlpclear.fr; in clear in the three instances that call tlpclear.fr | One key per tenant; an expiry date; revoke it on tlpclear.fr/account when a tenant goes away |
| Cortex XSIAM key | The Detection Manager instance | A dedicated key and role, limited to detection rules, BIOCs, YARA rules, the XQL library, XQL queries and alert updates if your tenant allows it (without YARA rules in the role, the sync reports that it leaves them aside and does the rest); add *Response > Action Center > View/Edit* only if analysts start YARA scans with `threatbrief-yara-scan`; an expiry date |

Instance credentials are stored by Cortex XSIAM like any integration credential and are not shown back in the UI.

## The installer

- Listens on **127.0.0.1 only**, on a random port, and every request must carry a **random session token** (in the link it opens). Another user or a web page cannot drive it.
- Uses the **Python standard library only**: no dependency to download, nothing installed on your computer.
- **Published with its SHA-256**, in the GitHub release (`SHA256SUMS`) and on tlpclear.fr/account. The source is in this repository (`installer/`); the build embeds the pack zip and the dashboards file, and can be reproduced (see [development.md](development.md)).
- Keys live in the memory of the process and are masked in its log. Nothing is written to disk.
- Every step checks before it acts, and can be run again.

## The content

Threat Brief content is TLP:CLEAR: public, shareable without restriction. It comes from open sources and automated enrichment, and may contain errors. Read the Threat Brief article (`tb_url`) before any automatic response, especially blocking.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md).
