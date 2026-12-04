# Detection rules and the Detection Manager

[Back to README](../README.md)

The Threat Brief Detection Manager keeps the Threat Brief detection content of your tenant up to date. It **never enables anything**: every object is created disabled, and enabling a rule stays an analyst decision.

## What it manages

| Object | Name | When |
| --- | --- | --- |
| Correlation rule | `TB - <title>` | Rules that need scheduled XQL: several datasets, aggregations, joins, non-endpoint data |
| BIOC (XQL) | `TB - <title>` | Simple rules on endpoint events (`xdr_data`), evaluated in real time |
| XQL library query | `TB XQL - <title>`, tag `ThreatBrief` | Every rule, for hunting by hand |

The source is the list of current Threat Brief rules served by `/api/v1/xsiam/rules`: the five core rules of the pack (connection to a Threat Brief IP, DNS query for a Threat Brief domain, process with a Threat Brief hash, reported software artifact installed, exploited CVE present on assets) and the daily rules of the last 30 days (`daily_days`).

### Correlation rule or BIOC

tlpclear.fr decides the target of each rule. A rule on `xdr_data` with simple filters becomes a BIOC. Case-insensitive rules (`config case_sensitive = false`) are translated for that purpose into `lowercase()` comparisons, which a BIOC accepts. If the tenant still refuses the query as a BIOC, the Detection Manager creates the same rule as a disabled correlation rule and reports it as `fallback_to_correlation`. Turn the parameter `sync_bioc` off to get correlation rules only.

Correlation rules are created with: schedule every hour, search window 1 hour, alerts in the `alerts` dataset named after the rule, suppression 24 hours, field mapping AUTO (CUSTOM when the dataset refuses AUTO). BIOC severity is capped at High, the highest a BIOC accepts.

### MITRE ATT&CK

Each rule carries its tactics and techniques, up to three techniques, in the labels of the Cortex XSIAM matrix: `TA0002 - Execution`, `T1059.004 - Command and Scripting Interpreter: Unix Shell`. Threat Brief maps its ATT&CK identifiers with ATT&CK Enterprise 17.1, the matrix the console shows. A technique revoked since then points to its replacement, and a technique added later keeps its name, with its tactics brought back to the 17.1 matrix (*Stealth* and *Defense Impairment* become *Defense Evasion*).

The sync also completes the rules created before pack 1.2.2: see the lifecycle table. A mapping you set yourself with other techniques is never replaced.

### Ownership marker

Each object carries a marker in its description (correlation rules) or its comment (BIOCs): `[tb:<rule id>:<content signature>:<query hash>]`. **Objects without this marker are never read, changed or deleted.** Your own rules, and copies you make of Threat Brief rules, are outside its reach.

## Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Disabled: published upstream,<br/>created by the sync
    Disabled --> Disabled: new version upstream:<br/>updated in place
    Disabled --> Enabled: analyst enables it
    Enabled --> Enabled: new version upstream:<br/>left as is, flagged
    Disabled --> Edited: analyst edits the query
    Enabled --> Edited: analyst edits the query
    Edited --> Edited: never changed again,<br/>flagged in the review
    Disabled --> [*]: withdrawn upstream:<br/>deleted
    Enabled --> Disabled: withdrawn upstream<br/>(correlation rule)
```

What the daily sync does with each Threat Brief object:

| State on the tenant | New version upstream | Rule withdrawn upstream |
| --- | --- | --- |
| Disabled, query untouched | Updated (a BIOC is deleted and recreated: the API refuses BIOC updates) | Deleted |
| Enabled, query untouched | **Not changed.** Reported as *update available* | Correlation rule: **disabled** (kept, not deleted), reported as *disabled_retired*. BIOC: left enabled, reported for review |
| Query edited by an analyst | **Not changed**, reported as *modified locally* | Not changed (the edit makes it yours) |
| MITRE missing or in older labels | Disabled correlation rule: updated. Disabled BIOC: recreated. **Enabled correlation rule: MITRE only** (query, state and settings unchanged). Enabled BIOC: not changed, reported as *mitre_pending* with its techniques to add by hand | |
| Rule moves from correlation to BIOC, or back | The old object is replaced only if it is disabled and untouched; otherwise it stays and is reported | |

Two situations, and only these, can disable a rule that an analyst enabled:

1. **The rule was withdrawn upstream** (a correlation rule that no longer applies, for example after a false positive report). It is disabled, never deleted, so you keep its history and can re-enable it.
2. **The false positive threshold**, only if you turn on `auto_disable_noisy` (off by default): see the review below.

Nothing ever enables a rule.

### Data sources the tenant does not collect

A rule that queries a dataset your tenant does not have is not created; the sync reports it as *waiting for data source* and creates it on its own once the dataset exists. A rule refused because a field is unknown on your tenant is reported as *not applicable*, not as an error.

## YARA rules

On by default, like the XQL library. *Keep the Threat Brief YARA rules up to date* (`sync_yara`) on the Detection Manager instance turns it off; the rules already on the tenant then stay as they are.

Threat Brief publishes a YARA rule when a source describes a file artefact (a loader, a web shell, a trojanised package). The sync keeps the rules of the last 90 days in **Detection Rules, YARA**, named `TB_<date>_<subject>`. A YARA rule does nothing by itself: Cortex XSIAM uses it when you run a scan (**YARA, Scan Results, Scan**) and select it, with the endpoints and the scope you choose. The pack never starts a scan.

Cortex XSIAM has no update call for a YARA rule and rewrites the text it stores (comments and `import` lines removed, layout changed). The sync therefore marks each rule in its `meta` section, `tb = "<id>:<signature>"`, and computes the signature on a form of the rule that ignores layout and comments.

| State on the tenant | New version upstream | Rule withdrawn upstream, or older than 90 days |
| --- | --- | --- |
| Threat Brief rule, untouched | Replaced (deleted and created again) | Deleted |
| Threat Brief rule you edited | **Not changed**, reported as *modified locally* | Not changed (the edit makes it yours) |
| A rule of yours with the same name, without the marker | **Not changed**, reported as an error | |
| Any other YARA rule | Never read, changed or deleted | |

A failure of the YARA calls is reported in the sync and never stops the rest of it.

### Run a YARA scan with Threat Brief rules

From pack 1.2.4 an analyst can start the scan from the War Room, without looking up rule IDs:

```
!threatbrief-yara-scan hostnames="WS-0142,WS-0177" days=7 scope_type=include scope_paths="C:\Users,C:\ProgramData"
```

| Argument | Meaning |
| --- | --- |
| `hostnames`, `endpoint_ids` | The endpoints to scan. One of the two is required. |
| `rules` | Rule names or parts of names. Empty: every Threat Brief rule of the tenant. |
| `days` | Only the rules published in the last N days. |
| `scope_type`, `scope_paths` | `include` or `exclude`, with up to 50 Windows paths (`C:\Users`, `%WINDIR%\System32`, `*.exe`). |
| `full_scan` | `true` to scan the whole file system. Required when no scope is given: a full scan is never started by omission. |
| `confirm` | `true` to scan more than 100 endpoints. |
| `scan_name` | Name shown in the Action Center. Default: *Threat Brief* and the date. |
| `dry_run` | `true` lists the rules and endpoints and starts nothing. |

What the command does and does not do:

- It runs **only** rules that carry the Threat Brief marker, never another YARA rule of the tenant.
- It leaves out the endpoints that cannot run a YARA scan (not Windows, agent older than 9.4, not connected) and lists them with the reason. Cortex XSIAM limits one scan to 500 rules and 2,000 endpoints, and runs one YARA scan per endpoint at a time.
- It returns the action ID. Follow the scan in **Action Center**; read the matches in the dataset `xdr_yara_scan_data` or in the SecOps dashboard; stop it with `!threatbrief-yara-scan-abort action_id=<id>`.
- **No job and no playbook of the pack calls it.** A scan reads the disks of the endpoints: it stays an analyst's decision.

The Cortex XSIAM API key of the Detection Manager instance needs *Response > Action Center > View/Edit* for these two commands. Leave the permission out if you do not want scans started from the pack: the sync, the review and the enrichment do not use it.

## Weekly review

The job **Threat Brief - Detection Review** writes a report in its War Room every Monday:

| Section | Content |
| --- | --- |
| Enabled | Each enabled Threat Brief rule with its alerts and false positives over 7 days |
| Noisy | Rules above `noisy_hits` alerts in 7 days (default 1,000) |
| False positives | Rules with at least `fp_min` alerts closed as false positive (default 5) and a false positive rate above `fp_rate` (default 0.5) |
| Auto-disabled | Correlation rules disabled for false positives, only when `auto_disable_noisy` is on |
| Broken | Queries the tenant no longer accepts. Up to 25 queries are validated per run; a valid query is not checked again until it changes. |
| Not applicable | Rules whose data source the tenant does not collect |
| Info | Counts, a notice when new dashboards exist upstream (compared with the `dashboards_version` of the instance), and a notice when a newer pack exists (installed and available version). The daily sync reports the same pack notice as *pack update* |

## Alert enrichment

The job **Threat Brief - Alert Enrichment** runs every hour. For each new alert of a Threat Brief rule (name starting with `TB - ` or `Threat Brief - `), it looks up the remote IP, DNS name, domain, file hashes and CVE of the alert in the Threat Brief datasets, and adds a comment to the alert: action, score, consensus verdict, VirusTotal and WildFire verdicts, primary source and link to the Threat Brief article. Each alert is commented once.

## Commands

| Command | Arguments | Use |
| --- | --- | --- |
| `threatbrief-sync-detections` | `dry_run` | Run the sync now. `dry_run=true` reports what would change without touching anything. |
| `threatbrief-review-detections` | `days` | Run the review on a custom period. |
| `threatbrief-enrich-alerts` | `hours` | Enrich the alerts of the last hours. |

## Parameters

| Parameter | Default | Effect |
| --- | --- | --- |
| Threat Brief URL and API key | `https://tlpclear.fr` | Source of the rules |
| Cortex XSIAM API URL and API key ID | | Used from the tenant to the tenant API to manage rules, BIOCs, the library and alert comments |
| `daily_days` | 30 | Daily rules older than this are withdrawn |
| `sync_bioc` | true | Create BIOCs for simple endpoint rules; otherwise correlation rules only |
| `sync_library` | true | Keep the `TB XQL - ` library queries up to date |
| `sync_yara` | true | Keep the Threat Brief YARA rules up to date in Detection Rules, YARA (see below) |
| `noisy_hits`, `fp_rate`, `fp_min` | 1000, 0.5, 5 | Review thresholds |
| `auto_disable_noisy` | false | Disable an enabled correlation rule above the false positive threshold |
| `dashboards_version` | written by the installer | Installed dashboards version, for the update notice |

## Rule quality and license

Threat Brief rules are **experimental**. They are written from public reporting, validated for syntax and data source, but not tested on your environment. Test them before you enable them, and keep the suppression settings. Threat Brief rules are under the Detection Rule License 1.1; third-party rules keep their author, license and source link, in the rule description and in the `threatbrief_detections_raw` dataset (`external_author`, `external_license`, `external_url`).
