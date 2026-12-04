# Changelog

Release notes of the Threat Brief content pack, newest first.

## 1.3.0

### Installer

- **Cortex XDR.** The installer now recognises the product of the tenant, Cortex XSIAM or Cortex XDR, and installs on both.
- **Detection of what the tenant can take.** It reads the license and calls each feature once (correlation rules, BIOC rules, YARA rules, XQL library, dashboards, scheduled jobs), then tells for every Threat Brief component whether it can be deployed, and why not when it cannot.
- **Choice of components.** You choose what to deploy: correlation rules, BIOC rules, YARA rules and scan, XQL library, weekly review, alert enrichment, datasets, dashboards, indicator feed, reputation commands. Everything the tenant can take is ticked by default; on an update, what is deployed today. Only the instances and the jobs your selection needs are created, and each component comes with what keeps it up to date.
- A component you untick on a later run stops being updated: its Threat Brief job is removed and its switch is turned off. Rules and data already on the tenant are never deleted.
- **Dashboards imported by the installer**, with the public API of the tenant. The manual import stays available as a fallback.

### Integrations

#### Threat Brief Detection Manager

- New setting *Keep the Threat Brief correlation rules up to date* (`sync_correlations`), on by default, next to the existing switches for BIOCs, the XQL library and YARA rules. Turned off, correlation rules are neither created, updated nor removed, and a query refused as a BIOC is not turned into a correlation rule.

#### Threat Brief Event Collector

- New command `threatbrief-collect`, for tenants where the platform does not schedule the collector (Cortex XDR): it collects the new rows of every stream into the Threat Brief datasets. Run by the job *Threat Brief - Data Collection*, which the installer creates on Cortex XDR only.

### Playbooks

#### New: Threat Brief - Data Collection

- Hourly job for Cortex XDR. Not used on Cortex XSIAM, where the collector runs by itself.

## 1.2.4

### Integrations

#### Threat Brief Detection Manager

- **YARA scan with Threat Brief rules.** New command `threatbrief-yara-scan`: an analyst starts an on-demand YARA scan with the Threat Brief rules of the tenant on the endpoints he names, by host name or endpoint ID. The command picks the rules (all of them, the last N days, or by name), leaves out the endpoints that cannot run a YARA scan (not Windows, agent older than 9.4, not connected) and says why, then calls the documented Cortex XSIAM API. It returns the action ID.
- Only rules that carry the Threat Brief marker are run. A scope is required: give the folders to scan, or `full_scan=true` to scan the whole file system; more than 100 endpoints need `confirm=true`; `dry_run=true` shows what would be scanned and starts nothing.
- New command `threatbrief-yara-scan-abort` stops a running scan.
- **The pack still never starts a scan by itself**: no job and no playbook of the pack calls these commands.
- To use them, the Cortex XSIAM API key of the instance needs *Response > Action Center > View/Edit*. Without it nothing else changes: the command answers with the missing permission.

### Dashboards

- Dashboards 1.3.0: the SecOps dashboard gains *YARA scan matches, Threat Brief rules (30 days)*, the files matched by a Threat Brief rule during a YARA scan (dataset `xdr_yara_scan_data`). A click on a row hunts the file hash in `xdr_data`.

## 1.2.3

### Integrations

#### Threat Brief Detection Manager

- **YARA rules.** The Detection Manager now keeps the Threat Brief YARA rules of the last 90 days in Detection Rules, YARA: a rule is created, replaced when Threat Brief changes it, removed when Threat Brief withdraws it. A YARA rule does nothing by itself: it is only used when you run a YARA scan and select it, and the pack never starts a scan. On by default, like the XQL library; the parameter *Keep the Threat Brief YARA rules up to date* turns it off.
- A Threat Brief YARA rule carries `tb = "<id>:<signature>"` in its `meta` section. A rule you edited, and any YARA rule without this marker, is never replaced nor removed: it is reported.
- **New pack version notice.** The daily sync and the weekly review now report when a newer Threat Brief pack exists, with the installed and the available version. Before this version only new dashboards were announced.
- The Detection Manager sends its pack version to tlpclear.fr in its `User-Agent` header, with the calls it already makes. Nothing else about the tenant is sent.

### Installer

- **Update mode.** Run on a tenant where Threat Brief is already installed, the installer replaces the pack and keeps what is yours: every setting and key of the four instances, the jobs with their schedule and owner, the rules. The Threat Brief sign-in (step 2) is then optional. A parameter added by the new version takes its default value.
- An older pack is never installed over a newer one.
- The installed dashboards version is recorded when you confirm the import, and the dashboards step tells you when there is nothing to import.
- Repair: when an instance does not pass its test, *Write the connection settings again* replaces the Threat Brief key, the URLs and the tenant key of an existing instance. Earlier versions left a stored key in place when the installer was run again.

## 1.2.2

### Integrations

#### Threat Brief Detection Manager

- Correlation rules and BIOCs now carry their MITRE ATT&CK tactics and techniques (up to three techniques), in the labels Cortex XSIAM uses: for example `TA0002 - Execution` and `T1059.004 - Command and Scripting Interpreter: Unix Shell`.
- Existing Threat Brief rules are completed at the next sync: disabled correlation rules are updated, disabled BIOCs are recreated, and **enabled correlation rules get the MITRE mapping only**, their query, state and other settings unchanged. Enabled BIOCs are reported as *mitre_pending* with their techniques: the API cannot update a BIOC in place, and recreating it would lose its exceptions. A mapping an analyst set with other techniques is kept.
- The five core rules use the same labels (`T1071.004 - Application Layer Protocol: DNS`).
- The MITRE mapping also reaches existing correlation rules whose data source the tenant no longer collects: XSIAM accepts updates of such rules, only the creation of a new rule waits for its dataset.
- The XQL library sync sends only new or changed queries, five at a time. XSIAM validates each query on insert (about two seconds each), so the previous batches of fifty could exceed the 60 second API timeout and stop the sync.

## 1.2.1

### Integrations

#### Threat Brief Detection Manager

- A rule withdrawn upstream whose query an analyst edited is now kept as is and reported as modified locally. It was deleted when disabled, or disabled when enabled, as if it were untouched.

### Pack

- The pack author is now **Threat Brief**.

## 1.2.0

### Integrations

#### New: Threat Brief Reputation

- Answers `!ip`, `!domain`, `!url`, `!file`, `!email` and `!cve`, and the automatic indicator enrichment, with the Threat Brief view of the indicator: action, score (block = Bad, hunt = Suspicious, info = None), context, campaigns, actors and source articles.
- Local lookup in the Threat Intel Management (indicators of the Threat Brief Feed): no searched value leaves the tenant. No API key.

#### Threat Brief Feed

- Removed the **Indicator Reputation** parameter: it overrode the score of every indicator (block indicators were imported as Suspicious). The score now always follows the Threat Brief action.

### Dashboards (installer, version 1.2.0)

- Colors per severity, action, verdict and domain; maps, pies and bars.
- Headline numbers and charts filtered on the Threat Brief date of the item, not on the ingestion time.
- Tables of the latest edition or letter show that edition only.

#### Threat Brief Detection Manager

- Rules written with `config case_sensitive = false` on `xdr_data` are now delivered as BIOCs (real time on endpoint events) instead of correlation rules: Threat Brief translates them into `lowercase()` comparisons, which a BIOC accepts. A query the tenant still refuses as a BIOC stays a disabled correlation rule.
- A rule that changes kind replaces its old object only if it is disabled and unmodified; an enabled or edited one is left as is and reported in the review.

## 1.1.0

### Integrations

#### New: Threat Brief Detection Manager

- Keeps the Threat Brief correlation rules, XQL BIOCs and XQL library queries of the tenant up to date. Everything is created disabled; enabled or locally modified rules are never changed.
- Weekly review of the Threat Brief rules (alerts, false positives, noisy and broken rules, upstream updates).
- Hourly enrichment of Threat Brief alerts.

### Playbooks

#### New: Threat Brief - Detection Sync, Detection Review, Alert Enrichment

Run by the jobs the Threat Brief installer creates.

### Removed

- Parsing rules, dashboards and correlation rules are no longer shipped in the pack: custom packs cannot install them. Array fields are parsed at query time, the dashboards are imported once by the installer and the correlation rules are created by the Detection Manager.

## 1.0.0

First release.
