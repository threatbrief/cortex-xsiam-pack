# Changelog

Release notes of the Threat Brief content pack, newest first.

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
