# Dashboards

[Back to README](../README.md)

Four dashboards, 50 widgets, built on the Threat Brief datasets (two widgets also read a Cortex dataset: `koi_koi_raw` and `xdr_yara_scan_data`). They are delivered as one file, `ThreatBrief_Dashboards_<version>.json`, imported by the installer with the public API of the tenant (`/public_api/v1/dashboards/insert`), on Cortex XSIAM and on Cortex XDR. You can also import the file by hand in **Dashboards & Reports, Dashboard Manager, Import**.

## Drill-downs

46 widgets open something when you click a bar, a slice, a cell or a row:

- **an XQL search** (36 widgets), in a new tab, with the time frame of the widget and the value you clicked: the day and the severity of a stacked bar, the actor of a row, the country of a map;
- **the Threat Brief article** (10 widgets), on tlpclear.fr, for the tables of the latest edition.

Indicator tables also offer a hunt: the clicked indicator searched in your endpoint events (`xdr_data`).

## Threat Brief - SecOps

For the SOC: what to block and hunt, what to patch first, the essentials of the day with their SOC actions, the new detection rules.

| Widget | Drill-down |
| --- | --- |
| IOCs to block, IOCs to hunt | XQL |
| Exploited CVEs (7 days), CISA KEV overdue | XQL |
| New detection rules (7 days) | XQL |
| Vigilance level (30 days), News by severity (14 days) | XQL |
| Active IOCs by verdict, Active IOCs by type and action | XQL |
| Top CVEs by Threat Brief risk | XQL |
| Indicators to block | XQL, and hunt in `xdr_data` |
| Essentials of the latest edition, Vigilance today, CISA KEV due dates, Articles and SOC actions (latest edition) | Threat Brief article |
| YARA scan matches, Threat Brief rules (30 days) | Hunt the file hash in `xdr_data` |

*YARA scan matches* lists the files matched by a Threat Brief YARA rule during an on-demand YARA scan (dataset `xdr_yara_scan_data`). It stays empty until a scan is run; YARA scans need Windows endpoints with agent 9.4 or later.

## Threat Brief - Exec

For management: headline numbers, the threat landscape at a glance, the 60-second summary, decisions to take, deadlines, compliance and upcoming events.

| Widget | Drill-down |
| --- | --- |
| Critical and high news (7 days), Exploited vulnerabilities (30 days) | XQL |
| Deadlines within 7 days, Decisions proposed (7 days) | XQL |
| News by severity (14 days), Threats by domain (30 days) | XQL |
| Countries targeted (30 days), Sectors exposed (30 days) | XQL |
| In 60 seconds, Decisions to take (latest letter), Agenda | Threat Brief article |
| Key figures (latest letter), Upcoming deadlines, Compliance (30 days) | none |

## Threat Brief - CTI

The threat landscape: ransomware claims, actors, malware, ATT&CK techniques, cited CVEs and source coverage.

| Widget | Drill-down |
| --- | --- |
| Ransomware claims (7 days), Active ransomware groups (30 days), Victim countries (30 days), CVEs cited (30 days) | XQL |
| Ransomware claims per day (30 days), Top ransomware groups (30 days) | XQL |
| Claims by victim country, Claims by victim sector (30 days) | XQL |
| Top ATT&CK techniques (30 days), Actors and malware, Source coverage (30 days) | XQL |
| Most cited CVEs | Threat Brief article |

Ransomware claims come from public leak site monitoring (ransomware.live) and are shown as claims, not as confirmed incidents.

## Threat Brief - Agentic & Supply chain

Malicious or compromised software artifacts: packages, IDE and browser extensions, MCP servers, AI agents and models; and their presence on endpoints seen by Cortex AES.

| Widget | Drill-down |
| --- | --- |
| Artifacts reported (30 days), To block, To review, AI agents and models | XQL |
| Artifacts by type, Artifacts by type and status | XQL |
| Reported artifacts | Threat Brief article |
| Reported artifacts installed on endpoints (Cortex AES) | Threat Brief article |

The last widget needs Cortex AES inventories on the tenant; without them it stays empty.

## Time frames

Rows are timestamped when they are written (`_time` = ingestion), while the dashboards count items by their Threat Brief date (`edition_date`). The widgets therefore query a wider window than the period they display, and tables of the latest edition keep only that edition. Leave the dashboard time picker on its default.

## Updates

A new dashboards version is announced by the weekly review. Run the installer again and click **Import the dashboards** at step 6. Each dashboard description ends with its version, `(Threat Brief dashboards x.y.z)`: after the import, check that the four dashboards show the new one. A dashboard you edited in the UI may not be replaced by the import; if an older copy remains, delete it and import again.
