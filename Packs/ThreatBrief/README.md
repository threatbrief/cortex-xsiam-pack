Threat Brief is a daily cyber threat intelligence edition published on [tlpclear.fr](https://tlpclear.fr) (TLP:CLEAR), in French and English. This pack brings every element of the editions into Cortex XSIAM, field by field, so that dashboards, correlation rules and hunting queries work without any reformatting.

## What does this pack do?

- Collects five datasets with the **Threat Brief Event Collector**:
  - `threatbrief_news_raw`: editions, essentials, radar, articles with their SOC actions, briefs, detection leads, agenda, ransomware claims and the Threat Brief Exec letter (key figures, decisions, deadlines, compliance, questions).
  - `threatbrief_vulns_raw`: every CVE cited, with CISA KEV, FIRST EPSS (and its 7-day change), NVD (CVSS, CWE, CPE, references) and a risk score.
  - `threatbrief_iocs_raw`: indicators with the analyst action (block, hunt, info), validity, sources, VirusTotal (detections, classification, sandboxes, crowdsourced YARA, Sigma and IDS hits) and WildFire verdicts, abuse.ch hits and a consensus verdict.
  - `threatbrief_artifacts_raw`: malicious or compromised packages, IDE and browser extensions, MCP servers and AI models, with purl and Cortex AES join keys.
  - `threatbrief_detections_raw`: XQL, Sigma and YARA detection rules (experimental, DRL 1.1), with their evidence, ATT&CK techniques and packs.
- Imports the active indicators into the Threat Intel Management with the **Threat Brief Feed**, scored from the analyst action (block = Bad, hunt = Suspicious).
- Answers `!ip`, `!domain`, `!url`, `!file`, `!email` and `!cve` with **Threat Brief Reputation**, from the local Threat Intel Management: the values you look up never leave the tenant.
- Keeps the Threat Brief correlation rules, XQL BIOCs and XQL library queries up to date with the **Threat Brief Detection Manager**. Every rule is created **disabled**; an enabled rule is never updated, only flagged, and a rule whose query you edited is left alone. A weekly review reports noisy rules, false positives and broken queries; an hourly job adds the Threat Brief context to Threat Brief alerts.
- Four dashboards, delivered by the installer: **SecOps**, **Exec**, **CTI** and **Agentic & Supply chain**, with drill-downs to XQL searches and to the Threat Brief articles.

Every row carries a common set of filter fields (severity, confidence, domain, sectors, countries, regions, platforms, actors, malware, campaigns, ATT&CK, vendors, products, CVEs, frameworks, audiences) and its sources: name, URL, number of sources, primary source, corroboration and the link to the Threat Brief article.

## Install

Use the Threat Brief installer: it uploads this pack, creates the four instances, the three jobs and gives you the dashboards file, in about ten minutes. Download it from https://tlpclear.fr/account or from the releases of https://github.com/threatbrief/cortex-xsiam-pack, then run `python3 threatbrief_installer.py`.

To configure the instances by hand, create a Threat Brief API key on https://tlpclear.fr/account (sign in with GitHub) and paste it in the **API Key** field of the Event Collector, Feed and Detection Manager instances.

## Data freshness

Rows are written when they change and refreshed every day (EPSS, KEV, NVD, VirusTotal, WildFire, validity of indicators, marketplace status). A refreshed row is sent again with a higher `revision`. To read the latest state of an item:

```
dataset = threatbrief_iocs_raw
| dedup story_id by desc ingested_at
| filter ioc_status = "active"
```

`_time` is the time the row was written; the edition date is in `edition_date`. French and English editions are written separately: filter on `lang`.

## Disclaimer

Threat Brief is curated CTI with automated enrichment. Detection rules are experimental and must be tested before production. Review the Threat Brief article linked in `tb_url` before any automatic response.
