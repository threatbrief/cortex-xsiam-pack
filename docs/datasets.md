# Datasets

[Back to README](../README.md)

The Event Collector writes five datasets. Each row is one Threat Brief item in one language, at one revision.

| Dataset | One row per | Main use |
| --- | --- | --- |
| `threatbrief_news_raw` | Article, essential, radar item, brief, detection lead, agenda event, ransomware claim, Exec letter block | Situational awareness, Exec dashboard, agenda |
| `threatbrief_vulns_raw` | CVE cited by Threat Brief | Patch priority: KEV, EPSS, CVSS, exploitation, Threat Brief risk |
| `threatbrief_iocs_raw` | Indicator (IP, domain, URL, hash, email, package) | Block and hunt, joins with your telemetry |
| `threatbrief_artifacts_raw` | Malicious or compromised software artifact: package, IDE or browser extension, MCP server, AI agent or model | Supply chain exposure, joins with Cortex AES |
| `threatbrief_detections_raw` | Detection rule (XQL, Sigma, YARA) with its evidence | Rule catalog, coverage, hunting |

## Fields shared by every dataset

| Field | Meaning |
| --- | --- |
| `row_id`, `item_id`, `story_id` | Row, item and story identifiers. A story groups the rows about one subject across editions. |
| `revision`, `is_latest`, `ingested_at`, `_time` | Revision of the item; `_time` is when the row was written, **not** the date of the item |
| `edition_date`, `edition` | Date of the Threat Brief edition that carries the item |
| `lang` | `fr` or `en` in news and detections, written in both languages: filter on one. Empty in vulns, iocs and artifacts, which are language-neutral. |
| `record_type`, `domain`, `title`, `summary`, `tb_url` | Kind of row (in news: `article`, `essentiel`, `radar`, `brief`, `detection_lead`, `agenda`, `ransom_claim`, `edition`…), threat domain, title, summary and link to the Threat Brief article |
| `severity`, `severity_score`, `confidence` | `critical` to `info`, 5 to 1, and the confidence of the analysis |
| `sectors`, `countries`, `regions`, `platforms` | Who and what is targeted |
| `actors`, `actor_aliases`, `actor_types`, `actor_countries`, `motivations`, `malware`, `campaigns` | Attribution |
| `attack_techniques`, `attack_tactics` | MITRE ATT&CK (and ATLAS for AI) |
| `vendors`, `products`, `cves` | Affected technology |
| `frameworks`, `audiences`, `categories` | Compliance frameworks, intended audience, categories |
| `sources`, `source_count`, `source_kinds`, `primary_source`, `corroborated` | Where the information comes from and how many sources agree |
| `tlp`, `schema_version` | Always `CLEAR`; version of the row format |

## Main fields per dataset

**news**: `section`, `item_rank`, `soc_action`, `vigilance_level`, `vigilance_text`, `exploitation_status`, `reading_minutes`, agenda fields (`event_date`, `days_until`, `agenda_kind`, `agenda_city`, `agenda_country`), Exec letter fields.

**vulns**: `cve_id`, `vuln_title`, `vuln_type`, `cvss_v3_score`, `cvss_v4_score`, `cwe_ids`, `cpe`, `kev`, `kev_date_added`, `kev_due_date`, `kev_overdue`, `kev_ransomware_use`, `epss_score`, `epss_percentile`, `epss_delta_7d`, `exploitation_status`, `exploitation_first_seen`, `exploit_public_urls`, `patch_available`, `patch_date`, `patch_refs`, `workaround`, `network_reachable`, `auth_required`, `risk_score_tb`, `tb_citation_count`, `related_iocs_count`, `related_rules_count`.

**iocs**: `indicator_type` (`ipv4`, `ipv6`, `domain`, `url`, `sha256`, `sha1`, `md5`, `email`, `package`, `cve`), `indicator_value`, `ip`, `ip_network`, `asn`, `as_org`, `url`, `url_domain`, `sha256`, `sha1`, `md5`, `email`, `purl`, `action` (`block`, `hunt`, `info`), `action_reason`, `ioc_status`, `valid_until`, `ttl_days`, `first_seen`, `last_seen`, `tb_ioc_score`, `verdict_consensus`, VirusTotal fields (`vt_*`: detections, classification, sandboxes, YARA, Sigma and IDS hits), WildFire (`wf_verdict`), abuse.ch (`abusech_hits`), `is_cloud_ip`, `is_shared_hosting`.

**artifacts**: `artifact_type`, `artifact_ecosystem`, `artifact_namespace`, `artifact_name`, `artifact_version`, `versions_affected`, `version_safe`, `purl`, `artifact_status`, `marketplace_status`, `marketplace_url`, `compromise_kind`, `payload_behaviors`, `install_hooks`, `exfil_destinations`, `file_hashes`, `publisher_verified`, `downloads_reported`, `aes_action`, `aes_match_keys` (keys to join with Cortex AES inventories).

**detections**: `rule_id`, `rule_title`, `rule_format` (`xql`, `sigma`, `yara`), `rule_content`, `rule_level`, `rule_status`, `rule_logsource`, `rule_evidence`, `false_positives`, `references`, `related_cves`, `related_iocs`, `validation_status`, `external_author`, `external_license`, `external_url`, pack fields (`pack_slug`, `pack_version`).

## Arrays arrive as JSON text

Multi-value fields (`actors`, `cves`, `sources`…) are JSON arrays stored as text. Convert them before filtering or grouping:

```
| alter actors = json_extract_scalar_array(actors, "$")
| arrayexpand actors
```

Arrays of objects (`sources`, `vt_yara_hits`, `rule_evidence`…) are read with `json_extract_array` and `json_extract_scalar`.

## Latest state of an item

An item that changes is written again with a higher `revision`. Keep the last row of each story:

```
dataset = threatbrief_iocs_raw
| dedup story_id by desc ingested_at
| filter ioc_status = "active"
```

## Example queries

Indicators to block today:

```
dataset = threatbrief_iocs_raw
| dedup story_id by desc ingested_at
| filter ioc_status = "active" and action = "block"
| fields indicator_type, indicator_value, verdict_consensus, tb_ioc_score, campaigns, actors, tb_url
```

CISA KEV past their due date:

```
dataset = threatbrief_vulns_raw
| dedup cve_id by desc ingested_at
| filter kev = true and kev_overdue = true
| sort desc risk_score_tb
| fields cve_id, vuln_title, kev_due_date, epss_score, risk_score_tb, tb_url
```

Threat Brief IPs seen by your endpoints in the last 24 hours:

```
dataset = threatbrief_iocs_raw
| filter indicator_type in ("ipv4", "ipv6")
| dedup story_id by desc ingested_at
| filter ioc_status = "active"
| join type = inner (
    dataset = xdr_data | filter action_remote_ip != null
    | fields agent_hostname, action_remote_ip, actor_process_image_name
  ) as net net.action_remote_ip = indicator_value
| fields indicator_value, action, agent_hostname, actor_process_image_name, tb_url
```

Essentials of the latest edition:

```
dataset = threatbrief_news_raw
| filter lang = "en" and record_type = "essentiel"
| windowcomp max(edition_date) as latest_ed
| filter edition_date = latest_ed
| dedup item_id by desc ingested_at
| sort asc item_rank
| fields title, severity, soc_action, tb_url
```

Set the time frame of the query wide enough: `_time` is the ingestion time, so a 24-hour frame only shows the rows written in the last 24 hours. The dashboards filter on `edition_date` and use a 30-day or larger frame for that reason.
