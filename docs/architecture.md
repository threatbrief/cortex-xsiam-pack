# Architecture

[Back to README](../README.md)

The pack is four integrations, three playbooks run by three jobs, and four dashboards. Every exchange with Threat Brief is a pull from the tenant to `https://tlpclear.fr` over HTTPS.

## Components and data flow

```mermaid
flowchart LR
    subgraph TB["tlpclear.fr"]
        API["/api/v1/xsiam/news, vulns, iocs,<br/>artifacts, detections"]
        TIM["/api/v1/xsiam/tim"]
        RULES["/api/v1/xsiam/rules"]
    end
    subgraph X["Cortex XSIAM tenant"]
        EC["Threat Brief Event Collector<br/>every 15 min"]
        FD["Threat Brief Feed<br/>every 60 min"]
        DM["Threat Brief Detection Manager"]
        RP["Threat Brief Reputation"]
        DS[("5 datasets<br/>threatbrief_*_raw")]
        IND[("TIM indicators")]
        DR[("Correlation rules, BIOCs,<br/>XQL library")]
        AL[("Alerts")]
        DB["4 dashboards"]
        J1["Job: Detection Sync, daily"] --> DM
        J2["Job: Detection Review, weekly"] --> DM
        J3["Job: Alert Enrichment, hourly"] --> DM
    end
    EC -- pull --> API
    FD -- pull --> TIM
    DM -- pull --> RULES
    EC --> DS --> DB
    FD --> IND
    RP -. reads .-> IND
    DM --> DR
    DM -- comments --> AL
```

| Component | Type | Calls tlpclear.fr | Writes in the tenant |
| --- | --- | --- | --- |
| Threat Brief Event Collector | Event collector (`isfetchevents`) | Yes, with the `tbk_` key | Rows of the five datasets |
| Threat Brief Feed | TIM feed | Yes, with the `tbk_` key | TIM indicators |
| Threat Brief Reputation | Reputation integration | **No** | Nothing: it reads the TIM and answers commands |
| Threat Brief Detection Manager | Script integration, run by jobs | Yes, with the `tbk_` key | Correlation rules, BIOCs, XQL library queries, alert comments |

The Detection Manager is the only component that calls the Cortex XSIAM public API, with the key stored in its own instance. It never leaves the tenant: the key is used from the tenant to the tenant API.

## The Threat Brief API

| Endpoint | Used by | Content |
| --- | --- | --- |
| `GET /api/v1/xsiam/{stream}` | Event Collector | Rows of `news`, `vulns`, `iocs`, `artifacts` or `detections`, oldest first, with `next_cursor` and `has_more`. Parameters: `cursor`, `since` (first fetch), `limit` (up to 1,000). |
| `GET /api/v1/xsiam/tim` | Feed | Snapshot of the active indicators with their action, validity, campaigns, actors and source articles |
| `GET /api/v1/xsiam/rules` | Detection Manager | Current detection rules, each with a stable id, a signature of its content, its target (`correlation` or `bioc`), its query and severity; the current YARA rules (`yara`); the current dashboards version; the latest and the minimum supported pack version |
| `GET /api/v1/xsiam/schema` | Diagnostics | Schema version, dataset names and row counts |

Authentication: `Authorization: Bearer tbk_…`. Limits: 60 requests per minute per key, 5 active keys per account. Keys are created on [tlpclear.fr/account](https://tlpclear.fr/account) and can expire after 30, 90 or 365 days, or never. The server keeps only the SHA-256 of a key.

## Collection

```mermaid
sequenceDiagram
    participant EC as Event Collector
    participant TB as tlpclear.fr
    participant DS as Datasets
    EC->>TB: GET /api/v1/xsiam/news?cursor=<last>&limit=1000
    TB-->>EC: rows, next_cursor, has_more
    EC->>DS: push rows (vendor threatbrief, product news)
    Note over EC: one cursor per stream, saved in the last run
    EC->>TB: same for vulns, iocs, artifacts, detections
```

- **First fetch**: 30 days of history (`first_fetch_days`), then the cursor only.
- **Revisions**: a row is written again when its item changes (EPSS, KEV, NVD, VirusTotal or WildFire refresh, indicator expiry, marketplace status), with a higher `revision`. The latest state of an item is `dedup story_id by desc ingested_at`. See [datasets.md](datasets.md).
- **Per fetch**: at most `max_fetch` rows per stream (5,000), the rest at the next run.

## Indicators

The feed reads the full snapshot every hour. Each indicator gets:

- a **score** from the analyst action: `block` is Bad, `hunt` is Suspicious, `info` is None;
- **tags** `threatbrief:<action>`, plus its campaigns and actors;
- the TLP color and the source reliability of the instance (default C, Fairly reliable);
- the expiry policy *sudden death*: an indicator absent from the snapshot expires.

By default only `block` and `hunt` indicators are imported (parameter `actions`). The Reputation integration then answers the reputation commands from these indicators: see [reputation.md](reputation.md).

## Detection rules

```mermaid
flowchart LR
    A["Rule published<br/>on tlpclear.fr"] --> B["Created disabled<br/>in the tenant"]
    B --> C{"Analyst<br/>enables it?"}
    C -- yes --> D["Active,<br/>reviewed weekly"]
    C -- no --> E["Stays disabled,<br/>updated in place"]
    D --> F{"New version<br/>upstream?"}
    F -- yes --> G["Left as is,<br/>flagged update available"]
```

tlpclear.fr decides, for each rule, whether it can run as a BIOC (real time on endpoint events) or must be a correlation rule (scheduled XQL). The Detection Manager creates the object, marks it as Threat Brief's own, and from then on only manages objects that carry that mark. The full lifecycle, including the cases where an enabled rule is disabled, is in [detection-rules.md](detection-rules.md).

## Jobs

| Job | Playbook | Schedule (UTC) | Command |
| --- | --- | --- | --- |
| Threat Brief - Detection Sync | Threat Brief - Detection Sync | `30 6 * * *` | `threatbrief-sync-detections` |
| Threat Brief - Detection Review | Threat Brief - Detection Review | `0 7 * * 1` | `threatbrief-review-detections` |
| Threat Brief - Alert Enrichment | Threat Brief - Alert Enrichment | `15 * * * *` | `threatbrief-enrich-alerts` |

Each playbook writes its report in the War Room of the job.

## What lives where

| Data | Where | Who can read it |
| --- | --- | --- |
| Threat Brief content | tlpclear.fr, then your datasets and TIM | Public (TLP:CLEAR) |
| `tbk_` key | Your account on tlpclear.fr (hash only), the instances of your tenant | You |
| Cortex XSIAM API key | The Detection Manager instance of your tenant | Your tenant administrators |
| Values you look up with `!ip`, `!domain`… | Your tenant only | Your tenant |
| Your alerts, assets, endpoint events | Your tenant only | Your tenant |

tlpclear.fr sees which key called which endpoint, when, and how many rows it returned (90 days of access log). It never sees your data.
