## Threat Brief Event Collector

Collects the daily Threat Brief (tlpclear.fr) into five datasets: `threatbrief_news_raw`, `threatbrief_vulns_raw`, `threatbrief_iocs_raw`, `threatbrief_artifacts_raw` and `threatbrief_detections_raw`.

### Get an API key
1. Go to https://tlpclear.fr/account and sign in with GitHub.
2. Create a key, give it a name (for example the tenant name) and copy it. It is shown once.
3. Paste it in the **API Key** field of this instance.

Rows are refreshed daily (EPSS, KEV, VirusTotal, WildFire, marketplace status): a refreshed row is sent again with a higher `revision`. Use `dedup story_id by desc ingested_at` to keep the latest state.
