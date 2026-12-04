## Threat Brief Detection Manager

Configured by the Threat Brief installer. It keeps the Threat Brief detection content of the tenant up to date:

- **Sync (daily job):** correlation rules, XQL BIOCs and XQL library queries named `TB - ...`, always created **disabled**. Enable a rule in one click from Detection Rules. Enabled or locally modified rules are never changed.
- **YARA rules:** the Threat Brief YARA rules of the last 90 days, kept up to date in Detection Rules, YARA. A YARA rule does nothing by itself: it is only used when you run a YARA scan and select it. Can be turned off on the instance.
- **YARA scan, on demand:** `!threatbrief-yara-scan` starts a scan with the Threat Brief rules on the endpoints you name (Windows, agent 9.4 or later). Run by an analyst only: no job of the pack starts a scan. Needs *Response > Action Center > View/Edit* on the Cortex XSIAM API key.
- **Review (weekly job):** alerts and false positives per rule, noisy rules, broken queries, upstream updates, retired rules, new dashboards.
- **Enrichment (hourly job):** Threat Brief context added as a comment on Threat Brief alerts.

Objects without the `[tb:...]` marker are never read, changed or deleted.
