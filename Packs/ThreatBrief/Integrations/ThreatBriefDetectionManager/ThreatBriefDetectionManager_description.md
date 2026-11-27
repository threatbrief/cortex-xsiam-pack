## Threat Brief Detection Manager

Configured by the Threat Brief installer. It keeps the Threat Brief detection content of the tenant up to date:

- **Sync (daily job):** correlation rules, XQL BIOCs and XQL library queries named `TB - ...`, always created **disabled**. Enable a rule in one click from Detection Rules. Enabled or locally modified rules are never changed.
- **Review (weekly job):** alerts and false positives per rule, noisy rules, broken queries, upstream updates, retired rules, new dashboards.
- **Enrichment (hourly job):** Threat Brief context added as a comment on Threat Brief alerts.

Objects without the `[tb:...]` marker are never read, changed or deleted.
