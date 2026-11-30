# Troubleshooting

[Back to README](../README.md)

## Installer

| Symptom | Cause and fix |
| --- | --- |
| The browser does not open | Open the link printed in the terminal. It contains the session token: a link without it answers 403. |
| `Python 3.9 or later is required` | Install a recent Python; on Windows run it with `py`. |
| Step 1: a check fails with a permission hint | The role of the API key lacks that permission. Use a role that can manage content (for example Instance Administrator), or add the permission, then retry. |
| Step 1: TLS error | A proxy inspects TLS on your network: run the installer where the tenant API is reachable with its real certificate. |
| Step 2: the GitHub page does not open | Open `https://tlpclear.fr/account/device` and type the code shown by the installer, or paste an existing `tbk_` key. |
| Step 2: `key_limit` | Your account already has 5 active keys: revoke one on tlpclear.fr/account. |
| Step 3: upload refused | Check that the key can install content packs; a pack of the same version is replaced in place. |
| Step 4: an instance test fails | The message of the test is shown. `401` from tlpclear.fr: wrong, revoked or expired `tbk_` key. A tenant API error: wrong API URL (use the *Copy API URL* value, `https://api-…`). |
| Step 5: datasets stay empty | The first collection takes a few minutes after step 4. Check the Event Collector instance: Settings, Data Collection, its status and last run. |
| Step 7: `the job could not start` | The owner of the jobs no longer exists or the playbooks are not adopted: rerun step 3, then choose an active user. |

## Data

| Symptom | Cause and fix |
| --- | --- |
| An XQL query returns nothing | `_time` is the ingestion time: widen the time frame. In news and detections, filter on one `lang`; vulns, iocs and artifacts have no language. |
| Duplicate rows for one item | Normal: each change writes a new revision. Use `dedup story_id by desc ingested_at`. See [datasets.md](datasets.md). |
| Arrays do not filter | They arrive as JSON text: `json_extract_scalar_array(field, "$")` first. |
| `429 Too Many Requests` in the instance log | Over 60 requests per minute for one key. Use one key per tenant, and do not share it with scripts. |
| Indicators have the wrong score | Pack 1.1 had an *Indicator Reputation* setting that overrode the score. Upgrade and rerun step 4. |

## Reputation

| Symptom | Cause and fix |
| --- | --- |
| `is not a Threat Brief indicator` for a value you see in the dataset | The feed imports only the actions of its `actions` setting (default `block,hunt`), and only active indicators. Add `info` if you want them. |
| `tlpclear.fr` shows a Malicious verdict | It was extracted from a command output before 1.2. Upgrade, rerun step 4 (it adds the exclusion), and delete the `tlpclear.fr` indicator. |

## Detection rules

| Symptom in the sync or review report | Meaning |
| --- | --- |
| `waiting_for_data_source` | The rule needs a dataset your tenant does not collect yet. It is created on its own once the dataset exists. |
| `not_applicable` | A field or dataset of the rule does not exist on your tenant. Nothing to do. |
| `fallback_to_correlation` | The tenant refused the query as a BIOC: the rule exists as a disabled correlation rule instead. |
| `update_available` | A new version exists for a rule you enabled. Compare, disable it, and the next sync updates it; or keep yours. |
| `modified_locally` | You edited the query: the rule is yours and is no longer updated. To get updates again, delete it; the next sync recreates the Threat Brief version, disabled. |
| `mitre_updated` | The MITRE ATT&CK mapping of an existing rule was added or put in the console's labels. |
| `mitre_pending` | An enabled BIOC has no MITRE mapping: add the listed techniques in its MITRE fields, or disable it and the next sync recreates it with them. |
| `disabled_retired` | The rule was withdrawn upstream and has been disabled. Delete it when you no longer need it. |
| `broken` | The query no longer runs on your tenant (schema change). Nothing is sent upstream automatically: write to brief@tlpclear.fr with the rule name and the error. |

## Dashboards

| Symptom | Cause and fix |
| --- | --- |
| Import button refuses the file | Import the `.json` file as is, in Dashboards & Reports, Dashboard Manager. |
| A widget is empty | The data is not there yet (first collection), or it needs a source you do not have (Cortex AES for installed artifacts). |
| A chart stops at 15 bars | A Cortex XSIAM limit on column charts; the pack charts are built within it. |

Still stuck? Write to brief@tlpclear.fr with the installer log or the War Room report of the job.
