Collects the daily Threat Brief (tlpclear.fr) into five Cortex XSIAM datasets: `threatbrief_news_raw`, `threatbrief_vulns_raw`, `threatbrief_iocs_raw`, `threatbrief_artifacts_raw` and `threatbrief_detections_raw`.

This integration was integrated and tested with version 1.0 of the Threat Brief XSIAM API.

## Configure Threat Brief Event Collector in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL | Default: https://tlpclear.fr | True |
| API Key | Key generated on https://tlpclear.fr/account after signing in with GitHub. | True |
| Streams to collect | news, vulns, iocs, artifacts, detections. Each stream is stored in `threatbrief_<stream>_raw`. | False |
| History to collect on the first fetch (days) | Default: 30. | False |
| Maximum rows per stream per fetch | Default: 5000. | False |
| Events Fetch Interval | Default: 15 minutes. | False |
| Trust any certificate (not secure) | | False |
| Use system proxy settings | | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.

### threatbrief-get-events

***
Gets rows from a Threat Brief stream. Used for testing and debugging.

#### Base Command

`threatbrief-get-events`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| stream | Stream to read. Possible values are: news, vulns, iocs, artifacts, detections. Default is news. | Optional |
| limit | Maximum number of rows to return. Default is 10. | Optional |
| should_push_events | If true, the rows are also sent to the stream dataset. Use for debugging only, it can create duplicates. Possible values are: true, false. Default is false. | Required |

#### Context Output

There is no context output for this command.
