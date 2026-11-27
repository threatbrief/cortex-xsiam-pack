Imports the active Threat Brief (tlpclear.fr) indicators into the Threat Intel Management, with the analyst action, campaigns, actors and sources.

This integration was integrated and tested with version 1.0 of the Threat Brief XSIAM API.

## Configure Threat Brief Feed in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Fetch indicators | | False |
| Server URL | Default: https://tlpclear.fr | True |
| API Key | Key generated on https://tlpclear.fr/account after signing in with GitHub. | True |
| Threat Brief actions to import | block = high-confidence indicators to block, hunt = indicators to search for, info = context only. Default: block, hunt. | False |
| Indicator Reputation | Reputation when Threat Brief gives no action. | False |
| Source Reliability | Default: C - Fairly reliable. | True |
| Traffic Light Protocol Color | Threat Brief is TLP:CLEAR (WHITE in the platform list). | False |
| Feed Fetch Interval | Default: 60 minutes. | False |
| Feed Expiration Policy | Keep suddenDeath: indicators that leave the feed expire in the TIM. | False |
| Bypass exclusion list | | False |
| Tags | Supports CSV values. | False |
| Trust any certificate (not secure) | | False |
| Use system proxy settings | | False |

Scores: Threat Brief action `block` = Bad, `hunt` = Suspicious, `info` = None.

## Commands

### threatbrief-get-indicators

***
Gets indicators from the Threat Brief feed. Used for testing and debugging.

#### Base Command

`threatbrief-get-indicators`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| limit | The maximum number of indicators to return. Default is 10. | Optional |

#### Context Output

There is no context output for this command.
