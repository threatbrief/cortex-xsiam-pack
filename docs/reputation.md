# Reputation commands

[Back to README](../README.md)

The **Threat Brief Reputation** integration plugs Threat Brief into the built-in reputation commands of Cortex XSIAM. When an analyst or a playbook runs `!ip`, `!domain`, `!url`, `!file`, `!email` or `!cve`, or when the platform enriches an indicator automatically, Threat Brief answers next to your other threat intelligence sources.

## How it answers

```mermaid
sequenceDiagram
    participant A as Analyst or playbook
    participant R as Threat Brief Reputation
    participant TIM as Threat Intel Management
    A->>R: !ip ip=203.0.113.7
    R->>TIM: search value "203.0.113.7"
    TIM-->>R: indicator, with the fields written by the Threat Brief Feed
    R-->>A: verdict, context, sources (DBotScore + ThreatBrief.Indicator)
```

The lookup reads the **local** Threat Intel Management, and only the fields written by the Threat Brief Feed (not the merged view of all sources). The value you look up never leaves the tenant: this integration has no URL and no API key.

A value is a Threat Brief indicator when the feed imported it, that is when it is active and its action is one of the feed's `actions` (by default `block` and `hunt`).

## Verdict

| Threat Brief action | DBotScore | Meaning |
| --- | --- | --- |
| `block` | 3, Bad | Block it: high confidence, malicious |
| `hunt` | 2, Suspicious | Look for it in your telemetry before blocking |
| `info` | 0, None | Context only |
| not found | 0, None | Not an active Threat Brief indicator |

If an indicator carries several actions, the strongest wins (`block`, then `hunt`, then `info`). The reliability of the verdict is the **Source Reliability** of the instance (default C, Fairly reliable). Set it in line with your other feeds: the platform weighs the verdicts of all sources by their reliability.

## Output

War Room: a table with the action, the context, the campaigns, actors and malware, the source articles with their links, the first seen date and the expiry date.

Context, under `ThreatBrief.Indicator` (key `Value`):

| Path | Content |
| --- | --- |
| `Value`, `Type` | The value looked up and its type |
| `Found` | `true` if it is an active Threat Brief indicator |
| `Action`, `Score` | Threat Brief action and DBotScore |
| `Description` | Why Threat Brief reports it |
| `Context` | Campaigns, actors, malware |
| `Sources` | List of `{Name, URL}`: the articles behind the indicator |
| `FirstSeen`, `LastSeen`, `TLP`, `Expiration` | Dates, TLP and expiry of the indicator |

Plus the standard indicator objects (`IP`, `Domain`, `URL`, `File`, `Email`, `CVE`) and `DBotScore`, as for any reputation integration.

## Examples

```
!ip ip=203.0.113.7 using-brand="Threat Brief Reputation"
!domain domain=example.com,example.net
!file file=<sha256>
!cve cve=CVE-2026-12345
```

`using-brand` restricts the command to Threat Brief; without it, every reputation integration of the tenant answers.

## Links in the output never become indicators

The output contains links to tlpclear.fr and to the source articles. Every command of the pack sets `ignore_auto_extract`, so these links are not extracted as indicators, and the installer adds `tlpclear.fr` to the exclusion list. Without both, `tlpclear.fr` could inherit the verdict of the indicator it describes.
