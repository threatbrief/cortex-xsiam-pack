# Threat Brief for Cortex XSIAM and Cortex XDR

[Français](README.fr.md)

Threat Brief is a daily cyber threat intelligence edition published on [tlpclear.fr](https://tlpclear.fr) under TLP:CLEAR, in French and English. This repository holds the **Threat Brief content pack for Cortex XSIAM** and its **installer**. Together they bring the daily brief into your tenant: news, vulnerabilities, indicators, software artifacts and detection rules, ready for the SOC.

> Independent community project. It is not affiliated with, nor endorsed by, Palo Alto Networks. Cortex and Cortex XSIAM are trademarks of Palo Alto Networks.

## What you get

| Component | What it delivers |
| --- | --- |
| **Event Collector** | Five XQL datasets: `threatbrief_news_raw`, `threatbrief_vulns_raw`, `threatbrief_iocs_raw`, `threatbrief_artifacts_raw`, `threatbrief_detections_raw` |
| **TIM Feed** | Threat Brief indicators in the Threat Intel Management, scored from the analyst action and tagged `threatbrief:block`, `threatbrief:hunt` or `threatbrief:info` |
| **Reputation** | `!ip`, `!domain`, `!url`, `!file`, `!email` and `!cve` answered from the local TIM, with the Threat Brief verdict and its source articles |
| **Detection Manager** | Threat Brief correlation rules, XQL BIOCs and XQL library queries kept up to date, **always created disabled**; a daily sync, a weekly quality review and an hourly alert enrichment |
| **Four dashboards** | SecOps, Exec, CTI and Agentic & Supply chain: 50 widgets, 47 of them with a drill-down to an XQL search or to the source article |

Detection rules are experimental (Detection Rule License 1.1). Third-party rules keep their author and license. None of them is enabled without an analyst.

## Quick start

1. **Get a Threat Brief API key.** On [tlpclear.fr/account](https://tlpclear.fr/account), sign in with GitHub. You can skip this step: the installer can get the key for you.
2. **Download the installer** from the [latest release](../../releases/latest): `threatbrief_installer.py`, and check its SHA-256 against `SHA256SUMS`.
3. **Run it**: `python3 threatbrief_installer.py` (Python 3.9 or later, standard library only). A local assistant opens in your browser on `127.0.0.1` and walks you through seven steps, in about ten minutes.

You need a Cortex XSIAM or Cortex XDR API key (standard key, ID and secret) whose role can manage content, for example *Instance Administrator*. The installer recognises the product, detects what the tenant can take from its license and its features, and lets you choose the components to deploy, for example only the correlation rules, the BIOC rules and the YARA rules. The full guide, including a manual installation without the installer, is in [docs/installation.md](docs/installation.md).

## How it works

```mermaid
flowchart LR
    TB["tlpclear.fr<br/>Threat Brief API<br/>(TLP:CLEAR)"]
    subgraph T["Your Cortex XSIAM tenant"]
        C["Event Collector"] --> D["5 XQL datasets<br/>4 dashboards"]
        F["TIM Feed"] --> I["TIM indicators"]
        M["Detection Manager"] --> R["Correlation rules, BIOCs,<br/>XQL library (disabled)"]
        P["Reputation<br/>!ip !domain !url ..."] -. "local lookup" .-> I
    end
    C -- "HTTPS pull, tbk_ key" --> TB
    F -- "HTTPS pull" --> TB
    M -- "HTTPS pull" --> TB
```

Every connection starts from your tenant. tlpclear.fr never connects to a tenant and stores no Cortex XSIAM key. Details in [docs/architecture.md](docs/architecture.md).

## Downloads

Each [release](../../releases) carries:

| File | Use |
| --- | --- |
| `threatbrief_installer.py` | The guided installer. It embeds the content pack and the dashboards. |
| `ThreatBrief-<version>.zip` | The content pack alone, for a manual upload (Marketplace, Upload). |
| `ThreatBrief_Dashboards_<version>.json` | The four dashboards, to import in the XSIAM UI. |
| `SHA256SUMS` | SHA-256 of the three files. |

The same files are offered on [tlpclear.fr/account](https://tlpclear.fr/account), with the same hashes.

## Documentation

| Topic | English | Français |
| --- | --- | --- |
| Installation, update, removal | [installation.md](docs/installation.md) | [installation.fr.md](docs/installation.fr.md) |
| Architecture and data flow | [architecture.md](docs/architecture.md) | |
| Datasets and example queries | [datasets.md](docs/datasets.md) | |
| Detection rules and the Detection Manager | [detection-rules.md](docs/detection-rules.md) | |
| Reputation commands | [reputation.md](docs/reputation.md) | |
| Dashboards and drill-downs | [dashboards.md](docs/dashboards.md) | |
| Security guarantees | [security.md](docs/security.md) | [security.fr.md](docs/security.fr.md) |
| Troubleshooting | [troubleshooting.md](docs/troubleshooting.md) | |
| Building from source | [development.md](docs/development.md) | |
| Changes per version | [CHANGELOG.md](CHANGELOG.md) | |

## Security in one paragraph

The tenant pulls; nothing is pushed to it. Detection rules are always created disabled and nothing is ever enabled for you. An enabled rule is never updated, only flagged, and a rule whose query you edited is left alone. Two cases can disable an enabled correlation rule: the rule was withdrawn upstream, or, only if you turn the option on, it exceeds your false positive threshold. Reputation lookups never leave the tenant. The installer listens on `127.0.0.1` only, behind a session token, uses the Python standard library only, and is published with its SHA-256. See [docs/security.md](docs/security.md), and [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

Code and pack content: [Apache License 2.0](LICENSE). Threat Brief detection rules delivered by the API: Detection Rule License 1.1. Third-party rules: their own license, stated in each rule.
