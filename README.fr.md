# Threat Brief pour Cortex XSIAM et Cortex XDR

[English](README.md)

Threat Brief est une veille cyber quotidienne publiée sur [tlpclear.fr](https://tlpclear.fr) en TLP:CLEAR, en français et en anglais. Ce dépôt contient le **content pack Threat Brief pour Cortex XSIAM** et son **installeur**. Ensemble, ils amènent le brief du jour dans votre tenant : articles, vulnérabilités, indicateurs, artefacts logiciels et règles de détection, prêts pour le SOC.

> Projet communautaire indépendant, sans lien avec Palo Alto Networks ni approbation de sa part. Cortex et Cortex XSIAM sont des marques de Palo Alto Networks.

## Ce que vous obtenez

| Composant | Ce qu'il apporte |
| --- | --- |
| **Event Collector** | Cinq datasets XQL : `threatbrief_news_raw`, `threatbrief_vulns_raw`, `threatbrief_iocs_raw`, `threatbrief_artifacts_raw`, `threatbrief_detections_raw` |
| **TIM Feed** | Les indicateurs Threat Brief dans le Threat Intel Management, notés selon l'action de l'analyste et tagués `threatbrief:block`, `threatbrief:hunt` ou `threatbrief:info` |
| **Reputation** | `!ip`, `!domain`, `!url`, `!file`, `!email` et `!cve` répondent depuis le TIM local, avec le verdict Threat Brief et ses articles sources |
| **Detection Manager** | Correlation rules, BIOC XQL et requêtes de bibliothèque XQL Threat Brief tenues à jour, **toujours créées désactivées** ; synchronisation quotidienne, revue qualité hebdomadaire, enrichissement horaire des alertes |
| **Quatre dashboards** | SecOps, Exec, CTI et Agentic & Supply chain : 50 widgets, dont 47 avec un drill-down vers une recherche XQL ou vers l'article source |

Les règles de détection sont expérimentales (Detection Rule License 1.1). Les règles tierces gardent leur auteur et leur licence. Aucune n'est activée sans un analyste.

## Démarrage rapide

1. **Obtenez une clé API Threat Brief** sur [tlpclear.fr/account](https://tlpclear.fr/account), connexion par GitHub. Étape facultative : l'installeur sait obtenir la clé lui-même.
2. **Téléchargez l'installeur** depuis la [dernière release](../../releases/latest) : `threatbrief_installer.py`, et vérifiez son SHA-256 avec `SHA256SUMS`.
3. **Lancez-le** : `python3 threatbrief_installer.py` (Python 3.9 ou plus, bibliothèque standard seulement). Un assistant local s'ouvre dans le navigateur sur `127.0.0.1` et déroule sept étapes, en une dizaine de minutes.

Il faut une clé API Cortex XSIAM ou Cortex XDR (clé Standard, ID et secret) dont le rôle gère le contenu, par exemple *Instance Administrator*. L'installeur reconnaît le produit, détecte ce que le tenant accepte d'après sa licence et ses fonctions, et vous laisse choisir les composants à déployer, par exemple seulement les correlation rules, les règles BIOC et les règles YARA. Le guide complet, avec l'installation manuelle sans installeur, est dans [docs/installation.fr.md](docs/installation.fr.md).

## Fonctionnement

```mermaid
flowchart LR
    TB["tlpclear.fr<br/>API Threat Brief<br/>(TLP:CLEAR)"]
    subgraph T["Votre tenant Cortex XSIAM"]
        C["Event Collector"] --> D["5 datasets XQL<br/>4 dashboards"]
        F["TIM Feed"] --> I["Indicateurs du TIM"]
        M["Detection Manager"] --> R["Correlation rules, BIOC,<br/>bibliothèque XQL (désactivées)"]
        P["Reputation<br/>!ip !domain !url ..."] -. "recherche locale" .-> I
    end
    C -- "pull HTTPS, clé tbk_" --> TB
    F -- "pull HTTPS" --> TB
    M -- "pull HTTPS" --> TB
```

Toutes les connexions partent du tenant. tlpclear.fr ne se connecte jamais à un tenant et ne stocke aucune clé Cortex XSIAM. Détails dans [docs/architecture.md](docs/architecture.md) (en anglais).

## Téléchargements

Chaque [release](../../releases) contient :

| Fichier | Usage |
| --- | --- |
| `threatbrief_installer.py` | L'installeur guidé. Il contient le content pack et les dashboards. |
| `ThreatBrief-<version>.zip` | Le content pack seul, pour un upload manuel (Marketplace, Upload). |
| `ThreatBrief_Dashboards_<version>.json` | Les quatre dashboards, à importer dans l'interface XSIAM. |
| `SHA256SUMS` | Le SHA-256 des trois fichiers. |

Les mêmes fichiers sont proposés sur [tlpclear.fr/account](https://tlpclear.fr/account), avec les mêmes empreintes.

## Documentation

| Sujet | English | Français |
| --- | --- | --- |
| Installation, mise à jour, désinstallation | [installation.md](docs/installation.md) | [installation.fr.md](docs/installation.fr.md) |
| Architecture et flux de données | [architecture.md](docs/architecture.md) | |
| Datasets et requêtes d'exemple | [datasets.md](docs/datasets.md) | |
| Règles de détection et Detection Manager | [detection-rules.md](docs/detection-rules.md) | |
| Commandes de réputation | [reputation.md](docs/reputation.md) | |
| Dashboards et drill-downs | [dashboards.md](docs/dashboards.md) | |
| Garanties de sécurité | [security.md](docs/security.md) | [security.fr.md](docs/security.fr.md) |
| Dépannage | [troubleshooting.md](docs/troubleshooting.md) | |
| Construire depuis les sources | [development.md](docs/development.md) | |
| Changements par version | [CHANGELOG.md](CHANGELOG.md) | |

## La sécurité en un paragraphe

Le tenant tire les données ; rien ne lui est poussé. Les règles de détection sont toujours créées désactivées et rien n'est jamais activé à votre place. Une règle activée n'est jamais mise à jour, seulement signalée, et une règle dont vous avez modifié la requête n'est plus touchée. Deux cas peuvent désactiver une correlation rule activée : la règle a été retirée en amont, ou, seulement si vous activez l'option, elle dépasse votre seuil de faux positifs. Les recherches de réputation ne sortent jamais du tenant. L'installeur n'écoute que sur `127.0.0.1`, derrière un jeton de session, n'utilise que la bibliothèque standard Python et est publié avec son SHA-256. Voir [docs/security.fr.md](docs/security.fr.md), et [SECURITY.md](SECURITY.md) pour signaler une vulnérabilité.

## Licence

Code et contenu du pack : [Apache License 2.0](LICENSE). Règles de détection Threat Brief livrées par l'API : Detection Rule License 1.1. Règles tierces : leur propre licence, indiquée dans chaque règle.
