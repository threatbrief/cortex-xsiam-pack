# Installation

[English](installation.md) · [Retour au README](../README.fr.md)

L'installeur pose tout le pack en une dizaine de minutes. C'est aussi lui qui répare ou met à jour une installation : relancez-le quand vous voulez, chaque étape peut être rejouée sans risque.

## Prérequis

| Il faut | Pourquoi |
| --- | --- |
| Python 3.9 ou plus sur votre poste | L'installeur n'utilise que la bibliothèque standard : aucun `pip install`. |
| L'**URL API** du tenant | Settings, Configurations, API Keys, bouton *Copy API URL*. Elle ressemble à `https://api-<tenant>.xdr.<region>.paloaltonetworks.com`. |
| Une clé API Cortex XSIAM **Standard** (ID et secret) | Son rôle doit gérer le contenu, par exemple *Instance Administrator*. L'installeur vérifie chaque permission avant d'agir. |
| Un compte GitHub | Pour créer ou ouvrir votre compte Threat Brief gratuit sur tlpclear.fr. |
| L'accès au tenant dans votre navigateur | Pour regarder le résultat. Aucune étape de l'installation ne le demande. |

> Moindre privilège : créez une clé API dédiée à l'installation, avec une date d'expiration. Le Detection Manager garde sa propre clé dans son instance (étape 4) : donnez-lui, si votre tenant le permet, un rôle limité aux règles de détection, à XQL et aux commentaires d'alerte.

## Avec l'installeur

1. Téléchargez `threatbrief_installer.py` et `SHA256SUMS` depuis la [dernière release](../../../releases/latest), ou depuis [tlpclear.fr/account](https://tlpclear.fr/account).
2. Vérifiez l'empreinte :
   - Linux : `sha256sum -c SHA256SUMS --ignore-missing`
   - macOS : `shasum -a 256 threatbrief_installer.py`
   - Windows : `Get-FileHash threatbrief_installer.py -Algorithm SHA256`
3. Lancez `python3 threatbrief_installer.py` (`py threatbrief_installer.py` sous Windows). Le navigateur s'ouvre sur `http://127.0.0.1:<port aléatoire>/?t=<jeton>`. Sinon, ouvrez le lien affiché dans le terminal.

L'assistant déroule ensuite sept étapes.

### Étape 1 : tenant

Saisissez l'URL API, l'ID et la clé. L'installeur vérifie que le tenant répond, reconnaît le produit, **Cortex XSIAM ou Cortex XDR**, lit la licence, et appelle chaque fonction une fois pour savoir ce que le tenant accepte.

Il liste ensuite les composants Threat Brief, chacun coché quand il peut être déployé :

| Composant | Ce qui est déployé | Tenu à jour par |
| --- | --- | --- |
| Correlation rules | Règles créées désactivées | Job quotidien *Threat Brief - Detection Sync* |
| Règles BIOC | Règles endpoint simples en BIOC XQL, créées désactivées. Sans elles, ces règles deviennent des correlation rules | Le même job |
| Règles YARA et scan à la demande | Règles YARA des 90 derniers jours, et la commande de scan | Le même job |
| Bibliothèque XQL | Requêtes de hunting marquées `ThreatBrief` | Le même job |
| Revue hebdomadaire | Un rapport sur les règles chaque lundi | Job *Threat Brief - Detection Review* |
| Contexte sur les alertes | Un commentaire sur les alertes Threat Brief | Job horaire *Threat Brief - Alert Enrichment* |
| Datasets | Cinq datasets `threatbrief_*_raw` | Le collecteur sur Cortex XSIAM ; le job horaire *Threat Brief - Data Collection* sur Cortex XDR |
| Dashboards | Quatre dashboards. Demandent les datasets | Réimportés par l'installeur quand une nouvelle version existe |
| Feed d'indicateurs | Les indicateurs Threat Brief dans la threat intelligence du tenant | Le feed |
| Commandes de réputation | `!ip`, `!domain`, `!url`, `!file`, `!cve`. Demandent le feed | |

Décochez ce que vous ne voulez pas, par exemple pour ne déployer que les correlation rules, les règles BIOC et les règles YARA. Seules les instances et les jobs que demande votre sélection sont créés. Un composant que le tenant refuse est grisé avec la raison : pas de licence, une permission manquante sur la clé API, ou une fonction que le produit n'a pas.

Lors d'une mise à jour, la liste montre ce qui est déployé aujourd'hui. Un composant décoché cesse d'être mis à jour : son job Threat Brief est retiré, son réglage sur le Detection Manager est coupé, son instance est désactivée. Les règles et les données déjà présentes ne sont jamais supprimées.

**Sur Cortex XDR** : le content pack, les règles de détection, les règles YARA, la bibliothèque XQL, la revue, l'enrichissement et les dashboards se déploient comme sur Cortex XSIAM. Les datasets demandent l'add-on de collecte de données. Le feed d'indicateurs et les commandes de réputation demandent Threat Intelligence Management et sont écartés sans lui. Cortex XDR n'a pas de page Jobs : l'installeur crée les jobs par l'API du tenant, ils s'exécutent à leur heure, et vous les gérez en relançant l'installeur.

### Étape 2 : clé Threat Brief

Cliquez sur **Se connecter avec GitHub**. L'installeur ouvre `tlpclear.fr/account/device` avec un code déjà rempli : approuvez-le, et l'installeur récupère une clé créée pour lui, au nom de votre tenant. Rien à copier. Vous pouvez aussi coller une clé `tbk_` existante.

### Étape 3 : content pack

Envoie le content pack ThreatBrief inclus dans l'installeur et adopte ses trois playbooks (un job ne peut lancer qu'un playbook adopté).

### Étape 4 : intégrations

Crée ou met à jour quatre instances, déjà configurées et testées :

| Instance | Réglages écrits par l'installeur |
| --- | --- |
| Threat Brief Event Collector | URL, clé Threat Brief, cinq flux, 30 jours d'historique |
| Threat Brief Feed | URL, clé Threat Brief, actions `block,hunt` |
| Threat Brief Reputation | Fiabilité de la source seulement : pas de clé |
| Threat Brief Detection Manager | URL et clé Threat Brief, URL API du tenant et clé Cortex XSIAM de l'étape 1, version des dashboards installés |

Il ajoute aussi `tlpclear.fr` à la liste d'exclusion des indicateurs : les liens vers le brief ne deviennent jamais des indicateurs.

### Étape 5 : données

Compte les lignes des cinq datasets. La première collecte prend quelques minutes ; l'étape se relance jusqu'à ce que les articles, les indicateurs et les détections soient là.

### Étape 6 : dashboards

Cliquez sur **Importer les dashboards** : l'installeur importe les quatre dashboards par l'API publique du tenant et note leur version. Si le tenant refuse, importez-les à la main :

1. Cliquez sur **Télécharger le fichier des dashboards**.
2. Ouvrez **Dashboards & Reports, Dashboard Manager**, cliquez sur **Import**, déposez le fichier, cliquez sur **Import**.
3. Quatre dashboards apparaissent : Threat Brief - SecOps, Exec, CTI, et Agentic & Supply chain.

### Étape 7 : règles de détection

Choisissez le propriétaire des jobs (un utilisateur du tenant). L'installeur crée trois jobs et lance la première synchronisation :

| Job | Planification (UTC) | Rôle |
| --- | --- | --- |
| Threat Brief - Detection Sync | chaque jour, 06:30 | Crée ou met à jour les règles, toujours désactivées |
| Threat Brief - Detection Review | le lundi, 07:00 | Revue qualité : bruit, faux positifs, requêtes cassées, changements amont, nouvelles versions |
| Threat Brief - Alert Enrichment | chaque heure, à :15 | Ajoute le contexte Threat Brief en commentaire des nouvelles alertes Threat Brief |

L'écran final compte les règles créées (correlations, BIOC, requêtes de bibliothèque) et donne les liens. **Aucune règle n'est activée.** Passez en revue les règles nommées `TB - …` dans Detection Rules et activez celles qui conviennent à votre environnement.

Fermez l'assistant avec le bouton final, ou `Ctrl+C` dans le terminal. Les clés saisies n'ont vécu que dans sa mémoire.

## Installation manuelle

Pour un tenant où vous ne voulez pas lancer de script.

1. **Pack** : Marketplace, **Upload**, choisissez `ThreatBrief-<version>.zip`.
2. **Playbooks** : ouvrez chacun des trois playbooks Threat Brief et cliquez sur **Adopt** (ou *Detach*, selon la version de l'interface).
3. **Instances** : Settings, Configurations, Data Collection, Automation & Feed Integrations. Créez les quatre instances avec les réglages du tableau de l'étape 4. La clé Threat Brief se crée sur [tlpclear.fr/account](https://tlpclear.fr/account).
4. **Liste d'exclusion** : Threat Intel Management, Exclusion list : ajoutez `tlpclear.fr` (Domain) et la regex `^https?://([a-z0-9-]+\.)*tlpclear\.fr([/:?#].*)?$` (URL).
5. **Dashboards** : importez `ThreatBrief_Dashboards_<version>.json` dans le Dashboard Manager.
6. **Jobs** : Incidents & Alerts, Jobs : créez les trois jobs de l'étape 7, chacun lançant le playbook du même nom, avec la même planification.
7. Lancez une fois le job **Threat Brief - Detection Sync**.

## Mise à jour

- **Le contenu** (articles, indicateurs, règles) se met à jour seul : le collecteur toutes les 15 minutes, le flux toutes les heures, les règles chaque jour.
- **Le pack et les dashboards** ne se mettent pas à jour seuls, et rien n'installe une nouvelle version sans vous. La synchronisation quotidienne et la revue hebdomadaire signalent qu'une nouvelle version du pack ou des dashboards existe, avec la version installée et la version disponible.
- **Pour mettre à jour**, téléchargez le dernier installeur depuis votre page de compte Threat Brief, vérifiez son SHA-256 avec celui de la release GitHub, et lancez-le sur le même tenant. Il détecte l'installation et passe en mode mise à jour :
  - le pack est remplacé et ses trois playbooks sont adoptés de nouveau ;
  - **les quatre instances gardent tous leurs réglages et leurs clés** ; un paramètre ajouté par la nouvelle version prend sa valeur par défaut ;
  - les jobs gardent leur planification et leur propriétaire ;
  - vos règles, activées ou modifiées, ne sont pas touchées ;
  - la connexion à Threat Brief (étape 2) est facultative : connectez-vous seulement pour remplacer une clé expirée ou révoquée ;
  - l'étape des dashboards indique s'il y a un nouveau fichier à importer.
- Un pack plus ancien n'est jamais installé par-dessus un plus récent.
- **Réparation.** Si une instance ne passe pas son test en mode mise à jour (clé expirée ou révoquée), revenez à l'étape 2, puis utilisez *Réécrire les réglages de connexion* : la clé Threat Brief, les URL et la clé du tenant de l'étape 1 sont réécrites, vos autres réglages restent.
- La mise à jour depuis la 1.2.2 ou une version antérieure fonctionne de la même façon. Ces versions n'annoncent pas un nouveau pack : seul l'avis sur les dashboards y existe.

## Désinstallation

1. Désactivez ou supprimez les trois jobs.
2. Supprimez les règles nommées `TB - …` (correlations et BIOC) et les requêtes de bibliothèque XQL taguées `ThreatBrief`, si vous voulez les retirer.
3. Supprimez les quatre instances, puis désinstallez le pack ThreatBrief depuis la Marketplace.
4. Supprimez les quatre dashboards. Les datasets expirent selon votre rétention.
5. Révoquez la clé Threat Brief sur [tlpclear.fr/account](https://tlpclear.fr/account), et la clé Cortex XSIAM du Detection Manager dans votre tenant.

## En cas de problème

Voir [troubleshooting.md](troubleshooting.md) (en anglais). Le journal de l'installeur s'affiche dans l'assistant ; les clés y sont masquées.
