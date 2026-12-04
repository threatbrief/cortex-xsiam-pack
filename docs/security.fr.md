# Garanties de sécurité

[English](security.md) · [Retour au README](../README.fr.md)

La règle de conception est simple : **le tenant tire les données, Threat Brief n'entre jamais**. Cette page détaille ce que cela veut dire en pratique, et les limites.

## Réseau

| Flux | Sens | Authentification |
| --- | --- | --- |
| Datasets, indicateurs, règles | Du tenant vers `https://tlpclear.fr`, HTTPS | Clé `tbk_`, `Authorization: Bearer` |
| Gestion des règles, commentaires d'alerte | Du tenant vers sa propre API publique | Clé Cortex XSIAM gardée dans l'instance du Detection Manager |
| Installeur | De votre poste vers l'API du tenant et vers `tlpclear.fr` | Les clés saisies dans l'assistant |

- tlpclear.fr **ne se connecte jamais à un tenant** et ne stocke **aucune clé Cortex XSIAM**. Pas de webhook, pas de push, pas de commande à distance.
- Trafic entrant vers votre tenant : aucun.
- L'Event Collector, le Feed et le Detection Manager respectent les réglages *Trust any certificate* et *Use system proxy* de leur instance. Laissez la vérification des certificats active.

## Règles de détection

- Toute règle est **créée désactivée**. Rien dans le pack n'active jamais une règle.
- Une règle **activée** n'est jamais mise à jour : une nouvelle version en amont est seulement signalée (*update available*). Seule exception, une métadonnée : une correlation rule activée sans mapping MITRE ATT&CK le reçoit, et rien d'autre.
- Une règle dont **vous avez modifié la requête** n'est jamais mise à jour, désactivée ni supprimée : elle est à vous, et seulement signalée (*modified locally*).
- Les objets sans le marqueur Threat Brief (vos propres règles) ne sont jamais lus, modifiés ni supprimés.
- Deux cas **désactivent** une correlation rule activée, jamais davantage : la règle a été retirée en amont (elle est désactivée, pas supprimée), ou le seuil de faux positifs, seulement si vous activez `auto_disable_noisy` (désactivé par défaut).
- Les règles sont expérimentales et doivent être testées avant activation. Voir [detection-rules.md](detection-rules.md).

## Vos données restent dans votre tenant

- Les recherches de réputation (`!ip`, `!domain`…) lisent le Threat Intel Management local. **Les valeurs recherchées ne sont jamais envoyées à tlpclear.fr.**
- L'enrichissement des alertes exécute du XQL dans votre tenant et écrit un commentaire sur votre alerte. Rien de l'alerte ne sort du tenant.
- **Le pack n'est jamais mis à jour à distance.** tlpclear.fr publie le numéro de la dernière version ; l'intégration le signale et un administrateur lance l'installeur. Aucune intégration ne télécharge ni n'installe de code.
- À partir du pack 1.2.3, le Detection Manager envoie aussi sa version (`User-Agent: ThreatBrief-Pack/<version>`), gardée avec la clé pour savoir quelles versions sont en service.
- tlpclear.fr ne voit, par clé, que l'endpoint appelé, l'heure et le nombre de lignes renvoyées (conservés 90 jours), plus l'adresse IP de l'appelant dans les journaux du serveur web (14 jours).

## Pas de faux indicateurs venus de la source

Le contenu Threat Brief contient partout des liens vers tlpclear.fr et vers les articles sources. Pour que ces liens ne deviennent pas des indicateurs avec le verdict de ce qu'ils décrivent :

- chaque sortie de commande du pack active `ignore_auto_extract` ;
- l'installeur ajoute `tlpclear.fr` à la liste d'exclusion des indicateurs (le domaine, et une regex pour ses URL).

## Clés

| Clé | Où elle est stockée | Conseil |
| --- | --- | --- |
| `tbk_` (Threat Brief) | Hachée (SHA-256) sur tlpclear.fr ; en clair dans les trois instances qui appellent tlpclear.fr | Une clé par tenant ; une date d'expiration ; révoquez-la sur tlpclear.fr/account quand un tenant disparaît |
| Clé Cortex XSIAM | L'instance du Detection Manager | Une clé et un rôle dédiés, limités aux règles de détection, aux BIOC, aux règles YARA, à la bibliothèque XQL, aux requêtes XQL et à la mise à jour des alertes si votre tenant le permet (sans les règles YARA dans le rôle, la synchronisation signale qu'elle les laisse de côté et fait le reste) ; ajoutez *Response > Action Center > View/Edit* seulement si des analystes lancent des scans YARA avec `threatbrief-yara-scan` ; une date d'expiration |

Les identifiants des instances sont stockés par Cortex XSIAM comme ceux de toute intégration et ne sont pas réaffichés dans l'interface.

## L'installeur

- N'écoute que sur **127.0.0.1**, sur un port aléatoire, et chaque requête doit porter un **jeton de session aléatoire** (dans le lien qu'il ouvre). Un autre utilisateur ou une page web ne peut pas le piloter.
- N'utilise que la **bibliothèque standard Python** : aucune dépendance à télécharger, rien d'installé sur votre poste.
- Est **publié avec son SHA-256**, dans la release GitHub (`SHA256SUMS`) et sur tlpclear.fr/account. Son source est dans ce dépôt (`installer/`) ; la construction y intègre le zip du pack et le fichier des dashboards, et peut être reproduite (voir [development.md](development.md)).
- Les clés vivent dans la mémoire du processus et sont masquées dans son journal. Rien n'est écrit sur le disque.
- Chaque étape vérifie avant d'agir, et peut être rejouée.

## Le contenu

Le contenu Threat Brief est en TLP:CLEAR : public, diffusable sans restriction. Il vient de sources ouvertes et d'un enrichissement automatique, et peut contenir des erreurs. Lisez l'article Threat Brief (`tb_url`) avant toute réponse automatique, en particulier un blocage.

## Signaler une vulnérabilité

Voir [SECURITY.md](../SECURITY.md).
