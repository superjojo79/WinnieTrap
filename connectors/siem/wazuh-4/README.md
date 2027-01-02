# Wazuh 4.14

Fait remonter les événements du leurre dans Wazuh 4.14. **Lecture seule : aucune réponse active n'est livrée ni activée.**

Ces fichiers ne fonctionnent pas avec Wazuh 5.0, sorti le 15 décembre 2026 : cette version ne charge plus les règles 4.x [1]. Utiliser [wazuh-5](../wazuh-5/README.md).

## Installation

1. Sur l'hôte du récepteur, installer un agent Wazuh et ajouter [localfile.xml](localfile.xml) à son `ossec.conf`. Le fichier `winnietrap.ndjson` doit exister, vide, avant le démarrage de l'agent.
2. Sur le serveur, copier [winnietrap_rules.xml](winnietrap_rules.xml) dans `/var/ossec/etc/rules/` (propriétaire `wazuh:wazuh`), puis redémarrer le manager. Les identifiants 119700 à 119729 doivent être libres.
3. Vérifier : `./test.sh` passe les fixtures du contrat dans `wazuh-logtest` et compare à [expected.tsv](expected.tsv).

| Règle | Niveau | Cas |
| --- | --- | --- |
| 119705 | 12 | Tentative d'exploitation (`exploit_attempt`) |
| 119704 | 10 | Autre requête malveillante |
| 119712 | 12 | Alerte grave du récepteur, leurre silencieux par exemple |
| 119703, 119711 | 8 | Panne du leurre, autre alerte du récepteur |
| 119700, 119701, 119702, 119710 | 3 | Nature inconnue, sonde, requête invalide, scellement |

## Durées de conservation : à faire avant toute exposition réelle

L'ADR-0008 D7 limite l'adresse source à 60 jours pendant M0c, puis 30. Wazuh 4.14 la garde à **deux endroits** :

- **Fichiers du manager**, `/var/ossec/logs/alerts/`. Aucune purge n'a été trouvée dans l'image 4.14.11 : `monitord.keep_log_days` ne vise que les journaux internes, et aucune tâche planifiée n'efface les alertes. À ajouter, en sachant que cela touche **toutes** les alertes de l'institution :
  `find /var/ossec/logs/alerts -type f -name 'ossec-alerts-*' -mtime +29 -delete`
- **Index `wazuh-alerts-*`**, partagé avec le reste de l'institution. Une politique d'expiration par index effacerait aussi les autres alertes. Une suppression quotidienne ciblée convient mieux (requête **non essayée** sur un indexeur Wazuh) :

```json
POST wazuh-alerts-*/_delete_by_query
{ "query": { "bool": {
  "filter": [ { "term": { "rule.groups": "winnietrap" } }, { "range": { "timestamp": { "lt": "now-30d" } } } ],
  "must_not": [ { "term": { "rule.groups": "winnietrap_seal" } } ] } } }
```

Ne pas activer `logall` ni `logall_json` : ils créeraient une troisième copie.

## Lecture des fichiers : mesures du 2027-01-02

Agent et manager 4.14.11, `only-future-events` à `no`, trois lignes par cas.

| Cas | Lignes reçues |
| --- | --- |
| Ajout à un fichier connu, agent en marche ou arrêté puis relancé | 3/3 |
| Fichier au nom nouveau, déjà rempli quand l'agent le découvre | **0/3** |
| Fichier au nom nouveau, créé vide puis rempli après sa découverte | 3/3 |
| Rotation par renommage, même nom recréé, agent en marche ou arrêté | 3/3 |
| Fin non lue de l'ancien fichier, agent arrêté pendant la rotation | **0/3** |

La règle d'écriture de [`wt.siem/0.1`](../../../schema/siem/0.1/README.md) découle de ces mesures.

## Réaction par Wazuh : ce qui est prouvé, ce qui manque

Objectif (ADR-0009 D13 à D15, [#19](https://github.com/superjojo79/WinnieTrap/issues/19)) : une alerte du leurre bloque l'adresse sur tous les postes de l'institution, pour un temps court. Le mécanisme existe dans Wazuh : commande `firewall-drop`, `location` à `all`, `timeout` non nul [2].

Essai en laboratoire du 2027-01-02, un manager et deux agents 4.14.11, adresses de documentation, délai de 20 s :

| Essai | Résultat |
| --- | --- |
| Attaques exportées, avec une réponse active réglée sur tout niveau ≥ 1 | Aucun blocage : la ligne n'a pas de `srcip` |
| Ligne d'essai portant `srcip` | Adresse IPv4 bloquée sur les deux agents en moins de 5 s ; IPv6 vérifiée sur un agent |
| Adresse couverte par `white_list` | Jamais bloquée |
| Manager arrêté pendant le blocage | Blocage retiré à l'échéance |
| Agent arrêté proprement pendant le blocage | Blocage retiré à l'arrêt |
| **Agent tué pendant le blocage (`kill -9`)** | **Blocage toujours présent après l'échéance, et après le redémarrage de l'agent** |

Le dernier cas contredit l'ADR-0009 D15, qui classe Wazuh parmi les consommateurs à expiration native. T-011 doit donc prévoir un nettoyage au démarrage de l'agent, ou une règle de pare-feu qui expire seule, comme un ensemble nftables avec délai.

Autres limites à traiter dans T-011 :

- le délai est fixé dans la configuration du serveur, pas par alerte ;
- Wazuh n'apporte ni quota global ni mode observation : ces garde-fous de l'ADR-0003 restent à la charge de WinnieTrap, en amont de la ligne `block_alert` ;
- `white_list` est une seconde barrière ; elle ne remplace pas l'anti-lockout ;
- `repeated_offenders` allonge le délai en cas de récidive et peut dépasser le TTL maximal de 3 600 s : à laisser absent ;
- **avec Wazuh 5, la protection par absence de `srcip` ne tient plus telle quelle** : l'adresse à bloquer y est lue dans `source.ip` [3], le champ où un décodeur rangerait naturellement l'adresse de l'attaquant. Le connecteur [wazuh-5](../wazuh-5/README.md) la met donc dans `related.ip`.

## Sources

Consultées le 2027-01-02.

1. Wazuh, [notes de version 5.0.0](https://documentation.wazuh.com/current/release-notes/release-5-0-0.html).
2. Wazuh, [référence `active-response`](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/active-response.html) (lien relevé par recherche ; comportement vérifié par l'essai ci-dessus).
3. Wazuh, [migration des scripts de réponse active](https://documentation.wazuh.com/current/user-manual/capabilities/active-response/migrating-active-response-scripts.html).
