# Connecteurs SIEM

Ils font lire à un SIEM les lignes [`wt.siem/0.1`](../../schema/siem/0.1/README.md) écrites par le récepteur. Ce sont des fichiers de configuration : aucun code WinnieTrap, aucun secret, aucune action défensive. L'agent du SIEM lit les fichiers ; WinnieTrap ne se connecte pas au SIEM.

| SIEM | Dossier | Vérifié sur |
| --- | --- | --- |
| Wazuh 4.14 | [wazuh-4](wazuh-4/README.md) | Serveur et agent 4.14.11 |
| Wazuh 5.0 | [wazuh-5](wazuh-5/README.md) | Indexeur 5.0.0 ; agent non essayé |
| Elastic | [elastic](elastic/README.md) | Filebeat et Elasticsearch 9.6.0 |
| Microsoft Sentinel | [sentinel](sentinel/README.md) | **Non essayé** : contrôle hors ligne seulement |
| Splunk Enterprise | [splunk](splunk/README.md) | **Non essayé** : contrôle hors ligne seulement |

Pour un autre SIEM, lire les lignes JSON telles quelles et respecter trois points : garder les natures inconnues, indexer `event.source.ip` comme une adresse, et appliquer les durées de l'[ADR-0008](../../docs/adr/0008-conservation-et-effacement.md) D7.

**Durées.** Un SIEM efface un enregistrement entier, pas un champ. L'événement contient l'adresse source : il suit donc la durée de la source (60 jours pendant M0c, puis 30). L'ossature de 12 mois reste au récepteur. Les scellements, sans adresse, sont gardés 12 mois.

Aucun connecteur n'est prêt pour une exposition réelle tant que le récepteur n'existe pas et que l'expiration n'a pas été vérifiée sur le SIEM de l'institution (#50).
