# Elastic

Traduit les lignes [`wt.siem/0.1`](../../../schema/siem/0.1/README.md) en champs ECS. Lecture seule, essayé avec Filebeat et Elasticsearch 9.6.0.

## Installation

1. Charger le pipeline et les deux modèles d'index, avec un compte autorisé :

   ```bash
   es() { curl --fail-with-body -u "$ES_ADMIN" -H 'Content-Type: application/json' "$@"; }
   es -XPUT "$ES_HOST/_ingest/pipeline/winnietrap" -d @ingest-pipeline.json
   es -XPUT "$ES_HOST/_index_template/winnietrap-event" -d @index-template-event.json
   es -XPUT "$ES_HOST/_index_template/winnietrap-seal" -d @index-template-seal.json
   ```

2. Sur l'hôte du récepteur, installer Filebeat avec [filebeat.yml](filebeat.yml). Mettre `ES_HOST`, `ES_USER` et `ES_PASSWORD` dans le keystore de Filebeat. Le compte n'a besoin que du droit `create_doc` sur `logs-winnietrap.*`.
3. Vérifier : `./test.sh` monte la chaîne complète dans Docker et contrôle chaque document.

## Ce qui arrive dans Elasticsearch

- L'événement d'origine reste entier et inchangé sous `winnietrap.event`. Les champs ECS (`source.ip`, `event.severity`, `rule.id`, `threat.technique.id`...) en sont des copies.
- Une attaque porte `event.kind: alert` et `event.category: intrusion_detection`. Recherche utile : `event.module: winnietrap and winnietrap.event.defense_classification: exploit_attempt`.
- `_id` vaut `event_id` : un rejeu ne crée pas de doublon, sauf si l'index a changé entre-temps.
- Une ligne illisible est gardée avec `event.kind: pipeline_error`, jamais perdue.

## Durées de conservation

| Flux | Réglage | Effet |
| --- | --- | --- |
| `logs-winnietrap.event-default` | `53d` | Adresse source effacée 60 jours au plus après l'indexation |
| `logs-winnietrap.seal-default` | `365d` | Scellements, sans adresse |

Elasticsearch compte la durée à partir de la fermeture d'un index, et garde un index ouvert jusqu'à 7 jours avec ce réglage. D'où 53 jours et non 60. **Passer à `23d` à la fin de M0c** (30 jours, ADR-0008 D5). Un retard de livraison s'ajoute à cette durée.

Avant toute exposition réelle, vérifier la durée appliquée sur l'installation de l'institution (#50), car une limite globale peut la modifier :

```bash
es "$ES_HOST/_data_stream/logs-winnietrap.event-default/_lifecycle?include_defaults=true"
```

L'effacement lui-même n'a pas été observé : l'essai vérifie le réglage, pas 60 jours d'attente.

## Non vérifié

Elastic Security (règles de détection, écran d'alertes), Elastic Agent, et une installation avec authentification.
