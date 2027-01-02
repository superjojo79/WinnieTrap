# wt-telemetry

Récepteur d'événements hors de l'hôte du leurre ([ADR-0012](../../docs/adr/0012-recepteur-evenements.md)).

**État : première étape sur cinq.** Réception et stockage sur une socket Unix de test. Sans authentification, sans scellement ni effacement : données synthétiques seulement.

```text
wt-receiver --socket <chemin> --store <repertoire> --schema <racine schema/> --rules <repertoire rules/>
```

## Ce qui est fait

- `POST /v1/events`, NDJSON, un seul flux par lot, 100 événements et 1 Mio au plus, 8 connexions, 5 s pour lire une requête.
- Seul `wt.event/0.2` est accepté (D10). Schéma, registre, règle connue, engagements, empreinte, séquence, `prev_hash` et session sont revérifiés (D9).
- Tout ou rien ; accusé `wt.sink.ack/0.1` après `fsync`. Écriture impossible : `503`, aucun accusé.
- Stockage `<store>/<stream_id>/<AAAA-MM-JJ>.ndjson` (jour de `occurred_at`), répertoires en 0700, fichiers en 0600.
- Au démarrage, chaque flux est rejoué. Un stockage modifié arrête le récepteur. Une dernière ligne coupée (jamais accusée) est déplacée dans un fichier `.partial`.

## Ce qui manque

| Étape | Contenu |
| --- | --- |
| 2 | mTLS, liste d'identités (D5 à D7), 8 connexions par identité |
| 3 | scellement, `verify`, journal d'effacement et purge |
| 4 | relais, battement, export |
| 5 | déploiement, pare-feu, autorité de certification |

Sans scellement, la suppression des derniers événements d'un flux, ou d'un flux entier, n'est pas détectée.

## Limites

- L'état des chaînes est gardé en mémoire et rejoué au démarrage : le coût croît avec le nombre d'événements conservés. Acceptable au volume de M0c, à mesurer.
- Les écritures sont synchrones et sérialisées par un verrou.

## Code partagé

La validation (contrat, registre, chaîne, accusé) est dans `wt-core` (D22) ; le sink de test de `wt-engine` l'utilise aussi. Ce crate ne dépend pas de `wt-engine`, ce que vérifie `wt gate deps`.
