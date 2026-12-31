# Enveloppe d'événement WinnieTrap 0.1 (`wt.event/0.1`)

Schéma normatif de l'enveloppe NDJSON de télémétrie (ADR-0005 D9-D14), complété par le registre des types et des codes.

## Contenu du dossier

- `wt.event-0.1.schema.json` — JSON Schema 2020-12, `$id` `urn:winnietrap:schema:event:0.1`, monde fermé. Champs obligatoires : `schema_version` (constante `wt.event/0.1`), `event_id` (UUIDv7), `event_kind` (`rule_event`, `input_error`, `engine_error`), `occurred_at`, `emitted_at` (RFC 3339, microsecondes, suffixe `Z`), `decoy`, `environment`, `source`, `integrity`. Un seul objet de nature, imposé par `if`/`then` selon `event_kind` : `rule_event` (exige `rule`, interdit `input_error` et `engine_error`), `input_error` (interdit `rule_event` et `engine_error`), `engine_error` (interdit `rule_event`, `input_error` et `capture`).
- `registry.json` — registre versionné (`wt.event.registry/0.1`), source unique des triplets `(type, category, severity)` et des codes fermés. Le schéma duplique les énumérations pour la validation locale ; le registre reste la référence.
- `fixtures/valid/` — 15 événements valides : `rule_event` (`wt.http.path_traversal`, `wt.http.unmatched`), `input_error` pour les sept codes, `engine_error` pour les cinq codes, et `boundary_max_event.json` (raw 2048 octets stockés plus trois captures de 2048 octets, budget total 8192 ; ligne compacte de 12 689 octets, sous le plafond de 16 384).
- `fixtures/invalid/` — 78 événements invalides, un motif violé par fichier.
- `fixtures/index.json` — index des fixtures : chemin, attendu, motif.

## Conventions et interprétations

- `capture` est facultatif pour `rule_event` et `input_error`, interdit pour `engine_error`. `capture.raw.encoding` vaut toujours `base64url` sans remplissage ; `capture.captures[].encoding` vaut `utf8_lossy` ou `base64url`. `stored_bytes <= 2048`, table `captures` de 32 éléments au plus.
- `capture.raw` contient les octets bruts de la requête, tronqués à 2048 : ligne de requête, en-têtes (cookies et `Authorization` compris) et corps. Il peut donc porter des données personnelles ou des identifiants, même si la règle ne capture pas le corps. `captures[]` ne contient que les captures déclarées par la règle.
- `input.error` porte `category: error`, `severity: low` et l'un des sept codes : `malformed_request`, `unsupported_version`, `unsupported_transfer_coding`, `unsupported_method` (méthode HTTP inconnue ou non implémentée, ex. `FOO` -> 501 Not Implemented), `ambiguous_framing`, `limit_exceeded`, `encoding_invalid`.
- `engine.error` porte `category: error`, `severity: medium` et l'un des cinq codes : `internal_error`, `sink_failure`, `spool_failure`, `invariant_violation`, `schema_violation`.
- `rule` vaut `null` hors contexte de règle et un objet `{id, version}` obligatoire pour `rule_event`.
- `decoy.id` est un identifiant slug libre (`[A-Za-z0-9][A-Za-z0-9._-]*`), `environment.profile_digest` une empreinte SHA-256 hexadécimale minuscule de 64 caractères, `environment.profile_id` un slug minuscule.
- Les contrôles non exprimables par JSON Schema relèvent du sink et du gate (ADR-0005, ADR-0001 D29/D30) : ordre des clés avec `schema_version` en premier, canonicalisation sans flottants, ligne compacte strictement inférieure à 16384 octets, invariants `truncated == (observed_bytes > stored_bytes)` et `stored_bytes <= observed_bytes`, continuité de la chaîne `(stream_id, sequence, prev_hash, hash)`, cohérence des triplets et des codes avec `registry.json`, refus des types réservés hors registre.
- `wt.event/0.1` ne comporte pas de champ `message` libre : aucune donnée contrôlée par l'attaquant hors `capture`.
