# Schémas normatifs WinnieTrap

Contrats en données de WinnieTrap, en JSON Schema 2020-12, monde fermé (`additionalProperties: false`), UTF-8 sans BOM, sans dépendance hors ligne. Les identifiants et les clés JSON sont en anglais ; la documentation est en français.

## Index

| Dossier | Schéma | `$id` | Objet |
| --- | --- | --- | --- |
| `schema/rule/0.1/` | `rule.schema.json` | `urn:winnietrap:schema:rule:0.1` | Paquet de règle `WT-R-xxxx` : manifeste, surface, comportement, empreinte, capture, télémétrie, limites, tests (ADR-0001). |
| `schema/event/0.1/` | `wt.event-0.1.schema.json` | `urn:winnietrap:schema:event:0.1` | Enveloppe d'événement NDJSON et registre `registry.json` des types d'événements (ADR-0001 D11, ADR-0002 D3). |
| `schema/siem/0.1/` | `wt.siem-0.1.schema.json` | `urn:winnietrap:schema:siem:0.1` | Ligne exportée vers un SIEM : événement 0.2 sans capture ni sel, scellement, alerte du récepteur (ADR-0008 D7, ADR-0012 D18). |
| `schema/decoy/0.1/` | `profile.schema.json` | `urn:winnietrap:schema:decoy-profile:0.1` | Profil de leurre `wt.decoy-profile/0.1` : règles référencées, cible de fidélité, backend requis, marqueurs d'environnement, capacités bornées, écarts assumés, et registre `registry.json` du vocabulaire fermé (ADR-0004 D1 à D4, D11 à D18, D24). |
| `schema/backend/0.1/` | `descriptor.schema.json` | `urn:winnietrap:schema:backend-descriptor:0.1` | `BackendDescriptor` `wt.backend-descriptor/0.1` : identité, version, architecture, noyau, pilote réseau, isolation obtenue, table des capacités avec bornes (ADR-0004 D5, D8, D9, D11 à D13). |

Chaque dossier versionné contient son `README.md`, ses exemples ou fixtures valides et invalides, et un `fixtures/index.json` décrivant chemin, attendu et motif.

## Conventions communes

- La vérité structurelle est le schéma ; les contrôles croisés et sémantiques relèvent du gate `wt validate` (références entre objets, bornes relationnelles, unicité par clé, alignement des identifiants, cohérence des preuves et des dépendances).
- Les fixtures sont inertes, synthétiques et sans donnée réelle, sans secret, sans identité réelle d'organisation et sans payload actif.
- Les exemples et fixtures valides et invalides sont validés hors dépôt par un validateur JSON Schema 2020-12 réduit ; aucun validateur n'est embarqué dans le dépôt.

## Inventaire des fixtures

| Dossier | Exemples | Fixtures valides | Fixtures invalides |
| --- | --- | --- | --- |
| `rule/0.1` | 2 | 5 | 138 |
| `event/0.1` | — | 15 | 78 |
| `siem/0.1` | — | 10 | 12 |
| `decoy/0.1` | 1 | 4 | 152 |
| `backend/0.1` | — | 3 | 79 |
