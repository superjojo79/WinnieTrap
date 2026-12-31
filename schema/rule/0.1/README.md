# Schéma de règle WinnieTrap 0.1 (`wt.rule/0.1`)

Contrat normatif du paquet de règle `WT-R-xxxx` (ADR-0001). Le schéma `rule.schema.json` (JSON Schema 2020-12, `$id` `urn:winnietrap:schema:rule:0.1`) est en monde fermé : `additionalProperties: false` à tous les niveaux.

## Contenu du dossier

- `rule.schema.json` — schéma complet : manifeste, surface et matchers, comportement (états, transitions, réponses `static`/`template`/`table`/`error_page`, `delay_ms`), empreinte, capture, télémétrie, engagement, limites, tests embarqués HP/EP/BD/FP.
- `examples/WT-R-0001.json`, `examples/WT-R-9002.json` — les deux exemples de l'ADR-0001, extraits tels quels, à la provenance de `WT-R-0001` près : l'ADR citait un skill qui n'existe pas (ADR-0014).
- `examples/manifest.json` — inventaire des exemples et de leur attendu.
- `fixtures/valid/` — 6 règles valides : `WT-R-9001-minimal` (socle minimal), `WT-R-9003-full-features` (tous les prédicats, opérations, primitives, encodages), `WT-R-9004-boundaries-max` (bornes maximales du schéma), `WT-R-9005-fixture-sha256-mixed` (`fixture_sha256` sur un test structuré et un test brut, absent des autres tests), `WT-R-9006-fixture-sha256-all` (`fixture_sha256` sur les quatre tests), `WT-R-9007-agent-without-skill` (agent sans skill, avec modèle).
- `fixtures/invalid/` — 139 mutations d'une règle valide, une règle structurelle violée par fichier.
- `fixtures/index.json` — index des fixtures : chemin, attendu (`valid`/`invalid`), motif.

## Conventions et interprétations

- Identifiants de fixture `WT-R-9000` à `WT-R-9999`, réservés à la conformité ; `WT-R-9002` appartient à l'exemple de l'ADR.
- La vérité structurelle est le schéma ; les contrôles croisés relèvent du gate `wt validate` (ADR-0001 D29/D30) : références entre matchers, transitions, états, réponses et événements ; `delay_ms.min <= delay_ms.max` ; unicité des identifiants ; couverture des tests ; refus des types d'événements hors registre. JSON Schema ne les exprime pas.
- `capture[].encoding` reprend littéralement D19 : `utf8_lossy` ou `base64` (le schéma d'événement utilise `base64url` pour l'enveloppe, conformément à D11).
- Les opérateurs de correspondance forment un catalogue fermé (`equals`, `prefix`, `suffix`, `contains`, `not_contains`, `icontains` sur chaînes ; `lte`, `gte`, `equals` sur entiers) ; aucune expression régulière.
- `error_pages` exige les six pages M0 (`400`, `403`, `404`, `431`, `500`, `505`) et accepte `405` et `501` ; toute autre clé est refusée.
- Statuts d'erreur d'entrée (D-027) : version HTTP malformée -> 400 ; version HTTP non supportée -> 505 ; `Transfer-Encoding` sans `Content-Length` (chunked, gzip, tout codage) -> 501 (`unsupported_transfer_coding`) ; méthode hors liste finie httpd 2.4 -> 501 (`unsupported_method`) ; `Content-Length` + `Transfer-Encoding` -> 400 (`ambiguous_framing`).
- `sources[].kind` est fermé à `nvd`, `cna`, `vendor`, `advisory`, `patch`, `poc`, `other`.
- `provenance.author_kind` vaut `agent` ou `human` ; une provenance `agent` exige `model`. `skill` et `skill_version` sont facultatifs et vont toujours ensemble : ils ne sont renseignés que si le skill cité existe et a réellement servi (ADR-0014).
- Corps statique : exactement une source parmi `inline`, `base64`, `{"empty": true}`.
- Table : les entrées ne peuvent contenir que `static` ou `template` ; le `default` accepte aussi `error_page` ; aucune table imbriquée.
- `capture[]` : `view` est requis pour `target`, `query`, `body`, interdit pour `header` et `method` ; `name` est requis pour `header` et interdit ailleurs.
- Limites : seuls les plafonds explicitement nommés par l'ADR sont inscrits en `maximum` (`max_match_bytes` 4096, `max_capture_bytes` 2048, `max_capture_budget_bytes` 8192, `max_event_bytes` 16384, `max_delay_ms` 10000 et 5000/60000 pour le tarpit) ; les autres bornes restent des entiers positifs (ou nuls quand la borne nulle a un sens) plafonnés à 2147483647, en attendant les constantes du moteur.
- `tests[].fixture_sha256` est une propriété optionnelle de chaque test : chaîne de 64 caractères hexadécimaux minuscules (`^[0-9a-f]{64}$`), SHA-256 du fichier de fixture inerte correspondant dans le paquet (par exemple `fixtures/HP-001.txt`). Le schéma ne fait que contrôler la forme ; le gate `wt validate` recalcule le SHA-256 du fichier, vérifie que son contenu est exactement la requête HTTP fil de fer sérialisée du test et refuse tout écart ou fichier absent. Les exemples de l'ADR ne sont pas modifiés (propriété optionnelle).
- `maxLength` compte des points de code Unicode ; les limites en octets sont vérifiées par le moteur et le gate.
