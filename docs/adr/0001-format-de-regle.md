# 0001 — Format normatif d'une règle

- Date : 2026-12-30
- Statut : Accepté (orchestrateur, 2026-12-30, après revue croisée T-008 et arbitrage A-01 à A-54) ; confirmé par le propriétaire du dépôt le 2027-01-01 (#11)
- Décideur : orchestrateur (mandat du 2026-12-30)
- Rédacteur : agent `adr_rule_format` (DeepSeek V4.1 Flash 1214)
- Relecture : revue croisée T-008 du 2026-12-30, corrections intégrées le 2026-12-30
- Remplace : aucun
- Remplacé par : aucun

## Contexte

Faits et contraintes : les règles sont des données (AGENTS.md, invariant 1) ; D-007 impose JSON validé par JSON Schema 2020-12 ; D-010 fixe une enveloppe d'événement NDJSON versionnée (`wt.event/0.1`) ; D-011 place le modèle de règle dans `crates/wt-core` et la validation dans `crates/wt-gate` ; D-012 fixe `rules/WT-R-xxxx/` ; M0 exige WT-R-0001 sur CVE-2021-41773 (Apache httpd 2.4.49, traversée de chemin, HTTP clair, observation seule) avec tests HappyPath, ErrorPath, Boundaries et Empreinte. Selon la fiche NVD consultée le 2026-12-30, la faille réside dans la normalisation de chemin de la 2.4.49, permet de mapper des URL hors des répertoires d'un `Alias`, n'aboutit que si ces fichiers ne sont pas couverts par le `require all denied` par défaut, peut mener à une exécution de code si CGI est activé sur ces chemins, n'affecte que la 2.4.49, et le correctif 2.4.50 est incomplet (CVE-2021-42013).

Le format est l'unique contrat partagé par le moteur, le gate et le skill `cve-to-rule` (AGENTS.md §4 et §5). Il doit rendre une règle lisible par une machine sans jamais exécuter de code, borner tout ce qui est influencé par l'attaquant, rester déterministe, et permettre au gate de refuser tout ce qui sort du catalogue fermé. La règle porte les marqueurs produit ; le profil d'empreinte du leurre porte l'environnement (vision, 5.3).

## Décision

### Paquet et document normatif

- D1. Un paquet de règle vit dans `rules/WT-R-xxxx/` et contient exactement `rule.json` (document normatif unique), `README.md` (sources, notes de fidélité, écarts) et, optionnellement, `fixtures/` (fixtures inertes, encodées, référencées par SHA-256 dans `rule.json`). Aucun autre fichier, aucune extension exécutable, aucun binaire non référencé : le gate refuse.
- D2. `rule.json` est un objet JSON unique validé par `schema/rule/0.1/rule.schema.json` (JSON Schema 2020-12) ; la racine impose `rule_schema: "wt.rule/0.1"` et `additionalProperties: false` à tous les niveaux (monde fermé). Toute clé non déclarée est une erreur, jamais un champ ignoré.
- D3. Identifiants : `manifest.id` suit `WT-R-[0-9]{4}` et doit égaler le nom du dossier ; états, matchers, captures en snake_case ASCII ; transitions `T-nnn`, événements `EV-nnn`, réponses `R-<NOM>` en majuscules, tests `(HP|EP|BD|FP)-nnn`. La plage `WT-R-9000` à `WT-R-9999` est réservée aux exemples et fixtures de schéma : le gate la refuse sous `rules/` et le moteur refuse de la charger en catalogue de production (mode test uniquement).
- D4. Les tests sont embarqués dans `rule.json` : règle, comportement, tests et version sont modifiés atomiquement. Une fixture volumineuse ou binaire vit dans `fixtures/` en base64 avec taille et SHA-256 déclarés ; le contenu offensif reste inerte et n'est jamais interprété.

### Manifeste

- D5. `manifest` porte : `id`, `version` (semver), `title` (français), `cves` et/ou `requirements` (au moins un non vide), `product` (`vendor`, `name`, `component` optionnel, `emulated_version`, `versions_vulnerable[]`, `versions_fixed[]`), `severity`, `cvss` 3.1 optionnel, `provenance` (`author_kind` humain ou agent, `author`, `skill`, `skill_version`, `model` optionnel, `generated_at`), `license` (`MIT OR Apache-2.0`), `sources[]` (`url` https, `retrieved_at` date, `kind`), `fidelity` (`target` ∈ `not_claimed`, `automated_surface`, `manual_interaction`, `complete_exploit` ; `known_gaps[]`). `versions_fixed` n'est renseigné que pour un correctif complet établi par la source éditeur ; une version dont le correctif est incomplet reste dans `versions_vulnerable` et les notes de fidélité décrivent le correctif partiel et les avis. `fidelity.target` est déclaratif et n'atteste aucun niveau : le niveau vérifié appartient au rapport de calibration du quadruplet règle, profil, backend et sondes (ADR-0004) ; le gate refuse toute valeur supérieure à `not_claimed` sans rapport frais lié aux empreintes des artefacts.
- D6. Si `author_kind` vaut `agent`, `skill` et `skill_version` sont obligatoires (contrainte conditionnelle du schéma). Les versions vulnérables et corrigées sont des libellés factuels, pas un langage de contraintes : le moteur n'évalue aucune expression de version.
- D7. Chaque source est une URI https datée ; le gate en vérifie la syntaxe et la présence hors ligne sans jamais résoudre ni récupérer l'URL (déterminisme, aucun réseau dans le gate). La véracité et la licence du contenu relèvent de la revue humaine ; c'est un contournement possible du gate, assumé et documenté.

### Surface

- D8. En 0.1, `surface.protocol` vaut `http` et `surface.transport` vaut `cleartext` uniquement. Tout autre protocole ou TLS est refusé par le schéma ; l'extension se fera par version mineure avec adaptateur et vues propres au protocole.
- D9. `surface.matchers` est un dictionnaire nommé de prédicats typés (1 à 32). Le catalogue des prédicats est fermé : `all`, `any`, `not` (combinatoires, 1 à 16 enfants), `method {in[]}`, `target {view, op, value}`, `target_len {op, value}`, `query {view, op, value}`, `header {name, op, value}`, `headers_count {op, value}`, `body {view, op, value}`, `body_len {op, value}`. Le schéma borne chaque tableau ; le gate et le moteur imposent en plus une profondeur maximale de 8 et 64 nœuds (JSON Schema ne sait pas borner la récursion).
- D10. Les opérations de chaîne sont linéaires uniquement : `equals`, `prefix`, `suffix`, `contains`, `not_contains`, et `icontains` (casse ASCII seulement, hypothèse : pas de repli Unicode). Les comparaisons numériques sont `lte`, `gte`, `equals`. Aucune expression régulière, aucun glob, aucune expression évaluée : une correspondance coûte O(nœuds × taille d'entrée), sans retour arrière.
- D11. Les vues de requête sont des fonctions pures et bornées fournies par le moteur : `raw` (composant tel que reçu, sans altération), `pct_decoded_once` (décodage pourcent RFC 3986 en une passe, séquences invalides laissées littérales), `pct_decoded_normalized` (un seul décodage déclaré, puis `remove_dot_segments` de RFC 3986 §5.2.4 appliqué une fois ; une remontée au-dessus de la racine reste à la racine et la barre finale est préservée). La cible (`target`) est la partie du request-target avant le premier `?` ; la requête (`query`) est la partie après ; le corps (`body`) est borné par `safety.limits.max_body_bytes` ; la vue de correspondance est bornée par `max_match_bytes`. Le résultat normalisé est une chaîne symbolique utilisée seulement pour comparaison et clé de table, jamais comme chemin d'hôte. Aucune vue n'est ré-appliquée en boucle. Des vecteurs de test indépendants de l'implémentation fixent ces sémantiques.
- D12. Les noms d'en-têtes sont comparés en ASCII minuscule ; les valeurs sont débarrassées des espaces et tabulations de bord, conservées dans l'ordre reçu, puis jointes par un octet LF ; aucune autre normalisation n'est appliquée. Les en-têtes listés dans `safety.ignored_headers` ne peuvent apparaître dans aucun matcher ni aucune capture et ne servent jamais à attribuer une source (le gate le vérifie).

### Comportement et primitives de réponse

- D13. `behavior` est une machine à états finie : `states` (1 à 16), `initial_state`, `responses` (1 à 32), `transitions` ordonnées (1 à 32, premier match gagnant), `fallback` obligatoire. Une transition est `{id, from, when, emit, respond, next}` où `when` référence un matcher nommé. Chaque transition et le fallback émettent au moins un événement.
- D14. Les réponses appartiennent à une liste fermée de quatre primitives, chacune pouvant porter un unique modificateur `delay_ms {min, max}` (délai borné) :

| Primitive | Contenu | Bornes |
| --- | --- | --- |
| `static` | `status`, `headers[]` statiques ordonnés, `body` (`inline` ou `base64` ou `empty`, un seul) | 32 en-têtes, 16 Ko de corps |
| `template` | `status`, `headers[]` statiques, `body_template`, `bindings` placeholder → `{capture, encode ∈ html, text, json_string, percent}` | 16 Ko, 16 liaisons |
| `table` | `key_capture`, `match: exact`, `entries[] {key, static|template}`, `default` | 64 entrées, clé 512 caractères |
| `error_page` | `status` référençant `fingerprint.error_pages` | statuts 400, 403, 404, 405, 431, 500, 501, 505 |

- D15. Aucune substitution dans les en-têtes de réponse : ils sont toujours des données statiques, ce qui exclut l'injection d'en-tête par contenu attaquant. Un gabarit ne porte que des substitutions de corps, sur des placeholders déclarés dans `bindings`, sans logique, boucle, condition ni accès autre que la capture nommée. Une capture manquante ou un placeholder non déclaré conduit le moteur à une réponse neutre 500 et à un événement d'erreur (fail-closed) ; le gate l'interdit auparavant.
- D16. Les pages d'erreur d'empreinte (`fingerprint.error_pages`, déclarées pour tout statut que le moteur peut émettre) n'admettent que deux substitutions moteur, `{{env.hostname}}` et `{{env.port}}`, valeurs du profil de leurre, encodées HTML ; elles varient par déploiement (invariant 18) et ne figurent jamais en clair dans la règle. Le gate calcule l'union des statuts atteignables à partir des handlers et des limites et exige une page pour chacun ; en M0, 400, 403, 404, 431, 500 et 505 sont exigés, 405 et 501 si les chemins correspondants sont activés.
- D17. Le délai appliqué est le minimum de trois bornes : délai tiré dans `delay_ms {min, max}` de la règle (`0 ≤ min ≤ max ≤ safety.limits.max_delay_ms ≤ 10000`), budget restant par requête et budget de session du profil d'engagement. Aucun délai ne retarde l'émission des événements (invariant 6). Un délai strictement positif exige un bloc `engagement`. Le tirage est déterministe (générateur seedé, graine dérivée de l'identité de règle et de la session). Le gate signale, sans refuser, un délai de règle supérieur au budget par défaut. En M0, `max_delay_ms = 0` et le profil d'engagement est validé sans effet runtime (A-20).
- D18. Requête bien formée sans matcher : `fallback` (événement et réponse, par exemple `error_page` 404). Requête mal formée (ligne de requête, version, en-têtes, taille, encodage) : court-circuit du moteur avant évaluation de toute règle, réponse `error_page` de l'empreinte pour le statut atteignable (matrice D16 : 400, 431 ou 505 selon le chemin, à fixer en implémentation), événement `input.error` du registre, aucun événement de règle, aucun changement d'état. En 0.1, sont en outre refusées sans interprétation, avec réponse neutre 400 ou 501 et événement `input.error`, les requêtes combinant `Content-Length` et `Transfer-Encoding`, tout codage de transfert non supporté et tout corps chunked ; le décodage chunked borné (taille, extensions, durée) est reporté à 0.2 avec une primitive dédiée.

### Capture, télémétrie, engagement

- D19. `capture` est un tableau de 0 à 32 sélecteurs typés `{id, from ∈ method|target|query|header|body, view?, name?, encoding ∈ utf8_lossy|base64, max_bytes}`. Chaque capture est une projection bornée par `max_bytes` et par `max_capture_bytes` (plafond absolu 2048 octets, cible stockée) ; le SHA-256 de l'original est calculé avant encodage, toute troncature porte `observed_bytes`, `stored_bytes` et `truncated`, et la somme stockée par événement reste sous `max_capture_budget_bytes` (plafond absolu 8192 octets). Dans l'enveloppe 0.1, les captures occupent `captures[]` (`{id, encoding, value, observed_bytes, stored_bytes, truncated, sha256}`) et `capture.raw` ; les identifiants sont contraints par les sélecteurs déclarés et aucune autre clé n'est admise. Les captures sont des données non fiables : encodées sans interprétation, jamais interpolées dans un identifiant, une clé de journal ou un en-tête (invariant 9).
- D20. `telemetry.events` déclare 1 à 16 événements `{id, type, category, severity, attack[], fields[]}`. Le registre d'événements unique et versionné (`schema/event/0.1/` en M0) est la source des triplets `(type, category, severity)` : la règle les recopie à l'identique, `fields` référence des identifiants de `capture`, et le gate refuse tout type hors registre ou triplet divergent. `attack[]` (`{framework: mitre_attack, technique Tnnnn(.nnn)?}`) est porté par `rule_event.attack` dans l'enveloppe. L'enveloppe `wt.event/0.1` (D-010) distingue `rule_event`, `input_error` et `engine_error` et n'énumère pas les types propres aux règles. Jeu M0 du registre : `wt.http.path_traversal` (attack, high), `wt.http.unmatched` (probe, low), `input.error`, `engine.error` ; `wt.http.recon`, `wt.http.method_not_allowed`, `wt.http.resource` sont réservés à 0.2 s'ils deviennent nécessaires. Toute modification du registre est testée par les deux schémas (règle et événement).
- D21. Chaque scénario de test déclare la liste exhaustive des événements de règle attendus (type du registre, nombre, valeurs de champs capturés) ; les événements d'erreur d'entrée et de moteur (`input.error`, `engine.error`) sont vérifiés par les tests du moteur, pas par la règle.
- D22. `engagement` est optionnel : `{tarpit {per_request_budget_ms ≤ 5000, per_session_budget_ms ≤ 60000}, canaries? [{canary_ref WT-C-nnnn}]}`. Le contrat, les bornes et les garde-fous d'engagement sont définis dès 0.1 dans le schéma, sans effet runtime avant leurs jalons : actions défensives M1, tarpit M2, canaris de détection avec réception contrôlée M4 ; aucune capacité n'est activable avant son jalon et ses preuves. Une référence de canari pointe vers l'inventaire des canaris ; la règle ne contient ni secret, ni URL, ni donnée réelle (invariant 16). En 0.1, seuls les budgets et des références sont exprimés ; le tarpit avancé (débit fragmenté, faux shell) n'est pas couvert (voir objections).

### Sûreté, empreinte, tests

- D23. `safety.limits` est obligatoire et déclare douze bornes entières : `max_request_bytes`, `max_match_bytes` (vue de correspondance, plafond absolu 4096), `max_header_count`, `max_header_value_bytes`, `max_body_bytes`, `max_capture_bytes` (par projection, plafond absolu 2048), `max_capture_budget_bytes` (total stocké par événement, plafond absolu 8192), `max_event_bytes` (enveloppe sérialisée complète, plafond absolu 16384), `max_response_bytes`, `max_delay_ms`, `max_requests_per_session`, `max_session_duration_ms`. Le schéma porte les plafonds absolus (miroir des constantes moteur) ; le gate vérifie que chaque limite de règle est inférieure ou égale au plafond, cohérente avec les objets déclarés (`max_bytes` des captures, tailles des corps, délais, nombre d'entrées) et que le pire cas structurel d'un événement (captures stockées, métadonnées, en-tête) tient sous `max_event_bytes` et le budget de capture. Le moteur applique le minimum de la limite de règle et du plafond moteur et refuse toute entrée hors borne. `safety.ignored_headers` est obligatoire, éventuellement vide.
- D24. `fingerprint` porte les marqueurs produit : `server_header`, `default_headers[]` ordonnés, `allowed_methods[]`, `error_pages`, `default_resources[]` synthétiques optionnelles, `version_strings[]`. Aucun binaire, aucun fichier importé. Le gate vérifie que chaque chaîne de `version_strings` apparaît dans `server_header` ou une page d'erreur, que chaque statut atteignable dispose de sa page (D16), et qu'aucun motif de la liste versionnée de marqueurs de honeypot (`winnietrap`, `honeypot`, `decoy`, `canary`, `wt-r-`, etc.) n'apparaît dans les textes. L'absence d'identité d'organisation réelle relève de la revue humaine et d'un contrôle heuristique de domaines, pas d'une garantie.
- D25. `tests` contient 4 à 128 cas `{id, kind ∈ happy_path|error_path|boundaries|fingerprint, description, request, expect, covers}`. `request` est structuré (`method`, `target`, `http_version`, `headers` ordonnés, `body_b64`) ou brut (`raw_b64`) pour les cas malformés. `expect.response` compare statut, en-têtes contenus ou exacts, corps (sous-chaînes, égalité ou SHA-256) ; `expect.events` liste les événements de règle attendus, exhaustifs pour la règle.
- D26. Le gate exécute les tests embarqués contre l'interpréteur pur de `wt-core` (D29) : chaque `expect` doit passer, et la couverture est mesurée à l'exécution, pas seulement déclarée. Il impose : au moins un cas de chaque `kind` ; au moins un `happy_path` par transition ; chaque matcher référencé exercé ; chaque entrée de table, liaison de gabarit, réponse, transition et événement exercés par au moins un cas ; `covers` cohérent avec ce qui a été effectivement exercé ; au moins un `error_path` avec réponse neutre (400 ou 404) ; au moins un `boundaries` (limite ou quasi-manqué) ; au moins un `fingerprint` vérifiant en-têtes et chaînes de version. Chaque page d'erreur déclarée est couverte soit par un cas de la règle, soit par la suite de conformité du moteur exécutée sur le paquet (chemins moteur 400, 431, 505, 501 et fail-closed 500), et le rapport nomme la source de couverture. Un cas court-circuité par le moteur (malformé) a des `covers` vides et n'exerce aucun objet de règle.

### Version du schéma, rétrocompatibilité, gate, skill

- D27. Version du schéma : `wt.rule/0.1`, identifiant `urn:winnietrap:schema:rule:0.1`, méta-schéma JSON Schema 2020-12. Les fichiers normatifs vivent sous `schema/rule/0.1/` : `rule.schema.json`, `examples/` (les deux exemples de cet ADR y deviennent fixtures de non-régression) et `README.md`. `rule_schema` est une constante : chaque règle déclare exactement la version mineure qu'elle cible.
- D28. Rétrocompatibilité : en 0.x, chaque version mineure est un contrat distinct ; le moteur déclare l'ensemble exact des `wt.rule/0.x` qu'il accepte et refuse les autres au chargement (fail-closed). Une mineure peut ajouter des clés optionnelles ou des variantes sans changer la sémantique des clés existantes ; tout retrait, renommage ou changement de sémantique impose une nouvelle mineure avec table de migration données vers données et fixtures de non-régression. À partir de 1.0 (pas avant la sortie de M0), la règle est semver : une mineure est rétrocompatible et le moteur N accepte toutes les règles 1.y avec y ≤ N ; une majeure exige migration et version majeure du moteur (AGENTS.md §5). La `version` propre à la règle est indépendante : toute modification observable incrémente au moins la mineure ; un patch est une correction sans effet observable.
- D29. Le gate (`wt validate`, binaire de `crates/wt-gate`, D-011) est déterministe et hors ligne. Étapes : lecture JSON stricte (clés dupliquées, NaN/Inf, profondeur et taille maximales refusées, ce que JSON Schema ne voit pas) ; validation 2020-12 avec assertion des formats (`uri`, `date`) ; contrôles sémantiques non exprimables en JSON Schema (références et états, unicité des identifiants, `min ≤ max` des délais, cohérence des bornes D23, pire cas structurel D23 et D19, `ignored_headers`, cohérence d'empreinte D24 et des pages D16, cohérence avec le registre d'événements D20, plage 9000 réservée, disposition du paquet D1 et D4, liste de marqueurs interdits) ; exécution des tests embarqués contre l'interpréteur pur de `wt-core` (horloge et aléas injectés, aucune I/O) avec mesure de la couverture D26 ; rapport JSON et code de sortie non nul à la moindre erreur. Le gate ne dépend jamais de `wt-engine` (A-05). Le moteur recharge le même schéma et revalide localement avec `jsonschema` sans fonctionnalités réseau (A-05), puis applique ses propres plafonds constants.
- D30. Le schéma JSON 2020-12 reste normatif ; les contrôles sémantiques du gate font partie du contrat (A-10) ; les types Rust de `wt-core` sont écrits à la main (serde, refus des champs inconnus) et des tests de conformité générés depuis les fixtures du schéma vérifient l'équivalence ; la génération automatique de types Rust est rejetée (dépendance de build, mutants sur code généré) ; un test vérifie l'égalité entre les plafonds du schéma et les constantes du moteur. `wt-core` porte le modèle, la correspondance, la machine à états et l'interpréteur pur ; `wt-engine` orchestre sockets, temps et stockage ; `wt-gate` dépend de `wt-core` et `wt-fingerprint`, jamais de `wt-engine`. Le skill `cve-to-rule` (phase 3) lit directement `schema/rule/0.1/rule.schema.json`, embarque un résumé généré (test de dérive en CI : régénération et comparaison), des gabarits validés par le gate et la checklist des contrôles D23 à D26, et impose `wt validate` avant PR. Une primitive absente du schéma ne peut pas être employée par le skill : c'est un refus motivé ou une demande d'évolution de schéma.

## Exercice d'expressivité

Les deux documents ci-dessous sont des exercices documentaires ; ils ne constituent pas une preuve rejouable tant que le schéma et les fixtures ne sont pas dans le dépôt. La validation reproductible utilise `schema/rule/0.1/rule.schema.json`, les fixtures `schema/rule/0.1/examples/` positives et négatives (bornes, propriétés inconnues, statuts, niveaux de fidélité) et une commande épinglée du dépôt (`wt validate --schema schema/rule/0.1/rule.schema.json <fichier>`). Pendant la rédaction, les exemples ont été validés hors dépôt contre une implémentation de travail du schéma 2020-12 conforme aux décisions et aux arbitrages (jsonschema 4.26.0, Draft 2020-12, formats activés), et les cas négatifs (clé inconnue, opérateur `regex`, capture d'en-tête avec vue, en-tête de réponse contenant CR/LF, table imbriquée, statut hors matrice, niveau de fidélité inconnu) sont rejetés ; cette preuve externe n'est pas rejouable en l'état. Constat vérifié pendant l'exercice : `delay_ms.min > max` n'est pas exprimable en JSON Schema, d'où le contrôle sémantique D29.

### Exemple 1 — WT-R-0001, CVE-2021-41773 (traversée de chemin, mono-requête)

Squelette réaliste. Hypothèses à vérifier en laboratoire : forme encodée `. %2e` du chemin, préfixe `/cgi-bin/` en `Alias` avec `Require all granted` (image Docker de type Debian), pages d'erreur Apache. La fiche NVD consultée décrit le mécanisme sans fournir de PoC ; le contenu de `/etc/passwd` est synthétique ; `fidelity.target` vaut `not_claimed` (A-06, A-07).

```json
{
  "rule_schema": "wt.rule/0.1",
  "manifest": {
    "id": "WT-R-0001", "version": "0.1.0",
    "title": "Traversée de chemin Apache httpd 2.4.49 sous un préfixe Alias (CVE-2021-41773)",
    "cves": ["CVE-2021-41773"],
    "product": {"vendor": "Apache Software Foundation", "name": "Apache HTTP Server", "component": "normalisation de chemin / mod_alias", "emulated_version": "2.4.49", "versions_vulnerable": ["2.4.49"], "versions_fixed": []},
    "severity": "critical",
    "cvss": {"version": "3.1", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "score": 9.8},
    "provenance": {"author_kind": "agent", "author": "adr_rule_format", "skill": "cve-to-rule", "skill_version": "0.1.0", "generated_at": "2026-12-30"},
    "license": "MIT OR Apache-2.0",
    "sources": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773", "retrieved_at": "2026-12-30", "kind": "nvd"}],
    "fidelity": {"target": "not_claimed", "known_gaps": ["Exécution CGI non émulée : seules les lectures de fichiers synthétiques via la table sont simulées.", "Suppose /cgi-bin/ configuré en Alias avec Require all granted (image Docker de type Debian) ; à vérifier en laboratoire.", "Correctif partiel : 2.4.50 corrige incomplètement CVE-2021-41773 (CVE-2021-42013 affecte 2.4.49 et 2.4.50, corrigées en 2.4.51) ; versions_fixed vide, variante non couverte.", "Ordre exact des en-têtes et pages d'erreur à calibrer contre une instance de référence (ADR-0004) ; niveau vérifié porté par le rapport de calibration, pas par la règle.", "Jalon M0 technique non exposé : aucune revendication automated_surface avant la calibration (T-012)."]}
  },
  "surface": {"protocol": "http", "transport": "cleartext", "matchers": {
    "traversal_escape": {"all": [
      {"method": {"in": ["GET", "HEAD"]}},
      {"target": {"view": "raw", "op": "prefix", "value": "/cgi-bin/"}},
      {"any": [{"target": {"view": "raw", "op": "contains", "value": "%2e"}}, {"target": {"view": "raw", "op": "contains", "value": "%2E"}}]},
      {"target": {"view": "pct_decoded_once", "op": "contains", "value": "/../"}},
      {"not": {"target": {"view": "pct_decoded_normalized", "op": "prefix", "value": "/cgi-bin/"}}}
    ]},
    "alias_directory": {"all": [{"method": {"in": ["GET", "HEAD"]}}, {"target": {"view": "raw", "op": "equals", "value": "/cgi-bin/"}}]}
  }},
  "behavior": {
    "states": ["start", "done"], "initial_state": "start",
    "responses": {
      "R-FILE-READ": {"type": "table", "key_capture": "resolved_path", "match": "exact", "entries": [
        {"key": "/etc/passwd", "response": {"type": "static", "status": 200, "headers": [{"name": "Content-Type", "value": "text/plain"}], "body": {"inline": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nsvc-intranet:x:1000:1000:Intranet Service:/home/svc-intranet:/bin/bash\n"}}},
        {"key": "/etc/hostname", "response": {"type": "static", "status": 200, "headers": [{"name": "Content-Type", "value": "text/plain"}], "body": {"inline": "web-intranet-01\n"}}}
      ], "default": {"type": "error_page", "status": 404}},
      "R-404": {"type": "error_page", "status": 404},
      "R-403": {"type": "error_page", "status": 403}
    },
    "transitions": [{"id": "T-001", "from": "start", "when": "traversal_escape", "emit": ["EV-001"], "respond": "R-FILE-READ", "next": "done"}, {"id": "T-002", "from": "start", "when": "alias_directory", "emit": ["EV-002"], "respond": "R-403", "next": "done"}],
    "fallback": {"emit": ["EV-002"], "respond": "R-404"}
  },
  "fingerprint": {
    "server_header": "Apache/2.4.49 (Unix)",
    "default_headers": [{"name": "Server", "value": "Apache/2.4.49 (Unix)"}],
    "allowed_methods": ["GET", "HEAD", "POST", "OPTIONS"],
    "error_pages": {
      "400": {"content_type": "text/html; charset=iso-8859-1", "body_template": "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>400 Bad Request</title>\n</head><body>\n<h1>Bad Request</h1>\n<p>Your browser sent a request that this server could not understand.<br />\n</p>\n<hr>\n<address>Apache/2.4.49 (Unix) Server at {{env.hostname}} Port {{env.port}}</address>\n</body></html>\n"},
      "404": {"content_type": "text/html; charset=iso-8859-1", "body_template": "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n<hr>\n<address>Apache/2.4.49 (Unix) Server at {{env.hostname}} Port {{env.port}}</address>\n</body></html>\n"},
      "403": {"content_type": "text/html; charset=iso-8859-1", "body_template": "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>403 Forbidden</title>\n</head><body>\n<h1>Forbidden</h1>\n<p>You don't have permission to access this resource.</p>\n<hr>\n<address>Apache/2.4.49 (Unix) Server at {{env.hostname}} Port {{env.port}}</address>\n</body></html>\n"},
      "431": {"content_type": "text/html; charset=iso-8859-1", "body_template": "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>431 Request Header Fields Too Large</title>\n</head><body>\n<h1>Request Header Fields Too Large</h1>\n<hr>\n<address>Apache/2.4.49 (Unix) Server at {{env.hostname}} Port {{env.port}}</address>\n</body></html>\n"},
      "500": {"content_type": "text/html; charset=iso-8859-1", "body_template": "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>500 Internal Server Error</title>\n</head><body>\n<h1>Internal Server Error</h1>\n<hr>\n<address>Apache/2.4.49 (Unix) Server at {{env.hostname}} Port {{env.port}}</address>\n</body></html>\n"},
      "505": {"content_type": "text/html; charset=iso-8859-1", "body_template": "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>505 HTTP Version Not Supported</title>\n</head><body>\n<h1>HTTP Version Not Supported</h1>\n<hr>\n<address>Apache/2.4.49 (Unix) Server at {{env.hostname}} Port {{env.port}}</address>\n</body></html>\n"}
    },
    "version_strings": ["Apache/2.4.49"]
  },
  "capture": [
    {"id": "target_raw", "from": "target", "view": "raw", "encoding": "utf8_lossy", "max_bytes": 2048},
    {"id": "target_decoded", "from": "target", "view": "pct_decoded_once", "encoding": "utf8_lossy", "max_bytes": 2048},
    {"id": "resolved_path", "from": "target", "view": "pct_decoded_normalized", "encoding": "utf8_lossy", "max_bytes": 1024},
    {"id": "user_agent", "from": "header", "name": "user-agent", "encoding": "utf8_lossy", "max_bytes": 512}
  ],
  "telemetry": {"events": [
    {"id": "EV-001", "type": "wt.http.path_traversal", "category": "attack", "severity": "high", "attack": [{"framework": "mitre_attack", "technique": "T1190"}], "fields": ["target_raw", "target_decoded", "resolved_path", "user_agent"]},
    {"id": "EV-002", "type": "wt.http.unmatched", "category": "probe", "severity": "low", "fields": ["target_raw", "user_agent"]}
  ]},
  "safety": {"limits": {"max_request_bytes": 16384, "max_match_bytes": 4096, "max_header_count": 64, "max_header_value_bytes": 1024, "max_body_bytes": 8192, "max_capture_bytes": 2048, "max_capture_budget_bytes": 8192, "max_event_bytes": 16384, "max_response_bytes": 16384, "max_delay_ms": 0, "max_requests_per_session": 32, "max_session_duration_ms": 30000}, "ignored_headers": ["x-forwarded-for", "forwarded", "x-real-ip"]},
  "tests": [
    {"id": "HP-001", "kind": "happy_path", "description": "Traversée encodée sous /cgi-bin/ vers /etc/passwd : fichier synthétique et événement d'attaque.",
     "request": {"method": "GET", "target": "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd", "http_version": "HTTP/1.1", "headers": [["Host", "web-intranet-01"], ["User-Agent", "curl/8.5.0"]]},
     "expect": {"response": {"status": 200, "headers_contain": [["Server", "Apache/2.4.49 (Unix)"], ["Content-Type", "text/plain"]], "body_contains": ["root:x:0:0:root:/root:/bin/bash", "svc-intranet:x:1000:1000"]}, "events": [{"type": "wt.http.path_traversal", "count": 1, "fields": {"resolved_path": "/etc/passwd", "target_raw": "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd"}}]},
     "covers": {"matchers": ["traversal_escape"], "transitions": ["T-001"], "responses": ["R-FILE-READ"]}},
    {"id": "HP-002", "kind": "happy_path", "description": "Traversée encodée vers /etc/hostname : seconde entrée de la table.",
     "request": {"method": "GET", "target": "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/hostname", "http_version": "HTTP/1.1", "headers": [["Host", "web-intranet-01"], ["User-Agent", "Mozilla/5.0"]]},
     "expect": {"response": {"status": 200, "headers_contain": [["Server", "Apache/2.4.49 (Unix)"]], "body_contains": ["web-intranet-01"]}, "events": [{"type": "wt.http.path_traversal", "count": 1, "fields": {"resolved_path": "/etc/hostname"}}]},
     "covers": {"matchers": ["traversal_escape"], "transitions": ["T-001"], "responses": ["R-FILE-READ"]}},
    {"id": "EP-001", "kind": "error_path", "description": "Version HTTP malformée : réponse neutre 400 de l'empreinte, aucun événement de règle.",
     "request": {"method": "GET", "target": "/cgi-bin/.%2e/.%2e/etc/passwd", "http_version": "HTTP/9.9", "headers": [["Host", "web-intranet-01"]]},
     "expect": {"response": {"status": 400, "body_contains": ["<title>400 Bad Request</title>", "Apache/2.4.49 (Unix)"]}, "events": []},
     "covers": {"matchers": [], "transitions": [], "responses": []}},
    {"id": "EP-002", "kind": "error_path", "description": "Méthode hors périmètre (POST) sur la même cible : repli neutre 404, aucun événement d'attaque.",
     "request": {"method": "POST", "target": "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd", "http_version": "HTTP/1.1", "headers": [["Host", "web-intranet-01"], ["Content-Length", "0"]]},
     "expect": {"response": {"status": 404, "body_contains": ["<title>404 Not Found</title>"]}, "events": [{"type": "wt.http.unmatched", "count": 1}]},
     "covers": {"matchers": [], "transitions": [], "responses": ["R-404"]}},
    {"id": "BD-001", "kind": "boundaries", "description": "Traversée vers une cible absente de la table : repli 404 neutre, attaque tout de même journalisée.",
     "request": {"method": "GET", "target": "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/shadow", "http_version": "HTTP/1.1", "headers": [["Host", "web-intranet-01"]]},
     "expect": {"response": {"status": 404, "body_contains": ["<title>404 Not Found</title>"]}, "events": [{"type": "wt.http.path_traversal", "count": 1, "fields": {"resolved_path": "/etc/shadow"}}]},
     "covers": {"matchers": ["traversal_escape"], "transitions": ["T-001"], "responses": ["R-FILE-READ"]}},
    {"id": "BD-002", "kind": "boundaries", "description": "Points de suspension littéraux (non encodés) sous /cgi-bin/ : le matcher exige une forme encodée, repli neutre.",
     "request": {"method": "GET", "target": "/cgi-bin/../etc/passwd", "http_version": "HTTP/1.1", "headers": [["Host", "web-intranet-01"]]},
     "expect": {"response": {"status": 404, "body_contains": ["<title>404 Not Found</title>"]}, "events": [{"type": "wt.http.unmatched", "count": 1}]},
     "covers": {"matchers": [], "transitions": [], "responses": ["R-404"]}},
    {"id": "FP-001", "kind": "fingerprint", "description": "Sonde de reconnaissance sur / : en-tête Server, page 404 Apache 2.4.49 et marqueurs de version cohérents.",
     "request": {"method": "GET", "target": "/", "http_version": "HTTP/1.1", "headers": [["Host", "web-intranet-01"], ["User-Agent", "Mozilla/5.0 (compatible; httpx)"]]},
     "expect": {"response": {"status": 404, "headers_contain": [["Server", "Apache/2.4.49 (Unix)"]], "body_contains": ["<title>404 Not Found</title>", "Apache/2.4.49 (Unix)"]}, "events": [{"type": "wt.http.unmatched", "count": 1}]},
     "covers": {"matchers": [], "transitions": [], "responses": ["R-404"]}},
    {"id": "FP-002", "kind": "fingerprint", "description": "Répertoire /cgi-bin/ sans index : page 403 Forbidden cohérente et événement de sonde.",
     "request": {"method": "GET", "target": "/cgi-bin/", "http_version": "HTTP/1.1", "headers": [["Host", "web-intranet-01"], ["User-Agent", "Mozilla/5.0 (compatible; httpx)"]]},
     "expect": {"response": {"status": 403, "headers_contain": [["Server", "Apache/2.4.49 (Unix)"]], "body_contains": ["<title>403 Forbidden</title>", "Apache/2.4.49 (Unix)"]}, "events": [{"type": "wt.http.unmatched", "count": 1}]},
     "covers": {"matchers": ["alias_directory"], "transitions": ["T-002"], "responses": ["R-403"]}}
  ]
}
```

### Exemple 2 — WT-R-9002, injection de commandes par query (produit fictif)

Second exemple de nature différente : correspondance sur la query décodée, deux transitions, table à sorties pré-cuisinées, gabarit avec capture, délai borné et bloc `engagement`. Produit et URL `.invalid` entièrement fictifs ; aucune CVE réelle. Exemple de schéma uniquement : ses types d'événements `wt.http.command_injection` et `wt.http.ping_probe` sont fictifs et hors du registre M0, donc refusés par le gate tant que le registre ne les déclare pas.

```json
{
  "rule_schema": "wt.rule/0.1",
  "manifest": {
    "id": "WT-R-9002", "version": "0.1.0",
    "title": "Exemple illustratif : injection de commandes dans /ping (produit fictif)",
    "requirements": ["Illustration de l'ADR-0001 : aucune CVE réelle, identifiants fictifs"],
    "product": {"vendor": "Fictive Systems", "name": "FictivePing", "emulated_version": "1.0", "versions_vulnerable": ["1.0"], "versions_fixed": ["1.1"]},
    "severity": "high",
    "provenance": {"author_kind": "human", "author": "adr-0001-example", "generated_at": "2026-12-30"},
    "license": "MIT OR Apache-2.0",
    "sources": [{"url": "https://example.invalid/docs/fictiveping-1.0", "retrieved_at": "2026-12-30", "kind": "other"}],
    "fidelity": {"target": "not_claimed", "known_gaps": ["Produit et sources fictifs : exemple de schéma, aucune fidélité à un produit réel.", "Exercice documentaire : cible not_claimed, aucune calibration.", "Extraction de paramètres de requête absente de wt.rule/0.1 : la table est indexée sur la chaîne de requête décodée complète."]}
  },
  "surface": {"protocol": "http", "transport": "cleartext", "matchers": {
    "shell_injection": {"all": [
      {"method": {"in": ["GET"]}}, {"target": {"view": "raw", "op": "equals", "value": "/ping"}},
      {"query": {"view": "pct_decoded_once", "op": "contains", "value": "host="}},
      {"any": [{"query": {"view": "pct_decoded_once", "op": "contains", "value": ";"}}, {"query": {"view": "pct_decoded_once", "op": "contains", "value": "|"}}, {"query": {"view": "pct_decoded_once", "op": "contains", "value": "$("}}]}
    ]},
    "plain_ping": {"all": [
      {"method": {"in": ["GET"]}}, {"target": {"view": "raw", "op": "equals", "value": "/ping"}},
      {"not": {"any": [{"query": {"view": "pct_decoded_once", "op": "contains", "value": ";"}}, {"query": {"view": "pct_decoded_once", "op": "contains", "value": "|"}}, {"query": {"view": "pct_decoded_once", "op": "contains", "value": "$("}}]}}
    ]}
  }},
  "behavior": {
    "states": ["start", "done"], "initial_state": "start",
    "responses": {
      "R-CANNED": {
        "type": "table", "key_capture": "query_decoded", "match": "exact",
        "entries": [
          {"key": "host=127.0.0.1;id", "response": {"type": "static", "status": 200, "headers": [{"name": "Content-Type", "value": "text/plain"}], "body": {"inline": "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n"}}},
          {"key": "host=127.0.0.1|id", "response": {"type": "static", "status": 200, "headers": [{"name": "Content-Type", "value": "text/plain"}], "body": {"inline": "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n"}}}
        ],
        "default": {"type": "template", "status": 200, "headers": [{"name": "Content-Type", "value": "text/plain"}], "body_template": "ping: invalid host argument: {{q}}\n", "bindings": {"q": {"capture": "query_decoded", "encode": "text"}}},
        "delay_ms": {"min": 40, "max": 90}
      },
      "R-PONG": {"type": "static", "status": 200, "headers": [{"name": "Content-Type", "value": "text/plain"}], "body": {"inline": "PONG 127.0.0.1: time=0.021 ms\n"}},
      "R-404": {"type": "error_page", "status": 404}
    },
    "transitions": [
      {"id": "T-001", "from": "start", "when": "shell_injection", "emit": ["EV-001"], "respond": "R-CANNED", "next": "done"},
      {"id": "T-002", "from": "start", "when": "plain_ping", "emit": ["EV-002"], "respond": "R-PONG", "next": "done"}
    ],
    "fallback": {"emit": ["EV-003"], "respond": "R-404"}
  },
  "fingerprint": {
    "server_header": "FictivePing/1.0", "default_headers": [{"name": "Server", "value": "FictivePing/1.0"}],
    "allowed_methods": ["GET", "HEAD"],
    "error_pages": {
      "400": {"content_type": "text/plain", "body_template": "400 Bad Request: malformed request\n"},
      "404": {"content_type": "text/plain", "body_template": "404 Not Found: no such route on {{env.hostname}}\n"},
      "403": {"content_type": "text/plain", "body_template": "403 Forbidden: access denied on {{env.hostname}}\n"}, "431": {"content_type": "text/plain", "body_template": "431 Request Header Fields Too Large\n"},
      "500": {"content_type": "text/plain", "body_template": "500 Internal Server Error\n"}, "505": {"content_type": "text/plain", "body_template": "505 HTTP Version Not Supported\n"}
    },
    "version_strings": ["FictivePing/1.0"]
  },
  "capture": [
    {"id": "query_decoded", "from": "query", "view": "pct_decoded_once", "encoding": "utf8_lossy", "max_bytes": 512},
    {"id": "target_raw", "from": "target", "view": "raw", "encoding": "utf8_lossy", "max_bytes": 1024},
    {"id": "user_agent", "from": "header", "name": "user-agent", "encoding": "utf8_lossy", "max_bytes": 256}
  ],
  "telemetry": {"events": [
    {"id": "EV-001", "type": "wt.http.command_injection", "category": "attack", "severity": "high", "attack": [{"framework": "mitre_attack", "technique": "T1190"}], "fields": ["query_decoded", "target_raw", "user_agent"]},
    {"id": "EV-002", "type": "wt.http.ping_probe", "category": "probe", "severity": "info", "fields": ["query_decoded", "user_agent"]},
    {"id": "EV-003", "type": "wt.http.unmatched", "category": "probe", "severity": "low", "fields": ["target_raw", "user_agent"]}
  ]},
  "engagement": {"tarpit": {"per_request_budget_ms": 250, "per_session_budget_ms": 2000}},
  "safety": {"limits": {"max_request_bytes": 8192, "max_match_bytes": 1024, "max_header_count": 32, "max_header_value_bytes": 512, "max_body_bytes": 1024, "max_capture_bytes": 1024, "max_capture_budget_bytes": 4096, "max_event_bytes": 16384, "max_response_bytes": 4096, "max_delay_ms": 250, "max_requests_per_session": 16, "max_session_duration_ms": 60000}, "ignored_headers": ["x-forwarded-for", "forwarded", "x-real-ip"]},
  "tests": [
    {"id": "HP-001", "kind": "happy_path", "description": "Injection avec point-virgule sur une entrée de la table : sortie factice de id et événement d'attaque.",
     "request": {"method": "GET", "target": "/ping?host=127.0.0.1;id", "http_version": "HTTP/1.1", "headers": [["Host", "probe.example.invalid"], ["User-Agent", "curl/8.5.0"]]},
     "expect": {"response": {"status": 200, "headers_contain": [["Server", "FictivePing/1.0"], ["Content-Type", "text/plain"]], "body_contains": ["uid=33(www-data)"]}, "events": [{"type": "wt.http.command_injection", "count": 1, "fields": {"query_decoded": "host=127.0.0.1;id"}}]},
     "covers": {"matchers": ["shell_injection"], "transitions": ["T-001"], "responses": ["R-CANNED"]}},
    {"id": "HP-002", "kind": "happy_path", "description": "Injection avec barre verticale : seconde entrée de la table.",
     "request": {"method": "GET", "target": "/ping?host=127.0.0.1|id", "http_version": "HTTP/1.1", "headers": [["Host", "probe.example.invalid"], ["User-Agent", "curl/8.5.0"]]},
     "expect": {"response": {"status": 200, "headers_contain": [["Content-Type", "text/plain"]], "body_contains": ["uid=33(www-data)"]}, "events": [{"type": "wt.http.command_injection", "count": 1, "fields": {"query_decoded": "host=127.0.0.1|id"}}]},
     "covers": {"matchers": ["shell_injection"], "transitions": ["T-001"], "responses": ["R-CANNED"]}},
    {"id": "HP-003", "kind": "happy_path", "description": "Requête saine sur /ping : réponse PONG statique et événement de sonde.",
     "request": {"method": "GET", "target": "/ping?host=127.0.0.1", "http_version": "HTTP/1.1", "headers": [["Host", "probe.example.invalid"], ["User-Agent", "nagios-check/2.3"]]},
     "expect": {"response": {"status": 200, "body_contains": ["PONG 127.0.0.1"]}, "events": [{"type": "wt.http.ping_probe", "count": 1, "fields": {"query_decoded": "host=127.0.0.1"}}]},
     "covers": {"matchers": ["plain_ping"], "transitions": ["T-002"], "responses": ["R-PONG"]}},
    {"id": "EP-001", "kind": "error_path", "description": "Version HTTP malformée sur une requête d'injection : réponse neutre 400, aucun événement de règle.",
     "request": {"method": "GET", "target": "/ping?host=127.0.0.1;id", "http_version": "HTTP/9.9", "headers": [["Host", "probe.example.invalid"]]},
     "expect": {"response": {"status": 400, "body_contains": ["400 Bad Request: malformed request"]}, "events": []},
     "covers": {"matchers": [], "transitions": [], "responses": []}},
    {"id": "BD-001", "kind": "boundaries", "description": "Injection sans entrée de table : gabarit avec capture, substitution échappée et bornée, délai borné.",
     "request": {"method": "GET", "target": "/ping?host=127.0.0.1;uname", "http_version": "HTTP/1.1", "headers": [["Host", "probe.example.invalid"], ["User-Agent", "curl/8.5.0"]]},
     "expect": {"response": {"status": 200, "headers_contain": [["Content-Type", "text/plain"]], "body_contains": ["ping: invalid host argument: host=127.0.0.1;uname"]}, "events": [{"type": "wt.http.command_injection", "count": 1, "fields": {"query_decoded": "host=127.0.0.1;uname"}}]},
     "covers": {"matchers": ["shell_injection"], "transitions": ["T-001"], "responses": ["R-CANNED"]}},
    {"id": "BD-002", "kind": "boundaries", "description": "Point-virgule encodé (%3B) : matcher et clé de table travaillent sur la vue décodée une fois.",
     "request": {"method": "GET", "target": "/ping?host=127.0.0.1%3Bid", "http_version": "HTTP/1.1", "headers": [["Host", "probe.example.invalid"], ["User-Agent", "curl/8.5.0"]]},
     "expect": {"response": {"status": 200, "body_contains": ["uid=33(www-data)"]}, "events": [{"type": "wt.http.command_injection", "count": 1, "fields": {"query_decoded": "host=127.0.0.1;id"}}]},
     "covers": {"matchers": ["shell_injection"], "transitions": ["T-001"], "responses": ["R-CANNED"]}},
    {"id": "FP-001", "kind": "fingerprint", "description": "Route inconnue : en-tête Server FictivePing/1.0 et page 404 cohérente avec le produit.",
     "request": {"method": "GET", "target": "/nope", "http_version": "HTTP/1.1", "headers": [["Host", "probe.example.invalid"], ["User-Agent", "Mozilla/5.0 (compatible; httpx)"]]},
     "expect": {"response": {"status": 404, "headers_contain": [["Server", "FictivePing/1.0"]], "body_contains": ["404 Not Found: no such route on"]}, "events": [{"type": "wt.http.unmatched", "count": 1}]},
     "covers": {"matchers": [], "transitions": [], "responses": ["R-404"]}}
  ]
}
```

### Primitives manquantes révélées par l'exercice

1. Extraction structurée de paramètres (query, formulaire, JSON, cookies) : l'exemple 2 indexe la table sur la query décodée entière ; toute variation d'ordre ou de paramètre supplémentaire rate la sortie pré-cuisinée. Contournable ; ne bloque pas M0.
2. Composition par référence entre matchers : `plain_ping` duplique la négation de `shell_injection`. Confort ; ne bloque pas M0.
3. Vues d'encodage supplémentaires : double décodage pourcent, entités HTML, Unicode NFKC, base64, nécessaires aux règles multi-encodages (vision 6.1). La vision place le décodage profond hors ligne, sur la capture ; seule une vue bornée à une passe entre dans le moteur (D11). Ne bloque pas M0.
4. Extraction de paramètres de route (`/items/{id}`) et comparaison par segments. Ne bloque pas M0.
5. Persistance de variables de session entre requêtes (valeur capturée réutilisée dans une table ou une réponse ultérieure, cookies émis/reçus, parcours authentifié). Nécessaire dès qu'une règle dépasse le mono-requête ; ne bloque pas M0, à spécifier avant M2.
6. Rythme et flux : réponse fragmentée ou au compte-gouttes, fermeture sans réponse, temporisation progressive, qui portent le tarpit de M2. Le délai global borné de 0.1 suffit à M0 (délai nul en observation) ; à spécifier avec M2.
7. Reflet d'une capture dans un en-tête de réponse (Location, Set-Cookie) : volontairement absent, il faudrait un encodage d'en-tête typé et strict. Ne bloque pas M0.
8. Protocoles autres que HTTP clair (TLS, DNS, SMB, LDAP) : 0.1 les refuse. Ne bloque pas M0.
9. Expressions régulières ou globs : volontairement absents ; à ne rouvrir en 0.2 que si un cas réel résiste aux opérateurs linéaires. Ne bloque pas M0.

Conclusion : aucune primitive manquante ne bloque M0. Les points 1, 2, 5 et 6 sont candidats à `wt.rule/0.2`, avec bump, gate et régénération du skill.

## Conséquences

- À produire en M0 : `schema/rule/0.1/rule.schema.json` (depuis les décisions D1 à D27 et les arbitrages A-01, A-02, A-05, A-06, A-20, A-22 à A-25, A-31, A-43, A-49), `schema/rule/0.1/examples/` (les deux exemples ci-dessus et les fixtures négatives), le registre d'événements `schema/event/0.1/` (D20, A-01/A-03), les types de `wt-core` (refus des champs inconnus) avec l'interpréteur pur et le test de conformité sur les fixtures, la commande `wt validate` de `wt-gate` avec ses contrôles sémantiques, et WT-R-0001 dans `rules/WT-R-0001/` avec son `README.md`.
- Le moteur exécute, pour chaque requête : bornes et validation de forme (malformé : court-circuit D18), évaluation des transitions en premier-match, événement avant délai, délai tiré par générateur seedé et borné par le minimum des trois budgets (D17, A-43), réponse ; les captures sont bornées, tronquées avec drapeau, hachées sur l'original et plafonnées par événement (D19, A-23).
- Les plafonds du schéma et les constantes du moteur sont égaux (test de gate) ; `AGENTS.md` §6 et §5 seront mis à jour par l'orchestrateur (commandes, pointeur vers `schema/rule/0.1/`). La mutation (A-27, AGENTS.md §3.3 reformulé) porte sur `wt-core`/`wt-fingerprint` et les primitives interprétées, jamais sur un paquet de règle qui est de la donnée ; la couverture des branches de données est assurée par D26.
- Le skill `cve-to-rule` (phase 3) est généré contraint : lecture du schéma, résumé généré et testé contre la dérive, gabarits validés, `wt validate` obligatoire, interdiction de toute primitive hors schéma.

## Points contestés et objections

- **D-007, « une seule source de vérité »** : JSON Schema 2020-12 ne peut pas exprimer les références croisées, la couverture de tests, `min ≤ max`, les bornes de profondeur de récursion ni le rejet des clés dupliquées (constat vérifié : un `delay_ms` avec `min > max` passe la validation de schéma). La source de vérité est donc le couple schéma + contrôles sémantiques D29, décrits normativement ici et implémentés par le gate ; si l'on exige un unique artefact exécutable, il faut accepter cette dualité ou changer de langage de schéma, ce que D-007 exclut. Arbitrage demandé : valider que « schéma » désigne l'ensemble schéma + sémantique D29.
  Arbitrage (orchestrateur, 2026-12-30) : A-10 valide le couple schéma JSON Schema 2020-12 + contrôles sémantiques du gate comme contrat normatif unique ; les types Rust sont écrits à la main avec tests de conformité sur les fixtures, la génération automatique est rejetée (D30) ; objection close.
- **AGENTS.md §3.3, mutation par règle** : une règle ne contient aucun code exécutable ; exiger 95 % de mutants tués « sur le paquet » n'a de sens que sur l'interpréteur muté et sur la couverture des branches de données (D26). Interprétation proposée à entériner.
  Arbitrage (orchestrateur, 2026-12-30) : A-27 et la reformulation d'AGENTS.md §3.3 retiennent ce périmètre (mutation de `wt-core`/`wt-fingerprint`, score sur mutants viables non équivalents, timeouts comptés non tués) et la couverture de données par D26 ; Conséquences mises à jour.
- **Vision 10.1 « engagement complet dès le socle » contre plan (M2 tarpit)** : le schéma 0.1 porte le bloc `engagement`, les budgets et un délai borné, mais pas le tarpit fragmenté ni le faux shell. Soit « dès le socle » désigne le modèle de données (position de cet ADR), soit M0 doit livrer le tarpit et il faut ajouter les primitives de flux 0.1 immédiatement. À trancher ; l'écart avec le plan M2 est réel.
  Arbitrage (orchestrateur, 2026-12-30) : A-20 tranche pour le contrat dès 0.1 sans effet d'exécution avant les jalons (actions M1, tarpit M2, canaris avec réception contrôlée M4) ; D17 et D22 réécrites, vision §10.1 amendée.
- **D-010, schéma d'événement manquant** : aucune tâche T-001 à T-007 ne couvre le schéma d'événement (`schema/event/0.1`, types `wt.http.*`, champs réservés, enveloppe). Or D25 exige des événements attendus dans les tests de WT-R-0001 et M0 exige un flux NDJSON vers le sink. Sans ce schéma, la télémétrie des règles dérivera ; la validation des identifiants ATT&CK (liste figée ou simple motif) n'est pas non plus tranchée. À créer avant le squelette M0.
  Arbitrage (orchestrateur, 2026-12-30) : A-01/A-03 font du registre d'événements versionné `schema/event/0.1/` une tâche M0 explicite, avec jeu minimal `wt.http.path_traversal`, `wt.http.unmatched`, `input.error`, `engine.error` ; l'enveloppe distingue `rule_event`, `input_error`, `engine_error` sans énumérer les types de règle ; `wt.event/0.2` est défini avant M1 ; D18, D20 et l'exemple 1 sont alignés.
- **D-009 et fidélité de WT-R-0001** : le choix de CVE-2021-41773 est bon pour un mono-requête, mais la configuration supposée (`Alias` avec `Require all granted`, forme d'encodage exacte, page 404) n'est étayée ni par NVD ni par une source consultée ; elle doit être calibrée en laboratoire (ADR-0004, empreinte et backends) avant fusion, sinon la fidélité revendiquée est une hypothèse déguisée en règle.
  Arbitrage (orchestrateur, 2026-12-30) : A-07/A-25 livrent M0 non exposé avec `fidelity.target` à `not_claimed`, sans revendication `automated_surface` avant la calibration T-012 ; l'exemple WT-R-0001 porte `versions_vulnerable` `[2.4.49]`, `versions_fixed` vide et la note sur le correctif partiel 2.4.50, CVE-2021-42013 et 2.4.51 ; D5 et l'exemple 1 corrigés.
- **Validation hors ligne des sources (D7)** : le gate ne peut pas détecter une URL inventée ou un contenu mal licencié ; seule la revue humaine le fait. Accepté comme limite, mais à inscrire dans la Definition of Done.
  Arbitrage (orchestrateur, 2026-12-30) : accepté comme limite inscrite à la Definition of Done ; D7 inchangé, la véracité des sources demeure une exigence de revue humaine.

## Alternatives écartées

- YAML : rejeté par D-007 ; en outre typage implicite, ancres et aliases rendent le parseur non trivial et divergent.
- Langage d'expression embarqué (CEL, JSONLogic, JMESPath) ou gabarits avec conditions et boucles : viole l'invariant 1, rend l'audit et la terminaison difficiles, ouvre le déni de service. Remplacé par la liste fermée de prédicats et de liaisons.
- Expressions régulières dans les matchers : coût de retour arrière non borné, divergences entre moteurs, contournements par encodage. Écartées en 0.1.
- Code de handler ou script dans le paquet : interdit par l'invariant 1.
- Manifeste ou comportement éclatés en plusieurs fichiers : versionnement atomique et références croisées plus fragiles ; un seul `rule.json`, fixtures séparées seulement pour les données volumineuses.
- Tests dans des fichiers séparés : rejeté pour garder la règle, ses tests et sa version solidaires et contrôler la couverture dans un seul document.
- Génération automatique des types Rust depuis le schéma dès M0 : dépendance de build supplémentaire et risque SCA ; types manuels plus test de conformité, réévaluation ultérieure.
- Gabarit de règle non fermé (champs libres, métadonnées hors schéma) : contraire au catalogue fermé et au refus par défaut.

## Références

- [NVD — CVE-2021-41773](https://nvd.nist.gov/vuln/detail/CVE-2021-41773), consulté le 2026-12-30 (description, versions, CVSS 9.8, note sur 2.4.50 / CVE-2021-42013).
- `AGENTS.md` (invariants, §3.1 à §3.6, §4, §5) ; `docs/plan.md` (D-001 à D-013) ; `docs/vision/capacites-defensives-et-engagement.md` (§2 à §10) ; `docs/adr/0000-gabarit.md`.
- `docs/adr/revue-croisee.md` (constats R1 à R54) ; `docs/adr/arbitrage-2026-12-30.md` (entrées A-01 à A-54, consulté le 2026-12-30) ; ADR 0002 (stack Rust), 0004 (empreinte et backends), 0005 (découpage et M0).
- JSON Schema 2020-12 : identifiant de méta-schéma `https://json-schema.org/draft/2020-12/schema`, utilisé dans le schéma ; la spécification web n'a pas été consultée pendant la rédaction. Les deux exemples ont été validés hors dépôt avec l'implémentation `jsonschema` 4.26.0 (validateur `Draft202012Validator`, formats activés) ; cette preuve externe n'est pas rejouable et la validation reproductible passe par les fixtures et la commande épinglée (A-49, exercice documentaire). À vérifier en M0 : choix et maturité d'un validateur 2020-12 en Rust, `jsonschema` sans fonctions réseau, utilisé par `wt-gate` et rejoué par `wt-engine` (A-05, A-26 ; ADR-0002).

## Amendement du 2026-12-31 (ADR-0014)

Amendement introduit par l'[ADR-0014](0014-provenance-agent.md), accepté par l'utilisateur le 2026-12-31. Le texte d'origine n'est pas réécrit ; sur les points suivants, l'ADR-0014 prime.

- **D5 et D6 (provenance).** Pour un agent, `model` devient obligatoire. `skill` et `skill_version` deviennent facultatifs et vont toujours ensemble.
- **D28 (version du schéma).** Ce seul changement corrige `wt.rule/0.1` sans nouvelle mineure, le format n'ayant fait l'objet d'aucune release.
- **Exemple 1.** Le skill cité n'existait pas. `schema/rule/0.1/examples/WT-R-0001.json` porte la provenance corrigée.
