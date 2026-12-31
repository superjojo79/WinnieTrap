# Schéma de profil de leurre WinnieTrap 0.1 (`wt.decoy-profile/0.1`)

Contrat normatif du profil de leurre `decoys/<decoy_id>/profile.json` (ADR-0004 D1 à D4, D11 à D18, D24, D32). Le schéma `profile.schema.json` (JSON Schema 2020-12, `$id` `urn:winnietrap:schema:decoy-profile:0.1`) est en monde fermé : `additionalProperties: false` à tous les niveaux, définitions partagées dans `$defs`, aucune clé libre ni champ `note`.

## Contenu du dossier

- `profile.schema.json` — schéma du profil : identité, références de règles, cible de fidélité, backend requis, marqueurs d'environnement, table des capacités avec cibles bornées, écarts assumés.
- `registry.json` — registre du vocabulaire fermé 0.1 (`wt.decoy.registry/0.1`) : types de backend, cibles de fidélité, modes de capacité, quinze capacités et modes maximaux par capacité pour `podman_container`. Les schémas du profil et du descripteur backend dupliquent ces listes pour la validation locale autonome ; le registre reste la source et un contrôle de dérive compare les deux.
- `examples/profile_apache-2.4.49.json` — profil normatif du leurre Apache 2.4.49, copie de `decoys/apache-2.4.49/profile.json`.
- `examples/manifest.json` — inventaire des exemples et de leur attendu.
- `fixtures/valid/` — 4 profils valides : `profile_minimal` (socle minimal), `profile_features` (sept modes, cible de fidélité `automated_surface`, latence calibrée, thème, modules et voisins), `profile_boundaries-max` (bornes maximales : 8 règles, 8 alias, 16 modules, 8 voisins, 15 capacités, 32 écarts, description 280), `profile_apache-2.4.49` (copie du profil normatif).
- `fixtures/invalid/` — 152 mutations d'un profil valide, une violation structurelle par fichier.
- `fixtures/index.json` — index des fixtures : chemin, attendu (`valid`/`invalid`), motif.

## Conventions et interprétations

- `profile_format` vaut constamment `wt.decoy-profile/0.1`. `profile_id` est un kebab-case borné à 128 caractères, `profile_version` un semver, `decoy_id` un identifiant borné à 64 caractères (`[a-z0-9][a-z0-9._-]*`) aligné sur le nom du dossier par le gate. `description` est optionnel, borné à 280 caractères sans caractère de contrôle.
- `rules` contient de 1 à 8 références uniques `{id, version, rule_schema, artifact}` : `id` au motif `WT-R-nnnn`, `version` semver, `rule_schema` constant `wt.rule/0.1`, `artifact` au motif `rules/WT-R-nnnn/rule.json`. Le profil ne référence que la règle ; les marqueurs produit (bannière, en-têtes, pages d'erreur, ressources par défaut, favicon) vivent dans la règle et ne sont pas surchargeables (D2).
- `fidelity` ne contient que `target`, l'une des quatre valeurs machine `not_claimed`, `automated_surface`, `manual_interaction`, `complete_exploit` (D4). Le profil n'atteste jamais de niveau vérifié : ni `verified_level`, ni `calibration_report` dans le profil ; le rapport de calibration est un artefact séparé (D4, D18). Pour M0, `target` vaut `not_claimed`.
- `backend` contient uniquement `type` (`podman_container`, `native_process` ou `vm`). Le descripteur associé vit dans `schema/backend/0.1/descriptor.schema.json` (D5).
- Aucun `profile_digest` dans le fichier source : l'empreinte est calculée par `wt-fingerprint` sur le `ResolvedProfile` canonique (D1, D18). Aucune graine de déploiement ni aucun secret (D3) ; aucune section `deployment`, `runtime` ou `probes` : la topologie est portée par `wt-engine` et le descripteur backend (D5 à D10), les sondes par le manifeste de calibration T-012 (D20).
- `environment_markers` est un objet fermé obligatoire : `hostname` (labels minuscules, 253 caractères au plus), `aliases` (0 à 8 noms uniques), `address` (IPv4 ou IPv6), `port` (1 à 65535), `certificate` (constant `null` en 0.1, aucun ADR TLS accepté, D14/T-014), `theme` (`null` ou jeton borné à 64 caractères), `compatible_modules` (0 à 16 noms `snake_case` uniques), `latency` et `neighbours` (0 à 8 voisins uniques `{hostname, address}`). Les adresses sont fictives ou documentaires ; l'appartenance aux plages de documentation et l'absence d'identité réelle d'organisation relèvent du gate (D2, D3).
- `latency` est un objet fermé `{mode, target_ms, tolerance_ms}` : `mode` vaut `documented_not_measured` avec `target_ms` et `tolerance_ms` nuls, ou `calibrated` avec deux entiers de 0 à 60000 ms (D24).
- `capabilities` contient de 1 à 15 entrées uniques `{capability, mode, required, target, proof}`. Le vocabulaire des capacités et des modes est fermé par le registre (D11, D12, D15). `required` est un booléen ; une capacité `required: true` ne peut pas être `observed` ou `unsupported` (condition `if/then`). `proof` est `null` ou une référence bornée à 128 caractères ; le mode `calibrated` exige une preuve non nulle.

### Formes de cible par mode

| Mode | `target` attendu |
| --- | --- |
| `exact` | `{value}` ou `{value, tolerance}` ; valeur scalaire entière 0 à 4294967295, booléenne ou jeton borné ; tolérance entière positive ou nulle |
| `enum` | `{value, allowed}` ; `allowed` de 1 à 32 valeurs scalaires uniques |
| `range` | `{min, max, value}` ; trois entiers 0 à 4294967295 |
| `derived` | `{formula}` ; identifiant `snake_case` borné à 64 caractères |
| `calibrated` | `{value, tolerance, calibration_digest}` ; `calibration_digest` SHA-256 hexadécimal minuscule de 64 caractères |
| `observed` | `null` |
| `unsupported` | `null` |

Les modes maximaux par capacité de l'ADR-0004 D12 sont exprimés dans le schéma par des conditions `allOf`/`if`/`then`, ainsi que les domaines de valeurs enum associés (`net.tcp.timestamps` limité à 0/1/2, `net.tcp.sack` et `net.tcp.window_scaling` booléens) : `net.ipv4.ttl` (`range`, `observed`, `unsupported`), `net.ipv6.hop_limit` (`unsupported` seul en M0), `net.tcp.timestamps`, `net.tcp.sack` et `net.tcp.window_scaling` (`enum`, `observed`, `unsupported`), `net.interface.mtu` (`exact`, `observed`, `unsupported`), `net.tcp.mss` (`derived`, `observed`, `unsupported`), `net.tcp.initial_window` et `net.tcp.window_scale_value` (`calibrated`, `observed`, `unsupported`), les six autres capacités (`observed`, `unsupported`). Une capacité absente vaut `unsupported` (D11, D15).

### Contrôles sémantiques hors JSON Schema

Le schéma valide la structure ; le gate `wt validate` doit en plus vérifier :

- l'unicité du nom de capacité, y compris lorsque deux entrées diffèrent par leur contenu (`uniqueItems` ne détecte que les doublons exacts) ;
- `min <= max`, `value` comprise dans `[min, max]` et appartenant à `allowed`, `value` cohérente avec `tolerance` et les bornes globales ;
- l'alignement de `decoy_id` sur le nom du dossier, l'existence de la règle référencée et la correspondance entre `artifact` et l'identifiant de règle ;
- la disponibilité et l'authenticité de la preuve d'une capacité `calibrated`, la fraîcheur du rapport de calibration et l'absence de capacité `calibrated` sans calibration valide (D16 à D18) ;
- le caractère fictif ou documentaire de l'adresse et l'absence d'identité réelle d'organisation, de secret ou de graine (D2, D3) ;
- le refus de toute capacité hors registre (D15), la cohérence des modes avec le descripteur backend requis et l'application des règles de dépendance de l'ADR-0004 D16 (MSS/MTU, TLS/règle, ports/sondes).

Le mode `calibrated`, les cibles `exact`/`enum`/`range`/`derived` et les références de preuve sont structurellement décrits en 0.1 ; aucune revendication de calibration réelle n'est portée par les fixtures, qui sont illustratives.

## Validation

Les 4 fixtures valides, les 152 fixtures invalides, l'exemple et le profil Apache normatif ont été validés par un validateur JSON Schema 2020-12 réduit, temporaire et hors dépôt (mots-clés `$ref` local, `type`, `const`, `enum`, `pattern`, `format` `ipv4`/`ipv6`, bornes de chaînes, de nombres, de tableaux et d'objets, `prefixItems`/`items`, `properties`/`additionalProperties`, `required`, `allOf`/`anyOf`/`oneOf`/`not`/`if`/`then`/`else`) ; ce validateur n'est pas livré et le dépôt ne gagne aucune dépendance.
