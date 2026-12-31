# Schéma de descripteur de backend WinnieTrap 0.1 (`wt.backend-descriptor/0.1`)

Contrat normatif du `BackendDescriptor` de l'ADR-0004 D5, D8, D9, D11 à D13 et D17/D18. Le schéma `descriptor.schema.json` (JSON Schema 2020-12, `$id` `urn:winnietrap:schema:backend-descriptor:0.1`) est en monde fermé : `additionalProperties: false` à tous les niveaux, définitions dans `$defs`, aucune clé libre ni commentaire. Le descripteur est un artefact factuel produit par le backend ; son empreinte est calculée hors fichier.

## Contenu du dossier

- `descriptor.schema.json` — schéma du descripteur : identité et type du backend, version, architecture, noyau et configuration pertinente, pilote réseau, isolation obtenue, table des capacités avec bornes vérifiables.
- `fixtures/valid/` — 3 descripteurs valides : `backend_minimal` (une capacité non supportée), `backend_podman-container-unverified` (descripteur `podman_container` réaliste non vérifié : capacités en `observed` ou `unsupported`, bornes nulles, aucune revendication `exact` ou `calibrated`), `backend_podman-container-features` (fixture de couverture des sept modes et des formes de bornes, valeurs illustratives non mesurées).
- `fixtures/invalid/` — 79 mutations d'un descripteur valide, une violation structurelle par fichier.
- `fixtures/index.json` — index des fixtures : chemin, attendu (`valid`/`invalid`), motif.

Le vocabulaire des capacités, les modes et les modes maximaux par capacité sont sourcés par `schema/decoy/0.1/registry.json` et dupliqués en ligne dans le schéma pour la validation autonome.

## Conventions et interprétations

- `descriptor_format` vaut constamment `wt.backend-descriptor/0.1`. `backend_id` est un kebab-case borné à 128 caractères ; `backend_type` appartient à `podman_container`, `native_process`, `vm`.
- `backend_version` est un semver désignant la version du runtime du backend (par exemple Podman `5.8.0`), pas la version du produit émulé. `architecture` appartient à `x86_64`, `aarch64`, `armv7l`, `ppc64le`, `s390x`, `riscv64`.
- `kernel` est un objet fermé `{version, config_digest}` : version commençant par un chiffre, 128 caractères au plus, et empreinte SHA-256 hexadécimale minuscule de la configuration pertinente du noyau.
- `network_driver` est un objet fermé `{name, version}` : `name` vaut `netavark` ou `cni`, `version` est un semver.
- `isolation` est un objet fermé obligatoire reflétant l'isolation obtenue. Les garde-fous de l'ADR-0004 D8/D9 sont inscrits en constantes : `network_namespace` = `dedicated`, `dedicated_network` = `true`, `privileged` = `false`, `host_network` = `false`, `podman_socket_mount` = `false`, `cap_net_admin` = `false`, `rootfs_read_only` = `true`, `user` = `non_root`. Trois booléens factuels complètent la description : `ipv6_enabled`, `default_route`, `internet_route` (M0 : réseau dédié sans route par défaut ni Internet).
- `capabilities` contient de 1 à 15 entrées uniques `{capability, mode, bounds}`. `capability` et `mode` reprennent le vocabulaire fermé D11/D12 et les modes maximaux par capacité de `podman_container` sont exprimés par les mêmes conditions `allOf`/`if`/`then` que le profil de leurre, y compris les domaines de valeurs enum D12 (`net.tcp.timestamps` 0/1/2, `net.tcp.sack` et `net.tcp.window_scaling` booléens). `bounds` dépend du mode :

| Mode | `bounds` attendu |
| --- | --- |
| `exact` | `{value}` ; valeur scalaire entière 0 à 4294967295, booléenne ou jeton borné |
| `enum` | `{allowed}` ; 1 à 32 valeurs scalaires uniques |
| `range` | `{min, max}` ; deux entiers 0 à 4294967295 |
| `derived` | `{formula}` ; identifiant `snake_case` borné à 64 caractères |
| `calibrated` | `{min, max}` ; enveloppe numérique admissible pour la calibration, deux entiers 0 à 4294967295 |
| `observed` | `null` |
| `unsupported` | `null` |

Le descripteur ne porte ni preuve ni valeur mesurée : il déclare ce que le backend est capable d'atteindre ou de vérifier, avec des bornes vérifiables, jamais un commentaire libre (D5). Une capacité absente vaut `unsupported` (D11, D15). Aucune capacité TLS n'est déclarée en 0.1 (D14/T-014).

## Contrôles sémantiques hors JSON Schema

Le schéma valide la structure ; le gate `wt validate` doit en plus vérifier :

- `min <= max` pour les bornes `range` et `calibrated` (une borne inversée n'est pas exprimable en JSON Schema standard) ;
- l'unicité du nom de capacité, y compris lorsque deux entrées diffèrent par leur contenu (`uniqueItems` ne détecte que les doublons exacts) ;
- la cohérence du descripteur avec le type de backend déclaré dans le profil de leurre, avec l'hôte et avec les règles de dépendance de l'ADR-0004 D16 (MSS/MTU, TLS/règle, ports/sondes) ;
- la présence d'une preuve vérifiable pour toute capacité revendiquée `exact` ou `calibrated` et la fraîcheur de la calibration (D16 à D18) ;
- le refus de toute capacité hors registre (D15) et l'absence de champs libres, de secrets ou d'identité réelle.

La fixture `backend_podman-container-features` déclare des bornes `exact`, `range`, `derived` et `calibrated` uniquement pour couvrir les formes du schéma ; elle ne constitue pas une revendication de calibration.

## Validation

Les 3 fixtures valides et les 79 fixtures invalides ont été validées par un validateur JSON Schema 2020-12 réduit, temporaire et hors dépôt (mêmes mots-clés que pour `schema/decoy/0.1`) ; ce validateur n'est pas livré et le dépôt ne gagne aucune dépendance. Le contrôle JSON Schema ne peut pas rejeter une borne inversée ni un doublon de capacité dont les objets diffèrent : ces cas sont signalés dans les contrôles sémantiques du gate et ne figurent pas dans `fixtures/invalid/`.
