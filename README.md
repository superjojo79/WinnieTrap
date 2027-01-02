# WinnieTrap

**Honeypot à règles interprétables, télémétrie vérifiable et réponse défensive sous garde-fous.**

> **Statut au 2027-01-01.** Les ADR 0001 à 0007 sont acceptés, dont l’ADR-0007 TLS qui amende partiellement les ADR-0002 et 0004, et l’ADR-0008 de conservation et d’effacement est accepté depuis le 2027-01-01. La pile Rust et les grands contrats sont arrêtés. Le jalon M0 est **livré, sa CI GitHub Actions est verte sur le commit `279783d` (run `52907709043`) et il a été accepté par le propriétaire du dépôt le 2027-01-01**.
>
> Les schémas 0.1, les paquets `wt-core`, `wt-fingerprint`, `wt-engine` et `wt-gate`, les binaires `winnietrap-decoy` et `wt-test-sink`, la règle `WT-R-0001`, le profil Apache 2.4.49, la CI et les fichiers de déploiement Podman sont présents. Les vérifications sont consignées dans le [journal du plan](docs/plan.md) : fmt, clippy, build, SCA, SBOM et validation de règle verts ; 495 tests unitaires et 25 tests d’intégration Windows, 527 tests WSL2 ; mutation workspace 99,48 % (14 équivalents en baseline, 9 timeouts comptés non tués, aucun survivant inattendu). La CI GitHub Actions `52907709043` est verte : lint, tests Ubuntu/Windows, SCA, validation de règle, mutation (1 h 43 min, rapport `ok: true`, même score de 99,48 %) et SBOM. Le propriétaire du dépôt a accepté M0 le 2027-01-01 ; cette acceptation ne vaut pas autorisation d’exposition.
>
> M0 reste un banc d’essai **non exposé, en observation seule**, limité au HTTP en clair, aux tests d’empreinte internes et au niveau de fidélité `not_claimed`. La démonstration Podman Windows `demo.ps1` a réussi le 2026-12-31 avec Podman 5.8.10 (`RESULTAT=succes`, archive locale ignorée par git `deploy/podman/out/20261231T022445Z`) ; la démonstration WSL2 `demo.sh` n’a pas pu être exécutée localement faute de Podman rootless et de mot de passe `sudo`. Un hôte Linux avec Podman rootless reste requis.

## Vision

WinnieTrap émule le comportement observable de vulnérabilités sans exposer le composant vulnérable réel. Une règle décrit des échanges et des réponses fictives ; le moteur les interprète sans exécuter de code fourni par un attaquant.

Trois piliers :

1. **Émuler** : présenter une surface crédible, cohérente avec le produit et la version visés, sans vulnérabilité, secret ni donnée réelle.
2. **Observer et détecter** : produire une télémétrie corrélée, bornée et exploitable, y compris à partir de canaris déposés sur nos propres systèmes.
3. **Agir en défense** : faire perdre du temps de manière crédible et appliquer des réponses réversibles sur nos actifs et identités, jamais sur les systèmes de l’attaquant.

La crédibilité d’un leurre ne se limite pas à son comportement fautif : bannières, en-têtes, pages d’erreur, ressources par défaut, dialecte protocolaire et profil d’empreinte doivent rester cohérents. Une réponse imparfaite peut être acceptable ; une preuve perdue ou falsifiable est un défaut bloquant.

## De la CVE à la réponse défensive

```text
CVE -> agent générateur + skill -> règle interprétable -> moteur -> leurre
    -> événement -> SIEM ou playbook -> action défensive autorisée
```

1. **Collecter** les sources publiques d’une CVE et vérifier leur provenance.
2. **Qualifier** l’émulation : si elle n’est pas crédible ou sûre, produire un refus motivé plutôt qu’une règle.
3. **Modéliser** la surface, le comportement fautif, l’empreinte, les captures, les événements et les limites.
4. **Produire** un paquet de données avec fixtures inertes et tests HappyPath, ErrorPath, Boundaries et empreinte.
5. **Vérifier** le schéma, les tests, le gate, la mutation et la chaîne de dépendances.
6. **Soumettre** une PR dédiée, accompagnée du rapport de gate et d’une revue humaine.
7. **Exploiter** les événements selon des playbooks distincts : une règle ne déclenche jamais directement une action défensive.

Le skill cible `cve-to-rule` reste à créer ; il est prévu au jalon M0b. Son absence ne doit pas être masquée par un lien vers un répertoire inexistant.

## Concepts clés

| Concept | Rôle |
| --- | --- |
| Règle | Données versionnées décrivant une surface, un comportement émulé, ses captures, sa télémétrie et ses tests. |
| Paquet de règle | Répertoire autonome contenant manifeste, règle, fixtures inertes, tests et documentation des sources. |
| Profil de leurre | Données décrivant l’empreinte, le backend et le déploiement d’un leurre, sans héritage implicite. |
| Moteur | Interpréteur des règles et adaptateurs réseau ; il ne charge ni code ni script fourni par une règle. |
| Leurres | Services synthétiques exposés dans un environnement autorisé et isolé. |
| Événement | Enveloppe canonisée `wt.event/0.2` (0.1 réservée au banc d'essai), transportée en NDJSON, avec identité, horodatage, corrélation et intégrité. |
| Canari de détection | Artefact synthétique déposé sur un actif réel ; son utilisation produit un signal à haute fidélité. |
| Collecteur entrant | Capteur passif sur infrastructure dédiée, qui reçoit et journalise sans relayer ni désérialiser les données reçues. |
| Playbook | Politique reliant des événements à des décisions de réponse, avec approbation lorsque nécessaire. |
| Connecteur | Adaptateur vers un catalogue fermé d’actions défensives sur Windows, Entra, Azure, Wazuh ou Fortinet. |
| Garde-fous | Anti-lockout, quotas, TTL, idempotence, réversibilité, audit et refus par défaut. |
| Engagement | Tarpit ou leurres de données bornés, cohérents avec le produit émulé et sans dégrader la télémétrie. |
| Fidélité | Niveau vérifié pour un quadruplet règle, profil résolu, backend et manifeste de sondes ; jamais une propriété de la règle seule. |

Le vocabulaire détaillé figure dans le [glossaire](docs/vision/glossaire.md).

## Ce que contient une règle

Un paquet de règle réunit :

- un manifeste stable : identifiant, version, CVE, produits concernés, références, provenance et licence ;
- une surface protocolaire et des conditions de correspondance ;
- une machine à états et des réponses synthétiques ;
- une empreinte produit et les limites connues de sa fidélité ;
- des champs de capture, des bornes et un traitement inerte des données ;
- des événements typés, leur sévérité et leur mapping ATT&CK ;
- un profil d’engagement optionnel et borné ;
- des tests couvrant les transitions, matchers, tables, pages d’erreur et événements ;
- les sources, les approximations et les écarts de comportement.

Une règle ne contient ni accès arbitraire au réseau ou aux fichiers, ni payload actif, ni action défensive. Le contrat normatif est le schéma JSON 2020-12 et les contrôles sémantiques de `wt validate`, décrits dans le [guide des schémas](schema/README.md).

## Capacités défensives et engagement

La cible fonctionnelle couvre :

- le ralentissement crédible d’un attaquant dans des budgets de temps et de ressources ;
- le blocage automatique strictement borné d’une adresse IP unique après un événement d’attaque applicatif sur échange établi ;
- l’isolation, la restriction, la révocation ou la rotation d’identifiants sous approbation et garde-fous ;
- les connecteurs Microsoft, Entra/Azure, Wazuh et, en option, Fortinet, livrés d’abord désactivés ;
- les canaris de détection sur nos systèmes, avec canal de rappel contrôlé et neutralisation documentée des faux positifs ;
- les collecteurs DNS, HTTP, LDAP, RMI et SMB sur infrastructure dédiée, sans sortie vers l’attaquant ;
- la corrélation multi-protocoles et la supervision en lecture seule.

Les capacités et leurs limites sont développées dans [Capacités défensives et engagement](docs/vision/capacites-defensives-et-engagement.md). Leur présence dans la vision ne signifie pas qu’elles sont livrées.

## Exigences non négociables

### Sûreté et preuve

- Les règles restent des données ; aucun code arbitraire n’est évalué.
- Aucun payload, fichier ou commande reçu n’est exécuté, résolu, désérialisé ou interprété.
- Aucun secret réel, aucune donnée réelle et aucune vraie version vulnérable ne sont exposés.
- Aucun contenu contrôlé par un attaquant ne peut provoquer une sortie réseau.
- Toute entrée inconnue, malformée ou surdimensionnée échoue en mode fermé, avec réponse neutre et événement.
- Les limites de taille, durée, échanges, mémoire et cadence sont explicites.
- Les réponses, décisions et événements sont déterministes à environnement et graine déclarés, hors horodatage et identifiants de corrélation.
- Les données d’attaquant ne peuvent ni injecter, ni tronquer, ni falsifier un journal ou un identifiant.

### Actions défensives

- Le catalogue d’actions est fermé et le refus est la valeur par défaut.
- Les cibles protégées ne peuvent jamais être atteintes : l’anti-lockout est testé.
- Le démarrage se fait en observation ; l’activation réelle exige un rodage et une décision explicite.
- Les actions automatiques sont réversibles, éligibles, bornées par TTL et quotas, idempotentes et auditables.
- Les actions destructrices, à fort rayon d’impact ou non réversibles exigent une approbation humaine traçable.
- En cas de doute ou d’indisponibilité d’un composant de garde, l’action n’est pas exécutée.

### Audit et données

- Chaque décision et action doit être canonisée, chaînée, authentifiée et ancrée hors de l’hôte du leurre.
- La chaîne SHA-256 et le sink local de M0 sont un banc d’essai : ils ne satisfont pas cet invariant de production.
- Chaque magasin déclare finalité, contenu, accès, conservation et effacement. L’[ADR-0008](docs/adr/0008-conservation-et-effacement.md), accepté le 2027-01-01, fixe cette politique ; son application reste requise avant toute exposition réelle (T-013, issues #47 à #52).
- Les essais et la CI utilisent uniquement des fixtures synthétiques.

### Qualité

- Chaque règle embarque HappyPath, ErrorPath, Boundaries et contrôles d’empreinte.
- Les tests d’intégration couvrent le chemin socket réel vers sink, y compris les modes dégradés.
- Le seuil de mutation est de 95 % de mutants tués, globalement et par paquet concerné, vérifié chaque nuit ; une PR n’évalue que les mutants de son diff et n’admet aucun survivant non justifié ([ADR-0010](docs/adr/0010-portee-mutation-pr.md)).
- Les dépendances de runtime ne doivent avoir aucune vulnérabilité connue ; lockfile, SBOM et analyse SCA font partie du gate.
- Les connecteurs sont validés contre des simulateurs, jamais contre un tenant réel en CI.

## Architecture arrêtée

La pile est Rust, avec la toolchain `1.101.0` épinglée par `rust-toolchain.toml`. Les crates et composants ont les responsabilités suivantes :

| Composant | État réel | Responsabilité |
| --- | --- | --- |
| `wt-core` | Présent | Noyau pur synchrone : modèle de règle, interpréteur, politique, événements et canonisation. |
| `wt-fingerprint` | Présent | Rendu octet-exact HTTP/1.x et rendu des profils d’empreinte, sans dépendance asynchrone. |
| `wt-engine` | Présent | Adaptateurs asynchrones : écoute HTTP, spool avec `fsync`, client sink HTTP/1.1 sur socket Unix, backend Podman minimal et sink de test. |
| `wt-gate` | Présent | Binaire `wt` : validation, contrôle de mutation et contrôle des dépendances ; ne dépend jamais de `wt-engine`. |
| `wt-telemetry` | Partiel | Binaire `wt-receiver` : réception et stockage des événements 0.2 sur socket Unix de test ; ni TLS ni scellement (ADR-0012, étape 1 sur 5). |
| `wt-console` | M1b, non créé | Processus séparé d’approbation et de supervision, rendu serveur sans JavaScript. |
| `winnietrap-decoy` | Présent | Point d’entrée du leurre M0. |
| `wt-test-sink` | Présent | Banc de réception des événements pour les tests, pas un sink de production. |

Les règles et profils sont des données JSON fermées. `WT-R-0001` cible uniquement la traversée de chemin CVE-2021-41773 sur Apache httpd 2.4.49 en HTTP clair : lectures de fichiers synthétiques, sans CGI, sans SSRF et sans Apache réel.

La topologie M0 isole le leurre et le sidecar sink dans des espaces réseau distincts. Le leurre n’a ni port publié ni route par défaut ; un socket Unix partagé sert à la livraison des événements. La [démonstration Podman](deploy/podman/README.md) décrit ce banc d’essai.

TLS est hors M0. Toute ouverture ultérieure est bornée par l’[ADR-0007](docs/adr/0007-tls.md) à `rustls` et `tokio-rustls`, avec TLS 1.2/1.3 et le fournisseur `aws-lc-rs`, sans OpenSSL ni second moteur TLS. Le TLS des leurres est prévu au jalon M6 ; aucun jalon TLS n’est prévu pour les collecteurs.

## Jalons

| Jalon | Contenu | État |
| --- | --- | --- |
| M0 | Squelette vertical en observation : schémas, règle, profil, leurre HTTP, spool, sink de test, gate et banc Podman. | CI GitHub Actions verte sur `279783d` ; corrections du bilan puis revue humaine en attente |
| M0b | Chaîne CVE vers règle : skill `cve-to-rule`, événements 0.2, deux règles sur d’autres produits, puis point d’arrêt. | Planifié |
| M0c | Observation réelle au périmètre Internet, sans blocage : faux positifs et attaques manquées. | Planifié |
| M1a | Alerte et liste d’IP à TTL court pour un blocage au niveau de l’institution, sous garde-fous. | Planifié |
| M4a | Détection interne d’un poste ou d’un utilisateur compromis : leurres internes et comptes factices, en alerte seule. | Planifié |
| M1b | Console d’approbation. | Planifié |
| M6 | TLS des leurres. | Planifié |
| M4b | Autres canaris et collecteur cœur DNS/HTTP de callbacks. | Planifié |
| M7 | Isolation WebAssembly pour les CVE difficiles à émuler, après un ADR accepté. | Conditionnel |
| M3a | Contrat commun des connecteurs, Wazuh et supervision en lecture seule ; actions livrées désactivées. | Planifié |
| M3b | Connecteurs Fortinet, Defender, puis Entra, un à la fois, livrés désactivés. | Planifié |
| M2 | Tarpit et profils d’engagement. | Planifié |
| M5 | Collecteurs LDAP/RMI/SMB étendus et campagne multi-protocoles. | Planifié |

Le tableau suit l’ordre d’exécution. Les numéros d’origine sont conservés et ne l’indiquent plus ([ADR-0009](docs/adr/0009-jalons-intermediaires.md)).

M0 ne comprend ni action défensive, ni playbook, ni connecteur, ni console, ni canari, ni collecteur, ni envoi vers un SIEM de production, ni exposition réelle. L’exception datée A-07 permet les seuls tests d’empreinte internes à M0 ; T-012 reste requis avant toute revendication `automated_surface` ou exposition réelle.

### Preuves locales, CI et limites

Les vérifications locales et en CI suivantes sont consignées dans le [journal du plan](docs/plan.md) :

- tous les crates et binaires M0 sont livrés ; les tests HappyPath, ErrorPath, Boundaries et empreinte de `WT-R-0001` sont verts ;
- les tests d’intégration sur sockets réels couvrent le leurre, le sink, le spool, la dégradation du sink et l’absence de perte silencieuse ;
- le gate de mutation est vert : 1999 mutants, 1724 tués, 14 équivalents en baseline, 9 timeouts comptés non tués, aucun survivant inattendu ; score global 99,48 % et par crate au-dessus de 95 % ;
- SCA, SBOM CycloneDX 1.5, lint, build et validation de règle sont verts ;
- la CI GitHub Actions `52907709043` est verte sur le commit `279783d` : lint, tests Ubuntu/Windows, SCA, validation de règle, mutation et SBOM ; le rapport de mutation `ok: true` est archivé comme artefact ;
- la démonstration Podman Windows a réussi le 2026-12-31 avec Podman 5.8.10 ; la démonstration WSL2 n’a pas pu être exécutée localement faute de Podman rootless et de mot de passe `sudo`.

M0 a été accepté par le propriétaire du dépôt le 2027-01-01. La calibration externe T-012 reste requise avant toute exposition réelle, et l’[ADR-0008](docs/adr/0008-conservation-et-effacement.md) de conservation/effacement, accepté le 2027-01-01, doit être appliqué (issues #47 à #52) ; ces prérequis ne sont pas confondus avec l'acceptation du banc d’essai M0 non exposé.

## Démarrer et vérifier M0

Prérequis : Rust `1.101.0` via `rust-toolchain.toml`. Sous Windows PowerShell, préfixer le `PATH` par `%USERPROFILE%\.cargo\bin`. Exécuter les commandes depuis la racine du dépôt.

Ces commandes sont les références de vérification. La CI GitHub Actions est verte sur le commit `279783d` ; la revue humaine reste à obtenir avant acceptation.

| Action | Commande |
| --- | --- |
| Build | `cargo build --workspace --locked` |
| Tests unitaires | `cargo test --workspace --lib --locked` |
| Tests d’intégration | `cargo test --workspace --test '*' --locked` |
| Tests de mutation | `cargo mutants --workspace --cargo-arg=--locked --jobs <N>` (N = vCPU du runner, 4 en CI, avec `CARGO_BUILD_JOBS=2` et `RUST_TEST_THREADS=2` ; sous Linux, `ulimit -v 3145728` avant, D-059) puis `cargo run -p wt-gate --locked --bin wt -- gate mutation mutants.out/outcomes.json` |
| SCA | `cargo deny check` et `cargo audit` |
| Lint | `cargo fmt --all -- --check` et `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| SBOM | `cargo cyclonedx --format json --spec-version 1.5 --license-strict --override-filename bom.cdx` |
| Validation d’une règle | `cargo run -p wt-gate --locked --bin wt -- validate rules/WT-R-xxxx` |
| Dépendances du workspace | `cargo run -p wt-gate --locked --bin wt -- gate deps` |

Pour valider la règle livrée, remplacer `rules/WT-R-xxxx` par `rules/WT-R-0001`. La CI d’acceptation utilise `ubuntu-24.04` et `windows-latest` ; voir [le workflow CI](.github/workflows/ci.yml).

### Contrats CLI des binaires M0

D-033 fige les formes suivantes, portées par les binaires livrés et vérifiées par les tests d’intégration et la démonstration Podman :

```text
winnietrap-decoy --rule <répertoire> --decoy <répertoire> --schema <racine> --listen <ip:port> --spool-dir <répertoire> --sink-socket <chemin> --seed <64 hex minuscules>
wt-test-sink --socket <chemin> --ndjson <fichier> --test-listen <ip:port> --schema <racine> --rules <répertoire>
```

Pour la démonstration conteneurisée, utiliser les scripts et les prérequis du [guide Podman](deploy/podman/README.md) :

```powershell
powershell -ExecutionPolicy Bypass -File deploy\podman\demo.ps1
```

```sh
bash deploy/podman/demo.sh
```

La démonstration Windows `demo.ps1` a réussi le 2026-12-31 avec Podman 5.8.10 (`RESULTAT=succes`, archive locale ignorée par git `deploy/podman/out/20261231T022445Z`). La démonstration WSL2 `demo.sh` n’a pas pu être exécutée localement faute de Podman rootless et de mot de passe `sudo` ; un hôte Linux avec Podman rootless reste requis. Le détail des contrôles et des limites figure dans le [guide Podman](deploy/podman/README.md).

## Hors périmètre et ligne rouge

- Pas de TLS, HTTP/2, HTTP/3 ou décodage chunké en M0.
- Pas de tarpit d’exécution, d’action défensive, de console, de canari ou de collecteur en M0.
- Pas de sink SIEM de production, de données réelles ou d’exposition Internet en M0.
- Pas de marquage `automated_surface` avant la campagne externe T-012.
- Jamais de contre-attaque, d’accès aux systèmes de l’attaquant ou d’action offensive, même pour collecter du renseignement.
- Jamais de sondes tierces déclenchées par un événement attaquant ou dirigées contre une cible publique.
- La collecte reste limitée à nos actifs, à des canaux contrôlés ou publics et au strict nécessaire documenté.

## Carte documentaire

| Document | Contenu |
| --- | --- |
| [AGENTS.md](AGENTS.md) | Source de vérité pour les agents et les contributeurs : invariants, qualité et commandes. |
| [AGENT.md](AGENT.md) | Point d’entrée secondaire renvoyant vers `AGENTS.md`. |
| [CLAUDE.md](CLAUDE.md) | Point d’entrée secondaire renvoyant vers `AGENTS.md`. |
| [docs/plan.md](docs/plan.md) | Tâches, décisions D-xxx, journal et preuves d’avancement. |
| [docs/adr/README.md](docs/adr/README.md) | Index et statut des décisions d’architecture. |
| [docs/vision/glossaire.md](docs/vision/glossaire.md) | Vocabulaire du projet. |
| [Capacités défensives et engagement](docs/vision/capacites-defensives-et-engagement.md) | Vision fonctionnelle des capacités défensives, canaris et collecteurs. |
| [schema/README.md](schema/README.md) | Schémas règle, événement, profil de leurre et descripteur de backend. |
| [rules/WT-R-0001/README.md](rules/WT-R-0001/README.md) | Sources, comportement et limites de la première règle. |
| [decoys/apache-2.4.49/README.md](decoys/apache-2.4.49/README.md) | Profil et écarts de fidélité du leurre Apache. |
| [deploy/podman/README.md](deploy/podman/README.md) | Prérequis et démonstration conteneurisée M0. |
| [SECURITY.md](SECURITY.md) | Signalement des vulnérabilités et des fuites de données. |
| [.github/workflows/ci.yml](.github/workflows/ci.yml) | Contrôles d’intégration continue et plateformes d’acceptation. |
| [.github/workflows/scheduled.yml](.github/workflows/scheduled.yml) | Contrôles planifiés de la chaîne de dépendances. |
| [.github/dependabot.yml](.github/dependabot.yml) | Suivi automatisé des dépendances. |

## Contribuer

- Lire et appliquer [AGENTS.md](AGENTS.md) avant toute modification.
- Relier chaque changement à une exigence ou une CVE, avec tests et documentation à jour.
- Fournir le rapport du quality gate ; aucune vulnérabilité runtime connue, aucun secret et aucun payload actif ne sont acceptés.
- Obtenir une revue humaine. Pas d’auto-fusion, en particulier pour les règles, playbooks et connecteurs.
- Signaler toute vulnérabilité réelle ou fuite selon [SECURITY.md](SECURITY.md).

## Licence

WinnieTrap est distribué au choix sous licence [MIT](LICENSE-MIT) **ou** [Apache-2.0](LICENSE-APACHE).
