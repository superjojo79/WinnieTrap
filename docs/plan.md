# Plan, tâches et statut

> Source de vérité du suivi de WinnieTrap. Tenue par l'orchestrateur, mise à jour à chaque incrément (dès qu'un jalon, une tâche, une décision ou un statut change).
>
> Dernière mise à jour : 2026-12-30 23:50 CET.

## 1. Cap

- Mission et invariants : [AGENTS.md](../AGENTS.md). Vision et arbitrages : [docs/vision/capacites-defensives-et-engagement.md](vision/capacites-defensives-et-engagement.md), section 10.
- Phase courante : clôture de la phase 1 (cadrage) par les ADR et le glossaire, puis socle M0.
- Dernier commit de référence : `ff30d1e`.
- Prochaine action : accepter les ADR 0001 à 0006 après revue croisée, puis attaquer M0.

## 2. Jalons

Les jalons remplacent la borne de version (vision, 10.1). Chaque critère de sortie est détaillé dans l'ADR-0005.

| Jalon | Contenu | Critère de sortie (résumé) | Statut |
| --- | --- | --- | --- |
| M0 | Squelette complet en observation | Règle WT-R-0001 (CVE-2021-41773, HTTP clair, conteneur Podman) -> événements NDJSON -> sink HTTP de test ; observation seule ; tests HappyPath, ErrorPath, Boundaries, Empreinte verts ; mutation ≥ 95 % sur le paquet ; SCA sans vulnérabilité runtime ; `cargo test` vert sous Windows et sous Linux (WSL). | En préparation |
| M1 | Blocage d'IP automatique et console d'approbation | Événement d'attaque en échange établi -> blocage TTL court (IPv4, IPv6 en /128), liste dédiée, quotas, anti-lockout, audit ; console : file d'approbation, décision, expiration, journal. | Planifié |
| M2 | Tarpit et profilage d'engagement | Budgets temps et ressources respectés, télémétrie jamais retardée, tests dédiés. | Planifié |
| M3 | Connecteurs d'action et supervision | Contrat commun livré d'abord, puis Entra, Wazuh, Azure/Windows, Fortinet en parallèle, validés contre simulateurs (aucun labo réel disponible) ; vue de supervision en lecture seule dans la console. | Planifié |
| M4 | Canaris de détection | Quatre types (identifiants factices, documents appât, secrets dans dépôts, entrées d'annuaire), canal de rappel contrôlé, faux positifs neutralisés. | Planifié |
| M5 | Collecteurs d'interactions entrantes | DNS et HTTP d'abord, capture corrélée, aucune sortie réseau, aucun relais. | Planifié |

## 3. Tâches en cours

| ID | Tâche | Agent (modèle) | Statut | Preuve attendue |
| --- | --- | --- | --- | --- |
| T-001 | ADR-0001 format de règle | `adr_rule_format` (DeepSeek V4.1 Flash 1214) | Lancée | `docs/adr/0001-format-de-regle.md` |
| T-002 | ADR-0002 stack Rust | `adr_rust_stack` (DeepSeek V4.1 Flash 1214) | Lancée | `docs/adr/0002-stack-rust.md` |
| T-003 | ADR-0003 posture et garde-fous | `adr_posture` (DeepSeek V4.1 Flash 1214) | Lancée | `docs/adr/0003-posture-et-garde-fous.md` |
| T-004 | ADR-0004 empreinte et backends | `adr_fingerprint` (Amazon Ergo 1.0) | Lancée | `docs/adr/0004-empreinte-et-backends.md` |
| T-005 | ADR-0005 jalons et M0 | `adr_milestones` (DeepSeek V4.1 Flash 1214) | Lancée | `docs/adr/0005-decoupage-et-m0.md` |
| T-006 | ADR-0006 console | `adr_console` (Amazon Ergo 1.0) | Lancée | `docs/adr/0006-console.md` |
| T-007 | Glossaire | `glossary_writer` (Amazon Ergo 1.0) | Lancée | `docs/vision/glossaire.md` |
| T-008 | Revue croisée des ADR | `adr_cross_reviewer` (Amazon Ergo 1.0) | À lancer après T-001 à T-006 | Rapport de revue |
| T-009 | Amendement AGENTS.md (invariant 13, commandes, arborescence) | Orchestrateur | Après acceptation ADR-0002 et 0003 | Diff + commit |
| T-010 | Squelette Rust M0 | Agents à affecter | Après T-009 | Crates + tests verts |

## 4. Décisions d'orchestration

Décisions prises par l'orchestrateur dans le cadre fixé par l'utilisateur (mandat du 2026-12-30 : « Tu prends les décisions les plus rationnelles dans le cadre du projet et tu les consignes »). Elles sont révocables par l'utilisateur ; les ADR 0001 à 0006 les détaillent et peuvent les contester, l'arbitrage final reste à l'orchestrateur.

| ID | Décision | Raison |
| --- | --- | --- |
| D-001 | Licence double MIT OR Apache-2.0 ; fichiers `LICENSE-MIT`, `LICENSE-APACHE` ; champ `license = "MIT OR Apache-2.0"` dans chaque `Cargo.toml`. | Choix de l'utilisateur (2026-12-30 23:36) ; standard de l'écosystème Rust. |
| D-002 | Dépôt distant GitHub public ; branche `master` ; poussée par l'orchestrateur. | Choix de l'utilisateur (2026-12-30 23:36). |
| D-003 | Développement et tests du moteur sur Windows ; leurres conteneurisés sous Podman ou WSL2 local ; aucun labo réel pour M3, connecteurs validés contre simulateurs. | Choix de l'utilisateur (2026-12-30 23:36) ; Podman 5.8 et WSL2 Ubuntu déjà présents. |
| D-004 | Modèles d'agents limités à DeepSeek V4.1 Flash 1214 (`pplx_asi_deepseek_v4_1_flash_1214`, effort high) pour la rédaction et Amazon Ergo 1.0 (`pplx_asi_ergo_1_0`, effort high) pour la relecture critique. | Mandat de l'utilisateur. |
| D-005 | Les agents n'écrivent jamais dans git ; un fichier n'a qu'un seul agent rédacteur à la fois ; l'orchestrateur relit, teste et commite. | Éviter les collisions d'index et garder une trace unique. |
| D-006 | Les ADR sont acceptés par l'orchestrateur au nom du mandat ; l'utilisateur peut les révoquer. Tant que l'ADR-0003 n'est pas accepté et AGENTS.md amendé dans le même commit, l'invariant 13 reste en vigueur tel quel, mais rien n'est activé sans lui. | Règle AGENTS.md §9. |
| D-007 | Format normatif des règles : JSON validé par JSON Schema 2020-12 ; pas de YAML. | Strict, sans ambiguïté de parsing, une seule source pour le moteur, le gate et le skill. |
| D-008 | Architecture hexagonale Rust : noyau pur et synchrone (aucune I/O, temps et aléas injectés), adaptateurs asynchrones minces. | Condition pratique du seuil de 95 % de mutants avec cargo-mutants. |
| D-009 | Contenu de M0 : règle WT-R-0001 émulée sur CVE-2021-41773 (Apache httpd 2.4.49, traversée de chemin, HTTP clair), un conteneur Podman, événements NDJSON vers un sink HTTP local de test, mode observation seule. | HTTP en clair : pas de dépendance TLS au M0 ; CVE très scannée donc télémétrie réelle ; exploit en une requête donc HappyPath net ; corrigée en 2.4.50 donc sans ambiguïté de version. |
| D-010 | Télémétrie : NDJSON, une enveloppe versionnée par événement (`schema_version`, valeur initiale `wt.event/0.1`), schéma JSON dans `schema/`. | Invariant 9 (intégrité), simplicité de transport vers le SIEM. |
| D-011 | Workspace Rust : `crates/wt-core` (noyau pur : modèle de règle, événements, politique, garde-fous), `crates/wt-engine` (interpréteur, runtime des leurres, sink), `crates/wt-fingerprint` (empreinte), `crates/wt-gate` (CLI de validation, binaire `wt`) ; `crates/wt-console` à M1. | Frontières alignées sur la règle des mutants et sur l'ADR-0002. |
| D-012 | Arborescence conforme à AGENTS.md §7 : `docs/adr/`, `docs/vision/`, `schema/`, `rules/WT-R-xxxx/`, `crates/`, `decoys/`, `playbooks/`, `connectors/`, `collectors/`, `canaries/`, `tools/`. | Pas de rupture avec la vision. |
| D-013 | Toolchain Rust absente de Windows au moment du mandat : installation de rustup (stable, canal stable) par l'orchestrateur, MSRV fixée dans l'ADR-0002. | Rendre M0 exécutable localement. |

## 5. Points tranchés par l'utilisateur

Réponses du 2026-12-30 23:36, consignées ici ; reprises dans les documents concernés.

| Question | Réponse |
| --- | --- |
| Licence | Apache-2.0 OR MIT |
| Dépôt distant | GitHub public |
| Où tournent les leurres conteneurisés | WSL2 ou Podman sur ce poste |
| Labos réels pour M3 | Aucun pour l'instant (simulateurs uniquement) |

## 6. Journal de bord

- 2026-12-30 23:36 : l'utilisateur confie l'orchestration ; modèles d'agents imposés ; réponses licence, dépôt, tests locaux, labos. Plan créé, licences ajoutées, ADR et glossaire lancés (T-001 à T-007).
