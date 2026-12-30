# Plan, tâches et statut

> Source de vérité du suivi de WinnieTrap. Tenue par l'orchestrateur, mise à jour à chaque incrément (dès qu'un jalon, une tâche, une décision ou un statut change).
>
> Dernière mise à jour : 2026-12-30 23:55 CET.

## 1. Cap

- Mission et invariants : [AGENTS.md](../AGENTS.md). Vision et arbitrages : [docs/vision/capacites-defensives-et-engagement.md](vision/capacites-defensives-et-engagement.md), section 10.
- Phase courante : clôture de la phase 1 (cadrage) par l'acceptation des ADR 0001 à 0006 après revue croisée, puis socle M0.
- Dernier commit de référence : `46cb7af`.
- Prochaine action : vérifier les ADR remédiés, passer leur statut à Accepté, puis attaquer M0 (schéma d'événement, schéma de règle, crates, règle WT-R-0001).

## 2. Jalons

Les jalons remplacent la borne de version (vision, 10.1). Chaque critère de sortie est détaillé dans l'ADR-0005.

| Jalon | Contenu | Critère de sortie (résumé) | Statut |
| --- | --- | --- | --- |
| M0 | Squelette complet en observation, non exposé, niveau `not_claimed` | Règle WT-R-0001 (CVE-2021-41773, HTTP clair, conteneur Podman) -> événements NDJSON `wt.event/0.1` -> sink HTTP de test ; observation seule ; tests HappyPath, ErrorPath, Boundaries, Empreinte internes verts (exception datée A-07 pour les sondes externes) ; mutation ≥ 95 % par crate et globalement ; SCA sans vulnérabilité runtime ; SBOM ; `cargo test` vert sous Windows et sous Linux (WSL). | En préparation |
| M1 | Blocage d'IP automatique et console d'approbation | Événement d'attaque en échange établi -> connecteur `linux.netfilter.ip_block` (ADR T-011) avec blocage TTL court (IPv4 en /32, IPv6 en /128), liste dédiée, quotas, anti-lockout, audit chaîné ancré au SIEM ; console : authentification locale, file d'approbation, décision, expiration, journal. | Planifié |
| M2 | Tarpit et profilage d'engagement | Budgets temps et ressources respectés, télémétrie jamais retardée, canaris d'engagement dans les leurres, tests dédiés. | Planifié |
| M3 | Connecteurs d'action et supervision | Contrat commun livré d'abord, puis Entra, Wazuh, Azure/Windows, Fortinet, validés contre simulateurs (aucun labo réel disponible), livrés désactivés ; activation réelle après campagne en laboratoire autorisé ; vue de supervision en lecture seule dans la console. | Planifié |
| M4 | Canaris de détection et noyau du collecteur | Quatre types de canaris (identifiants factices, documents appât, secrets dans dépôts, entrées d'annuaire), noyau du collecteur DNS/HTTP pour le rappel, canal de rappel contrôlé, faux positifs neutralisés. | Planifié |
| M5 | Collecteurs d'interactions entrantes étendus | Protocoles étendus (LDAP, RMI, SMB...), capture corrélée, aucune sortie réseau, aucun relais ; le multi-tenant éventuel exige un ADR. | Planifié |

## 3. Tâches en cours

| ID | Tâche | Agent (modèle) | Statut | Preuve attendue |
| --- | --- | --- | --- | --- |
| T-001 | ADR-0001 format de règle | `adr_rule_format` (DeepSeek V4.1 Flash 1214) | Terminée : ADR accepté le 2026-12-30 | `docs/adr/0001-format-de-regle.md` |
| T-002 | ADR-0002 stack Rust | `adr_rust_stack` (DeepSeek V4.1 Flash 1214) | Terminée : ADR accepté le 2026-12-30 | `docs/adr/0002-stack-rust.md` |
| T-003 | ADR-0003 posture et garde-fous | `adr_posture` (DeepSeek V4.1 Flash 1214) | Terminée : ADR accepté le 2026-12-30 | `docs/adr/0003-posture-et-garde-fous.md` |
| T-004 | ADR-0004 empreinte et backends | `adr_fingerprint` (Amazon Ergo 1.0) | Terminée : ADR accepté le 2026-12-30 | `docs/adr/0004-empreinte-et-backends.md` |
| T-005 | ADR-0005 jalons et M0 | `adr_milestones` (DeepSeek V4.1 Flash 1214) | Terminée : ADR accepté le 2026-12-30 | `docs/adr/0005-decoupage-et-m0.md` |
| T-006 | ADR-0006 console | `adr_console` (Amazon Ergo 1.0) | Terminée : ADR accepté le 2026-12-30 | `docs/adr/0006-console.md` |
| T-007 | Glossaire | `glossary_writer` (Amazon Ergo 1.0) | Terminée : mis à jour selon l'arbitrage le 2026-12-30 | `docs/vision/glossaire.md` |
| T-008 | Revue croisée des ADR | `adr_cross_reviewer` (Amazon Ergo 1.0) | Terminée : 54 constats (8 bloquants, 32 majeurs, 14 mineurs) | `docs/adr/revue-croisee.md` |
| T-009 | Amendement AGENTS.md (invariants, sections 3, 5, 6, 7, 8), vision et plan | Orchestrateur | Terminée : commit du 2026-12-30 | Diff + commit |
| T-010 | Squelette Rust M0 (schémas, crates, WT-R-0001, tests) | Agents à affecter | Prochaine tâche | Crates + tests verts |
| T-011 | ADR de connecteur `linux.netfilter.ip_block` | Agent à affecter | À lancer avant l'implémentation M1 | ADR de connecteur accepté |
| T-012 | Calibration externe de l'empreinte (nmap, p0f, sondes applicatives sur référence isolée) | Agent à affecter + orchestrateur | À planifier ; lève l'exception datée de M0 | Rapport de calibration versionné |
| T-013 | ADR rétention et effacement par magasin de données | Agent à affecter | À lancer avant toute exposition réelle | ADR accepté |
| T-014 | ADR TLS (génération déterministe des certificats, profils rustls, écarts par règle) | Agent à affecter | À lancer avant toute capacité TLS | ADR accepté |
| T-015 | Rédaction de `SECURITY.md` | Agent à affecter | À lancer avant toute exposition réelle | `SECURITY.md` |
| T-016 | Remédiation des ADR après revue croisée (selon `docs/adr/arbitrage-2026-12-30.md`) | Six auteurs d'ADR + `glossary_writer` | Terminée : six ADR acceptés le 2026-12-30 | ADR corrigés et statut Accepté |

## 4. Décisions d'orchestration

Décisions prises par l'orchestrateur dans le cadre fixé par l'utilisateur (mandat du 2026-12-30 : « Tu prends les décisions les plus rationnelles dans le cadre du projet et tu les consignes »). Elles sont révocables par l'utilisateur ; les ADR 0001 à 0006 les détaillent et peuvent les contester, l'arbitrage final reste à l'orchestrateur.

| ID | Décision | Raison |
| --- | --- | --- |
| D-001 | Licence double MIT OR Apache-2.0 ; fichiers `LICENSE-MIT`, `LICENSE-APACHE` ; champ `license = "MIT OR Apache-2.0"` dans chaque `Cargo.toml`. | Choix de l'utilisateur (2026-12-30 23:36) ; standard de l'écosystème Rust. |
| D-002 | Dépôt distant GitHub public ; branche `master` ; poussée par l'orchestrateur. | Choix de l'utilisateur (2026-12-30 23:36). |
| D-003 | Développement et tests du moteur sur Windows ; leurres conteneurisés sous Podman ou WSL2 local ; aucun labo réel pour M3, connecteurs validés contre simulateurs. | Choix de l'utilisateur (2026-12-30 23:36) ; Podman 5.8 et WSL2 Ubuntu déjà présents. |
| D-004 | Modèles d'agents limités à DeepSeek V4.1 Flash 1214 (`pplx_asi_deepseek_v4_1_flash_1214`, effort high) pour la rédaction et Amazon Ergo 1.0 (`pplx_asi_ergo_1_0`, effort high) pour la relecture critique. | Mandat de l'utilisateur. |
| D-005 | Les agents n'écrivent jamais dans git ; un fichier n'a qu'un seul agent rédacteur à la fois ; l'orchestrateur relit, teste et commite. | Éviter les collisions d'index et garder une trace unique. |
| D-006 | Les ADR sont acceptés par l'orchestrateur au nom du mandat ; l'utilisateur peut les révoquer. L'invariant 13 a été remplacé par le texte de l'ADR-0003 D21 dans le même lot que l'acceptation. | Règle AGENTS.md §9. |
| D-007 | Format normatif des règles : JSON validé par JSON Schema 2020-12 ; pas de YAML. | Strict, sans ambiguïté de parsing, une seule source pour le moteur, le gate et le skill. |
| D-008 | Architecture hexagonale Rust : noyau pur et synchrone (aucune I/O, temps et aléas injectés), adaptateurs asynchrones minces. | Condition pratique du seuil de 95 % de mutants avec cargo-mutants. |
| D-009 | Contenu de M0 : règle WT-R-0001 émulée sur CVE-2021-41773 (Apache httpd 2.4.49, traversée de chemin, HTTP clair), un conteneur Podman, événements NDJSON vers un sink HTTP local de test, mode observation seule. | HTTP en clair : pas de dépendance TLS au M0 ; CVE très scannée donc télémétrie réelle ; exploit en une requête donc HappyPath net ; corrigée en 2.4.50 donc sans ambiguïté de version. |
| D-010 | Télémétrie : NDJSON, une enveloppe versionnée par événement (`schema_version`, valeur initiale `wt.event/0.1`), schéma JSON dans `schema/event/0.1/wt.event-0.1.schema.json`. | Invariant 9 (intégrité), simplicité de transport vers le SIEM. |
| D-011 | Workspace Rust : `crates/wt-core` (noyau pur : modèle de règle, interpréteur, événements, canonisation, politique, garde-fous), `crates/wt-fingerprint` (rendu octet-exact des réponses et profils), `crates/wt-engine` (adaptateurs asynchrones : écoute, spool, sink, backend), `crates/wt-gate` (CLI de validation, binaire `wt`) ; `crates/wt-console` à M1. | Frontières alignées sur la règle des mutants et sur l'ADR-0002. |
| D-012 | Arborescence conforme à AGENTS.md §7 : `docs/adr/`, `docs/vision/`, `schema/rule/0.1/`, `schema/event/0.1/`, `rules/WT-R-xxxx/`, `crates/`, `decoys/`, `playbooks/`, `connectors/`, `collectors/`, `canaries/`, `tools/`. | Pas de rupture avec la vision ; noms de dossiers de code centralisés dans `crates/`. |
| D-013 | Toolchain Rust : rustup stable installé par l'orchestrateur (Windows et WSL2 Ubuntu), version épinglée dans `rust-toolchain.toml` et MSRV fixée dans l'ADR-0002. | Rendre M0 exécutable localement. |
| D-014 | Les 54 constats de la revue croisée T-008 sont arbitrés dans `docs/adr/arbitrage-2026-12-30.md` (A-01 à A-54) ; les auteurs d'ADR appliquent l'arbitrage à leur propre fichier ; l'orchestrateur vérifie et accepte. | Revue contradictoire indépendante avant gel du cadrage ; aucun constat n'est écarté sans trace écrite. |
| D-015 | M0 est un jalon technique non exposé : niveau de fidélité publié `not_claimed`, exception datée sur les sondes externes d'empreinte, levée par la tâche T-012 avant toute exposition réelle. | Pas de revendication de fidélité sans mesures externes réelles ; livrer le socle sans bloquer sur une campagne de labo. |
| D-016 | L'invariant 14 est amendé en « falsification détectable » : enregistrements canonisés, chaînés, clé d'authentification hors de l'hôte du leurre à partir de M1, ancrage au SIEM. En M0, la chaîne SHA-256 et le sink de test local sont un banc d'essai explicitement non conforme. | Un hôte compromis contrôle ses journaux : la garantie atteignable est la détection et son coût, pas l'infalsifiabilité absolue. |
| D-017 | Engagement : contrat d'engagement dans le schéma dès M0 ; tarpit et canaris d'engagement en M2 ; canaris de détection et noyau du collecteur DNS/HTTP en M4 ; collecteurs étendus en M5. Toute révocation de session ou d'identifiant est soumise à approbation et n'est pas réversible par expiration. | Rendre le calendrier compatible avec les jalons et éviter une promesse impossible à tenir ; ne jamais automatiser une action non réversible. |
| D-018 | Mono-tenant : une organisation par connecteur jusqu'à M5 ; le multi-tenant exige un ADR dédié. | Complexité d'isolation et d'audit disproportionnée avant la validation des connecteurs de base. |
| D-019 | Source de vérité : le schéma JSON de règle et les contrôles sémantiques du gate (`wt validate`) forment le contrat normatif ; les types Rust du moteur et du gate sont écrits à la main et tenus conformes par des tests sur les fixtures du schéma ; le résumé embarqué par le skill est généré avec test de dérive. | Éviter la dérive de génération tout en gardant une seule autorité normative. |
| D-020 | M0 implémente le modèle de règle et l'interpréteur pur dans `wt-core` ; `wt-gate` ne dépend jamais de `wt-engine` ; le moteur revalide localement le schéma avec `jsonschema` sans réseau. | Garder les frontières de l'architecture hexagonale et éviter que le gate charge le runtime. |
| D-021 | Connecteur M1 `linux.netfilter.ip_block` via un service privilégié local, ensemble nftables dédié distinct des leurres, canal authentifié ; ADR de connecteur T-011 obligatoire avant implémentation. | Le blocage ne doit jamais dépendre d'un accès privilégié du leurre ni toucher la liste de protection. |
| D-022 | Politique de rétention et d'effacement par magasin de données décidée dans l'ADR T-013 avant toute exposition réelle ; M0 n'utilise que des fixtures synthétiques ; le spool est purgé après acquittement du sink et un délai de reprise borné. | RGPD et minimisation ; éviter une conservation indéfinie de données d'attaquant. |
| D-023 | Aucun jalon TLS promis ; toute capacité TLS exige d'abord l'ADR TLS (T-014) ; `rustls` et `tokio-rustls` ne figurent pas dans les dépendances de M0. | Ne pas embarquer une pile TLS non calibrée avant d'avoir décidé certificats, profils et preuves. |
| D-024 | Un connecteur validé contre un simulateur peut être fusionné et livré désactivé (absence de configuration = refus) ; son activation réelle exige une campagne de tests autorisée en laboratoire, des preuves de rollback et d'anti-lockout, et un ADR de connecteur accepté. | Aucun labo réel disponible ; ne pas exposer des actions défensives non éprouvées. |
| D-025 | `SECURITY.md` est obligatoire avant toute exposition réelle (tâche T-015). | Procédure de signalement de vulnérabilité attendue pour un dépôt public. |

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
- 2026-12-30 23:40 : dépôt GitHub public créé, premier commit poussé (`46cb7af`), rustup installé sous Windows et WSL2, outillage qualité en cours d'installation.
- 2026-12-30 23:45 : ADR 0001 à 0006 et glossaire livrés ; revue croisée T-008 commandée à un relecteur distinct.
- 2026-12-30 23:50 : revue croisée livrée (54 constats, verdict défavorable en l'état initial) ; arbitrage A-01 à A-54 rédigé ; remédiation demandée aux auteurs ; AGENTS.md, vision et plan mis à jour (invariants 7, 13, 14, 18, sections 3, 5, 6, 7, 8 ; décisions D-014 à D-025).
- 2026-12-30 23:58 : remédiations reçues et vérifiées ; ADR 0001 à 0006 acceptés (T-016, T-009) ; T-010 prête.
