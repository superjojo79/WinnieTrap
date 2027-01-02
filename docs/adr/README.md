# Décisions d'architecture (ADR)

Chaque décision structurante de WinnieTrap fait l'objet d'un ADR dans ce dossier. Un ADR est daté, numéroté, jamais réécrit une fois accepté : une décision qui le contredit le remplace par un nouvel ADR qui le référence. Un amendement partiel d'un ADR accepté se fait par un nouvel ADR accepté qui le déclare en en-tête (`Amende : ...`) et par l'ajout, en fin du fichier de l'ADR amendé, d'une section `## Amendement du AAAA-MM-JJ (ADR-NNNN)` datée, sans modification du texte d'origine (règle introduite le 2026-12-31 avec l'ADR-0007).

## Quand écrire un ADR

Ces règles appliquent l'[ADR-0009](0009-jalons-intermediaires.md) D2 ([#25](https://github.com/superjojo79/WinnieTrap/issues/25)).

1. Un ADR s'écrit seulement s'il bloque le jalon en cours ou le suivant, ou s'il lève un prérequis d'exposition réelle.
2. Il vise deux pages, soit environ 1 000 mots : contexte, décision, conséquences, alternatives. Les détails vont dans une annexe, un schéma ou le code.
3. Une idée plus lointaine tient en quelques lignes dans le [plan](../plan.md).
4. Un ADR accepté mais pas encore appliqué est gelé. Il est relu au début de son jalon, avant tout code, puis confirmé ou amendé.

Les ADR 0001 à 0012, écrits avant cette règle, ne sont pas réécrits pour la respecter.

## Processus

1. Rédaction : un agent (DeepSeek V4.1 Flash 1214 ou Amazon Ergo 1.0) ou l'orchestrateur écrit `NNNN-titre-en-kebab-case.md` à partir du gabarit `0000-gabarit.md`.
2. Revue croisée : un relecteur (autre agent) cherche les contradictions avec AGENTS.md, la vision, les autres ADR, et les affirmations non étayées. Le rapport est versionné dans `revue-croisee.md`.
3. Réponse aux constats : l'auteur corrige ou répond ; les désaccords restants sont présentés au propriétaire, qui tranche. L'arbitrage du 2026-12-30 (`arbitrage-2026-12-30.md`, A-01 à A-54) a suivi l'ancien processus.
4. Acceptation : seul le propriétaire du dépôt accepte, amende, refuse ou révoque un ADR ; un agent n'en accepte jamais ([ADR-0011](0011-roles-des-agents.md)). L'accord nomme l'ADR, et le statut en donne la date. Jusque-là, l'ADR reste « Proposé ». Un ADR accepté peut être amendé partiellement : l'ADR accepté déclare `Amende : ...` en en-tête, et une section `## Amendement du AAAA-MM-JJ (ADR-NNNN)` est ajoutée en fin de chaque ADR amendé, sans réécriture de son texte d'origine.
5. Conséquences : tout document contredit (AGENTS.md, README, vision) est mis à jour dans le même commit que l'acceptation.

## Statuts

- Proposé
- Accepté
- Remplacé par NNNN
- Refusé

## Index

Les ADR 0001 à 0007 avaient été acceptés par un agent. Le propriétaire les a confirmés le 2027-01-01, sans amendement, en réponse à la demande de validation du fil de vérification de M0 ([#11](https://github.com/superjojo79/WinnieTrap/issues/11), [ADR-0011](0011-roles-des-agents.md) D5).

| Numéro | Titre | Jalon concerné | Statut |
| --- | --- | --- | --- |
| 0001 | [Format de règle](0001-format-de-regle.md) | M0 | Accepté par l'orchestrateur (2026-12-30), confirmé par le propriétaire le 2027-01-01 ; amendé partiellement par 0014 le 2026-12-31 |
| 0002 | [Stack Rust](0002-stack-rust.md) | M0 | Accepté par l'orchestrateur (2026-12-30), confirmé par le propriétaire le 2027-01-01 ; amendé partiellement par 0007 et 0010 le 2026-12-31, par 0012 le 2027-01-02 |
| 0003 | [Posture et garde-fous](0003-posture-et-garde-fous.md) | M1a | Accepté par l'orchestrateur (2026-12-30), confirmé par le propriétaire le 2027-01-01 ; amendé partiellement par 0009 |
| 0004 | [Empreinte et backends des leurres](0004-empreinte-et-backends.md) | M0 | Accepté par l'orchestrateur (2026-12-30), confirmé par le propriétaire le 2027-01-01 ; amendé partiellement par 0007 le 2026-12-31 |
| 0005 | [Découpage en jalons et contenu de M0](0005-decoupage-et-m0.md) | Tous | Accepté par l'orchestrateur (2026-12-30), confirmé par le propriétaire le 2027-01-01 ; amendé partiellement par 0009 et 0012 |
| 0006 | [Console d'approbation et de supervision](0006-console.md) | M1b ; gelé jusque-là | Accepté par l'orchestrateur (2026-12-30), confirmé par le propriétaire le 2027-01-01 |
| 0007 | [TLS : périmètre, profils déclaratifs et certificats synthétiques](0007-tls.md) | M6 ; gelé jusque-là | Accepté par l'orchestrateur (2026-12-31), confirmé par le propriétaire le 2027-01-01 ; amende 0002 et 0004 le 2026-12-31 |
| 0008 | [Conservation et effacement des données](0008-conservation-et-effacement.md) | M0c | Accepté (propriétaire, 2027-01-01) |
| 0009 | [Jalons orientés vers l'utilité pour l'institution](0009-jalons-intermediaires.md) | Tous | Accepté par la fusion de sa PR (utilisateur) ; amende 0003 et 0005 |
| 0010 | [Portée de la mutation dans les PR](0010-portee-mutation-pr.md) | M0 | Accepté (propriétaire, 2026-12-31) ; amende 0002 |
| 0011 | [Séparation des rôles entre agents et propriétaire](0011-roles-des-agents.md) | Tous | Accepté (propriétaire, 2026-12-31) |
| 0012 | [Récepteur d'événements authentifié](0012-recepteur-evenements.md) | M0c | Accepté (propriétaire, 2027-01-02) ; amende 0002 et 0005 |
| 0014 | [Provenance d'une règle produite par un agent](0014-provenance-agent.md) | M0 | Accepté (utilisateur, 2026-12-31) ; amende 0001 |

## Documents de revue et d'arbitrage

- [revue-croisee.md](revue-croisee.md) : rapport de la revue croisée T-008 du 2026-12-30 (54 constats R1 à R54, verdict initial défavorable).
- [arbitrage-2026-12-30.md](arbitrage-2026-12-30.md) : arbitrage de l'orchestrateur (A-01 à A-54) et suite donnée à chaque constat.
- [revue-0007-tls.md](revue-0007-tls.md) : rapport de revue de l'ADR 0007 (T-014) du 2026-12-31 (constats R1 à R20, verdict initial défavorable) ; corrections intégrées à l'ADR 0007 le 2026-12-31, relecture de vérification (réserves C1 à C8) intégrées, ADR accepté le 2026-12-31.

## Décisions hors ADR

Le suivi des tâches et les décisions d'orchestration D-001 à D-058 vivent dans [docs/plan.md](../plan.md). Les ADR acceptés priment sur ces décisions en cas de contradiction ; une décision D qui précise un ADR le cite.
