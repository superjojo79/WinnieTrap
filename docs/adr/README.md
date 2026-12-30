# Décisions d'architecture (ADR)

Chaque décision structurante de WinnieTrap fait l'objet d'un ADR dans ce dossier. Un ADR est daté, numéroté, jamais réécrit une fois accepté : une décision qui le contredit le remplace par un nouvel ADR qui le référence.

## Processus

1. Rédaction : un agent (DeepSeek V4.1 Flash 1214 ou Amazon Ergo 1.0) ou l'orchestrateur écrit `NNNN-titre-en-kebab-case.md` à partir du gabarit `0000-gabarit.md`.
2. Revue croisée : un relecteur (autre agent) cherche les contradictions avec AGENTS.md, la vision, les autres ADR, et les affirmations non étayées. Le rapport est versionné dans `revue-croisee.md`.
3. Arbitrage : l'orchestrateur tranche chaque constat dans un registre daté (`arbitrage-AAAA-MM-JJ.md`, ici `arbitrage-2026-12-30.md`, entrées A-01 à A-54) ; chaque auteur applique les décisions à son propre ADR.
4. Acceptation : l'orchestrateur accepte l'ADR au nom du mandat du 2026-12-30, après vérification des corrections. L'utilisateur peut révoquer une acceptation.
5. Conséquences : tout document contredit (AGENTS.md, README, vision) est mis à jour dans le même commit que l'acceptation.

## Statuts

- Proposé
- Accepté
- Remplacé par NNNN
- Refusé

## Index

| Numéro | Titre | Statut |
| --- | --- | --- |
| 0001 | [Format de règle](0001-format-de-regle.md) | Accepté (orchestrateur, 2026-12-30) |
| 0002 | [Stack Rust](0002-stack-rust.md) | Accepté (orchestrateur, 2026-12-30) |
| 0003 | [Posture et garde-fous](0003-posture-et-garde-fous.md) | Accepté (orchestrateur, 2026-12-30) |
| 0004 | [Empreinte et backends des leurres](0004-empreinte-et-backends.md) | Accepté (orchestrateur, 2026-12-30) |
| 0005 | [Découpage en jalons et contenu de M0](0005-decoupage-et-m0.md) | Accepté (orchestrateur, 2026-12-30) |
| 0006 | [Console d'approbation et de supervision](0006-console.md) | Accepté (orchestrateur, 2026-12-30) |

## Documents de revue et d'arbitrage

- [revue-croisee.md](revue-croisee.md) : rapport de la revue croisée T-008 du 2026-12-30 (54 constats R1 à R54, verdict initial défavorable).
- [arbitrage-2026-12-30.md](arbitrage-2026-12-30.md) : arbitrage de l'orchestrateur (A-01 à A-54) et suite donnée à chaque constat.

## Décisions hors ADR

Le suivi des tâches et les décisions d'orchestration D-001 à D-025 vivent dans [docs/plan.md](../plan.md). Les ADR acceptés priment sur ces décisions en cas de contradiction ; une décision D qui précise un ADR le cite.
