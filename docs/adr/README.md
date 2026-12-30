# Décisions d'architecture (ADR)

Chaque décision structurante de WinnieTrap fait l'objet d'un ADR dans ce dossier. Un ADR est daté, numéroté, jamais réécrit une fois accepté : une décision qui le contredit le remplace par un nouvel ADR qui le référence.

## Processus

1. Rédaction : un agent (DeepSeek V4.1 Flash 1214 ou Amazon Ergo 1.0) ou l'orchestrateur écrit `NNNN-titre-en-kebab-case.md` à partir du gabarit `0000-gabarit.md`.
2. Revue croisée : un relecteur (autre agent) cherche les contradictions avec AGENTS.md, la vision, les autres ADR, et les affirmations non étayées.
3. Acceptation : l'orchestrateur arbitre les objections, puis accepte l'ADR au nom du mandat du 2026-12-30. L'utilisateur peut révoquer une acceptation.
4. Conséquences : tout document contredit (AGENTS.md, README, vision) est mis à jour dans le même commit que l'acceptation.

## Statuts

- Proposé
- Accepté
- Remplacé par NNNN
- Refusé

## Index

| Numéro | Titre | Statut |
| --- | --- | --- |
| 0001 | Format de règle | En rédaction |
| 0002 | Stack Rust | En rédaction |
| 0003 | Posture et garde-fous | En rédaction |
| 0004 | Empreinte et backends des leurres | En rédaction |
| 0005 | Découpage en jalons et contenu de M0 | En rédaction |
| 0006 | Console d'approbation et de supervision | En rédaction |
