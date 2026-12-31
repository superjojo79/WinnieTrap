# 0011 — Séparation des rôles entre agents et propriétaire

- Date : 2026-12-31
- Statut : Accepté (propriétaire du dépôt, 2026-12-31, réponse à la question posée dans le fil de travail, option « ADR et invariants seulement »)
- Décideur : propriétaire du dépôt
- Rédacteur : Claude (Opus 5.6)
- Relecture : aucune revue croisée par un autre agent
- Amende : aucun ADR ; remplace la décision D-006 du plan et l'étape 4 du processus des ADR
- Remplace : aucun
- Remplacé par : aucun

## Contexte

Les ADR 0001 à 0007 ont été acceptés par l'agent orchestrateur (D-006), qui a aussi relu la baseline de mutation. La revue croisée existe, mais la décision finale est restée à un agent. Une même erreur de raisonnement peut alors toucher partout à la fois : la règle WT-R-0001 et ses tests ont manqué les mêmes variantes ([#1](https://github.com/superjojo79/WinnieTrap/issues/1), [#23](https://github.com/superjojo79/WinnieTrap/issues/23)).

## Décision

D1. Un agent propose, relit et vérifie. Il n'accepte jamais : l'accord vient du propriétaire, nommément ou par une instruction générale selon D3.

| Élément | Écrit par | Relu par |
| --- | --- | --- |
| ADR, invariants, AGENTS.md | Agent A | Agent B, autre modèle si possible |
| Règle CVE et profil de leurre | Agent A | Agent B |
| Corpus d'attaques | Agent B, sans lire la règle | Agent A |
| Schémas, catalogue d'actions, garde-fous | Agent A | Agent B |
| Baseline et seuil de mutation | Agent A | Agent B |
| Code courant | Agent A | Agent B et CI ; relecture ciblée du propriétaire |

D2. L'accord du propriétaire est un message, une réponse à une question posée ou une action de sa part sur GitHub, qui porte sur l'élément en cause. L'ADR accepté en donne la date. Le silence, une CI verte ou l'avis d'un autre agent n'en tiennent pas lieu.

D3. Un agent ne fusionne que sur instruction du propriétaire. Une instruction générale, comme « fusionne dès que la CI est verte », vaut pour la fusion et pour la revue humaine demandée ailleurs dans le dépôt. Elle couvre aussi les règles CVE, les schémas, les garde-fous et la baseline. Elle ne vaut pas acceptation d'un ADR ni d'une modification des invariants (AGENTS.md, section 2) : ces deux éléments demandent un accord qui les nomme.

D4. Chaque PR présente en dix lignes au plus la décision demandée, les risques et les désaccords entre agents, avec l'auteur, le relecteur et leurs modèles (`.github/pull_request_template.md`). L'absence de relecteur est écrite, avec sa raison.

D5. Les ADR 0001 à 0007 restent en vigueur et sont marqués « à confirmer » jusqu'à la décision du propriétaire ([#11](https://github.com/superjojo79/WinnieTrap/issues/11)).

D6. Pas de fichier `CODEOWNERS` pour l'instant. Les agents ouvrent leurs PR avec le compte du propriétaire, et GitHub n'autorise pas l'auteur d'une PR à l'approuver : une approbation obligatoire bloquerait toute fusion. À ajouter si les agents reçoivent une identité distincte ([#6](https://github.com/superjojo79/WinnieTrap/issues/6)).

## Conséquences

- AGENTS.md (3.6, 6 et 9), `docs/adr/README.md`, le gabarit et D-006 sont alignés dans la même PR.
- Le propriétaire ne donne d'accord nominatif que pour les ADR et les invariants. En contrepartie, une règle ou un schéma peut être fusionné sans qu'il l'ait lu : la relecture par un agent distinct (D1), le corpus indépendant et la CI portent alors le contrôle. L'activation d'une action défensive garde ses propres conditions (invariant 13, D-024).
- D4 présente au propriétaire ce qui mérite son attention ; le modèle de PR n'est qu'une aide, aucun contrôle automatique ne le vérifie.
- Sans protection de `master` ni identité distincte, l'historique GitHub ne distingue pas un geste du propriétaire de celui d'un agent. La date et la source de l'accord dans l'ADR compensent en partie.

## Alternatives écartées

- **Garder l'acceptation par l'orchestrateur, révocable** : une révocation suppose que le propriétaire relise tout, ce qui n'a pas eu lieu.
- **Accord nominatif aussi pour les règles, schémas, garde-fous et baseline** : proposé par le rédacteur, écarté par le propriétaire.
- **Accord nominatif pour toute PR** : saturerait le propriétaire sans gain sur le code courant.

## Références

- [AGENTS.md](../../AGENTS.md) 3.6, 6 et 9 ; [plan](../plan.md), D-004 à D-006 ; [ADR-0009](0009-jalons-intermediaires.md).
