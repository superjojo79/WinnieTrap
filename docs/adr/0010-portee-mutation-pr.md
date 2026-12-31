# 0010 — Portée de la mutation dans les PR

- Date : 2026-12-31
- Statut : Accepté (propriétaire du dépôt, 2026-12-31, réponse à la question posée dans le fil de travail)
- Décideur : propriétaire du dépôt
- Rédacteur : Claude (Opus 5.6)
- Relecture : aucune revue croisée par un autre agent
- Amende : ADR-0002 D25, D28, D29, D30
- Remplace : aucun
- Remplacé par : aucun

## Contexte

La mutation complète (1 999 mutants) a duré 1 h 43 sur le run [52907709043](https://github.com/superjojo79/WinnieTrap/actions/runs/52907709043), alors que les autres travaux finissent en moins d'une minute. Elle s'exécute sur chaque PR, même documentaire, sur chaque push `master` et chaque nuit. L'ADR-0002 D30 admet un repli sur mesure, par amendement écrit de la Definition of Done et avec une règle de blocage ([#24](https://github.com/superjojo79/WinnieTrap/issues/24)).

## Décision

D1. Le seuil de 95 %, par paquet et global, et la baseline ne changent pas. Seul le moment du passage complet change :

| Moment | Portée |
| --- | --- |
| PR sans code Rust, donnée de test ni configuration de mutation | Aucune ; le travail démarre et finit aussitôt |
| Autre PR | Mutants des lignes modifiées (`cargo mutants --in-diff`) |
| PR qui peut affaiblir la mesure hors de son diff (D2) | Complète |
| Chaque nuit, acceptation d'un jalon, étiquette de version | Complète |

Le passage complet à chaque push `master` est supprimé.

D2. Une PR passe en complet si elle supprime un fichier ou un attribut de test, ignore un test, supprime une donnée de test, ou modifie `Cargo.lock`, un `Cargo.toml`, `rust-toolchain.toml`, `.cargo/` ou la baseline. Une entrée de baseline dont seuls la ligne et la colonne changent reste en portée réduite. Le choix est fait par `tools/ci/mutation-scope.sh`, testé en CI ; une erreur fait échouer le travail.

D3. Un pourcentage n'a pas de sens sur quelques mutants. Pour une PR, `wt gate mutation-diff` exige :

- aucun survivant hors baseline ;
- un résultat pour chaque mutant du diff ; un rapport absent ou partiel échoue ;
- chaque entrée de baseline désigne encore un mutant du workspace.

Un diff sans mutant est accepté explicitement. Un timeout n'est jamais compté tué : il est publié dans le rapport de la PR et pèse sur le seuil au passage complet, sans bloquer la PR.

D4. **Règle de blocage.** Si le passage complet échoue, aucune PR n'est fusionnée, sauf celle qui corrige l'échec.

D5. L'échec ouvre une issue `mutation-nocturne`, ou complète celle déjà ouverte. L'issue ouverte matérialise le blocage. Seul ce travail d'alerte reçoit `issues: write` ; il n'exécute ni code du dépôt ni action tierce. Les passages complets ne s'annulent plus entre eux.

D6. L'acceptation d'un jalon exige un rapport complet vert sur le commit accepté, obtenu en lançant à la main le workflow planifié.

## Conséquences

- AGENTS.md 3.3, 3.6 et 6, README et plan alignés dans la même PR.
- Un défaut hors du diff peut atteindre `master` et n'être vu que la nuit suivante, soit un jour au plus. M0 n'étant pas exposé, ce délai est acceptable ; il est à réexaminer avant M0c.

## Limites

- Affaiblir une assertion sans supprimer de test échappe à D2. Le passage nocturne la rattrape, ainsi que la relecture.
- D4 repose sur la discipline de celui qui fusionne tant que `master` n'est pas protégée ([#6](https://github.com/superjojo79/WinnieTrap/issues/6)).
- GitHub peut retarder ou sauter une exécution planifiée : l'absence de rapport n'ouvre pas d'issue.

## Alternatives écartées

- **Répartir le passage complet sur plusieurs machines** : garde la garantie, mais chaque PR documentaire consommerait toujours environ sept heures de processeur. Reste possible pour accélérer la nuit.
- **Baisser le seuil ou exclure des paquets** : interdit par l'ADR-0002 D30.
- **Appliquer 95 % au diff** : sur dix mutants, un survivant bloquerait déjà ; sur cent, cinq passeraient sans justification.

## Références

- [ADR-0002](0002-stack-rust.md) D25, D28 à D30 ; arbitrage A-27 et A-44 ; [plan](../plan.md), D-042, D-052.
- cargo-mutants, [limites de `--in-diff`](https://mutants.rs/in-diff.html) et [exemple pour les PR](https://mutants.rs/pr-diff.html), cités par l'issue #24, non relus.
