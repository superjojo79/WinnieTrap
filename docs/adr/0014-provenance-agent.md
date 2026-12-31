# 0014 — Provenance d'une règle produite par un agent

- Date : 2026-12-31
- Statut : Accepté (utilisateur, 2026-12-31)
- Décideur : utilisateur (acceptation explicite donnée le 2026-12-31, avant la fusion de la PR qui introduit cet ADR, issue #5)
- Rédacteur : Claude (Opus 5.6)
- Relecture : aucune revue croisée par un autre agent ; revue humaine dans la PR
- Amende : ADR-0001 D5, D6 et, pour ce seul changement, D28 (section d'amendement datée ajoutée en fin de fichier)
- Remplace : aucun
- Remplacé par : aucun

## Contexte

La provenance sert à savoir comment une règle a été produite et par quel outil. Le manifeste de `WT-R-0001` déclarait le skill `cve-to-rule` version `0.1.0`, qui n'existe pas : `AGENTS.md` et le plan (T-018) le décrivent comme à créer.

La cause est dans le contrat. L'ADR-0001 D6 et le schéma imposaient `skill` et `skill_version` à toute règle écrite par un agent. Un agent travaillant sans skill ne pouvait donc pas produire une provenance exacte : il devait inventer un skill ou se déclarer humain. À l'inverse, `model`, seul champ qui identifie le système d'IA employé, était facultatif et absent.

Aucune obligation précise du règlement européen sur l'IA n'a été identifiée comme enfreinte. L'enjeu est la traçabilité du contenu produit par une IA.

## Décision

- D1. Quand `provenance.author_kind` vaut `agent`, `provenance.model` est obligatoire.
- D2. `provenance.skill` et `provenance.skill_version` sont facultatifs, quel que soit `author_kind`, et vont toujours ensemble : l'un sans l'autre est refusé par le schéma et par le gate.
- D3. Un skill n'est cité que s'il existe dans une version identifiable et s'il a réellement servi à produire la règle. Ni le schéma ni le gate ne le vérifient ; la revue humaine s'en charge jusqu'à la livraison du skill `cve-to-rule` (T-018).
- D4. Ce changement corrige `wt.rule/0.1` sans créer `wt.rule/0.2`, par exception à l'ADR-0001 D28. L'exception est limitée à ce changement et repose sur trois faits : aucune release ni aucun tag n'a été publié, la seule règle opérationnelle est `WT-R-0001`, et le schéma, le moteur, le gate et cette règle évoluent dans la même PR. Après la première release, tout durcissement du schéma impose une nouvelle version mineure, sans exception.
- D5. La provenance du manifeste désigne la production initiale de la règle. Les révisions, y compris celles d'un autre modèle, sont tracées par l'historique git et par la section « Provenance et licence » du README de la règle.

## Conséquences

- Schéma `schema/rule/0.1/rule.schema.json` : condition sur `model` et dépendance réciproque entre `skill` et `skill_version`. Les types Rust gardent des champs optionnels ; l'obligation est portée par le schéma, que le moteur et le gate appliquent.
- Fixtures : une valide (agent sans skill) et une invalide (agent sans modèle) ajoutées ; les deux fixtures d'appariement existantes restent invalides, pour ce nouveau motif.
- Un test de `wt-gate` confronte désormais toutes les fixtures de l'index au schéma ; auparavant, seule une fixture invalide l'était.
- `WT-R-0001` 0.3.2 et l'exemple 1 de l'ADR-0001 ne citent plus de skill et indiquent « DeepSeek V4.1 Flash 1214 ». Ce modèle vient de l'en-tête de l'ADR-0001 et du plan (T-010), pas d'une vérification indépendante.
- `AGENTS.md` section 5 est mis à jour.
- Une règle 0.1 écrite hors du dépôt par un agent sans `model` serait désormais refusée au chargement. Aucune n'est connue.

## Points contestés et objections

- D4 déroge à une règle de compatibilité acceptée, ce qui crée un précédent. L'exception est donc bornée dans le temps et motivée par des faits vérifiables.
- `model` est une chaîne libre et déclarative : elle ne prouve pas quel modèle a servi.
- D5 laisse dans le manifeste un seul modèle alors que `WT-R-0001` a été révisée par un autre. Une liste de contributeurs serait plus fidèle, mais elle change la forme du contrat ; elle relève d'une éventuelle 0.2.

## Alternatives écartées

- Créer `wt.rule/0.2` : conforme à D28 à la lettre, mais le moteur, le gate et les fixtures devraient porter deux contrats, ou migrer aussitôt, pour un format qui n'a encore aucun utilisateur extérieur.
- Créer un skill vide pour rendre la mention vraie : la provenance resterait fausse, la règle n'ayant pas été produite avec lui.
- Déclarer `author_kind: human` : faux.
- Supprimer `skill` du contrat : le champ redevient utile dès la livraison de T-018.
- Laisser `model` facultatif : un agent pourrait alors ne déclarer ni skill ni modèle, et la provenance ne dirait plus rien.

## Références

- Issue [#5](https://github.com/superjojo79/WinnieTrap/issues/5).
- [ADR-0001](0001-format-de-regle.md) D5, D6, D28, D29 ; `AGENTS.md` sections 4, 5 et 9 ; [plan](../plan.md) T-010, T-017 et T-018.
