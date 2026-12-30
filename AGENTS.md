# AGENTS.md — Guide des agents

> Source de vérité pour tous les agents (et les humains) qui travaillent dans ce dépôt. Tout autre fichier d'instructions (`AGENT.md`, `CLAUDE.md`, règles d'outils) doit renvoyer ici sans dupliquer le contenu.
>
> Version fondatrice 0.1 — 2026-12-30. Tant que la stack n'est pas arrêtée, les sections marquées « à compléter » le seront à l'occasion de l'ADR correspondant.

## 1. Mission et rôles

WinnieTrap est un honeypot qui interprète des règles pour émuler le comportement défaillant de CVE, tromper l'attaquant, journaliser, alimenter le SIEM et collecter un maximum d'informations sur l'attaquant. Le pipeline de référence :

```text
CVE -> agent générateur + skill -> règle interprétable -> moteur -> leurre -> télémétrie
```

Deux rôles d'agent, à ne pas confondre :

| Rôle | Ce qu'il fait | Où sont ses instructions |
| --- | --- | --- |
| Agent de codage | Contribue au dépôt : moteur, schéma, connecteurs, outillage, documentation. | Ce fichier. |
| Agent générateur de règles | Transforme une CVE en règle candidate avec ses tests. | Ce fichier et le skill `cve-to-rule` (à créer, voir section 4). |

## 2. Invariants non négociables

1. **Les règles sont des données.** Le moteur interprète ; il n'exécute jamais de code arbitraire issu d'une règle : pas d'`eval`, pas de script non restreint, pas d'accès réseau ou fichier hors des primitives prévues par le moteur.
2. **Aucun code attaquant n'est exécuté.** Les payloads, fichiers et commandes reçus sont uniquement capturés, encodés, hachés et archivés inertes. Jamais exécutés, désérialisés, résolus ni interprétés.
3. **Aucune vraie vulnérabilité, aucun secret réel, aucune donnée réelle.** Les réponses émulées ne s'appuient que sur des données fictives et des leurres générés (canary tokens inclus).
4. **Aucune sortie réseau déclenchée par un contenu attaquant.** Pas de DNS, pas d'URL suivie, pas de callback vers ou via l'attaquant. Les interactions sortantes éventuelles (OOB, canaries) passent exclusivement par l'infrastructure contrôlée et une liste blanche.
5. **Fail-closed et fail-safe.** Entrée inconnue, malformée, surdimensionnée ou erreur interne : réponse neutre, événement d'erreur, aucune fuite, aucun crash, aucun effet de bord.
6. **La télémétrie prime sur l'apparence.** Une réponse peut être imparfaite ; un événement perdu ou falsifiable est un défaut bloquant. On préfère perdre un leurre que perdre une preuve.
7. **Déterminisme.** Même entrée et même état donnent la même sortie et les mêmes événements (horodatage et identifiants de corrélation exceptés) ; les aléas sont seedés.
8. **Limites explicites.** Toute règle et tout handler déclarent et respectent des bornes : taille, durée, nombre d'échanges, mémoire, cadence.
9. **Intégrité des preuves.** Les données contrôlées par l'attaquant ne doivent jamais pouvoir injecter, tronquer ou falsifier un journal, un événement ou un identifiant.

## 3. Qualité : exigences bloquantes

### 3.1 Tests unitaires par règle (obligatoires pour chaque règle)

Chaque règle embarque ses cas de test dans son paquet :

- **HappyPath** — au moins un exploit canonique documenté (CVE, avis, PoC public) déclenche exactement le comportement émulé et les événements attendus.
- **ErrorPath** — entrées malformées, tronquées, mauvaise méthode ou version, encodage invalide, payload inconnu : réponse neutre, événement d'erreur, zéro effet de bord, zéro crash.
- **Boundaries** — bornes de taille, de profondeur, encodages et normalisations (unicode, surlongueur, double encodage), fragmentation et chunking, timeouts, concurrence, quotas, valeurs aux limites ±1.
- Pour chaque cas : les réponses **et** les événements attendus sont vérifiés.

### 3.2 Tests d'intégration

- Leurre réel, socket réel, protocole réel, de la requête jusqu'à l'événement reçu par le sink de test.
- Conditions dégradées incluses : sink indisponible, file d'attente, pas de perte silencieuse.

### 3.3 Tests de mutation

- **Seuil minimum : 95 % de mutants tués.** S'applique au moteur et à toute logique exécutable d'une règle.
- Seuls les mutants équivalents explicitement documentés et revus (baseline versionnée) sont exclus du calcul. Aucune exclusion ad hoc, aucun skip silencieux, aucun ajustement du seuil sans ADR.
- Un mutant survivant est un bug : on ajoute le test qui le tue ; on ne supprime pas le mutant.
- Outil de mutation : à choisir avec la stack (à compléter).

### 3.4 Dépendances et chaîne d'approvisionnement

- **Zéro vulnérabilité connue dans les bibliothèques et dépendances de runtime.** Scan SCA bloquant à chaque build, sur le lockfile.
- Lockfile avec hashes, aucune dépendance non épinglée, SBOM (CycloneDX ou SPDX) publié à chaque release.
- Dépendances de développement suivies et corrigées, même exigence à terme.
- Toute nouvelle dépendance est justifiée en PR : besoin, alternative en bibliothèque standard, surface d'attaque, maintenance, licence.
- Outils SCA et SBOM : à choisir avec la stack (à compléter).

### 3.5 Definition of Done (toute PR)

- [ ] Le comportement visé est décrit et relié à une CVE ou à une exigence.
- [ ] Pour toute règle : tests HappyPath, ErrorPath et Boundaries présents et verts.
- [ ] Tests d'intégration ajoutés ou mis à jour si le changement touche protocole, moteur, capture ou télémétrie.
- [ ] Mutation ≥ 95 % (global et paquet concerné) ; aucun mutant survivant non justifié.
- [ ] SCA : aucune vulnérabilité runtime ; lockfile et SBOM à jour.
- [ ] Invariants de la section 2 respectés ; aucun secret ni payload actif dans le dépôt.
- [ ] Documentation mise à jour (README, AGENTS, schéma, skill).
- [ ] Revue humaine obtenue. Pas d'auto-fusion.

## 4. Workflow de l'agent générateur de règles (CVE -> règle)

Le skill vit à l'emplacement cible `skills/cve-to-rule/SKILL.md` (à créer en phase 3). Il partage le schéma de règle avec le moteur et le gate : une seule source de vérité, pour que l'agent ne dérive jamais du contrat.

1. **Lire** le skill `cve-to-rule` et le schéma de règle courant.
2. **Collecter** les sources : NVD/CVE, avis CNA et éditeur, correctif, PoC publics si disponibles. Citer chaque source (URL, date de consultation) et vérifier la licence de tout contenu réutilisé.
3. **Qualifier** : la CVE est-elle émulable de façon crédible et sûre ? Sinon, produire une note de refus motivée plutôt qu'une règle.
4. **Modéliser** : surface exposée, condition de déclenchement, comportement fautif observable, informations à capturer, événements à émettre.
5. **Produire** : règle, fixtures inertes, tests (HappyPath, ErrorPath, Boundaries), documentation des sources et des limites de fidélité.
6. **Vérifier** : schéma, lint, tests, mutation, SCA, revue locale.
7. **Soumettre** : une PR par règle, avec le rapport de gate.

Interdits :

- Recopier du code de PoC ou d'exploit dans une règle ou dans le moteur. On décrit des échanges, on n'embarque pas de programmation offensive.
- Stocker un payload actif sous forme exécutable : les fixtures offensives sont inertes (encodées, clairement marquées).
- Inventer un comportement non étayé par une source : toute approximation est signalée dans les notes de fidélité de la règle.
- Publier une règle sans revue humaine.

## 5. Contrat d'une règle (structurel, détaillé dans le schéma à venir)

Un paquet de règle contient au minimum :

- **Manifeste** — identifiant stable (par exemple `WT-R-0001`), version (semver), CVE(s), produit et versions vulnérables/corrigées, sévérité, références, provenance (auteur humain ou agent, skill et version du skill), licence.
- **Surface** — protocole, points d'entrée, conditions de correspondance.
- **Comportement** — machine à états et réponses émulées.
- **Capture** — champs à observer et archiver, bornes, traitement.
- **Télémétrie** — types d'événements, champs, sévérité, mapping ATT&CK.
- **Sûreté** — limites, interdictions, signaux ignorés.
- **Tests** — cas HappyPath, ErrorPath, Boundaries et fixtures inertes.
- **Documentation** — sources, notes de fidélité, écarts connus.

Règles de forme :

- Une règle ne contient ni code exécutable arbitraire ni accès direct aux ressources du moteur.
- Une règle ne peut utiliser que des primitives déclarées par le schéma du moteur.
- Toute évolution du schéma est rétrocompatible ou accompagnée d'une migration et d'un changement de version majeure du moteur.
- Le schéma de règle est l'unique source de vérité : types du moteur, validateur du gate et instructions du skill en dérivent.

## 6. Conventions de travail

### Langue

- Documentation, spécifications, messages de commit et descriptions de PR : **français**.
- Code, identifiants, noms de fichiers de code, schémas d'événements et noms de types d'événements : **anglais**.

### Git

- Conventional Commits (`feat`, `fix`, `test`, `docs`, `chore`, `refactor`, `sec`), description en français, scope = composant (`engine`, `rule`, `schema`, `skill`, `docs`...). Exemple : `feat(rule): WT-R-0001 émule la traversée de chemin CVE-XXXX-YYYY`.
- Une PR = un sujet. Toute règle fait l'objet d'une PR dédiée.
- Revue humaine obligatoire ; jamais d'auto-fusion, en particulier pour les règles.
- Ne jamais committer de secrets, de données réelles ou de payloads actifs.

### Sécurité du dépôt

- Les fixtures offensives sont inertes (encodées ou équivalent), nommées et marquées ; elles ne doivent jamais être exécutables telles quelles.
- Aucun binaire non revu. Aucune dépendance ajoutée sans justification.

### Commandes (à compléter dès l'ADR stack)

| Action | Commande |
| --- | --- |
| Build | à compléter |
| Tests unitaires | à compléter |
| Tests d'intégration | à compléter |
| Tests de mutation | à compléter |
| SCA | à compléter |
| Lint | à compléter |
| SBOM | à compléter |

Toute PR qui ajoute ou modifie un outil met ce tableau à jour.

## 7. Arborescence cible (proposition à valider en phase 1)

```text
.
├── README.md
├── AGENTS.md
├── AGENT.md
├── CLAUDE.md
├── docs/                  # vision, glossaire, ADR
│   └── adr/
├── schema/                # schémas normatifs de règle et d'événement
├── skills/
│   └── cve-to-rule/       # SKILL.md, gabarits, checklists
├── rules/                 # paquets de règles (WT-R-xxxx/)
├── engine/                # moteur d'interprétation (nom à adapter à la stack)
├── tests/                 # intégration et mutation à l'échelle du dépôt
└── tools/                 # gate qualité, CLI
```

Les noms de dossiers sont indicatifs jusqu'à l'ADR de structure.

## 8. Sécurité et éthique

- Déployer uniquement sur des réseaux et périphériques autorisés.
- Collecter le strict nécessaire à l'objectif de renseignement et documenter la conservation et l'effacement des données (RGPD, données personnelles possibles).
- Ne pas provoquer, piéger activement ni attaquer en retour.
- Signaler toute découverte de vulnérabilité réelle ou de fuite de données selon la procédure qui sera définie dans `SECURITY.md` (à venir).

## 9. Mise à jour de ce document

- Toute décision qui contredit ou précise ce fichier fait d'abord l'objet d'un ADR accepté, puis met `AGENTS.md` à jour dans la même PR.
- `AGENT.md` et `CLAUDE.md` ne contiennent aucune règle propre : ce sont des pointeurs vers ce fichier.
