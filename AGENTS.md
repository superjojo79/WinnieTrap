# AGENTS.md — Guide des agents

> Source de vérité pour tous les agents (et les humains) qui travaillent dans ce dépôt. Tout autre fichier d'instructions (`AGENT.md`, `CLAUDE.md`, règles d'outils) doit renvoyer ici sans dupliquer le contenu.
>
> Version 0.5 — 2026-12-30. Tant que la stack n'est pas arrêtée, les sections marquées « à compléter » le seront à l'occasion de l'ADR correspondant.

## 1. Mission et rôles

WinnieTrap est un honeypot qui interprète des règles pour émuler le comportement défaillant de CVE, tromper l'attaquant, journaliser, alimenter le SIEM et collecter un maximum d'informations sur lui. WinnieTrap porte aussi des capacités défensives : il fait perdre un maximum de temps à l'attaquant de manière crédible et déclenche, sous garde-fous, des actions qui coupent ses voies d'attaque dans les environnements Windows/Entra/Azure, Linux via Wazuh et, optionnellement, Fortinet. La détection ne se limite pas aux leurres : des canaris peuvent être déposés dans les systèmes réels, et leur déclenchement est un signal d'intrusion à haute fidélité. La tromperie tient autant à l'empreinte qu'au comportement : chaque leurre doit se présenter comme le produit et la version émulés (bannière, en-têtes, pages d'erreur, TLS, ressources par défaut), sous peine de n'être jamais exploité.

Trois piliers : **émuler**, **observer et détecter**, **agir** (défense active). Le pipeline de référence pour les leurres :

```text
CVE -> agent générateur + skill -> règle interprétable -> moteur -> leurre -> télémétrie -> réponse défensive
```

Deux rôles d'agent, à ne pas confondre :

| Rôle | Ce qu'il fait | Où sont ses instructions |
| --- | --- | --- |
| Agent de codage | Contribue au dépôt : moteur, schéma, connecteurs, playbooks, outillage, documentation. | Ce fichier. |
| Agent générateur de règles | Transforme une CVE en règle candidate avec ses tests. | Ce fichier et le skill `cve-to-rule` (à créer, voir section 4). |

## 2. Invariants non négociables

1. **Les règles sont des données.** Le moteur interprète ; il n'exécute jamais de code arbitraire issu d'une règle : pas d'`eval`, pas de script non restreint, pas d'accès réseau ou fichier hors des primitives prévues par le moteur.
2. **Aucun code attaquant n'est exécuté.** Les payloads, fichiers et commandes reçus sont uniquement capturés, encodés, hachés et archivés inertes. Jamais exécutés, désérialisés, résolus ni interprétés.
3. **Aucune vraie vulnérabilité, aucun secret réel, aucune donnée réelle.** Les réponses émulées ne s'appuient que sur des données fictives et des leurres générés (canaris inclus).
4. **Aucune sortie réseau déclenchée par un contenu attaquant.** Pas de DNS, pas d'URL suivie, pas de callback vers ou via l'attaquant. Les interactions sortantes éventuelles (OOB, canaris) passent exclusivement par l'infrastructure contrôlée et une liste blanche.
5. **Fail-closed et fail-safe.** Entrée inconnue, malformée, surdimensionnée ou erreur interne : réponse neutre, événement d'erreur, aucune fuite, aucun crash, aucun effet de bord.
6. **La télémétrie prime sur l'apparence.** Une réponse peut être imparfaite ; un événement perdu ou falsifiable est un défaut bloquant. On préfère perdre un leurre que perdre une preuve.
7. **Déterminisme.** Même entrée et même état donnent la même sortie et les mêmes événements (horodatage et identifiants de corrélation exceptés) ; les aléas sont seedés.
8. **Limites explicites.** Toute règle et tout handler déclarent et respectent des bornes : taille, durée, nombre d'échanges, mémoire, cadence.
9. **Intégrité des preuves.** Les données contrôlées par l'attaquant ne doivent jamais pouvoir injecter, tronquer ou falsifier un journal, un événement ou un identifiant.
10. **Défense uniquement.** Les actions déclenchées par WinnieTrap sont strictement défensives : bloquer, isoler, révoquer, restreindre, désactiver, faire tourner. Jamais de contre-attaque, jamais d'accès aux systèmes de l'attaquant, jamais d'action offensive, même pour collecter du renseignement. Seule la collecte sur nos propres actifs et via des canaux contrôlés ou publics est autorisée.
11. **Catalogue fermé, refus par défaut.** Une action défensive n'existe que si elle est déclarée au catalogue de son connecteur, avec impact, réversibilité et garde-fous. Tout le reste est refusé.
12. **Anti-lockout.** Les cibles protégées (comptes de secours, administrateurs, IP d'administration, services essentiels, infrastructure WinnieTrap et SIEM) ne peuvent jamais être ciblées par une action. Ce refus est testé.
13. **Réversible par défaut.** Toute action automatique est réversible, bornée dans le temps (TTL) et annulée à expiration. Une action destructive ou à fort rayon d'impact exige une approbation humaine. Le mode par défaut est l'observation ou la suggestion, jamais l'action automatique.
14. **Audit intégral des actions.** Chaque décision et chaque action (acteur, cible, motif, événement source, résultat, expiration, rollback) est journalisée, infalsifiable et poussée au SIEM.
15. **Crédibilité de l'engagement.** Le ralentissement (tarpit) et les leurres de données (canaris) respectent des budgets de temps et de ressources, restent cohérents avec le produit émulé, et ne dégradent jamais la disponibilité, la télémétrie ou l'isolation.
16. **Fidélité des canaris.** Un canari ne contient jamais de donnée ni de secret réel. Son canal de rappel passe exclusivement par une infrastructure contrôlée et dédiée. Toute utilisation est journalisée, corrélée et ne peut être ni perdue ni noyée. Les faux positifs connus (sauvegardes, indexeurs, inventaires) sont neutralisés par conception ou par liste d'exclusion documentée, jamais par suppression du signal. Un canari n'est jamais requis au fonctionnement d'un service.
17. **Collecteurs entrants.** Un collecteur d'interactions entrantes reçoit, journalise et répond de façon inerte : il n'initie jamais de connexion vers l'attaquant, ne relaie pas, n'exécute ni ne désérialise ce qu'il reçoit. Il vit sur une infrastructure dédiée, en segment isolé, sans sortie Internet, avec des bornes de taille, de durée et de débit.
18. **Fidélité d'empreinte.** Un leurre se présente avec une empreinte cohérente de bout en bout (pile réseau, TLS, protocole, bannières, pages d'erreur, réponses par défaut, ressources par défaut, timing) correspondant au produit, à la version et au rôle émulés. L'empreinte est déclarée en données (règle et profil du leurre) et rendue par le moteur ou par la configuration de l'hôte : jamais une vraie version vulnérable ni un composant réel exposé, jamais de marqueur de honeypot, jamais l'identité réelle d'une organisation. Les marqueurs du produit restent identiques d'un leurre à l'autre ; les marqueurs d'environnement (nom d'hôte, certificat, thème, latence) varient. Les écarts de fidélité sont documentés et testés ; le gate refuse un profil incohérent entre ses couches ou non conforme aux sondes de référence.

## 3. Qualité : exigences bloquantes

### 3.1 Tests unitaires par règle (obligatoires pour chaque règle)

Chaque règle embarque ses cas de test dans son paquet :

- **HappyPath** — au moins un exploit canonique documenté (CVE, avis, PoC public) déclenche exactement le comportement émulé et les événements attendus.
- **ErrorPath** — entrées malformées, tronquées, mauvaise méthode ou version, encodage invalide, payload inconnu : réponse neutre, événement d'erreur, zéro effet de bord, zéro crash.
- **Boundaries** — bornes de taille, de profondeur, encodages et normalisations (unicode, surlongueur, double encodage), fragmentation et chunking, timeouts, concurrence, quotas, valeurs aux limites ±1.
- Pour chaque cas : les réponses **et** les événements attendus sont vérifiés.
- **Empreinte** (vérifiée dans les trois cas) — réponses de reconnaissance conformes au profil (bannière, en-têtes, pages d'erreur, TLS, ressources par défaut), cohérence croisée des couches, aucune fuite de la pile réelle.
- Pour les règles dotées d'un profil d'engagement : le tarpit respecte ses budgets, reste dans les bornes de latence et ne retarde jamais l'émission des événements.

### 3.2 Tests d'intégration

- Leurre réel, socket réel, protocole réel, de la requête jusqu'à l'événement reçu par le sink de test.
- Conditions dégradées incluses : sink indisponible, file d'attente, pas de perte silencieuse.
- En campagne d'intégration dédiée ou en laboratoire, chaque leurre est confronté à des sondes réelles (nmap -sV, whatweb, httpx, openssl s_client, curl), versions figées : les réponses observées correspondent au profil d'empreinte déclaré.

### 3.3 Tests de mutation

- **Seuil minimum : 95 % de mutants tués.** S'applique au moteur et au moteur d'empreinte, à toute logique exécutable d'une règle, à la politique de garde-fous, au tarpit et aux connecteurs.
- Seuls les mutants équivalents explicitement documentés et revus (baseline versionnée) sont exclus du calcul. Aucune exclusion ad hoc, aucun skip silencieux, aucun ajustement du seuil sans ADR.
- Un mutant survivant est un bug : on ajoute le test qui le tue ; on ne supprime pas le mutant.
- Outil de mutation : à choisir avec la stack (à compléter).

### 3.4 Playbooks de réponse, connecteurs et canaris

Chaque playbook, chaque connecteur et chaque type de canari embarque ses tests, avec la même taxonomie :

- **HappyPath** — condition remplie : action exécutée via le connecteur, audit émis, rollback vérifié à expiration ; pour un canari : déclenchement, rappel reçu, événement émis et corrélé.
- **ErrorPath** — connecteur indisponible, permission insuffisante, cible inconnue, approbation refusée ou expirée, quota dépassé : aucune action, alerte émise, trace complète, aucun crash. Pour un canari : rappel invalide ou hors infrastructure refusé, canari expiré ou retiré neutralisé proprement.
- **Boundaries** — TTL, quotas et cadence, tailles de lot, concurrence, valeurs aux limites.
- **Garde-fous** — anti-lockout (toute cible protégée est refusée), mode observation (aucune action réelle), idempotence, expiration et rollback automatiques, refus par défaut hors catalogue.
- **Canaris** — le canal de rappel n'accepte que l'infrastructure contrôlée ; les faux positifs connus (sauvegardes, indexeurs, inventaires) sont neutralisés et testés ; rotation et retrait vérifiés.
- **Collecteurs entrants** — protocoles réels (dig, curl, ldapsearch, client SMB) contre le collecteur : capture complète et corrélée ; entrées malformées, surdimensionnées ou hors zone refusées poliment ; aucune sortie réseau, aucun relais, aucune désérialisation ; quotas et bornes respectés.
- **Contrats d'API** — connecteurs testés contre des simulateurs d'API (Microsoft Graph, Azure Resource Manager, API Wazuh, API FortiOS) ; aucun tenant réel en intégration continue. Essais en laboratoire en mode observation avant toute activation.

Les playbooks de réponse, les connecteurs, les canaris et les collecteurs entrants suivent le même cycle que les règles (proposition, tests, gate, revue humaine). Leur production par un agent passe par un skill dédié à créer.

### 3.5 Dépendances et chaîne d'approvisionnement

- **Zéro vulnérabilité connue dans les bibliothèques et dépendances de runtime, SDK cloud compris.** Scan SCA bloquant à chaque build, sur le lockfile.
- Lockfile avec hashes, aucune dépendance non épinglée, SBOM (CycloneDX ou SPDX) publié à chaque release.
- Dépendances de développement suivies et corrigées, même exigence à terme.
- Toute nouvelle dépendance est justifiée en PR : besoin, alternative en bibliothèque standard, surface d'attaque, maintenance, licence.
- Outils SCA et SBOM : à choisir avec la stack (à compléter).

### 3.6 Definition of Done (toute PR)

- [ ] Le comportement visé est décrit et relié à une CVE ou à une exigence.
- [ ] Pour toute règle : tests HappyPath, ErrorPath et Boundaries présents et verts.
- [ ] Pour toute règle ou tout leurre : profil d'empreinte déclaré, tests d'empreinte et de cohérence croisée verts, aucun marqueur de honeypot, écarts de fidélité documentés.
- [ ] Tests d'intégration ajoutés ou mis à jour si le changement touche protocole, moteur, capture ou télémétrie.
- [ ] Pour tout playbook ou connecteur : tests HappyPath, ErrorPath, Boundaries, anti-lockout, rollback et mode observation verts ; aucune cible protégée ne peut être atteinte.
- [ ] Pour tout canari : identifiant unique, aucun secret réel, canal de rappel contrôlé, rotation et neutralisation des faux positifs documentées et testées.
- [ ] Pour tout collecteur d'interactions entrantes : tests de capture, de corrélation, de refus, d'absence de sortie réseau, de relais et de désérialisation verts.
- [ ] Toute action défensive appartient au catalogue, est réversible ou soumise à approbation, avec TTL et audit.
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
4. **Modéliser** : surface exposée, condition de déclenchement, empreinte du produit ciblé (bannière, en-têtes, pages d'erreur, TLS, ressources par défaut), comportement fautif observable, informations à capturer, événements à émettre, profil d'engagement éventuel.
5. **Produire** : règle, profil d'empreinte, fixtures inertes, tests (HappyPath, ErrorPath, Boundaries, empreinte), documentation des sources et des limites de fidélité.
6. **Vérifier** : schéma, lint, tests, mutation, SCA, revue locale.
7. **Soumettre** : une PR par règle, avec le rapport de gate.

Interdits :

- Recopier du code de PoC ou d'exploit dans une règle ou dans le moteur. On décrit des échanges, on n'embarque pas de programmation offensive.
- Stocker un payload actif sous forme exécutable : les fixtures offensives sont inertes (encodées, clairement marquées).
- Inventer un comportement non étayé par une source : toute approximation est signalée dans les notes de fidélité de la règle.
- Exposer une empreinte sans source ou copier l'identité réelle d'une organisation (domaine, certificat, marque) : l'empreinte émule un produit et une version, jamais une organisation existante.
- Faire déclencher une action défensive par une règle : le lien événement -> action appartient aux playbooks, jamais aux règles.
- Publier une règle sans revue humaine.

## 5. Contrat d'une règle (structurel, détaillé dans le schéma à venir)

Un paquet de règle contient au minimum :

- **Manifeste** — identifiant stable (par exemple `WT-R-0001`), version (semver), CVE(s), produit et versions vulnérables/corrigées, sévérité, références, provenance (auteur humain ou agent, skill et version du skill), licence.
- **Surface** — protocole, points d'entrée, conditions de correspondance.
- **Comportement** — machine à états et réponses émulées.
- **Empreinte** — marqueurs du produit et de la version émulés : bannière, en-têtes, pages d'erreur, ressources par défaut, dialecte TLS, chaînes de version ; complétés par le profil d'empreinte du leurre (pile réseau, timing, voisins).
- **Capture** — champs à observer et archiver, bornes, traitement.
- **Télémétrie** — types d'événements, champs, sévérité, mapping ATT&CK.
- **Engagement (optionnel)** — profil de ralentissement, profondeur de la comédie, budgets temps et ressources, canaris embarqués.
- **Sûreté** — limites, interdictions, signaux ignorés.
- **Tests** — cas HappyPath, ErrorPath, Boundaries, empreinte et fixtures inertes.
- **Documentation** — sources, notes de fidélité (dont niveau d'empreinte couvert : surface automatisée, interaction manuelle, exploit complet), écarts connus.

Règles de forme :

- Une règle ne contient ni code exécutable arbitraire ni accès direct aux ressources du moteur.
- Une règle ne peut utiliser que des primitives déclarées par le schéma du moteur.
- Un profil d'empreinte n'expose ni binaire ni composant réel : uniquement les primitives d'empreinte déclarées par le schéma (chaînes, gabarits, tables d'en-têtes, fichiers statiques synthétiques, profils TLS).
- Une règle n'exécute aucune action défensive ; elle émet des événements que les playbooks savent exploiter.
- Un canari de détection (déposé dans un système réel) n'est pas une règle : c'est un artefact géré par le composant de gestion des canaris (identifiant unique, type, emplacement de pose, canal de rappel, date de pose, rotation).
- Toute évolution du schéma est rétrocompatible ou accompagnée d'une migration et d'un changement de version majeure du moteur.
- Le schéma de règle est l'unique source de vérité : types du moteur, validateur du gate et instructions du skill en dérivent.

## 6. Conventions de travail

### Langue

- Documentation, spécifications, messages de commit et descriptions de PR : **français**.
- Code, identifiants, noms de fichiers de code, schémas d'événements et noms de types d'événements : **anglais**.

### Git

- Conventional Commits (`feat`, `fix`, `test`, `docs`, `chore`, `refactor`, `sec`), description en français, scope = composant (`engine`, `rule`, `schema`, `skill`, `response`, `connector`, `docs`...). Exemple : `feat(rule): WT-R-0001 émule la traversée de chemin CVE-XXXX-YYYY`.
- Une PR = un sujet. Toute règle, tout playbook et tout connecteur font l'objet d'une PR dédiée.
- Revue humaine obligatoire ; jamais d'auto-fusion, en particulier pour les règles, les playbooks et les connecteurs.
- Ne jamais committer de secrets, de données réelles ou de payloads actifs.

### Sécurité du dépôt

- Les fixtures offensives sont inertes (encodées ou équivalent), nommées et marquées ; elles ne doivent jamais être exécutables telles quelles.
- Aucun binaire non revu. Aucune dépendance ajoutée sans justification.
- Aucun secret de connecteur dans le dépôt : uniquement des références à un coffre.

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
│   ├── adr/
│   └── vision/
├── schema/                # schémas normatifs de règle, d'événement et de playbook
├── skills/
│   └── cve-to-rule/       # SKILL.md, gabarits, checklists
├── rules/                 # paquets de règles (WT-R-xxxx/)
├── playbooks/             # playbooks de réponse défensive (WT-P-xxxx/)
├── decoys/                # profils de leurres : empreinte, déploiement, exposition
├── canaries/              # gabarits et manifestes de canaris de détection
├── connectors/            # actionneurs (Microsoft, Wazuh, Fortinet)
├── collectors/            # collecteurs d'interactions entrantes (DNS, HTTP, LDAP, RMI, SMB...)
├── engine/                # moteur d'interprétation (nom à adapter à la stack)
├── tests/                 # intégration et mutation à l'échelle du dépôt
└── tools/                 # gate qualité, CLI
```

Les noms de dossiers sont indicatifs jusqu'à l'ADR de structure.

## 8. Sécurité et éthique

- Déployer uniquement sur des réseaux et périphériques autorisés.
- Collecter le strict nécessaire à l'objectif de renseignement et documenter la conservation et l'effacement des données (RGPD, données personnelles possibles).
- Ne pas provoquer, piéger activement ni attaquer en retour.
- Les capacités défensives se limitent à nos actifs et à nos identités : aucune contre-attaque, aucun accès aux systèmes de l'attaquant.
- Les canaris déposés dans les systèmes réels ne contiennent jamais de données réelles et ne créent aucune dépendance fonctionnelle : leur retrait ne doit rien casser.
- L'empreinte d'un leurre émule un produit et une version ; elle ne copie jamais l'identité réelle d'une organisation (domaine, certificat, marque, nom d'hôte).
- Signaler toute découverte de vulnérabilité réelle ou de fuite de données selon la procédure qui sera définie dans `SECURITY.md` (à venir).

## 9. Mise à jour de ce document

- Toute décision qui contredit ou précise ce fichier fait d'abord l'objet d'un ADR accepté, puis met `AGENTS.md` à jour dans la même PR.
- `AGENT.md` et `CLAUDE.md` ne contiennent aucune règle propre : ce sont des pointeurs vers ce fichier.
