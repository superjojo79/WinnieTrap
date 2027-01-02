# AGENTS.md — Guide des agents

> Source de vérité pour tous les agents (et les humains) qui travaillent dans ce dépôt. Tout autre fichier d'instructions (`AGENT.md`, `CLAUDE.md`, règles d'outils) doit renvoyer ici sans dupliquer le contenu.
>
> Version 0.9 — 2026-12-31. Stack et contrats arrêtés par les ADR 0001 à 0006 (`docs/adr/`), la revue croisée T-008 arbitrée dans `docs/adr/arbitrage-2026-12-30.md` et l'ADR-0007 TLS accepté le 2026-12-31 (qui amende partiellement 0002 et 0004). L'ADR-0009 réordonne les jalons et redéfinit le blocage d'IP au niveau de l'institution (amende partiellement 0003 et 0005). L'ADR-0012, accepté le 2027-01-02, fixe le récepteur d'événements (amende partiellement 0002 et 0005). Les sections autrefois marquées « à compléter » sont renseignées ; les valeurs marquées « hypothèse » ou « à vérifier » dans les ADR restent à démontrer.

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
| Agent générateur de règles | Transforme une CVE en règle candidate avec ses tests. | Ce fichier et le skill [`cve-to-rule`](skills/cve-to-rule/SKILL.md) (section 4). |

## 2. Invariants non négociables

1. **Les règles sont des données.** Le moteur interprète ; il n'exécute jamais de code arbitraire issu d'une règle : pas d'`eval`, pas de script non restreint, pas d'accès réseau ou fichier hors des primitives prévues par le moteur.
2. **Aucun code attaquant n'est exécuté.** Les payloads, fichiers et commandes reçus sont uniquement capturés, encodés, hachés et archivés inertes. Jamais exécutés, désérialisés, résolus ni interprétés.
3. **Aucune vraie vulnérabilité, aucun secret réel, aucune donnée réelle.** Les réponses émulées ne s'appuient que sur des données fictives et des leurres générés (canaris inclus).
4. **Aucune sortie réseau déclenchée par un contenu attaquant.** Pas de DNS, pas d'URL suivie, pas de callback vers ou via l'attaquant. Les interactions sortantes éventuelles (OOB, canaris) passent exclusivement par l'infrastructure contrôlée et une liste blanche.
5. **Fail-closed et fail-safe.** Entrée inconnue, malformée, surdimensionnée ou erreur interne : réponse neutre, événement d'erreur, aucune fuite, aucun crash, aucun effet de bord.
6. **La télémétrie prime sur l'apparence.** Une réponse peut être imparfaite ; un événement perdu ou falsifiable est un défaut bloquant. On préfère perdre un leurre que perdre une preuve.
7. **Déterminisme borné à l'environnement déclaré.** À règle, profil résolu, backend, descripteur d'environnement, état protocolaire et graine identiques, les réponses, décisions et événements sont identiques (horodatage et identifiants de corrélation exceptés) ; les aléas sont seedés et les graines de test sont capturées. Les champs produits par la pile réseau de l'hôte (ISN, IP ID, timestamps TCP) sont exclus des comparaisons ; un résultat d'empreinte n'est comparable qu'entre environnements déclarés équivalents (ADR-0004).
8. **Limites explicites.** Toute règle et tout handler déclarent et respectent des bornes : taille, durée, nombre d'échanges, mémoire, cadence.
9. **Intégrité des preuves.** Les données contrôlées par l'attaquant ne doivent jamais pouvoir injecter, tronquer ou falsifier un journal, un événement ou un identifiant.
10. **Défense uniquement.** Les actions déclenchées par WinnieTrap sont strictement défensives : bloquer, isoler, révoquer, restreindre, désactiver, faire tourner. Jamais de contre-attaque, jamais d'accès aux systèmes de l'attaquant, jamais d'action offensive, même pour collecter du renseignement. Seule la collecte sur nos propres actifs et via des canaux contrôlés ou publics est autorisée.
11. **Catalogue fermé, refus par défaut.** Une action défensive n'existe que si elle est déclarée au catalogue de son connecteur, avec impact, réversibilité et garde-fous. Tout le reste est refusé.
12. **Anti-lockout.** Les cibles protégées (comptes de secours, administrateurs, IP d'administration, services essentiels, infrastructure WinnieTrap et SIEM) ne peuvent jamais être ciblées par une action. Ce refus est testé.
13. **Réversible par défaut, activation progressive.** Tout déploiement démarre en observation : aucune action n'est exécutée avant un rodage documenté et une activation explicite. Une action automatique est réservée aux actions du catalogue de son connecteur déclarées éligibles (réversibles, TTL borné, faible rayon d'impact), avec quotas, cadence, idempotence et annulation automatique à expiration. Toute autre action, y compris destructive ou à fort rayon d'impact, reste en suggestion et exige une approbation humaine traçable. Le blocage d'IP automatique n'est déclenché que par un événement d'attaque applicatif observé sur un échange établi (handshake TCP abouti ou session authentifiée obtenue par le leurre), jamais par un signal usurpable ni par une simple connexion ; il porte sur une liste dédiée, pour un TTL court, sur une adresse IPv4 unique en /32 ou une adresse IPv6 unique en /128. Une révocation de session ou d'identifiant n'est jamais automatique : elle exige une approbation et n'est pas réversible par expiration. En cas de doute, d'erreur ou d'indisponibilité d'un composant de garde, l'action n'est pas exécutée. Uniquement la télémétrie et les actions automatiques indépendamment autorisées par la politique ne dépendent pas de la console (ADR-0003, ADR-0006).
14. **Audit intégral des actions, falsification détectable.** Chaque décision et chaque action (acteur, cible, motif, événement source, résultat, expiration, rollback) est journalisée dans des enregistrements canonisés et chaînés, authentifiés par une clé indisponible à l'hôte du leurre et ancrés hors de cet hôte (SIEM), puis poussée au SIEM. Toute rupture de chaîne, tout défaut d'ancrage ou d'écriture est détecté et bloquant selon le mode effectif ; les rollbacks d'expiration, d'anti-lockout et d'arrêt d'urgence disposent d'un journal d'urgence local à capacité réservée et ne sont jamais bloqués par une indisponibilité du SIEM ou de la console. La garantie est la détection de la falsification et son coût, pas l'impossibilité absolue face à un administrateur contrôlant seul l'hôte et tous ses journaux. La chaîne SHA-256 et le sink de test local de M0 sont un banc d'essai, pas une mise en œuvre de cet invariant en production (ADR-0005, arbitrage A-04).
15. **Crédibilité de l'engagement.** Le ralentissement (tarpit) et les leurres de données (canaris) respectent des budgets de temps et de ressources, restent cohérents avec le produit émulé, et ne dégradent jamais la disponibilité, la télémétrie ou l'isolation.
16. **Fidélité des canaris.** Un canari ne contient jamais de donnée ni de secret réel. Son canal de rappel passe exclusivement par une infrastructure contrôlée et dédiée. Toute utilisation est journalisée, corrélée et ne peut être ni perdue ni noyée. Les faux positifs connus (sauvegardes, indexeurs, inventaires) sont neutralisés par conception ou par liste d'exclusion documentée, jamais par suppression du signal. Un canari n'est jamais requis au fonctionnement d'un service.
17. **Collecteurs entrants.** Un collecteur d'interactions entrantes reçoit, journalise et répond de façon inerte : il n'initie jamais de connexion vers l'attaquant, ne relaie pas, n'exécute ni ne désérialise ce qu'il reçoit. Il vit sur une infrastructure dédiée, en segment isolé, sans sortie Internet, avec des bornes de taille, de durée et de débit.
18. **Fidélité d'empreinte.** Un leurre se présente avec une empreinte cohérente de bout en bout (pile réseau, TLS, protocole, bannières, pages d'erreur, réponses par défaut, ressources par défaut, timing) correspondant au produit, à la version et au rôle émulés. L'empreinte est déclarée en données (règle et profil du leurre) et rendue par le moteur ou par la configuration de l'hôte : jamais une vraie version vulnérable ni un composant réel exposé, jamais de marqueur de honeypot, jamais l'identité réelle d'une organisation. Les marqueurs du produit restent identiques d'un leurre à l'autre ; les marqueurs d'environnement (nom d'hôte, certificat, thème, latence) varient. Les écarts de fidélité sont documentés et testés ; le gate refuse un profil incohérent entre ses couches ou non conforme aux sondes de référence. Le niveau de fidélité vérifié (`not_claimed`, `automated_surface`, `manual_interaction`, `complete_exploit`) appartient au rapport de calibration du quadruplet règle, profil résolu, backend et manifeste de sondes, jamais à la règle seule ; la règle ne déclare qu'une cible `fidelity.target` (ADR-0004, arbitrage A-06). Les limites de fidélité TLS de `rustls` et les conditions d'ouverture d'une capacité TLS sont fixées par l'[ADR-0007](docs/adr/0007-tls.md) (accepté le 2026-12-31) ; TLS reste hors M0.

## 3. Qualité : exigences bloquantes

### 3.1 Tests unitaires par règle (obligatoires pour chaque règle)

Chaque règle embarque ses cas de test dans son paquet :

- **HappyPath** — au moins un exploit canonique documenté (CVE, avis, PoC public) déclenche exactement le comportement émulé et les événements attendus.
- **ErrorPath** — entrées malformées, tronquées, mauvaise méthode ou version, encodage invalide, payload inconnu : réponse neutre, événement d'erreur, zéro effet de bord, zéro crash.
- **Boundaries** — bornes de taille, de profondeur, encodages et normalisations (unicode, surlongueur, double encodage), fragmentation et chunking, timeouts, concurrence, quotas, valeurs aux limites ±1. En 0.1 (M0), toute requête combinant `Content-Length` et `Transfer-Encoding`, tout codage non supporté et tout corps chunké sont refusés sans interprétation avec événement `input.error` ; le décodage chunké borné est reporté à 0.2 (ADR-0001, arbitrage A-31).
- Pour chaque cas : les réponses **et** les événements attendus sont vérifiés.
- **Empreinte** (vérifiée dans les trois cas) — réponses de reconnaissance conformes au profil (bannière, en-têtes, pages d'erreur, TLS, ressources par défaut), cohérence croisée des couches, aucune fuite de la pile réelle. Les contrôles d'une couche non offerte par la règle ou le profil (TLS en M0, HTTP en clair) portent `not_applicable` avec motif et n'autorisent aucune revendication sur cette couche ; ils redeviennent exigés dès qu'une règle ou un profil déclare la couche (ADR-0004, arbitrage A-42).
- Les tests embarqués d'une règle déclarent la liste exhaustive des événements de règle attendus ; le gate `wt validate` vérifie la couverture des transitions, matchers, tables, liaisons, pages d'erreur et événements (ADR-0001 D26). Un paquet de règle étant des données, la mutation de code ne s'y applique pas : elle porte sur les primitives interprétées et la couverture de données est assurée par ces contrôles.
- Pour les règles dotées d'un profil d'engagement : le tarpit respecte ses budgets, reste dans les bornes de latence et ne retarde jamais l'émission des événements.

### 3.2 Tests d'intégration

- Leurre réel, socket réel, protocole réel, de la requête jusqu'à l'événement reçu par le sink de test.
- Conditions dégradées incluses : sink indisponible, file d'attente, pas de perte silencieuse.
- En campagne d'intégration dédiée ou en laboratoire, chaque leurre est confronté à des sondes réelles (nmap -sV, nmap -O, p0f, whatweb, httpx, nuclei en détection non intrusive, openssl s_client, curl), versions figées et manifeste de sondes complet (ADR-0004 D20) : les réponses observées correspondent au profil d'empreinte déclaré.
- Ces sondes tierces ne s'exécutent que dans un laboratoire isolé, sans route Internet, contre un inventaire explicite de leurres et de références synthétiques ou autorisées ; jamais contre une cible publique, jamais déclenchées par un événement attaquant, jamais en CI ordinaire (ADR-0004 D21).
- Exception datée M0 (arbitrage A-07) : le jalon M0 est livré non exposé, avec tests d'empreinte internes seulement et niveau publié `not_claimed`. Cette exception est levée par la tâche T-012 (campagne de calibration externe nmap/p0f sur référence isolée). Aucune revendication `automated_surface` avant sa clôture.

### 3.3 Tests de mutation

- **Seuil minimum : 95 % de mutants tués.** S'applique au noyau et au moteur d'interprétation (`wt-core`, y compris le modèle de règle et l'interpréteur pur), au moteur d'exécution et d'empreinte (`wt-engine`, `wt-fingerprint`), au gate (`wt-gate`), à la console (`wt-console`), au relais et au récepteur d'événements (`wt-telemetry`), puis à la politique de garde-fous, au tarpit et aux connecteurs dès qu'ils existent. Le seuil est vérifié par paquet et globalement par le passage complet : chaque nuit, à l'acceptation d'un jalon et sur chaque étiquette de version (ADR-0010).
- **Dans une PR**, seuls les mutants du diff sont évalués, avec une exigence plus stricte : aucun survivant non justifié. Le passage redevient complet si la PR supprime ou ignore un test, supprime une donnée de test, ou modifie le lockfile, la configuration de build ou la baseline. Une PR sans code Rust ni donnée de test n'en lance aucun (ADR-0010 D1 à D3).
- **Règle de blocage** : tant qu'une issue `mutation-nocturne` est ouverte, aucune PR n'est fusionnée, sauf celle qui corrige l'échec (ADR-0010 D4).
- Un paquet de règle étant de la donnée, la mutation ne s'y applique pas : la couverture des branches de données est assurée par les contrôles du gate `wt validate` sur les tests embarqués (couverture des transitions, matchers, tables, pages d'erreur, événements ; ADR-0001 D26).
- Seuls les mutants équivalents explicitement documentés et revus (baseline versionnée) sont exclus du calcul. Les mutants non viables sont comptés et réexaminés par lot, jamais assimilés à des équivalents ; un timeout compte comme non tué. Aucune exclusion ad hoc, aucun skip silencieux, aucun ajustement du seuil sans ADR.
- Un mutant survivant est un bug : on ajoute le test qui le tue ; on ne supprime pas le mutant.
- Outils : `cargo-mutants` 27.1.0 (nouveaux mutants inclus par défaut) ; rapport d'acceptation produit sur l'image Ubuntu CI épinglée, WSL2 servant à la validation locale (ADR-0002, arbitrage A-27).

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

Un connecteur validé contre un simulateur peut être fusionné et livré désactivé (absence de configuration = refus). Son activation réelle dans le catalogue d'actions exige une campagne de tests autorisée en laboratoire, des preuves de rollback et d'anti-lockout, et un ADR de connecteur accepté (décision D-024 du plan). Aucun tenant, aucune infrastructure et aucune cible réels ne servent de banc d'essai.

### 3.5 Dépendances et chaîne d'approvisionnement

- **Zéro vulnérabilité connue dans les bibliothèques et dépendances de runtime, SDK cloud compris.** Scan SCA bloquant à chaque build, sur le lockfile.
- Lockfile avec hashes, aucune dépendance non épinglée, SBOM (CycloneDX ou SPDX) publié à chaque release.
- Dépendances de développement suivies et corrigées, même exigence à terme.
- Toute nouvelle dépendance est justifiée en PR : besoin, alternative en bibliothèque standard, surface d'attaque, maintenance, licence.
- Outils : `cargo-audit` (RustSec Advisories), `cargo-deny` (advisories, bans, licenses, sources ; `deny.toml` versionné), `cargo-cyclonedx` (SBOM CycloneDX JSON 1.5), `cargo-mutants` (mutation), versions épinglées en CI (ADR-0002).
- **Aucune exception de vulnérabilité n'est admise pour une dépendance de runtime** (arbitrage A-11). Une exception de développement est motivée, datée, limitée à un avis et un identifiant, et réexaminée à chaque build. Toute exception, refus d'advisory ou licence dérogatoire dans `deny.toml` est commenté avec sa justification et sa date de revue.
- Le SBOM est généré avec `cargo cyclonedx` ; la génération de SBOM est reproductible et rattachée à la release, sans publication automatique de contenu non revu.

### 3.6 Definition of Done (toute PR)

- [ ] Le comportement visé est décrit et relié à une CVE ou à une exigence.
- [ ] Pour toute règle : tests HappyPath, ErrorPath et Boundaries présents et verts.
- [ ] Pour toute règle ou tout leurre : profil d'empreinte déclaré, tests d'empreinte et de cohérence croisée verts, aucun marqueur de honeypot, écarts de fidélité documentés.
- [ ] Tests d'intégration ajoutés ou mis à jour si le changement touche protocole, moteur, capture ou télémétrie.
- [ ] Pour tout playbook ou connecteur : tests HappyPath, ErrorPath, Boundaries, anti-lockout, rollback et mode observation verts ; aucune cible protégée ne peut être atteinte.
- [ ] Pour tout canari : identifiant unique, aucun secret réel, canal de rappel contrôlé, rotation et neutralisation des faux positifs documentées et testées.
- [ ] Pour tout collecteur d'interactions entrantes : tests de capture, de corrélation, de refus, d'absence de sortie réseau, de relais et de désérialisation verts.
- [ ] Toute action défensive appartient au catalogue, est réversible ou soumise à approbation, avec TTL et audit.
- [ ] Mutation : travail `Mutation` vert, sans survivant non justifié parmi les mutants du diff ; baseline d'équivalents à jour, y compris les numéros de ligne ; aucune issue `mutation-nocturne` ouverte. Pour un jalon ou une release : passage complet ≥ 95 % (global et par paquet, tués / (tués + survivants + timeouts) sur les mutants viables non équivalents) sur le commit accepté.
- [ ] SCA : aucune vulnérabilité runtime ; lockfile et SBOM à jour.
- [ ] Exception datée M0 uniquement : les tests d'empreinte externes (nmap, p0f) sont remplacés par les tests internes du manifeste de sondes ; le paquet M0 est livré non exposé, niveau `not_claimed`, et l'exception est levée par T-012 avant toute exposition réelle.
- [ ] Invariants de la section 2 respectés ; aucun secret ni payload actif dans le dépôt.
- [ ] Documentation mise à jour (README, AGENTS, schéma, skill).
- [ ] Relecture par un agent distinct de l'auteur, ou son absence justifiée ; modèle de PR rempli (ADR-0011).
- [ ] Accord du propriétaire obtenu selon l'ADR-0011 D2 et D3. Pas d'auto-fusion sans son instruction.

## 4. Workflow de l'agent générateur de règles (CVE -> règle)

Le skill est dans [`skills/cve-to-rule/SKILL.md`](skills/cve-to-rule/SKILL.md). Il partage le schéma de règle avec le moteur et le gate : une seule source de vérité, pour que l'agent ne dérive jamais du contrat.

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
- Publier une règle sans l'accord du propriétaire, nominatif ou par instruction générale (ADR-0011 D3).

## 5. Contrat d'une règle (structurel ; normatif dans `schema/rule/0.1/rule.schema.json` et ADR-0001)

Un paquet de règle contient au minimum :

- **Manifeste** — identifiant stable (par exemple `WT-R-0001`), version (semver), CVE(s), produit et versions vulnérables/corrigées, sévérité, références, provenance (auteur humain ou agent ; modèle, obligatoire pour un agent ; skill et version du skill s'il y en a un, ADR-0014), licence.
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
- Le schéma de règle (`schema/rule/0.1/rule.schema.json`) et les contrôles sémantiques du gate (`wt validate`, ADR-0001 D29) forment le contrat normatif unique. Les types Rust du moteur et du gate sont écrits à la main et tenus conformes par les tests sur les fixtures du schéma ; le résumé embarqué par le skill `cve-to-rule` est généré depuis le schéma avec test de dérive. Toute divergence constatée est un défaut du gate (arbitrage A-10).

## 6. Conventions de travail

### Langue

- Documentation, spécifications, messages de commit et descriptions de PR : **français**.
- Code, identifiants, noms de fichiers de code, schémas d'événements et noms de types d'événements : **anglais**.

### Git

- Conventional Commits (`feat`, `fix`, `test`, `docs`, `chore`, `refactor`, `sec`), description en français, scope = composant (`engine`, `rule`, `schema`, `skill`, `response`, `connector`, `docs`...). Exemple : `feat(rule): WT-R-0001 émule la traversée de chemin CVE-XXXX-YYYY`.
- Une PR = un sujet. Toute règle, tout playbook et tout connecteur font l'objet d'une PR dédiée.
- Un agent propose, relit et vérifie ; il n'accepte jamais. Il ne fusionne que sur instruction du propriétaire. Une instruction générale de fusion couvre le code, les règles, les schémas et la baseline ; elle ne vaut pas acceptation d'un ADR ni d'une modification des invariants, qui demandent un accord qui les nomme ([ADR-0011](docs/adr/0011-roles-des-agents.md)).
- Ne jamais committer de secrets, de données réelles ou de payloads actifs.

### Sécurité du dépôt

- Les fixtures offensives sont inertes (encodées ou équivalent), nommées et marquées ; elles ne doivent jamais être exécutables telles quelles.
- Aucun binaire non revu. Aucune dépendance ajoutée sans justification.
- Aucun secret de connecteur dans le dépôt : uniquement des références à un coffre.

### Commandes (ADR-0002 ; l'outillage n'existe qu'à partir de la PR de squelette M0)

| Action | Commande |
| --- | --- |
| Build | `cargo build --workspace --locked` |
| Tests unitaires | `cargo test --workspace --lib --locked` |
| Tests d'intégration | `cargo test --workspace --test '*' --locked` |
| Tests de mutation | `cargo mutants --workspace --cargo-arg=--locked --jobs <N>` (N = vCPU du runner, 4 en CI, avec `CARGO_BUILD_JOBS=2` et `RUST_TEST_THREADS=2`) puis `cargo run -p wt-gate --locked --bin wt -- gate mutation mutants.out/outcomes.json` (passage complet). Sous Linux, précéder `cargo mutants` de `ulimit -v 3145728` (D-059). Sur un diff : voir le travail `mutation` de `.github/workflows/ci.yml` et `wt gate mutation-diff` (ADR-0010) |
| Portée de la mutation d'une PR | `bash tools/ci/mutation-scope.sh "$(git merge-base origin/master HEAD)" HEAD` ; tests : `bash tools/ci/mutation-scope-test.sh` |
| SCA | `cargo deny check` et `cargo audit` |
| Lint | `cargo fmt --all -- --check` et `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| SBOM | `cargo cyclonedx --format json --spec-version 1.5 --license-strict --override-filename bom.cdx` |
| Campagne de calibration (laboratoire local uniquement, jamais en CI) | `powershell -ExecutionPolicy Bypass -File tools\fingerprint-lab\run-campaign.ps1 -RunId <id> -Rounds 3` ; réseau Podman `--internal`, aucune cible publique, sorties brutes hors suivi Git (répertoire ignoré du worktree, pas physiquement hors dépôt ; D27 non strictement satisfait) sous `deploy/podman/out/fingerprint-lab/<RunId>/`, nettoyage ciblé `wt-cal-*` uniquement ; voir `tools/fingerprint-lab/README.md` et `docs/guides/poste-windows-podman.md` |
| Validation d'un rapport de calibration | `python3 tools/fingerprint-lab/validate-report.py --report-dir tools/fingerprint-lab/reports/T-012-2027-01-01` (hors-ligne, stdlib ; `--skip-raw` pour sauter le contrôle des sorties brutes absentes) |
| Validation d'une règle | `cargo run -p wt-gate --locked --bin wt -- validate rules/WT-R-xxxx` |
| Fixtures d'une règle | `python3 skills/cve-to-rule/scripts/sync_fixtures.py rules/WT-R-xxxx` (écrit les fixtures et leurs SHA-256) |
| Résumé du schéma du skill | `python3 skills/cve-to-rule/scripts/schema_summary.py` après un changement du schéma ; `--check` en CI ; tests : `python3 skills/cve-to-rule/scripts/test_scripts.py` |

Sur Windows, préfixer le `PATH` par `%USERPROFILE%\.cargo\bin` (rustup). WSL2 Ubuntu sert de second environnement de test ; la CI GitHub Actions est la référence d'acceptation (ubuntu-latest épinglée et matrice Windows).

Podman n'est pas installé dans la distribution Ubuntu : il tourne dans la machine Podman, pilotée depuis Windows. Avant toute commande `podman` ou WSL, lire [docs/guides/poste-windows-podman.md](docs/guides/poste-windows-podman.md). Aucun mot de passe `sudo` n'est requis ni ne doit être demandé.

Toute PR qui ajoute ou modifie un outil met ce tableau à jour.

## 7. Arborescence cible (ADR-0002 D1/D12, ADR-0005, décision D-012)

```text
.
├── README.md
├── AGENTS.md
├── AGENT.md
├── CLAUDE.md
├── SECURITY.md            # politique de signalement (T-015, avant toute exposition réelle)
├── LICENSE-MIT
├── LICENSE-APACHE
├── Cargo.toml             # workspace, [workspace.package], [workspace.lints], [workspace.dependencies]
├── Cargo.lock
├── rust-toolchain.toml    # toolchain épinglée
├── deny.toml              # cargo-deny (advisories, bans, licences, sources)
├── docs/
│   ├── plan.md            # plan, tâches, décisions D-xxx, journal
│   ├── adr/               # ADR 0001..0009, revue-croisee.md, arbitrage-*.md, revue-0007-tls.md, README.md
│   └── vision/            # vision, capacités défensives, glossaire
├── schema/
│   ├── rule/0.1/          # rule.schema.json + exemples et fixtures de conformité
│   ├── event/0.1/         # wt.event-0.1.schema.json (enveloppe NDJSON) + registre + fixtures
│   ├── event/0.2/         # enveloppe émise par défaut (T-019), même disposition
│   ├── decoy/0.1/         # profile.schema.json (profil de leurre), registre de capacités, fixtures
│   └── backend/0.1/       # descriptor.schema.json (descripteur de backend), fixtures
├── crates/
│   ├── wt-core/           # noyau pur synchrone : modèle de règle, interpréteur, politique, événements, canonisation
│   ├── wt-fingerprint/    # rendu octet-exact des réponses et profils (HTTP/1.x ordonné)
│   ├── wt-engine/         # adaptateurs asynchrones : écoute HTTP, spool fsync, client sink, backend Podman, sink de test local
│   ├── wt-gate/           # binaire `wt` : validate, gate mutation, deps (ne dépend jamais de wt-engine)
│   ├── wt-telemetry/      # M0c : wt-relay et wt-receiver, TLS mutuel, hors de l'hôte du leurre (ADR-0012)
│   └── wt-console/        # M1b : approbations ; M3a : supervision (processus séparé, rendu serveur sans JS)
├── rules/
│   └── WT-R-0001/         # paquet : rule.json, README.md, fixtures/
├── decoys/
│   └── <decoy_id>/        # profile.json (empreinte, backend, déploiement), sans héritage
├── skills/
│   └── cve-to-rule/       # SKILL.md, gabarits, checklists (M0b)
├── playbooks/             # WT-P-xxxx (M1a+)
├── canaries/              # gabarits et manifestes de canaris (M4a+)
├── connectors/            # actionneurs : Microsoft, Entra/Azure, Wazuh, Fortinet (M3a+)
│   └── siem/              # lecture de wt.siem/0.1 par un SIEM, sans action (T-031)
├── collectors/            # collecteurs d'interactions entrantes (M4+)
├── tools/
│   ├── ci/                # scripts de CI testés (portée de la mutation)
│   └── fingerprint-lab/   # profils et manifestes de sondes de calibration (T-012)
├── deploy/
│   └── podman/            # Containerfile, scripts et README de la démonstration M0 (deux espaces réseau)
├── tests/                 # intégration à l'échelle du dépôt, si hors crates
└── .github/               # workflows CI (actions épinglées par SHA) et Dependabot
```

`mutants.out*` et `bom.cdx.json` sont ignorés par git. Toute règle, tout playbook, tout connecteur et tout profil de leurre vit dans son propre répertoire ; aucun nom de dossier de code hors de `crates/`.

## 8. Sécurité et éthique

- Déployer uniquement sur des réseaux et périphériques autorisés.
- Collecter le strict nécessaire à l'objectif de renseignement et documenter la conservation et l'effacement des données (RGPD, données personnelles possibles).
- Chaque magasin de données (spool, captures, sink, journaux, audit, console) déclare sa finalité, son contenu, sa base légale, sa durée de conservation, ses accès et sa procédure d'effacement. Cette politique est fixée par l'[ADR-0008](docs/adr/0008-conservation-et-effacement.md), accepté le 2027-01-01 ; elle s'impose avant toute exposition réelle. Les bancs d'essai et la CI n'utilisent que des fixtures synthétiques. Le spool est purgé après acquittement du sink et un délai de reprise borné (décision D-022). Aucune capture réelle n'est envoyée à un service externe d'analyse, y compris un modèle d'IA hébergé, sans décision explicite du propriétaire (ADR-0008 D17).
- Ne pas provoquer, piéger activement ni attaquer en retour.
- Les capacités défensives se limitent à nos actifs et à nos identités : aucune contre-attaque, aucun accès aux systèmes de l'attaquant.
- Les canaris déposés dans les systèmes réels ne contiennent jamais de données réelles et ne créent aucune dépendance fonctionnelle : leur retrait ne doit rien casser.
- L'empreinte d'un leurre émule un produit et une version ; elle ne copie jamais l'identité réelle d'une organisation (domaine, certificat, marque, nom d'hôte).
- Signaler toute découverte de vulnérabilité réelle ou de fuite de données selon la procédure définie dans `SECURITY.md` (tâche T-015, obligatoire avant toute exposition réelle).

## 9. Mise à jour de ce document

- Toute décision qui contredit ou précise ce fichier fait d'abord l'objet d'un ADR accepté par le propriétaire, puis met `AGENTS.md` à jour dans la même PR.
- Un ADR ne s'écrit que pour le jalon en cours ou le suivant, ou pour un prérequis d'exposition ; il vise deux pages ([docs/adr/README.md](docs/adr/README.md)).
- `AGENT.md` et `CLAUDE.md` ne contiennent aucune règle propre : ce sont des pointeurs vers ce fichier.
