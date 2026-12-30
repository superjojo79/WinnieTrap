# WinnieTrap

**Honeypot à émulation de vulnérabilités : tromper, observer, retenir, couper.**

> Statut : Phase 1 — réflexion. Aucune technologie n'est encore arrêtée. Ce dépôt contient les documents fondateurs et les premières notes de vision ; les décisions d'architecture viendront dans `docs/adr/`.

## Vision

WinnieTrap (clin d'œil au pot de miel de Winnie) est un pot de miel (honeypot) conçu pour tromper un attaquant en émulant le comportement défaillant de vulnérabilités connues (CVE).

Là où un honeypot classique expose un service réel ou un leurre statique, WinnieTrap interprète des règles pour reproduire le comportement fautif d'un composant vulnérable — empreinte comprise (bannière, en-têtes, pages d'erreur, TLS, ressources par défaut) — y compris dans sa dimension interactive, assez fidèlement et assez longtemps pour que l'attaquant révèle ses outils, ses techniques, ses intentions et sa chaîne d'exploitation.

WinnieTrap va plus loin : à partir de ce qu'il observe, il peut **déclencher des mesures défensives ciblées** pour couper les voies d'attaque dans les environnements Windows, Entra ID et Azure, sur Linux via Wazuh et, optionnellement, sur Fortinet. Et chaque attaque contre WinnieTrap doit **coûter cher à l'attaquant** : maximum d'informations recueillies sur lui, maximum de temps perdu, de manière crédible.

La détection ne s'arrête pas aux leurres : des canaris (honeytokens) peuvent être déposés dans les systèmes réels (partages, documents, identifiants, secrets). Leur déclenchement est un signal d'intrusion à haute fidélité : un attaquant pris la main dans le pot de miel.

Objectifs, par ordre de priorité :

1. **Tromper** — donner à l'attaquant une cible crédible et exploitable en apparence : comportement fautif et empreinte cohérente du produit émulé.
2. **Observer** — journaliser chaque interaction et collecter un maximum d'informations sur l'attaquant (infrastructure, outils, payloads, techniques, intentions) sans jamais exécuter son code.
3. **Retenir** — lui faire perdre un maximum de temps de manière crédible (tarpit borné, fausses pistes cohérentes, canaris), sans épuiser nos ressources.
4. **Restituer** — fournir des événements normalisés exploitables par un SIEM, et des captures brutes inertes pour l'analyse.
5. **Défendre** — déclencher, sous garde-fous, des actions défensives réversibles et auditées qui coupent les voies d'attaque.
6. **Durer** — rester simple, sûr et maintenable : un socle solide, couvert par des tests, sans vulnérabilité connue dans ses dépendances d'exécution.

## Le processus : de la CVE au leurre, puis à la riposte défensive

```text
  Sources CVE             Agent + Skill              Règle interprétable
  (NVD, CNA, avis)  ───▶  génération, tests  ───▶  (comportement + capture + tests)
                                                         │
                                                         ▼
                                           Gate qualité (schéma, tests unitaires,
                                           intégration, mutation ≥ 95 %, SCA)
                                                         │
                                                         ▼
  Attaquant  ◀────────▶  WinnieTrap : moteur d'interprétation + leurres
                              │                     │
                              ▼                     ▼
                    Événements normalisés     Capture brute (preuves inertes)
                              │
              ┌───────────────┼───────────────────────┐
              ▼               ▼                       ▼
        SIEM, analystes   Profilage attaquant   Moteur de réponse
                                                      │
                                              Garde-fous : catalogue, anti-lockout,
                                              impact, approbation, TTL, quotas, audit
                                                      │
                                                      ▼
                                        Connecteurs : Microsoft (Entra, Azure,
                                        Windows), Wazuh, Fortinet (optionnel)
                                                      │
                                                      ▼
                                          Voies d'attaque coupées, rollback,
                                          journal d'audit
```

1. **Intake** — une CVE (ou un faisceau d'avis : NVD, CNA, éditeur, avis GitHub) est ingérée et normalisée.
2. **Analyse** — un agent générateur de règles, outillé par un skill dédié, établit la surface vulnérable, le comportement fautif observable et ce qu'il faut capturer.
3. **Production** — l'agent produit une règle interprétable et son paquet de tests (HappyPath, ErrorPath, Boundaries).
4. **Gate qualité** — schéma, lint, tests unitaires, tests d'intégration, tests de mutation (≥ 95 % de mutants tués), analyse des dépendances. Rien n'entre sans passer le gate.
5. **Revue** — relecture humaine obligatoire pour toute nouvelle règle et tout changement du moteur.
6. **Exécution** — le moteur charge la règle, instancie le leurre et interprète les interactions de l'attaquant.
7. **Télémétrie** — chaque interaction produit des événements structurés et une capture brute inerte ; les deux alimentent le SIEM et les outils d'analyse.
8. **Profilage** — corrélation des événements pour caractériser l'attaquant : infrastructure, outils, payloads, TTP (MITRE ATT&CK), intentions.
9. **Répondre** — selon la politique et les garde-fous, un playbook déclenche une action défensive : observation, suggestion soumise à approbation, ou action automatique réversible à TTL. Chaque décision et chaque action sont auditées.
10. **Vérifier** — l'effet de l'action est contrôlé ; à expiration, le rollback est exécuté ou l'action est renouvelée explicitement.

## Concepts clés

| Concept | Définition |
| --- | --- |
| Règle | Artefact de données versionné décrivant comment émuler un comportement vulnérable et quoi capturer. Interprété par le moteur, jamais compilé en code exécutable arbitraire. |
| Paquet de règle | La règle, ses fixtures, ses tests et sa documentation. C'est l'unité de publication et de versionnement. |
| Leurre (decoy) | Instance exposée d'une règle : un service en apparence vulnérable, déployé sur un réseau et un port. |
| Profil d'empreinte (fingerprint) | Description déclarative de l'apparence d'un leurre couche par couche : pile réseau, TLS, protocole, bannière, en-têtes, pages d'erreur, ressources par défaut, timing. Cohérente avec le produit et la version émulés ; jamais une vraie version vulnérable, jamais un marqueur de honeypot. |
| Moteur | Interprète les règles, sert les leurres, applique les limites de sûreté et émet la télémétrie. |
| Skill | Savoir-faire empaqueté (procédure, schéma, exemples, checklists) mis à disposition de l'agent générateur de règles. |
| Agent générateur de règles | Agent qui transforme une CVE en règle candidate, avec ses tests, via le skill et le gate qualité. |
| Session d'interaction | Suite corrélée d'échanges entre un attaquant et un leurre. |
| Événement | Enregistrement structuré, normalisé et horodaté d'une interaction ou d'un fait interne. |
| Capture | Enregistrement brut, inerte et borné de ce que l'attaquant a envoyé (requêtes, payloads, fichiers téléversés), destiné à l'analyse. |
| Profil d'attaquant | Ensemble corrélé d'indices sur l'attaquant : infrastructure, outils, techniques, intentions. |
| Engagement | Moyens de retenir l'attaquant (tarpit crédible) et de recueillir des indices sur lui (profilage profond, canaris). |
| Canari (honeytoken) | Ressource fictive unique et traçable (identifiant, document, clé, URL) placée dans un leurre ou dans un système réel ; toute utilisation hors de son emplacement prévu est un signal. |
| Canari de détection | Canari déposé dans un système réel (partage, document, identifiant, secret, dépôt) où aucune utilisation légitime n'est attendue ; son déclenchement est un signal d'intrusion à haute fidélité. |
| Collecteur d'interactions entrantes | Service dédié (DNS, HTTP, LDAP, RMI, SMB...) qui reçoit et journalise les interactions que l'attaquant ou ses outils dirigent vers notre infrastructure, sans jamais initier de connexion vers lui. |
| Playbook de réponse | Artefact déclaratif versionné associant des événements à une action défensive, avec conditions, approbation, TTL et rollback. |
| Connecteur (actionneur) | Adaptateur vers un environnement (Microsoft Entra/Azure/Windows, Wazuh, Fortinet) qui exécute une action du catalogue et en rend compte. |
| Garde-fous | Politique qui encadre chaque action : catalogue fermé, anti-lockout, seuils d'impact, approbation, TTL, quotas, audit. |

## Ce que décrit une règle

- **Identité et provenance** — identifiant stable, CVE(s), produit et versions vulnérables/corrigées, sources, auteur (humain ou agent), version, licence.
- **Surface émulée** — protocole, points d'entrée, méthode/route/commande, conditions de déclenchement.
- **Comportement fautif** — réponses et machine à états qui donnent à l'attaquant l'illusion que l'exploitation réussit (contenu de fichier fictif, session forgée, résultat de requête factice...).
- **Empreinte** — marqueurs de reconnaissance du produit et de la version émulés : bannière, en-têtes, pages d'erreur, ressources par défaut, TLS ; complétés par le profil d'empreinte du leurre.
- **Capture** — ce qu'il faut observer et conserver : en-têtes, identifiants tentés, payloads décodés, commandes, empreintes d'outils...
- **Télémétrie** — événements émis, champs, sévérité, mapping ATT&CK.
- **Engagement (optionnel)** — profil de ralentissement crédible, profondeur de la comédie, budgets, canaris embarqués.
- **Sûreté** — limites, interdictions (aucune exécution, aucun accès réseau sortant réel), signaux à ne jamais utiliser.
- **Tests** — les cas HappyPath, ErrorPath et Boundaries qui prouvent la conformité de la règle.

Le contrat détaillé et normatif vit dans [AGENTS.md](AGENTS.md).

## Capacités défensives et engagement

WinnieTrap détecte et coupe les voies d'attaque à partir de ce qu'il observe sur ses leurres et ses canaris :

- **Environnements couverts** — Windows, Entra ID et Azure (Microsoft Graph, Intune, Defender for Endpoint, Azure Resource Manager) ; Linux via l'API et les réponses actives de Wazuh ; Fortinet en option (flux de blocage FortiGate, FortiManager, FortiEDR).
- **Détection par canaris** — au-delà des leurres, des canaris sont déposés dans les systèmes réels (identifiants, documents, secrets, partages, dépôts) ; leur déclenchement, corrélé aux journaux d'identité et d'hôtes, est un signal d'intrusion à haute fidélité qui alimente la même chaîne SIEM et réponse.
- **Collecte par interactions entrantes** — des collecteurs dédiés (DNS, HTTP, LDAP, RMI, SMB...) reçoivent et corrèlent les rappels et interactions que l'attaquant dirige vers nous : canaris déclenchés, endpoints fictifs, services appâts. Sans sortie réseau, sans relais, sans désérialisation.
- **Posture par défaut** — observation ou suggestion avec approbation humaine. L'automatique est réservé aux actions réversibles à faible rayon d'impact, avec TTL, quotas et rollback.
- **Garde-fous** — catalogue fermé et refus par défaut, anti-lockout, corroboration des signaux, audit intégral, moindre privilège, interrupteur d'arrêt global.
- **Ligne rouge** — uniquement des mesures défensives sur nos actifs : aucune contre-attaque, aucun accès aux systèmes de l'attaquant, même pour collecter du renseignement.
- **Engagement** — profilage profond (réseau, TLS, outillage, payloads, comportement, canaris) et tarpit crédible borné par des budgets de temps et de ressources.
- **Fidélité d'empreinte** — chaque leurre présente une empreinte cohérente du produit émulé, couche par couche (pile réseau, TLS, protocole, bannière, pages d'erreur, ressources par défaut, timing), sans marqueur de honeypot ni clone de flotte : sans elle, l'attaquant ne mord pas.

La réflexion détaillée, le catalogue d'actions par environnement, les garde-fous, la fidélité d'empreinte et les questions ouvertes sont dans [docs/vision/capacites-defensives-et-engagement.md](docs/vision/capacites-defensives-et-engagement.md).

## Exigences non négociables

### Qualité et sûreté de comportement

- Chaque règle, chaque playbook de réponse et chaque connecteur sont livrés avec leurs tests : HappyPath, ErrorPath, Boundaries.
- Tests d'intégration : leurre réel sur socket réel, protocole réel, télémétrie de bout en bout jusqu'au sink ; connecteurs testés par contrat contre des simulateurs d'API, jamais contre un tenant réel en intégration continue.
- Tests de mutation : ≥ 95 % de mutants tués, sur le moteur, la logique des règles, la politique de garde-fous, le tarpit et les connecteurs. Aucun contournement silencieux du seuil.
- Comportement fail-closed : une entrée inattendue ou une erreur interne donne une réponse neutre et un événement d'erreur, jamais un crash ni une fuite.
- Tests des canaris : un déclenchement produit le rappel et l'événement attendus ; le canal de rappel n'accepte que l'infrastructure contrôlée ; les faux positifs connus (sauvegardes, indexeurs, inventaires) sont neutralisés et testés ; rotation et retrait vérifiés.
- Tests des collecteurs entrants : protocoles réels, capture complète et corrélée, entrées malformées ou surdimensionnées refusées, aucune sortie réseau, aucun relais, aucune désérialisation, quotas respectés.
- Tests d'empreinte : chaque leurre oppose aux sondes de reconnaissance (nmap -sV, whatweb, httpx, nuclei, openssl s_client, curl ; versions figées, en laboratoire) les marques attendues de son profil ; cohérence croisée des couches (bannière, en-têtes, page d'erreur, TLS, favicon) ; aucun marqueur de honeypot ; pas deux leurres clones ; mutation ≥ 95 % sur le moteur d'empreinte.

### Chaîne d'approvisionnement

- Aucune vulnérabilité connue dans les bibliothèques et dépendances de runtime, SDK cloud compris.
- Versions verrouillées, SBOM publié, scan continu (SCA) bloquant.
- Dépendances de développement suivies et corrigées.

### Sécurité du honeypot lui-même

- Aucun code ni payload d'attaquant exécuté, désérialisé ou interprété comme du code.
- Aucune vulnérabilité réelle exposée, aucun secret réel, aucune donnée réelle.
- Aucune sortie réseau réelle déclenchée par un payload (pas de SSRF, pas de résolution DNS, pas de callback vers l'attaquant hors infrastructure contrôlée).
- Isolation des leurres, limites de ressources, protection contre le déni de service et l'empoisonnement des journaux.
- Intégrité des preuves : les captures et événements doivent être fiables, bornés et vérifiables.

### Sûreté des actions défensives

- Catalogue fermé d'actions, refus par défaut ; toute action hors catalogue est refusée.
- Anti-lockout : les cibles protégées (comptes de secours, administrateurs, IP d'administration, services essentiels, infrastructure WinnieTrap et SIEM) ne peuvent jamais être ciblées. Le refus est testé.
- Toute action automatique est réversible, à TTL, soumise à quotas, et annulée automatiquement à expiration. Le mode observation est le mode de rodage obligatoire.
- Chaque décision et chaque action sont auditées (acteur, cible, motif, événement source, résultat, expiration, rollback) et corrélées.
- Aucune action offensive ni contre-attaque : uniquement des mesures défensives sur nos actifs et nos identités.
- Secrets des connecteurs dans un coffre, comptes de service dédiés, permissions minimales.

### Données et cadre légal

- Les captures peuvent contenir des données personnelles (adresses IP, identifiants tentés) : minimisation, chiffrement au repos, contrôle d'accès, durée de conservation et effacement définis dans un document dédié (à venir).
- Déploiement uniquement sur des réseaux et périphériques autorisés. Cadre juridique belge et européen (RGPD, NIS2 le cas échéant) à documenter.

## Architecture cible (esquisse à valider)

| Composant | Rôle |
| --- | --- |
| Ingestion et registre de règles | Intake des CVE, normalisation des sources, cycle de vie et provenance des règles. |
| Moteur d'interprétation | Charge les règles, exécute les machines à états, applique les limites de sûreté, émet les événements. |
| Adaptateurs de protocole / runtime de leurres | Exposent les leurres (HTTP en premier candidat) et traduisent le trafic en interactions interprétables. |
| Moteur et profils d'empreinte | Servent l'apparence des leurres (bannière, en-têtes, pages d'erreur, TLS, ressources par défaut, timing) à partir de profils déclaratifs hérités des règles. |
| Magasin de captures | Conserve les preuves brutes inertes, chiffrées, bornées et à durée de vie contrôlée. |
| Télémétrie et connecteurs SIEM | Normalise les événements et les pousse vers les SIEM (ECS, OTel, CEF/LEEF, syslog, webhook... à arbitrer). |
| Analyse et profilage | Corrèle les événements, mappe ATT&CK, caractérise outils et infrastructure de l'attaquant. |
| Gestion des canaris | Inventaire, pose, rotation et collecteur de rappels des canaris déployés dans les leurres et dans les systèmes réels. |
| Collecteurs d'interactions entrantes | Services dédiés (DNS, HTTP, LDAP, RMI, SMB...) qui reçoivent et journalisent les interactions dirigées vers notre infrastructure ; en segment isolé, sans sortie réseau. |
| Moteur de réponse | Évalue les playbooks, applique la politique et les garde-fous, gère approbations, exécution, vérification et rollback. |
| Connecteurs d'action | Adaptateurs vers Microsoft (Entra, Azure, Windows), Wazuh et Fortinet ; catalogue fermé d'actions. |
| Journal d'audit des actions | Trace infalsifiable des décisions et actions, corrélée aux événements sources. |
| Console d'approbation | Validation humaine traçable des actions suggérées ; supervision et interrupteur d'arrêt global. |
| Outillage qualité | Schéma, gate (tests, mutation, SCA), SBOM, publication des paquets de règles et de playbooks. |

Les choix technologiques, le format de règle et le modèle de déploiement feront l'objet d'ADR dans `docs/adr/`.

## Hors périmètre

- Scanner de vulnérabilités ou outil d'exploitation.
- Réexposition de vrais composants vulnérables : l'empreinte est émulée, jamais un produit réel exposé.
- Attribution formelle d'un attaquant.
- Exécution ou sandbox d'exécution de code attaquant.
- Contre-attaque, hacking back, action offensive ou accès aux systèmes de l'attaquant.
- EDR, NDR, SIEM ou SOAR généralistes : pas d'analyse comportementale des postes, pas de détection signature du trafic réseau, pas de collecte exhaustive de télémétrie hôte. La détection par leurres reste dans le périmètre : canaris déposés dans les leurres et dans les systèmes réels, dont le déclenchement est un signal d'intrusion à haute fidélité.
- Honeypot réseau basse interaction générique (à réévaluer plus tard).

## État du projet et feuille de route

| Phase | Contenu | Statut |
| --- | --- | --- |
| 0 | Documents fondateurs (README, AGENTS, AGENT, CLAUDE) | Terminé |
| 1 | Réflexion et ADR (format de règle, stack, isolation, télémétrie, défense active, engagement, empreinte), glossaire | En cours |
| 2 | Socle : schéma de règle, moteur minimal, profil d'empreinte, un leurre HTTP de bout en bout | À venir |
| 3 | Skill et agent cve-to-rule, gate qualité complet (mutation, SCA) | À venir |
| 4 | Connecteurs SIEM, capture, profilage, engagement (tarpit), canaris de leurre et de détection, collecteurs d'interactions entrantes | À venir |
| 5 | Défense active : moteur de playbooks, garde-fous, connecteurs Microsoft, Wazuh, Fortinet | À venir |

## Carte documentaire

| Fichier | Rôle |
| --- | --- |
| [README.md](README.md) | Vue d'ensemble du projet (ce fichier). |
| [AGENTS.md](AGENTS.md) | Source de vérité des règles de travail pour tous les agents, et pour les humains. |
| [AGENT.md](AGENT.md) | Alias de compatibilité qui pointe vers `AGENTS.md`. |
| [CLAUDE.md](CLAUDE.md) | Point d'entrée Claude Code, qui importe `AGENTS.md`. |
| [docs/vision/capacites-defensives-et-engagement.md](docs/vision/capacites-defensives-et-engagement.md) | Réflexion sur la défense active, les garde-fous, la fidélité d'empreinte et l'engagement de l'attaquant. |
| [docs/plan.md](docs/plan.md) | Plan, tâches et statut du projet, tenus par l'orchestrateur. |
| [docs/adr/](docs/adr/README.md) | Décisions d'architecture (ADR). |
| [docs/vision/glossaire.md](docs/vision/glossaire.md) | Glossaire du projet (en cours de rédaction). |

## Contribuer

Humains comme agents : lire [AGENTS.md](AGENTS.md) avant toute contribution. Toute règle, tout playbook ou tout changement du moteur passe par le gate qualité et une revue humaine.

## Licence

Double licence, au choix du licencié : MIT (`LICENSE-MIT`) ou Apache-2.0 (`LICENSE-APACHE`). Les paquets de règles, playbooks, profils de leurres et canaris publiés par le projet relèvent de la même double licence.
