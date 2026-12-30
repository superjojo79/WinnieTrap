# WinnieTrap

**Honeypot à émulation de vulnérabilités, piloté par des règles interprétables.**

> Statut : Phase 0 — cadrage. Aucune technologie n'est encore arrêtée. Ce dépôt contient les documents fondateurs ; les décisions d'architecture viendront dans `docs/adr/`.

## Vision

WinnieTrap (clin d'œil au pot de miel de Winnie) est un pot de miel (honeypot) conçu pour tromper un attaquant en émulant le comportement défaillant de vulnérabilités connues (CVE).

Là où un honeypot classique expose un service réel ou un leurre statique, WinnieTrap interprète des règles pour reproduire le comportement fautif d'un composant vulnérable — y compris dans sa dimension interactive — assez fidèlement et assez longtemps pour que l'attaquant révèle ses outils, ses techniques, ses intentions et sa chaîne d'exploitation.

Objectifs, par ordre de priorité :

1. **Tromper** — donner à l'attaquant une cible crédible et exploitable en apparence.
2. **Observer** — journaliser chaque interaction et collecter un maximum d'informations sur l'attaquant (infrastructure, outils, payloads, techniques, intentions) sans jamais exécuter son code.
3. **Restituer** — fournir des événements normalisés exploitables par un SIEM, et des captures brutes inertes pour l'analyse.
4. **Durer** — rester simple, sûr et maintenable : un socle solide, couvert par des tests, sans vulnérabilité connue dans ses dépendances d'exécution.

## Le processus : de la CVE au leurre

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
                              ▼
                       SIEM, analystes, profilage attaquant
```

1. **Intake** — une CVE (ou un faisceau d'avis : NVD, CNA, éditeur, avis GitHub) est ingérée et normalisée.
2. **Analyse** — un agent générateur de règles, outillé par un skill dédié, établit la surface vulnérable, le comportement fautif observable et ce qu'il faut capturer.
3. **Production** — l'agent produit une règle interprétable et son paquet de tests (HappyPath, ErrorPath, Boundaries).
4. **Gate qualité** — schéma, lint, tests unitaires, tests d'intégration, tests de mutation (≥ 95 % de mutants tués), analyse des dépendances. Rien n'entre sans passer le gate.
5. **Revue** — relecture humaine obligatoire pour toute nouvelle règle et tout changement du moteur.
6. **Exécution** — le moteur charge la règle, instancie le leurre et interprète les interactions de l'attaquant.
7. **Télémétrie** — chaque interaction produit des événements structurés et une capture brute inerte ; les deux alimentent le SIEM et les outils d'analyse.
8. **Profilage** — corrélation des événements pour caractériser l'attaquant : infrastructure, outils, payloads, TTP (MITRE ATT&CK), intentions.

## Concepts clés

| Concept | Définition |
| --- | --- |
| Règle | Artefact de données versionné décrivant comment émuler un comportement vulnérable et quoi capturer. Interprété par le moteur, jamais compilé en code exécutable arbitraire. |
| Paquet de règle | La règle, ses fixtures, ses tests et sa documentation. C'est l'unité de publication et de versionnement. |
| Leurre (decoy) | Instance exposée d'une règle : un service en apparence vulnérable, déployé sur un réseau et un port. |
| Moteur | Interprète les règles, sert les leurres, applique les limites de sûreté et émet la télémétrie. |
| Skill | Savoir-faire empaqueté (procédure, schéma, exemples, checklists) mis à disposition de l'agent générateur de règles. |
| Agent générateur de règles | Agent qui transforme une CVE en règle candidate, avec ses tests, via le skill et le gate qualité. |
| Session d'interaction | Suite corrélée d'échanges entre un attaquant et un leurre. |
| Événement | Enregistrement structuré, normalisé et horodaté d'une interaction ou d'un fait interne. |
| Capture | Enregistrement brut, inerte et borné de ce que l'attaquant a envoyé (requêtes, payloads, fichiers téléversés), destiné à l'analyse. |
| Profil d'attaquant | Ensemble corrélé d'indices sur l'attaquant : infrastructure, outils, techniques, intentions. |

## Ce que décrit une règle

- **Identité et provenance** — identifiant stable, CVE(s), produit et versions vulnérables/corrigées, sources, auteur (humain ou agent), version, licence.
- **Surface émulée** — protocole, points d'entrée, méthode/route/commande, conditions de déclenchement.
- **Comportement fautif** — réponses et machine à états qui donnent à l'attaquant l'illusion que l'exploitation réussit (contenu de fichier fictif, session forgée, résultat de requête factice...).
- **Capture** — ce qu'il faut observer et conserver : en-têtes, identifiants tentés, payloads décodés, commandes, empreintes d'outils...
- **Télémétrie** — événements émis, champs, sévérité, mapping ATT&CK.
- **Sûreté** — limites, interdictions (aucune exécution, aucun accès réseau sortant réel), signaux à ne jamais utiliser.
- **Tests** — les cas HappyPath, ErrorPath et Boundaries qui prouvent la conformité de la règle.

Le contrat détaillé et normatif vit dans [AGENTS.md](AGENTS.md) tant que `docs/` n'existe pas.

## Exigences non négociables

### Qualité et sûreté de comportement

- Chaque règle est livrée avec ses tests : HappyPath, ErrorPath, Boundaries.
- Tests d'intégration : leurre réel sur socket réel, protocole réel, télémétrie de bout en bout jusqu'au sink.
- Tests de mutation : ≥ 95 % de mutants tués, sur le moteur comme sur la logique des règles. Aucun contournement silencieux du seuil.
- Comportement fail-closed : une entrée inattendue ou une erreur interne donne une réponse neutre et un événement d'erreur, jamais un crash ni une fuite.

### Chaîne d'approvisionnement

- Aucune vulnérabilité connue dans les bibliothèques et dépendances de runtime.
- Versions verrouillées, SBOM publié, scan continu (SCA) bloquant.
- Dépendances de développement suivies et corrigées.

### Sécurité du honeypot lui-même

- Aucun code ni payload d'attaquant exécuté, désérialisé ou interprété comme du code.
- Aucune vulnérabilité réelle exposée, aucun secret réel, aucune donnée réelle.
- Aucune sortie réseau réelle déclenchée par un payload (pas de SSRF, pas de résolution DNS, pas de callback vers l'attaquant hors infrastructure contrôlée).
- Isolation des leurres, limites de ressources, protection contre le déni de service et l'empoisonnement des journaux.
- Intégrité des preuves : les captures et événements doivent être fiables, bornés et vérifiables.

### Données et cadre légal

- Les captures peuvent contenir des données personnelles (adresses IP, identifiants tentés) : minimisation, chiffrement au repos, contrôle d'accès, durée de conservation et effacement définis dans un document dédié (à venir).
- Déploiement uniquement sur des réseaux et périphériques autorisés. Cadre juridique belge et européen (RGPD, NIS2 le cas échéant) à documenter.

## Architecture cible (esquisse à valider)

| Composant | Rôle |
| --- | --- |
| Ingestion et registre de règles | Intake des CVE, normalisation des sources, cycle de vie et provenance des règles. |
| Moteur d'interprétation | Charge les règles, exécute les machines à états, applique les limites de sûreté, émet les événements. |
| Adaptateurs de protocole / runtime de leurres | Exposent les leurres (HTTP en premier candidat) et traduisent le trafic en interactions interprétables. |
| Magasin de captures | Conserve les preuves brutes inertes, chiffrées, bornées et à durée de vie contrôlée. |
| Télémétrie et connecteurs SIEM | Normalise les événements et les pousse vers les SIEM (ECS, OTel, CEF/LEEF, syslog, webhook... à arbitrer). |
| Analyse et profilage | Corrèle les événements, mappe ATT&CK, caractérise outils et infrastructure de l'attaquant. |
| Outillage qualité | Schéma, gate (tests, mutation, SCA), SBOM, publication des paquets de règles. |
| CLI / console d'exploitation | Déploiement des leurres, supervision, diagnostic. |

Les choix technologiques, le format de règle et le modèle de déploiement feront l'objet d'ADR dans `docs/adr/`.

## Hors périmètre (V1)

- Scanner de vulnérabilités ou outil d'exploitation.
- Réexposition de vrais composants vulnérables.
- Attribution formelle d'un attaquant.
- Exécution ou sandbox d'exécution de code attaquant.
- Détection d'intrusion sur les systèmes de production : WinnieTrap produit de la télémétrie, ce n'est pas un EDR.
- Honeypot réseau basse interaction générique (à réévaluer plus tard).

## État du projet et feuille de route

| Phase | Contenu | Statut |
| --- | --- | --- |
| 0 | Documents fondateurs (README, AGENTS, AGENT, CLAUDE) | En cours |
| 1 | Réflexion et ADR (format de règle, stack, isolation, télémétrie), glossaire | À venir |
| 2 | Socle : schéma de règle, moteur minimal, un leurre HTTP de bout en bout | À venir |
| 3 | Skill et agent cve-to-rule, gate qualité complet (mutation, SCA) | À venir |
| 4 | Connecteurs SIEM, capture, profilage | À venir |

## Carte documentaire

| Fichier | Rôle |
| --- | --- |
| [README.md](README.md) | Vue d'ensemble du projet (ce fichier). |
| [AGENTS.md](AGENTS.md) | Source de vérité des règles de travail pour tous les agents, et pour les humains. |
| [AGENT.md](AGENT.md) | Alias de compatibilité qui pointe vers `AGENTS.md`. |
| [CLAUDE.md](CLAUDE.md) | Point d'entrée Claude Code, qui importe `AGENTS.md`. |
| `docs/` | Documentation détaillée, ADR, glossaire (à venir). |

## Contribuer

Humains comme agents : lire [AGENTS.md](AGENTS.md) avant toute contribution. Toute règle ou tout changement du moteur passe par le gate qualité et une revue humaine.

## Licence

À définir (ADR à venir).
