# Glossaire

> Version 0.2 — 2026-12-30. Statut : proposition alignée sur l'arbitrage T-008, sous réserve de l'acceptation des ADR.
>
> Les identifiants **D1 à D53** numérotent les définitions qui engagent le vocabulaire du projet. Ils sont locaux à ce glossaire et ne se confondent pas avec les décisions **D-001 à D-013** du plan. Une définition ne vaut ni acceptation d'un ADR ni autorisation d'activation.

## Conventions de lecture

Les termes sont classés alphabétiquement. Les renvois « Dn » désignent une définition de ce document ; les renvois « D-xxx » désignent une décision de [docs/plan.md](../plan.md). Les mentions **à vérifier** signalent un point non établi dans les sources consultées à la date de rédaction.

Sources abrégées : [AGENTS.md](../../AGENTS.md), [vision](capacites-defensives-et-engagement.md) et [plan](../plan.md). Les ADR lus restent au statut Proposé : **décidé** désigne un arbitrage T-008 à intégrer avant acceptation, tandis qu'**hypothèse à vérifier** désigne une valeur non validée.

## Termes

### Action réversible (D1)

Action dont l'effet peut être annulé ou cesse à expiration avec retour à un état sûr vérifié ; elle n'est pas nécessairement à faible impact. Le catalogue distingue `auto_revertible`, `revertible` et `irreversible` ; une révocation de session ou d'identifiant est `approval_required` et `not_auto_revertible` (A-09), et l'expiration d'un blocage ne restaure pas une session. Le rollback doit donc être réel, ou l'effet non durable explicitement classé comme tel, sans être présenté comme auto-réversible.

Renvois : D25, D42, D49. Source : AGENTS.md §2 inv. 13 ; ADR-0003 D4 ; arbitrage A-09 ; objection O4.

### Aléa seedé (D2)

Aléa pseudo-aléatoire produit à partir d'une graine explicite, injectée dans le noyau afin de rendre une génération rejouable. Le caractère seedé sert le déterminisme, non la sécurité cryptographique ; ADR-0002 D12 décide une graine initiale de 32 octets et une dérivation par session, A-32 décide la capture des graines de test, tandis que leur format de conservation reste une hypothèse à vérifier.

Renvois : D14, D23, D37. Source : AGENTS.md §2 inv. 7 ; plan D-008 ; ADR-0002 D12-D13 ; arbitrage A-32.

### Anti-lockout (D3)

Garde-fou qui refuse toute action contre une cible protégée : comptes de secours et privilégiés, administration, services essentiels, infrastructure WinnieTrap, console et SIEM. Cette exclusion est testée et ne doit pas être contournable par une approbation ou par le catalogue ; la cible est canonicalisée avant contrôle et l'anti-lockout prime sur quota et approbation (A-33).

Renvois : D8, D35, D39. Source : AGENTS.md §2 inv. 12 ; ADR-0003 D16 ; arbitrage A-33.

### Backend de leurre (D4)

Mécanisme d'exécution d'un leurre : conteneur livré en premier, puis processus natif Linux ou VM par leurre. Seul `podman_container` est décidé pour M0 ; les backends natif et VM exigent un ADR distinct et aucun calendrier n'est décidé (ADR-0004 D32). Le contrat minimal commun — descripteur, cycle de vie, capacités et vérification — est décidé par ADR-0004 D5 à D10.

Renvois : D7, D16, D36. Source : vision §10.1 ; plan D-003 ; ADR-0004.

### Canari de détection (D5)

Artefact fictif déposé dans un système réel pour détecter un usage inattendu ; il possède un identifiant unique, un emplacement, un propriétaire, une durée de vie et un canal de rappel contrôlé. Il détecte un usage, non une présence, et ses faux positifs connus sont neutralisés sans supprimer le signal. Le cœur de rappel DNS/HTTP est décidé en M4 ; LDAP, RMI, SMB et la campagne multi-protocole relèvent de M5 (A-19).

Renvois : D6, D9, D11. Source : AGENTS.md §2 inv. 16 et §3.4 ; ADR-0005 D25-D26 ; arbitrage A-19.

### Canari de leurre (D6)

Ressource fictive, unique et traçable placée dans un leurre — identifiant, document, clé, secret ou URL — pour observer sa réutilisation ; la vision l'appelle aussi canari d'engagement. Il ne contient aucun secret réel et tout rappel passe par l'infrastructure contrôlée. Son runtime relève de M2, distinct des canaris de détection et de leur réception contrôlée en M4 (ADR-0005 D23 et D25 ; A-20).

Renvois : D5, D9, D38. Source : vision §§6.1 et 6.3 ; AGENTS.md §2 inv. 15 et 16 ; arbitrage A-20.

### Capacité de backend (D7)

Propriété vérifiable qu'un backend sait rendre, par exemple un réglage réseau ou une opération de cycle de vie, et non une simple intention d'implémentation. Le descripteur, les modes `exact`, `enum`, `range`, `derived`, `calibrated`, `observed` et `unsupported`, ainsi que le refus par défaut, sont décidés par ADR-0004 D5 et D11 à D16 ; les preuves de capacité sur chaque hôte cible restent à vérifier.

Renvois : D4, D16, D18, D36. Source : ADR-0004 ; arbitrage A-41.

### Catalogue d'actions (D8)

Ensemble fermé des opérations défensives qu'un connecteur est autorisé à exposer, avec identifiant, paramètres, impact, réversibilité, TTL maximal, approbation et conditions d'éligibilité. Toute opération absente est refusée, sans appel arbitraire à l'API. La révocation de session ou d'identifiant y est `approval_required` et `not_auto_revertible` (ADR-0003 D4 ; A-09).

Renvois : D1, D3, D10, D35. Source : AGENTS.md §2 inv. 11 ; ADR-0003 ; arbitrage A-09.

### Collecteur d'interactions entrantes (D9)

Service dédié qui reçoit, journalise et corrèle les interactions adressées à notre infrastructure, avec une réponse inerte ou minimale. Il n'initie aucune connexion vers l'attaquant, ne relaie pas et ne désérialise pas ; il produit une capture brute bornée et inerte ainsi qu'un événement normalisé. Le cœur DNS/HTTP de rappel est avancé à M4 avec les canaris ; M5 conserve LDAP, RMI, SMB et la campagne multi-protocole (A-19).

Renvois : D5, D6, D33, D45. Source : AGENTS.md §2 inv. 17 ; ADR-0005 D25-D26 ; arbitrage A-19.

### Connecteur (D10)

Adaptateur entre le moteur de réponse et une API d'environnement, limité à son catalogue d'actions et à des permissions minimales. Le contrat commun précède les implémentations parallèles. Un connecteur est fusionnable après tests sur simulateur mais reste désactivé ; son activation réelle exige une campagne en laboratoire autorisé, en observation puis en exécution contrôlée (A-18 ; ADR-0003 D20 ; ADR-0005 D24).

Renvois : D8, D20, D35, D42. Source : vision §§4, 8 et 10.1 ; arbitrage A-18 ; objection O3.

### Corroboration (D11)

Recoupement de plusieurs signaux, autant que possible indépendants, pour réduire le risque de condamner une victime, un proxy, un NAT ou un bot sur la seule foi d'une adresse IP. Elle ne transforme pas un signal usurpable en preuve et ne remplace pas l'exigence d'échange établi pour le blocage automatique. Pour le seul `ip.block`, ADR-0003 D6 à D12 décide qu'un événement applicatif éligible unique peut suffire ; la corroboration reste requise pour les actions plus durables ou à fort impact.

Renvois : D15, D17, D45. Source : ADR-0003 D6 à D12 ; arbitrage A-33.

### Couche 7 (D12)

Couche applicative du modèle OSI, notamment HTTP et les protocoles émulés par les règles ; sa base commune est construite avant les spécialisations de backend. Une empreinte correcte en couche 7 ne prouve ni la fidélité TLS ni celle de la pile réseau. Aucun jalon TLS n'est promis : un ADR TLS est requis avant toute capacité TLS (A-40 ; ADR-0002 D21 ; ADR-0004 D14).

Renvois : D22, D37, D4. Source : vision §§5.2 et 10.1 ; arbitrage A-40.

### CVE (D13)

Identifiant public d'une vulnérabilité connue, et non l'exploit, le correctif ou la preuve de son émulabilité. La génération d'une règle s'appuie sur la CVE, les avis CNA et éditeur, le correctif et les sources publiques qualifiées ; M0 retient CVE-2021-41773. A-25 décide `versions_vulnerable: ["2.4.49"]` et `versions_fixed: []`, car le correctif 2.4.50 est incomplet (CVE-2021-42013).

Renvois : D34, D40, D52. Source : AGENTS.md §4 ; ADR-0001 D5 ; arbitrage A-25.

### Déterminisme (D14)

À règle, profil résolu, backend, descripteur d'environnement, état protocolaire et graine identiques, les sorties et les événements sont identiques hors horodatage et identifiants. Les graines de test sont capturées ; ISN, IP ID et timestamps de la pile hôte sont exclus des comparaisons, et les résultats d'empreinte ne sont comparables qu'entre environnements déclarés équivalents (A-32 ; ADR-0002 D12-D13 ; ADR-0004 O2).

Renvois : D2, D40. Source : AGENTS.md §2 inv. 7 ; arbitrage A-32.

### Échange établi (D15)

Interaction dont le handshake TCP a été mené à terme ou dont la session a été authentifiée par le leurre. C'est une condition nécessaire, avec un événement d'attaque applicatif, au blocage automatique d'IP ; elle ne prouve ni l'identité de l'opérateur ni l'absence d'un proxy ou d'un NAT. ADR-0003 D6 à D8 décide les conditions d'éligibilité et les exclusions, dont la preuve de transport issue du socket du leurre.

Renvois : D11, D17, D45. Source : ADR-0003 D6 à D8 ; ADR-0005 D22.

### Espace de noms réseau (D16)

Périmètre d'isolation et de configuration réseau dans lequel l'empreinte d'un leurre est rendue, sans recourir à une pile TCP/IP simulée en espace utilisateur. ADR-0004 D9 décide un réseau et un espace réseau dédiés par leurre en M0, sans partage. Les capacités réellement rendues restent bornées par le descripteur et par les preuves obtenues sur l'hôte cible (ADR-0004 D5 et D10 à D13).

Renvois : D4, D7, D36, D37. Source : vision §§5.2 et 10.1 ; ADR-0004.

### Événement d'attaque applicatif (D17)

Événement normalisé attestant une intention malveillante au niveau applicatif : exploit tenté sur un chemin émulé, identifiant canari présenté ou requête malveillante identifiée. Une simple connexion ou une sonde de reconnaissance ne suffit pas, et le blocage automatique exige en outre un échange établi. ADR-0003 D6 à D8 décide la classification fermée et la preuve de transport ; `wt.event/0.2`, décidé avant M1, porte `session_id`, `transport_evidence` et `defense_classification` (A-03).

Renvois : D15, D40, D45. Source : ADR-0003 D6 à D8 ; arbitrages A-03 et A-36.

### Gate (D18)

Contrôle automatique de validation qui applique le schéma et refuse les règles, profils ou paquets non conformes, incohérents ou insuffisamment testés. Le schéma JSON et les contrôles sémantiques du gate forment ensemble le contrat (A-10 ; ADR-0001 D29-D30) ; le gate ne remplace ni la revue humaine ni les sondes de calibration en laboratoire, et ne doit jamais auto-fusionner.

Renvois : D7, D30, D34, D37. Source : AGENTS.md §§3.6 et 5 ; arbitrage A-10.

### Honeypot (D19)

Ressource ou système conçu pour être sondé ou attaqué, sans usage légitime attendu ; toute interaction y est donc suspecte, sans que sa source soit automatiquement celle de l'attaquant. WinnieTrap est le honeypot et le système de réponse ; un leurre n'en est qu'une exposition particulière.

Renvois : D5, D11, D22, D50. Source : AGENTS.md §1 ; vision §4.

### Idempotence (D20)

Propriété d'une opération qui, répétée avec la même clé, ne produit ni effet ni rollback supplémentaire et ne prolonge pas le TTL ; chaque tentative reste auditée, y compris comme doublon dédupliqué. L'idempotence porte sur l'effet, non sur la suppression des observations. La clé canonique est décidée par ADR-0003 D14, et le renouvellement est une opération `renew` distincte, revalidée et soumise aux quotas (A-14 et A-47).

Renvois : D10, D39, D42. Source : AGENTS.md §3.4 ; ADR-0003 D14 ; arbitrages A-14 et A-47.

### Interrupteur d'arrêt global (D21)

Dispositif de suspension des actions défensives, décliné aux niveaux global, connecteur et action ; engagé, il bloque planification et suggestions, déclenche le rollback des actions automatiques actives, traite un état illisible ou corrompu comme engagé et exige un réarmement humain explicite (ADR-0003 D15, décidé). Il fonctionne localement sans SIEM ni console ; les rollbacks d'arrêt d'urgence ne passent pas par approbation et disposent d'un journal d'urgence à capacité réservée (A-13). Aucune extension aux leurres ou à la collecte n'est décidée.

Renvois : D25, D46, D3. Source : ADR-0003 D15 ; arbitrage A-13.

### Leurre (D22)

Instance exposée qui émule un produit, une version et un rôle au moyen de sockets et de protocoles réels, mais de réponses synthétiques, sans composant réellement vulnérable. Son comportement vient d'une règle et son apparence d'un profil d'empreinte lié à un profil de déploiement.

Renvois : D4, D19, D34, D37. Source : AGENTS.md §§1 et 2 inv. 18.

### Ligne rouge (hacking back) (D41)

Limite infranchissable du projet : le hacking back — accéder, scanner, s'introduire, exécuter du code ou pivoter vers les systèmes de l'attaquant, même pour collecter du renseignement — est strictement interdit. Les alternatives sont la réception sur nos actifs, l'analyse inerte, l'OSINT passif et le signalement par les canaux légaux.

Renvois : D9, D33, D45. Source : vision §§6.4 et 6.5 ; AGENTS.md §2 inv. 10 ; arbitrage A-54.

### Marqueurs d'environnement (D23)

Éléments qui spécialisent un leurre sans changer le produit émulé : nom d'hôte fictif, certificat, thème, modules compatibles et latence. Ils varient entre leurres pour éviter les clones, restent cohérents avec le rôle annoncé et ne copient jamais l'identité d'une organisation réelle. Leur graine de déploiement est consignée hors dépôt (ADR-0004 D3, décidé).

Renvois : D2, D24, D36, D37. Source : AGENTS.md §2 inv. 18 ; ADR-0004 D2-D3.

### Marqueurs produit (D24)

Éléments stables qui identifient le produit et la version émulés : bannières, en-têtes, pages d'erreur, ressources par défaut et chaînes de version. Ils sont portés par la règle, restent identiques d'un leurre à l'autre pour une même cible et doivent concorder avec les autres couches. Ils ne sont pas surchargeables par le leurre (ADR-0004 D2, décidé).

Renvois : D22, D23, D37, D40. Source : AGENTS.md §§2 inv. 18 et 5 ; ADR-0004 D2.

### Mode automatique (D25)

Régime dans lequel une action éligible est exécutée sans approbation humaine individuelle, après application de la politique et des garde-fous. ADR-0003 D1-D2 décide le démarrage en observation et la posture cible après rodage : automatique pour les actions éligibles, suggestion pour les autres. L'activation reste non acquise tant que l'ADR-0003 n'est pas accepté, AGENTS.md amendé, le rodage réel accompli et, pour un connecteur réel, le laboratoire autorisé validé (D-006 ; A-07 ; A-18).

Renvois : D1, D26, D27, D32. Source : ADR-0003 D1-D2 ; arbitrages A-07 et A-18 ; objection O1.

### Mode observation (D26)

Mode dry-run dans lequel les événements, décisions et actions qui auraient été exécutées sont journalisés, sans aucun effet réel. C'est le mode initial et de rodage obligatoire ; le principe d'une activation explicite et bornée est décidé par ADR-0003 D1 et D20. Les seuils de 7 jours, 20 décisions dry-run ou 3 événements réels, ainsi que l'activation de 30 jours, restent des hypothèses à vérifier en M1 ; seules les observations réelles comptent pour le rodage (A-18).

Renvois : D25, D27, D32. Source : ADR-0003 D1 et D20 ; arbitrage A-18.

### Mode suggestion (D27)

Régime dans lequel une action proposée attend une approbation humaine traçable et expire en refus si aucune réponse n'arrive dans le délai. La suggestion ne doit ni exécuter l'action à l'expiration ni conserver une approbation réutilisable hors de sa cible et de sa preuve. A-16 décide une seule suggestion ouverte par clé `(playbook, action, cible)`, un compteur d'occurrences borné et des quotas de suggestions distincts de ceux des actions.

Renvois : D25, D26, D35. Source : ADR-0003 D2 et D12 à D14 ; arbitrage A-16.

### MSRV (D28)

Minimum Supported Rust Version : plus ancienne version de Rust que le projet s'engage à compiler et à tester. ADR-0002 D8 décide `workspace.package.rust-version = "1.101"` et la toolchain `1.101.0` ; les versions de crates restent candidates ou minima jusqu'au `Cargo.lock` vérifié par `cargo metadata --locked`, hashes et SBOM à l'appui (A-48).

Renvois : D30, D43, D44. Source : ADR-0002 D8 ; arbitrage A-48.

### Mutant équivalent (D29)

Mutant dont le comportement est indistinguable de celui du programme original sur tout le domaine d'entrée pertinent, et non seulement sur les tests existants. Son exclusion du score exige une justification explicite, une revue et une baseline versionnée ; la difficulté à le tuer ne suffit pas. Un mutant `unviable` n'est pas un équivalent : il est compté et examiné par lot (A-27).

Renvois : D30, D18. Source : AGENTS.md §3.3 ; ADR-0002 D25 ; arbitrage A-27.

### Mutation testing (D30)

Technique qui introduit des fautes contrôlées dans le code pour vérifier que les tests les détectent ; tout survivant non équivalent appelle un test supplémentaire, jamais sa suppression. Le score décidé est `caught / (caught + missed + timeout)`, timeouts non tués, avec seuil d'au moins 95 % globalement et par paquet ou crate ; les `unviable` sont comptés et examinés, jamais assimilés à des équivalents (A-27 ; ADR-0002 D25). L'outillage retenu est cargo-mutants avec `wt gate mutation`, versions candidates ou minima jusqu'au lockfile (A-48) ; le rapport d'acceptation est produit sur l'image Ubuntu CI épinglée (A-44).

Renvois : D18, D29. Source : AGENTS.md §3.3 ; ADR-0002 D24-D25 et D28 ; arbitrages A-27, A-44 et A-48.

### NDJSON (D31)

Format texte composé d'un objet JSON indépendant par ligne, utilisé pour sérialiser les événements sans imposer un tableau englobant. Le format ne garantit ni l'intégrité, ni la livraison, ni l'absence de perte : ces propriétés relèvent de l'enveloppe, du transport et des tests d'intégration.

Renvois : D46, D47, D53. Source : plan D-009 et D-010 ; ADR-0005 D9 à D17 ; arbitrages A-01 et A-02.

### Observation de rodage (D32)

Période obligatoire de mode observation avant l'activation d'une posture exécutant des actions, destinée à examiner les décisions qui auraient été prises et à détecter faux positifs et risques de lockout. Le principe d'activation explicite est décidé, mais les seuils de 7 jours, 20 décisions dry-run ou 3 événements réels et la durée d'activation de 30 jours restent des hypothèses à vérifier en M1 (ADR-0003 D20). Seules les observations réelles comptent pour le rodage ; M0 est livré en observation seule et non exposé, sans revendication `automated_surface` tant que T-012 n'est pas clos (A-07 et A-18).

Renvois : D3, D26, D35. Source : ADR-0003 D20 ; ADR-0005 D24 ; arbitrages A-07 et A-18.

### OOB (D33)

Out-of-band : interaction reçue sur un canal distinct de la session initiale, notamment un rappel DNS ou HTTP vers une infrastructure contrôlée. Chez WinnieTrap, l'OOB ne justifie jamais de connexion vers une adresse choisie par l'attaquant ; il passe par les collecteurs et une liste blanche. Le cœur DNS/HTTP de rappel est décidé en M4, les collecteurs étendus en M5 (A-19).

Renvois : D5, D9, D41, D45. Source : AGENTS.md §2 inv. 4 ; ADR-0005 D25-D26 ; arbitrage A-19.

### Paquet de règle (D34)

Unité versionnée et soumise en une PR, contenant manifeste, surface, comportement, empreinte, capture, télémétrie, sûreté, tests et documentation, plus l'engagement éventuel. Son identifiant est stable et sa version suit semver ; un paquet sans tests HappyPath, ErrorPath, Boundaries et empreinte n'est pas publiable. Le paquet physique exact est décidé par ADR-0001 D1-D4 : `rule.json`, `README.md` et fixtures inertes optionnelles.

Renvois : D13, D40, D52, D18. Source : AGENTS.md §§4 et 5 ; ADR-0001 D1-D4.

### Playbook (D35)

Artefact déclaratif et versionné qui relie des déclencheurs et conditions à une action du catalogue, avec approbation, TTL, audit et rollback. Une règle émet des événements mais ne déclenche jamais directement une action ; le playbook ne constitue pas un droit d'appel arbitraire au connecteur. L'épinglage par empreinte dans une configuration protégée est décidé ; la signature avec rotation de clés reste reportée à un ADR ultérieur (A-15).

Renvois : D8, D10, D40, D51. Source : vision §§2 et 8 ; ADR-0003 D5 ; arbitrage A-15.

### Profil de déploiement (D36)

Déclaration qui lie un leurre à un backend, à son réseau, à ses ressources et à ses marqueurs d'environnement fictifs, tout en exprimant les capacités requises. Le profil normatif est `decoys/<decoy_id>/profile.json`, sans héritage de profil à profil ; la composition est strictement `règle -> leurre`, et `wt-fingerprint` produit un `ResolvedProfile` canonique avec `profile_digest` (ADR-0004 D1 à D3, décidé).

Renvois : D4, D7, D16, D23. Source : AGENTS.md §7 ; ADR-0004 D1 à D3.

### Profil d'empreinte (D37)

Artefact de données décrivant l'apparence d'un leurre couche par couche : réseau, TLS, protocole, bannières, erreurs, ressources par défaut, identité fictive et temps. Il hérite des marqueurs produit de la règle, non surchargeables, et ne fait varier que les marqueurs d'environnement autorisés. Le niveau est une propriété du quadruplet `règle + profil résolu + backend + manifeste de sondes` ; M0 est non exposé et publie `not_claimed`, sans revendication `automated_surface` tant que T-012 n'est pas clos (A-06 et A-07 ; ADR-0004 D4 et D18 à D20).

Renvois : D18, D22, D23, D24. Source : AGENTS.md §§2 inv. 18 et 5 ; ADR-0004 ; arbitrages A-06 et A-07.

### Profil d'engagement (D38)

Paramètres optionnels attachés à une règle ou à un leurre : latence, profondeur de comédie, budgets de temps et de ressources, tarpit et canaris. Optionnel pour une règle donnée ne signifie pas optionnel pour le projet ; dans tous les cas, il ne doit retarder ni la télémétrie ni l'isolation. A-20 décide le contrat, les bornes et les garde-fous dès M0 sans effet runtime, les actions en M1, le tarpit en M2, les canaris de détection avec réception contrôlée en M4 ; les collecteurs étendus restent en M5 (A-19).

Renvois : D6, D39, D48. Source : AGENTS.md §§2 inv. 15 et 5 ; ADR-0001 D22 ; arbitrages A-19 et A-20 ; objection O2.

### Quota (D39)

Borne explicite de nombre, de cadence ou de ressource appliquée par dimension définie, par exemple source, IP, jeton, action ou connecteur. Son dépassement produit un refus ou une absence d'action tracée, sans tempête d'actions. Les valeurs initiales d'ADR-0003 D13 sont des hypothèses à vérifier en M1 : 1 action active par couple action/cible, 4 nouvelles par 24 h et par cible, 10 par minute et 120 par heure et par action, 200 actives et 30 par minute/2 000 par jour globalement ; comptage source en /32 IPv4 et /64 IPv6.

Renvois : D3, D20, D49. Source : AGENTS.md §§2 inv. 8 et 3.4 ; ADR-0003 D13 ; arbitrage A-51.

### Règle (D40)

Donnée interprétable décrivant surface, conditions, machine à états, réponses émulées, capture et télémétrie, sans code arbitraire ni accès direct aux ressources du moteur. Elle est déterministe et bornée, n'exécute aucune action défensive et se contente d'émettre des événements.

Renvois : D14, D34, D35, D47. Source : AGENTS.md §§2 inv. 1 et 5 ; ADR-0001.

### Rollback (D42)

Opération compensatrice, testée et auditée, qui annule l'effet d'une action ou supprime sa cause à expiration, par exemple en retirant une règle de blocage temporaire. Oublier l'état local ou laisser un effet non durable s'éteindre ne suffit pas à démontrer la restauration de l'état antérieur. La révocation de session ou d'identifiant est `approval_required` et `not_auto_revertible` ; l'expiration d'un blocage ne restaure pas une session (A-09).

Renvois : D1, D20, D49. Source : AGENTS.md §§2 inv. 13 et 14 ; ADR-0003 D4 ; arbitrage A-09 ; objection O4.

### SBOM (D43)

Software Bill of Materials : inventaire structuré des composants et dépendances livrés, publié à chaque release. ADR-0002 D27 décide `cargo-cyclonedx` en JSON, spécification 1.5, `--license-strict`, un `bom.cdx.json` par crate ; la version 0.5.9 reste candidate ou minimale jusqu'au lockfile vérifié (A-48). Un SBOM améliore la traçabilité mais ne prouve ni l'absence de vulnérabilité ni la conformité des licences.

Renvois : D28, D44. Source : AGENTS.md §3.5 ; ADR-0002 D24 et D27 ; arbitrage A-48.

### SCA (D44)

Software Composition Analysis : analyse bloquante des dépendances à chaque build, sur lockfile, avec exigence de zéro vulnérabilité connue dans le runtime, SDK cloud compris. ADR-0002 D24-D26 décide `cargo-deny` (avis, interdictions, licences et sources) et `cargo-audit`, versions candidates ou minima jusqu'au lockfile (A-48). Aucune exception runtime n'est admise ; une exception de développement est motivée, datée, limitée à un avis et réexaminée à chaque build (A-11).

Renvois : D28, D43. Source : AGENTS.md §3.5 ; ADR-0002 D24-D26 ; arbitrages A-11 et A-48.

### Signal usurpable (D45)

Signal dont la source ou le contenu peut être forgé sans échange établi, notamment en DNS, UDP, ICMP ou via un collecteur. Même corroboré, il ne déclenche jamais de blocage automatique ; une simple connexion TCP non applicative ne constitue pas davantage une preuve d'attaque. ADR-0003 D7-D8 décide ces exclusions et maintient les leurres UDP en observation ou suggestion.

Renvois : D11, D15, D17, D33. Source : ADR-0003 D7-D8 ; arbitrage A-17.

### SIEM (D46)

Security Information and Event Management : plateforme qui reçoit les événements normalisés et l'audit des actions pour corrélation, conservation et supervision. Il reste la source de vérité de supervision ; la console en lecture seule ne le remplace pas, et une perte ou falsification d'événement est bloquante. La garantie d'audit visée est « falsification détectable et coûteuse », avec ancrage externe, non une infalsifiabilité absolue ; le banc d'essai M0 est explicitement non conforme à la garantie de production (A-04).

Renvois : D21, D31, D47. Source : AGENTS.md §§1 et 2 inv. 6 et 14 ; ADR-0003 D19 ; arbitrage A-04.

### Sink (D47)

Destination technique du flux d'événements émis par le moteur, distincte de la règle et du leurre. M0 utilise un sink HTTP local de test en NDJSON, relié par socket Unix dans une topologie non exposée ; seule l'interface du harnais écoute sur 127.0.0.1, et l'intégration SIEM est hors M0 (A-07, A-08 et A-21). Un accusé de réception ne suffit pas à prouver l'absence de perte, qui doit être testée avec sink indisponible et file d'attente.

Renvois : D31, D46, D53. Source : AGENTS.md §3.2 ; ADR-0005 D16-D19 ; arbitrages A-08 et A-21.

### Tarpit (D48)

Ralentissement progressif et crédible de l'interaction, borné par des budgets de temps et de ressources, sans blocage total ni dégradation de la télémétrie ou de l'isolation. Il peut utiliser réponses partielles, traitements fictifs et latence variable cohérente avec le produit ; son contrat est décidé dès M0 sans effet runtime, et son runtime en M2 (A-20 ; ADR-0005 D21 et D23).

Renvois : D2, D38, D39. Source : AGENTS.md §2 inv. 15 ; ADR-0005 D23 ; arbitrage A-20.

### TTL (D49)

Time To Live : durée maximale après laquelle une action temporaire expire et son rollback est exécuté. Les TTL d'approbation ou de canari ont leur propre cycle et ne doivent pas être confondus avec celui d'une action. Pour le blocage d'IP, ADR-0003 D10 retient comme hypothèses à vérifier en M1 900 s par défaut, 3 600 s au maximum et 4 h cumulées ; `renew` est une opération distincte, revalidée et soumise aux quotas (A-14), et l'expiration d'un blocage ne restaure pas une session (A-09).

Renvois : D1, D27, D42. Source : AGENTS.md §2 inv. 13 ; ADR-0003 D10 ; arbitrages A-09 et A-14.

### WinnieTrap (D50)

Projet et honeypot qui émule des comportements fautifs de CVE, observe et détecte, puis applique une défense strictement limitée à nos actifs et identités. Il n'expose ni vraie vulnérabilité, ni secret réel, ni donnée réelle, et ne pratique aucune contre-attaque.

Renvois : D19, D40, D41, D46. Source : AGENTS.md §§1 et 2.

### WT-P-xxxx (D51)

Gabarit d'identifiant réservé aux playbooks de réponse, dont les paquets sont rangés sous `playbooks/`. Le manifeste, la largeur du suffixe et les règles d'allocation restent des hypothèses à vérifier dans un futur schéma de playbook ; aucun ADR consulté ne les tranche, et un WT-P ne doit pas être confondu avec une règle WT-R.

Renvois : D35, D52. Source : AGENTS.md §7.

### WT-R-xxxx (D52)

Gabarit d'identifiant stable réservé aux paquets de règles rangés sous `rules/WT-R-xxxx/`. Le format `WT-R-[0-9]{4}` et son égalité avec le nom du dossier sont décidés par ADR-0001 D3 ; `WT-R-9000` à `WT-R-9999` sont réservés aux exemples et fixtures et refusés sous `rules/`. La procédure d'allocation des autres numéros reste à vérifier ; M0 instancie `WT-R-0001` pour CVE-2021-41773, sans encoder la version de la règle.

Renvois : D13, D34, D51. Source : AGENTS.md §§5 et 7 ; ADR-0001 D3 ; plan D-009 et D-012.

### wt.event/0.1 (D53)

Valeur du champ `schema_version` de l'enveloppe d'événement définie par D-010 ; ce n'est ni une version du moteur, ni une version de règle, ni une version de NDJSON. A-01/A-02 décident le registre unique `schema/event/0.1/`, les catégories `rule_event`, `input_error` et `engine_error`, ainsi que `capture.raw` et `captures[]`, corrigés avant gel sans incrément car 0.1 n'a jamais été publiée. A-03 décide `wt.event/0.2` avant M1 avec `session_id`, `transport_evidence` et `defense_classification` ; A-45 distingue `occurred_at` (décision d'émission) et `emitted_at` (mise en file).

Renvois : D31, D47. Source : plan D-010 ; arbitrages A-01, A-02, A-03 et A-45.

## Points contestés et objections

### O1 — La posture automatique n'est pas acquise
La vision §10.1 contredit l'invariant 13 sur le mode par défaut. D-006 règle la procédure de transition, non le fond : tant que l'ADR-0003 n'est pas accepté et AGENTS.md amendé dans le même changement, les définitions D25 à D27 ne doivent pas être lues comme une activation de l'automatique.
Arbitrage (orchestrateur, 2026-12-30) : A-07 et A-18 — M0 reste en observation seule et non exposé ; l'activation exige un rodage fondé sur des observations réelles puis, pour un connecteur réel, une campagne en laboratoire autorisé.

### O2 — Le calendrier de l'engagement est ambigu
La vision §10.1 exige « engagement complet dès le socle », tandis que le plan place tarpit et profilage à M2. L'ADR-0005 doit préciser ce qui est minimal à M0 et M1 ; sans cela, les critères de sortie des jalons et la définition de D38 restent interprétables.
Arbitrage (orchestrateur, 2026-12-30) : A-19 et A-20 — contrat, bornes et garde-fous d'engagement dès M0 sans effet runtime ; actions M1, tarpit M2, canaris de détection et cœur de rappel DNS/HTTP M4, collecteurs étendus M5.

### O3 — Les simulateurs ne suffisent pas à autoriser l'automatique
D-003 et M3 excluent tout laboratoire réel pour les connecteurs. Les tests de contrat ne valident ni les permissions effectives, ni la limitation de débit, ni la sémantique réelle d'un rollback ; en l'absence d'essai sur un environnement autorisé, l'automatique de ces connecteurs devrait rester désactivé et faire l'objet d'un arbitrage explicite.
Arbitrage (orchestrateur, 2026-12-30) : A-18 — le simulateur suffit à la fusion d'un connecteur désactivé ; l'activation réelle exige un laboratoire autorisé, en observation puis en exécution contrôlée.

### O4 — Expiration d'effet et réversibilité ne sont pas synonymes
La révocation de sessions est présentée comme automatisable avec TTL, mais un rollback ne peut pas restaurer des jetons révoqués. Le catalogue doit soit classer cette opération comme effet non durable sans restauration, soit définir une compensation réelle ; à défaut, l'exigence de réversibilité de l'invariant 13 serait affaiblie par abus de langage.
Arbitrage (orchestrateur, 2026-12-30) : A-09 — la révocation de session ou d'identifiant est `approval_required` et `not_auto_revertible` ; l'expiration d'un blocage ne restaure pas une session.