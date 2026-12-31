# Capacités défensives et engagement de l'attaquant

> Statut : proposition de travail, phase 1, à valider par ADR. Document de réflexion, non normatif : les invariants et exigences bloquantes vivent dans [AGENTS.md](../../AGENTS.md).

## 1. Trois piliers, un objectif

WinnieTrap ne se contente pas d'observer : un leurre qui constate une attaque doit pouvoir couper la voie d'attaque, et une attaque contre WinnieTrap doit coûter cher à l'attaquant.

| Pilier | Question | Moyens |
| --- | --- | --- |
| Émuler | Comment donner le change ? | Règles de comportement, profils d'empreinte, leurres, tarpit crédible, canaris. |
| Observer | Qui attaque, avec quoi, pour quoi faire ? | Événements, capture inerte, profilage profond, corrélation. |
| Agir | Comment couper la voie d'attaque ? | Playbooks de réponse, garde-fous, connecteurs vers Microsoft, Wazuh, Fortinet. |

La boucle complète : interaction de l'attaquant -> événement -> évaluation (confiance, impact) -> décision (observer, suggérer, agir) -> action -> vérification -> audit -> rollback à expiration.

La détection ne s'arrête pas à la périphérie du leurre : des canaris peuvent être déposés dans les systèmes réels. Leur déclenchement est un signal d'intrusion à haute fidélité — un attaquant pris la main dans le pot de miel.

## 2. Chaîne de décision défensive

```text
Événements (leurre, corrélation, profilage)
        │
        ▼
Moteur de réponse ──▶ Playbooks (déclaratifs, versionnés, empreinte épinglée)
        │
        ▼
Politique et garde-fous (catalogue, anti-lockout, quotas, TTL, approbation)
        │
        ├──▶ refus / observation : rien n'est exécuté, tout est journalisé
        │
        └──▶ approbation (si requise) ──▶ Connecteur (Entra/Azure/Windows, Wazuh, Fortinet)
                                                  │
                                                  ▼
                                   Action + vérification + expiration/rollback
                                                  │
                                                  ▼
                                   Journal d'audit des actions + SIEM
```

### Modes de posture

Définis par action, par connecteur ou par règle. Le mode par défaut est l'observation ou la suggestion, jamais l'action automatique.

| Mode | Comportement |
| --- | --- |
| Observation (dry-run) | Tout est évalué et journalisé, y compris les actions qui auraient été exécutées. Rien n'est déclenché. Mode de rodage obligatoire avant activation. |
| Suggestion | L'action attend une approbation humaine traçable ; sans réponse dans le délai, elle est refusée. |
| Automatique | Réservé aux actions réversibles, à faible rayon d'impact, avec TTL, quotas et rollback. Jamais pour les actions destructives ou les changements de politique. |

Arbitrage du 2026-12-30 (voir 10.1) : la posture par défaut devient l'automatique pour toute action réversible du catalogue, approbation humaine pour le reste. L'invariant 13 de AGENTS.md dit encore l'inverse (« jamais l'action automatique ») : il ne sera amendé qu'après l'ADR de posture ; le blocage d'IP automatique est réservé aux échanges établis (handshake TCP abouti ou session authentifiée obtenue par le leurre), jamais aux signaux usurpables ni aux simples connexions : il faut un événement d'attaque applicatif.

## 3. Catalogue d'actions par environnement

Chaque action est déclarée dans le catalogue de son connecteur : identifiant, opération, paramètres, impact, réversibilité, TTL maximal, approbation requise, conditions d'éligibilité. Tout ce qui n'est pas au catalogue est refusé.

| Environnement | Interface envisagée | Actions candidates | Impact et réversibilité | Approbation recommandée |
| --- | --- | --- | --- | --- |
| Microsoft Entra ID | Microsoft Graph, permissions applicatives minimales, compte de service dédié | Révoquer les sessions et refresh tokens ; forcer la réinitialisation du mot de passe ; désactiver le compte ; plus tard, restriction d'accès conditionnel ciblée | Révoquer les sessions est sans effet de bord durable (l'utilisateur se reconnecte) ; désactiver un compte a un impact fort mais reste réversible | Approbation humaine obligatoire pour toute révocation de session ou d'identifiant ; action non réversible par expiration (ADR-0003, arbitrage A-09) ; humaine également pour désactivation et réinitialisation |
| Windows (via Intune / Defender for Endpoint) | API Microsoft Graph Security et Intune | Isoler l'appareil ; restreindre l'exécution d'applications ; lancer une analyse ; collecter un paquet d'investigation ; réponse en direct (tuer un processus) | Isolation et restriction réversibles mais impact fort ; collecte et analyse à faible impact | Humaine pour isoler ou restreindre ; auto possible pour la collecte |
| Azure | Azure Resource Manager, Azure Firewall, NSG, Front Door/WAF | Ajouter une IP à une liste de blocage temporaire (NSG, firewall applicatif, flux de menace) ; révoquer ou désactiver un secret ou une clé exposée | Règle temporaire réversible ; impact fort si l'IP appartient à une victime ou à un service partagé | Humaine pour toute règle réseau ; auto uniquement sur liste de blocage dédiée à TTL court |
| Linux via Wazuh | API Wazuh (active response), règles Wazuh | Blocage d'IP (firewall-drop, host-deny) ; désactivation de compte ; blocage d'un processus ; isolation de l'hôte par son pare-feu | Réversible pour un blocage temporaire ; impact fort pour une isolation | Humaine pour l'isolation ; auto possible pour un blocage d'IP à TTL court |
| Fortinet (optionnel) | FortiGate (API REST ou flux de blocage externe), FortiManager, FortiEDR | Alimenter un flux de blocage d'IP consommé par le FortiGate ; quarantaine d'un utilisateur ou d'un poste ; isolement via FortiEDR | Réversible via TTL ; les changements de politique sont à fort impact | Flux de blocage : auto possible avec TTL ; toute modification de politique : humain uniquement |

Points de doctrine :

- **Préférer l'identité au réseau.** Une action sur un compte ou une session porte sur nos actifs : elle est fiable et sans effet collatéral. Un blocage d'IP peut frapper une victime, un proxy, un NAT ou un service partagé.
- **Pour Fortinet, préférer un flux de blocage** alimenté par WinnieTrap plutôt que des modifications de politique à chaud.
- Les interfaces exactes et les permissions sont à confirmer dans l'ADR de chaque connecteur.

## 4. Garde-fous (obligatoires)

1. **Catalogue fermé, refus par défaut.** Aucune action hors catalogue, aucun appel arbitraire à une API.
2. **Anti-lockout.** Une action ne peut jamais cibler une liste d'exclusion immuable : comptes de secours, administrateurs et groupes privilégiés, IP d'administration, IP de WinnieTrap, du SIEM et des collecteurs, contrôleurs de domaine, passerelles, DNS, plages essentielles du cloud, boucle locale et plages internes. Le refus est testé.
3. **Confiance et corroboration.** Un leurre n'a aucune interaction légitime : toute interaction est suspecte. Mais l'origine peut être une victime, un proxy, un NAT ou un bot. Corroborer plusieurs signaux ; ne jamais condamner sur une seule IP. Règle tranchée en 2026-12-30 (voir section 10.1 et ADR-0003) : un événement d'attaque applicatif observé sur un échange établi par le leurre (handshake TCP abouti ou session obtenue) suffit à déclencher le blocage automatique de l'adresse unique en /32 ou /128 dans la liste dédiée ; tout signal usurpable (connexion seule, IP source rapportée par un tiers, canari de détection) exige la corroboration ou une approbation humaine.
4. **Rayon d'impact.** Chaque action déclare son impact ; au-delà d'un seuil, approbation humaine obligatoire.
5. **TTL et rollback.** Toute action automatique expire et se défait seule. Le rollback est testé. Une action déclarée non réversible par expiration (révocation de session ou d'identifiant, désactivation de compte) n'est jamais automatique et exige une approbation traçable ; sa réactivation éventuelle est une action distincte.
6. **Quotas, cadence, idempotence.** Limites par IP, par attaquant, par minute et par action, pour éviter la tempête d'actions et la manipulation (un attaquant qui usurpe des IP pour déclencher des blocages massifs).
7. **Fail-safe.** Politique en échec : aucune action. Connecteur en échec : tentatives bornées, alerte, trace.
8. **Audit intégral.** Chaque décision et chaque action sont journalisées : acteur, cible, motif, événement source, résultat, expiration, rollback, poussées au SIEM.
9. **Approbation traçable.** Canal défini (CLI, console, chat, SOAR) ; sans réponse dans le délai, refus.
10. **Moindre privilège.** Un compte de service par connecteur, permissions minimales, secrets dans un coffre, rotation, aucun secret dans les règles ni les playbooks.
11. **Posture par défaut fixée par ADR** (10.1 : automatique pour le réversible, approbation pour le reste), interrupteur d'arrêt global, bascule explicite vers l'action.
12. **Ligne rouge.** Uniquement des mesures défensives sur nos actifs et nos identités. Aucune contre-attaque, aucun accès aux systèmes de l'attaquant.

## 5. Fidélité d'empreinte : mériter l'exploitation

### 5.1 Pourquoi c'est un prérequis

Un attaquant, ou ses automates, décide de mordre sur ce qu'il voit, pas sur ce que WinnieTrap voudrait montrer. Avant l'exploit, il empreinte (fingerprint) : Shodan, Censys, httpx, whatweb, nuclei, empreinte de favicon, nmap -sV et -O, JA3/JA4/JA4S, bannière SSH ou SMB, pages d'erreur. Une seule incohérence — bannière « Apache 2.4.49 » sur un serveur dont la page 404 est signée nginx, certificat générique sur un ASN cloud pour une « imprimante », TTL et options TCP qui ne collent pas avec l'OS annoncé — et le leurre est écarté, ou signalé comme honeypot. L'empreinte est la porte d'entrée de la tromperie : sans elle, la règle la plus fidèle n'est jamais atteinte.

Deux exigences :

- **Passer pour la cible** — l'empreinte correspond au produit, à la version et au rôle émulés, à chaque couche et de bout en bout.
- **Ne pas sentir le honeypot** — aucun marqueur connu de leurre : certificat par défaut, bannière d'un framework honeypot, réponses trop régulières ou trop parfaites, absence d'erreurs crédibles.

### 5.2 Les couches de l'empreinte

| Couche | Éléments | Primitive d'émulation |
| --- | --- | --- |
| Réseau et transport | TTL, MSS, fenêtre, ordre et options TCP, particularités IP/ICMP, dialecte SMB | Pile de l'hôte ou pile simulée, déclarée par profil (arbitrage en ADR) |
| TLS | Versions, suites et leur ordre, extensions, courbes, ALPN, certificats (sujet, chaîne, dates, algorithme) ; JA3/JA4/JA4S | Profil TLS déclaratif, certificats générés par le leurre |
| Protocole applicatif | Bannière et en-tête Server, ordre et casse des en-têtes, en-têtes par défaut, codes et pages d'erreur, réponses aux sondes génériques (méthode inconnue, chemin inexistant, protocole inattendu), redirections, cookies, compression, méthodes acceptées, comportement HTTP/1.0, HTTP/2 SETTINGS, 100-continue | Tables d'en-têtes ordonnées, gabarits de réponses et d'erreurs, réglages de connexion |
| Ressources par défaut | Favicon (empreinte du fichier), robots.txt, pages d'index par défaut, chemins d'installation, fichiers statiques, versions exposées | Fichiers statiques synthétiques déclarés par la règle ou le profil |
| Contenu applicatif | Formulaire de connexion, thème, langue, messages d'erreur, pied de page de version, numéro de build | Gabarits de pages et de messages |
| Identité et hébergement | Noms d'hôtes, PTR, certificats, cohérence ASN/rôle (une imprimante n'est pas derrière un CDN) | Profil de déploiement du leurre |
| Temps | Latence, gigue, keep-alive, entropie des identifiants de session | Budgets de latence bornés (vérifiés par intervalles) et générateurs seedés |

### 5.3 Qui porte quoi : la règle et le leurre

- **La règle porte les marqueurs du produit** : bannière, en-têtes, pages d'erreur, ressources par défaut, chaînes de version du composant vulnérable. C'est ce que la CVE, l'avis et le correctif décrivent.
- **Le leurre porte un profil d'empreinte complet** : pile réseau, TLS, serveur, modules, voisins, noms d'hôtes. Les marqueurs du produit restent ceux de la version émulée ; varient les marqueurs d'environnement (nom d'hôte, certificat, thème, modules légitimes compatibles, latence) : une flotte uniforme se repère.
- **Cohérence de bout en bout** : toutes les couches racontent la même histoire. Un contrôle croisé compare bannière, en-têtes, page d'erreur, certificat, favicon et dialecte TLS.

### 5.4 Déclaratif, comme le reste

- Le profil d'empreinte est un artefact de données interprété par le moteur, au même titre qu'une règle : chaînes, gabarits, tables d'en-têtes, fichiers statiques synthétiques, profils TLS. Jamais de binaire, jamais de composant réel exposé.
- Aucune vraie version vulnérable n'est installée : l'empreinte est une apparence servie par les primitives du moteur, ce qui préserve l'invariant 3 (aucune vraie vulnérabilité).
- Le catalogue de primitives d'empreinte est fermé : une règle n'expose que ce que le moteur sait servir, tout le reste est refusé par le schéma.
- Aucune identité réelle usurpée : noms d'hôtes, domaines et certificats fictifs, jamais ceux d'une organisation existante.
- Certificats et fichiers par défaut sont générés de façon déterministe et seedée (invariant 7).
- Droits et marques : un fichier par défaut repris d'un produit réel (page d'erreur, favicon, image) n'entre pas dans le dépôt sans vérification de licence ; le gabarit est synthétisé. Quand l'empreinte dépend des octets exacts (favicon), soit l'écart est assumé et documenté, soit on atteint le hash cible par réglage d'un nonce sur un fichier synthétique, sans copier l'original (à arbitrer en ADR).

### 5.5 Tester l'empreinte

Mesurable, donc testé, avec la même taxonomie que le reste :

- **HappyPath** — sondes de reconnaissance (nmap -sV, whatweb, httpx -json, nuclei, openssl s_client, curl, empreinte de favicon) : chaque sonde reçoit la marque attendue du profil (bannière, en-têtes, page d'erreur, TLS, ressources par défaut).
- **Cohérence croisée** — bannière, en-têtes, page d'erreur, certificat et TLS concordent ; un profil incohérent est rejeté par le gate.
- **ErrorPath** — méthode inconnue, chemin inexistant, en-tête malformé, TLS incomplet : page d'erreur cohérente avec le produit émulé ; aucune fuite de la pile réelle (pas de trace de debug, pas d'en-tête du framework).
- **Boundaries** — tailles, nombre d'en-têtes, valeurs aux limites : l'empreinte reste stable et bornée.
- **Anti-détection** — aucun marqueur connu de honeypot ; les leurres d'une même règle ne sont pas des clones.
- **Outillage** — le gate automatique vérifie nos propres assertions sur les octets émis ; les sondes tierces (nmap, whatweb, httpx, nuclei) servent en campagnes de calibration en laboratoire, versions figées, jamais comme dépendance bloquante de la CI.
- **Mutation ≥ 95 %** sur le moteur d'empreinte (négociation TLS, tables d'en-têtes, gabarits de pages d'erreur).
- **Calibration** — captures de référence d'instances réelles en laboratoire isolé, jamais exposées ni committées ; seule la fixture inerte attendue entre dans le dépôt.

### 5.6 Limites assumées

- L'empreinte parfaite n'existe pas sans exécuter le vrai produit vulnérable, ce qui est exclu. On vise d'abord la surface automatisée (scanners, moteurs de recherche d'exposition), puis les premières minutes d'un humain ; la profondeur augmente avec les profils et le tarpit.
- Chaque règle note son niveau d'empreinte couvert (surface automatisée, interaction manuelle, exploit complet) et ses écarts connus.
- La télémétrie prime sur l'apparence (invariant 6) : un profil d'empreinte ne retarde jamais l'émission des événements.
- Un attaquant qui creuse au-delà de ce que la règle couvre finira par voir l'écart : c'est le prix de l'absence de vraie vulnérabilité, et c'est documenté.
- Le moteur ne doit pas être le maillon qui trahit : ordre des en-têtes, valeurs HTTP/2 SETTINGS ou ordre des suites TLS dépendent de la bibliothèque réseau ; l'ADR de stack doit imposer ce niveau de contrôle.

## 6. Engagement et canaris : collecter, retenir, détecter

### 6.1 Profilage profond

- **Réseau et TLS** : IP, port, empreintes JA3/JA4/JA4S, empreinte TCP/IP, empreinte HTTP/2, particularités des en-têtes.
- **Outillage** : signatures d'outils (scanners, frameworks d'exploitation, clients HTTP), User-Agent, défauts de protocole.
- **Payloads** : décodages récursifs, encodages, classes de techniques, CVE tentées, identifiants présentés, commandes.
- **Comportement** : rythme, séquences, réaction aux réponses émulées, réutilisation de sessions et de canaux, persistance des balises.
- **Canaris (honeytokens)** : identifiants, documents, clés ou URL fictifs mais uniques et traçables, placés dans les leurres. Leur usage ultérieur (connexion sur un autre leurre, requête vers l'infrastructure contrôlée) est un signal de première qualité.
- **Limites** : pas de fingerprint actif intrusif, pas d'exploitation du navigateur ou de la machine de l'attaquant, pas d'attribution.

### 6.2 Tarpit crédible

Chaque règle peut définir un profil d'engagement : latence de base, profondeur de la comédie, budget de temps infligé à l'attaquant, budget de ressources du défenseur.

- **Techniques** : ralentissement progressif borné, réponses partielles au compte-gouttes, faux traitements longs, faux shell qui progresse lentement, faux volumes bornés (dump, arborescence), échecs intermittents crédibles qui poussent à réessayer, formulaires en plusieurs étapes.
- **Crédibilité** : latence cohérente avec le produit émulé, pas de régularité mécanique, contexte persistant par session, jamais de blocage total (un leurre muet se trahit).
- **Asymétrie maîtrisée** : coût pour nous borné par les budgets, coût pour l'attaquant maximisé. Le tarpit ne dégrade jamais la télémétrie ni l'isolation.

### 6.3 Canaris de détection dans les systèmes réels

Un canari qui chante est un attaquant pris la main dans le pot de miel : aucune utilisation légitime n'est attendue, donc le signal est à très haute fidélité. WinnieTrap distingue deux usages complémentaires du canari :

| Usage | Où | But |
| --- | --- | --- |
| Canari d'engagement | Dans les leurres (faux shell, faux coffre, faux partage émulé) | Retenir l'attaquant, l'inciter à emporter une ressource traçable, observer sa réutilisation. |
| Canari de détection | Dans les systèmes réels (partages, documents, identifiants, secrets, dépôts, configurations) | Détecter une intrusion ou la manipulation d'un secret sans attendre qu'elle atteigne un leurre. |

- **Types** : identifiants factices (comptes, clés, secrets, chaînes de connexion), documents appât portant une URL ou un nom DNS unique, fichiers de partage, jetons dans les dépôts, entrées d'annuaire.
- **Signal** : tout usage (connexion tentée, requête DNS ou HTTP vers l'infrastructure de rappel, accès au fichier) génère un événement dédié : identifiant du canari, type, emplacement, source, horodatage, canal.
- **Corrélation** : le signal est croisé avec les journaux d'identité et d'hôtes (Entra ID, Wazuh, journaux d'accès) pour identifier le compte, l'hôte et la session source, puis alimente le SIEM et le moteur de réponse.
- **Faux positifs** : sauvegardes, indexeurs, inventaires, antivirus. Neutralisés par conception (emplacement, type) ou par liste d'exclusion documentée et testée ; jamais par suppression du signal.
- **Cycle de vie** : chaque canari a un identifiant unique, un propriétaire, un emplacement, une date de pose, une durée de vie et une procédure de rotation et de retrait. L'infrastructure de rappel est dédiée, contrôlée, et jamais hébergée sur les systèmes surveillés.
- **Risque nul pour l'exploitation** : aucun canari n'est requis au fonctionnement d'un service ; sa suppression ou sa rotation ne casse rien.
- **Limite** : un canari détecte un usage, pas une présence. Il ne remplace ni un EDR ni un NDR ; il les complète par un signal à faible bruit.

### 6.4 Ce que WinnieTrap ne fait pas

Pas de contre-attaque, pas d'accès aux systèmes de l'attaquant, pas de menace, pas de désinformation, pas d'escalade hors du leurre.

### 6.5 Hacking back : hors de question, et par quoi le remplacer

Le hacking back consiste à accéder, scanner, s'introduire ou lancer du code sur les systèmes de l'attaquant, ou à pivoter via sa session, y compris avec la seule intention de collecter du renseignement.

Pourquoi c'est exclu, sans exception :

- **C'est illégal.** La Belgique incrimine l'accès non autorisé aux systèmes informatiques (loi du 28 novembre 2000, art. 550bis du Code pénal) et la directive 2013/40/UE impose cette incrimination dans toute l'Union. L'intention de ne pas nuire n'est pas un titre d'accès ; il faudrait le consentement du propriétaire, qu'on n'a pas.
- **L'infrastructure visée appartient souvent à une victime.** Machines compromises, hébergement mutualisé, CDN, proxys : riposter revient à attaquer des tiers innocents.
- **Le renseignement obtenu est contaminé.** Une preuve recueillie irrégulièrement est fragilisée devant la justice et peut exposer WinnieTrap à des poursuites.
- **Le risque d'escalade et de représailles** est réel, et l'attribution reste incertaine.

Les alternatives légales, à privilégier dans cet ordre :

1. **Collecteurs d'interactions entrantes.** Émuler les services de rappel sur une infrastructure dédiée et contrôlée (DNS, HTTP, LDAP, RMI...) pour recevoir ce que l'attaquant envoie ou ce que son exploit déclenche côté serveur. On reçoit ; on ne se connecte jamais vers lui.
2. **Prolonger l'interaction sur nos actifs** : faux shell intégralement journalisé, tarpit crédible, canaris de détection, décodage récursif des payloads.
3. **Analyser les artefacts de façon inerte** : analyse statique d'abord (type, hashes, chaînes, YARA, signatures) ; détonation éventuelle dans un laboratoire isolé que nous contrôlons, jamais sur les systèmes de l'attaquant.
4. **OSINT purement passif** sur l'infrastructure : RDAP/WHOIS, passive DNS, Certificate Transparency, flux de réputation et de malware. Sans jamais scanner ni visiter les hôtes de l'attaquant.
5. **Signaler par les canaux légaux** : hébergeur et contact d'abus, CERT.be, autorités judiciaires, avec un dossier de preuves horodaté et intègre.

La ligne est simple : recevoir ce que l'attaquant nous envoie ou vient chercher chez nous est légitime ; aller vers lui ne l'est pas.

## 7. Collecte via collecteurs d'interactions entrantes

### 7.1 Principe

Un collecteur d'interactions entrantes est un service dédié, hébergé sur notre infrastructure, dont le seul rôle est de recevoir, journaliser et corréler ce que l'attaquant, ou ses outils, adresse vers nous :

- les rappels déclenchés par l'usage d'un canari (DNS, HTTP) ou d'un document appât ;
- les connexions vers des endpoints, hôtes ou URL fictifs plantés dans les données remises à l'attaquant (faux portail, faux partage, fausse API, faux coffre) ;
- les interactions protocolaires avec des services d'écoute exposés comme appâts (LDAP, RMI, SMB...) ;
- les reprises de contact et balises que nos leurres suscitent côté attaquant.

Le collecteur ne se connecte jamais vers l'attaquant, ne relaie rien et n'exécute rien : il reçoit. C'est le pendant légitime de l'interaction : l'attaquant vient à nous, sur un système que nous possédons, avec les mêmes garanties que pour un leurre.

Tension de fidélité assumée : quand une vraie vulnérabilité ferait appeler l'attaquant par la cible (JNDI, SSRF, callback OOB), la fidélité absolue exigerait une connexion sortante vers l'hôte choisi par l'attaquant, ce que l'invariant 4 interdit. On ne suit jamais une adresse fournie par l'attaquant. L'émulation se limite à l'effet dans le canal de la session et, quand les données remises le permettent, remplace les URL et hôtes par des leurres que nous contrôlons. Cet écart est documenté dans les notes de fidélité de la règle.

### 7.2 Ce que l'on capture

| Canal | Ce que l'on enregistre | Ce que cela révèle |
| --- | --- | --- |
| DNS | Nom demandé (labels décodés), type, résolveur ou client source, horodatage | Infrastructure de résolution, balises exfiltrées, forme des noms d'outils de type interactsh ou Burp Collaborator |
| HTTP/HTTPS | Ligne de requête, en-têtes dans l'ordre, corps, SNI, empreinte TLS (JA3/JA4), certificat client éventuel | Client HTTP, framework d'exploitation, IP source, navigateur ou outillage |
| LDAP/RMI | Bind, recherche, classes demandées, URL de codebase, octets bruts | Origine et nature d'une tentative JNDI, hôte C2 attendu |
| SMB/NetBIOS | Tentatives d'authentification, nom de machine et de domaine, empreintes NTLM | Identité de la machine attaquante, comptes utilisés |
| SMTP | Expéditeur, destinataires, en-têtes, corps | Points de contact, infrastructure de spam ou de phishing |
| TCP/UDP générique | Port, premiers octets, durée, volumétrie | Reconnaissance, sondes, outils |

Chaque requête produit une capture brute inerte (chiffrée, bornée en taille, hachée) et un événement normalisé. Le décodage (labels DNS, base64, encodages imbriqués) se fait hors ligne, sur la capture, jamais dans le chemin d'écoute.

### 7.3 Corrélation

- Chaque canari, document appât, endpoint fictif ou leurre porte un jeton unique : sous-domaine dédié, chemin ou port. Le collecteur résout ce jeton vers son propriétaire : canari, emplacement, règle, leurre, session ou playbook.
- Les interactions successives sur un même jeton (DNS puis HTTP puis LDAP, ou plusieurs canaux) sont regroupées en une chaîne d'interaction.
- Enrichissement : ASN, géolocalisation, OSINT passif, empreintes. Jamais de requête vers l'infrastructure de l'attaquant.
- Chaque événement est rattaché à la session et au profil d'attaquant, poussé au SIEM, et peut déclencher un playbook (par exemple : canari de détection déclenché, révocation de session).

### 7.4 Règles de sûreté

- **Aucune sortie** : les collecteurs n'initient aucune connexion vers Internet ; DNS limité à nos zones, sans récursion ; HTTP sans récupération d'URL ni suivi de redirection.
- **Aucune exécution, aucune désérialisation** : les octets LDAP, RMI ou SMB sont enregistrés et parsés sans charger de classe ni invoquer de désérialiseur ; aucun codebase distant.
- **Aucun relais** : pas de proxy, pas de transfert, pas de rebond.
- **Réponse inerte** : si une réponse est nécessaire pour tenir la conversation, elle est statique, minimale et maîtrisée ; par défaut, on se contente d'accuser réception au niveau du protocole.
- **Spoofing** : DNS et UDP étant usurpables, l'IP source est un indice, jamais une preuve ; corroboration par plusieurs canaux.
- **Bornes** : taille de requête, nombre de requêtes par jeton et par source, durée de session, cadence de traitement, quotas disque de capture. Une source qui dépasse reçoit un refus poli, tracé.
- **Isolation** : segment réseau dédié, sans accès aux leurres, au SIEM ni aux connecteurs d'action ; comptes techniques séparés.

### 7.5 Infrastructure et déploiement

- Domaine dédié aux canaris (zone DNS propre), distinct du domaine des leurres ; certificats propres ; IP dédiées.
- Un service par protocole, sans privilèges, en lecture seule ; supervision de la disponibilité.
- Flux : collecteur -> file locale persistante -> normalisation -> bus d'événements -> SIEM et corrélation ; la capture brute part vers le magasin chiffré.
- Aucune donnée au-delà du nécessaire ; même régime de conservation que le reste (à documenter).

### 7.6 Tests et assurance

- **HappyPath** : un canari déclenché (dig, curl, client LDAP de test) produit une capture complète, un événement normalisé avec jeton, source et métadonnées, et la corrélation attendue.
- **ErrorPath** : paquet malformé, requête surdimensionnée, jeton inconnu, zone hors périmètre, source au-delà des quotas : refus poli, événement d'erreur, aucun crash, aucun effet de bord.
- **Boundaries** : taille maximale, concurrence, fragmentation, timeouts, saturation disque (la capture brute peut être dégradée, pas l'événement).
- **Sûreté** : tests vérifiant l'absence de toute connexion sortante, l'absence de désérialisation, l'absence de relais et l'isolation réseau.
- **Intégration** : sockets et protocoles réels (dig, curl, ldapsearch, client SMB), jusqu'à l'événement reçu par le sink.
- **Mutation** ≥ 95 % sur les parseurs, la résolution de jetons et la corrélation.

## 8. Composants ajoutés

| Composant | Rôle |
| --- | --- |
| Moteur de réponse | Évalue les playbooks sur les événements, applique la politique, gère approbations, exécution, vérification et rollback. |
| Playbooks de réponse | Artefacts déclaratifs versionnés : déclencheurs, conditions, action, approbation, TTL, rollback. |
| Connecteurs (actionneurs) | Adaptateurs vers Microsoft Entra/Azure/Windows, Wazuh et Fortinet ; catalogue fermé d'actions. |
| Politique et garde-fous | Catalogue, anti-lockout, seuils d'impact, quotas, modes de posture. |
| Journal d'audit des actions | Trace infalsifiable des décisions et actions, corrélée aux événements sources. |
| Console d'approbation | Validation humaine traçable des actions suggérées. |
| Profil d'engagement | Paramètres de tarpit et canaris attachés aux règles et aux leurres. |
| Gestion des canaris | Inventaire, pose, rotation et retrait des canaris ; collecteur de rappels sur infrastructure dédiée ; corrélation avec les journaux d'identité et d'hôtes. |
| Collecteurs d'interactions entrantes | Services dédiés (DNS, HTTP, LDAP, RMI, SMB...) qui reçoivent et journalisent les interactions dirigées vers notre infrastructure ; sans sortie réseau, sans relais, sans désérialisation. |
| Profils d'empreinte | Artefact de données décrivant l'apparence d'un leurre couche par couche (pile réseau, TLS, protocole, bannières, pages d'erreur, ressources par défaut, timing) ; hérite des marqueurs du produit portés par la règle et les spécialise par leurre. |

## 9. Assurance qualité (extension du gate)

- Même taxonomie que pour les règles : HappyPath, ErrorPath, Boundaries, pour chaque playbook, chaque connecteur et chaque type de canari.
- Canaris : déclenchement détecté, rappel reçu et journalisé, canal de rappel n'acceptant que l'infrastructure contrôlée, faux positifs connus neutralisés, rotation et retrait vérifiés.
- Tests dédiés : anti-lockout, mode observation, idempotence, rollback, quotas, expiration des approbations.
- Connecteurs testés par contrat contre des simulateurs d'API ; jamais de tenant réel en CI ; essais en laboratoire en mode observation avant activation.
- Mutation ≥ 95 % sur la politique, les garde-fous, le tarpit, les collecteurs et les connecteurs.
- Collecteurs entrants : protocoles réels (dig, curl, ldapsearch), capture complète et corrélée, refus des entrées malformées ou surdimensionnées, aucune sortie réseau, aucun relais, aucune désérialisation, quotas respectés.
- Empreinte : sondes de reconnaissance (nmap -sV, whatweb, httpx -json, nuclei, openssl s_client, curl, empreinte de favicon) conformes au profil ; cohérence croisée des couches ; aucun marqueur de honeypot ; pas de clone entre leurres ; mutation ≥ 95 % sur le moteur d'empreinte.
- SCA : les SDK cloud sont des dépendances de runtime et soumis à l'exigence zéro vulnérabilité ; préférer des appels REST minimaux ou des SDK officiels justifiés.

## 10. Décisions (arbitrage en ADR)

### 10.1 Tranchées le 2026-12-30

| Sujet | Décision | Points de vigilance |
| --- | --- | --- |
| Modèle de menace | Scanners de masse opportunistes et opérateurs ciblés, même priorité. | Chaque exigence doit servir les deux profils ; la construction reste séquentielle (couche 7 commune d'abord). |
| Profondeur d'empreinte | Couche applicative, TLS et pile réseau. | La pile réseau relève du profil de déploiement, pas de la règle ; méthode tranchée : configuration de l'hôte par profil (voir ci-dessous). Contrainte forte sur l'ADR de stack. |
| Posture par défaut | Automatique large sous garde-fous : toute action réversible du catalogue, blocage d'IP à TTL court compris ; approbation humaine pour le reste. | ADR-0003 D21 a remplacé l'invariant 13 d'AGENTS.md (2026-12-30). Le mode observation reste le rodage obligatoire avant activation. La révocation de session ou d'identifiant n'est jamais automatique et n'est pas réversible par expiration (arbitrage A-09). |
| Pile réseau | Configuration de l'hôte par profil de déploiement : réseau par leurre, TTL, MSS, fenêtre, horodatage. Ni pile en espace utilisateur ni VM par profil OS. | Ne couvre ni l'ordre des options TCP, ni le comportement de l'IP ID, ni les quirks : les écarts sont mesurés (nmap -O, p0f) et documentés dans le profil ; le gate refuse un profil qui revendique un contrôle que l'hôte ne donne pas (modes de capacité exact, enum, range, derived, calibrated, observed, unsupported ; ADR-0004). |
| Blocage d'IP automatique | Un seul signal suffit : un événement d'attaque applicatif (exploit tenté sur un chemin émulé, identifiant canari présenté, requête malveillante identifiée) observé sur un échange établi (handshake TCP mené à terme ou session authentifiée obtenue par le leurre). TTL court, liste de blocage dédiée. IPv4 en /32 unique et IPv6 en /128 unique. | Les signaux usurpables (DNS, UDP, ICMP, collecteurs) et les simples connexions ne déclenchent jamais de blocage : les leurres UDP (DNS, NTP, SNMP) restent donc en suggestion. Un botnet ou un proxy établi depuis une machine compromise peut faire bloquer l'IP d'un tiers : TTL court, quotas, procédure de déblocage. En IPv6, la rotation dans un /64 contourne le blocage du /128 : écart assumé. Le blocage est appliqué par les équipements de l'institution à partir d'une alerte et d'une liste à TTL court (M1a, ADR-0009) ; ADR T-011 avant implémentation. |
| Hôte des leurres | Trois backends possibles : conteneur (livré en premier), processus natif sur l'hôte Linux, VM par leurre. Le profil de déploiement déclare ses besoins ; chaque backend annonce les capacités qu'il sait rendre et le gate refuse un profil incompatible. | Ne pas concevoir les trois en même temps : contrat de backend minimal (cycle de vie, réglages réseau déclarés, capacités), natif et VM après le conteneur. Même batterie de conformité (sondes nmap -O, p0f) sur chaque backend. Seul `podman_container` est implémenté à M0 (ADR-0004 D32). |
| Engagement | Contrat d'engagement dans le schéma dès M0 ; tarpit et canaris embarqués dans les leurres en M2 ; canaris de détection avec noyau du collecteur DNS/HTTP en M4 ; collecteurs étendus en M5 (arbitrage A-19 et A-20). | La profondeur est tenue par les budgets de la règle (temps, ressources), pas par le calendrier. L'engagement suit les jalons M2 à M5 sans être reporté hors périmètre. |
| Connecteurs d'action | Les quatre surfaces : Entra, Wazuh, Azure/Windows, Fortinet. Un contrat commun d'abord ; ordre d'implémentation : alerte et liste de blocage pour l'institution en M1a, Wazuh en M3a, puis Fortinet, Azure/Windows (Defender) et Entra en M3b (ADR-0009). | Un contrat commun (catalogue, idempotence, TTL, audit, mode observation) doit précéder les connecteurs, sinon quatre formats d'audit divergent et l'invariant 14 tombe. Un connecteur validé contre simulateur est livré désactivé ; activation réelle après campagne en laboratoire autorisé. La revue humaine obligatoire reste le goulot. Mono-tenant : une organisation par connecteur jusqu'à M5 ; le multi-tenant exige un ADR (arbitrage A-39). |
| Canaris de détection | Les quatre types : identifiants factices, documents appât, secrets dans dépôts, entrées d'annuaire. Identifiants factices et entrées d'annuaire en M4a, autres types en M4b avec le noyau du collecteur DNS/HTTP (ADR-0009). | Secrets dans dépôts : format inerte et non reconnu par les scanners de secrets des plateformes. Documents appât : données strictement fictives, sujet RGPD. Entrées d'annuaire : comptes sans privilège. |
| Stack | Rust pour le moteur, le moteur d'empreinte, les connecteurs et les collecteurs ; rustls seul pour TLS (1.2 et 1.3). | Pas d'OpenSSL : les règles qui exigent TLS 1.0/1.1 ou des suites obsolètes sont hors périmètre, écart documenté dans la règle. rustls et tokio-rustls n'entrent pas dans les dépendances M0 : toute capacité TLS exige d'abord l'ADR TLS (T-014). SDK cloud rares en Rust : clients REST typés à écrire et tester contre simulateurs. Outillage : cargo-mutants (garder la logique en fonctions pures, l'asynchrone tue moins bien), cargo-audit, cargo-deny, SBOM CycloneDX. |
| Découpage | Aucune borne de version : livraison continue, découpée en jalons validés. M0 squelette complet en observation (règle -> événement -> SIEM), non exposé et niveau `not_claimed` ; M0b skill `cve-to-rule` et deux règles ; M0c observation au périmètre sans blocage ; M1a alerte et blocage au niveau de l'institution ; M4a détection interne (leurres et comptes factices, alerte seule) ; M1b console ; M6 TLS des leurres ; M4b autres canaris et noyau du collecteur DNS/HTTP ; M7 isolation WebAssembly (conditionnel) ; M3a contrat commun, Wazuh et supervision ; M3b autres connecteurs ; M2 tarpit et canaris d'engagement ; M5 collecteurs étendus. | Chaque jalon a son critère de sortie écrit ; M0 précède toute largeur. Sans borne de version, le risque de briques isolées jamais exercées ensemble demeure : M0 est le garde-fou. Le critère de sortie de M0 couvre uniquement son périmètre non exposé (ADR-0005, arbitrage A-07 et A-21). L'ordre et les jalons ajoutés viennent de l'ADR-0009. |
| Approbation et supervision | Console web dédiée, séparée du moteur : file d'approbation, décision, expiration, journal, et vue de supervision des événements, actions et audit. | Composant séparé, jamais dans le processus d'un leurre, authentifié, hors de portée de toute action (anti-lockout), journalisé. Console indisponible : fail-closed pour toute décision d'approbation et l'indisponibilité est signalée ; la télémétrie et les actions automatiques indépendamment autorisées par la politique ne dépendent pas de la console (arbitrage A-12). Jeton d'approbation lié à l'action, à la cible et à l'empreinte de la preuve, expirant. La supervision est en lecture seule et ne remplace pas le SIEM, qui reste la source de vérité. La console est une cible à part entière : tests, SCA, revue. |

### 10.2 Ouvertes (à trancher en ADR ou tâche dédiée)

1. Alerte de blocage et liste à expiration pour l'institution : ADR à écrire avant l'implémentation de M1a (tâche T-011).
2. Rétention et effacement par magasin de données : tranchés par l'[ADR-0008](../adr/0008-conservation-et-effacement.md), accepté le 2027-01-01 ; son application reste requise avant toute exposition réelle (tâche T-013).
3. TLS : ADR à écrire avant toute capacité TLS (génération déterministe des certificats, profils rustls, écarts documentés par règle ; tâche T-014).
4. Politique de signalement : `SECURITY.md` à rédiger avant toute exposition réelle (tâche T-015).
5. Calibration externe de l'empreinte : campagne nmap, p0f et sondes applicatives sur référence isolée, qui lève l'exception datée de M0 (tâche T-012).
6. Skill `cve-to-rule` : rédaction au jalon M0b (ADR-0009, tâche T-018), avec résumé du schéma généré et test de dérive.
7. Backends natif et VM : ordre et calendrier après le conteneur, contrat de backend minimal dès M0.
8. Canaris de détection et collecteurs : systèmes de pose, infrastructure de rappel, protocoles étendus et segment d'hébergement restent à détailler en M4 et M5 ; le noyau DNS/HTTP est acté pour M4.
