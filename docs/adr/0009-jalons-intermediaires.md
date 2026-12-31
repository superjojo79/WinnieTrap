# 0009 — Jalons orientés vers l'utilité pour l'institution

- Date : 2026-12-31
- Statut : Accepté sous réserve de la fusion de la PR qui l'introduit ; cette fusion par l'utilisateur vaut revue humaine et acceptation
- Décideur : utilisateur (demandes du 2026-12-31 : ordre des étapes, blocage au niveau de l'institution, leurres exposés et internes, Fortinet et Defender à terme, isolation par conteneur dans Rust, plan ajusté pour que le projet soit utile)
- Rédacteur : Claude (Opus 5.6)
- Relecture : aucune revue croisée par un autre agent ; revue humaine dans la PR
- Amende : ADR-0005 D1, D4, D15, D22, D23, D24, D25 ; ADR-0003 D9 (sections d'amendement datées ajoutées en fin de fichier)
- Remplace : aucun
- Remplacé par : aucun

## Contexte

**But retenu.** WinnieTrap est utile s'il transforme une CVE en leurre à coût raisonnable et si ce leurre produit une alerte sur laquelle l'institution peut agir. L'utilisateur a précisé que le blocage d'IP ne vise pas à protéger le leurre : l'alerte doit permettre de bloquer l'adresse dans toute l'institution, avec un TTL court, car les adresses changent vite. Les leurres seront placés sur Internet et sur le réseau interne, pour détecter aussi la compromission d'un poste ou d'un utilisateur. Fortinet et Defender sont des cibles d'action à terme, pas immédiates.

L'ADR-0005 D1 fixe six jalons et exige un ADR pour toute fonctionnalité ajoutée ou déplacée. Au regard de ce but, son découpage présente ces faiblesses :

1. **Le skill `cve-to-rule` n'est rattaché à aucun jalon.** Il est prévu « en phase 3 », terme absent de l'ADR-0005, alors qu'il porte la promesse centrale du projet.
2. **Aucune observation réelle ne précède le blocage.** Le rodage de l'ADR-0003 D20 porte sur les décisions d'une action déjà construite, pas sur la qualité du signal.
3. **M1 ne bloque que localement.** Le connecteur `linux.netfilter.ip_block` agit sur un hôte Linux, pas sur l'institution.
4. **M1 suppose un ancrage au SIEM qu'aucun jalon ne livre.** M0 exclut le sink distant (D21) et le sink de test n'a pas d'authentification (D19).
5. **Aucun jalon TLS n'est prévu**, alors que beaucoup de cibles exposées, comme les VPN et les consoles d'administration, sont servies en HTTPS.
6. **Les canaris viennent après le tarpit.** Ils détectent une intrusion ; le tarpit ralentit un attaquant déjà détecté.
7. **M3 regroupe quatre surfaces en parallèle**, acceptables seulement en bloc (D2), alors que la revue humaine est le goulot.

Une règle d'une autre nature exige en outre une nouvelle version du registre d'événements : le registre 0.1 ne contient qu'un type d'attaque, `wt.http.path_traversal` (ADR-0001 D20, ADR-0005 D15).

## Décision

### Cadre

D1. Les jalons s'exécutent dans cet ordre : **M0, M0b, M0c, M1a, M4a, M1b, M6, M4b, M7, M3a, M3b, M2, M5**. Les numéros existants sont conservés, car ils sont cités dans les ADR acceptés, `deny.toml` et le code ; ils n'indiquent donc plus l'ordre. Dans les ADR antérieurs, « M1 » désigne M1a et M1b, « M3 » désigne M3a et M3b, « M4 » désigne M4a et M4b. L'ADR-0005 D2 et D3 s'appliquent à chaque jalon.

D2. Un ADR n'est rédigé que s'il sert le prochain jalon ou lève un prérequis d'exposition.

### Jalon M0b — chaîne CVE vers règle

D3. Prérequis : M0 accepté. Périmètre :

- `wt.event/0.2` tel que défini par l'ADR-0005 D15 et D22, avec les types d'événements requis par les nouvelles règles ;
- skill `skills/cve-to-rule/SKILL.md` : critère de sélection, gabarits, listes de contrôle, résumé du schéma généré avec test de dérive (ADR-0001 D30, D-019) ;
- règles `WT-R-0002` et `WT-R-0003`, sur deux produits autres qu'Apache httpd, produites avec ce skill, et leurs profils de leurre.

D4. Critère de sélection d'une CVE, appliqué par le skill et consigné : exploitation active attestée (catalogue KEV de la CISA ou source équivalente) ; produit plausible au périmètre de l'institution ; comportement observable reproductible de façon sûre. Chaque CVE reçoit une issue : **règle déclarative**, **candidate à M7** ou **refus motivé**. Pour M0b, l'exploit est en HTTP/1.1 en clair et en une seule requête, et au moins une des deux règles a son déclencheur ailleurs que dans le chemin. CVE-2017-9841 (PHPUnit) est candidate ; l'utilisateur valide les choix ([#10](https://github.com/superjojo79/WinnieTrap/issues/10)).

D5. Critère de sortie :

- `wt validate` vert pour les trois règles, et taxonomie de tests complète ;
- corpus de variantes publiques constitué par un autre que l'auteur de la règle, rejoué contre chaque règle ; taux de variantes reconnues publié ;
- aucune modification propre à un produit dans `wt-core` ou `wt-engine` : une primitive manquante est ajoutée au schéma de manière générique et versionnée, ou consignée comme limite ;
- délai entre CVE et règle acceptée, et temps humain de revue, mesurés pour chaque règle ;
- provenance exacte et au moins une note de refus produite ;
- revue humaine de chaque règle.

D6. **Point d'arrêt.** À la sortie de M0b, l'utilisateur décide au vu de ces mesures : poursuivre, ou brancher le générateur de règles sur un honeypot existant si trois règles sur trois produits ne sortent pas à un coût raisonnable. Les seuils, dont le coût acceptable, sont validés par l'utilisateur avant `WT-R-0002` ([#18](https://github.com/superjojo79/WinnieTrap/issues/18)).

### Jalon M0c — observation réelle au périmètre

D7. Le premier leurre est exposé sur Internet au périmètre de l'institution, car seul un leurre atteignable de l'extérieur voit les adresses à bloquer. Les leurres internes suivent en M4a. L'utilisateur veut les deux placements ; seul leur ordre est proposé par le rédacteur.

D8. Prérequis bloquants, vérifiés avant l'ouverture du premier port :

- M0b accepté, T-012 close pour chaque leurre exposé ;
- T-013 : ADR de conservation et d'effacement accepté et appliqué. L'adresse IP source et les requêtes capturées peuvent être des données personnelles (AGENTS.md §8) ;
- signalement privé de vulnérabilité opérationnel ;
- hôte dédié en zone isolée du réseau interne, autorisé par l'institution. Le poste de développement (D-003) ne convient pas ;
- **adresse source réelle visible par le leurre**, prouvée par un essai. L'ADR-0003 D6 retient l'adresse du socket et refuse les en-têtes : derrière un mandataire ou un NAT source, le leurre signalerait l'équipement de l'institution comme attaquant ;
- récepteur d'événements authentifié et hors de l'hôte du leurre (T-021).

D9. Périmètre : leurres en observation seule, sans moteur de réponse et sans route sortante depuis le leurre ; collecte en `wt.event/0.2` ; revue humaine des événements ; procédure d'arrêt immédiat.

D10. Mesures. Un **faux positif** est un événement de catégorie `attack` dont la revue montre qu'il ne correspond pas à une tentative d'exploitation. Un **faux négatif** est une tentative visant une CVE émulée mais classée `probe` ou non reconnue ; il est recherché dans un échantillon de `wt.http.unmatched`. Le rapport compte aussi les adresses `attack` appartenant à une infrastructure partagée ou à un tiers utile à l'institution : ce sont elles qu'un blocage global toucherait à tort. Il donne enfin la part des adresses absentes des listes de réputation déjà utilisées par l'institution : si elle est faible, la liste de M1a apporte peu ([#17](https://github.com/superjojo79/WinnieTrap/issues/17)).

D11. Critère de sortie :

- au moins 14 jours consécutifs et au moins 20 événements `attack` relus. À défaut de volume après 30 jours, le rapport conclut à un échantillon insuffisant et l'utilisateur décide de la suite. Ces valeurs sont des hypothèses ;
- aucun faux positif inexpliqué parmi les événements éligibles au blocage, chaque faux négatif trouvé corrigé ou documenté ;
- aucune perte ni rupture de chaîne inexpliquée, aucun flux sortant du leurre, purge conforme à T-013 démontrée ;
- rapport versionné, sans adresse IP ni payload actif.

### Jalon M1a — alerte et blocage au niveau de l'institution

D12. Prérequis : M0c accepté, ADR T-011 accepté, et prérequis de l'ADR-0005 D22 autres que le connecteur local. T-011 porte désormais sur l'alerte de blocage et ses consommateurs.

D13. Périmètre : pour un événement éligible (ADR-0003 D6), WinnieTrap émet une **alerte de blocage** contenant l'adresse canonique unique (/32 ou /128), le motif, la règle, l'empreinte de preuve, l'heure d'émission et l'heure d'expiration. La liste elle-même ne porte que l'adresse, un motif codé et l'expiration. L'alerte part vers le récepteur de T-021 et alimente une liste à expiration que les équipements de l'institution peuvent consommer. WinnieTrap n'administre aucun pare-feu.

D14. **La liste est une action, pas une simple donnée.** Un équipement qui la consomme automatiquement bloque sans autre contrôle. Sa publication est donc soumise au catalogue fermé, aux quotas, à l'anti-lockout, au contrôle d'infrastructure partagée (ADR-0003 D12), à l'audit, à l'arrêt global et au rodage de l'ADR-0003 D20, que M0c ne remplace pas. En cas de doute, seule l'alerte est émise, sans inscription dans la liste.

D15. **Le TTL doit tenir même si WinnieTrap tombe.** L'ADR-0003 D9 déclare non éligible un connecteur qui ne sait pas expirer seul. Or, selon Fortinet, un FortiGate conserve les entrées d'un flux externe lorsque le serveur devient injoignable : un blocage prévu pour 15 minutes peut alors durer jusqu'au rétablissement. T-011 classe donc chaque type de consommateur :

- **expiration native** (délai nftables, réponse active Wazuh avec délai) : éligible à l'automatique ;
- **liste tirée sans expiration native** : non éligible tant que T-011 n'apporte pas une parade testée à la panne du flux.

Le TTL effectif annoncé inclut l'intervalle de rafraîchissement du consommateur. Les bornes de l'ADR-0003 D10 (900 s par défaut, 3600 s au plus) sont conservées.

D16. Critère de sortie : ceux de l'ADR-0005 D22 qui ne concernent pas la console, appliqués à l'alerte et à la liste ; en laboratoire, chaîne complète événement, alerte, blocage par deux équipements distincts, expiration et retrait anticipé vérifiés ; coupure de WinnieTrap pendant un blocage, sans dépassement du TTL effectif ; adresse protégée jamais publiée ; déblocage par CLI d'administration. nftables sert de consommateur de référence en laboratoire. L'activation chez l'institution reste une décision explicite de l'utilisateur.

### Jalon M4a — détection interne

D17. M4a couvre la compromission d'un poste ou d'un utilisateur, **en alerte seule**. Un leurre ne voit que ce qui le touche : un poste compromis se révèle en contactant un leurre interne, un compte compromis seulement si l'attaquant utilise un appât.

- Prérequis : M1a accepté.
- Les leurres et canaris sont passifs : ils ne surveillent personne et ne réagissent que si on les sollicite. Seul un déclenchement laisse une trace (adresse, compte factice utilisé, requête), qui relève de T-013 : données minimales, durée courte, inscription au registre. T-013 vérifie aussi si une analyse d'impact est nécessaire, sans bloquer le jalon.
- Périmètre : leurres internes issus des règles existantes ; identifiants factices et entrées d'annuaire sans privilège. L'usage d'un compte factice est enregistré par l'annuaire, pas par le leurre : les journaux d'authentification du SIEM deviennent une source déclarée, en lecture seule, limitée aux comptes factices ; aucune activité d'un compte réel n'est lue.
- Une adresse interne n'est jamais publiée dans la liste de blocage. Le playbook propose une vérification humaine, sans conclure à la faute d'une personne.
- Les scanners de vulnérabilités, inventaires et sauvegardes autorisés sont recensés, testés et signalés comme tels, sans suppression du signal.
- Critère de sortie : exercice interne autorisé, avec un client maison rejouant des requêtes inertes et une tentative de connexion sur un compte factice, chaque action donnant une alerte corrélée ; au moins 30 jours d'observation (hypothèse) sans faux positif inexpliqué ; retrait des appâts sans effet sur un service.

### Jalon M1b — console d'approbation

D18. M1b livre la console de l'ADR-0006 et le parcours de suggestion de l'ADR-0005 D22, avec ses critères. M1a n'en dépend pas : les actions automatiques sont indépendantes de la console (ADR-0003 D17), et toute décision qui exige une approbation se limite à une alerte jusqu'à M1b.

### Jalon M6 — TLS des leurres

D19. M6 crée le jalon distinct prévu par l'ADR-0007 D33 (trajectoire B, leurres seulement). Périmètre : HTTPS pour un leurre existant, puis une règle pour un produit servi en HTTPS, choisie selon D4. Critère de sortie : toutes les conditions de l'ADR-0007 D33, dont la calibration externe avec contrôles TLS. Le TLS entrant des collecteurs reste exclu.

### Jalon M4b — autres canaris et noyau du collecteur

D20. M4b livre le reste de l'ADR-0005 D25 : documents appâts, secrets dans les dépôts, noyau du collecteur DNS/HTTP, et isolation temporaire d'un actif de laboratoire avec approbation. Il passe avant M3 et M2.

### Jalon M7 — isolation WebAssembly

D21. L'utilisateur prévoit un conteneur exécuté à l'intérieur de Rust pour les CVE difficiles à émuler ; il est lu ici comme WebAssembly. M7 lui est réservé et ne démarre qu'après un ADR accepté (T-024), alimenté par les CVE classées « candidate à M7 ». Il n'a pas de date : il attend qu'une CVE prioritaire l'exige.

D22. Cet ADR tranche au minimum :

- **la compatibilité avec l'invariant 1**, qui interdit d'exécuter du code issu d'une règle : un module serait un composant du dépôt, relu et épinglé par empreinte, jamais embarqué dans une règle ; à défaut, l'invariant est amendé explicitement ;
- **l'invariant 2** : le module traite des octets attaquants, il n'exécute jamais un binaire ou un script reçu ;
- les capacités (ni réseau, ni fichier, ni horloge système par défaut), les bornes de mémoire et de calcul, et le déterminisme ;
- qui écrit, relit et signe les modules, et comment la mutation et la SCA s'y appliquent ;
- la dépendance ajoutée et sa surface d'attaque.

WebAssembly apporte l'isolation, pas la fidélité : le module doit toujours reproduire le comportement observable du produit, et une CVE impossible à imiter de façon crédible reste refusée.

### Jalons M3a, M3b, M2 et M5

D23. **M3a** livre le contrat commun des connecteurs, Wazuh seul et la supervision en lecture seule. **M3b** livre Fortinet, Azure/Windows et Entra, un connecteur à la fois, chacun avec son ADR et sa PR ; l'ordre proposé est Fortinet, Defender (surface Azure/Windows), puis Entra. L'isolation d'un poste par Defender exige toujours une approbation humaine. Les critères et exclusions de l'ADR-0005 D24 restent applicables. Un équipement qui consomme seulement la liste de M1a n'a pas besoin de connecteur.

D24. **M2** (tarpit) est repoussé après M3b, avec un contenu inchangé. **M5** reste en dernier.

## Conséquences

- `docs/plan.md`, AGENTS.md, README, vision et index des ADR sont alignés dans la même PR ; les tâches T-017 à T-029 sont créées et T-011 est redéfinie.
- D-021 (connecteur nftables local en M1) est remplacée par D-055 ; D-023 (aucun jalon TLS promis) est levée pour les leurres par D-056.
- `wt.event/0.2` est avancé à M0b ; sink, gate et moteur évoluent dans ce jalon.
- T-013 couvre aussi la liste de blocage : diffuser des adresses IP dans l'institution est un traitement à part entière, avec ses destinataires et sa durée.

## Points contestés et objections

- **Le blocage global amplifie les erreurs.** Une adresse partagée (NAT d'opérateur, VPN, nuage) bloquée partout touche des tiers. Le TTL court, D10, D14 et les listes d'exclusion bornent ce risque sans l'annuler.
- **Le bénéfice du blocage reste à mesurer.** Un attaquant change d'adresse vite, et le leurre ne voit que ceux qui le touchent. M1a publie donc la part des adresses signalées revues sur d'autres équipements de l'institution pendant le TTL, si leurs journaux sont accessibles.
- **M0b est plus lourd** avec deux règles au lieu d'une. C'est le minimum pour juger la chaîne sur trois produits.
- **La détection d'un utilisateur compromis reste partielle.** Un compte réel volé et utilisé normalement ne touche aucun appât. WinnieTrap complète l'EDR et la surveillance des identités, il ne les remplace pas.
- **Le classement KEV reflète les priorités américaines** et ne couvre pas toute exploitation réelle ; une source équivalente est admise.
- **Le numéro 0008 est laissé libre.** L'issue [#9](https://github.com/superjojo79/WinnieTrap/issues/9) le réserve à l'ADR de conservation et d'effacement (T-013).

## Alternatives écartées

- **Renuméroter les jalons** : rejeté, les références existantes deviendraient fausses dans des ADR que le processus interdit de réécrire.
- **Garder le connecteur nftables local comme livrable de M1** : rejeté, il ne répond pas au besoin de l'institution ; il est conservé comme consommateur de laboratoire.
- **Piloter directement les pare-feu de l'institution dès M1a** : rejeté, cela donnerait à WinnieTrap des droits d'administration avant toute preuve de la qualité du signal.
- **Exposer d'abord un leurre interne** : rejeté pour M0c, il ne voit pas les adresses externes à bloquer; il suit en M4a.
- **Observer pendant le rodage de M1a** : rejeté, un signal défectueux ne serait découvert qu'après le développement de l'action.
- **Écrire les règles sans le skill** : rejeté, cela testerait le format mais pas la chaîne de production.

## Références

- [ADR-0001](0001-format-de-regle.md) D20, D30 ; [ADR-0003](0003-posture-et-garde-fous.md) D6, D9, D10, D12, D17, D20 ; [ADR-0005](0005-decoupage-et-m0.md) D1, D2, D15, D19, D21 à D26 ; [ADR-0006](0006-console.md) ; [ADR-0007](0007-tls.md) D33.
- [AGENTS.md](../../AGENTS.md) §1, §2, §4, §8, §9 ; [plan](../plan.md), D-053 à D-057.
- Fortinet, [comportement d'un flux externe quand la connexion échoue](https://community.fortinet.com/t5/FortiGate/Technical-Tip-Threat-feed-list-behavior-when-connection-failed/ta-p/219246) (consulté le 2026-12-31).
- Wazuh, [configuration de la réponse active](https://documentation.wazuh.com/current/user-manual/capabilities/active-response/configuration.html) (consulté le 2026-12-31) : réponse avec délai annulée automatiquement, portée possible sur tous les agents.
- CISA, [catalogue KEV](https://cisa.gov/known-exploited-vulnerabilities) (lien relevé par recherche le 2026-12-31, page non relue).
