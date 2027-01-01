# 0006 — Console web d'approbation et de supervision

- Date : 2026-12-30
- Statut : Accepté (orchestrateur, 2026-12-30, après revue croisée T-008 et arbitrage A-01 à A-54) ; confirmé par le propriétaire du dépôt le 2027-01-01 (#11)
- Décideur : orchestrateur (mandat du 2026-12-30)
- Rédacteur : agent rédacteur (Amazon Ergo 1.0)
- Relecture : revue croisée T-008 du 2026-12-30, corrections intégrées le 2026-12-30
- Remplace : aucun
- Remplacé par : aucun

## Contexte

La vision, sections 2, 4 et 10.1, impose une console d'approbation distincte du moteur pour les actions qui exigent une décision humaine. Elle doit porter la file d'approbation, la décision, l'expiration et le journal, puis une supervision en lecture seule des événements, actions et audits. Le SIEM demeure la source de vérité ; la console n'est ni un SIEM de substitution ni un chemin d'exécution direct vers les connecteurs.

Cette décision précise les points laissés ouverts par la vision 10.2 : authentification par comptes locaux, siège sur un réseau d'administration dédié, disponibilité en fail-closed et périmètre de la supervision. Elle s'appuie sur D-003 (développement Windows, leurres locaux conteneurisés), D-008 (noyau pur et adaptateurs minces), D-010 (événements NDJSON versionnés), D-011 (`crates/wt-console` à M1) et D-012 (arborescence). Elle ne modifie ni le catalogue d'actions ni la posture définis par l'ADR-0003.

La contrainte dominante est que la console affiche des données contrôlées par un attaquant : charge utile, en-têtes, identifiants présentés, noms d'hôtes, messages d'erreur et paramètres de cible. Une supervision utile est donc aussi une surface de XSS stocké, d'injection de journal, d'hameçonnage de l'approbateur et de déni de service. La séparation des processus ne suffit pas : le navigateur de l'opérateur devient une frontière de sécurité.

Aucun laboratoire Entra n'est disponible. Le choix de comptes locaux est un choix de M1 contraint et vérifiable, non une affirmation d'équivalence avec un SSO d'entreprise. L'état exact du SIEM cible, de son éventuelle conservation inviolable et de l'annuaire futur n'est pas établi.

## Décision

### Périmètre et responsabilités

D1. La console est un composant d'administration séparé. Elle présente des demandes déjà produites par le moteur de réponse, recueille une décision humaine et restitue une vue bornée de la télémétrie. Elle ne crée aucune action libre, ne modifie ni cible ni paramètre, n'appelle aucun connecteur et ne contacte jamais une adresse fournie par un attaquant.

D2. Le périmètre M1 comprend exclusivement : authentification et gestion des sessions ; file des demandes en attente ; détail d'une demande et de sa preuve corrélée ; approbation ou refus motivé ; expiration ; accusé de décision ; journal opérationnel des décisions, authentifications et opérations d'administration. Aucune approbation groupée n'est offerte. La file est bornée et dédupliquée par clé de suggestion selon D43, sans réduire la télémétrie.

D3. La supervision M3 ajoute trois vues en lecture seule : événements, actions et audit. Les filtres sont une liste fermée (période bornée, identifiant de corrélation, leurre, sévérité, type, état), la pagination est obligatoire et toute requête est limitée en coût. Aucun langage de requête arbitraire, aucune écriture, aucune réexécution d'action et aucun rejeu de payload ne sont exposés.

D4. Le SIEM reste la source de vérité historique et de corrélation. La console ne détient qu'une projection opérationnelle reconstructible et un journal local de preuve. Toute divergence entre projection, journal local et SIEM est signalée ; elle n'est jamais résolue par écrasement silencieux du SIEM.

D5. Les captures brutes et les payloads restent dans leur magasin inerte ou dans le SIEM. M3 affiche par défaut des métadonnées normalisées et, si nécessaire, un extrait textuel borné marqué « donnée non fiable ». Aucun aperçu actif, pièce jointe rendue, image distante, document HTML, SVG ou contenu Markdown n'est fourni.

### Hébergement et frontières

D6. Le composant vit dans `crates/wt-console`, ajouté au workspace à M1 conformément à D-011. Il produit le binaire `wt-console` et une bibliothèque testable. Les transitions de décision, la validation des jetons et les règles pures de sécurité résident dans `wt-core` ou dans des modules purs de `wt-console`, conformément à D-008 ; les gestionnaires HTTP restent des adaptateurs minces.

D7. `wt-console` s'exécute dans son propre processus et sous un compte de service dédié, sans privilège d'administration des leurres ni des connecteurs. Il n'est jamais lié au processus d'un leurre, à son espace réseau ou à son cycle de vie. Une compromission ou un arrêt de la console ne donne aucun accès direct aux API des connecteurs.

D8. Les échanges console-moteur passent par une API locale d'administration versionnée, à catalogue fermé d'opérations, limitée en taille, cadence et durée. Chaque pair possède une identité de service dédiée et le canal est mutuellement authentifié par une clé pré-partagée distincte, référencée dans un coffre et jamais stockée dans le dépôt. La rotation utilise le chevauchement `service_key_rotation_overlap_s` de D45 ; rotation et révocation sont testées sans interruption non maîtrisée. Les journaux ne contiennent que l'identifiant de clé et l'identifiant de rotation. Ce mécanisme est un prérequis M1 : référence de coffre non résolue, identité dupliquée, clé révoquée ou rotation non éprouvée interdit l'activation. La console n'accède pas directement à la base interne du moteur. Le moteur revérifie l'autorisation, l'état de la demande, le catalogue, les garde-fous et l'idempotence ; la console n'est jamais une autorité d'exécution.

D9. Les flux sortants de la console sont limités aux destinations d'administration explicitement configurées : API du moteur et, à M3, interface de lecture prédéfinie du SIEM si elle est retenue. Aucun flux n'est ouvert vers un leurre, un collecteur, une cible d'action ou une URL issue d'un événement.

D10. La console n'a aucune portée publique : ni adresse publique, ni redirection de port, ni publication par un reverse proxy Internet, ni écoute sur le segment des leurres. Elle écoute uniquement sur une interface du réseau d'administration dédié ; les pare-feux n'autorisent que les postes d'administration et les pairs techniques nécessaires. Le développement local peut utiliser la boucle locale, sans constituer un mode de déploiement exposé.

D11. TLS est obligatoire hors boucle locale de test. Les certificats et clés sont des secrets de déploiement, jamais des artefacts du dépôt. Les en-têtes de proxy ou d'adresse source ne sont crus que s'ils proviennent d'un pair explicitement configuré ; par défaut, ils sont ignorés.

### Modèle de menaces et rendu sûr

D12. Le modèle de menaces couvre au minimum : attaquant non authentifié atteignant le réseau d'administration ; XSS stocké par un champ de leurre ; injection dans les journaux et les exports ; CSRF et clickjacking ; vol ou fixation de session ; rejeu et substitution d'une approbation ; course entre deux décisions ; confusion entre cible affichée et cible exécutée ; compte à privilèges abusif ; dépendance compromise ; saturation de la file, des sessions ou des journaux. La compromission d'un poste d'administration reste un risque résiduel, non un scénario prétendument éliminé par TLS.

D13. Le rendu M1 est intégralement produit côté serveur par un moteur de gabarits à échappement automatique dans les contextes HTML. Aucun framework JavaScript, bundle npm, hydratation ou appel d'API depuis le navigateur n'est introduit. Les formulaires HTML et les redirections après décision suffisent. Le choix de la crate de gabarits reste subordonné à l'ADR-0002, à la MSRV, au SCA et à une preuve de non-régression de l'échappement ; la propriété exigée prime sur le nom de la bibliothèque.

D14. Toute donnée issue d'un événement, d'une capture, d'une cible ou d'un compte est représentée par un type `UntrustedText` borné, sans conversion vers un type « sûr ». Les gabarits échappent par défaut et n'utilisent aucune directive de désactivation (`raw`, `safe` ou équivalent). Les caractères de contrôle, NUL, séquences bidi et textes tronqués sont rendus de façon visible et sûre ; la valeur originale demeure intacte dans la preuve, sans être réinterprétée par la vue.

D15. Aucune donnée de leurre n'est rendue comme HTML. Les URL restent du texte et ne deviennent jamais `href`, `src`, redirection ou ressource chargée. Les attributs dynamiques sont limités aux contextes explicitement échappés ; aucune donnée dynamique n'entre dans un script, un style, un nom de balise ou un gestionnaire d'événement.

D16. Chaque réponse HTML porte une CSP restrictive, au minimum : `default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'none'; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`. Les feuilles de style sont locales et statiques. Aucun script, outil d'analytics, chargement de police ou ressource externe n'est autorisé ; les rares images locales éventuelles restent des ressources statiques non contrôlées par un attaquant.

D17. Les réponses sensibles portent aussi `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Frame-Options: DENY` en défense complémentaire, et un type de contenu avec jeu de caractères explicite. Les messages d'erreur ne divulguent ni trace, ni version de framework, ni existence d'un compte.

D18. La taille des requêtes, en-têtes, formulaires, commentaires, résultats et fragments affichés est bornée avant allocation autant que possible. Les entrées UTF-8 invalides, les contrôles et les valeurs hors limites produisent une erreur neutre et un événement de sécurité, sans effet sur la décision.

D19. Chaque champ affiché est couvert par des tests d'injection utilisant des fixtures inertes : balises HTML et SVG, fermetures de contexte, guillemets, entités, double encodage, Unicode bidi et surlongueur, séquences destinées aux journaux. Les tests vérifient le DOM et les octets émis, pas seulement la présence d'un échappement. Une campagne navigateur avec JavaScript activé vérifie l'absence d'exécution et de requête externe ; tout contournement de gabarit ou directive `raw` fait échouer le gate.

### Authentification, sessions et autorisation

D20. M1 utilise des comptes locaux, sans compte par défaut ni inscription publique. Les mots de passe sont hachés avec Argon2id, un sel aléatoire unique d'exactement 16 octets et un condensat de 32 octets. Les paramètres de mémoire, temps et parallélisme suivent les défauts et bornes de D45. Ils sont mesurés sur la cible de référence avant activation ; le rapport de mesure et la résistance aux essais en ligne restent « à vérifier » avant M1. Les valeurs candidates de D45 ne constituent pas une preuve de calibrage. Aucun mot de passe, secret de session, clé ou condensat n'est journalisé ou commité.

D21. La politique de mot de passe privilégie les phrases longues : minimum 14 caractères, maximum 1 024 octets, aucune troncature silencieuse. Le premier administrateur est créé par une procédure locale hors HTTP, auditée ; la réinitialisation et le déverrouillage exigent un administrateur ou une procédure locale équivalente. Les sessions et jetons sont révoqués après changement de mot de passe ou de rôles.

D22. Le cookie de session est `__Host-wt_session`, avec `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, sans attribut `Domain`. L'identifiant contient au moins 128 bits aléatoires cryptographiquement sûrs et n'est stocké côté serveur que sous forme hachée. Les durées d'inactivité et absolue sont `session_idle_timeout_s` et `session_absolute_timeout_s` de D45 ; toute valeur hors bornes refuse le démarrage. L'identifiant est renouvelé après connexion et élévation de privilège. Il n'existe ni session permanente ni option « se souvenir de moi » à M1.

D23. Toute opération changeant d'état, connexion et déconnexion comprises, exige un jeton anti-CSRF distinct du jeton d'approbation, lié à la session et au formulaire, vérifié côté serveur. `SameSite` ne remplace pas ce contrôle. Les décisions utilisent `POST`, puis une redirection vers un accusé non rejouable ; un jeton CSRF absent, invalide ou rejoué est refusé sans détail exploitable.

D24. La connexion applique `login_rate_max_attempts` par fenêtre `login_rate_window_s`, par compte et par adresse source, puis un verrouillage temporaire après `login_lockout_threshold` échecs pendant `login_lockout_duration_s`. Ces quatre paramètres suivent D45 ; toute valeur hors bornes refuse le démarrage. Les réponses sont génériques et un hachage factice de coût équivalent limite l'énumération par le temps. Le verrouillage, la cadence et leurs limites sont testés à ±1, y compris le déni de service contre un approbateur ; la procédure de déverrouillage est documentée et auditée.

D25. L'autorisation est refusée par défaut et revérifiée côté serveur sur chaque route et chaque objet. Masquer un bouton n'est pas un contrôle. Les rôles M1 sont `requester`, `approver` et `admin` ; `auditor` s'ajoute pour la lecture M3. `admin` gère comptes et configuration sans obtenir implicitement le droit d'approuver, et aucun rôle ne permet de modifier ou supprimer l'audit.

D26. Pour une demande automatique, le demandeur est l'identité de service du moteur de réponse. Un éventuel demandeur humain peut consulter ou retirer sa propre demande en attente, sans la modifier. L'approbateur doit être une identité humaine différente du demandeur : l'auto-approbation est refusée par le moteur, même si les rôles du compte changent entre-temps.

D27. OIDC avec Entra ID reste une option ultérieure, sans engagement de jalon. Son ajout exige un ADR, un laboratoire réel ou simulé fidèle, et la validation de l'émetteur, de l'audience, des signatures, de la révocation, des groupes et de la récupération de compte. M1 ne publie aucune route OIDC factice et ne présente pas les comptes locaux comme du SSO.

### Demande, jeton et décision d'approbation

D28. Une demande contient au minimum : identifiant stable, version du schéma, demandeur, action du catalogue et sa version, cible canonique selon D44, paramètres autorisés, événement source, identifiants de corrélation, empreinte de preuve, motif du playbook, posture, création et expiration. À partir de M1, les événements sources utilisent `wt.event/0.2` avec `session_id`, `transport_evidence` et `defense_classification` ; les exemples M0 en `wt.event/0.1` ne suffisent pas à établir l'éligibilité M1. La console affiche ces éléments sans permettre leur édition.

D29. L'empreinte de preuve est `SHA-256` sur les éléments probants désignés par le moteur et sérialisés par la canonicalisation nommée `wt-json-c14n/1` de D38. Elle ne rend pas la preuve secrète et ne remplace pas sa conservation. Toute variation de cible canonique, d'action, de paramètres ou de preuve invalide la demande.

D30. Le moteur génère un jeton d'approbation opaque, aléatoire d'au moins 256 bits, à usage unique, lié côté serveur au tuple `(demande, action, cible canonique, empreinte de preuve, expiration)`. Sa durée de vie est `approval_ttl_s` de D45. Seul son condensat est conservé. Il transite uniquement sur le canal de D8, indépendamment de la clé de service, n'apparaît ni dans une URL, ni dans un cookie, ni dans le HTML, et n'est jamais journalisé ; les journaux ne retiennent que les identifiants non secrets de demande et de clé. Il ne remplace ni la session de l'approbateur ni le CSRF.

D31. Une décision n'est acceptée qu'avec session valide, rôle `approver`, CSRF valide, demande encore en attente, jeton valide et concordance complète du tuple. La transition est atomique et idempotente : deux approbateurs ou deux requêtes concurrentes ne produisent qu'une décision. Un rejeu retourne l'état déjà enregistré sans nouvel effet.

D32. L'approbation et le refus exigent un motif borné, enregistré avec l'identité de l'acteur. L'expiration vaut refus par l'acteur système, jamais consentement. Au moment d'exécuter, le moteur revérifie catalogue, politique, anti-lockout, quotas, état courant, preuve et expiration : une approbation n'est pas un blanc-seing et ne fige pas une cible devenue protégée.

### Indisponibilité et anti-lockout

D33. Seule l'indisponibilité d'un composant requis par le mode effectif bloque ce mode. Console indisponible, injoignable, en erreur d'audit ou incapable de présenter une preuve cohérente : toute action soumise à approbation reste en suggestion, puis expire en refus. Aucun basculement automatique, canal de secours implicite ou validation par expiration positive n'est permis. Les actions automatiques restent indépendantes de la console tant que l'audit moteur, le connecteur et les garde-fous sont sains ; une panne de l'audit moteur bloque les nouvelles actions automatiques normales. La télémétrie ne dépend d'aucun de ces modes.

D34. Les rollbacks exigés par l'expiration, l'anti-lockout ou l'arrêt d'urgence ne passent jamais en file d'approbation. Ils disposent dans le moteur d'un journal d'urgence local distinct des files nominales, avec la réserve `emergency_audit_reserved_kib` de D45, et restent prioritaires sur l'indisponibilité du SIEM ou de la console. L'arrêt d'urgence n'est jamais bloqué par l'audit console. Si le journal nominal ou d'urgence ne peut pas enregistrer l'opération, le rollback de sécurité reste tenté, une alerte hors bande est émise et l'état dégradé devient visible ; les traces sont réconciliées après rétablissement. Une approbation déjà validée et auditée n'est pas annulée rétroactivement par une panne de la console, mais elle reste inutilisable après expiration, révocation, divergence de preuve ou changement de politique. L'interrupteur d'arrêt global du moteur demeure indépendant de la console.

D35. Toute cible est convertie par la fonction unique de canonicalisation de D44 avant calcul de la clé de suggestion, contrôle anti-lockout, empreinte de preuve, décision ou appel du connecteur. Aucune comparaison textuelle ni résolution implicite n'est admise. Les adresses IP de la console, de ses interfaces d'administration et de l'API du moteur sont des cibles protégées au même titre que les IP d'administration, du SIEM, des collecteurs et les autres cibles d'AGENTS.md. Aucune action de blocage, isolation, restriction ou désactivation ne peut les viser, y compris par alias ou forme d'adresse équivalente.

D36. Le profil de déploiement fournit des listes anti-lockout explicites, validées et versionnées avant activation. Les cibles protégées effectives sont l'union non réductible des listes statiques et déclarées : l'appartenance à une seule liste suffit et ni quota ni approbation ne peut la retirer. Seule une révision de la liste propriétaire peut retirer sa propre contribution, jamais celle d'une autre liste. L'anti-lockout est évalué avant les quotas et l'approbation, puis revérifié à l'exécution. Le démarrage en mode action est refusé si une adresse de la console ou du moteur est absente, ambiguë ou non canonicalisable selon D44. Les adresses éphémères non déclarées sont incompatibles avec ce mode. Toute mise à jour ne remplace que la liste dont elle est propriétaire, après revue, de façon atomique, auditée et testée.

### Audit et supervision

D37. Chaque décision et tentative de décision produit un enregistrement canonique comprenant au minimum : séquence, horodatage UTC avec état de synchronisation de l'horloge, acteur et rôles, demandeur, action et version, cible, empreinte de preuve, motif, résultat, expiration, identifiants de corrélation, version de politique et résultat de l'exécution ultérieure. Aucun jeton, cookie, mot de passe ou payload actif n'y figure.

D38. Les enregistrements et les éléments de preuve sont sérialisés par `wt-json-c14n/1` : JSON UTF-8, clés triées par point de code, aucun blanc insignifiant, entiers uniquement, aucune coercition de flottant, vecteurs de test versionnés. Le résultat est haché avec `SHA-256`, chaîné au précédent avec une séquence strictement croissante et authentifié par HMAC-SHA-256 avec une clé d'audit dédiée, référencée en coffre et indisponible à l'hôte du leurre. Seul `audit_key_id` est journalisé. Toute valeur non représentable ou divergence de canonicalisation produit une erreur d'audit, jamais une approximation. Le stockage est en ajout seul pour le compte de la console, sans API de modification ou suppression. Le dernier chaînon est ancré dans le SIEM au moins toutes les `audit_anchor_interval_s` de D45 ; le SIEM reçoit aussi les événements d'authentification, de rôles, de verrouillage et d'administration.

D39. La garantie visée est « falsification détectable et coûteuse », et non impossibilité de falsification. Elle repose sur la canonicalisation nommée, le chaînage, l'authentification par une clé indisponible à l'hôte du leurre, le stockage en ajout seul, l'ancrage externe et le traitement bloquant des ruptures. Elle reste limitée face à un administrateur contrôlant l'hôte, le coffre et l'ancrage. La capacité du SIEM à fournir conservation inviolable, horodatage et ancrage est « à vérifier ». Sans ancrage externe configuré, le niveau de garantie est explicitement dégradé et affiché comme tel.

D40. Pour les opérations normales, une approbation exige la persistance préalable de sa décision dans le journal du moteur et dans le journal de preuve. Une file SIEM indisponible peut être reprise depuis une file locale dont la capacité effective est le minimum de `audit_spool_capacity_kib` et `audit_spool_max_records` de D45, la première limite atteinte faisant foi. Une file pleine, une rupture de chaîne, une clé d'audit indisponible, une erreur de canonicalisation ou d'authentification, ou une écriture impossible suspend les nouvelles approbations ; une défaillance de l'audit moteur bloque aussi les nouvelles actions automatiques normales selon D33. Les refus et expirations restent journalisés par le moteur, avec alerte d'urgence si cette trace échoue. Les rollbacks de sécurité de D34 ne sont jamais suspendus par ces conditions et sont réconciliés après rétablissement. Aucune perte silencieuse n'est acceptée.

D41. La supervision M3 signale les données périmées, les trous de séquence et les écarts avec le SIEM. Elle ne déduit jamais un état « sain » d'une absence de données. Les vues de supervision et leurs filtres sont audités sans enregistrer de contenu sensible inutile.

D42. Toute la logique exécutable de la console est soumise au seuil de mutation d'au moins 95 %, sans exclusion ad hoc : sessions, CSRF, autorisation, verrouillage, jetons, transitions, expiration, déduplication et agrégation des suggestions, canonicalisation d'adresse, authentification de service, anti-lockout, rollbacks d'urgence, validation de configuration, chaînage d'audit et préparation des vues. Les dépendances de runtime sont soumises au SCA bloquant, au lockfile haché et au SBOM ; l'absence de JavaScript supprime aussi la chaîne npm de M1.

### Paramètres transverses, suggestions et adresses

D43. Une suggestion ouverte est unique par clé canonique `(playbook_id, action_id, cible canonique)`. Les occurrences suivantes incrémentent `occurrence_count` jusqu'à `suggestion_occurrence_cap`, positionnent un indicateur de saturation au-delà et alimentent un agrégat borné de références sans modifier la preuve initiale ni le tuple du jeton. La fermeture ou l'expiration de la suggestion autorise une nouvelle occurrence à créer une nouvelle demande. Les quotas de suggestions sont distincts de ceux des actions et portent sur la file globale, la cible, l'action et la source selon D45. À saturation d'un quota ou de la file, aucune demande supplémentaire n'est créée et aucune suggestion existante n'est expulsée : un événement de sécurité agrégé est émis et l'état dégradé devient visible. Les événements de télémétrie correspondants restent tous conservés. Les capacités et quotas de suggestion sont des hypothèses de dimensionnement « à vérifier » par essais de charge M1.

D44. La canonicalisation d'adresse est unique, pure et préalable à tout contrôle. Elle utilise un parseur strict, sans résolution DNS, sans interprétation par la libc et sans acceptation d'un préfixe à la place d'une adresse hôte. La table suivante est normative ; toute entrée non reconnue est refusée.

| Entrée | Forme canonique et décision |
| --- | --- |
| IPv4 unicast hors classes ci-dessous | Quatre octets canoniques ; contrôle de l'union protégée de D36, puis poursuite éventuelle. |
| IPv6 unicast hors classes ci-dessous | Seize octets canoniques ; contrôle de l'union protégée de D36, puis poursuite éventuelle. |
| IPv4-mapped `::ffff:0:0/96` | Conversion en adresse IPv4, puis nouvelle application complète de cette table et de l'union protégée ; jamais une cible IPv6 distincte. |
| Non spécifiée ou réseau courant : `0.0.0.0/8`, `::` | Classe spéciale reconnue ; refus, aucune suggestion ni action. |
| Boucle locale : `127.0.0.0/8`, `::1` | Adresse canonique toujours protégée, même absente des listes configurées ; refus anti-lockout. |
| Link-local : `169.254.0.0/16`, `fe80::/10` | Adresse canonique toujours protégée ; refus anti-lockout. |
| Multicast : `224.0.0.0/4`, `ff00::/8` | Non-unicast ; refus, aucune suggestion ni action. |
| Autre non-unicast, diffusion ou adresse réservée, dont `255.255.255.255` et `240.0.0.0/4` | Refus fail-closed avec événement d'erreur ; aucune comparaison avec une cible protégée n'est nécessaire. |
| Forme ambiguë : zéros non canoniques, notation IPv4 entière ou hexadécimale, identifiant de zone, nom d'hôte, adresses multiples, préfixe, mécanisme de traduction non déclaré | Refus fail-closed avec événement de sécurité ; aucune normalisation permissive ni résolution implicite. |

D45. La configuration normative publie les défauts et bornes inclusives suivants. Toute valeur absente prend le défaut ; toute valeur hors bornes, non entière ou incohérente refuse le démarrage avant ouverture de l'écouteur. Les quotas de suggestions ouvertes par cible, action ou source ne peuvent excéder `suggestion_queue_capacity` et `session_idle_timeout_s` ne peut excéder `session_absolute_timeout_s`.

| Paramètre | Défaut | Minimum | Maximum |
| --- | ---: | ---: | ---: |
| `session_idle_timeout_s` | 900 | 300 | 1 800 |
| `session_absolute_timeout_s` | 28 800 | 3 600 | 43 200 |
| `login_rate_max_attempts` | 10 | 3 | 30 |
| `login_rate_window_s` | 60 | 10 | 300 |
| `login_lockout_threshold` | 5 | 3 | 10 |
| `login_lockout_duration_s` | 900 | 300 | 3 600 |
| `approval_ttl_s` | 900 | 60 | 3 600 |
| `service_key_rotation_overlap_s` | 300 | 30 | 900 |
| `audit_anchor_interval_s` | 60 | 10 | 900 |
| `audit_spool_capacity_kib` | 65 536 | 1 024 | 262 144 |
| `audit_spool_max_records` | 100 000 | 100 | 1 000 000 |
| `emergency_audit_reserved_kib` | 4 096 | 256 | 65 536 |
| `argon2_memory_kib` | 65 536 | 19 456 | 262 144 |
| `argon2_time_cost` | 3 | 2 | 6 |
| `argon2_parallelism` | 1 | 1 | 4 |
| `suggestion_queue_capacity` | 256 | 16 | 4 096 |
| `suggestion_quota_per_target` | 16 | 1 | 256 |
| `suggestion_quota_per_action` | 64 | 1 | 1 024 |
| `suggestion_quota_per_source` | 32 | 1 | 512 |
| `suggestion_occurrence_cap` | 10 000 | 100 | 1 000 000 |

Les capacités de suggestion, de file d'audit et de réserve d'urgence sont des hypothèses de dimensionnement « à vérifier » par essais de charge et de saturation M1.

Les valeurs Argon2id ci-dessus sont des hypothèses candidates, non des mesures. Avant activation M1, un rapport versionné « à vérifier » consigne la cible, la version de l'implémentation, le triplet mémoire/temps/parallélisme et les latences p50/p95. La cible de calibration est 250 ms, avec une plage acceptable de 100 à 750 ms ; si aucun triplet autorisé ne la respecte, l'activation est refusée et l'ADR révisé. Chaque paramètre est testé à min − 1, min, min + 1, max − 1, max et max + 1 ; les expirations et quotas sont aussi testés à leur seuil exact ±1 unité.

## Conséquences

- Ajouter `crates/wt-console` à M1 sans l'introduire dans le squelette M0. Le binaire ne doit pas être requis par les leurres ni par le chemin d'émission des événements.
- Définir dans `schema/` les contrats versionnés de demande, décision, jeton non secret, accusé, audit, configuration de D45 et événements `wt.event/0.2`. Versionner les vecteurs de `wt-json-c14n/1` et de canonicalisation d'adresse. Recenser les champs affichés pour rendre la couverture d'injection vérifiable.
- Ajouter les tests HappyPath : connexion, consultation, déduplication d'occurrences, approbation, refus, expiration, concurrence, rotation de clé de service, audit chaîné et authentifié, envoi au SIEM et rollback d'urgence sans approbation. Ajouter les ErrorPath : CSRF, session, verrouillage, clé révoquée, jeton rejoué, preuve modifiée, adresse ambiguë, cible devenue protégée, console arrêtée, pannes distinctes des audits console et moteur, SIEM indisponible, disque plein, chaîne rompue et saturation du journal d'urgence avec alerte hors bande.
- Ajouter les Boundaries : chaque paramètre de D45 à min − 1, min, min + 1, max − 1, max et max + 1 ; expiration et quotas à leur seuil exact ±1 ; saturation du compteur d'occurrences et de la file de suggestions ; commentaires, pagination, Unicode invalide, deux décisions simultanées et limites de requête SIEM. Vérifier qu'aucune borne ne transforme une demande en approbation.
- Ajouter les tests d'intégration avec socket HTTP réel, processus console distinct et moteur ou simulateur d'API. Aucun tenant réel n'est utilisé. Les tests réseau prouvent l'absence d'écoute publique, de ressource externe, de résolution DNS implicite et de flux vers les leurres.
- Ajouter une matrice d'autorisation par rôle et par objet, des tests d'auto-approbation et des tests anti-lockout pour chaque ligne de D44, explicitement pour les IP de la console et du moteur. Vérifier qu'IPv4-mapped retombe sur l'IPv4 protégée et que l'union des listes ne peut être réduite par une approbation ou un quota.
- Documenter l'amorçage du premier administrateur, les valeurs de D45, le rapport de mesure Argon2id, la rotation et la révocation des clés de service et d'audit, le déverrouillage, la perte du SIEM, la vérification de chaîne, la restauration d'une projection, l'alerte hors bande et l'arrêt d'urgence. La procédure de secours ne doit pas créer un second canal d'approbation non audité.
- Mettre à jour les commandes de build, test, lint, mutation, SCA et SBOM ainsi que la documentation d'arborescence lorsque la crate est ajoutée. L'acceptation impose aussi de remplacer à M1 l'invariant 14 d'AGENTS.md par la garantie A-04 de falsification détectable et coûteuse ; ce fichier ne réalise pas cette modification. L'activation de la posture automatique reste conditionnée à l'ADR-0003 et à l'amendement concomitant requis par D-006.

## Points contestés et objections

1. **« Infalsifiable » ne doit pas être survendu.** Un chaînage local détecte certaines altérations mais n'empêche pas un administrateur malveillant de réécrire toute la chaîne. L'objection est retenue dans D38-D40 : la garantie revendiquée est une falsification détectable et coûteuse, renforcée par un ancrage SIEM externe dont les propriétés restent à vérifier.

   Arbitrage (orchestrateur, 2026-12-30) : A-04. D38-D40 nomment la canonicalisation, ajoutent l'authentification par une clé indisponible à l'hôte du leurre, l'ancrage externe et le traitement bloquant des ruptures ; la conséquence documentaire prévoit le remplacement de l'invariant 14 à M1.

2. **Le fail-closed ne doit pas devenir un interrupteur d'arrêt général actionnable par panne.** Une lecture littérale qui arrêterait aussi les actions automatiques réversibles permettrait à un attaquant de neutraliser la défense en saturant la console. D33 limite donc le fail-closed aux décisions qui exigent la console ; l'arbitrage A-12 confirme cette lecture.

   Arbitrage (orchestrateur, 2026-12-30) : A-12 confirmé. D33 ne bloque que le mode dont un composant requis est indisponible ; les actions automatiques restent indépendantes de la console sous réserve de l'audit moteur, du connecteur et des garde-fous.

3. **Les comptes locaux sont un compromis, pas une cible d'architecture.** Ils ajoutent une base d'identités, une récupération de compte et une absence de MFA non compensée par un SSO. Ce risque est acceptable uniquement pour un M1 cantonné au réseau d'administration. Toute extension d'exposition exige une réévaluation, sans transformer D27 en promesse OIDC.

   Arbitrage (orchestrateur, 2026-12-30) : A-35 et A-34. D20-D24 et D45 publient les défauts, bornes et mesures obligatoires ; D8 fait de l'identité de service mutuellement authentifiée et de sa rotation un prérequis M1. L'absence de MFA demeure un risque résiduel et OIDC n'est toujours pas promis.

4. **Le verrouillage de compte facilite un déni de service contre les approbateurs.** Les limites par source et par compte réduisent le risque sans le supprimer. Ce point reste « à vérifier » par des essais de cadence et une procédure de récupération ; un déverrouillage automatique trop laxiste viderait l'exigence de verrouillage.

   Arbitrage (orchestrateur, 2026-12-30) : A-35. D24 et D45 fixent la cadence, la fenêtre, le seuil et la durée de verrouillage avec défaut, minimum et maximum ; les tests ±1 et les essais de déni de service deviennent obligatoires, sans prétendre supprimer le risque résiduel.

5. **D-011 livre la crate à M1 alors que la supervision arrive à M3.** Ce décalage est cohérent avec les jalons, mais il expose les schémas M1 à une refonte M3. Les contrats d'événements et de corrélation doivent donc être testés dès M1, sans prétendre livrer la supervision avant son jalon.

   Arbitrage (orchestrateur, 2026-12-30) : A-03 et A-19. D28 fixe la corrélation M1 sur `wt.event/0.2` avec preuve de transport et classification défensive ; le cœur DNS/HTTP des rappels est avancé au début de M4 sans déplacer la supervision M3. Les contrats de corrélation sont testés dès M1.

6. **L'absence de JavaScript réduit la surface mais aussi l'ergonomie.** Elle interdit les mises à jour riches et impose des pages bornées avec actualisation explicite. Cet inconvénient est accepté : une future SPA ou un rendu Markdown/HTML rouvrirait le modèle de menaces et exigerait une nouvelle décision.

   Arbitrage (orchestrateur, 2026-12-30) : accepté. D13 et le rejet de la SPA restent inchangés ; tout ajout de JavaScript, de rendu actif ou de ressource externe exige un nouvel ADR et une révision du modèle de menaces.

7. **L'anti-lockout strict peut protéger une machine compromise située sur une adresse d'administration.** C'est un coût assumé pour éviter de couper l'opérateur, le moteur ou le SIEM. La réponse à une compromission de ces adresses relève d'une procédure humaine séparée, jamais d'un contournement automatique de la liste.

   Arbitrage (orchestrateur, 2026-12-30) : A-33. D35, D36 et D44 imposent une canonicalisation unique, une union protégée non réductible et la primauté de l'anti-lockout sur quota et approbation. La procédure humaine séparée reste la seule voie de traitement d'une compromission de ces adresses.

## Alternatives écartées

- **Console intégrée au moteur ou à un leurre.** Rejetée : elle élargit le rayon d'impact, mélange les privilèges et rend l'interface d'administration accessible depuis une surface exposée.
- **SPA ou framework JavaScript à M1.** Rejeté : dépendances supplémentaires, DOM dynamique et surface XSS sans bénéfice requis par la file d'approbation.
- **Rendu HTML ou Markdown « nettoyé » des données de leurre.** Rejeté : une liste blanche de nettoyage ajoute une seconde interprétation et des cas limites ; le texte échappé est la seule représentation M1.
- **Ressources externes pour le style, les polices ou la supervision.** Rejetées : elles fuiteraient des métadonnées d'administration et contrediraient l'isolation.
- **SSO Entra imposé dès M1.** Rejeté faute de laboratoire et de preuves de configuration ; le simuler donnerait une assurance fictive.
- **Jeton d'approbation porteur dans l'URL ou JWT durable côté navigateur.** Rejeté : fuite par historique et journaux, rejeu et révocation difficiles. Le jeton opaque reste côté serveur et lié à la preuve.
- **Accès direct de la console aux connecteurs ou à la base du moteur.** Rejeté : contournement possible du catalogue, de l'anti-lockout, de l'idempotence et de l'audit central.
- **Expiration valant approbation ou bascule automatique en cas de panne.** Rejetée : contraire au fail-closed et à la suggestion par défaut pour les actions concernées.
- **Console promue source de vérité ou copie complète du SIEM.** Rejetée : duplication coûteuse, divergence et faux sentiment d'exhaustivité.
- **Canal CLI, chat ou SOAR ajouté implicitement à M1.** Rejeté : multiplication des chemins d'autorisation avant d'avoir prouvé le contrat commun. Tout canal futur devra utiliser les mêmes demandes, jetons et audits.

## Références

Documents du dépôt consultés le 2026-12-30 :

- `AGENTS.md`, sections 2 (invariants 2 à 18), 3.4 à 3.6, 6, 8 et 9 : sûreté, audit, anti-lockout, tests, mutation, SCA et revue.
- `docs/vision/capacites-defensives-et-engagement.md`, sections 2, 4, 8, 9, 10.1 et 10.2 : chaîne de décision, garde-fous, console, supervision et points ouverts.
- `docs/plan.md`, jalons M1 et M3 ; décisions D-003, D-005, D-006, D-008, D-010, D-011 et D-012.
- `docs/adr/0000-gabarit.md` : structure du présent ADR.
- `docs/adr/revue-croisee.md`, constats R4, R12, R13, R16, R33 à R35 et R52 : réserves traitées dans les présentes corrections.
- `docs/adr/arbitrage-2026-12-30.md`, décisions A-03, A-04, A-12, A-13, A-16, A-19 et A-33 à A-35 : arbitrages normatifs appliqués.
- ADR-0002 et ADR-0003 : respectivement stack/MSRV/outillage et posture/garde-fous. Leurs choix ne deviennent opposables qu'après acceptation.

Aucune source externe n'est citée : les propriétés des bibliothèques candidates et du SIEM cible devront être vérifiées sur leurs documentations et par les tests du dépôt avant engagement.