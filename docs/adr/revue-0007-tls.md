# Revue T-014 — ADR-0007 TLS

- Date : 2026-12-31
- Objet : `docs/adr/0007-tls.md`, statut Proposé
- Verdict : **défavorable**
- Constats : 20, dont 5 bloquants, 12 majeurs et 3 mineurs
- Périmètre : `AGENTS.md`, vision, plan, ADR-0001 à ADR-0006, arbitrage A-01 à A-54 et références techniques externes

## Méthode et limites

La revue confronte chaque décision TLS aux exigences acceptées, sans présumer qu’une hypothèse marquée « à vérifier » constitue une preuve. Elle distingue la validité de l’architecture, les conditions d’ouverture d’un jalon et les conditions d’exposition. Aucun test d’implémentation n’a été exécuté : le dépôt ne contient pas encore le `Cargo.lock` ni le code TLS permettant de vérifier les promesses de l’ADR. Les versions de crates relevées dans les documentations externes sont donc des exemples de vérification, jamais des versions d’acceptation.

Le verdict est défavorable parce que cinq décisions centrales doivent être reprises avant acceptation. Les réserves ne portent pas sur le choix de `rustls`, qui reste cohérent, mais sur les contrats qui rendraient ce choix vérifiable et sûr.

## Constats

### Bloquants

#### R1 — Le générateur déterministe a des entrées incomplètes et potentiellement circulaires

Preuve. La décision D9 de [0007](0007-tls.md) définit une fonction de `(graine, profil résolu, identifiant de leurre, rotation)`, alors que D11 ajoute une époque et une fenêtre de déploiement déclarées hors dépôt. Surtout, le profil résolu de [0004, D1 à D3](0004-empreinte-et-backends.md) contient les marqueurs d’environnement, dont le certificat. Prendre ce profil complet comme entrée d’une fonction qui produit le certificat revient à faire dépendre le certificat de lui-même. Le type de clé, l’algorithme de signature, l’encodage, la version du fournisseur cryptographique et l’identifiant de graine ne figurent pas non plus dans le contrat d’entrée.

Correction proposée. Définir un artefact canonique distinct, par exemple `CertificateRequest`, composé d’un condensat de profil avant certificat, de l’identifiant de déploiement et de leurre, de l’indice de rotation, de l’époque, de la fenêtre de validité, du type de clé, du schéma de signature, de l’encodage et des versions cryptographiques. Le profil final et son condensat, qui incluent le certificat, ne doivent jamais servir d’entrée à leur propre génération. Ajouter des vecteurs figés pour cette structure et pour chaque sortie.

#### R2 — La promesse d’octets identiques de clé et de certificat n’est ni démontrée ni bornée au bon environnement

Preuve. D9 et D18 de [0007](0007-tls.md) exigent les mêmes octets de clé et de certificat sur toute plateforme, puis explicitement sous Windows et Linux. D21 exclut pourtant les signatures des comparaisons, alors qu’une signature fait partie des octets d’un certificat X.509. Cette exclusion permet de masquer précisément une différence que D18 prétend interdire. Par ailleurs, la signature ECDSA mise en œuvre par le fournisseur `aws-lc-rs` de rustls utilise `SystemRandom` dans le code de signature consulté, ce qui ne fournit aucune base à une promesse de déterminisme X.509 sans mécanisme supplémentaire ([source rustls 0.23.44](https://docs.rs/rustls/0.23.44/src/rustls/crypto/aws_lc_rs/sign.rs.html)). Enfin, l’invariant 7 d’[AGENTS.md](../../AGENTS.md) limite le déterminisme aux environnements déclarés équivalents ; Windows et Linux ne le deviennent pas par la seule identité du `Cargo.lock`.

Correction proposée. Choisir les algorithmes avant de promettre le déterminisme, en distinguant génération de clé, génération du corps du certificat et signature. N’autoriser que les combinaisons pour lesquelles la génération de clé et la signature sont reproductibles avec les graines injectées, ou réduire explicitement la promesse aux champs maîtrisés. Les signatures éphémères du handshake peuvent rester exclues, pas la signature du certificat si D9 continue d’exiger des certificats octet-identiques. Limiter les tests aux tuples réellement équivalents : cible, toolchain, lockfile, bibliothèques natives, encodeur X.509 et fournisseur cryptographique. Si aucun couple RSA/ECDSA fidèle au produit ne satisfait ces conditions, le déclarer `unsupported` plutôt que d’affaiblir le test.

#### R3 — La présence de la graine dans le leurre compromet les rotations et contredit sa localisation hors hôte

Preuve. D12 de [0007](0007-tls.md) affirme que la graine et la matière privée résident hors de l’hôte du leurre, puis prévoit leur injection à la préparation ou au démarrage dans un support éphémère. Une injection dans le leurre est bien une présence sur l’hôte pendant l’exécution. Comme D13 dérive les rotations futures de la même graine, la compromission d’un leurre donne aussi les clés suivantes. Le texte ne définit ni dérivation par leurre, ni séparation des graines de certificat et de session, ni protection contre l’échange, les core dumps, la persistance d’un montage ou les copies résiduelles.

Correction proposée. Conserver la graine maîtresse dans le plan de contrôle. Dériver hors du leurre une matière propre à `(déploiement, leurre, rotation)` et n’injecter que la clé feuille courante, jamais la graine permettant les rotations suivantes. Préciser que « hors hôte » concerne le stockage durable et reconnaître que la clé utilisée par `rustls` existe nécessairement en mémoire pendant le handshake. Définir un canal d’injection sans persistance, le chargement puis la suppression du support, la désactivation des core dumps et de l’échange ou leur prise en compte dans le modèle de menace, l’effacement des anciennes clés et les tests associés. Ajouter des labels de dérivation distincts pour certificats, tickets et tests.

#### R4 — D2 contredit l’ADR-0002 et ne désactive pas réellement les hybrides post-quantiques

Preuve. D2 de [0007](0007-tls.md) active `std`, `tls12` et `aws_lc_rs`, alors que [0002, D20](0002-stack-rust.md) énumère ces trois fonctionnalités parmi celles qui sont « désactivées ». L’en-tête « Remplace : aucun » de 0007 ne permet pas de modifier silencieusement cette décision acceptée. La formulation par crate est également trop globale : `tokio-rustls` 0.26.6 n’expose pas de fonctionnalité `std`, tout en dépendant de `rustls` avec `std` ([fonctionnalités tokio-rustls](https://docs.rs/crate/tokio-rustls/latest/features)). Enfin, `prefer-post-quantum` ne fait que changer la priorité de X25519MLKEM768 ; désactiver cette fonctionnalité laisse le groupe hybride disponible ([documentation rustls 0.23.45](https://docs.rs/rustls/0.23.45/rustls/index.html)). L’objectif « écarter les hybrides » de D2 n’est donc pas atteint.

Correction proposée. Faire de D2 un amendement explicite de 0002 D20, accepté dans le même lot. Donner une table par crate : pour `rustls`, `default-features = false` avec `std`, `tls12` et `aws_lc_rs`, sans `logging` ni `prefer-post-quantum` ; pour `tokio-rustls`, les seules fonctionnalités réellement exposées, notamment `tls12` et `aws_lc_rs`. Construire ensuite un `CryptoProvider` explicite dont `kx_groups` exclut X25519MLKEM768 et tout autre groupe hybride, puis tester qu’un client les proposant ne peut pas les négocier. H1 ne peut pas rester une simple vérification future sur ces trois points.

#### R5 — Les jalons TLS promis ou suggérés contredisent les jalons acceptés

Preuve. D24 de [0007](0007-tls.md) annonce que les collecteurs M4/M5 réutilisent la terminaison TLS, alors que [0005, D25 et D26](0005-decoupage-et-m0.md) place explicitement « TLS entrant » hors périmètre de M4 et de M5. D26 laisse par ailleurs la première capacité TLS « à définir » en excluant seulement M0 et M2. Or [0006, D11](0006-console.md) rend TLS obligatoire pour la console hors boucle locale de test, donc potentiellement dès M1. La première capacité TLS peut ainsi être celle de la console en M1, celle d’un leurre ou celle d’un collecteur, sans que ces trois cas soient distingués.

Correction proposée. Séparer deux trajectoires. La première concerne TLS d’administration de la console en M1, avec secrets de déploiement et sans profil synthétique ni revendication JA3/JA4. La seconde concerne TLS entrant des leurres et collecteurs, sans jalon promis. Dans cette seconde trajectoire, D24 doit rester conditionnel et D25/D26 de 0005 doivent être amendés avant toute inclusion en M4/M5. Si un jalon distinct est créé, le plan, les critères de sortie et les dépendances doivent être mis à jour dans le même arbitrage.

### Majeurs

#### R6 — Les modes de capacité sont confondus avec des propriétés du profil et ne ferment pas les contournements `enum`

Preuve. [0004, D5, D11 et D16](0004-empreinte-et-backends.md) placent les modes dans le descripteur de capacité du backend, puis comparent les exigences du profil à ce descripteur. D5 de [0007](0007-tls.md) dit au contraire que chaque champ du profil porte un mode. D7 interdit un JA3/JA4/JA4S « exact », mais n’interdit pas explicitement une exigence `enum` contenant une liste finie d’empreintes, ce qui rétablirait une garantie exacte sous un autre nom. La frontière entre valeur observée, valeur exigée et preuve de calibration n’est donc pas normative.

Correction proposée. Séparer trois artefacts : le profil résolu déclare les valeurs exigées et le niveau de preuve minimal ; le `BackendDescriptor` annonce les modes et bornes réellement supportés ; le rapport de calibration porte les mesures et le niveau vérifié. Pour une empreinte produit JA3/JA4/JA3S/JA4S, refuser `exact` et `enum`, ne jamais transformer `observed` en exigence et réserver `calibrated` à une preuve fraîche liée au quadruplet. Ajouter les tests de mutation qui tentent ces substitutions.

#### R7 — La collecte JA3/JA4 n’est pas réalisable avec les seules informations publiques de `ClientHello`

Preuve. D7 de [0007](0007-tls.md) ne promet pas une valeur exacte, mais laisse entendre que JA3/JA4 peuvent être collectés sans définir le mécanisme. L’API publique de `rustls::server::ClientHello` expose notamment SNI, ALPN, suites, groupes et schémas de signature, mais ni la liste ordonnée complète des extensions ni les formats de points elliptiques ([documentation ClientHello](https://docs.rs/rustls/latest/rustls/server/struct.ClientHello.html)). Or JA3 exige la version SSL, les chiffres, les extensions, les courbes et les formats de points ([spécification JA3](https://github.com/salesforce/ja3)). JA4 et JA4S exigent leurs propres champs et règles ([spécifications JA4+](https://github.com/FoxIO-LLC/ja4)). Enfin, JA3 utilise MD5, sans que la dépendance nouvelle ou son emplacement dans les crates pures soit décidé.

Correction proposée. Déclarer ces empreintes `unsupported` tant qu’un parseur borné du `ClientHello` brut, placé avant `rustls`, n’est pas spécifié, testé et intégré sans modifier les octets transmis. Définir aussi la capture des champs serveur nécessaires à JA3S/JA4S. Épingler la révision des algorithmes, les vecteurs de test, le traitement de GREASE, la dépendance MD5 non cryptographique de JA3 et la revue de licence JA4+. À défaut, documenter un écart de fidélité au lieu de laisser croire que ces champs sont disponibles.

#### R8 — Des références synthétiques ne peuvent pas établir la fidélité à un produit réel

Preuve. D20 de [0007](0007-tls.md) autorise des « références synthétiques ou autorisées ». Cette formule reprend une possibilité d’inventaire de 0004 D21, mais affaiblit [0004, D24](0004-empreinte-et-backends.md), qui exige des instances réelles isolées ou des captures documentaires pour la calibration, ainsi que la [vision, §5.5](../vision/capacites-defensives-et-engagement.md), qui demande des captures d’instances réelles. Une référence synthétique valide le banc de mesure ; elle ne prouve pas qu’un serveur Apache, OpenSSL ou autre produit émet les octets attendus.

Correction proposée. Distinguer les références synthétiques de contrôle, utilisables en CI pour la non-régression, des références produit réelles isolées ou captures documentaires, seules recevables pour attester une concordance mesurée. Exiger ces dernières pour `automated_surface` et les niveaux supérieurs. Reprendre aussi dans D20 les exigences de 0004 D25 à D27 : démarrages à froid, observations p0f minimales, conservation de tous les échecs et contenu complet du rapport.

#### R9 — La campagne de sondes n’a pas de topologie compatible avec l’isolation du leurre

Preuve. D20 de [0007](0007-tls.md) prévoit des sondes actives et passives contre le leurre tout en déclarant acquise la topologie « sans route par défaut ». [0005, D7](0005-decoupage-et-m0.md) est plus strict : le leurre n’a aucune interface vers le réseau de test ou Internet et aucun port publié. Sans chemin de sonde ni point de capture explicites, les sondes actives n’ont aucun accès au leurre dans cette topologie et l’observation p0f n’est pas définie. Une absence de route par défaut ne suffirait d’ailleurs pas à empêcher une sortie vers un réseau directement connecté.

Correction proposée. Définir une topologie de calibration distincte de la production : espaces de sonde et de capture dédiés, absence de forwarding et de NAT, filtrage du seul flux entrant nécessaire, aucune route par défaut ni sortie du leurre, et capture prouvant l’absence de connexion déclenchée par les entrées. Si une interface de test doit être ajoutée au leurre, amender explicitement 0005 D7 et A-08 au lieu de la présumer compatible. Préciser aussi comment nmap `-O` obtient les ports ouvert et fermé requis.

#### R10 — La rotation du certificat invalide ou contourne l’identité de calibration

Preuve. D13 de [0007](0007-tls.md) change le certificat et la clé sans préciser l’effet sur la calibration. Or [0004, D1 à D4 et D18](0004-empreinte-et-backends.md) inclut le certificat parmi les marqueurs d’environnement du profil résolu et lie le niveau vérifié au profil et au descripteur d’environnement. Une rotation change donc le condensat de calibration, ou bien le certificat est retiré du profil résolu en contradiction avec 0004. D20 de 0007 ne cite ni le condensat du certificat, ni l’indice de rotation dans l’identité du rapport.

Correction proposée. Trancher explicitement entre deux modèles : recalibrer chaque instance après rotation, ou amender 0004 pour séparer une calibration produit stable d’une vérification locale d’instance. Dans le second modèle, le rapport doit couvrir les variations permises de certificat et l’admission doit vérifier le condensat DER, la clé publique, l’indice de rotation et la fenêtre de validité. D21 ne doit pas exclure la signature du certificat du diff si l’identité de calibration en dépend.

#### R11 — L’interdiction des dépendances avant calibration crée une circularité

Preuve. D3 de [0007](0007-tls.md) maintient `rustls`, `tokio-rustls` et leurs dépendances hors du `Cargo.lock` tant que le jalon TLS n’est pas ouvert et que la calibration n’est pas produite. Mais D18 à D21 et D26 exigent d’implémenter, de tester puis de calibrer cette même pile avant la première capacité. Il est impossible de produire les preuves demandées sans résoudre et verrouiller les dépendances.

Correction proposée. Remplacer cette condition par trois états : absentes du lock et des artefacts M0 ; présentes dans un lock de développement TLS verrouillé dès ouverture du jalon, sans exposition ni revendication ; activables seulement après tests, calibration et revue. Conserver le lock M0 historique comme preuve d’absence. Cette règle doit rester compatible avec le lockfile unique du workspace et les builds `--locked`.

#### R12 — La localisation du générateur ne respecte pas encore les frontières de dépendances

Preuve. D9 de [0007](0007-tls.md) place le générateur dans `wt-core` ou `wt-fingerprint`, mais la génération X.509 et cryptographique exige des dépendances qui ne figurent pas dans leurs listes acceptées. [0002, D3 et D4](0002-stack-rust.md) limite les dépendances runtime de `wt-core` et n’autorise que `wt-core` pour `wt-fingerprint`. D5 de 0002 place l’entropie système dans `wt-engine`. La décision ne dit ni comment une fonction pure reçoit les primitives cryptographiques, ni comment `wt-gate`, qui ne peut pas dépendre du moteur, vérifie les artefacts.

Correction proposée. Décrire un découpage précis : assemblage X.509 pur dans `wt-fingerprint`, traits de génération et de signature définis sans I/O, adaptateur `aws-lc-rs` dans `wt-engine`, et vérification hors ligne par le gate sur des artefacts ou vecteurs sans accès au moteur. Amender les listes de dépendances pour les primitives DER/X.509, HKDF et autres crates retenues. Si le générateur doit au contraire rester entièrement dans le moteur, retirer l’affirmation de fonction pure et déplacer les garanties vers des tests d’intégration reproductibles.

#### R13 — La rotation des certificats ne définit pas celle des sessions et des tickets

Preuve. D13 de [0007](0007-tls.md) fait tourner le couple certificat/clé, tandis que D16 dérive les clés de tickets d’une « graine de session » sans durée de vie, rotation ni destruction. La documentation de `ServerConfig` avertit que le partage du stockage de sessions ou du `ticketer` entre configurations d’identités différentes peut produire des reprises surprenantes ([documentation rustls](https://docs.rs/rustls/latest/rustls/server/struct.ServerConfig.html)). Une session établie avec l’ancienne identité pourrait ainsi survivre à la rotation sans politique explicite.

Correction proposée. Définir une hiérarchie et un calendrier distincts pour certificats et tickets, avec durée de vie, chevauchement, nombre maximal de tickets, rotation et purge. À la fin du chevauchement, détruire les anciennes clés de tickets et le stockage de sessions ou prouver quelles reprises restent autorisées. Tester nouvelle connexion, reprise TLS 1.2 et 1.3, ancien et nouveau ticket, redémarrage et rotation pendant une session active.

#### R14 — Les bornes TLS exigées ne sont pas chiffrées

Preuve. D16 de [0007](0007-tls.md) exige des bornes de durée, taille, mémoire, connexions simultanées, tentatives et reprise sans donner de défaut, minimum ou maximum. D11 et D13 laissent également la validité et le chevauchement de rotation sans bornes. L’invariant 8 d’[AGENTS.md](../../AGENTS.md) demande des limites explicites ; des tests de limites ne peuvent pas être écrits à partir de ces seules déclarations.

Correction proposée. Ajouter une table normative de configuration : délai de handshake, taille maximale de `ClientHello`, chaîne et messages, connexions simultanées, mémoire par connexion, cadence, nombre de tickets, durée de vie des tickets et sessions, validité des certificats et chevauchement de rotation. Pour chaque paramètre, fixer défaut, minimum, maximum, comportement hors bornes et tests ±1. Les limites de capture et d’événement déjà acceptées doivent rester prioritaires sur l’apparence TLS.

#### R15 — O7 n’est pas arbitré et la séparation graines de test/production n’est pas démontrable

Preuve. D12 et D22 de [0007](0007-tls.md) exigent le refus des graines de test en production, mais O7 conclut seulement « risque accepté pour les tests uniquement … à arbitrer ». Aucun registre, espace de noms ou mécanisme de comparaison ne permet au gate de reconnaître une graine de test. H7 ajoute une vérification de scanners de secrets sans définir le traitement des fixtures volontairement publiques.

Correction proposée. Clore O7 par une décision : registre versionné des graines de test avec identifiant, empreinte et usage `test` ; profils de production avec usage `production` et registre distinct ; refus de toute valeur ou empreinte de test dans un artefact de production ; vérification que les artefacts de release ne contiennent aucune fixture de test. Les scanners doivent ignorer uniquement ces fixtures explicitement marquées, sans exception globale ni désactivation sur les autres fichiers.

#### R16 — La validité du certificat est vérifiée contre le descripteur, pas contre le temps réel d’exposition

Preuve. D11 de [0007](0007-tls.md) refuse un certificat expiré « par rapport au descripteur de déploiement », alors que les clients TLS vérifient `notBefore` et `notAfter` avec leur propre horloge. La documentation rustls illustre d’ailleurs l’échec `InvalidCertificate(Expired)` ([documentation rustls](https://docs.rs/rustls/0.23.45/rustls/index.html)). Une fenêtre fictive cohérente sur le papier mais expirée au moment de l’exposition révélerait un marqueur d’environnement invraisemblable ou ferait échouer les clients.

Correction proposée. Conserver l’interdiction d’utiliser l’horloge système dans la génération déterministe, mais faire de la fenêtre déclarée une entrée complète du générateur. À l’admission, utiliser une horloge injectée pour vérifier que l’instant réel d’exposition appartient à la fenêtre et refuser sinon le démarrage. Définir une rotation avant expiration et tester avance, retard et expiration d’horloge, sans transformer ces tests en dépendance au temps non contrôlé.

#### R17 — La couverture SCA et SBOM des composants C/assembleur est affirmée au-delà des outils retenus

Preuve. D27 et D28 de [0007](0007-tls.md) exigent une couverture SCA et un SBOM incluant les composants non Rust, mais `cargo-audit` documente l’audit des avis RustSec sur les crates et reconnaît que le mode binaire peut manquer du code C embarqué ([documentation cargo-audit](https://github.com/rustsec/rustsec/blob/main/cargo-audit/README.md)). `cargo-cyclonedx` construit son inventaire à partir de `Cargo.lock` et de `cargo metadata` ; il ne découvre pas automatiquement les fichiers C et assembleur compilés dans `aws-lc-sys` ([documentation cargo-cyclonedx](https://github.com/CycloneDX/cyclonedx-rust-cargo/blob/main/cargo-cyclonedx/README.md)). H9 laisse précisément ce point sans réponse alors que D27 réclame « zéro vulnérabilité connue ».

Correction proposée. Ne pas présenter ces deux outils comme suffisants. Ajouter un inventaire natif rattaché à la version et au hachage des sources AWS-LC, un outil SCA couvrant ces composants ou une procédure de revue documentée avec ses limites, et un enrichissement SBOM vérifiable. À défaut, inscrire un écart de couverture explicite et interdire la revendication « zéro vulnérabilité connue » pour cette partie. La commande de release doit aussi épingler `--format json --spec-version 1.5`, H9 restant bloquante avant tout ajout effectif des dépendances.

### Mineurs

#### R18 — L’interdiction des versions dans les journaux est trop large

Preuve. D17 de [0007](0007-tls.md) interdit toute chaîne de version de `rustls`, `aws-lc-rs` ou du système dans une alerte, une page ou un journal. Or [0004, D27](0004-empreinte-et-backends.md) exige les versions des bibliothèques de protocole dans le rapport de calibration. Les journaux internes de diagnostic et les surfaces visibles par l’attaquant n’ont pas les mêmes contraintes.

Correction proposée. Limiter l’interdiction aux réponses, erreurs et événements exposés à l’attaquant. Conserver les versions dans les descripteurs d’environnement, rapports de calibration et journaux internes protégés, sans les dupliquer inutilement dans chaque événement.

#### R19 — Le périmètre de mutation TLS semble réduit aux seules fonctions pures

Preuve. D18 de [0007](0007-tls.md) vise les « fonctions pures TLS », alors que [AGENTS.md, section 3.3](../../AGENTS.md) applique le seuil de 95 % à `wt-engine` et aux autres crates concernées. Le parseur de `ClientHello`, la construction du provider, les adaptateurs de handshake et la rotation ne doivent pas échapper au calcul parce qu’ils sont asynchrones ou effectifs.

Correction proposée. Écrire que le seuil s’applique à toutes les crates modifiées et à l’ensemble de la logique TLS, y compris les adaptateurs. Les exclusions éventuelles doivent suivre la baseline d’équivalence déjà acceptée, sans réduction de périmètre propre à TLS.

#### R20 — Les renvois de référence et le titre d’une section ne sont pas conformes

Preuve. Le contexte et les références de [0007](0007-tls.md) pointent vers `../vision.md`, qui n’existe pas ; le document de vision est `docs/vision/capacites-defensives-et-engagement.md`. La section « Alternatives et options rejetées » ne reprend pas non plus l’intitulé « Alternatives écartées » du [gabarit](0000-gabarit.md).

Correction proposée. Corriger les liens vers la vision et les sections précises, renommer la section selon le gabarit et vérifier tous les renvois relatifs avant acceptation.

## Examen des hypothèses et de O7

| Point | Avis de revue | Arbitrage ou preuve attendu |
|---|---|---|
| H1 | Non tranchée et partiellement contredite par les faits | Amendement de 0002 D20, table des fonctionnalités par crate et filtrage effectif des groupes hybrides, voir R4. Bloquant pour acceptation. |
| H2 | Peut rester ouverte uniquement pour les capacités laissées `unsupported` | Avant toute capacité active, prouver chaque mode non `unsupported` : ordre des suites et groupes, fragmentation, reprise, tickets et limites de l’API. Le repli par défaut doit rester le refus, sans dégradation silencieuse en `observed`. |
| H3 | Doit être tranchée avant acceptation | Choix des algorithmes, séparation clé/corps/signature du certificat et vecteurs reproductibles dans un environnement équivalent, voir R2. |
| H4 | Doit être tranchée pour l’identité et la validité | Noms fictifs réservés, absence d’identité réelle et contrôle de la fenêtre à l’heure effective d’exposition, voir R16. La revue humaine reste nécessaire car une heuristique de noms ne prouve pas l’absence d’identité réelle. |
| H5 | Peut rester ouverte | La version candidate n’est pas une preuve. Épingler la version retenue dans le lock au moment de l’implémentation, puis recalibrer à chaque changement selon 0004 D18 et D27. |
| H6 | Peut être close sans nouvelle décision | D16 refuse déjà l’authentification client. Le schéma doit n’accepter que le mode `unsupported` pour cette capacité, sans champ permettant une activation implicite. Toute évolution exige l’ADR de confiance client annoncé. |
| H7 | Acceptable sous condition de non-régression | Conserver les fixtures de test marquées, sans désactivation globale des scanners, et vérifier leur absence des artefacts de production, voir R15. |
| H8 | Peut rester ouverte comme hypothèse de mesure | Ne publier aucun budget de latence ou TTFB avant mesure sur le matériel cible. Le rapport doit lier mesures, environnement, profil et tolérance, sans moyenne entre plateformes. |
| H9 | Doit recevoir une réponse opérationnelle avant ajout des dépendances ou release | Inventaire natif, couverture SCA et enrichissement SBOM réels, ou écart assumé interdisant la revendication de couverture complète, voir R17. |
| H10 | Peut rester ouverte pour les collecteurs étendus, après correction de D24 | Aucun TLS entrant M4/M5 sans amendement de 0005. Le futur profil de collecteur doit définir ses propres marqueurs, sans hériter automatiquement d’une fidélité produit de leurre, voir R5. |
| O7 | Non arbitré | Transformer le « risque accepté » en règles testables de registre, d’usage et de séparation des artefacts, voir R15. |

## Conclusion

L’ADR-0007 apporte une structure utile : refus des fonctions non supportées, absence de garantie JA3/JA4 exacte, interdiction des connexions sortantes déclenchées par les entrées, séparation de la console et exigences de calibration. Ces acquis ne compensent pas les cinq contradictions bloquantes.

La reprise doit au minimum fermer R1 à R5, puis corriger R6 à R17 ou les convertir en conditions explicitement bloquantes avant ouverture du jalon concerné. Les trois constats mineurs peuvent faire l’objet d’une correction documentaire dans le même passage. Une nouvelle revue pourra alors vérifier les vecteurs déterministes, la hiérarchie des clés, la configuration Cargo effective et les critères de jalon sans avoir à interpréter des promesses implicites.

Suite donnée : constats R1 à R20 traités par l’arbitrage de l’orchestrateur du 2026-12-31 et réserves C1 à C8 de la relecture de vérification du 2026-12-31 intégrées dans [0007-tls.md](0007-tls.md), statut conservé Proposé.