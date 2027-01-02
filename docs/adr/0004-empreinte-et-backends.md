# 0004 — Fidélité d’empreinte et backends des leurres

- Date : 2026-12-30
- Statut : Accepté (orchestrateur, 2026-12-30, après revue croisée T-008 et arbitrage A-01 à A-54) ; confirmé par le propriétaire du dépôt le 2027-01-01 (#11)
- Décideur : orchestrateur (mandat du 2026-12-30)
- Rédacteur : agent T-004 (Amazon Ergo 1.0)
- Relecture : revue croisée T-008 du 2026-12-30, corrections intégrées le 2026-12-30
- Remplace : aucun
- Remplacé par : aucun

## Contexte

L’invariant 18 de `AGENTS.md` impose une empreinte cohérente de la pile réseau aux ressources par défaut, et un refus par le gate de tout profil incohérent ou non conforme aux sondes de référence. La vision, sections 5 et 10.1, répartit les marqueurs entre la règle et le leurre, retient la configuration de l’hôte par profil, exclut à ce stade une pile TCP/IP en espace utilisateur et une VM par profil OS, et prévoit trois backends : conteneur d’abord, processus natif et VM ensuite.

Le plan D-003 fixe un développement Windows avec leurres sous Podman ou WSL2 ; D-009 limite M0 à HTTP en clair dans un conteneur Podman ; D-011 place l’empreinte dans `wt-fingerprint` et le runtime dans `wt-engine`. La question ouverte 10.2.6 de la vision porte sur le favicon, la calibration et la portée des profils ; la question 10.2.1 porte sur le contrat commun des backends.

Le point critique est qu’un conteneur Podman sous Linux possède son propre espace réseau, mais partage le noyau de l’hôte. Certains paramètres sont réellement propres à cet espace ; d’autres restent calculés ou imposés par le noyau. Parler de « TTL, MSS, fenêtre et horodatage configurables » sans distinguer ces cas produirait des profils que le backend ne peut pas rendre. Hypothèse à vérifier sur le poste : Podman 5.8 et le noyau WSL2 annoncés par le plan sont bien les versions effectivement utilisées.

## Décision

### Portée et composition des profils

**D1.** Le profil normatif d’un leurre est un artefact JSON autonome, versionné et adressé par empreinte, cible `decoys/<decoy_id>/profile.json`. Il déclare le backend requis, la ou les règles et versions émulées, les capacités requises, les marqueurs d’environnement, la cible issue de `fidelity.target` et les écarts assumés ; il n’atteste aucun niveau vérifié. Le profil résolu ne contient aucun défaut implicite : `wt-fingerprint` produit un `ResolvedProfile` canonique et son `profile_digest`.

**D2.** La composition est strictement `règle -> leurre`, sans héritage de profil à profil. Les marqueurs du produit portés par la règle — bannières, versions, en-têtes, erreurs, ressources, dialecte TLS — ne sont pas surchargeables par le leurre. Celui-ci ne peut faire varier que les marqueurs d’environnement expressément autorisés : nom d’hôte, adresse fictive, certificat, thème, modules compatibles, latence et voisins. Deux règles exposées sur un même leurre avec des marqueurs incompatibles font échouer le gate.

**D3.** Les marqueurs du produit restent identiques entre les leurres d’une même règle ; les marqueurs d’environnement sont distincts, fictifs et générés à partir d’une graine de déploiement consignée hors dépôt. Un clone de deux profils résolus ne différant que par l’identifiant du leurre est refusé. Aucun domaine, certificat, nom d’hôte ou actif ne reprend l’identité d’une organisation réelle.

**D4.** La règle déclare `fidelity.target` sans attester le niveau atteint. Le rapport de calibration porte `verified_level` pour le quadruplet `règle + profil résolu + backend + manifeste de sondes`, jamais pour le moteur seul. Les seules valeurs machine sont `not_claimed` (« non revendiqué »), `automated_surface` (« surface automatisée »), `manual_interaction` (« interaction manuelle ») et `complete_exploit` (« exploit complet », couverture du scénario protocolaire). Les rapports utilisent ces libellés français sans créer d’autre valeur. Sans rapport de calibration frais et lié aux empreintes des artefacts, `verified_level` vaut `not_claimed` et le gate refuse toute cible supérieure.

### Contrat minimal de backend

**D5.** Chaque backend expose un `BackendDescriptor` JSON canonique, adressé par empreinte : `backend_id`, `backend_type`, version du backend, architecture, version et configuration pertinentes du noyau, pilote réseau, isolation obtenue, et table des capacités. L’énumération commune et fermée de `backend_type` et de `environment.backend` est `podman_container`, `native_process`, `vm`. Dans l’enveloppe de télémétrie, `environment.profile_id` et `environment.profile_digest` identifient le profil résolu. Une capacité est décrite par un mode et des bornes vérifiables, jamais par un commentaire libre.

**D6.** Le contrat de cycle de vie est le suivant ; les noms de types et d’opérations sont normatifs, pas les détails d’implémentation :

```rust
trait DecoyBackend {
    fn describe(&self) -> BackendDescriptor;
    fn plan(&self, profile: &ResolvedProfile) -> Result<BackendPlan>;
    fn prepare(&self, plan: &BackendPlan) -> Result<BackendHandle>;
    fn start(&self, handle: &BackendHandle) -> Result<RunningDecoy>;
    fn verify(&self, handle: &BackendHandle,
              expected: &ResolvedProfile) -> Result<VerificationReport>;
    fn inspect(&self, handle: &BackendHandle) -> Result<EffectiveState>;
    fn stop(&self, handle: &BackendHandle) -> Result<()>;
    fn destroy(self, handle: BackendHandle) -> Result<()>;
}
```

L’état suit `planned -> prepared -> running_unverified -> running_exposed -> stopped -> destroyed`. `start` n’expose aucun port ; seule la réussite de `verify` autorise l’exposition. Les opérations sont idempotentes, bornées en durée et identifiées par un identifiant de corrélation.

**D7.** `plan` ne produit que des primitives déclarées par le schéma : réseau, sysctls autorisés, MTU, image épinglée, limites CPU/mémoire/PID, montage en lecture seule et paramètres du moteur. Une règle ne peut fournir ni commande shell, ni option Podman arbitraire, ni chemin d’hôte. Toute erreur de préparation, de démarrage ou de vérification entraîne l’arrêt et la destruction du leurre, un événement d’erreur et zéro socket exposé ; aucune substitution silencieuse par une valeur par défaut n’est admise.

**D8.** Le backend Podman n’utilise ni `--network=host`, ni mode privilégié, ni montage du socket Podman, et le processus du leurre ne reçoit pas `CAP_NET_ADMIN`. Les réglages d’espace réseau sont appliqués par le backend avant exposition. Le système de fichiers racine est en lecture seule, l’utilisateur est non privilégié et seules les captures inertes prévues sont persistées. Ces contraintes valent aussi pour les backends futurs, sauf nécessité démontrée et ADR distinct.

**D9.** En M0, un leurre dispose d’un réseau et d’un espace réseau dédiés, sans partage. Si un partage est envisagé ultérieurement, il restera interdit dès qu’un sysctl diffère, car les conteneurs d’un même espace réseau partagent ces réglages. Sous WSL2, les mesures sont prises depuis un poste ou espace réseau Linux du même domaine de diffusion, sans traverser la redirection localhost de Windows, qui mesurerait un intermédiaire et non le leurre.

**D10.** `verify` relit les sysctls effectifs, le MTU, les routes et l’adresse exposée, puis compare l’état à `ResolvedProfile`. Le rapport conserve les valeurs demandées, observées et les différences. Une lecture impossible ou différente est un échec fermé. Le gate statique ne remplace pas cette vérification d’exécution, et une vérification réussie sur un hôte n’autorise pas un autre hôte.

### Capacités réellement disponibles sous Podman/Linux

**D11.** Les modes de capacité sont fermés : `exact`, `enum`, `range`, `derived`, `calibrated`, `observed` et `unsupported`. Les quatre premiers ne sont utilisables que dans leurs bornes déclarées ; `calibrated` exige une mesure correspondant au descripteur et au profil ; `observed` consigne un comportement sans permettre de l’exiger. Une capacité absente vaut `unsupported`.

**D12.** Le backend `podman_container` ne peut annoncer, au plus, que les capacités suivantes. Les mentions « à vérifier » interdisent toute revendication tant que la batterie de conformité n’a pas produit de preuve sur l’hôte cible.

| Capacité | Mode maximal admis | Fondement et limite honnête |
|---|---|---|
| `net.ipv4.ttl` | `range`, valeur exacte choisie dans 1–255 | `ip_default_ttl` existe dans la structure IPv4 propre à l’espace réseau ; la valeur observée dépend aussi du nombre de sauts jusqu’à la sonde. |
| `net.ipv6.hop_limit` | `unsupported` en M0 | Le réglage IPv6 et son effet avec Netavark sont à vérifier ; aucune parité avec IPv4 n’est présumée. |
| `net.tcp.timestamps` | `enum` : 0, 1, 2 | Réglage d’espace réseau documenté ; 1 utilise un décalage aléatoire par connexion, 2 non. Cela ne permet pas de fixer la fréquence ni la valeur `TSval`. |
| `net.tcp.sack`, `net.tcp.window_scaling` | `enum` booléen | Présence négociable par sysctl, sans contrôle de la place des options dans l’en-tête. |
| `net.interface.mtu` | `exact` dans les bornes découvertes | `podman network create --opt mtu=<n>` règle le MTU du réseau ; la valeur de bout en bout doit être mesurée, notamment sous WSL2. |
| `net.tcp.mss` | `derived` | La MSS annoncée est calculée par le noyau à partir du MTU du premier saut et de la route. Aucun réglage générique ne permet d’exiger une MSS arbitraire indépendante du MTU. |
| `net.tcp.initial_window`, `net.tcp.window_scale_value` | `calibrated` seulement | Les tampons et sysctls influencent le calcul, mais le noyau choisit et quantifie la fenêtre et l’échelle. Une valeur cible n’est annoncée que si elle a été observée pour ce profil et ce noyau, avec tolérance explicite. |
| `net.tcp.option_order` | `observed` | La présence de MSS, SACK, timestamp et WScale est réglable ; leur ordre d’écriture relève du code du noyau, non d’un sysctl de profil. |
| `net.ipv4.ip_id` | `observed` | Aucun sysctl supporté ne permet de choisir « zéro », « incrémental » ou un algorithme cible. Le comportement observé est consigné, y compris sa dépendance au bit DF et aux flux. |
| `net.tcp.quirks`, `net.tcp.isn`, réponses ICMP/RST non listées | `observed` ou `unsupported` | Les sondes peuvent révéler ces comportements ; le backend ne sait pas les réécrire de façon générale. |

Podman accepte les sysctls `net.*` seulement avec un espace réseau propre et avertit que tous les sysctls ne sont pas namespacés ([documentation `podman run`, `--sysctl`](https://docs.podman.io/en/stable/markdown/podman-run.1.html), consultée le 2026-12-30). Le MTU est une option de réseau Podman ([`podman network create`](https://docs.podman.io/en/latest/markdown/podman-network-create.1.html), consultée le 2026-12-30). Les variables par espace réseau et leurs limites sont détaillées par la [documentation des sysctls du noyau](https://docs.kernel.org/networking/ip-sysctl.html) et la [table `netns_ipv4`](https://cdn.kernel.org/doc/html/latest/networking/net_cachelines/netns_ipv4_sysctl.html), consultées le 2026-12-30. La [version consultée de `tcp_output.c`](https://android.googlesource.com/kernel/common/+/refs/tags/ASB-2025-08-05_15-6.6/net/ipv4/tcp_output.c) montre le calcul de la fenêtre et l’écriture ordonnée des options dans le noyau.

**D13.** Le descripteur ne transforme jamais une observation en capacité de contrôle. En particulier, un backend conteneur ne promet ni l’ordre TCP d’un autre système, ni son IP ID, ni ses quirks, ni l’étiquette que lui donnera nmap. Un profil exigeant l’un de ces éléments avec une valeur exacte est refusé plutôt qu’approximé.

**D14.** Aucune capacité TLS n’est revendiquée avant l’acceptation d’un ADR TLS dédié (T-014). Cet ADR devra décider la génération déterministe des certificats, les profils rustls et le traitement de JA3/JA4 ; rustls et tokio-rustls sont exclus des dépendances M0. Jusque-là, les contrôles TLS sont `not_applicable` avec motif et ne contribuent ni à `verified_level` ni à une revendication de fidélité. Après cette acceptation seulement, les capacités seront limitées à ce que cet ADR spécifie et à ce que des sondes verrouillées démontrent ; TLS 1.0/1.1 et les suites absentes de rustls restent hors périmètre.

**D15.** Toute capacité non listée est refusée par défaut. Ajouter une capacité exige une primitive de schéma, une implémentation de backend, des tests de conformité, une calibration et une revue humaine ; modifier une chaîne libre dans le descripteur ne suffit pas.

### Règle du gate et admission à l’exécution

**D16.** Pour chaque exigence du profil résolu, `wt-gate` vérifie : présence de la clé dans le descripteur ; mode compatible ; valeur dans les bornes ; cohérence des dépendances (`MSS/MTU`, TLS/règle, ports/sondes) ; et preuve de calibration lorsque le mode l’exige. `observed` ne satisfait jamais une exigence `exact`. Le refus produit un diagnostic structuré `E_BACKEND_CAPABILITY_MISSING`, `E_BACKEND_CAPABILITY_RANGE`, `E_PROFILE_INCOHERENT` ou `E_CALIBRATION_STALE`, avec chemin, valeur requise et valeur annoncée.

**D17.** Le gate statique fonctionne hors réseau, sans root et sans invoquer Podman. Il compare des artefacts. L’admission au runtime refait la comparaison avec le descripteur de l’hôte réel et refuse de démarrer en cas d’écart. Aucun mécanisme ne dégrade automatiquement le profil, ne choisit un autre backend ou ne convertit une exigence en simple observation.

**D18.** Un rapport de calibration n’est valide que s’il identifie le quadruplet de D4 et si son `profile_digest`, `environment.profile_id`, les descripteurs de backend et d’environnement, le noyau, les versions des bibliothèques de protocole et le manifeste de sondes correspondent exactement aux artefacts comparés. Seul un rapport frais peut porter un `verified_level` supérieur à `not_claimed`. Une calibration absente, divergente ou périmée impose `not_claimed`, interdit toute capacité `calibrated`, et le gate refuse toute `fidelity.target` supérieure. À règle, profil résolu, backend, descripteur d’environnement, état protocolaire et graine identiques, les sorties et événements sont identiques hors horodatage et identifiants ; les graines de test sont capturées. Les résultats d’empreinte ne sont comparables qu’entre environnements déclarés équivalents ; ISN, IP ID et timestamps sont exclus des comparaisons. Aucune tolérance élargie ne compense une preuve invalide.

### Niveaux d’empreinte mesurables

**D19.** Les niveaux sont cumulatifs et ne sont calculés que sur les contrôles applicables. M0 est un jalon technique non exposé et publie `not_claimed`. Une exception datée du 2026-12-30 à la DoD d’`AGENTS.md`, limitée aux sondes externes nmap/p0f et à la référence isolée, est levée par T-012 ; tant que T-012 n’est pas clos, aucune revendication `automated_surface` n’est admise. `not_claimed` reste utile pour un squelette, mais ne vaut pas conformité à l’invariant 18. Un contrôle non applicable porte `not_applicable` et un motif lié au profil ; il ne compte ni comme succès ni comme écart, et n’autorise aucune revendication, notamment TLS.

| Niveau | Preuves minimales et critère de réussite |
|---|---|
| `automated_surface` — surface automatisée | Toutes les assertions internes de bytes et toutes les sondes applicables verrouillées de D20 passent. `nmap -sV` donne le produit et la version attendus ; bannières, en-têtes ordonnés, erreurs, ressources et timing déclaré concordent, ainsi que tout contrôle TLS applicable selon D14. Les champs réseau bruts de nmap/p0f correspondent aux champs couverts et applicables du profil. Aucun marqueur connu de honeypot ni fuite de la pile réelle. Tout écart sur un contrôle applicable est listé dans `accepted_gaps` avec sa cause ; un écart sur un champ requis fait échouer le niveau. |
| `manual_interaction` — interaction manuelle | Niveau précédent, plus deux parcours d’au moins vingt interactions applicatives chacun, réalisés par un relecteur non auteur sur deux leurres aux environnements distincts. Les parcours couvrent navigation, erreur, méthode inconnue, reprise de session, ressources statiques et limites de latence. Tous les items critiques de la checklist binaire passent ; les autres divergences sont consignées. Aucun clone d’environnement et aucune fuite nouvelle ne sont acceptés. |
| `complete_exploit` — exploit complet | Niveaux précédents, plus le scénario canonique documenté de la règle couvre 100 % des états, transitions et événements déclarés, ainsi que les variantes ErrorPath et Boundaries prévues par la règle. Les captures sont inertes, aucune sortie réseau n’est observée et aucun code attaquant n’est exécuté. Le rapport relie chaque étape à une source et à ses limites. |

La valeur machine `complete_exploit` est conservée sans alias. Son libellé de rapport est « exploit complet — couverture du scénario protocolaire, sans exécution de payload » : il ne désigne jamais la présence d’une vulnérabilité réelle. Pour une règle dont l’effet réel serait une exécution de code, seule la comédie déclarée est vérifiée.

**D20.** Le manifeste de sondes de `automated_surface` verrouille les commandes et options de `nmap -sV`, `nmap -O`, `whatweb`, `httpx`, `nuclei` avec modèles de détection non intrusifs uniquement, `openssl s_client`, `curl` et la sonde de favicon, ainsi que p0f en écoute passive. Il contient pour chaque outil version, hachage de l’artefact, configuration et base de signatures ; pour nmap, celle de `nmap-os-db`, pour p0f, celle de sa base. Il distingue chaque contrôle applicable d’un contrôle `not_applicable`, ce dernier portant un motif lié au profil ; un contrôle non applicable ne compte ni comme succès ni comme écart. Tant que l’ADR TLS de D14 n’est pas accepté, les contrôles TLS et `openssl s_client` sont `not_applicable`, sans revendication TLS ; ils ne peuvent ni faire échouer ni faire réussir le niveau. Le présent ADR ne présume aucune version installée : tant que ce manifeste n’est pas rempli et vérifié, `verified_level` reste `not_claimed`.

**D21.** Ces sondes tierces ne s’exécutent que dans un laboratoire isolé, sans route Internet, contre un inventaire explicite de leurres et de références synthétiques ou autorisées. Elles ne sont jamais déclenchées par un événement attaquant, jamais dirigées vers une cible publique et ne sont pas une dépendance de la CI ordinaire. Les assertions internes de `wt-fingerprint`, elles, restent exécutables en CI. p0f observe au point de capture prévu par le manifeste ; nmap `-O` dispose d’au moins un port ouvert et d’un port fermé, conformément à ses [prérequis documentés](https://nmap.org/book/man-os-detection.html).

### Favicon et ressources graphiques

**D22.** Aucun favicon, logo, image ou page copié d’un produit ou d’une marque réelle n’entre dans le dépôt. La politique par défaut, notamment pour M0, est l’écart assumé : ressource synthétique cohérente avec le rôle émulé, valeur attendue sourcée et différence d’empreinte consignée. Une ressource absente ou différente n’est jamais présentée comme identique à l’original.

**D23.** Un nonce synthétique est une option expérimentale, jamais une condition de passage de M0. Si l’empreinte de favicon visée est reproductible par l’algorithme de la sonde verrouillée, un générateur peut faire varier un nonce dans une image synthétique valide, avec graine, nombre maximal d’essais, budget de temps et résultat consignés. Seuls le générateur, la graine, le hash cible, sa source et l’image synthétique sont conservés ; l’original n’est ni copié ni requis. En cas d’échec ou de coût non borné, on revient à D22. La faisabilité d’une collision utile et sa valeur de détection sont à vérifier, pas présumées.

### Calibration et consignation sans maquillage

**D24.** Les références de calibration sont des instances réelles isolées en laboratoire, jamais exposées, ou des captures documentaires explicitement identifiées comme telles. Ni binaire, ni PCAP de référence, ni composant vulnérable n’entre dans le dépôt ; seule une fixture inerte et normalisée est conservée. Une valeur non mesurée porte `documented_not_measured` et ne peut étayer une affirmation de concordance mesurée.

**D25.** Chaque campagne nmap/p0f comprend au moins trois démarrages à froid, avec une exécution nmap complète par démarrage, ainsi qu’au moins trente observations p0f par profil. Tous les résultats sont conservés, y compris `No exact OS matches`, `JUST GUESSING`, les pourcentages de confiance et les échecs. `--osscan-guess` ne fait pas partie de la preuve de passage. Il est interdit de modifier `nmap-os-db` ou la base p0f pour obtenir une étiquette, de retirer un essai défavorable ou de ne publier que la meilleure exécution.

**D26.** Le verdict utilise les champs bruts, pas le nom marketing deviné : TTL initial et distance, fenêtres et échelles, options et leur ordre, DF, classes IP ID, timestamps et quirks pour nmap ; `raw_sig`, système, distance et MTU pour p0f. Nmap explique lui-même qu’il compare de nombreux champs à `nmap-os-db` et qu’une absence de correspondance exacte est possible ([détection d’OS](https://nmap.org/book/man-os-detection.html), [interprétation des résultats](https://nmap.org/book/osdetect-usage.html), consultées le 2026-12-30). p0f fournit une observation passive et des signatures brutes ([p0f v3](https://lcamtuf.coredump.cx/p0f3/), consulté le 2026-12-30). Une étiquette différente avec des champs couverts conformes est un écart documenté, pas un succès caché.

**D27.** Le rapport de calibration consigne : règle, profil (`environment.profile_id`, `environment.profile_digest`), backend (`environment.backend`, type et descripteur), `fidelity.target`, `verified_level`, versions de Podman/Netavark/noyau et, si applicable, de rustls, descripteur d’environnement, point et chemin de mesure, commandes et outils verrouillés, matrice des contrôles applicables et `not_applicable` motivés, résultats bruts normalisés, différences par champ, captures et hashs de captures hors dépôt, `accepted_gaps`, verdict et relecteur. Les baselines sont ajoutées et versionnées, jamais réécrites après un échec. Toute modification du noyau, de Podman/Netavark, du backend, de rustls lorsqu’il est applicable, du profil réseau, d’un outil ou d’une base de signatures déclenche une recalibration.

### Tests d’empreinte et batterie commune aux backends

**D28.** Les tests HappyPath, ErrorPath et Boundaries de chaque règle vérifient aussi l’empreinte : octets et ordre des en-têtes, codes et pages d’erreur, ressources par défaut, paramètres TLS lorsque D14 les rend exigibles, cohérence croisée et stabilité aux limites. Les entrées inconnues ou malformées ne doivent révéler ni framework, ni trace de debug, ni marqueur de honeypot. Les tests de latence prouvent que l’émission des événements précède tout délai de comédie.

**D29.** Les tests d’intégration utilisent un leurre, un socket et un protocole réels jusqu’au sink. Ils couvrent sink indisponible et reprise sans perte silencieuse, fragmentation et chunking, concurrence, quotas, arrêt borné, et échec de chaque transition du cycle de vie. Un échec de `prepare`, `start` ou `verify` doit laisser zéro port exposé et aucune ressource orpheline.

**D30.** Tous les backends passent la même batterie : contrat et idempotence ; isolation et absence de sortie déclenchée par une entrée ; lecture des réglages et capture paquet indépendante ; assertions applicatives et contrôles TLS seulement lorsqu’ils sont applicables selon D14, les contrôles `not_applicable` étant motivés selon D19 ; nmap `-sV`, nmap `-O`, p0f et autres sondes verrouillées applicables ; limites de ressources ; intégrité et promptitude de la télémétrie ; variation des marqueurs d’environnement ; et méta-tests vérifiant qu’aucune capacité annoncée n’est fictive. Un backend futur ne hérite d’aucun résultat du backend conteneur.

**D31.** Le seuil de mutation d’au moins 95 % s’applique à `wt-fingerprint`, à la comparaison de capacités, à la cohérence croisée, au favicon et au diff de calibration. Les mutants qui acceptent `observed` pour `exact`, ignorent une calibration périmée, confondent MSS et MTU, ou omettent un champ d’écart doivent être tués par des tests dédiés. Un mutant survivant est traité comme un défaut, conformément à `AGENTS.md`.

### Ordre des backends

**D32.** Seul `podman_container` est implémenté pour M0. Le backend natif ne sera ouvert que sur un besoin démontré par une règle acceptée et fera l’objet d’un ADR ; sur le même noyau Linux, il ne corrigera ni l’ordre TCP, ni l’IP ID, ni les quirks. Une VM ne pourra être proposée que par ADR distinct, avec son propre descripteur et la même batterie ; elle n’autorisera jamais l’exposition d’un produit réellement vulnérable. Aucun calendrier natif/VM n’est promis ici.

## Conséquences

- Créer les schémas `decoy-profile`, `backend-descriptor`, `verification-report` et `fingerprint-calibration`, ainsi que le manifeste de sondes sous `tools/fingerprint-lab/`. Les identifiants, clés et types restent en anglais ; les notes de fidélité restent en français.
- Garder dans `wt-fingerprint` la composition des profils, les comparaisons de capacités, les niveaux, les assertions d’empreinte et le diff de calibration sous forme de fonctions pures. Mettre l’adaptateur Podman et ses effets dans `wt-engine`, et le gate statique dans `wt-gate`.
- Pour M0 : HTTP en clair, un réseau dédié, descripteur Podman mesuré, aucune revendication TLS, favicon en écart assumé et tests internes d’empreinte obligatoires. Le jalon technique reste non exposé et publie `not_claimed` ; l’exception DoD datée du 2026-12-30 est levée par T-012. Les tests internes ne valent pas `automated_surface`, et aucune revendication de ce niveau n’est admise tant que T-012 n’est pas clos.
- Ajouter aux artefacts de règle les marqueurs produit non surchargeables et les références nécessaires aux niveaux. Coordonner cette évolution avec l’ADR-0001 sans créer une seconde source de vérité.
- Lors de l’acceptation, mettre à jour `AGENTS.md` dans la même PR : préciser le caractère laboratoire des sondes tierces, renvoyer aux définitions des niveaux et clarifier la portée du déterminisme pour les champs aléatoires du noyau. Mettre aussi à jour l’index des ADR et clore les points 10.2.1 et 10.2.6 de la vision.
- Toute campagne de calibration utilise exclusivement des actifs du laboratoire, sans exposition Internet ni cible tierce. Les outils de sonde sont épinglés et suivis comme dépendances de développement ; les images runtime restent soumises au SCA et au SBOM.
- La revue humaine porte explicitement sur les capacités annoncées et les écarts, pas seulement sur les tests verts.

## Points contestés et objections

- **O1 — La formulation « TTL, MSS, fenêtre, horodatage » de la vision 10.1 est trop large si elle promet un réglage exact.** Le présent ADR la conteste sur ce point : TTL et présence des options sont réglables, MSS est dérivée, la fenêtre exacte est au mieux calibrée, et l’ordre TCP/IP ID/quirks ne sont pas contrôlables. Si l’orchestrateur exige une valeur arbitraire pour ces derniers champs, le choix « configuration de l’hôte » est insuffisant et il faut rouvrir explicitement l’alternative pile utilisateur ou VM, au lieu de déclarer une capacité fictive.
  - Arbitrage (orchestrateur, 2026-12-30) : A-40/A-42 — D12 à D14 refusent tout contrôle exact de l’ordre TCP ou de l’IP ID, et la vision est amendée pour ne plus le promettre ; TLS reste sans capacité avant son ADR dédié, les contrôles non applicables portant un motif.
- **O2 — Le déterminisme de l’invariant 7 ne peut pas couvrir les octets variables de la pile hôte.** ISN, IP ID et décalages de timestamps ne sont pas seedés par le moteur. Le déterminisme doit être borné aux réponses applicatives, aux décisions, aux profils résolus et aux événements normalisés, avec une liste explicite des champs réseau exclus des comparaisons. Une lecture littérale « mêmes paquets » est incompatible avec le backend retenu.
  - Arbitrage (orchestrateur, 2026-12-30) : A-32 — D18 borne les comparaisons aux entrées et environnements déclarés équivalents, impose la capture des graines de test et exclut ISN, IP ID et timestamps ; l’invariant 7 sera amendé en ce sens à l’acceptation.
- **O3 — Le libellé français « exploit complet » est trompeur.** Il pourrait laisser croire qu’un payload a été exécuté. La valeur machine `complete_exploit` est conservée sans alias, mais les rapports affichent « exploit complet — couverture du scénario protocolaire, sans exécution de payload » et la définition D19. Aucun renommage de la valeur machine n’est retenu.
  - Arbitrage (orchestrateur, 2026-12-30) : A-06 — `complete_exploit` est conservé ; le libellé français explicité devient normatif en D4 et D19, tandis que `fidelity.target` reste une cible et `verified_level` la seule attestation.
- **O4 — Le critère M0 « tests Empreinte verts » ne doit pas être requalifié silencieusement en niveau `automated_surface`.** Exiger ce niveau dès M0 suppose une référence Apache 2.4.49 isolée, les outils verrouillés et une campagne nmap/p0f disponible. M0 reste donc un jalon technique non exposé qui publie `not_claimed`, avec une tâche de calibration restante ; ses assertions internes ne suffisent pas.
  - Arbitrage (orchestrateur, 2026-12-30) : A-07 — D19 et les conséquences imposent la non-exposition et `not_claimed` ; l’exception DoD datée du 2026-12-30, limitée aux sondes externes et à la référence isolée, est levée par T-012, préalable à toute revendication `automated_surface`.
- **O5 — Le nonce de favicon n’est pas une solution acquise.** Le coût de recherche dépend de l’algorithme exact de la sonde et le hash obtenu ne prouve ni la ressemblance visuelle ni l’absence de marqueur. Il reste donc optionnel et ne doit pas devenir un prétexte pour retarder M0.
  - Arbitrage (orchestrateur, 2026-12-30) : A-52 — l’option expérimentale non bloquante est conservée ; D23 reste hors du chemin critique de M0 et sa faisabilité comme sa valeur de détection demeurent à vérifier.

## Alternatives écartées

- **Pile TCP/IP en espace utilisateur** : écartée par la vision 10.1 pour ce stade ; elle ajouterait une surface d’attaque et un coût de validation importants. Elle reste la seule réponse honnête à certaines exigences d’ordre TCP/IP ID, et devrait faire l’objet d’un nouvel ADR si ces exigences deviennent bloquantes.
- **VM par profil OS dès maintenant** : écartée par le même arbitrage et par le risque d’exposer un vrai composant vulnérable ; le contrat prépare seulement son descripteur futur.
- **Réécriture eBPF/XDP des paquets** : hors du contrat minimal, non démontrée et incompatible avec le refus de privilèges larges ; aucune capacité de ce type n’est présumée.
- **Copie des favicons et ressources du produit** : rejetée pour les droits sur les actifs, la fidélité de marque et l’interdiction de reprendre une identité réelle.
- **Modification des bases nmap/p0f ou sélection du meilleur essai** : rejetée, car elle fabrique une conformité au lieu de la mesurer.
- **Profil unique cloné pour toute la flotte** : rejeté, car les marqueurs d’environnement identiques facilitent la détection des leurres.
- **Réseau hôte partagé avec prétendue isolation par conteneur** : rejeté, car il supprime les réglages par espace réseau et augmente les fuites entre leurres.

## Références

Documents du dépôt :

- [AGENTS.md](../../AGENTS.md), invariants 2 à 9, 15 et 18, sections 3, 5 et 9.
- [Vision des capacités défensives et de l’engagement](../vision/capacites-defensives-et-engagement.md), sections 5 et 10.
- [Plan, tâches et statut](../plan.md), section 4, décisions D-003, D-008, D-009 et D-011.
- [Gabarit d’ADR](0000-gabarit.md).
- [Arbitrage de la revue croisée T-008](arbitrage-2026-12-30.md), entrées A-06, A-07, A-32, A-40 à A-42 et A-54.

Sources techniques consultées le 2026-12-30 :

- [Podman `run`, option `--sysctl`](https://docs.podman.io/en/stable/markdown/podman-run.1.html).
- [Podman `network create`, options `--opt` et MTU](https://docs.podman.io/en/latest/markdown/podman-network-create.1.html).
- [Linux `network_namespaces(7)`](https://man7.org/linux/man-pages/man7/network_namespaces.7.html), isolation des périphériques, piles, tables et fichiers réseau.
- [Linux IP Sysctl](https://docs.kernel.org/networking/ip-sysctl.html) et [structure `netns_ipv4`](https://cdn.kernel.org/doc/html/latest/networking/net_cachelines/netns_ipv4_sysctl.html).
- [Noyau Linux, `net/ipv4/tcp_output.c`, version consultée](https://android.googlesource.com/kernel/common/+/refs/tags/ASB-2025-08-05_15-6.6/net/ipv4/tcp_output.c), calcul de fenêtre et écriture des options TCP.
- [Nmap, détection d’OS](https://nmap.org/book/man-os-detection.html), [méthodes](https://nmap.org/book/osdetect.html) et [interprétation des résultats](https://nmap.org/book/osdetect-usage.html).
- [p0f v3](https://lcamtuf.coredump.cx/p0f3/), observation passive et signatures brutes.

## Amendement du 2026-12-31 (ADR-0007)

Amendement adopté par l'orchestrateur dans le même lot que l'acceptation de l'[ADR-0007](0007-tls.md) (TLS). Le texte d'origine des décisions ci-dessous n'est pas réécrit ; sur les points suivants, l'ADR-0007 prime.

- **D1, D2, D4, D18, D27 (identité de calibration).** Deux artefacts distincts sont nommés : le « profil de calibration », stable et pré-certificat (marqueurs produit, paramètres TLS, enveloppe des variations d'environnement permises, dont le certificat), identifié par un condensat de calibration ; et le « profil d'instance », c'est-à-dire le profil résolu incluant le certificat et l'indice de rotation, identifié par un condensat d'instance. Le rapport de calibration est lié au profil de calibration et couvre les variations d'environnement dans l'enveloppe déclarée. L'admission au runtime vérifie et consigne localement le condensat d'instance (condensat DER du certificat, clé publique, indice de rotation, fenêtre de validité). Une rotation de certificat restant dans l'enveloppe déclarée n'exige pas de recalibration ; toute variation hors enveloppe ou tout changement du noyau, de Podman/Netavark, du backend, de `rustls` ou du fournisseur, d'un outil ou d'une base de signatures en exige une (ADR-0007 D11, D25, D27).
- **D1, D4 (quadruplet).** Le quadruplet de calibration s'entend avec le profil de calibration ; le certificat reste un marqueur d'environnement autorisé à varier dans l'enveloppe déclarée. Sans rapport de calibration frais lié au profil de calibration et aux autres membres du quadruplet, `verified_level` vaut `not_claimed`.
- **D5, D16, D17 (capacités).** Les modes de capacité restent portés par le descripteur de backend, jamais par le profil ; la comparaison exigences du profil contre modes et bornes du descripteur reste celle de D16. La collecte de JA3, JA4, JA3S et JA4S est `unsupported` tant que l'ADR-0007 D9 ne l'autorise pas ; une empreinte `observed` ne satisfait jamais une exigence et les modes `exact` et `enum` sont refusés pour ces empreintes (ADR-0007 D8, D9).
- **D3 (graine).** Inchangée pour les leurres sans TLS ; pour un leurre TLS, la graine maîtresse reste dans le plan de contrôle, seule la matière courante dérivée (clé feuille et clés de tickets de la période courante) est injectée dans le leurre, sans persistance (ADR-0007 D16, D17).