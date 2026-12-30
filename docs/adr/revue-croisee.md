# Revue croisée des ADR 0001 à 0006

Date : 2026-12-30.

Rédacteur : agent de revue croisée. Aucun des ADR examinés n'est rédigé par le relecteur.

## Méthode et périmètre

La revue couvre intégralement `AGENTS.md`, `docs/plan.md`, `docs/vision/capacites-defensives-et-engagement.md`, `docs/vision/glossaire.md`, le gabarit `0000`, les six ADR `0001` à `0006` et les règles de `docs/adr/README.md`. L'ADR-0001 est examiné dans le même passage que les autres, y compris ses exemples JSON, ses limites, ses exercices d'expressivité et ses assertions de validation.

La lecture a recherché les contradictions normatives entre documents, les incompatibilités de schémas, les dépendances de jalons impossibles, les affirmations non démontrées, les angles morts de sécurité et les écarts au gabarit. Les ADR étant tous au statut « Proposé », les corrections peuvent encore être portées dans leurs textes. Après acceptation, toute modification de fond devra suivre la règle de remplacement prévue par `docs/adr/README.md`.

Les exigences « Bloquant » et « Majeur » de `AGENTS.md` sont utilisées comme critères de classement, et non comme de simples préférences de rédaction. Une affirmation de test n'est pas considérée comme rejouée lorsqu'aucun artefact du dépôt ne permet de la reproduire.

Gravités employées :

- **bloquant** : contradiction qui empêche un jalon d'être testable, rend deux contrats incompatibles ou affaiblit directement un invariant non négociable ;
- **majeur** : décision incomplète ou divergence qui doit être corrigée avant acceptation du jalon concerné ;
- **mineur** : ambiguïté, incohérence documentaire ou dette de preuve sans blocage immédiat, mais à traiter explicitement.

Les vérifications externes ont confirmé plusieurs points qui ne sont donc pas retenus comme défauts : Rust 1.101.0 existe bien à la date indiquée ([annonce Rust](https://blog.rust-lang.org/2026/12/24/Rust-1.101.0/)) ; les valeurs 0, 1 et 2 de `tcp_timestamps`, ainsi que l'absence d'offset aléatoire pour 2, sont documentées par le [noyau Linux](https://docs.kernel.org/networking/ip-sysctl.html) ; TLS 1.2/1.3 et les limites de rustls sont cohérents avec le [manuel rustls](https://docs.rs/rustls/latest/rustls/manual/_04_features/index.html) ; l'intérêt d'un port ouvert et d'un port fermé pour la détection nmap est confirmé par la [documentation nmap](https://nmap.org/book/man-os-detection.html). La signification de `unviable` et les codes de sortie de cargo-mutants ont aussi été vérifiés dans le [manuel de l'outil](https://mutants.rs/print.html).

Les deux avis NVD sur [CVE-2021-41773](https://nvd.nist.gov/vuln/detail/CVE-2021-41773) et [CVE-2021-42013](https://nvd.nist.gov/vuln/detail/CVE-2021-42013) confirment en revanche que le correctif de la version 2.4.50 était incomplet. Cette source externe est utilisée au constat R25.

## Conformité formelle au gabarit

Toutes les rubriques obligatoires du gabarit sont présentes dans les six ADR. Le tableau distingue cette présence formelle de la possibilité d'accepter le fond.

| ADR | Rubriques du gabarit | Écart ou réserve |
|---|---|---|
| 0001 | Présentes | Section supplémentaire d'exercices utile. Plusieurs objections restent non arbitrées. L'index du README indique « En rédaction » alors que l'en-tête indique « Proposé ». |
| 0002 | Présentes | `## Risques` ajouté, sans incompatibilité avec le gabarit. Plusieurs objections et hypothèses restent non arbitrées. Même écart d'index. |
| 0003 | Présentes | Des décisions renvoient encore à des éléments à fixer ou à confirmer. Plusieurs objections restent non arbitrées. Même écart d'index. |
| 0004 | Présentes | Les hypothèses de laboratoire et plusieurs niveaux de preuve restent ouverts. Plusieurs objections restent non arbitrées. Même écart d'index. |
| 0005 | Présentes | Plusieurs critères de sortie reposent sur des hypothèses non chiffrées ou des objections non tranchées. Même écart d'index. |
| 0006 | Présentes | Les valeurs de sécurité et certains mécanismes d'authentification restent à préciser. Plusieurs objections restent non arbitrées. Même écart d'index. |

Le constat R52 traite les conséquences de ces réserves sur l'acceptation.

## Constats

### R1. Les taxonomies d'événements sont incompatibles

- **Gravité** : bloquant.
- **Fichiers et sections** : `0001-format-de-regle.md` D20 et exemple 1 ; `0005-decoupage-et-m0.md` D9, D12, D15 et D20 ; `0003-posture-et-garde-fous.md` D6.
- **Fait** : 0001 impose `wt.<sous-système>.<nom>`, les catégories `attack/probe/error/info` et une sévérité déclarée par la règle. 0005 impose notamment `attack.path_traversal`, `http.recon`, `input.error` et des sévérités fixes. 0003 ajoute une troisième classification, `exploit_attempt`, `malicious_request_matched`, etc. L'exemple EV-002 de 0001 vaut `wt.http.unmatched`, `info`, `low`, tandis que le cas de reconnaissance de 0005 vaut `http.recon`, `info`.
- **Recommandation** : adopter un registre d'événements unique, versionné, et séparer le type technique d'enveloppe de la classification défensive. Faire dériver les exemples et les critères M0 du même registre.
- **Rédaction proposée** : « Les événements de règle portent `rule_event.type` au format `wt.<sous-système>.<nom>`, ainsi que `category` et `severity`. Leur triplet est validé contre le registre d'événements versionné. L'enveloppe distingue `rule_event`, `input_error` et `engine_error` ; elle n'énumère pas les types propres aux règles. La classification défensive de 0003 est un champ distinct. Toute modification du registre est testée par les deux schémas. » Aligner EV-002 sur la sévérité retenue et mettre à jour les listes D12 de 0005.

### R2. L'enveloppe 0.1 ne peut pas transporter les captures de 0001

- **Gravité** : bloquant.
- **Fichiers et sections** : `0001-format-de-regle.md` D19, D20 et exemples ; `0005-decoupage-et-m0.md` D9 à D12 ; `0003-posture-et-garde-fous.md` D6.
- **Fait** : 0001 prévoit des captures dynamiques, `utf8_lossy/base64`, troncature et empreinte par capture, `fields[]` et des techniques ATT&CK. 0005 ferme les objets avec `additionalProperties: false`, limite la capture à `raw` et fixe les projections HTTP. `resolved_path`, `user_agent`, `query_decoded`, l'identifiant `EV-nnn`, le mapping ATT&CK et les métadonnées de capture n'ont aucune place.
- **Recommandation** : définir une structure générique fermée dans sa forme, mais extensible par identifiants de capture. Conserver les projections normalisées nécessaires à la corrélation sans interdire les champs déclarés par la règle.
- **Rédaction proposée** : « Chaque événement de règle peut porter `capture.raw` et `captures[]`. Une entrée de `captures[]` contient `id`, `encoding`, `value`, `observed_bytes`, `stored_bytes`, `truncated` et `sha256`. Les identifiants sont contraints par `capture.fields` de la règle. Les techniques ATT&CK sont portées par `rule_event.attack`. Toute capture est bornée, encodée sans interprétation et hachée avant encodage ; les clés inconnues hors de ces structures restent interdites. » Une version d'enveloppe doit accompagner cet ajout.

### R3. Les preuves exigées pour l'éligibilité M1 sont absentes du contrat d'événement

- **Gravité** : bloquant.
- **Fichiers et sections** : `0003-posture-et-garde-fous.md` D6 ; `0005-decoupage-et-m0.md` D9 à D13, D22 et D23 ; `0001-format-de-regle.md` D20.
- **Fait** : 0003 exige un échange TCP établi, un identifiant de session, une preuve de transport et une classification fermée. 0005 ne fournit que `source.established`. Son champ `capture.http.classification`, limité à `none/dot_segment/encoded_dotdot/plain_dotdot`, n'est pas la classification de 0003. La catégorie `attack` de 0001 ne suffit pas. De plus, 0005 D23 réserve hypothétiquement `wt.event/0.2` à M2, alors que M1 doit déjà enrichir le schéma.
- **Recommandation** : versionner les besoins M1 avant M1, avec un mapping normatif entre observations HTTP et classes défensives. Ne pas faire dépendre l'éligibilité d'un champ contrôlé directement par l'attaquant.
- **Rédaction proposée** : « Avant M1, `wt.event/0.2` ajoute `session_id`, `transport_evidence` et `defense_classification`. Une règle de correspondance publiée associe chaque observation à `exploit_attempt`, `malicious_request_matched` ou à une classe non éligible. M2 utilise ensuite `wt.event/0.3` si sa structure l'exige. Les exemples M0 restent en 0.1. » Les critères M1 doivent tester les refus lorsque chacun de ces champs est absent ou incohérent.

### R4. La garantie d'audit ne satisfait pas l'invariant 14

- **Gravité** : bloquant.
- **Fichiers et sections** : `AGENTS.md` invariants 6, 9 et 14 ; `0003-posture-et-garde-fous.md` D19 ; `0005-decoupage-et-m0.md` D14 et O7 ; `0006-console.md` D37 à D40.
- **Fait** : 0003 dit « chaîné ou infalsifiable ». 0005 reconnaît une chaîne faible face à la compromission de l'hôte. 0006 retient une chaîne locale et un ancrage SIEM, donc une falsification détectable plutôt qu'impossible. Ces mécanismes ne prouvent pas l'exigence « infalsifiable » de l'invariant 14. Les champs communs ne sont pas non plus complètement alignés, notamment l'état de synchronisation de l'horloge.
- **Recommandation** : ne pas conserver un adjectif absolu que l'architecture ne réalise pas. Amender explicitement l'invariant 14, tout en renforçant le socle : canonicalisation nommée, clé d'authentification hors de l'hôte du leurre, stockage append-only, ancrage externe et rupture bloquante. Si « infalsifiable » est conservé, un mécanisme matériel ou un service externe équivalent devient un prérequis de toute action.
- **Rédaction proposée** : « Chaque décision et action est journalisée avec acteur, cible, motif, événement source, résultat, expiration et rollback. Les enregistrements sont canonisés, chaînés et authentifiés par une clé indisponible à l'hôte du leurre, puis ancrés hors de cet hôte. Toute rupture ou impossibilité d'ancrage est détectée et traitée selon le mode effectif. La garantie et ses limites face à un administrateur de l'hôte sont documentées. » Cette formulation amende l'invariant 14 par ADR accepté, avec mise à jour de `AGENTS.md` dans le même changement.

### R5. L'interpréteur et la validation de schéma ne tiennent pas dans les frontières de crates annoncées

- **Gravité** : bloquant.
- **Fichiers et sections** : `0001-format-de-regle.md` D29 et D30 ; `0002-stack-rust.md` D2, D3, D5 et D22 ; `docs/plan.md` D-011 ; `0004-empreinte-et-backends.md` D17.
- **Fait** : 0001 fait tester le gate contre « l'interpréteur pur de `wt-engine` », alors que 0002 place correspondance et machines à états dans `wt-core` et interdit à `wt-gate` de dépendre de `wt-engine`. Le plan D-011 regroupe au contraire interpréteur, runtime et sink dans `wt-engine`. Par ailleurs, 0001 D29 exige une revalidation JSON Schema par le moteur, tandis que 0002 D22 réserve `jsonschema` à `wt-gate`. Une simple désérialisation vers des types écrits à la main n'est pas une revalidation complète du schéma.
- **Recommandation** : placer l'interpréteur pur dans `wt-core`, laisser `wt-engine` orchestrer les effets et faire tester le gate contre `wt-core`. Corriger 0001 D29 et le plan D-011. Choisir ensuite explicitement entre validation complète au runtime et artefact contrôlé par le gate. La première option respecte littéralement 0001, mais exige d'ajouter `jsonschema` à `wt-engine`, sans résolution réseau.
- **Rédaction proposée** : « `wt-core` contient l'interpréteur pur et ses types. `wt-engine` orchestre les sockets, le temps et le stockage. `wt-gate` ne dépend jamais de `wt-engine`. Le moteur recharge le même schéma JSON que le gate et effectue une validation locale sans accès réseau ; les dépendances autorisées sont alignées en conséquence. » Si cette validation complète est refusée, il faut au minimum définir le contrôle d'intégrité de l'artefact produit par le gate et amender D29 plutôt que de prétendre à une équivalence.

### R6. Les niveaux de fidélité et leurs preuves ne sont pas composables

- **Gravité** : bloquant.
- **Fichiers et sections** : `0001-format-de-regle.md` D5, exemples et objections ; `0004-empreinte-et-backends.md` D1, D4, D18 à D20, D27 et O3 ; `AGENTS.md` invariant 18 et sections 3.2, 3.6.
- **Fait** : 0001 porte un niveau dans la règle et ses deux exemples revendiquent `automated_surface`. 0004 D4 exige le quadruplet règle, profil, backend et sondes, et n'autorise que `non_revendique` sans calibration. Aucun rapport ne peut donc étayer les exemples. Quatre vocabulaires coexistent : libellés français, `automated_surface`, `surface_automatisee/exploit_complet`, puis `scenario_exploit_complet` proposé en O3.
- **Recommandation** : distinguer cible déclarative et niveau vérifié. Une règle ne prouve pas à elle seule sa fidélité. Normaliser un enum machine unique et un libellé documentaire français. Les exemples doivent rester à `not_claimed` tant que les rapports de calibration ne sont pas fournis.
- **Rédaction proposée** : « La règle déclare `fidelity.target`, sans attester le niveau atteint. Le rapport de calibration porte `verified_level` pour le quadruplet règle, profil, backend et sondes. Les valeurs machine sont `not_claimed`, `automated_surface`, `manual_interaction` et `complete_exploit`, avec libellés français dans les rapports. Toute revendication supérieure à `not_claimed` exige un rapport frais, lié aux empreintes des artefacts. » Le gate doit refuser une revendication non étayée.

### R7. La sortie M0 ne satisfait pas la définition de fidélité de AGENTS.md

- **Gravité** : bloquant.
- **Fichiers et sections** : `AGENTS.md` invariants 18, sections 3.2 et 3.6 ; `0004-empreinte-et-backends.md` D19, D25 à D30 et O4 ; `0005-decoupage-et-m0.md` D20 et D20.10.
- **Fait** : 0004 reconnaît que `non_revendique` ne vaut pas conformité à l'invariant 18. 0005 autorise pourtant une sortie M0 avec seulement des sondes internes, sans calibration nmap/p0f, tout en exigeant « tests d'empreinte verts ». Des tests internes ne sont pas les sondes externes exigées par `AGENTS.md`.
- **Recommandation** : préférer ajouter à M0 une campagne nmap/p0f isolée et verrouillée, avec un port ouvert et un port fermé, trois démarrages à froid et les trente observations p0f. Si le laboratoire n'est pas prêt, M0 ne peut être qu'un jalon technique explicitement non conforme à la DoD, et non une sortie validée. Toute exception à la DoD doit être écrite et acceptée, pas requalifiée en succès.
- **Rédaction proposée** : « La sortie M0 exige un rapport de calibration `automated_surface` pour le quadruplet retenu. À défaut, le jalon porte le statut `implémenté, non conforme à la DoD`, reste non exposé et ne peut être présenté comme validé. » Si l'orchestrateur accepte une préversion non calibrée, il doit amender la DoD avec cette exception exacte et sa date de levée.

### R8. La topologie réseau M0 interdit le chemin de télémétrie exigé

- **Gravité** : bloquant.
- **Fichiers et sections** : `0005-decoupage-et-m0.md` D5, D7, D16, D19 et D20.10 ; `0004-empreinte-et-backends.md` D8 et D30 ; `AGENTS.md` invariants 4 et 6.
- **Fait** : le leurre conteneurisé est « sans aucune sortie réseau », mais doit envoyer ses événements en HTTP au sink. Ce dernier est lié à la boucle locale et publié sur `127.0.0.1` de l'hôte. Depuis le conteneur, cette adresse désigne le conteneur lui-même. La contradiction n'est pas résolue par le fait de nommer le sink « local ».
- **Recommandation** : privilégier HTTP sur socket Unix, avec un volume de sockets partagé et deux espaces réseau distincts. Le leurre conserve ainsi l'interdiction absolue de D7 ; seul le sink possède une interface de test. Le harnais joint le sink sur la boucle locale de l'hôte. Une alternative par réseau d'événements dédié est possible, mais elle exige une route, un filtrage et une exception explicite à D7. Prévoir dans tous les cas le volume persistant du spool et les tests d'absence de sortie.
- **Rédaction proposée** : « Le leurre ne possède ni route par défaut ni interface active vers un réseau externe. Il envoie ses requêtes HTTP au sink par un socket Unix placé sur un volume partagé. Le sink réside dans un autre espace réseau et seul son port de test est publié sur `127.0.0.1` de l'hôte. Le spool du leurre est sur volume persistant. Des tests vérifient qu'aucune entrée attaquante ne peut ouvrir de flux réseau, que le socket d'événements reste disponible et que le sink conserve les événements pendant une coupure du harnais. »

### R9. La révocation de sessions est classée à tort comme réversible

- **Gravité** : majeur.
- **Fichiers et sections** : `docs/vision/capacites-defensives-et-engagement.md` sections 3 et 10.1 ; `docs/vision/glossaire.md` O4 ; `0003-posture-et-garde-fous.md` D4 et D21 ; `AGENTS.md` invariant 13.
- **Fait** : la vision présente la révocation de sessions comme « sans effet de bord durable » et automatisable avec TTL. Le glossaire O4 rappelle qu'un jeton révoqué ne peut pas être restauré. L'expiration d'un blocage ne restaure pas davantage une session. La vision 10.1 autorise aussi trop largement « toute action réversible », alors que l'invariant 13 exige une approbation pour un fort rayon d'impact.
- **Recommandation** : corriger la vision, pas le garde-fou de 0003. La révocation doit être `approval_required` et `not_auto_revertible` dans le catalogue. Une compensation éventuelle est une nouvelle session fictive ou une procédure métier, pas un rollback de l'action.
- **Rédaction proposée** : « Une action automatique doit être réversible, bornée dans le temps, de faible rayon d'impact et déclarée éligible. La révocation de sessions exige une approbation humaine ; l'expiration de l'effet ne vaut pas restauration. »

### R10. La source de vérité du schéma est dupliquée

- **Gravité** : majeur.
- **Fichiers et sections** : `AGENTS.md` sections 4 et 5 ; `0001-format-de-regle.md` D29 et D30 ; `0002-stack-rust.md` D2 et D3 ; `docs/plan.md` D-007.
- **Fait** : `AGENTS.md` exige que types, validateur du gate et instructions du skill dérivent du schéma. 0001 D30 retient au contraire des types Rust et constantes écrits à la main, reliés par des tests de conformité. Cette approche peut détecter une dérive, mais ne fait pas du schéma l'unique source de vérité.
- **Recommandation** : générer les types, les constantes normatives, le validateur et la partie contractuelle du skill, ou amender explicitement `AGENTS.md`. La génération ne remplace pas les contrôles sémantiques ni les tests comportementaux.
- **Rédaction proposée** : « Les types et constantes structurelles, le validateur et la section normative du skill sont générés depuis le schéma. Les artefacts générés ne sont pas modifiés à la main. Les invariants sémantiques et les tests comportementaux restent écrits et revus séparément ; le gate vérifie leur couverture. »

### R11. Les exceptions SCA peuvent contourner l'exigence de zéro vulnérabilité

- **Gravité** : majeur.
- **Fichiers et sections** : `0002-stack-rust.md` D26 et D29 ; `AGENTS.md` section 3.5 et DoD 3.6.
- **Fait** : 0002 permet des exceptions versionnées dans `deny.toml`. Le texte ne les limite pas aux outils de développement ou aux faux positifs. Une exception sur une dépendance de runtime laisserait passer une vulnérabilité connue, contrairement à « zéro vulnérabilité connue » et au contrôle bloquant de `AGENTS.md`.
- **Recommandation** : interdire toute exception de vulnérabilité sur une dépendance de runtime. Les faux positifs doivent être justifiés par une analyse technique et une durée courte. Les dépendances de développement restent suivies, avec une trajectoire explicite vers la même exigence.
- **Rédaction proposée** : « Aucun avis affectant un composant de runtime ne peut être ignoré. Une exception de développement est motivée, datée, limitée à un avis et réexaminée à chaque build ; elle n'entre pas dans le SBOM runtime. » Si des exceptions runtime sont voulues, `AGENTS.md` doit être amendé avec le niveau d'acceptation du risque.

### R12. Le fail-closed de la console mélange les domaines d'audit et les modes d'action

- **Gravité** : majeur.
- **Fichiers et sections** : `0006-console.md` D33, D34, D38 à D40 ; `0003-posture-et-garde-fous.md` D17 ; `docs/vision/capacites-defensives-et-engagement.md` section 10.1.
- **Fait** : 0006 limite correctement l'effet d'une indisponibilité de console aux actions soumises à approbation. La vision 10.1 dit plus largement que « l'action reste en suggestion ». 0003 D17 interdit toute action dès que « le journal d'audit » est indisponible, sans distinguer l'audit moteur de l'audit console. Une panne console pourrait donc arrêter les actions automatiques, contrairement à l'indépendance recherchée.
- **Recommandation** : préciser le composant requis par le mode effectif. Une panne de la console ou de son journal bloque les approbations, pas les actions automatiques dont le moteur, l'audit moteur et le connecteur restent sains. Une panne de l'audit moteur bloque les actions automatiques normales.
- **Rédaction proposée** : « Seule l'indisponibilité d'un composant requis par le mode effectif bloque ce mode. Les actions soumises à approbation restent en suggestion si la console ou son audit est indisponible. Les actions automatiques restent indépendantes de la console, sous réserve de l'audit moteur, du connecteur et de leurs garde-fous. » Amender la vision en conséquence.

### R13. L'arrêt d'urgence peut être empêché par la règle d'audit fail-closed

- **Gravité** : majeur.
- **Fichiers et sections** : `0003-posture-et-garde-fous.md` D15, D17 et D19 ; `0006-console.md` D34 et D40 ; `AGENTS.md` invariants 13 et 14.
- **Fait** : D15 exige le rollback des actions actives lors d'un arrêt d'urgence. D17 interdit toute action si l'audit est indisponible. Le rollback est lui-même une action de sécurité. Les textes ne prévoient ni priorité ni journal de secours permettant de le tracer.
- **Recommandation** : définir les rollbacks de sécurité comme des opérations d'urgence distinctes des nouvelles actions. Réserver une capacité d'audit local, permettre leur exécution sans approbation et réconcilier les traces après rétablissement. Une impossibilité d'écriture doit produire une alerte hors bande et rester visible, sans transformer le rollback en action offensive.
- **Rédaction proposée** : « Les rollbacks exigés par l'expiration, l'anti-lockout ou l'arrêt d'urgence ne sont jamais mis en file d'approbation. Ils utilisent un journal d'urgence local à capacité réservée. Leur exécution reste prioritaire sur l'indisponibilité du SIEM ou de la console ; tout défaut de traçage déclenche une alerte hors bande et un état dégradé visible. »

### R14. Le renouvellement contredit la clé d'idempotence

- **Gravité** : majeur.
- **Fichiers et sections** : `0003-posture-et-garde-fous.md` D10, D13 et D14 ; `docs/vision/glossaire.md` D20.
- **Fait** : D10 autorise un renouvellement compté comme une nouvelle action. D14 déduplique toute demande de même clé tant que l'action est active. Or la clé ne contient ni horodatage ni événement distinguant le renouvellement. Une répétition légitime serait donc traitée comme un doublon.
- **Recommandation** : créer une opération `renew` distincte, avec sa propre clé et ses propres contrôles. Une demande `create` répétée reste idempotente et ne prolonge jamais le TTL.
- **Rédaction proposée** : « `create` utilise la clé de cible et de playbook et ne modifie pas une action active. `renew` exige l'identifiant de l'action active, une demande source nouvelle et une clé `(action_id, renew, source_event_id)`. Il vérifie de nouveau l'éligibilité, le plafond cumulé et les quotas, produit un audit distinct et appelle une primitive de prolongation atomique du connecteur. »

### R15. La signature des playbooks disparaît sans amendement de la vision

- **Gravité** : majeur.
- **Fichiers et sections** : `docs/vision/capacites-defensives-et-engagement.md` section 2 ; `0003-posture-et-garde-fous.md` D5 et hypothèses ; `AGENTS.md` invariants 1 et 11.
- **Fait** : la vision décrit les playbooks comme « signés ». 0003 D5 retient un artefact versionné et une empreinte épinglée, puis renvoie la signature à une hypothèse. Un hash épinglé détecte un changement si la référence est de confiance, mais ne fournit ni auteur ni mécanisme de rotation de clé.
- **Recommandation** : soit ajouter signature, identité du signataire, rotation et vérification hors ligne, soit amender explicitement la vision et documenter la limite. Ne pas présenter un hash épinglé comme une signature.
- **Rédaction proposée si la vision est amendée** : « Les playbooks sont des artefacts versionnés, revus et identifiés par empreinte épinglée dans une configuration protégée. Cette empreinte assure l'intégrité par rapport à la référence épinglée, sans authentifier un auteur. Une signature avec rotation de clés pourra être ajoutée par un ADR ultérieur. »

### R16. Les refus et quotas peuvent produire une tempête de suggestions

- **Gravité** : majeur.
- **Fichiers et sections** : `0003-posture-et-garde-fous.md` D12 à D14 ; `0006-console.md` D2, D18 et D34 ; `AGENTS.md` invariants 6, 8 et 16.
- **Fait** : 0003 prévoit une suggestion lorsque les quotas ou la corroboration empêchent l'automatique. La déduplication ne vise qu'une action déjà active, pas les suggestions en attente. Un attaquant peut donc multiplier les événements et saturer la file d'approbation. La borne de taille des requêtes console ne crée pas un quota de suggestions.
- **Recommandation** : distinguer la télémétrie, qui ne doit pas être perdue, de la demande de réponse, qui doit être dédupliquée et agrégée. Ajouter des clés de suggestion, des quotas par cible, action, source et état `pending`, ainsi qu'un débordement agrégé.
- **Rédaction proposée** : « Une clé de suggestion inclut playbook, action et cible. Une seule suggestion ouverte existe par clé ; les occurrences suivantes incrémentent un compteur borné. Les quotas de suggestions sont distincts de ceux des actions. Le dépassement produit un événement de sécurité agrégé et un état dégradé, sans supprimer les événements de télémétrie correspondants. »

### R17. Le connecteur de blocage M1 n'est pas spécifié au niveau de ses privilèges

- **Gravité** : majeur.
- **Fichiers et sections** : `0005-decoupage-et-m0.md` D22 et O4 ; `0003-posture-et-garde-fous.md` D9 et D18 ; `0004-empreinte-et-backends.md` D8 ; `AGENTS.md` invariants 11 et 12.
- **Fait** : M1 retient une liste locale de pare-feu et une intégration netfilter sans nommer nftables ou ipset, sans préciser le composant privilégié et sans expliquer comment un leurre sans `CAP_NET_ADMIN` applique un blocage. L'écoute IPv6 du leurre est aussi absente de M0, alors que le `/128` doit être testé.
- **Recommandation** : nommer un connecteur de catalogue et l'isoler dans un service hôte minimal. Le leurre ne doit jamais recevoir la capacité réseau d'administration.
- **Rédaction proposée** : « Le connecteur `linux.netfilter.ip_block` utilise un jeu nftables dédié via un service local privilégié, distinct du leurre. Le moteur lui transmet une cible unique et un TTL sur un canal authentifié. Le service valide le catalogue et l'anti-lockout, applique le `/32` ou le `/128`, journalise et supprime l'élément à expiration. » Ajouter au jalon M1 un écouteur IPv6 isolé et les tests de rotation dans un `/64`.

### R18. Les simulateurs ouvrent une activation réelle contraire à AGENTS.md

- **Gravité** : majeur.
- **Fichiers et sections** : `0003-posture-et-garde-fous.md` D20 et O6 ; `0005-decoupage-et-m0.md` D24 ; `docs/vision/glossaire.md` O3 ; `AGENTS.md` section 3.4.
- **Fait** : 0003 permet rodage et activation après simulateur. 0005 reconnaît qu'aucun laboratoire réel n'existe. `AGENTS.md` exige pourtant des essais en laboratoire en observation avant toute activation. Le simulateur seul ne vérifie ni permissions effectives, ni limitation de débit, ni rollback réel.
- **Recommandation** : corriger 0003. Le simulateur peut autoriser la fusion du code désactivé, jamais l'activation d'un connecteur réel. L'activation reste bloquée jusqu'à un laboratoire autorisé et des preuves archivées.
- **Rédaction proposée** : « Un connecteur peut être fusionné après tests sur simulateur, mais reste désactivé. Toute activation réelle exige une campagne en laboratoire autorisé, en observation puis en exécution contrôlée, couvrant permissions, quotas, limitation de débit, rollback et anti-lockout. »

### R19. M4 dépend d'un récepteur livré en M5

- **Gravité** : majeur.
- **Fichiers et sections** : `0005-decoupage-et-m0.md` D1, D25, D26 et O5 ; `docs/vision/capacites-defensives-et-engagement.md` sections 7 et 10.1 ; `docs/plan.md` jalons M4 et M5 ; `AGENTS.md` section 3.4.
- **Fait** : le HappyPath canari de M4 exige un rappel DNS ou HTTP reçu et corrélé. Les collecteurs sont livrés en M5. L'objection O5 propose une solution sans modifier D1. Un test simulé intégralement ne satisfait pas le parcours réel demandé par `AGENTS.md`.
- **Recommandation** : avancer le cœur DNS/HTTP contrôlé avant les canaris, puis laisser les protocoles supplémentaires et l'industrialisation en M5. À défaut, modifier formellement l'ordre des jalons ou le contenu M4.
- **Rédaction proposée** : « Le cœur des collecteurs DNS et HTTP, avec corrélation, bornes et refus des rappels hors infrastructure, est livré au début de M4. M5 conserve les collecteurs LDAP, RMI et SMB, les fonctions avancées et la campagne multi-protocoles. » Ce déplacement doit être reporté dans le plan et la vision.

### R20. L'exigence d'engagement complet n'a pas le même calendrier que les jalons

- **Gravité** : majeur.
- **Fichiers et sections** : `docs/vision/capacites-defensives-et-engagement.md` section 10.1 ; `docs/plan.md` M1 à M4 ; `0005-decoupage-et-m0.md` D22 à D25 et O3 ; `0001-format-de-regle.md` D8 et objections.
- **Fait** : la vision exige un « engagement complet dès le socle », alors que les actions arrivent en M1, le tarpit en M2 et les canaris en M4. Les objections proposent de ne livrer que le modèle de données à M0 sans modifier la phrase normative.
- **Recommandation** : amender la vision pour distinguer contrat et capacité active. Déplacer toutes les capacités à M0 serait plus coûteux et mélangerait les preuves de sécurité.
- **Rédaction proposée** : « Le contrat de données, les bornes et les garde-fous d'engagement sont définis dès M0. Les actions défensives sont livrées en M1, le tarpit en M2 et les canaris avec leur réception contrôlée en M4. Aucune capacité n'est activable avant son jalon et ses preuves. »

### R21. Les affirmations M0 sur la télémétrie réelle et le SIEM sont excessives

- **Gravité** : majeur.
- **Fichiers et sections** : `docs/plan.md` D-009 et M0 ; `0005-decoupage-et-m0.md` D5, D7, D19 à D21 ; `docs/vision/capacites-defensives-et-engagement.md` section 10.1.
- **Fait** : le plan justifie le choix de CVE par de la « télémétrie réelle », alors que M0 n'écoute que sur la boucle locale avec des requêtes de test. La vision décrit la chaîne « règle -> événement -> SIEM », tandis que M0 livre un sink HTTP de test sans TLS ni authentification, le SIEM étant explicitement ultérieur.
- **Recommandation** : corriger les deux formulations. La télémétrie hostile réelle relève d'un déploiement autorisé ultérieur.
- **Rédaction proposée** : « M0 valide la chaîne règle, moteur, événement et sink de test de bout en bout. L'intégration SIEM et la collecte d'interactions hostiles relèvent de jalons ultérieurs, après durcissement et autorisation de déploiement. »

### R22. Les statuts HTTP et les pages obligatoires divergent

- **Gravité** : majeur.
- **Fichiers et sections** : `0001-format-de-regle.md` D14, D16, D18 et D24 ; `0005-decoupage-et-m0.md` D20.6.
- **Fait** : 0001 rend 400 et 404 obligatoires, mais D18 prévoit 400, 431 et 505. Or 505 ne figure pas parmi les statuts déclarables. 0005 M0 exige 400, 403 et 404. Rien ne garantit donc que chaque chemin moteur dispose de la page d'erreur prescrite.
- **Recommandation** : définir la matrice statut, condition, page requise et événement pour chaque chemin. Ajouter 505 ou retirer ce chemin de D18, puis aligner M0.
- **Rédaction proposée** : « Le schéma déclare tout statut que le moteur peut émettre. Le gate calcule l'union des statuts atteignables à partir des handlers et limites, et exige une page d'erreur pour chacun. M0 exige au minimum 400, 403, 404 et 500 ; 431 et 505 sont exigés si les chemins correspondants sont activés. » Les ressources par défaut doivent suivre la même règle de cohérence.

### R23. Les bornes de cible et d'enveloppe ne sont pas raccordées

- **Gravité** : majeur.
- **Fichiers et sections** : `0001-format-de-regle.md` D9, D14, D19 et D23, exemple 1 ; `0005-decoupage-et-m0.md` D11, D16 et D18 ; `AGENTS.md` invariant 8.
- **Fait** : l'exemple de 0001 utilise `max_target_bytes = 4096`, tandis que 0005 limite `http.target` à 2048. Cette différence peut être volontaire entre correspondance et capture, mais elle n'est ni expliquée ni testée. Les captures dynamiques de 0001 peuvent aussi faire dépasser un événement de 16 Kio si leur composition n'est pas bornée globalement.
- **Recommandation** : distinguer explicitement les trois plafonds : octets utilisés pour la correspondance, octets capturés et octets sérialisés dans l'événement. Les faire dériver de constantes communes et tester les valeurs aux limites et au-delà.
- **Rédaction proposée** : « `max_match_bytes` borne la vue de correspondance ; `max_capture_bytes` borne chaque projection ; `max_event_bytes` borne l'enveloppe complète. Toute troncature porte les tailles observée et stockée ainsi que le hash du contenu original. Le gate calcule le pire cas structurel et refuse un paquet incompatible avec l'enveloppe. »

### R24. La sémantique de correspondance laisse deux moteurs diverger

- **Gravité** : majeur.
- **Fichiers et sections** : `0001-format-de-regle.md` D11 et D12 ; `0002-stack-rust.md` D18 ; `AGENTS.md` déterminisme et Boundaries.
- **Fait** : le séparateur des en-têtes répétés est laissé « à fixer en implémentation ». La suppression des segments est seulement inspirée d'un algorithme. La casse des noms d'en-têtes, les espaces, l'ordre, les remontées au-dessus de la racine et la conservation de la barre finale ne sont pas entièrement normés.
- **Recommandation** : rendre ces vues purement spécifiées et tester des vecteurs indépendants de l'implémentation.
- **Rédaction proposée** : « Les noms d'en-têtes sont comparés en ASCII minuscule, les valeurs sont conservées dans l'ordre reçu après retrait des espaces/tabulations de bord, puis jointes par un octet LF. Aucune autre normalisation n'est appliquée. La vue de chemin applique une seule fois le décodage déclaré puis l'algorithme remove_dot_segments de RFC 3986, section 5.2.4 ; une remontée au-dessus de la racine reste à la racine et la barre finale est préservée. » Toute divergence doit produire un événement d'erreur déterministe.

### R25. Le champ `versions_fixed` de l'exemple est factuellement faux

- **Gravité** : majeur.
- **Fichiers et sections** : `0001-format-de-regle.md` D4, D5, exemple 1 et exercice d'expressivité ; `0005-decoupage-et-m0.md` O1.
- **Fait** : l'exemple indique `versions_fixed: ["2.4.50"]` pour CVE-2021-41773 et CVE-2021-42013. NVD indique que 2.4.49 est affectée par CVE-2021-41773, que le correctif 2.4.50 est incomplet, et que CVE-2021-42013 affecte 2.4.49 et 2.4.50 ([CVE-2021-41773](https://nvd.nist.gov/vuln/detail/CVE-2021-41773), [CVE-2021-42013](https://nvd.nist.gov/vuln/detail/CVE-2021-42013)).
- **Recommandation** : retirer 2.4.50 des versions corrigées, inclure 2.4.50 dans les versions affectées et ne renseigner une version de correctif complet qu'après vérification de la source éditeur ou CNA. Ajouter un test de cohérence entre CVE, versions affectées et corrigées.
- **Rédaction proposée** : « Les versions affectées et corrigées sont renseignées séparément pour chaque CVE. Une version dont le correctif est incomplet reste listée comme affectée ; les notes de fidélité décrivent le correctif partiel et les deux avis. »

### R26. La liste des dépendances M0 est à la fois incomplète et trop large

- **Gravité** : majeur.
- **Fichiers et sections** : `0002-stack-rust.md` D8, D21 et D22 ; `0005-decoupage-et-m0.md` D9, D11, D14, D16 et D19 ; `docs/plan.md` D-009.
- **Fait** : 0002 prétend lister les seules dépendances admises à M0. 0005 exige ensuite SHA-256, base64url, UUIDv7 et une canonicalisation d'enveloppe sans crate ni algorithme décidé. Le serveur HTTP du sink n'est pas couvert par hyper limité au client. À l'inverse, rustls et tokio-rustls figurent dans M0 alors que TLS est explicitement exclu et que le plan D-009 justifie ce choix par l'absence de dépendance TLS.
- **Recommandation** : déclarer les primitives réellement nécessaires, leur version et leur justification. Retirer les dépendances TLS de M0 ou les déplacer au jalon TLS. Nommer le protocole de canonicalisation, le serveur de test et le connecteur du socket Unix si la topologie R8 est retenue.
- **Rédaction proposée** : « La liste M0 comprend les primitives SHA-256, base64url et UUIDv7, ainsi que le serveur du seul sink de test et son transport. Le hash couvre une sérialisation canonique nommée et testée par vecteurs. Les dépendances rustls sont introduites au jalon TLS, sauf fonctionnalité facultative explicitement désactivée et justifiée. »

### R27. Les exclusions et le calendrier de mutation contredisent la DoD

- **Gravité** : majeur.
- **Fichiers et sections** : `0002-stack-rust.md` D25, D28 et D30 ; `AGENTS.md` section 3.3 et DoD 3.6 ; `0005-decoupage-et-m0.md` D3.
- **Fait** : 0002 exclut automatiquement tous les mutants `unviable` du score. `AGENTS.md` n'autorise que les mutants équivalents documentés et revus. Le manuel cargo-mutants indique qu'un mutant `unviable` ne compile pas et reste non concluant. Par ailleurs, une PR peut ne passer que `in-diff`, le calcul global étant reporté à `master` ou à la nuit, alors que la DoD exige global et paquet à chaque PR.
- **Recommandation** : publier séparément mutants viables, non viables, équivalents, survivants et timeouts. Ne pas assimiler `unviable` à équivalent. Pour exclure les non viables du dénominateur, amender explicitement la section 3.3 et imposer leur comptage et leur revue. Conserver le seuil global sur chaque PR ou amender explicitement la DoD avec une règle de blocage après exécution différée.
- **Rédaction proposée** : « Le score porte sur les mutants viables non équivalents ; cette définition du dénominateur est inscrite dans `AGENTS.md`. Les mutants non viables sont comptés et examinés par lot, sans être qualifiés d'équivalents. Les mutants équivalents figurent seuls dans la baseline d'exclusion. Une PR ne peut être fusionnée sans le seuil global et le seuil du paquet, sauf amendement explicite de la DoD. »

### R28. Les dépendances de wt-core et wt-fingerprint sont décrites contradictoirement

- **Gravité** : majeur.
- **Fichiers et sections** : `0002-stack-rust.md` D3, D4, D22 et D25.
- **Fait** : D3 limite `wt-core` à quelques dépendances et D4 annonce « aucune dépendance directe » pour `wt-fingerprint`. D22 montre pourtant `mutants` comme dépendance directe des deux crates. Une dépendance de mutation utilisée dans le code ne disparaît pas conceptuellement du graphe parce qu'elle est petite ou réservée aux tests.
- **Recommandation** : distinguer dépendances de runtime et outillage de développement. Isoler les attributs de mutation derrière une fonctionnalité de développement désactivée par défaut, et aligner le tableau.
- **Rédaction proposée** : « Les dépendances de runtime de `wt-core` et `wt-fingerprint` restent celles listées en D3 et D4. L'outillage de mutation est une fonctionnalité de développement facultative, jamais activée dans un binaire de production, et n'apparaît pas comme dépendance runtime directe. »

### R29. La capacité du spool et le chemin de l'erreur terminale sont indéterminés

- **Gravité** : majeur.
- **Fichiers et sections** : `0005-decoupage-et-m0.md` D18 ; `0002-stack-rust.md` D17 ; `AGENTS.md` invariants 5, 6 et 8.
- **Fait** : D18 laisse le défaut à « 64 Mio ou 100 000 événements ». Ces valeurs ne sont pas équivalentes : à 16 Kio par événement, 64 Mio représentent environ 4 096 événements maximaux. Le comportement lorsque `engine.error` ne peut plus être mis en file n'a pas de mécanisme concret, malgré l'exigence d'absence de perte silencieuse.
- **Recommandation** : fixer les deux limites, appliquer la première atteinte et prévoir un enregistrement d'urgence réservé. L'arrêt doit intervenir avant de consommer la réserve.
- **Rédaction proposée** : « La capacité effective est le minimum de la limite en octets et de la limite en événements. Les valeurs par défaut et leurs bornes configurables sont publiées. Une réserve est dédiée aux erreurs terminales ; à son seuil, le leurre cesse d'accepter de nouvelles interactions avant de perdre une preuve. Les compteurs de saturation et la trace d'urgence sont exposés hors du chemin nominal. »

### R30. Les entrées-sorties synchrones du spool n'ont pas de place dans le runtime

- **Gravité** : majeur.
- **Fichiers et sections** : `0002-stack-rust.md` D15 et D17 ; `0005-decoupage-et-m0.md` D17 et D18.
- **Fait** : 0002 interdit `spawn_blocking`, alors que 0005 exige des écritures et `fsync` synchrones dans un service asynchrone. Les deux seuils de ralentissement, file mémoire pleine puis spool plein, ne sont pas distingués clairement.
- **Recommandation** : dédier un thread ou un service d'entrées-sorties borné au spool, sans bloquer les tâches d'acceptation. Documenter les deux seuils et mesurer la latence sous `fsync`.
- **Rédaction proposée** : « Un service d'I/O dédié possède les fichiers du spool et exécute les écritures et `fsync`. Le moteur lui soumet des commandes par canal borné. Au premier seuil, l'acceptation ralentit ; à saturation du spool, elle s'arrête en fail-closed. Aucun événement n'est abandonné silencieusement. »

### R31. Le traitement chunked de M0 n'est pas décidé

- **Gravité** : majeur.
- **Fichiers et sections** : `0005-decoupage-et-m0.md` D20.5 ; `0002-stack-rust.md` D18 ; `0001-format-de-regle.md` D11 et D23 ; `AGENTS.md` invariants 1 et 5.
- **Fait** : M0 exige fragmentation et chunking, mais httparse ne décode pas les corps chunked. Aucun ADR ne dit si le moteur les rejette, les transmet bruts ou les décode, ni comment il traite `Content-Length` avec `Transfer-Encoding`.
- **Recommandation** : choisir un comportement M0 explicite. Rejeter tout corps chunké avec une réponse neutre est acceptable si le critère le prévoit. Si les règles doivent observer le corps décodé, ajouter une primitive bornée au schéma et au moteur.
- **Rédaction proposée** : « Les requêtes combinant `Content-Length` et `Transfer-Encoding`, ou utilisant un codage non supporté, sont refusées sans interprétation avec événement `input_error`. Tout décodeur chunké supporté est borné en taille, extensions et durée ; `raw` conserve les octets reçus et la vue décodée est distincte. »

### R32. La portée du déterminisme n'est pas amendée

- **Gravité** : majeur.
- **Fichiers et sections** : `AGENTS.md` invariant 7 et DoD ; `0002-stack-rust.md` D12 et D13 ; `0004-empreinte-et-backends.md` D3, D4, O2 et conséquences ; `0001-format-de-regle.md` D17 ; `docs/vision/glossaire.md` D14.
- **Fait** : 0002 introduit une entropie par session et 0004 fait dépendre l'empreinte réseau du noyau, de l'environnement et de graines. L'invariant 7 ne nomme comme exceptions que les horodatages et identifiants de corrélation. Le glossaire conserve aussi une définition plus large que les décisions proposées.
- **Recommandation** : préciser les entrées d'état et les graines, puis amender `AGENTS.md` si nécessaire. Ne pas promettre la même empreinte sur deux hôtes différents sans profil d'environnement équivalent.
- **Rédaction proposée** : « À règle, profil résolu, backend, descripteur d'environnement, état protocolaire et graine identiques, les sorties et événements sont identiques hors horodatage et identifiants. Les graines de test sont capturées. Les résultats d'empreinte ne sont comparables qu'entre environnements déclarés équivalents. »

### R33. L'anti-lockout ne couvre pas les formes équivalentes d'adresse

- **Gravité** : majeur.
- **Fichiers et sections** : `0003-posture-et-garde-fous.md` D9 et D16 ; `0006-console.md` D35 et D36 ; `AGENTS.md` invariant 12.
- **Fait** : 0003 exige une canonicalisation, mais ne nomme ni IPv4-mapped IPv6, ni multicast, ni les adresses non unicast. La liste des services essentiels et le mécanisme de déclaration des adresses d'administration restent ouverts. Une cible pourrait donc être refusée sous une forme et acceptée sous une autre.
- **Recommandation** : définir un type d'adresse unique et canonique avant tout contrôle, refuser les familles non unicast et les formes ambiguës, puis tester les représentations équivalentes. Les cibles protégées doivent être une union non réductible des listes statiques et déclarées.
- **Rédaction proposée** : « Toute cible est convertie en adresse IP canonique avant consultation anti-lockout. Les adresses non unicast, multicast, non spécifiées, de boucle locale, link-local et IPv4-mapped sont traitées selon une table normative ; les formes ambiguës sont refusées. L'anti-lockout prime sur tout quota ou approbation. »

### R34. L'identité de service console-moteur n'a pas de mécanisme d'authentification

- **Gravité** : majeur.
- **Fichiers et sections** : `0006-console.md` D8, D30 et D34 ; `0002-stack-rust.md` D12 ; `AGENTS.md` section 6 et invariant 14.
- **Fait** : 0006 exige une identité de service, sans préciser le protocole, le stockage, la rotation ou la récupération des secrets. Un cookie de session utilisateur n'authentifie pas le canal de service entre console et moteur.
- **Recommandation** : choisir un canal mutuellement authentifié ou un mécanisme local équivalent, avec secrets hors dépôt, rotation et révocation testées. Aucun jeton de service ne doit apparaître dans les journaux.
- **Rédaction proposée** : « Le canal console-moteur utilise une identité de service dédiée, authentifiée mutuellement, avec secrets référencés dans un coffre. La rotation et la révocation sont testées sans interruption non maîtrisée. Les journaux contiennent l'identifiant de clé, jamais sa valeur. » Cette décision est un prérequis M1.

### R35. Plusieurs bornes de sécurité M1 ne sont pas chiffrées

- **Gravité** : majeur.
- **Fichiers et sections** : `0006-console.md` D20, D22, D24, D30 et D42 ; `0003-posture-et-garde-fous.md` D2 et D10 ; `AGENTS.md` sections 3.4 et 3.6.
- **Fait** : les durées de session, le seuil de verrouillage, le backoff et l'expiration d'une approbation n'ont ni valeur ni intervalle normatif. Les paramètres Argon2id sont renvoyés à une calibration sans exigence chiffrée de sortie. Les tests aux limites ±1 ne sont donc pas reproductibles.
- **Recommandation** : publier pour chaque paramètre une valeur par défaut, un minimum, un maximum et son comportement de dépassement. Conserver des paramètres Argon2id mesurés sur la cible et interdire les réglages faibles.
- **Rédaction proposée** : « Les paramètres de session, verrouillage, expiration d'approbation et hachage des mots de passe sont déclarés dans la configuration normative avec défaut, bornes et tests aux limites. Toute valeur hors bornes empêche le démarrage. »

### R36. M1 ne définit pas de parcours nominal d'approbation exécutable

- **Gravité** : majeur.
- **Fichiers et sections** : `0005-decoupage-et-m0.md` D22 ; `0003-posture-et-garde-fous.md` D10, D12 et D13 ; `0006-console.md` D2 et D42 ; `AGENTS.md` section 3.4.
- **Fait** : le catalogue M1 ne contient que `ip.block`, présenté comme automatiquement éligible. Les cas dégradés produisent des suggestions, mais aucun scénario ne précise comment l'un d'eux aboutit à une approbation puis à une action réelle en laboratoire.
- **Recommandation** : ajouter un parcours de test explicite, sans créer une action fictive en production. Une recommandation manuelle ou une confiance insuffisante peut conduire à une approbation de `ip.block` sur une cible de laboratoire non protégée.
- **Rédaction proposée** : « Le critère M1 inclut suggestion, approbation, exécution, audit, expiration et rollback d'`ip.block` sur une cible de laboratoire. Le parcours automatique nominal et le parcours approuvé sont distincts ; refus et expiration sont également testés. »

### R37. La réponse aux canaris n'a pas de jalon cohérent

- **Gravité** : majeur.
- **Fichiers et sections** : `0003-posture-et-garde-fous.md` D6 ; `0005-decoupage-et-m0.md` D25 et D26 ; `AGENTS.md` invariants 13 et 16.
- **Fait** : 0003 prévoit `canary_credential_presented`. 0005 exclut de M4 toute action automatique sur canari et la renvoie vers M1/M3, déjà passés et dépourvus de ce signal. Aucun jalon ne livre le playbook correspondant.
- **Recommandation** : ajouter un incrément de réponse après la livraison du collecteur et du canari. Conserver la révocation de sessions sous approbation humaine ; ne retenir en automatique que des actions réversibles et à faible impact.
- **Rédaction proposée** : « Le jalon canari inclut le playbook de signalement et, si retenu, l'isolation temporaire d'un actif de laboratoire avec TTL et rollback. Toute révocation d'identifiant est soumise à approbation. Le HappyPath vérifie le rappel, la corrélation, l'audit et la réponse. »

### R38. La conservation et l'effacement des données ne sont décidés nulle part

- **Gravité** : majeur.
- **Fichiers et sections** : `AGENTS.md` section 8 ; `docs/vision/capacites-defensives-et-engagement.md` sections 7.5 et 10.2 ; `0005-decoupage-et-m0.md` D16 à D18 ; `0006-console.md` D41.
- **Fait** : IP, payloads, captures M5, spool, sink et audit sont conservés sans durée, règle d'accès, base de conservation ou procédure d'effacement. La vision renvoie ces points à une décision non prise. Un sink de test M0 contenant des adresses réelles aurait déjà le même angle mort.
- **Recommandation** : ajouter une décision avant toute exposition réelle et un choix minimal dès M0. Documenter par catégorie la finalité, la minimisation, la durée, les droits d'accès, la suppression, les exports et les sauvegardes. Les fixtures de laboratoire doivent être fictives ou explicitement qualifiées.
- **Rédaction proposée** : « Chaque magasin définit finalité, données, durée, accès et effacement. Le spool est purgé après acquittement et expiration du délai de reprise ; les exports et sauvegardes suivent la même politique. Les captures M5 ont une durée distincte et un accès restreint. Aucune donnée réelle n'est utilisée en CI. »

### R39. La portée mono-tenant ou multi-tenant reste ouverte

- **Gravité** : majeur.
- **Fichiers et sections** : `docs/vision/capacites-defensives-et-engagement.md` section 10.2, point 3 ; `0005-decoupage-et-m0.md` D1 et exclusions ; `0003-posture-et-garde-fous.md` D2 ; `0006-console.md` D5.
- **Fait** : la vision demande une décision, mais aucun ADR ne tranche. L'exclusion multi-leurres ou haute disponibilité de 0005 ne vaut pas exclusion du multi-tenant. La console et les connecteurs n'ont ni partition ni rôle par tenant.
- **Recommandation** : éviter d'introduire implicitement une isolation multi-tenant coûteuse. Déclarer le périmètre exact jusqu'à M5 ou ouvrir un ADR dédié avant tout identifiant de tenant.
- **Rédaction proposée** : « M0 à M5 sont limités à une organisation et à un tenant par connecteur dans un déploiement isolé. Aucun partage de données ou d'administration entre tenants n'est revendiqué. Toute extension multi-tenant exige un nouvel ADR couvrant isolation, RBAC, quotas, audit et tests. »

### R40. La génération déterministe des certificats reste non conçue

- **Gravité** : majeur.
- **Fichiers et sections** : `docs/vision/capacites-defensives-et-engagement.md` section 5.4 ; `0002-stack-rust.md` D21 ; `0004-empreinte-et-backends.md` D3, D14 et D24 ; `AGENTS.md` invariants 3, 7 et 18.
- **Fait** : la vision et 0002 exigent une génération déterministe et seedée. 0004 ne retient que des certificats synthétiques et leurs paramètres mesurés. Types de clés, numéro de série, validité, noms, algorithmes de signature, stockage de la graine et reproductibilité ne sont pas décidés.
- **Recommandation** : ouvrir une décision TLS avant toute revendication TLS, sans bloquer M0 HTTP clair. Les clés synthétiques restent hors dépôt et ne sont jamais des secrets réels.
- **Rédaction proposée** : « Le profil TLS déclare les algorithmes, le format des noms, les règles de numéro de série et de validité, ainsi que le générateur déterministe. Deux générations depuis la même graine produisent les mêmes octets ; la graine et les clés restent hors dépôt. Toute variation d'environnement modifie le certificat sans modifier les marqueurs produit. »

### R41. Les noms de backends et l'identité du profil divergent

- **Gravité** : mineur.
- **Fichiers et sections** : `0004-empreinte-et-backends.md` D1, D5 et D27 ; `0005-decoupage-et-m0.md` D9.
- **Fait** : 0004 utilise `podman_container`, `native_process` et `vm` ; 0005 utilise `container`, `native` et `vm`. L'événement ne porte pas le `profile_digest`, alors que 0004 adresse les profils par empreinte et exige une calibration liée à ce profil.
- **Recommandation** : utiliser un enum commun et ajouter l'empreinte du profil résolu à l'événement.
- **Rédaction proposée** : « `environment.backend` vaut `podman_container`, `native_process` ou `vm`. `environment.profile_id` et `environment.profile_digest` identifient le profil résolu ; ce dernier est repris dans le rapport de calibration. »

### R42. Les sondes de calibration ne distinguent pas l'applicable du non applicable

- **Gravité** : mineur.
- **Fichiers et sections** : `0004-empreinte-et-backends.md` D14, D19, D20 et D30.
- **Fait** : D19 et D20 semblent exiger TLS et toutes les sondes pour tous les profils, y compris un profil HTTP clair. Un contrôle TLS non applicable pourrait faire échouer le niveau ou, pire, conduire à revendiquer une couverture TLS inexistante.
- **Recommandation** : ajouter une matrice de contrôles requis, applicables et non applicables, avec justification liée aux capacités du profil. Les marqueurs produit restent obligatoires.
- **Rédaction proposée** : « Le niveau n'est calculé que sur les contrôles applicables. Un contrôle non applicable porte `not_applicable` et un motif. Il ne contribue ni au succès ni à un écart de fidélité, et ne permet aucune revendication TLS. »

### R43. Les plafonds de délai ne sont pas présentés comme une intersection

- **Gravité** : mineur.
- **Fichiers et sections** : `0001-format-de-regle.md` D17 et D22.
- **Fait** : une transition peut déclarer jusqu'à 10 000 ms, tandis que le budget par requête par défaut plafonne à 5 000 ms. Ce n'est pas nécessairement une contradiction si le budget effectif est le minimum, mais la règle seule peut donner l'impression qu'un délai de 10 000 ms sera honoré.
- **Recommandation** : expliciter la formule effective et tester 5 000/5 001 ms avec le profil par défaut.
- **Rédaction proposée** : « Le délai appliqué est borné par le minimum du délai de règle, du budget restant par requête et du budget de session. Aucun délai ne retarde l'émission de l'événement. Le gate signale, sans nécessairement refuser, un délai de règle supérieur au profil par défaut. »

### R44. La plateforme de référence de mutation diffère entre ADR

- **Gravité** : mineur.
- **Fichiers et sections** : `0005-decoupage-et-m0.md` D3 ; `0002-stack-rust.md` D28 et D31.
- **Fait** : 0005 retient WSL2 comme environnement de référence pour la mutation, tandis que 0002 place le calcul cargo-mutants sur Ubuntu CI et traite WSL2 comme validation locale. Les mutants de temps, de socket ou de système peuvent différer.
- **Recommandation** : désigner une seule référence d'acceptation et le rôle de l'autre plateforme.
- **Rédaction proposée** : « Le rapport de mutation d'acceptation est produit sur l'image Ubuntu CI épinglée. WSL2 sert de validation locale et de test de portabilité ; toute différence de mutants y est examinée, sans moyenne entre plateformes. »

### R45. La date `occurred_at` est ambiguë pour les interactions différées

- **Gravité** : mineur.
- **Fichiers et sections** : `0005-decoupage-et-m0.md` D9 et D17 ; `0001-format-de-regle.md` D17 ; `0004-empreinte-et-backends.md` D28.
- **Fait** : 0005 définit `occurred_at` comme la clôture de l'interaction. Or 0001 et 0004 exigent l'émission de l'événement avant le délai de comédie. Si la clôture désigne la fermeture réseau après un délai ou un tarpit, `emitted_at >= occurred_at` peut devenir impossible à satisfaire.
- **Recommandation** : distinguer décision logique et fermeture de transport.
- **Rédaction proposée** : « `occurred_at` marque la fin du parsing de la requête et la décision d'émission. `emitted_at` marque la mise en file effective et lui est postérieur. La fermeture réseau peut être portée par un champ distinct si nécessaire. »

### R46. Le glossaire reste partiellement obsolète après les décisions proposées

- **Gravité** : mineur.
- **Fichiers et sections** : `docs/vision/glossaire.md` D2, D7, D16, D20, D21, D28, D32, D36, D39, D44 et D49 ; `0001` à `0006`.
- **Fait** : plusieurs entrées renvoient encore au choix de MSRV, aux outils SCA, au contrat backend, à l'interrupteur, aux profils ou aux TTL comme à des questions ouvertes. Les ADR proposent désormais des réponses ou des hypothèses explicites.
- **Recommandation** : mettre à jour le glossaire dans le changement d'acceptation, en distinguant ce qui est décidé de ce qui reste une hypothèse. Ne pas transformer une valeur proposée en valeur vérifiée.
- **Rédaction proposée** : « Chaque entrée renvoie à l'ADR et à son statut. Une hypothèse reste marquée comme telle jusqu'à sa preuve ; une question résolue ne figure plus dans les points ouverts. »

### R47. Le glossaire définit une idempotence incompatible avec l'audit des doublons

- **Gravité** : mineur.
- **Fichiers et sections** : `docs/vision/glossaire.md` D20 ; `0003-posture-et-garde-fous.md` D14.
- **Fait** : le glossaire affirme qu'une répétition ne produit « ni effet supplémentaire ni duplication d'audit ou de rollback ». 0003 D14 journalise chaque doublon avec la décision `deduplicated`.
- **Recommandation** : conserver la trace de chaque tentative, indispensable à l'audit, et corriger la définition. L'idempotence porte sur l'effet, pas sur la suppression des observations.
- **Rédaction proposée** : « Une opération répétée avec la même clé ne produit ni effet ni rollback supplémentaire. Chaque tentative est néanmoins auditée, y compris comme doublon dédupliqué ; seule l'action initiale conserve son effet. »

### R48. Le relevé de versions externes n'est pas une preuve reproductible

- **Gravité** : mineur.
- **Fichiers et sections** : `0002-stack-rust.md` D22 et D26.
- **Fait** : le tableau indique notamment rustls 0.23.47, tokio 1.54.1, hyper 1.7.0 et rand_chacha 0.10.1 comme observés. Les pages consultées affichent respectivement rustls 0.23.46, tokio 1.55.1, hyper 1.13.1 et rand_chacha 0.10.0 : [rustls](https://crates.io/crates/rustls), [tokio](https://crates.io/crates/tokio), [hyper](https://crates.io/crates/hyper) et [rand_chacha](https://crates.io/crates/rand_chacha). Cela ne prouve pas que toutes les anciennes versions ont disparu, mais le relevé « observé » n'est pas cohérent avec ces pages à la date indiquée.
- **Recommandation** : supprimer les affirmations d'observation non accompagnées d'un lockfile. Générer le lockfile, vérifier chaque version avec l'outil de la chaîne et archiver ses hashes. La version retenue doit être compatible avec MSRV 1.101.0.
- **Rédaction proposée** : « Les versions sont des minima ou des versions candidates. La version d'acceptation est celle du `Cargo.lock`, vérifiée par `cargo metadata --locked`, accompagnée des hashes et du SBOM. Aucune mention de version courante ne remplace cette preuve. »

### R49. L'exercice de validation de 0001 n'est pas rejouable

- **Gravité** : mineur.
- **Fichiers et sections** : `0001-format-de-regle.md` section « Exercice d'expressivité », exemples 1 et 2 ; `AGENTS.md` DoD et section 4.
- **Fait** : les exemples sont dits validés avec Python `jsonschema 4.26.0`, mais le dépôt ne contient ni le schéma ni les fixtures positives et négatives, ni la commande. L'assertion n'est pas nécessairement fausse, mais elle n'est pas vérifiable dans le dépôt.
- **Recommandation** : marquer cette preuve comme externe et non rejouable, puis faire de la création du schéma et des fixtures un prérequis M0. Ajouter des cas négatifs pour bornes, propriétés inconnues, statuts et niveaux de fidélité.
- **Rédaction proposée** : « Les exemples sont des exercices documentaires jusqu'à l'ajout du schéma et des fixtures. La validation reproductible utilise un outil et une commande épinglés ; toute affirmation de passage renvoie aux artefacts du dépôt. »

### R50. L'énumération des décisions omet `deduplicated`

- **Gravité** : mineur.
- **Fichiers et sections** : `0003-posture-et-garde-fous.md` D3 et D14.
- **Fait** : D3 énumère les décisions possibles sans `deduplicated`, alors que D14 impose de journaliser chaque doublon avec cette valeur. Le schéma d'audit ne peut pas satisfaire les deux textes sans qualification supplémentaire.
- **Recommandation** : ajouter la valeur à l'énumération ou distinguer explicitement décision métier et événement de cycle de vie. La première solution est la plus simple.
- **Rédaction proposée** : « Les décisions comprennent `allowed`, `denied`, `suggested`, `observed`, `deduplicated`, `expired`, `rolled_back` et `failed`. Les événements de cycle de vie sont distingués des décisions par un champ `record_kind`. »

### R51. Les valeurs TTL et quotas produisent une protection plus courte que le plafond affiché

- **Gravité** : mineur.
- **Fichiers et sections** : `0003-posture-et-garde-fous.md` D10 et D13 ; `0005-decoupage-et-m0.md` D3.
- **Fait** : avec le TTL par défaut de 900 secondes, quatre actions sur 24 heures permettent au plus une heure de blocage, et non le plafond cumulé de quatre heures. Ce dernier n'est atteignable qu'avec le TTL maximal d'une heure. Après quatre actions, aucun renouvellement n'est possible même si le plafond cumulé n'est pas atteint.
- **Recommandation** : documenter l'interaction ou modifier les valeurs. Les hypothèses peuvent rester provisoires, mais le comportement attendu doit être calculable et testé.
- **Rédaction proposée** : « Le nombre d'actions et le plafond cumulé s'appliquent conjointement. Avec les défauts, la durée cumulée maximale est de 3 600 secondes ; le plafond de 14 400 secondes n'est atteignable qu'avec un TTL de 3 600 secondes. Les tests vérifient chaque borne indépendamment. »

### R52. Les statuts et les arbitrages ne permettent pas encore une acceptation propre

- **Gravité** : mineur.
- **Fichiers et sections** : `docs/adr/README.md` processus et index ; en-têtes de `0001` à `0006` ; `0000-gabarit.md` section « Points contestés et objections ».
- **Fait** : l'index indique « En rédaction », absent de la liste des statuts, tandis que les ADR indiquent « Proposé ». Plusieurs sections contiennent des objections sans arbitrage. Le gabarit demande précisément des objections avec arbitrage de l'orchestrateur. Les accepter en l'état déplacerait les décisions non tranchées dans des documents supposés normatifs.
- **Recommandation** : aligner les statuts et consigner l'arbitrage de chaque objection avant passage à « Accepté ». Les documents contredits doivent être mis à jour dans le même changement, comme l'exige le README.
- **Rédaction proposée** : « Chaque objection porte une décision, son auteur, sa date et le renvoi à la section corrigée. Une objection non arbitrée maintient l'ADR au statut Proposé. »

### R53. Les documents de mise en œuvre restent désynchronisés des ADR

- **Gravité** : mineur.
- **Fichiers et sections** : `AGENTS.md` sections 4, 6 et 8 ; `docs/plan.md` ; conséquences de `0001`, `0002`, `0003`, `0005` et `0006`.
- **Fait** : le tableau de commandes de `AGENTS.md` reste « à compléter » alors que 0002 définit la chaîne Rust. Le skill `cve-to-rule` et `SECURITY.md` sont absents. Les répertoires `schema`, `rules`, `decoys`, `engine`, `tools` et `playbooks` restent à créer. Les pointeurs `AGENT.md` et `CLAUDE.md` existent, mais leur conformité à la règle de non-duplication doit être vérifiée à l'acceptation. La DoD exige la mise à jour documentaire dans la PR.
- **Recommandation** : produire une liste de conséquences documentaires lors de chaque acceptation. Ajouter les commandes build, test, mutation, SCA, SBOM et lint, ainsi que le processus de divulgation avant tout déploiement réel. Vérifier que les pointeurs restent sans règle propre.
- **Rédaction proposée** : « L'acceptation d'un ADR comprend la mise à jour de l'index, du glossaire, du plan et des commandes. Les pointeurs renvoient à `AGENTS.md` sans règle propre ; le skill dérive du schéma ; `SECURITY.md` est requis avant exposition réelle. »

### R54. Trois formulations mineures créent des ambiguïtés évitables

- **Gravité** : mineur.
- **Fichiers et sections** : `0004-empreinte-et-backends.md` D25 ; `docs/vision/glossaire.md` D41 ; `0003-posture-et-garde-fous.md` D21.
- **Fait** : D25 contient « plus au moins trente observations p0f ». Le glossaire intitule D41 « RL rouge » tout en reconnaissant que le sigle n'est pas développé. D21 dit « adresse IPv4 seule », ce qui peut être lu comme une restriction de famille plutôt que comme une cible unique.
- **Recommandation** : écrire « ainsi qu'au moins trente observations p0f par profil », remplacer « RL rouge » par « Ligne rouge » et écrire « adresse IPv4 unique en `/32` ». Ces corrections n'altèrent pas les décisions.

## Synthèse

| Gravité | Nombre |
|---|---:|
| Bloquant | 8 |
| Majeur | 32 |
| Mineur | 14 |
| Total | 54 |

Avis de revue : **défavorable à l'acceptation du lot en l'état**. Les huit blocages portent sur les contrats centraux, la preuve de fidélité, l'audit et la topologie M0. Les corrections doivent être arbitrées avant acceptation, puis reportées dans les documents contredits selon le processus du dépôt.

## Points qu'un humain doit trancher

L'orchestrateur doit arbitrer toutes les objections, mais les choix suivants relèvent particulièrement d'une décision humaine de produit, de risque ou de calendrier :

1. **Calibration de M0** : soit financer et exiger la campagne nmap/p0f avant validation, soit assumer explicitement une préversion non conforme à la DoD. La seconde option exige un amendement de `AGENTS.md`, une interdiction d'exposition et une date de levée.
2. **Garantie d'audit** : soit amender l'invariant 14 vers une falsification détectable avec authentification et ancrage externes, soit maintenir « infalsifiable » et financer le mécanisme externe ou matériel nécessaire avant toute action.
3. **Calendrier des callbacks** : avancer le cœur DNS/HTTP avant M4, comme recommandé, ou modifier le contenu et l'ordre des jalons. Cette décision conditionne le HappyPath canari.
4. **Politique d'engagement** : confirmer que la révocation de sessions reste soumise à approbation et que l'automatique est limité aux actions réversibles à faible impact. Confirmer aussi l'amendement de la vision sur le contrat dès M0 et les capacités progressives.
5. **Périmètre tenant** : confirmer le choix mono-organisation et mono-tenant par connecteur jusqu'à M5, ou ouvrir un ADR multi-tenant avant toute implémentation d'identifiants de tenant.
6. **Conservation des données** : fixer les durées, accès, exports et effacements applicables aux journaux, payloads, spool et captures, avec validation juridique appropriée avant exposition réelle.

Les autres constats ont une recommandation technique directement applicable et ne nécessitent pas de nouveau choix produit, sous réserve de l'arbitrage normal de l'orchestrateur.