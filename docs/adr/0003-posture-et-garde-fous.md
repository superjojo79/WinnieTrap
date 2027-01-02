# 0003 — Posture de défense active et garde-fous

- Date : 2026-12-30
- Statut : Accepté (orchestrateur, 2026-12-30, après revue croisée T-008 et arbitrage A-01 à A-54) ; confirmé par le propriétaire du dépôt le 2027-01-01 (#11)
- Décideur : orchestrateur (mandat du 2026-12-30)
- Rédacteur : agent `adr_posture` (DeepSeek V4.1 Flash 1214), tâche T-003
- Relecture : revue croisée T-008 du 2026-12-30, corrections intégrées le 2026-12-30
- Remplace : aucun
- Remplacé par : aucun

## Contexte

Faits et contraintes :

- Invariants 10 à 15 de [AGENTS.md](../../AGENTS.md) : défense uniquement, catalogue fermé et refus par défaut, anti-lockout, réversibilité, audit, crédibilité de l'engagement. Leur mise en œuvre exécutable relève de la politique et des garde-fous décrits en section 4 de la [vision](../vision/capacites-defensives-et-engagement.md).
- Invariant 13 actuel : « Toute action automatique est réversible, bornée dans le temps (TTL) et annulée à expiration. Une action destructive ou à fort rayon d'impact exige une approbation humaine. Le mode par défaut est l'observation ou la suggestion, jamais l'action automatique. »
- La vision, section 10.1 (arbitrage du 2026-12-30), inverse la posture de référence : automatique large sous garde-fous pour toute action réversible du catalogue, approbation humaine pour le reste ; le blocage d'IP automatique repose sur un seul signal, un événement d'attaque applicatif observé sur un échange établi ; les signaux usurpables et les simples connexions ne déclenchent rien ; les leurres UDP restent en suggestion. La vision exige un ADR avant tout amendement d'AGENTS.md (et D-006 rappelle que l'invariant 13 reste en vigueur jusque-là).
- Points ouverts par la vision 10.2, item 8, que cet ADR referme : durée du TTL, quotas, procédure de déblocage, protection des IP de la console, du moteur et du SIEM.
- Cadre d'orchestration : D-006, D-007 (JSON validé par JSON Schema 2020-12), D-008 et D-011 (noyau pur et synchrone `wt-core`, aucune I/O, temps et aléas injectés), D-012, jalons M0 (observation seule) et M1 (blocage d'IP automatique et console).
- Revue croisée T-008 et arbitrage du 2026-12-30 (`arbitrage-2026-12-30.md`, A-04, A-06, A-09, A-12 à A-18, A-33, A-37, A-50, A-51, A-54) intégrés au présent texte.
- Tension documentaire assumée : la vision 4.3 écrit « corroborer plusieurs signaux ; ne jamais condamner sur une seule IP » alors que la vision 10.1 retient « un seul signal suffit ». Le présent ADR tranche au profit de 10.1, en restreignant strictement ce qu'est un signal éligible (D6 à D12), et signale la contradiction en section « Points contestés ».

## Décision

### Posture, modes et activation

D1. À l'installation, toute action est en mode observation, sans exception : aucun appel à un connecteur n'est émis tant qu'une activation explicite n'a pas eu lieu pour l'action concernée. La posture cible après rodage est l'automatique pour les actions du catalogue déclarées éligibles (D4, D5) et la suggestion pour toutes les autres.

D2. Trois modes par action de catalogue, surchargeables par connecteur ou par playbook uniquement dans le sens restrictif (un playbook peut restreindre observation < suggestion < automatique, jamais élargir) :

| Mode | Effet | Trace |
| --- | --- | --- |
| `observation` (dry-run) | La décision est évaluée et journalisée, y compris la cible et l'action qui aurait été exécutée ; rien n'est appelé chez le connecteur. | Décision `observed` ou `denied` avec motif et identifiant de corrélation. |
| `suggestion` | L'action attend une approbation humaine. Sans décision dans le délai, elle est refusée. Une approbation est un jeton lié à l'action, à la cible et à l'empreinte de la preuve, à usage unique et expirant. | Décision `suggested`, puis approbation ou `expired` ; compteur d'occurrences (D22). |
| `automatique` | Exécution sans intervention humaine, uniquement pour une action éligible, dans les limites de TTL, quotas, cadence et idempotence. | Décision `allowed`, intention écrite avant l'appel, résultat, vérification, `expired` ou `rolled_back`. |

D3. Chaque décision ou événement de cycle de vie produit exactement un enregistrement typé, distingué par `record_kind` (`decision` ou `lifecycle_event`). Les valeurs de décision sont fermées : `allowed`, `denied`, `suggested`, `observed`, `deduplicated`, `expired`, `rolled_back`, `failed` (A-50). L'enregistrement porte : identifiant de décision, identifiant d'événement source, identifiant d'action, mode effectif, motif normalisé (code d'énumération), cible canonique, fenêtre de validité, acteur. La fonction qui calcule ce résultat est pure, synchrone, sans horloge ni aléa propres, et vit dans `wt-core`.

### Catalogue d'actions

D4. Le catalogue est fermé et refusé par défaut : toute action non déclarée, tout paramètre hors schéma, tout appel d'API hors opération déclarée est refusé avant toute I/O. Chaque entrée déclare au minimum les champs suivants (noms et clés en anglais, validation JSON Schema 2020-12, propriétés additionnelles interdites) :

| Champ | Contenu |
| --- | --- |
| `action_id` | Identifiant stable, `WT-A-<connecteur>-<verbe>`, immuable. |
| `catalog_version` | Version de l'entrée et du catalogue. |
| `connector` | Connecteur actionneur (`wazuh`, `entra`, `azure`, `windows`, `fortinet`, `linux.netfilter`...). |
| `operation` | Opération déclarée du connecteur, unique dans son espace de noms. |
| `target_type` | Type de cible (`ip_address`, `account_id`, `session_id`, `device_id`, `host`, `token_id`...). |
| `parameters_schema` | JSON Schema des paramètres, fermé, avec bornes explicites (listes, tailles, durées). |
| `effects` | Liste des changements d'état visés, formulée pour être vérifiable. |
| `impact` | `minimal`, `moderate`, `high`, `critical`. |
| `reversibility` | `auto_revertible`, `not_auto_revertible`, `irreversible`. |
| `approval` | `none` ou `required`. |
| `automatic_eligible` | Booléen ; vrai seulement si `impact` vaut `minimal` ou `moderate`, `reversibility` vaut `auto_revertible`, `approval` vaut `none`. Le gate refuse toute combinaison contraire. |
| `ttl_min_s`, `ttl_default_s`, `ttl_max_s` | Bornes de durée ; absentes pour une action non expirante, ce qui interdit l'éligibilité. |
| `renewable` | Autorise ou non la prolongation par l'opération `renew` (D14). |
| `idempotency_key` | Expression canonique de la clé (D14). |
| `verification` | Sonde en lecture seule et état attendu pour confirmer l'effet. |
| `rollback` | Opération et vérification d'annulation ; obligatoire si `automatic_eligible`. |
| `preconditions` | Conditions vérifiées avant action (état courant, capacités du connecteur). |
| `rate_limits` | Quotas propres à l'action ; ne peuvent que resserrer les plafonds globaux (D13). |
| `audit_fields` | Champs d'audit propres à l'action, en plus du socle obligatoire (D19). |

Une révocation de session ou de jeton est déclarée `approval = required` et `reversibility = not_auto_revertible` : l'expiration de l'effet ne restaure pas la session, une compensation éventuelle est une nouvelle session ou une procédure métier, jamais un rollback (A-09).

D5. Une entrée du catalogue et son playbook suivent le cycle d'une règle : proposition, tests, gate, revue humaine, jamais d'auto-fusion. Catalogue et playbooks sont des artefacts versionnés, revus, identifiés par empreinte épinglée dans une configuration protégée ; une entrée absente, modifiée hors de l'empreinte épinglée, invalide au schéma ou sans rollback déclaré est ignorée et l'action refusée. L'empreinte assure l'intégrité par rapport à la référence épinglée, sans authentifier un auteur ; la signature cryptographique avec rotation de clés est reportée à un ADR ultérieur et n'est pas revendiquée (A-15).

### Événement d'attaque applicatif éligible

D6. Un événement est dit « attaque applicative en échange établi » et peut seul fonder un blocage d'IP automatique s'il satisfait simultanément toutes les conditions suivantes :

1. Il est émis par une règle ou un leurre sur le flux applicatif, avec un identifiant de règle, un `session_id` et une classification défensive fermée portée par le champ distinct `defense_classification` de l'enveloppe `wt.event/0.2` définie avant M1 (A-03) : `exploit_attempt`, `canary_credential_presented`, `malicious_request_matched`. Le mapping observation vers classes défensives est normatif.
2. Le transport l'atteste : soit le leurre a observé le handshake TCP mené à terme sur le socket émetteur, soit le leurre a fait aboutir une session authentifiée dont l'échange applicatif s'est poursuivi. La preuve est portée par `transport_evidence`, produite par le leurre et non déductible du contenu reçu.
3. L'attaque est caractérisée par une règle déclarée (tentative d'exploit sur un chemin émulé, identifiant canari présenté, requête malveillante reconnue par la règle), et non par une heuristique générique d'échec, de volume ou de code de retour.
4. L'adresse source retenue est l'adresse pair du socket observé par le leurre, telle quelle. Aucun en-tête (`X-Forwarded-For`, `Forwarded`, `Host`...), aucun champ de payload, aucun indice DNS ou géographique n'est utilisé comme cible.
5. La cible est une action de blocage d'IP déclarée dans le catalogue, avec `automatic_eligible = true`.

La classification `canary_credential_presented` suit ce même régime de preuve ; le playbook de réponse canari reste en suggestion avec approbation pour toute révocation d'identifiant ou de session, une isolation temporaire d'actif de laboratoire restant réversible à TTL (A-06, A-37).

D7. Ne sont jamais éligibles à un blocage automatique, et restent au mieux en suggestion : une simple connexion, un handshake TCP seul, un scan de ports, une erreur de protocole, une requête malformée, une page inexistante ou un 404, une tentative d'authentification avec un identifiant non-canari, une interaction de tarpit sans classification d'attaque, un signal DNS, UDP, ICMP ou d'un collecteur d'interactions entrantes, une alerte de SIEM, d'EDR ou de réputation non adossée à l'événement défini en D6, un événement expiré, rejoué ou non corrélé à une session établie. Un événement reçu par un canal différent du socket du leurre ne peut pas produire de blocage automatique.

D8. Les leurres UDP (DNS, NTP, SNMP et tout protocole sans établissement vérifiable du chemin retour) restent en suggestion ou en observation pour toute action réseau. Leur télémétrie est conservée intégralement ; seule l'action automatique est exclue, parce que l'adresse source d'un datagramme est usurpable. Les collecteurs d'interactions entrantes sont exclus de la même manière, y compris en HTTP, conformément à la vision 7.4.

### Portée, durée et limites du blocage d'IP

D9. Le blocage d'IP automatique porte sur une liste dédiée au blocage temporaire (liste ou ensemble distinct de la politique de filtrage permanente du connecteur), ne modifie jamais une règle de politique existante, et n'emploie que des entrées dynamiques expirantes quand le connecteur le permet. La cible est une adresse canonique unique (D16) : IPv4 en /32, IPv6 en /128. Aucun préfixe plus large, aucun /64, aucune plage n'est bloqué automatiquement, sur aucun connecteur. La durée est appliquée côté cible quand le connecteur l'offre (délai d'expiration natif) et réconciliée par le moteur ; si le connecteur ne sait pas expirer seul, l'action n'est pas déclarée éligible. Pour M1, le connecteur de blocage est nommé `linux.netfilter.ip_block` : jeu nftables dédié, géré par un service local privilégié distinct du leurre, canal authentifié, cible unique et TTL ; le service revérifie le catalogue et l'anti-lockout, applique le /32 ou le /128, journalise et supprime l'élément à expiration. Le leurre ne reçoit jamais de capacité réseau d'administration. Un ADR dédié (T-011) précède toute implémentation ; le jalon M1 ajoute un écouteur IPv6 isolé pour tester le /128 et la rotation dans un /64 (A-17).

D10. TTL court : 900 s par défaut, 3600 s au maximum, valeur par action dans ces bornes ; la prolongation est l'opération `renew` distincte (D14), permise seulement si `renewable = true`. Le nombre d'actions et le plafond cumulé de 14 400 s s'appliquent conjointement : avec les défauts (900 s, 4 actions par 24 h), la durée cumulée maximale est de 3 600 s ; 14 400 s n'est atteignable qu'avec un TTL de 3600 s. Chaque borne est testée séparément (A-51). Au-delà, seule une suggestion avec approbation est possible. Hypothèse : ces valeurs numériques seront recalibrées en laboratoire au jalon M1 ; seules les règles de conception (TTL court, plafond, renouvellement compté) sont engageantes.

D11. Un blocage expiré ou annulé est retiré et le retrait est vérifié par la sonde de `verification` ; un retrait non confirmé déclenche une alerte, des tentatives bornées, puis une escalade tracée. Un échec de rollback n'est jamais silencieux.

D12. Protection contre le blocage d'un tiers : avant toute action automatique, la politique vérifie, dans l'ordre, la liste anti-lockout (D16), l'appartenance de la source à une liste d'infrastructure partagée déclarée (sorties NAT connues, proxys, CDN, plages cloud, Tor de sortie), et la dispersion de la source (une même adresse produisant des événements éligibles sur des règles ou des leurres sans lien dans une fenêtre courte). Si l'un de ces contrôles est positif ou indéterminable, l'action est dégradée en suggestion (régie par D22), jamais exécutée automatiquement. Ces contrôles réduisent le risque sans l'annuler : une machine compromise, un botnet ou un proxy peut présenter un échange TCP établi depuis l'adresse d'un tiers ; ce résidu est assumé et borné par le TTL court, les quotas et la procédure de déblocage (D18).

### Quotas, cadence, idempotence, suggestions

D13. Quotas initiaux (hypothèse à calibrer en M1), appliqués par le moteur avant tout appel de connecteur :

- par cible : 1 action active à la fois pour un même couple action et cible, 4 nouvelles actions par 24 h glissantes ;
- par acteur source : compartiment `/32` en IPv4 et `/64` en IPv6 pour le comptage (la cible bloquée reste /32 ou /128) afin qu'une rotation dans un /64 ne contourne pas les quotas ;
- par action : 10 par minute, 120 par heure ;
- globaux : 200 actions actives simultanément, 30 nouvelles par minute, 2 000 par jour ;
- un `renew` compte comme une nouvelle action pour les quotas et le plafond cumulé ;
- les quotas de suggestions sont distincts de ceux des actions (D22) ;
- dépassement d'un quota : l'action n'est pas exécutée, la décision est `denied` avec motif `quota_exceeded` et, si la cible reste pertinente, une suggestion est émise selon D22. Aucune file d'attente d'actions en retard.

D14. Idempotence : l'opération `create` utilise la clé hash d'une forme canonique (acteur, opération, cible, paramètres bornés) sans horodatage ni identifiant d'événement ; une seconde demande de même clé sur une action active n'émet aucun nouvel appel, rattache l'événement à l'action existante et journalise `deduplicated`, et `create` ne prolonge jamais le TTL. La prolongation est l'opération `renew` distincte, de clé `(action_id, renew, source_event_id)` : elle exige un identifiant d'action active et un événement source nouveau, refait tous les contrôles d'éligibilité, de plafond cumulé et de quotas, produit un audit distinct et appelle une primitive de prolongation atomique du connecteur (A-14). Un état inconnu du connecteur (timeout, réponse ambiguë) est réconcilié par la sonde de vérification avant toute nouvelle tentative ; sans réponse concluante, aucune réémission automatique et alerte. L'annulation est elle-même idempotente.

D22. Suggestions : la clé d'une suggestion est `(playbook, action, cible)`. Une seule suggestion ouverte existe par clé ; les occurrences suivantes incrémentent un compteur borné au lieu de créer de nouvelles entrées. Les quotas de suggestions sont distincts de ceux des actions (par clé, par cible, par action et par état `pending`, valeurs initiales marquées hypothèse à calibrer en M1). Le dépassement produit un événement de sécurité agrégé et un état dégradé visible, sans supprimer ni retarder les événements de télémétrie correspondants (A-16).

D15. L'interrupteur d'arrêt global existe sous trois formes équivalentes et hiérarchiques : global, par connecteur, par action. Son engagement est lu à chaque décision, avant tout appel. Engage, il annule l'exécution de toute action en cours de planification, refuse les suggestions en attente, et déclenche le rollback de toutes les actions automatiques actives. Le réarmement est explicite, journalisé et ne peut être effectué que par un humain. L'état est stocké hors du processus des leurres, lisible même si le moteur est en échec, et un état illisible ou corrompu est interprété comme engagé. Un arrêt d'urgence local (fichier ou commande sur le moteur) doit fonctionner sans le SIEM ni la console. Les rollbacks déclenchés par l'arrêt d'urgence sont des opérations d'urgence : jamais en file d'approbation, prioritaires sur l'indisponibilité du SIEM ou de la console, tracés par le journal d'urgence local (D19, A-13).

### Anti-lockout, fail-closed, audit

D16. Toute cible est convertie en adresse IP canonique avant toute consultation anti-lockout. Une table normative traite les adresses non unicast, multicast, non spécifiées, de boucle locale, link-local et IPv4-mapped ; les formes ambiguës sont refusées. La liste anti-lockout est immuable et non configurable en retrait ; la configuration ne peut qu'y ajouter des entrées, et les cibles protégées forment l'union non réductible des listes statiques et déclarées. L'anti-lockout prime sur tout quota et sur toute approbation : une cible protégée est refusée dans tous les modes, y compris en automatique et avec approbation humaine, l'administrateur devant agir par un autre outil. Elle comprend au minimum : boucle locale (`127.0.0.0/8`, `::1`), adresse non spécifiée et diffusée, link-local (`169.254.0.0/16`, `fe80::/10`) et métadonnées cloud (`169.254.169.254`), multicast, adresses des hôtes du moteur, des leurres, des collecteurs, du SIEM, de la console et de la file d'approbation, adresses de sortie des connecteurs, hôtes d'administration et de saut, DNS, passerelles, contrôleurs de domaine, ainsi que les plages internes déclarées comme essentielles. Les adresses du moteur, du SIEM et de la console sont chargées depuis une configuration scellée avec le déploiement et doublées d'un ensemble de secours par défaut ; une liste absente ou illisible n'assouplit rien et bloque l'action (A-33).

D17. Fail-closed : seule l'indisponibilité d'un composant requis par le mode effectif bloque ce mode (A-12). Schéma ou catalogue invalide, politique illisible, liste anti-lockout indisponible, interrupteur dans un état incertain, connecteur en échec, réponse ambiguë, vérification non concluante, audit moteur indisponible ou plein, horloge non fiable au-delà d'un seuil déclaré : l'action concernée n'est pas exécutée, un événement d'erreur est émis, la suggestion éventuelle est conservée sans exécution. Une panne de la console ou de son journal ne bloque pas les actions automatiques, indépendantes de la console sous réserve de l'audit moteur, du connecteur et des garde-fous ; elle laisse les approbations en suggestion. Une panne de l'audit moteur bloque les actions automatiques normales. L'audit est écrit avant l'appel (intention) et après (résultat) ; un audit non écrit interdit l'appel. Les rollbacks exigés par l'expiration, l'anti-lockout ou l'arrêt d'urgence ne passent jamais en file d'approbation : ils disposent d'un journal d'urgence local à capacité réservée, restent prioritaires sur l'indisponibilité du SIEM ou de la console, sont réconciliés après rétablissement, et tout défaut de traçage déclenche une alerte hors bande et un état dégradé visible (A-13).

D18. Procédure de déblocage : trois voies. (1) Automatique à l'expiration du TTL, appliquée côté cible et réconciliée par le moteur. (2) Console ou CLI d'administration, authentifiée, avec motif obligatoire, retrait vérifié, entrée d'audit et poussée SIEM ; le retrait est souvent plus rapide que l'attente et fonctionne sans redémarrer le moteur. (3) Procédure manuelle documentée au niveau du connecteur (suppression de l'entrée dans la liste dédiée) si le moteur et la console sont tous deux indisponibles, tracée a posteriori dans l'audit. Un incident de déblocage est un incident de niveau élevé. Hypothèse : un objectif de délai de 30 minutes entre signalement et retrait effectif est proposé pour M1.

D19. Socle d'audit obligatoire pour chaque décision et action : identifiant d'action, identifiant de décision, mode effectif, acteur (moteur, humain, playbook), règle et version, événement(s) source et empreinte de preuve, cible canonique, paramètres, motif, TTL demandé et effectif, résultat de l'appel, vérification, expiration, rollback, identifiants de corrélation, version du catalogue et du schéma. L'enregistrement est canonicalisé (canonicalisation nommée et testée par vecteurs), chaîné, authentifié par une clé indisponible à l'hôte du leurre à partir de M1, et ancré hors de cet hôte (SIEM). La garantie visée est une falsification détectable, coûteuse et bloquante, pas une infalsifiabilité absolue : toute rupture de chaîne, défaut d'authentification ou impossibilité d'ancrage est détectée, traitée selon le mode effectif (D17) et fait l'objet d'une alerte hors bande ; les limites face à un administrateur de l'hôte sont documentées (A-04). M0 ne livre qu'un banc d'essai (chaîne SHA-256, sink de test local) explicitement non conforme à la garantie de production. Le journal d'urgence local, à capacité réservée et hors du journal nominal, trace les rollbacks d'expiration, d'anti-lockout et d'arrêt d'urgence lorsque le SIEM ou la console sont indisponibles, puis est réconcilié (A-13). L'audit moteur conditionne les actions automatiques ; l'audit de la console ne conditionne que les approbations (A-12). La poussée au SIEM reprend après indisponibilité passagère du sink, sans perte silencieuse.

### Rodage et amendement de l'invariant 13

D20. Rodage obligatoire avant toute activation en automatique : au moins 7 jours consécutifs en observation pour l'action, au moins 20 décisions dry-run observées ou 3 événements éligibles réels capturés, relecture humaine des décisions, aucun écart inexpliqué. Le rodage ne compte que des observations réelles ; les observations issues d'un simulateur ne comptent pas. Un connecteur peut être fusionné après tests sur simulateur mais reste désactivé ; toute activation réelle exige d'abord une campagne en laboratoire autorisé, en observation puis en exécution contrôlée, couvrant permissions, quotas, limitation de débit, rollback et anti-lockout (A-18). L'activation est ensuite explicite, revue, journalisée, limitée à 30 jours, puis retombe en observation à défaut de renouvellement. L'activation d'une action avant la fin du rodage est refusée par le moteur. Hypothèse : durées et volumes à confirmer en M1.

D21. L'invariant 13 de AGENTS.md est remplacé, dans la même PR que l'acceptation du présent ADR, par le texte suivant (remplacement complet, pas de réécriture silencieuse) :

> 13. **Réversible par défaut, activation progressive.** Tout déploiement démarre en observation : aucune action n'est exécutée avant un rodage documenté et une activation explicite. Une action automatique est réservée aux actions du catalogue de son connecteur déclarées éligibles (réversibles, TTL borné, faible rayon d'impact), avec quotas, cadence, idempotence et annulation automatique à expiration. Toute autre action, y compris destructive ou à fort rayon d'impact, reste en suggestion et exige une approbation humaine traçable. Le blocage d'IP automatique n'est déclenché que par un événement d'attaque applicatif observé sur un échange établi (handshake TCP abouti ou session authentifiée obtenue par le leurre), jamais par un signal usurpable ni par une simple connexion ; il porte sur une liste dédiée, pour un TTL court, sur une adresse IPv4 unique en /32 ou une adresse IPv6 unique en /128. En cas de doute, d'erreur ou d'indisponibilité d'un composant de garde, l'action n'est pas exécutée. Une révocation de session ou d'identifiant n'est jamais automatique : elle exige une approbation et n'est pas réversible par expiration. Uniquement la télémétrie et les actions automatiques indépendamment autorisées par la politique ne dépendent pas de la console (ADR-0003, ADR-0006).

## Conséquences

- AGENTS.md §2 invariant 13 remplacé par le texte D21 dans la PR d'acceptation ; la vision 4.3 (corroboration) est alignée sur la présente décision ou annotée par renvoi à l'ADR-0003, sans réécriture silencieuse. Les sections 4.11 et 10.2 item 8 de la vision sont closes par cet ADR. La garantie d'audit de D19 suppose l'amendement de l'invariant 14 par A-04.
- `wt-core` reçoit la politique pure : énumérations de modes, catalogue typé, évaluation d'éligibilité, quotas d'actions et de suggestions, liste anti-lockout avec canonicalisation, machine à états de décision et de cycle de vie d'action (planifiée, intentée, exécutée, vérifiée, expirée, annulée, échouée). Aucune I/O, temps injecté ; c'est la cible du seuil de 95 % de mutants.
- Le playbook d'action et le connecteur ne peuvent contourner la politique : un unique point d'entrée exécute une décision déjà validée, le connecteur expose ses opérations par le catalogue et rien d'autre. Le connecteur `linux.netfilter.ip_block` fait l'objet d'un ADR dédié (T-011) avant implémentation.
- Le journal d'audit (chaîne, clé hors hôte du leurre, ancrage SIEM), le journal d'urgence local, l'interrupteur d'arrêt et la réconciliation d'état au redémarrage (actions actives rechargées depuis le journal ; celles expirées pendant l'arrêt sont annulées avant toute nouvelle action) deviennent des exigences de M1, avec le schéma JSON correspondant dans `schema/`.
- La console (ADR-0006) doit porter la file d'approbation avec jetons liants et expirants, la vue de supervision en lecture seule, le déblocage motivé, et fonctionner hors du processus du moteur ; son indisponibilité n'empêche ni l'observation, ni les actions automatiques, ni le rollback, et laisse seulement les approbations en suggestion.
- Tests de garde-fous obligatoires, chacun avec réponses et événements attendus, dans la taxonomie de AGENTS.md 3.4 :
  1. Mode observation : aucun appel connecteur (espion), décision `observed` complète ; suggestion sans réponse refusée à l'échéance ; approbation liée à l'action, à la cible et à l'empreinte de preuve, à usage unique ; révocation de session refusée en automatique (approbation requise, non auto-réversible).
  2. Éligibilité automatique : refus si `automatic_eligible` incompatible avec impact, réversibilité, approbation ou absence de TTL ou de rollback ; refus de toute entrée hors manifeste, hors empreinte épinglée ou hors schéma.
  3. Événement éligible : handshake TCP abouti et classification d'attaque donnent exécution ; refus si `session_id`, `transport_evidence` ou `defense_classification` manquent ou sont incohérents ; connexion seule, handshake seul, scan, 404, erreur de protocole, authentification non-canari, UDP, DNS, ICMP, collecteur, alerte SIEM, en-tête forgé, événement rejoué ou expiré ne donnent jamais de blocage automatique.
  4. Anti-lockout et canonicalisation : chaque classe protégée refusée en IPv4 et IPv6 ; formes équivalentes et ambiguës (IPv4-mapped, multicast, non unicast, non spécifiée, boucle locale, link-local) traitées selon la table normative ou refusées ; frontières de plages ; union non réductible ; refus prioritaire sur quota et sur approbation ; configuration qui tente de retirer une entrée rejetée ; liste illisible : blocage de l'action.
  5. TTL et rollback : expiration et retrait vérifiés ; panne entre intention et appel ; redémarrage avec action active ; expiration pendant l'arrêt ; rollback échoué alerté et escaladé ; dérive d'horloge ; rollback d'expiration, d'anti-lockout et d'arrêt d'urgence exécuté sans approbation, journal d'urgence et alerte hors bande si traçage impossible.
  6. Quotas et cadence : valeurs N et N+1 pour chaque quota, `renew` compté, bornes A-51 (3600 s atteignable avec les défauts, 14 400 s seulement avec TTL 3600 s), compartiment /64, plafond global avec dégradation en suggestion, aucune file d'attente ; quotas de suggestions distincts, débordement agrégé.
  7. Idempotence et concurrence : doublons et appels concurrents produisent une seule action ; `create` ne prolonge jamais le TTL ; clé `(action_id, renew, source_event_id)` distincte, contrôles complets et audit distinct ; timeout suivi de réconciliation ; annulation idempotente.
  8. Interrupteur d'arrêt : engagement en cours d'exécution, rollback des actions actives, refus des approbations en attente, réarmement humain tracé, état corrompu traité comme engagé, fonctionne sans SIEM ni console.
  9. Fail-closed par mode effectif : catalogue, politique, liste, audit moteur, connecteur, simulateur en panne ou réponse ambiguë ; panne de la console bloquant les seules approbations ; aucune action, événement d'erreur, reprise sans perte.
  10. Protection des tiers : source en liste d'infrastructure partagée ou dispersée dégradée en suggestion ; tentative de blocage d'une cible protégée testée de bout en bout contre le simulateur de connecteur.
  11. Déblocage : trois voies exercées, y compris manuelle documentée ; audit complet.
  12. Audit : complétude des champs, canonicalisation par vecteurs, chaînage à falsification détectable, clé indisponible à l'hôte du leurre, ancrage externe, rupture bloquante et alerte hors bande, panne du sink sans perte, horodatage et corrélation.
  13. Suggestions : une seule suggestion ouverte par clé `(playbook, action, cible)`, compteur borné, quotas distincts, débordement agrégé sans perte de télémétrie.
- Ce que l'implémentation devra prouver à la sortie de M1 : des scénarios d'intégration de bout en bout contre simulateur de connecteur et socket réel (attaque établie, connexion simple, UDP, source protégée, quota, panne, redémarrage, expiration, déblocage) avec traces d'audit et événements SIEM correspondants ; un unique chemin d'exécution vérifié par revue et par test ; une expiration côté cible effective démontrée sans le moteur ; une écoute IPv6 isolée couvrant /128 et rotation dans un /64 ; une mutation ≥ 95 % sur la politique ; une SCA sans vulnérabilité runtime ; aucun tenant réel.

## Points contestés et objections

- Contradiction interne de la vision : 4.3 impose la corroboration et proscrit de condamner sur une seule IP, 10.1 accepte un signal unique. Arbitrage proposé ici : 10.1 prévaut pour le blocage à TTL court, parce que l'événement éligible est déjà fort (attaque applicative classée sur échange établi) ; 4.3 reste valable pour toute action plus durable ou à fort impact. L'orchestrateur doit confirmer que 4.3 est bien amendée et non simplement ignorée.
  Arbitrage (orchestrateur, 2026-12-30) : 10.1 prévaut pour le blocage à TTL court ; la vision 4.3 est alignée ou annotée lors de l'acceptation (A-09, A-52, A-53) ; la restriction de l'événement éligible est renforcée par A-03 (champs `session_id`, `transport_evidence`, `defense_classification` dédiés et mapping normatif, intégrés à D6).
- Objection sur la posture « automatique large » : elle contredit la lettre de l'invariant 13 jusqu'à l'amendement, et la preuve que 30 jours d'activation bornée, quotas et TTL suffisent à contenir un détournement reste à produire en M1. En attendant, le démarrage en observation (D1, D20) maintient le réflexe prudent et rend l'amendement compatible avec la lettre ancienne pour tout déploiement neuf.
  Arbitrage (orchestrateur, 2026-12-30) : le périmètre de l'automatique est resserré par A-09 (toute révocation de session ou de jeton passe en approbation requise, non auto-réversible ; D4) ; l'activation réelle n'est admise qu'après campagne en laboratoire autorisé, le simulateur ne servant qu'à fusionner un connecteur désactivé (A-18 ; D20) ; la preuve de contention reste un critère de sortie M1 (D20, conséquences).
- Objection sur le plafond de 4 h (D10) et les valeurs de quotas (D13) : ce sont des hypothèses, sans mesure de charge réelle ; un attaquant patient peut vouloir épuiser les quotas pour empêcher tout blocage futur. Réponse partielle : la dégradation en suggestion et l'alerte de saturation des quotas doivent être visibles en supervision. Un quota saturé est un signal, pas un silence.
  Arbitrage (orchestrateur, 2026-12-30) : A-51 rend l'interaction calculable et testée (nombre d'actions et plafond cumulé conjoints, 3600 s avec les défauts, 14 400 s seulement avec TTL 3600 s ; D10, D13) ; A-16 plafonne la tempête de suggestions par clé et par quotas distincts avec débordement agrégé et état dégradé (D22). Les valeurs numériques restent des hypothèses à calibrer en M1.
- Objection sur l'exclusion des plages internes de l'anti-lockout par défaut : un attaquant interne sur un leurre interne ne serait bloqué qu'en suggestion. Choix assumé : le lock-out d'un segment interne est un risque supérieur au bénéfice ; l'orchestrateur peut trancher autrement.
  Arbitrage (orchestrateur, 2026-12-30) : maintenu ; A-33 renforce la protection (canonicalisation préalable, union non réductible des listes statiques et déclarées, priorité sur quota et approbation ; D16). Aucune entrée d'arbitrage ne remet en cause la protection par défaut des plages internes ; un assouplissement éventuel reste à documenter par ADR dédié (à vérifier).
- Objection sur l'écart IPv6 : le /128 est contourné par rotation dans un /64. Écart assumé par la vision 10.1 ; le compartiment /64 de quotas limite la portée sans garantir le blocage.
  Arbitrage (orchestrateur, 2026-12-30) : écart maintenu ; A-17 impose au jalon M1 un écouteur IPv6 isolé et des tests du /128 et de la rotation dans un /64 (D9, conséquences).
- Remarque de mise en œuvre : la porte de l'empreinte et le tarpit n'ont aucun effet sur cette politique ; l'invariant 6 (la télémétrie prime) impose que l'évaluation de politique ne retarde jamais l'émission de l'événement, ce que les tests de D3 devront mesurer.
  Arbitrage (orchestrateur, 2026-12-30) : confirmé ; A-43 et A-45 bornent les délais effectifs et séparent la décision d'émission de la fermeture réseau ; l'évaluation de politique reste hors du chemin de réponse et l'émission précède tout délai (D3, conséquences).

## Alternatives écartées

- Automatique par défaut dès l'installation : rejeté, un défaut mal configuré ou un catalogue erroné agirait avant preuve ; le rodage et l'activation explicite sont la barrière.
- Blocage sur toute connexion ou tout scan : rejeté, un scanner de masse, un indexeur ou un faux positif réseau suffirait à bloquer des tiers et à épuiser les quotas.
- Blocage automatique sur signal UDP, DNS, ICMP ou collecteur : rejeté, source usurpable ; l'attaquant pourrait faire bloquer des victimes à volonté.
- Blocage d'un préfixe IPv6 /64 ou de plages : rejeté, rayon d'impact disproportionné, effet collatéral sur des réseaux partagés.
- Blocage via modification de politique FortiGate ou de NSG permanent : rejeté, non réversible sans risque et hors liste dédiée.
- TTL long ou blocage sans expiration : rejeté, viole la réversibilité et transforme une erreur en déni de service durable.
- Cible déduite d'un en-tête HTTP, d'un champ de payload ou de la géolocalisation : rejeté, contrôlée par l'attaquant ou trop grossière.
- Blocage automatique sur alerte SIEM ou réputation : rejeté comme déclencheur autonome, la corrélation SIEM reste une entrée de suggestion ; elle ne prouve pas l'échange établi.
- Absence d'interrupteur d'arrêt local : rejeté, un moteur compromis ou emballé doit pouvoir être neutralisé sans dépendre du SIEM ni de la console.
- Liste anti-lockout entièrement configurable : rejeté, une erreur ou une compromission de configuration rouvrirait le lock-out ; elle ne peut que s'enrichir.
- Signature cryptographique des playbooks et du catalogue revendiquée dès M1 : rejetée faute de mécanisme de rotation et d'identité de signataire décidé ; l'empreinte épinglée en configuration protégée est retenue, la signature est reportée à un ADR ultérieur (A-15).
- Révocation de session en automatique au motif que l'utilisateur se reconnecte : rejetée, l'expiration ne restaure pas la session ; approbation requise et non auto-réversible (A-09).

## Références

- [AGENTS.md](../../AGENTS.md) : invariants 2, 3, 4, 6, 9, 10 à 15 ; exigences 3.4 et 3.6 ; convention §9 sur l'amendement par ADR.
- [Vision, capacités défensives et engagement](../vision/capacites-defensives-et-engagement.md) : sections 2, 3, 4, 7.4, 10.1 et 10.2 item 8 (consultées le 2026-12-30).
- [Plan, tâches et statut](../plan.md) : décisions D-006, D-007, D-008, D-011, D-012 ; jalons M0 et M1 (consulté le 2026-12-30).
- [Revue croisée T-008](revue-croisee.md) : constats R3, R4, R9, R12 à R18, R33, R37, R50, R51, R54 (consultée le 2026-12-30).
- [Arbitrage du 2026-12-30](arbitrage-2026-12-30.md) : entrées A-03, A-04, A-06, A-09, A-12 à A-18, A-33, A-37, A-43, A-45, A-50, A-51, A-52 à A-54 (consulté le 2026-12-30).
- [Gabarit ADR 0000](0000-gabarit.md) et [règles du dossier ADR](README.md) (consultés le 2026-12-30).
- Aucune source externe consultée.

## Amendement du 2026-12-31 (ADR-0009)

Amendement introduit par l'[ADR-0009](0009-jalons-intermediaires.md), dont l'acceptation résulte de la fusion par l'utilisateur de la PR qui l'ajoute. Le texte d'origine n'est pas réécrit.

- **D9 (mécanisme de blocage de M1).** Le livrable n'est plus le connecteur local `linux.netfilter.ip_block`, mais une alerte de blocage et une liste à expiration destinées aux équipements de l'institution (ADR-0009 D13 à D16). T-011 porte sur ce mécanisme. Les autres exigences de D9 sont inchangées, notamment l'adresse unique et la non-éligibilité d'un consommateur qui ne sait pas expirer seul.
