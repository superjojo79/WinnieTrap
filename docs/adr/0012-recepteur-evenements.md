# 0012 — Récepteur d'événements authentifié

- Date : 2026-12-31
- Statut : Proposé
- Décideur : utilisateur (acceptation attendue ; la fusion de la PR ne vaut pas acceptation)
- Rédacteur : Claude (Opus 5.6), tâche T-021
- Relecture : aucune à ce jour
- Remplace : aucun
- Remplacé par : aucun
- Amendera, s'il est accepté : ADR-0002 D22 et D23, ADR-0005 D16 (section datée en fin de fichier, à apposer à l'acceptation)

## Contexte

En M0, le sink de test vit sur le même hôte que le leurre, sans authentification ni TLS : c'est un banc d'essai, déclaré non conforme à l'invariant 14 (ADR-0005 D19). Un attaquant qui prend l'hôte du leurre peut donc réécrire tout l'historique.

L'ADR-0009 D8 exige, avant M0c, un récepteur **authentifié et hors de l'hôte du leurre**. Le même composant servira ensuite d'ancrage à l'audit de M1a (invariant 14).

Contraintes déjà fixées :

- le leurre n'a aucune route sortante ; il livre sur une socket Unix (ADR-0005 D7, D16 ; ADR-0009 D9) ;
- aucune perte silencieuse : le spool ne libère un événement qu'après un accusé durable (ADR-0005 D17, D18) ;
- le client TLS de télémétrie est hors du périmètre de l'ADR-0007 et ne partage rien avec les leurres (ADR-0007 D30) ;
- `openssl`, `native-tls`, `ring`, `reqwest` et `ureq` sont interdits (ADR-0002 D23).

**Ce qu'aucun récepteur ne peut garantir.** Un hôte de leurre compromis possède une identité valide : il peut envoyer de faux événements ou se taire. La garantie visée est plus étroite : ce qui a été reçu avant la compromission ne peut plus être modifié ni retiré sans être vu, et un silence déclenche une alerte.

## Décision

### Topologie

D1. Trois processus, deux hôtes :

```text
Hôte du leurre (zone exposée)                     Hôte du récepteur (zone de télémétrie)

leurre --socket Unix--> relais ===mTLS 1.3===>  récepteur --> stockage chaîné et scellé
(sans réseau sortant)   (sans port d'écoute)               \-> export NDJSON --> agent du SIEM
```

D2. **Le relais** remplace le sink de test à l'autre bout de la socket. Il ne stocke rien : il n'accuse un lot au leurre qu'après l'accusé du récepteur. Le spool du leurre reste ainsi le seul tampon, et ses règles de saturation sont inchangées. Le relais tourne sous un autre compte et dans un autre espace réseau que le leurre, et n'interprète pas le contenu des lots.

D3. **Un seul flux sort de l'hôte du leurre** : relais vers l'adresse et le port configurés du récepteur. Un pare-feu **extérieur à l'hôte** l'impose, car un filtrage local tomberait avec l'hôte. L'adresse est une IP littérale : aucun DNS. « Aucun flux sortant du leurre » (ADR-0009 D11) se vérifie sur l'espace réseau du leurre ; le flux du relais est déclaré à part.

D4. Le récepteur vit dans une zone de télémétrie distincte du réseau interne et ne peut pas y initier de connexion, sauf vers le SIEM si l'export l'exige. Il traite des octets d'origine hostile : le compromettre ne doit pas ouvrir l'institution.

### Authentification

D5. Transport : TLS 1.3 seulement, authentification mutuelle, avec `rustls` et le fournisseur `aws-lc-rs`, comme retenu par l'ADR-0007. Autorité de certification **privée et dédiée** à la télémétrie : ni les autorités publiques du système, ni celle de la console, ni le générateur synthétique des leurres. Aucune reprise de session, aucune donnée anticipée (0-RTT).

D6. Chaque relais a son certificat client. Le récepteur tient une liste fermée : identité du certificat, `decoy.id` autorisés, état. Il refuse un événement dont le `decoy.id` n'est pas autorisé pour cette identité. Un `stream_id` est lié à la première identité qui l'a présenté.

D7. Certificats valables 90 jours, renouvelés avec 14 jours de recouvrement ; alerte à 21 jours de l'échéance. La révocation est immédiate : retrait de la liste de D6, sans CRL ni OCSP. Les clés privées sont des secrets de déploiement, jamais dans le dépôt, l'image ou les journaux.

### Contrat de réception

D8. Le contrat de l'ADR-0005 D16 et D17 est conservé : `POST /v1/events`, NDJSON, lot d'un seul flux, accepté en tout ou rien, accusé `wt.sink.ack/0.1` après `fsync`, déduplication, mêmes délais et reprises. Bornes : 100 événements et 1 Mio par lot, 8 connexions par identité.

D9. Le récepteur revérifie tout : schéma, registre, version exacte, règle connue, séquence, `prev_hash`, `hash` et engagements des sections effaçables (ADR-0008 D8). Tout écart est refusé, rien n'est écrit, une alerte est émise. Le flux reste en pause : le leurre finit par cesser d'accepter des connexions plutôt que de perdre une preuve.

D10. Seules les versions énumérées en configuration sont acceptées. **`wt.event/0.1` est refusé** : il n'est pas effaçable sans rupture de chaîne (ADR-0008).

D11. **Détection du silence.** Le relais envoie `POST /v1/heartbeat` toutes les 60 s, avec la dernière séquence accusée. Le récepteur alerte après 5 minutes sans battement. Un leurre sans visite reste ainsi distinct d'un leurre muet. Le battement atteste la vie du relais ; il inclut l'état de la socket du leurre pour signaler un leurre arrêté.

### Preuve

D12. **Scellement.** Toutes les 60 s s'il y a du nouveau, et au plus tard tous les 1 000 événements, le récepteur écrit un enregistrement `wt.seal/0.1` : numéro de scellement, empreinte du précédent, puis pour chaque flux modifié la dernière séquence et le dernier `hash`, l'heure de réception et l'identifiant de clé. L'enregistrement est canonisé (`wt-json-c14n/1`, ADR-0006 D38) et signé en Ed25519.

D13. La clé de signature n'est jamais présente sur l'hôte du leurre. Elle est lue au démarrage depuis un fichier protégé ou un coffre. Une signature plutôt qu'un HMAC : un auditeur vérifie avec la clé publique, sans pouvoir forger. L'audit de la console garde le HMAC de l'ADR-0006 D38 ; les deux clés sont distinctes.

D14. **Ancrage.** Chaque scellement part au SIEM avec les événements exportés. Un administrateur du récepteur qui réécrirait son stockage produirait un écart avec les scellements déjà ancrés. Face à une personne qui contrôle à la fois le récepteur et le SIEM, la garantie tombe : c'est la limite admise par l'invariant 14.

D15. Le journal d'effacement de l'ADR-0008 D9 est un flux propre au récepteur, chaîné, scellé et ancré de la même manière.

D16. Une commande hors ligne, `wt-receiver verify`, contrôle un stockage à partir de la clé publique et des scellements exportés du SIEM. Elle applique la table de l'ADR-0008 D9.

### Stockage, export et accès

D17. Stockage : fichiers NDJSON par flux et par jour, en ajout seul, écrits par un seul thread. Aucune base de données : le volume attendu de M0c ne la justifie pas. L'effacement réécrit le fichier du jour concerné sans les sections échues, par fichier temporaire, `fsync` et remplacement atomique, après l'écriture du journal de D15.

D18. Export : un répertoire NDJSON contenant les événements **sans `capture`** (ADR-0008 D7) et les scellements, lu par l'agent du SIEM. WinnieTrap ne dépend ainsi d'aucun produit. Les fichiers exportés sont supprimés après 24 h. L'indisponibilité du SIEM ne bloque pas la réception, mais alerte : sans ancrage, la garantie de D14 est suspendue.

D19. Aucune API de consultation. L'accès aux captures passe par une commande locale, `wt-receiver show <event_id>`, sous compte nominatif et tracée. La supervision relève de M3a.

D20. Alertes : écrites dans l'export et sur `stderr`, sans donnée d'origine attaquante. Leur acheminement appartient au SIEM.

D21. Disque plein ou écriture impossible : `503`, aucun accusé. Seuil d'alerte à 80 %. Un seul récepteur, sans haute disponibilité : pendant une panne, le spool du leurre absorbe jusqu'à sa capacité, puis le leurre s'arrête d'accepter.

### Code et dépendances

D22. Un nouveau crate, `wt-telemetry`, porte deux binaires : `wt-relay` et `wt-receiver`. Il dépend de `wt-core`, jamais de `wt-engine`. **Le binaire du leurre reste sans TLS** : la pile TLS n'entre pas dans le processus exposé. Le code de validation du sink de test, aujourd'hui dans `wt-engine`, y est déplacé ou partagé par `wt-core`, à trancher dans la PR.

D23. Dépendances nouvelles, réservées à ce crate : `rustls`, `tokio-rustls`, `aws-lc-rs`, et un lecteur PEM si `rustls` n'en fournit pas. Leurs versions et fonctionnalités sont justifiées dans la PR (AGENTS.md §3.5). `wt gate deps` vérifie qu'elles n'atteignent pas `wt-engine`.

D24. Le seuil de mutation de 95 % s'applique à `wt-telemetry`.

## Conséquences

Aucun code dans cette PR. Travaux après acceptation, une PR chacun :

1. Crate `wt-telemetry`, réception et stockage, sans TLS, sur socket Unix de test.
2. mTLS, liste d'identités, rotation.
3. Scellement, vérificateur, journal d'effacement et purge.
4. Relais, battement, export.
5. Déploiement : règles de pare-feu, procédure de création de l'autorité, rotation et révocation.

Tests d'acceptation :

- **HappyPath** : leurre, relais et récepteur sur sockets réels ; événement reçu, scellé, exporté sans capture, vérifié hors ligne.
- **ErrorPath** : certificat absent, expiré, révoqué, d'une autre autorité ; `decoy.id` non autorisé ; flux présenté par une autre identité ; chaîne rompue ; engagement faux ; version 0.1 ; récepteur arrêté puis relancé sans perte ; disque plein.
- **Boundaries** : lot et taille à ±1, connexions simultanées, échéance de certificat à la seconde, scellement à 999, 1 000 et 1 001 événements.
- **Preuve** : modification, suppression, insertion et troncature d'un événement stocké, chacune détectée ; effacement régulier accepté.
- **Isolation** : depuis l'espace réseau du leurre, aucune connexion possible ; depuis celui du relais, une seule destination.

AGENTS.md (§3.3 et §7), l'ADR-0002 et l'ADR-0005 sont mis à jour à l'acceptation.

**Dépendance.** D9, D10, D15 et D16 supposent l'ADR-0008 accepté. S'il est refusé ou modifié sur ce point, ils sont à revoir.

**À fournir par l'utilisateur** avant la mise en œuvre du déploiement : l'hôte du récepteur et sa zone, le SIEM et son mode de lecture de fichiers, la personne qui détient l'autorité de certification.

## Points contestés et objections

- **Un second hôte est un coût réel** pour un premier leurre. L'exigence vient de l'ADR-0009 D8. Une petite machine virtuelle suffit, mais pas sur le même hyperviseur administré par les mêmes comptes que le leurre, sinon la séparation est nominale.
- **Pousser depuis une zone exposée vers une zone de confiance** est souvent interdit. D4 y répond par une zone dédiée. Voir l'alternative « tirer ».
- **La fin d'un flux reste vulnérable** : un attaquant qui prend l'hôte peut supprimer les événements pas encore livrés. La fenêtre normale est de l'ordre de la seconde (vidage du spool, ADR-0005 D16), mais s'étend à toute la durée d'une panne du récepteur.
- **Exploiter une autorité privée est une charge** qu'une petite équipe sous-estime. D7 la réduit à une liste et une rotation trimestrielle ; un oubli arrête le leurre, sans perdre de preuve.
- **Réécrire un fichier « en ajout seul » pour effacer** contredit la lettre de l'expression. L'ajout seul vaut pour la réception ; l'effacement est la seule exception, toujours précédée de son enregistrement.

## Alternatives écartées

- **Le récepteur vient tirer les événements** : aucun flux ne partirait de la zone exposée, mais il faudrait un port d'écoute sur l'hôte du leurre et un nouveau protocole de reprise. À reprendre si l'institution interdit tout flux sortant de cette zone.
- **Envoyer directement au SIEM** : perd la validation, l'accusé durable et la chaîne, et lie le projet à un produit.
- **Clé partagée et HMAC sur HTTP** : authentifie, mais transporte les captures en clair.
- **WireGuard et HTTP** : solide et simple, mais identifie un hôte plutôt qu'un service et ajoute un composant système. Repli acceptable si `rustls` posait un problème.
- **TLS dans le binaire du leurre** : supprime le relais, mais donne au processus exposé une route sortante et une clé.
- **Syslog sur TLS** : pas d'accusé applicatif durable.
- **Un horodatage qualifié ou une chaîne publique** : utile en justice peut-être, disproportionné ici.

## Références

- [AGENTS.md](../../AGENTS.md) §2 (invariants 4, 5, 6, 9, 14, 17), §3.3, §3.5.
- [ADR-0002](0002-stack-rust.md) D19, D22, D23 ; [ADR-0005](0005-decoupage-et-m0.md) D7, D14, D16 à D19 ; [ADR-0006](0006-console.md) D8, D38 à D40 ; [ADR-0007](0007-tls.md) D1, D3, D30 ; [ADR-0008](0008-conservation-et-effacement.md) ; [ADR-0009](0009-jalons-intermediaires.md) D8 à D11.
- Aucune source externe consultée. Le comportement du SIEM cible (lecture de fichiers, expiration d'index, conservation inviolable) reste à vérifier quand il sera connu.
