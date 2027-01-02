# Enveloppe d'événement WinnieTrap 0.2 (`wt.event/0.2`)

> **Mis en œuvre (T-019, [#47](https://github.com/superjojo79/WinnieTrap/issues/47)).** Le moteur émet cette version par défaut ; le sink et le gate l'acceptent. Les sections effaçables découlent de l'[ADR-0008](../../../docs/adr/0008-conservation-et-effacement.md), **accepté le 2027-01-01** : si son D8 change par amendement, ce schéma change aussi.

Contrat fixé par l'ADR-0005 D15 et l'ADR-0003 D6. Seules les différences avec 0.1 sont décrites ici ; le reste est inchangé.

## Contenu du dossier

- `wt.event-0.2.schema.json` : schéma JSON 2020-12, monde fermé. Il décrit la **forme reçue**.
- `registry.json` : types, codes et classe défensive de chaque type.
- `fixtures/` : événements `valid`, `invalid` (refusés par le schéma) et `semantic_invalid` (acceptés par le schéma, refusés par les contrôles ci-dessous). Un motif par fichier, listé dans `index.json`. Les engagements et empreintes sont réels et recalculés par `crates/wt-gate/tests/event_schema_0_2.rs`.

## Ce qui change depuis 0.1

| Champ | 0.1 | 0.2 |
| --- | --- | --- |
| `session_id` | absent | UUIDv7 généré par le leurre, un par connexion TCP |
| `transport_evidence` | absent | `{transport, basis, accepted_at, request_index}` |
| `defense_classification` | absent | `exploit_attempt`, `malicious_request_matched` ou `not_eligible` |
| `source` | `{ip, port, transport, established}` | `{salt, ip, port}` ; le reste passe dans `transport_evidence` |
| `capture` | `{raw, captures}` | `{salt, raw, captures}` |
| `integrity.commitments` | absent | `{source, capture}` : empreinte de chaque section, ou `null` si elle est absente |
| `integrity.hash` | toute l'enveloppe, sauf `hash` | l'enveloppe sans `hash`, `source` ni `capture` |
| `rule` | facultatif | clé obligatoire, `null` admis hors `rule_event` |
| Type `wt.http.code_injection` | absent | ajouté pour `WT-R-0002` |

Un événement 0.1 ne se convertit pas en 0.2 : il lui manque la session et la preuve de transport. Les deux versions ne cohabitent jamais dans un même flux, et 0.1 n'est pas admis en exposition réelle.

## Session et preuve de transport

`session_id`, `transport_evidence` et `source` sont obligatoires pour `rule_event` et `input_error`. Pour `engine_error`, ils sont tous présents ou tous absents : une panne du spool n'a pas de connexion.

- `basis: tcp_accept` : `accept()` a rendu la connexion, donc la poignée de main est terminée. **Condition : TCP Fast Open désactivé sur la socket d'écoute**, sinon des données peuvent arriver avant la fin de la poignée de main. Le moteur doit le vérifier au démarrage.
- `accepted_at` : heure de l'acceptation de la connexion.
- `request_index` : rang de la requête dans la connexion, à partir de 1.

La session authentifiée, seconde preuve admise par l'ADR-0003 D6, n'est pas ouverte : aucun leurre n'authentifie en 0.2.

La preuve atteste que l'adresse a répondu, pas qui l'utilise : un relais ou une machine compromise reste possible. Le leurre ne peut pas non plus détecter seul un mandataire placé devant lui ; l'ADR-0009 D8 exige un essai de visibilité de l'adresse réelle.

## Correspondance normative vers la classe défensive

| Observation | Classe |
| --- | --- |
| Requête satisfaisant la condition d'exploitation d'une CVE émulée | `exploit_attempt` |
| Requête reconnue comme malveillante par une règle, sans exploiter la vulnérabilité émulée (recherche d'un webshell, par exemple) | `malicious_request_matched` |
| Tout le reste : sonde, requête non reconnue, `input.error`, `engine.error` | `not_eligible` |

La classe est portée par le type, dans `registry.json`. Une règle ne la choisit pas, et elle n'est pas déduite de la catégorie. Aucun type de 0.2 ne produit encore `malicious_request_matched`.

`exploit_attempt` rend un événement **candidat** au blocage. Les autres conditions de l'ADR-0003 (D6 à D12) restent à vérifier. `canary_credential_presented` est réservé jusqu'à M4a.

## Sections effaçables

`source` et `capture` peuvent être effacées après réception sans rompre la chaîne.

```text
engagement(nom) = SHA-256( canonique({"section": nom, "value": section, sel compris}) )
hash            = SHA-256( canonique(enveloppe sans source, capture ni integrity.hash) )
```

La forme canonique est celle de 0.1. Chaque sel fait 256 bits et vient du générateur du système, **jamais de la graine du leurre** : une graine connue rendrait les sels calculables et l'effacement sans effet. Les tests injectent des sels fixes ; comme les identifiants, ils sont exclus des comparaisons de déterminisme.

Effacer, c'est retirer la section entière. La forme effacée n'existe qu'au stockage du récepteur : à la réception, le schéma la refuse. L'absence d'une section n'est régulière qu'avec un enregistrement d'effacement (ADR-0008 D9).

## Contrôles sémantiques

En plus de ceux de 0.1 (taille, ordre des clés, tailles et troncature, continuité de la chaîne) :

1. engagements et `hash` recalculés et conformes ;
2. type, catégorie, sévérité et classe identiques au registre ; type réservé refusé ;
3. `accepted_at` ≤ `occurred_at` ≤ `emitted_at` ;
4. sels différents entre les deux sections ;
5. dans une session, `source` et `accepted_at` constants et `request_index` jamais décroissant : plusieurs événements d'une même requête partagent son rang et son `occurred_at`.

Les points 1 à 4 sont vérifiés événement par événement. Le point 5 et la continuité de la chaîne portent sur un flux : le sink les vérifie.

## Événement trop long

Un événement qui dépasse `max_event_bytes` perd ses captures dérivées (`captures[]`), la plus lourde d'abord : valeur vide, `stored_bytes` à 0, `truncated: true`, taille et SHA-256 d'origine conservés. Le type, la classe et les octets bruts restent. Vaut aussi en 0.1.

## Forme de la ligne transmise

Le sink de test et le récepteur n'acceptent que la sérialisation compacte de l'enveloppe : aucun espace hors des chaînes, aucune clé répétée, et les clés dans l'ordre d'émission du moteur (celui des structures de `wt-core`, `EventEnvelopeV2` et `EventEnvelope` pour la 0.1). Une ligne valide pour le schéma mais ordonnée autrement est refusée et met son flux en pause. Les fixtures décrivent le schéma, pas cette forme.

Ordre des clés de premier niveau en 0.2 : `schema_version`, `event_id`, `event_kind`, `occurred_at`, `emitted_at`, `rule`, `decoy`, `environment`, `session_id`, `transport_evidence`, `defense_classification`, `source`, `rule_event`, `input_error`, `engine_error`, `capture`, `integrity`. Les clés absentes sont omises.

## Compatibilité avec 0.1

- `winnietrap-decoy --event-version` choisit la version. Absente, c'est `wt.event/0.2`. La 0.1 doit être demandée et reste réservée au banc d'essai : aucune exposition réelle en 0.1.
- Le sink et le spool lisent les deux versions. Le sink refuse qu'un flux les mélange et refuse une version inconnue.
- Il n'y a pas de conversion : un flux 0.1 reste 0.1.

## TCP Fast Open

Le leurre n'active jamais l'option sur sa socket. En 0.2, sous Linux, il lit `net.ipv4.tcp_fastopen` au démarrage et refuse de démarrer si le réglage l'active sur toute écoute (bits `0x2` et `0x400`) ou s'il est illisible. Un changement après le démarrage n'est pas vu.

## Reste à faire

- Effacement des sections au stockage : récepteur, [#48](https://github.com/superjojo79/WinnieTrap/issues/48). Le sink de test n'efface rien et exige les deux sections et leurs engagements.
