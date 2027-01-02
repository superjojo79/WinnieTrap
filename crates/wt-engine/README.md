# wt-engine

Adaptateurs asynchrones M0 de WinnieTrap : leurre HTTP en clair
`winnietrap-decoy`, sink de test local `wt-test-sink`, spool fsync, client
sink HTTP/1.1 sur socket Unix et descripteur de backend Podman minimal.

## Binaries

### `winnietrap-decoy`

```text
winnietrap-decoy --rule <dir rule.json> --decoy <dir profile.json> \
  --schema <racine schema/> --listen <ip:port> --spool-dir <dir> \
  --sink-socket <chemin> --seed <64 hex minuscules> \
  [--spool-bytes N] [--spool-events N] \
  [--spool-reserve-bytes N] [--spool-reserve-events N] \
  [--replay-retention-ms N] [--worker-threads 1..=8] \
  [--max-connections N] [--max-connections-per-source N] \
  [--request-timeout-ms N] [--write-timeout-ms N] \
  [--event-version wt.event/0.2|wt.event/0.1]
```

`--event-version` vaut `wt.event/0.2` par defaut. La 0.1 est reservee au banc
d'essai ([compatibilite](../../schema/event/0.2/README.md#compatibilité-avec-01)).

Toutes les options listees sont obligatoires sauf celles entre crochets. La
validation est stricte au demarrage (schema JSON local sans reseau, coherence
regle/profil, graine, bornes) : en cas d'echec, sortie non nulle sur stderr,
sans ecoute. Aucun stdout n'est emis ; les diagnostics vont sur stderr.

Defauts : `--spool-bytes` 64 MiB, `--spool-events` 100 000, reserve dediee
1 MiB / 64 evenements, retention de rejeu 30 000 ms (max 1 h), 2 threads
worker. La capacite effective est `min(spool_bytes - reserve_bytes, spool_events
- reserve_events)` ; la reserve reste hors capacite nominale pour les erreurs
terminales.

- HTTP/1.x en clair, sans TLS ni HTTP/2. Les octets bruts sont remis a
  `wt-core` (`Request::with_raw`) qui classe les entrees malformees ou
  ambigues en `input.error` et produit une reponse neutre.
- `HEAD` est rendu sans corps via `RenderOptions { head_only: true }`.
- Les ressources par defaut (`robots.txt`, `favicon.ico`) sont rendues pour
  `GET`/`HEAD` sans reponse de regle, sans supprimer `wt.http.unmatched`.
- Chaque enveloppe scellee est validee contre le schema evenement et le
  registre avant mise en file. Un echec produit `engine.error`
  (`schema_violation`) et un spool en echec ferme le service (503 neutre +
  fermeture, aucun evenement perdu silencieusement).
- Saturation ou spool inscriptible impossible : 503 neutre avec
  `Connection: close`, compteurs et cause dans `state.json`.
- Windows : le transport Unix du client sink n'existe pas. Le leurre sert
  HTTP normalement, conserve les evenements dans le spool et ecrit sur stderr
  que le socket Unix est indisponible. Aucun transport TCP de remplacement.

#### Bornes de connexion

Validees au demarrage : une valeur hors plage est refusee avant toute ecoute.

| Option | Defaut | Plage | Effet |
| --- | --- | --- | --- |
| `--max-connections` | 128 | 2..=1024 | Plafond global. Une fois atteint, le leurre cesse d'accepter jusqu'a ce qu'une place se libere. |
| `--max-connections-per-source` | 16 | 1 a plafond global - 1 | Plafond par source (`/32` IPv4, `/64` IPv6, IPv4 mappee comptee en IPv4). Au-dela, la connexion est fermee sans reponse. |
| `--request-timeout-ms` | 10 000 | 1..=60 000 | Delai de reception d'une requete entiere, compte depuis son premier octet et jamais rearme. |
| `--write-timeout-ms` | 5 000 | 1..=60 000 | Delai d'envoi de chaque reponse. |

S'y ajoutent deux bornes de lecture : 5 s sans octet recu (constante
`READ_IDLE_TIMEOUT_MS`), et `max_session_duration_ms`, declaree par la regle,
qui court des l'ouverture de la connexion. Apres cette derniere echeance, plus
rien n'est lu ; seule la reponse en cours part encore, dans la limite du delai
de reponse de la regle et de `--write-timeout-ms`.

- Une requete expiree emet un `input.error` avec les octets recus, dans la
  limite de capture de la regle.
- Un refus par quota n'emet aucun evenement : un evenement par refus
  permettrait de saturer le spool. Les refus sont comptes dans
  `refused_connections` de `state.json`, mis a jour au plus une fois par
  seconde. L'adresse en cause reste visible par les evenements de ses
  connexions admises.
- Avec les defauts, huit sources suffisent a atteindre le plafond global. **Le
  quota ne protege donc pas d'une attaque distribuee** : ce sont les echeances
  qui en limitent l'effet, en liberant chaque place.
- Des clients derriere un meme NAT partagent un quota. Un reseau de conteneurs
  peut produire le meme effet pour tous les clients : voir
  [deploy/podman/README.md](../../deploy/podman/README.md#adresse-source-et-quota-par-source).

#### Spool

Repertoire `--spool-dir`, ecrit par un thread dedie `wt-spool-io` hors
runtime ; les taches tokio ne touchent jamais aux fichiers. Chaque ecriture
est suivie d'un `fsync` avant qu'un evenement soit considere capture.

- `events.ndjson` : journal append-only, une ligne `wt.event/0.1` validee par
  enveloppe, chainee par flux (`stream_id` UUIDv7 genere au demarrage,
  sequences a partir de 1, `prev_hash` = 64 zeros pour le premier). Un
  redemarrage cree un nouveau flux (D14) et reprend au premier evenement non
  acquitte.
- `ack.json` : position durable acquittee par flux,
  `{"schema":"wt.spool.ack/0.1","streams":{"<stream_id>":{"through_seq":N}}}`,
  ecrite atomiquement (fichier temporaire + fsync + remplacement).
- `state.json` : rapport d'etat et d'urgence `wt.spool.state/0.1` (compteurs,
  saturation, rejets, erreur fatale, raison), lisible sans arreter le leurre.

Un evenement n'est purge du spool qu'apres acquittement durable et expiration
du delai de rejeu borne (`--replay-retention-ms`).

Apres une purge partielle, le journal commence au-dela de la sequence 1. Le
leurre ne redemarre que si `ack.json` prouve que les evenements absents ont ete
acquittes ; sinon c'est un trou et l'ouverture est refusee. Ne jamais supprimer
`ack.json` sans le journal. Apres une erreur d'ecriture, tout ajout est refuse
jusqu'au redemarrage, qui retire l'eventuelle ligne tronquee.

#### Client sink

Le client vit dans une tache dediee et n'utilise que le socket Unix configure
(`hyper` 1.x client + HTTP/1.1, sans redirection ni proxy). Il envoie
`POST /v1/events` en `application/x-ndjson`, un lot d'un seul flux aux
sequences consecutives, un seul vol par flux. Declencheurs de vidage : 100
evenements, 1 MiB, 1 s depuis le plus ancien en attente, ou arret. Seul un
`200 OK` avec un accuse `wt.sink.ack/0.1` coherent acquitte le lot. Sont
rejouables 408, 429, 5xx, timeout et erreurs de connexion (Retry-After
respecte plafonne a 30 s, sinon repli exponentiel 100 ms..30 s avec jitter
deterministe +/-20 % derive de la graine). Les autres 4xx mettent le flux en
pause, conservent le spool et emettent une alerte stderr. Delais : connexion
1 s, requete 5 s, budget d'arret 3 s.

### `wt-test-sink`

```text
wt-test-sink --socket <chemin> --ndjson <fichier> \
  --test-listen <ip:port> --schema <racine schema/> --rules <repertoire rules/>
```

Validation stricte au demarrage (schema, registre, regles), puis creation ou
reprise du fichier NDJSON. Windows : echec propre au demarrage sur stderr
(socket Unix indisponible).

- Ingestion HTTP/1.1 sur socket Unix (`tokio` + `httparse`, pas de serveur
  `hyper`) : `POST /v1/events`, type `application/x-ndjson`, UTF-8, une ligne
  par enveloppe. Chaque ligne est validee (schema, registre, version
  `wt.event/0.1`, continuite des sequences, chaine `prev_hash`/`hash`,
  `stream_id`, `event_id`, existence de la regle/version pour `rule_event`).
  Le lot est atomique : ecriture NDJSON + fsync avant tout acquittement,
  refus sans ajout partiel (4xx JSON `wt.sink.error/0.1`, alerte stderr). Un
  lot deja acquitte est accepte de facon idempotente sans reecriture
  (`accepted: 0`, meme acquittement). Arret propre : fsync et fermeture. Le
  sink ne supprime jamais d'evenements du NDJSON.
- `--test-listen` est une interface de sante/etat en lecture seule, sans
  ingestion : `GET /healthz` repond `200` avec
  `{"schema_version":"wt.sink.status/0.1","status":"ok","accepted_events":N,"streams":N}`.
  Toute autre methode/chemin est refusee de facon neutre (405/404, corps
  d'erreur `wt.sink.error/0.1` borne).
- Accuse unique : `200 OK` JSON `wt.sink.ack/0.1`
  `{"schema_version":"wt.sink.ack/0.1","stream_id":"...","through_seq":N,"accepted":M}`.

## Backend Podman

`backend::BackendDescriptor` lit et valide le descripteur de backend et ses
capacites declarees selon le contrat minimal ADR-0004. Le binaire ne lance
aucun cycle de vie de conteneur ; il verifie seulement la declaration et la
coherence avec le profil resolu.

## Tests

```text
cargo test -p wt-engine --lib --locked
cargo test -p wt-engine --test '*' --locked
```

Les tests d'integration lancent les binaires reels sur des ports TCP
ephemeres et des repertoires temporaires uniques. Les tests socket Unix sont
compiles sous `#[cfg(unix)]` ; sur Windows, les tests CLI, HTTP, spool,
saturation et le comportement degrade du client sink restent executes.
