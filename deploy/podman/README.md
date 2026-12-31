# Démonstration Podman M0 — leurre et sink de test

Ce répertoire contient le déploiement Podman de démonstration du jalon M0 de
WinnieTrap : un conteneur de leurre `winnietrap-decoy` et un conteneur sink
sidecar `wt-test-sink`, dans deux espaces réseau distincts, reliés uniquement
par une socket Unix partagée. Il met en œuvre la topologie de l'ADR-0005 D7,
D16, D19 et D20.10 et les contraintes de durcissement de l'ADR-0004 D8.

> **État au 2026-12-31.** Les binaires `winnietrap-decoy` et `wt-test-sink`
> sont livrés et la démonstration a réussi sous Windows avec Podman 5.8.10
> (machine rootless, archive locale `deploy/podman/out/20261231T022445Z`,
> ignorée par git). La démonstration WSL2 n'a pas été exécutée localement :
> Podman rootless n'est pas installé dans la distribution Ubuntu et `sudo`
> demande un mot de passe. Les options CLI appliquent le contrat D-033.

## Fichiers

| Fichier | Rôle |
| --- | --- |
| `Containerfile` | Construction multi-étapes des images `decoy` et `sink` ; images de base épinglées par digest. |
| `entrypoint-sink.sh` | Entrypoint du sink : `umask 0077`, répertoire de socket en `0700`, puis exécution de `wt-test-sink`. |
| `demo.ps1` | Démonstration Windows / machine Podman (PowerShell 5.1, UTF-8 avec BOM). |
| `demo.sh` | Démonstration Linux / WSL2 (bash, `set -Eeuo pipefail`). |
| `../../.containerignore` | Exclut `target/`, `.git/`, `out/` et les artefacts locaux du contexte de construction Podman. |
| `.gitignore` | Ignore le répertoire de sortie `out/`. |
| `out/<run_id>/` | Archive de sortie d'une exécution (créée à la demande, ignorée par git). |

## Topologie

Deux espaces réseau distincts, aucun pont entre eux :

```text
Hôte (Windows / machine Podman ou Linux / WSL2)
│
│  127.0.0.1:18080 (interface de test du sink, harnais seulement)
│        │
│  ┌─────▼───────────────────────────────────────────────┐
│  │ wt-sink-net-<run_id> (bridge dédié, non interne)    │
│  │  ┌──────────────────────────────────────────────┐   │
│  │  │ wt-sink-<run_id>                             │   │
│  │  │ binaire wt-test-sink                         │   │
│  │  │ attend POST /v1/events sur socket Unix       │   │
│  │  │ écrit events.ndjson (fsync, déduplication)   │   │
│  │  └───────┬───────────────────────────┬──────────┘   │
│  └──────────┼───────────────────────────┼──────────────┘
│             │ volume socket partagé     │ volume données sink
│             │ wt-socket-<run_id>        │ wt-sink-data-<run_id>
│             │ (rw :U côté sink)         │
│             │ (ro côté leurre)          │
│  ┌──────────┴───────────────────────────┴──────────────┐
│  │ wt-decoy-<run_id> — --network none (boucle locale)   │
│  │  ┌──────────────────────────────────────────────┐    │
│  │  │ winnietrap-decoy (UID 10001:10001)           │    │
│  │  │ écoute 127.0.0.1:80, aucun port publié       │    │
│  │  │ rootfs lecture seule, cap-drop ALL           │    │
│  │  │ spool : wt-spool-<run_id>                    │    │
│  │  └──────────────────────────────────────────────┘    │
│  │  requête de démonstration émise par un client HTTP   │
│  │  éphémère partageant CE namespace réseau             │
│  │  (podman run --network container:wt-decoy-...)       │
│  │  contre http://127.0.0.1:80/...                      │
│  └──────────────────────────────────────────────────────┘
```

### Leurre (`wt-decoy-<run_id>`)

- Réseau `none` : seule l'interface de boucle locale existe dans le namespace
  du conteneur. Aucune route par défaut, aucune interface vers le réseau de
  test, le réseau du sink ou Internet, aucun port publié.
- Rootfs en lecture seule (`--read-only`), `/tmp` en `tmpfs` borné
  (`size=16m`, `noexec`, `nosuid`, `nodev`).
- Utilisateur non root `10001:10001`, `--cap-drop=ALL`,
  `--security-opt=no-new-privileges`, limites `pids-limit=64`, `memory=128m`,
  `cpus=1`. Ni mode privilégié, ni `--network=host`, ni socket Podman monté.
- Écoute sur `127.0.0.1:80` dans son propre namespace réseau. Le port 80 est
  autorisé sans capacité supplémentaire par l'abaissement du seuil des ports
  non privilégiés dans ce namespace :
  `--sysctl net.ipv4.ip_unprivileged_port_start=80`.
- Volume persistant de spool `wt-spool-<run_id>` monté sur
  `/var/lib/winnietrap/spool`.
- Volume de socket `wt-socket-<run_id>` monté en lecture seule sur
  `/run/winnietrap`. Le client de spool du leurre se connecte à
  `/run/winnietrap/sink.sock` et livre ses lots en HTTP/1.1
  (`POST /v1/events`, `application/x-ndjson`, UTF-8), conformément à
  l'ADR-0005 D16.

### Sink sidecar (`wt-sink-<run_id>`)

- Espace réseau dédié `wt-sink-net-<run_id>` ; le leurre n'y est pas attaché.
  Seul le sink est connecté à ce réseau.
- Interface de test du sink publiée sur `127.0.0.1:18080` de l'hôte uniquement
  (`--publish 127.0.0.1:18080:18080`), pour le harnais seulement. Elle ne porte
  jamais l'ingestion des événements : celle-ci passe exclusivement par la
  socket Unix (ADR-0005 D16, D19).
- Possède la socket : volume `wt-socket-<run_id>` monté en `:U` sur
  `/run/winnietrap`. L'entrypoint applique `umask 0077` et `chmod 0700` sur le
  répertoire ; la socket doit avoir des permissions sans bit groupe ni autres
  (vérifié par la démonstration : mode `^[0-7]00$`).
- Volume de données `wt-sink-data-<run_id>` monté en `:U` sur
  `/var/lib/winnietrap/sink` ; le journal durable est
  `/var/lib/winnietrap/sink/events.ndjson`.
- Rootfs en lecture seule, `/tmp` en `tmpfs` borné, utilisateur `10001:10001`,
  `--cap-drop=ALL`, `--security-opt=no-new-privileges`, limites
  `pids-limit=64`, `memory=256m`, `cpus=1`.

Le sink est un banc d'essai M0 sans authentification ni TLS (ADR-0005 D19 :
limite assumée, non conforme à l'invariant 14 de production). Il valide
schéma, registre et chaîne de hachage, ajoute le lot au NDJSON avec
synchronisation disque, déduplique et renvoie l'accusé `wt.sink.ack/0.1`.

### Requête de démonstration

La requête de démonstration est émise **depuis l'espace réseau du leurre** :
le client HTTP éphémère (`curlimages/curl` épinglé par digest) partage le
namespace réseau du leurre avec `--network container:wt-decoy-<run_id>` et
appelle `http://127.0.0.1:80` avec un chemin de traversée encodé
(`/cgi-bin/.%2e/%2e%2e/%2e%2e/etc/passwd`, `--path-as-is`). Aucun port du
leurre n'est publié sur l'hôte et le client n'a accès à aucun autre réseau.

### Sortie archivée

Chaque exécution crée `deploy/podman/out/<run_id>/` (ignoré par git) avec :

| Fichier | Contenu |
| --- | --- |
| `report.txt` | Rapport de la démonstration : versions, contrôles d'isolation, résultats des sondes, compteurs NDJSON, `RESULTAT=succes` ou `RESULTAT=echec`. |
| `decoy.log`, `sink.log` | Journaux des conteneurs. |
| `inspect-decoy.json`, `inspect-sink.json` | Inspections Podman complètes (réseau, ports, montages, sécurité). |
| `build-decoy.log`, `build-sink.log` | Journaux de construction (si construction activée). |
| `demo-response.txt` | En-têtes et corps de la réponse de démonstration du leurre. |
| `events.ndjson` | Copie du journal NDJSON du sink. |

L'archive est destinée à être rattachée au rapport de gate M0 (ADR-0005
D20.10) ; elle n'est pas publiée automatiquement. Par défaut, conteneurs,
volumes et réseau sont supprimés en fin d'exécution ; l'option
`-KeepResources` (PowerShell) ou `WT_KEEP_RESOURCES=1` (bash) les conserve
pour inspection.

## Prérequis

- **Podman 5.8.x** (version observée sur le poste de travail : 5.8.10) et son
  client `podman` sur le `PATH`. Les scripts appellent `podman` et n'utilisent
  ni Docker ni `podman-compose`.
- **Windows** : machine Podman démarrée manuellement au préalable
  (`podman machine start`). Les scripts **ne démarrent pas** la machine et
  échouent avec un message explicite si `podman info` n'aboutit pas. PowerShell
  5.1 ou ultérieur ; `demo.ps1` est encodé en UTF-8 avec BOM pour que
  PowerShell 5.1 lise correctement les accents.
- **Linux / WSL2** : Podman natif ou, sous WSL2, client distant relié à la
  machine Podman ([guide du poste Windows](../../docs/guides/poste-windows-podman.md),
  à vérifier), bash, `coreutils`, `timeout` et le support `/dev/tcp` de
  bash (utilisé par la sonde TCP). `python3` est optionnel : s'il est présent,
  `demo.sh` valide chaque ligne NDJSON avec le module `json` ; sinon le
  contrôle est marqué `non_execute` et les contrôles de non-vacuité et de
  présence de l'événement suffisent. `demo.ps1` utilise `ConvertFrom-Json`.
- **Images** : la construction télécharge les images de base et les crates
  depuis Internet. Les images de base sont épinglées par digest de manifeste
  multi-arch, résolus depuis Docker Hub le 2026-12-31 :
  - `docker.io/library/rust:1.101.0-slim-bookworm@sha256:caa025454039d15b7ee1b7b546feda744fd691614fb9a9299c92b33459e0d7de`
  - `docker.io/library/debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c`
  - client de démonstration :
    `docker.io/curlimages/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c`

  Les noms sont complets : un Podman Linux sans registre de recherche
  configuré peut donc construire les images sans réglage.
  Une fois les images construites, la démonstration elle-même n'a pas besoin
  d'Internet : le leurre est en `--network none` et le client de démonstration
  partage ce namespace.
- **Binaires attendus** : `winnietrap-decoy` et `wt-test-sink`, compilés par
  l'étape `builder` du `Containerfile` avec
  `cargo build --release --locked --workspace --bin winnietrap-decoy --bin wt-test-sink`.
  Les paquets de règles (`rules/WT-R-0001`), le profil de leurre
  (`decoys/apache-2.4.49`) et les schémas (`schema/`) sont copiés dans les
  images sous `/opt/winnietrap/`.
- **REPO_ROOT** : le `Containerfile` attend la racine du dépôt comme contexte
  de construction ; les scripts s'y placent eux-mêmes. Le `Containerfile` ne
  copie que `Cargo.toml`, `Cargo.lock`, `crates/`, `schema/`, `rules/`,
  `decoys/` et `deploy/podman/entrypoint-sink.sh` ; `rust-toolchain.toml` et
  les autres répertoires ne sont pas copiés dans les images.

## Commandes

### Construction et démonstration sous Windows

```powershell
# 1. Démarrer la machine Podman si nécessaire (hors script)
podman machine start
podman info

# 2. Construire les images et exécuter la démonstration
powershell -ExecutionPolicy Bypass -File deploy\podman\demo.ps1

# Variantes
powershell -ExecutionPolicy Bypass -File deploy\podman\demo.ps1 -SkipBuild
powershell -ExecutionPolicy Bypass -File deploy\podman\demo.ps1 -KeepResources
```

### Construction et démonstration sous Linux / WSL2

```bash
# Depuis la racine du dépôt
bash deploy/podman/demo.sh

# Réutiliser des images déjà construites
WT_BUILD_IMAGES=0 bash deploy/podman/demo.sh

# Conserver les ressources pour inspection
WT_KEEP_RESOURCES=1 bash deploy/podman/demo.sh

# Vérification de syntaxe sans exécution
bash -n deploy/podman/demo.sh
bash -n deploy/podman/entrypoint-sink.sh
```

### Construction manuelle des images

```bash
podman build --target decoy --tag localhost/winnietrap-decoy:m0 \
  --file deploy/podman/Containerfile .
podman build --target sink --tag localhost/winnietrap-sink:m0 \
  --file deploy/podman/Containerfile .
```

### Nettoyage manuel après `-KeepResources`

Les noms incluent le `<run_id>` affiché dans `report.txt` :

```bash
podman rm -f wt-decoy-<run_id> wt-sink-<run_id>
podman network rm -f wt-sink-net-<run_id>
podman volume rm -f wt-spool-<run_id> wt-socket-<run_id> wt-sink-data-<run_id>
```

### Ce que fait la démonstration

1. Vérifie `podman` et `podman info`, consigne versions et horodatage UTC.
2. Construit les images `decoy` et `sink` sauf si la construction est désactivée.
3. Crée les volumes `wt-socket-*`, `wt-sink-data-*`, `wt-spool-*` et le réseau
   `wt-sink-net-*`.
4. Démarre le sink, attend la socket Unix, puis démarre le leurre.
5. Contrôle l'isolation par `podman inspect` : réseau `none` du leurre,
   rootfs en lecture seule, utilisateur `10001`, capacités retirées, aucun port
   publié pour le leurre, réseau dédié du sink, port de test lié à
   `127.0.0.1:18080` et jamais à `0.0.0.0`, socket de type `socket` visible
   depuis le leurre, permissions de socket sans bit groupe/autres.
6. Vérifie la joignabilité TCP de `127.0.0.1:18080` depuis l'hôte.
7. Émet une sonde sortante depuis l'espace réseau du leurre vers
   `http://192.0.2.1:80/` (TEST-NET-1, RFC 5737, jamais une cible réelle) et
   attend un échec.
8. Envoie la requête de démonstration depuis l'espace réseau du leurre contre
   `127.0.0.1:80`, vérifie un `HTTP/1.x 200` et archive la réponse.
9. Attend que le NDJSON du sink soit non vide, émet une seconde sonde sortante
   (échec attendu), arrête proprement le leurre puis le sink (vidage du spool à
   l'arrêt).
10. Archive journaux, inspections, réponse et `events.ndjson` ; vérifie que le
    NDJSON contient au moins une ligne JSON valide et l'événement
    `wt.http.path_traversal` ; écrit `RESULTAT=succes` ou `RESULTAT=echec`.

En cas d'échec, les journaux disponibles sont capturés, `RESULTAT=echec` est
ajouté au rapport et les ressources sont supprimées (sauf conservation
demandée).

## Adresse source et quota par source

Le leurre limite les connexions simultanées par adresse source (16 par défaut).
Si le réseau du conteneur masque cette adresse, tous les clients partagent un
seul quota : un attaquant peut alors de nouveau bloquer les autres, et les
événements portent une adresse inutilisable pour un blocage.

Constat du 2026-12-31 avec Podman 4.9.3 sous Linux : un serveur TCP minimal dans
un conteneur, port publié, trois clients sur l'hôte, dont un sur son adresse
non locale (`192.0.2.2` ici).

| Mode réseau | Adresse vue pour un client sur l'adresse non locale de l'hôte | Adresse réelle conservée |
| --- | --- | --- |
| Rootful, bridge (netavark) | `192.0.2.2` | Oui |
| Rootless, défaut de cette version (slirp4netns, `rootlessport`) | `10.0.2.100` | **Non**, tous les clients confondus |
| Rootless, réseau bridge nommé | `10.89.0.2` | **Non**, tous les clients confondus |
| Rootless, `slirp4netns:port_handler=slirp4netns` | `192.0.2.2` | Oui |
| Rootless, `pasta` | `192.0.2.1` | Non concluant : client et conteneur sur le même hôte |

Les clients passant par la boucle locale de l'hôte sont réécrits dans presque
tous les modes ; ce n'est pas représentatif d'un attaquant distant.

Avant toute exposition réelle, envoyer une requête depuis **deux machines
distantes** et vérifier que `source.ip` diffère dans les événements. Ce constat
n'a pas été refait avec Podman 5.8, ni avec la machine Podman sous Windows, ni
depuis une machine distante. La démonstration M0 n'est pas concernée : le leurre
y est en `--network none`, avec un seul client.

## Variables et options CLI

Les options des binaires sont centralisées en tête de `demo.ps1` et de
`demo.sh`, et les chemins dans le `Containerfile`. Elles appliquent le
contrat D-033 (`docs/plan.md`) : noms d'options, format de graine et chemins
internes sont alignés sur l'implémentation livrée. Toute évolution du contrat
modifie les deux scripts, le `Containerfile` et la décision D-033 ensemble.

| Variable (`demo.sh` / `demo.ps1`) | Valeur par défaut | Rôle |
| --- | --- | --- |
| `BUILD_IMAGES` (`WT_BUILD_IMAGES`) / `-SkipBuild` | `1` / construction activée | Construire les images avant la démonstration. |
| `KEEP_RESOURCES` (`WT_KEEP_RESOURCES`) / `-KeepResources` | `0` / suppression | Conserver conteneurs, volumes et réseau. |
| `WT_DECOY_IMAGE` / `$DecoyImage` | `localhost/winnietrap-decoy:m0` | Image du leurre. |
| `WT_SINK_IMAGE` / `$SinkImage` | `localhost/winnietrap-sink:m0` | Image du sink. |
| `DECOY_RULE_PATH`, `DECOY_PROFILE_PATH`, `DECOY_SCHEMA_PATH` | `/opt/winnietrap/rules/WT-R-0001`, `/opt/winnietrap/decoys/apache-2.4.49`, `/opt/winnietrap/schema` | Données du leurre dans l'image. |
| `DECOY_SPOOL_DIR` | `/var/lib/winnietrap/spool` | Volume persistant du spool. |
| `SOCKET_DIR`, `SOCKET_PATH` | `/run/winnietrap`, `/run/winnietrap/sink.sock` | Volume partagé et socket Unix. |
| `SINK_DATA_DIR`, `SINK_NDJSON_PATH` | `/var/lib/winnietrap/sink`, `/var/lib/winnietrap/sink/events.ndjson` | Volume de données et journal NDJSON du sink. |
| `DECOY_HTTP_PORT` | `80` | Port d'écoute du leurre dans son namespace réseau. |
| `SINK_TEST_HOST_BIND`, `SINK_TEST_HOST_PORT`, `SINK_TEST_CONTAINER_PORT` | `127.0.0.1`, `18080`, `18080` | Interface de test du sink publiée sur la boucle locale de l'hôte. |
| `WAIT_TIMEOUT_SECONDS` | `30` | Délai maximal des attentes (socket, TCP, requête, NDJSON). |
| `DEMO_REQUEST_PATH` | `/cgi-bin/.%2e/%2e%2e/%2e%2e/etc/passwd` | Requête canonique CVE-2021-41773, à vérifier contre la règle WT-R-0001. |
| `OUTBOUND_PROBE_URL` | `http://192.0.2.1:80/` | Cible TEST-NET-1 pour les sondes d'absence de route sortante. |
| `DECOY_ARGS` | voir ci-dessous | Options passées à `winnietrap-decoy`. |
| `SINK_ARGS` | voir ci-dessous | Options passées à `wt-test-sink`. |

Options supposées du leurre :

```text
winnietrap-decoy
  --rule        /opt/winnietrap/rules/WT-R-0001
  --decoy       /opt/winnietrap/decoys/apache-2.4.49
  --schema      /opt/winnietrap/schema
  --listen      127.0.0.1:80
  --spool-dir   /var/lib/winnietrap/spool
  --sink-socket /run/winnietrap/sink.sock
  --seed        000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
```

Options supposées du sink :

```text
wt-test-sink
  --socket      /run/winnietrap/sink.sock
  --ndjson      /var/lib/winnietrap/sink/events.ndjson
  --test-listen 0.0.0.0:18080
  --schema      /opt/winnietrap/schema
  --rules       /opt/winnietrap/rules
```

Remarques :

- Le sink écoute sur `0.0.0.0:18080` **à l'intérieur de son conteneur**, mais
  Podman ne publie ce port que sur `127.0.0.1:18080` de l'hôte. La
  démonstration vérifie l'absence de publication sur `0.0.0.0`. Le sink est le
  seul conteneur du réseau `wt-sink-net-*`.
- La graine de démonstration est une valeur de test publique (32 octets en
  hexadécimal) ; elle est capturée dans le rapport et ne doit jamais être un
  secret réel (invariant 3, invariant 7).
- `demo.ps1` n'expose que les commutateurs `-SkipBuild` et `-KeepResources` ;
  les images et chemins restent des variables modifiables en tête de script.

## Couverture des critères ADR-0005 D20

La démonstration Podman vise le critère **D20.10**. Les autres critères M0
sont couverts par la CI et le gate, rappelés ici pour situer le périmètre.

| Critère | Couverture |
| --- | --- |
| D20.1 Build et tests Windows + WSL2/Ubuntu | CI `.github/workflows/ci.yml` : `test` sur `ubuntu-24.04` et `windows-latest` (build, tests unitaires `--lib`, tests d'intégration `--test '*'`), `lint` (fmt, clippy `-D warnings`). La présente démonstration n'exécute pas les tests unitaires. |
| D20.2 Règle WT-R-0001 valide | Job CI `rule-validate` : `cargo run -p wt-gate --locked --bin wt -- validate rules/WT-R-0001`. |
| D20.3 à D20.6 HappyPath, ErrorPath, Boundaries, empreinte | Tests des crates, fixtures de la règle et gate `wt validate` ; hors périmètre de la démo Podman. |
| D20.7 Intégration socket réel et conditions dégradées | Tests d'intégration des crates ; la démo vérifie la socket réelle et l'arrivée du NDJSON, pas la reprise après arrêt du sink ni la saturation du spool. |
| D20.8 Mutation ≥ 95 % | CI : `cargo mutants --workspace --cargo-arg=--locked` puis `wt gate mutation mutants.out/outcomes.json`, sur PR, master et nightly ; artefact `mutation-report`. |
| D20.9 SCA, SBOM, dépendances M0 | CI : `cargo deny check`, `cargo audit`, `wt gate deps`, SBOM CycloneDX JSON 1.5 ; `deny.toml` interdit les crates exclus (TLS hors M0, OpenSSL, ring, YAML, journaux, dates, frameworks HTTP). |
| **D20.10 Démonstration conteneur → sink** | Détail ci-dessous. |
| D20.11 Revue humaine et acceptation | Hors périmètre des scripts ; PR soumise à revue, aucun auto-fusion. |
| D20.12 Frontières des crates | CI : `wt gate deps` ; hors périmètre Podman. |
| D20.13 Déterminisme borné | Leurre déterministe par graine ; hors périmètre direct de la démo (tests et gate). |

### Détail de D20.10

| Exigence D20.10 | Mise en œuvre et contrôle |
| --- | --- |
| Deux conteneurs à espaces réseau distincts | Leurre `--network none` ; sink attaché à `wt-sink-net-<run_id>` ; aucun conteneur ne partage le réseau de l'autre. Vérifié par `podman inspect --format '{{.HostConfig.NetworkMode}}'`. |
| Leurre sans route par défaut, sans interface vers le réseau de test ou Internet, sans port publié | `--network none` (boucle locale seule), `podman port` du leurre vide, sondes sortantes vers `192.0.2.1:80` avant et après la requête, échec attendu. |
| Spool sur volume persistant | Volume nommé `wt-spool-<run_id>` monté sur `/var/lib/winnietrap/spool` ; il survit à l'arrêt du conteneur et n'est supprimé qu'au nettoyage. La persistance après redémarrage n'est pas testée par la démo (voir D20.7). |
| Lots livrés en HTTP/1.1 sur la socket Unix partagée | Socket `/run/winnietrap/sink.sock` sur volume nommé, montée en lecture seule côté leurre et en `:U` côté sink ; type `socket` vérifié depuis le leurre, permissions sans bit groupe/autres, réception du NDJSON par le sink. Le protocole détaillé est couvert par les tests d'intégration. |
| Sink sidecar possède la socket, son propre espace réseau, interface de test sur 127.0.0.1 de l'hôte seulement | Entrypoint sink `umask 0077` et répertoire `0700` ; socket contrôlée par le sink ; réseau `wt-sink-net-*` ; port publié `127.0.0.1:18080:18080` ; absence de `0.0.0.0` vérifiée ; sonde TCP depuis l'hôte. |
| Requête de démonstration émise depuis l'espace réseau du leurre contre sa boucle locale | Client `curlimages/curl` éphémère avec `--network container:wt-decoy-<run_id>` ; requête `http://127.0.0.1:80/cgi-bin/.%2e/%2e%2e/%2e%2e/etc/passwd` ; réponse `HTTP/1.x 200` archivée dans `demo-response.txt`. |
| Événements NDJSON acceptés par le sink ; schéma, registre, chaîne de hachage et continuité des séquences vérifiés | Le sink valide schéma, registre et chaîne à l'ingestion et n'accuse (`200`, `wt.sink.ack/0.1`) qu'après écriture durable (D16, D19). La démo vérifie que `events.ndjson` est non vide, que chaque ligne est un JSON valide et que l'événement `wt.http.path_traversal` est présent. **La revalidation indépendante du schéma, du registre, de la chaîne de hachage et de la continuité des séquences n'est pas réimplémentée dans le script** : elle relève du sink, des tests d'intégration et, si un vérificateur `wt` est disponible, du gate. Point à compléter dans le rapport de gate M0. |
| Absence de flux sortant déclenché par une entrée | Deux sondes sortantes depuis l'espace réseau du leurre (avant et après la requête), échec attendu ; le leurre est en `--network none`, aucune sortie n'est possible. La sonde ne teste pas le sink, dont le réseau n'est pas interne (voir limites). |
| Joignabilité du sink sans interface de test | L'ingestion emprunte uniquement la socket Unix : la socket est vérifiée et le NDJSON arrive sans que le client de démonstration passe par l'interface de test. L'interface TCP `127.0.0.1:18080` n'est utilisée que pour vérifier la joignabilité du harnais. |
| Script reproductible versionné et sortie archivée dans le rapport de gate | `demo.ps1`, `demo.sh`, `Containerfile` et `entrypoint-sink.sh` versionnés ; sortie complète dans `deploy/podman/out/<run_id>/` (ignorée par git) à joindre au rapport de gate par l'orchestrateur. |
| Exécutée sous Windows (machine Podman) et sous WSL2 | `demo.ps1` pour Windows/machine Podman : **exécuté avec succès le 2026-12-31** (Podman 5.8.10, `RESULTAT=succes`, archive locale `out/20261231T022445Z`). `demo.sh` pour Linux/WSL2 : **non exécuté localement** (Podman rootless absent de la distribution WSL2 et mot de passe `sudo` requis) ; reste à exécuter sur un hôte Linux avec Podman rootless. |

## Limites

- **Aucun laboratoire réel, aucun environnement exposé.** La démonstration est
  un banc d'essai M0 local. Le leurre n'a aucun port publié, aucune route par
  défaut et aucune interface hors boucle locale. Le niveau de fidélité publié
  reste `not_claimed` (exception datée M0, arbitrage A-07) ; aucune sonde
  externe (nmap, p0f, whatweb, nuclei, etc.) n'est exécutée.
- **TLS exclu de M0.** Aucune écoute TLS, aucun matériel de clé, aucun
  certificat. HTTP/2, HTTP/3 et le décodage chunked sont hors M0.
- **Sink de test, pas sink de production.** Pas d'authentification, pas de
  TLS, pas de poussée SIEM, pas d'ancrage externe : le sink M0 est un banc
  d'essai explicitement non conforme à l'invariant 14 de production (ADR-0005
  D19, arbitrage A-04). L'interface de test et la socket Unix ne conviennent
  qu'à un hôte de test isolé.
- **Réseau du sink non interne.** Podman rootless (pilote pasta) ne publie pas
  de port hôte sur un réseau `--internal`. Le réseau `wt-sink-net-*` est donc
  un bridge dédié non interne, auquel seul le sink est attaché ; le sink y
  dispose d'une route vers le bridge. Le leurre, lui, est en `--network none`
  et ne peut atteindre ni le sink ni Internet. En production, le sink serait
  placé sur un réseau interne sans route sortante, avec un accès de test
  distinct ou désactivé.
- **Boucle locale de l'interface de test.** La publication est demandée sur
  `127.0.0.1:18080`. Sous Windows, le transfert de port de la machine Podman
  vers `127.0.0.1` de l'hôte doit être vérifié sur la version installée
  (5.8.10) ; certaine documentation fait état de régressions de liaison sur
  `127.0.0.1` dans d'autres versions. La démonstration échoue explicitement si
  le port n'est pas joignable ou s'il est publié sur `0.0.0.0`.
- **Port 80 sans capacité.** L'écoute sur le port 80 repose sur
  `--sysctl net.ipv4.ip_unprivileged_port_start=80` dans le namespace réseau du
  conteneur. Si une version de Podman refusait ce réglage en rootless, le
  repli prévu par la documentation est `--cap-add=NET_BIND_SERVICE` (capacité
  unique, à documenter dans le profil de déploiement) ; ne pas l'ajouter
  silencieusement.
- **Volumes et permissions.** Le montage `:U` demande à Podman d'ajuster le
  propriétaire du volume à l'UID/GID du conteneur. L'entrypoint du sink
  applique `umask 0077` et `0700` sur `/run/winnietrap` ; si la socket n'a pas
  les permissions attendues, le rapport échoue sur le contrôle
  `sink_socket_mode`. Sur les hôtes SELinux, un étiquetage `:Z` pourrait être
  nécessaire ; il n'est pas activé ici. L'exécution Windows du 2026-12-31 sur
  machine Podman rootless s'est déroulée sans SELinux ; un hôte Linux avec
  SELinux reste à vérifier.
- **Limites de ressources.** `--memory`, `--cpus` et `--pids-limit` supposent
  la délégation cgroups v2 en rootless ; leur effet n'est pas revendiqué comme
  preuve de profil d'empreinte ni comme frontière de sécurité face à un hôte
  compromis. Ils bornent seulement la consommation du banc d'essai.
- **Leurre non root et rootfs en lecture seule.** Le rootfs est en lecture
  seule et les données copiées sont rendues non modifiables dans l'image ; le
  spool et la socket sont les seuls montages inscriptibles (le volume socket
  est monté en lecture seule côté leurre). Le conteneur ne monte ni socket
  Podman, ni répertoire de l'hôte, ni périphérique.
- **Environnements où la démonstration a réussi.** Le 2026-12-31, `demo.ps1`
  a réussi avec Podman 5.8.10 (machine rootless, images reconstruites) :
  `RESULTAT=succes`, requête HTTP 200, événement `wt.http.path_traversal`
  valide dans le NDJSON, socket en 0700, capacités effectives et bornées
  nulles, aucune route sortante. L'archive `out/20261231T022445Z` reste
  locale et ignorée par git. Le même jour, `demo.sh`, construction
  comprise, a réussi sous Ubuntu 24.04 avec Podman 4.9.3 et aucun registre de
  recherche configuré. Limites de cet essai : Podman lancé en root, crates
  fournies hors ligne au conteneur de construction (proxy de l'environnement).
  Restent à vérifier : `demo.sh` sous WSL2 et avec Podman 5.8.
- **Images et dérives.** Les digests des images de base ont été résolus le
  2026-12-31 ; toute mise à jour de digest ou de version de client de
  démonstration doit passer par une PR relue. Aucune mise à jour automatique
  des images de conteneur n'est configurée (Dependabot ne couvre que Cargo et
  GitHub Actions).
- **Dépendances de la démonstration.** `curlimages/curl` est utilisé
  uniquement pour émettre la requête de test et les sondes depuis le namespace
  du leurre ; il n'est pas embarqué dans les images du leurre ou du sink et
  n'est pas une dépendance runtime de WinnieTrap.
- **Pas de test de reprise ni de charge.** La démo ne simule ni l'arrêt du
  sink en cours de flux, ni la saturation du spool, ni la reprise avec
  déduplication ; ces conditions relèvent des tests d'intégration (D20.7).

## Points ouverts

1. **Options CLI et chemins des binaires** : alignés sur le contrat D-033 ;
   vérifiés par la démonstration Windows réussie du 2026-12-31.
2. **Validation indépendante du NDJSON** : la démo vérifie le JSON et la
   présence de `wt.http.path_traversal` ; le sink valide de son côté schéma,
   registre et chaîne. Une revalidation par le binaire `wt` en CI ou dans un
   banc externe reste souhaitable avant de déclarer D20.10 clos.
3. **Port 80 sans privilège** : `--sysctl net.ipv4.ip_unprivileged_port_start=80`
   fonctionne avec Podman 5.8.10 rootless et `--network none` ; le repli
   `--cap-add=NET_BIND_SERVICE` n'a pas été nécessaire.
4. **Transfert de port Windows** vers `127.0.0.1:18080` : vérifié sur la
   machine Podman 5.8.10 (`sink_test_interface_joignable=true`) et consigné
   dans `report.txt`.
5. **Volumes `:U` et permissions** : vérifiés (`decoy_socket_type=socket`,
   `sink_socket_mode=700`).
6. **Exécution Windows et WSL2** : Windows réussi (archive locale
   `out/20261231T022445Z`) ; WSL2 restant à exécuter dans un environnement
   Linux avec Podman rootless. Ne pas présenter M0 comme clos avant cette
   seconde exécution ou une décision d'orchestrateur la remplaçant.
7. **Intégration au rapport de gate** : l'archive `out/<run_id>/` est locale et
   ignorée par git ; le rapport de gate M0 référence son chemin et son contenu
   sans la committer.

## Références

- `AGENTS.md` §2, §3.2, §3.5, §6, §7.
- `docs/adr/0002-stack-rust.md` D20, D22, D23, D24, D26, D27, D28, D29.
- `docs/adr/0004-empreinte-et-backends.md` D8, D9, D10, D22.
- `docs/adr/0005-decoupage-et-m0.md` D7, D8, D16, D19, D20, D21.
- `docs/adr/0007-tls.md` (accepté le 2026-12-31) D32 à D35 : TLS hors M0,
  `rustls`/`tokio-rustls`/`aws-lc-rs` absents du lock M0.
- `.github/workflows/ci.yml`, `.github/workflows/scheduled.yml`,
  `.github/dependabot.yml` et `deny.toml` pour la chaîne d'approvisionnement.
