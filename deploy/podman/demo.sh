#!/usr/bin/env bash
# Démonstration Podman M0 de WinnieTrap — Linux / WSL2, bash.
#
# Références : ADR-0005 D7, D16, D19, D20.10 ; ADR-0004 D8.
#
# Cette démonstration construit (par défaut) les images du leurre et du sink,
# démarre les deux conteneurs dans deux espaces réseau distincts, envoie la
# requête de démonstration depuis l'espace réseau du leurre contre sa boucle
# locale, vérifie l'arrivée de l'événement NDJSON dans le sink, l'absence de
# flux sortant et la joignabilité de l'interface de test du sink sur
# 127.0.0.1 de l'hôte, puis archive journaux, NDJSON, inspections et rapport
# dans deploy/podman/out/<horodatage>/ (répertoire ignoré par git).
#
# Prérequis : Podman 5.8.x, machine Podman démarrée sous Windows ou Podman
# natif sous Linux/WSL2. Le script NE démarre PAS la machine Podman.
#
# Les options de ligne de commande des binaires winnietrap-decoy et
# wt-test-sink sont centralisées dans les variables DECOY_ARGS et SINK_ARGS
# ci-dessous suivent le contrat D-033 (docs/plan.md).
#
# Usage :
#   bash deploy/podman/demo.sh
#   WT_BUILD_IMAGES=0 WT_KEEP_RESOURCES=1 bash deploy/podman/demo.sh

set -Eeuo pipefail

# ---------------------------------------------------------------------------
# Variables de configuration — à revoir avec l'agent moteur si nécessaire
# ---------------------------------------------------------------------------
BUILD_IMAGES="${WT_BUILD_IMAGES:-1}"       # 1 = construit les images avant la démo
KEEP_RESOURCES="${WT_KEEP_RESOURCES:-0}"   # 1 = conserve conteneurs, volumes et réseau

DECOY_IMAGE="${WT_DECOY_IMAGE:-localhost/winnietrap-decoy:m0}"
SINK_IMAGE="${WT_SINK_IMAGE:-localhost/winnietrap-sink:m0}"
# Client HTTP épinglé par digest (servant uniquement à émettre la requête de
# démonstration dans l'espace réseau du leurre et à tester l'absence de route).
DEMO_CLIENT_IMAGE="docker.io/curlimages/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c"

DECOY_UID="10001:10001"
SINK_UID="10001:10001"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
CONTAINERFILE_REL="deploy/podman/Containerfile"
OUTPUT_ROOT="$SCRIPT_DIR/out"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$OUTPUT_ROOT/$RUN_ID"
REPORT_FILE="$OUT_DIR/report.txt"

DECOY_NAME="wt-decoy-$RUN_ID"
SINK_NAME="wt-sink-$RUN_ID"
NETWORK_NAME="wt-sink-net-$RUN_ID"
SPOOL_VOLUME="wt-spool-$RUN_ID"
SOCKET_VOLUME="wt-socket-$RUN_ID"
SINK_DATA_VOLUME="wt-sink-data-$RUN_ID"

# Chemins à l'intérieur des conteneurs (voir Containerfile).
DECOY_RULE_PATH="/opt/winnietrap/rules/WT-R-0001"
DECOY_PROFILE_PATH="/opt/winnietrap/decoys/apache-2.4.49"
DECOY_SCHEMA_PATH="/opt/winnietrap/schema"
SINK_SCHEMA_PATH="/opt/winnietrap/schema"
SINK_RULES_PATH="/opt/winnietrap/rules"
DECOY_SPOOL_DIR="/var/lib/winnietrap/spool"
SOCKET_DIR="/run/winnietrap"
SOCKET_PATH="/run/winnietrap/sink.sock"
SINK_DATA_DIR="/var/lib/winnietrap/sink"
SINK_NDJSON_PATH="/var/lib/winnietrap/sink/events.ndjson"

# Harnais et réseau.
DECOY_HTTP_PORT="80"
SINK_TEST_HOST_BIND="127.0.0.1"
SINK_TEST_HOST_PORT="18080"
SINK_TEST_CONTAINER_PORT="18080"
WAIT_TIMEOUT_SECONDS="30"
DEMO_REQUEST_PATH='/cgi-bin/.%2e/%2e%2e/%2e%2e/etc/passwd'
OUTBOUND_PROBE_URL="http://192.0.2.1:80/"   # TEST-NET-1 (RFC 5737), jamais une cible réelle

# Options CLI des binaires : contrat D-033 (docs/plan.md).
DECOY_ARGS=(
    --rule "$DECOY_RULE_PATH"
    --decoy "$DECOY_PROFILE_PATH"
    --schema "$DECOY_SCHEMA_PATH"
    --listen "127.0.0.1:${DECOY_HTTP_PORT}"
    --spool-dir "$DECOY_SPOOL_DIR"
    --sink-socket "$SOCKET_PATH"
    --seed "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
)
SINK_ARGS=(
    --socket "$SOCKET_PATH"
    --ndjson "$SINK_NDJSON_PATH"
    --test-listen "0.0.0.0:${SINK_TEST_CONTAINER_PORT}"
    --schema "$SINK_SCHEMA_PATH"
    --rules "$SINK_RULES_PATH"
)

# ---------------------------------------------------------------------------
# Sortie archivée et nettoyage
# ---------------------------------------------------------------------------
mkdir -p "$OUT_DIR"
: > "$REPORT_FILE"
CAPTURED_LOGS=0

report() {
    printf '%s\n' "$*" | tee -a "$REPORT_FILE"
}

cleanup() {
    local status=$?
    trap - EXIT
    if [ "$status" -ne 0 ] && [ "$CAPTURED_LOGS" = "0" ]; then
        if command -v podman >/dev/null 2>&1; then
            if podman inspect "$DECOY_NAME" >/dev/null 2>&1; then
                podman logs "$DECOY_NAME" > "$OUT_DIR/decoy.log" 2>&1 || true
            fi
            if podman inspect "$SINK_NAME" >/dev/null 2>&1; then
                podman logs "$SINK_NAME" > "$OUT_DIR/sink.log" 2>&1 || true
            fi
        fi
        printf 'RESULTAT=echec\n' >> "$REPORT_FILE"
    fi
    if [ "$KEEP_RESOURCES" != "1" ] && command -v podman >/dev/null 2>&1; then
        podman rm -f "$DECOY_NAME" "$SINK_NAME" >/dev/null 2>&1 || true
        podman network rm -f "$NETWORK_NAME" >/dev/null 2>&1 || true
        podman volume rm -f "$SPOOL_VOLUME" "$SOCKET_VOLUME" "$SINK_DATA_VOLUME" >/dev/null 2>&1 || true
    fi
    exit "$status"
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# Vérifications préalables
# ---------------------------------------------------------------------------
command -v podman >/dev/null 2>&1 || {
    echo "ERREUR : podman introuvable sur le PATH." >&2
    exit 1
}
if ! podman info >/dev/null 2>&1; then
    echo "ERREUR : Podman n'est pas joignable (machine Podman arrêtée ?)." >&2
    echo "Démarrer la machine avec : podman machine start" >&2
    exit 1
fi

report "demonstration=winnietrap-m0-podman"
report "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
report "run_id=$RUN_ID"
report "hote=$(uname -srm)"
report "podman_version=$(podman version --format '{{.Client.Version}}' 2>/dev/null || echo inconnue)"
report "image_decoy=$DECOY_IMAGE"
report "image_sink=$SINK_IMAGE"
report "image_client_demo=$DEMO_CLIENT_IMAGE"

# ---------------------------------------------------------------------------
# Construction des images (reproductible, depuis la racine du dépôt)
# ---------------------------------------------------------------------------
if [ "$BUILD_IMAGES" = "1" ]; then
    report "build_images=1"
    (
        cd "$REPO_ROOT"
        podman build --target decoy --tag "$DECOY_IMAGE" --file "$CONTAINERFILE_REL" .
    ) 2>&1 | tee -a "$OUT_DIR/build-decoy.log"
    (
        cd "$REPO_ROOT"
        podman build --target sink --tag "$SINK_IMAGE" --file "$CONTAINERFILE_REL" .
    ) 2>&1 | tee -a "$OUT_DIR/build-sink.log"
else
    report "build_images=0"
fi

# ---------------------------------------------------------------------------
# Ressources et démarrage : sink d'abord (il crée la socket), puis leurre
# ---------------------------------------------------------------------------
podman volume create "$SOCKET_VOLUME" >/dev/null
podman volume create "$SINK_DATA_VOLUME" >/dev/null
podman volume create "$SPOOL_VOLUME" >/dev/null
# Réseau bridge dédié au sink, non interne : Podman rootless ne publie pas de
# port sur un réseau --internal (voir README.md, limites et choix). Seul le
# sink y est attaché ; le leurre est en --network none.
podman network create "$NETWORK_NAME" >/dev/null

SINK_RUN_ARGS=(
    run -d --name "$SINK_NAME"
    --read-only
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m
    --user "$SINK_UID"
    --cap-drop=ALL
    --security-opt=no-new-privileges
    --pids-limit=64
    --memory=256m
    --cpus=1
    --network "$NETWORK_NAME"
    --publish "${SINK_TEST_HOST_BIND}:${SINK_TEST_HOST_PORT}:${SINK_TEST_CONTAINER_PORT}"
    --volume "${SINK_DATA_VOLUME}:${SINK_DATA_DIR}:U"
    --volume "${SOCKET_VOLUME}:${SOCKET_DIR}:U"
    "$SINK_IMAGE"
    "${SINK_ARGS[@]}"
)
podman "${SINK_RUN_ARGS[@]}" >/dev/null

# Attente de la socket Unix créée par le sink.
deadline=$(( $(date +%s) + WAIT_TIMEOUT_SECONDS ))
socket_ready=0
while [ "$(date +%s)" -lt "$deadline" ]; do
    if podman exec "$SINK_NAME" sh -c 'test -e "$1"' sh "$SOCKET_PATH" >/dev/null 2>&1; then
        socket_ready=1
        break
    fi
    sink_running="$(podman inspect --format '{{.State.Running}}' "$SINK_NAME" 2>/dev/null || true)"
    if [ "$sink_running" != "true" ]; then
        echo "ERREUR : le sink s'est arrêté avant de créer la socket." >&2
        podman logs "$SINK_NAME" >&2 || true
        exit 1
    fi
    sleep 0.3
done
[ "$socket_ready" = "1" ] || {
    echo "ERREUR : socket $SOCKET_PATH non créée dans le délai de ${WAIT_TIMEOUT_SECONDS}s." >&2
    exit 1
}
report "sink_socket_creee=$SOCKET_PATH"

# Leurré : réseau none (aucune route, aucune interface hors boucle locale),
# aucun port publié, rootfs en lecture seule, utilisateur non root, toutes
# capacités retirées. --sysctl abaisse le seuil de port non privilégié dans
# le namespace réseau du conteneur pour permettre l'écoute sur le port 80 du
# profil Apache sans ajouter de capacité.
DECOY_RUN_ARGS=(
    run -d --name "$DECOY_NAME"
    --read-only
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m
    --user "$DECOY_UID"
    --cap-drop=ALL
    --security-opt=no-new-privileges
    --pids-limit=64
    --memory=128m
    --cpus=1
    --sysctl "net.ipv4.ip_unprivileged_port_start=${DECOY_HTTP_PORT}"
    --network none
    --volume "${SPOOL_VOLUME}:${DECOY_SPOOL_DIR}:U"
    --volume "${SOCKET_VOLUME}:${SOCKET_DIR}:ro"
    "$DECOY_IMAGE"
    "${DECOY_ARGS[@]}"
)
podman "${DECOY_RUN_ARGS[@]}" >/dev/null

# ---------------------------------------------------------------------------
# Contrôles d'isolation et de configuration
# ---------------------------------------------------------------------------
net_mode_decoy="$(podman inspect --format '{{.HostConfig.NetworkMode}}' "$DECOY_NAME")"
ro_decoy="$(podman inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$DECOY_NAME")"
user_decoy="$(podman inspect --format '{{.Config.User}}' "$DECOY_NAME")"
capdrop_decoy="$(podman inspect --format '{{.HostConfig.CapDrop}}' "$DECOY_NAME")"
effcaps_decoy="$(podman inspect --format '{{.EffectiveCaps}}' "$DECOY_NAME")"
boundcaps_decoy="$(podman inspect --format '{{.BoundingCaps}}' "$DECOY_NAME")"
ports_decoy="$(podman port "$DECOY_NAME" 2>/dev/null || true)"
net_mode_sink="$(podman inspect --format '{{.HostConfig.NetworkMode}}' "$SINK_NAME")"
networks_sink="$(podman inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$SINK_NAME" | xargs)"
ro_sink="$(podman inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$SINK_NAME")"
user_sink="$(podman inspect --format '{{.Config.User}}' "$SINK_NAME")"
capdrop_sink="$(podman inspect --format '{{.HostConfig.CapDrop}}' "$SINK_NAME")"
effcaps_sink="$(podman inspect --format '{{.EffectiveCaps}}' "$SINK_NAME")"
boundcaps_sink="$(podman inspect --format '{{.BoundingCaps}}' "$SINK_NAME")"
ports_sink="$(podman port "$SINK_NAME")"

report "decoy_network_mode=$net_mode_decoy"
report "decoy_readonly_rootfs=$ro_decoy"
report "decoy_user=$user_decoy"
report "decoy_cap_drop=$capdrop_decoy"
report "decoy_effective_caps=$effcaps_decoy"
report "decoy_bounding_caps=$boundcaps_decoy"
report "decoy_ports_publies=${ports_decoy:-aucun}"
report "sink_network_mode=$net_mode_sink"
report "sink_networks=$networks_sink"
report "sink_readonly_rootfs=$ro_sink"
report "sink_user=$user_sink"
report "sink_cap_drop=$capdrop_sink"
report "sink_effective_caps=$effcaps_sink"
report "sink_bounding_caps=$boundcaps_sink"
report "sink_ports_publies=$(printf '%s' "$ports_sink" | tr '\n' ';')"

[ "$net_mode_decoy" = "none" ] || { echo "ERREUR : le leurre n'est pas en --network none ($net_mode_decoy)." >&2; exit 1; }
[ "$ro_decoy" = "true" ] || { echo "ERREUR : rootfs du leurre non en lecture seule." >&2; exit 1; }
[ "$ro_sink" = "true" ] || { echo "ERREUR : rootfs du sink non en lecture seule." >&2; exit 1; }
[ -z "$ports_decoy" ] || { echo "ERREUR : un port du leurre est publié : $ports_decoy" >&2; exit 1; }
[ "$networks_sink" = "$NETWORK_NAME" ] && [ "$net_mode_sink" != "host" ] && [ "$net_mode_sink" != "none" ] || { echo "ERREUR : réseau du sink inattendu (mode=$net_mode_sink, réseaux=$networks_sink)." >&2; exit 1; }
if ! printf '%s\n' "$ports_sink" | grep -Fq "${SINK_TEST_HOST_BIND}:${SINK_TEST_HOST_PORT}"; then
    echo "ERREUR : interface de test du sink non publiée sur ${SINK_TEST_HOST_BIND}:${SINK_TEST_HOST_PORT}." >&2
    exit 1
fi
if printf '%s\n' "$ports_sink" | grep -Fq "0.0.0.0"; then
    echo "ERREUR : interface de test du sink exposée sur 0.0.0.0." >&2
    exit 1
fi
if ! printf '%s' "$user_decoy" | grep -Fq "10001"; then
    echo "ERREUR : utilisateur du leurre inattendu ($user_decoy)." >&2
    exit 1
fi
if ! printf '%s' "$user_sink" | grep -Fq "10001"; then
    echo "ERREUR : utilisateur du sink inattendu ($user_sink)." >&2
    exit 1
fi
if [ "$effcaps_decoy" != "[]" ] || [ "$boundcaps_decoy" != "[]" ]; then
    echo "ERREUR : capacités effectives du leurre non nulles (eff=$effcaps_decoy, bnd=$boundcaps_decoy)." >&2
    exit 1
fi
if [ "$effcaps_sink" != "[]" ] || [ "$boundcaps_sink" != "[]" ]; then
    echo "ERREUR : capacités effectives du sink non nulles (eff=$effcaps_sink, bnd=$boundcaps_sink)." >&2
    exit 1
fi

# Socket visible depuis le leurre (volume partagé monté en lecture seule) et
# permissions restreintes (aucun bit groupe/autres).
decoy_socket_type="$(podman exec "$DECOY_NAME" stat -c %F "$SOCKET_PATH" 2>&1 || true)"
sink_socket_mode="$(podman exec "$SINK_NAME" stat -c %a "$SOCKET_PATH" 2>&1 || true)"
report "decoy_socket_type=$decoy_socket_type"
report "sink_socket_mode=$sink_socket_mode"
[ "$decoy_socket_type" = "socket" ] || { echo "ERREUR : socket non visible depuis le leurre ($decoy_socket_type)." >&2; exit 1; }
if ! printf '%s\n' "$sink_socket_mode" | grep -Eq '^[0-7]00$'; then
    echo "ERREUR : permissions de socket non restreintes ($sink_socket_mode)." >&2
    exit 1
fi

# Joignabilité de l'interface de test du sink sur 127.0.0.1 de l'hôte.
tcp_probe() {
    timeout 2 bash -c "exec 3<>/dev/tcp/$1/$2" >/dev/null 2>&1
}
deadline=$(( $(date +%s) + WAIT_TIMEOUT_SECONDS ))
sink_test_reachable=0
while [ "$(date +%s)" -lt "$deadline" ]; do
    if tcp_probe "$SINK_TEST_HOST_BIND" "$SINK_TEST_HOST_PORT"; then
        sink_test_reachable=1
        break
    fi
    sleep 0.3
done
report "sink_test_interface_joignable=$sink_test_reachable"
[ "$sink_test_reachable" = "1" ] || {
    echo "ERREUR : interface de test du sink non joignable sur ${SINK_TEST_HOST_BIND}:${SINK_TEST_HOST_PORT}." >&2
    exit 1
}

# Sonde d'absence de route sortante depuis l'espace réseau du leurre.
run_outbound_probe() {
    if OUTBOUND_OUTPUT="$(podman run --rm --network "container:${DECOY_NAME}" "$DEMO_CLIENT_IMAGE" \
        -sS --max-time 3 -o /dev/null "$OUTBOUND_PROBE_URL" 2>&1)"; then
        return 0
    else
        return $?
    fi
}
OUTBOUND_OUTPUT=""
if run_outbound_probe; then
    probe_rc_before=0
else
    probe_rc_before=$?
fi
report "sonde_sortante_avant_requete_exit=$probe_rc_before"
[ "$probe_rc_before" -ne 0 ] || {
    echo "ERREUR : une sortie réseau est possible depuis l'espace du leurre ($OUTBOUND_OUTPUT)." >&2
    exit 1
}

# ---------------------------------------------------------------------------
# Requête de démonstration émise depuis l'espace réseau du leurre (boucle
# locale). Le conteneur client partage le namespace réseau du leurre.
# ---------------------------------------------------------------------------
RESPONSE_FILE="$OUT_DIR/demo-response.txt"
: > "$RESPONSE_FILE"
deadline=$(( $(date +%s) + WAIT_TIMEOUT_SECONDS ))
http_ok=0
while [ "$(date +%s)" -lt "$deadline" ]; do
    if demo_resp="$(podman run --rm --network "container:${DECOY_NAME}" "$DEMO_CLIENT_IMAGE" \
        -sS --max-time 5 --path-as-is -D - \
        "http://127.0.0.1:${DECOY_HTTP_PORT}${DEMO_REQUEST_PATH}" 2>&1)"; then
        printf '%s\n' "$demo_resp" > "$RESPONSE_FILE"
        if printf '%s\n' "$demo_resp" | grep -Eq '^HTTP/1\.[01] 200'; then
            http_ok=1
        fi
        break
    else
        printf '%s\n' "$demo_resp" > "$RESPONSE_FILE"
    fi
    sleep 0.3
done
report "requete_demo_http_200=$http_ok"
[ "$http_ok" = "1" ] || {
    echo "ERREUR : réponse de démonstration non 200 ou leurre injoignable." >&2
    cat "$RESPONSE_FILE" >&2 || true
    exit 1
}

# Attente de l'événement NDJSON accepté et écrit durablement par le sink.
deadline=$(( $(date +%s) + WAIT_TIMEOUT_SECONDS ))
ndjson_ready=0
while [ "$(date +%s)" -lt "$deadline" ]; do
    if podman exec "$SINK_NAME" sh -c 'test -s "$1"' sh "$SINK_NDJSON_PATH" >/dev/null 2>&1; then
        ndjson_ready=1
        break
    fi
    sleep 0.3
done
report "sink_ndjson_present=$ndjson_ready"
[ "$ndjson_ready" = "1" ] || {
    echo "ERREUR : NDJSON du sink absent ou vide ($SINK_NDJSON_PATH)." >&2
    exit 1
}

# Seconde sonde sortante après l'entrée : aucun flux sortant déclenché.
OUTBOUND_OUTPUT=""
if run_outbound_probe; then
    probe_rc_after=0
else
    probe_rc_after=$?
fi
report "sonde_sortante_apres_requete_exit=$probe_rc_after"
[ "$probe_rc_after" -ne 0 ] || {
    echo "ERREUR : une sortie réseau est possible après l'entrée ($OUTBOUND_OUTPUT)." >&2
    exit 1
}

# ---------------------------------------------------------------------------
# Arrêt propre (le leurre vide son spool à l'arrêt), collecte et archivage
# ---------------------------------------------------------------------------
podman stop -t 10 "$DECOY_NAME" >/dev/null
sleep 1
podman stop -t 10 "$SINK_NAME" >/dev/null
sleep 1

podman logs "$DECOY_NAME" > "$OUT_DIR/decoy.log" 2>&1 || true
podman logs "$SINK_NAME" > "$OUT_DIR/sink.log" 2>&1 || true
podman inspect "$DECOY_NAME" > "$OUT_DIR/inspect-decoy.json"
podman inspect "$SINK_NAME" > "$OUT_DIR/inspect-sink.json"
podman cp "${SINK_NAME}:${SINK_NDJSON_PATH}" "$OUT_DIR/"
CAPTURED_LOGS=1

EVENTS_FILE="$OUT_DIR/events.ndjson"
[ -s "$EVENTS_FILE" ] || {
    echo "ERREUR : archive NDJSON absente ou vide ($EVENTS_FILE)." >&2
    exit 1
}
line_count="$(grep -cve '^[[:space:]]*$' "$EVENTS_FILE" || true)"
traversal_present=0
if grep -Eq '"wt\.http\.path_traversal"' "$EVENTS_FILE"; then
    traversal_present=1
fi
report "ndjson_lignes=$line_count"
report "ndjson_evenement_path_traversal=$traversal_present"
[ "$line_count" -ge 1 ] || { echo "ERREUR : aucun événement NDJSON." >&2; exit 1; }
[ "$traversal_present" = "1" ] || {
    echo "ERREUR : événement wt.http.path_traversal absent du NDJSON." >&2
    exit 1
}

# Validation JSON ligne par ligne si python3 est disponible sur l'hôte.
json_check="non_execute"
if command -v python3 >/dev/null 2>&1; then
    if python3 - "$EVENTS_FILE" <<'PY'
import json
import sys

path = sys.argv[1]
count = 0
with open(path, encoding="utf-8") as handle:
    for raw in handle:
        line = raw.strip()
        if not line:
            continue
        json.loads(line)
        count += 1
if count < 1:
    raise SystemExit(1)
PY
    then
        json_check="ok"
    else
        json_check="echec"
    fi
fi
report "ndjson_json_valide=$json_check"
[ "$json_check" != "echec" ] || { echo "ERREUR : NDJSON invalide." >&2; exit 1; }

report "sink_socket_chemin=$SOCKET_PATH"
report "sink_ndjson_chemin=$SINK_NDJSON_PATH"
report "archive=$OUT_DIR"
report "ressources_conservees=$KEEP_RESOURCES"
report "RESULTAT=succes"
