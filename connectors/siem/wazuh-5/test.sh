#!/usr/bin/env bash
# Installe l'intégration dans un indexeur Wazuh 5.0 jetable, puis passe chaque fixture valide de
# wt.siem/0.1 dans son logtest. Demande Docker, openssl et python3 ; n'est pas lancé en CI
# (ADR-0002 D29). L'indexeur n'écoute que sur 127.0.0.1.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
image=${WAZUH_IMAGE:-wazuh/wazuh-indexer:5.0.0}
port=${WAZUH_TEST_PORT:-19200}
work=$(mktemp -d)
container=""
trap '[ -z "$container" ] || docker rm -f "$container" >/dev/null; rm -rf "$work"' EXIT

subject="/C=US/L=California/O=Wazuh/OU=Wazuh"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "$subject/CN=test-ca" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "$work/ca.key" -out "$work/root-ca.pem" 2>/dev/null
for name in indexer admin; do
  openssl req -newkey rsa:2048 -nodes -subj "$subject/CN=$name" \
    -keyout "$work/$name-key.pem" -out "$work/$name.csr" 2>/dev/null
  openssl x509 -req -in "$work/$name.csr" -CA "$work/root-ca.pem" -CAkey "$work/ca.key" \
    -CAcreateserial -days 2 -out "$work/$name.pem" -extfile <(printf '%s\n' \
      'subjectAltName=DNS:localhost,IP:127.0.0.1' 'extendedKeyUsage=serverAuth,clientAuth' \
      'authorityKeyIdentifier=keyid') 2>/dev/null
done
chmod 755 "$work"
chmod 644 "$work"/*.pem

password() { echo "T_$(openssl rand -hex 12).aZ9"; }
export WAZUH_INDEXER_PASSWORD
WAZUH_INDEXER_PASSWORD=$(password)
export WAZUH_INDEXER_URL="https://127.0.0.1:$port" WAZUH_INDEXER_USER=admin
export WAZUH_INDEXER_CA="$work/root-ca.pem"
certs=/usr/share/wazuh-indexer/config/certs
mounts=()
for file in root-ca indexer indexer-key admin admin-key; do
  mounts+=(-v "$work/$file.pem:$certs/$file.pem:ro")
done
container=$(docker run -d --network host "${mounts[@]}" \
  -e OPENSEARCH_JAVA_OPTS='-Xms2g -Xmx2g' -e network.host=127.0.0.1 -e http.port="$port" \
  -e transport.port=$((port + 100)) -e node.name=indexer \
  -e cluster.initial_cluster_manager_nodes=indexer -e discovery.seed_hosts=127.0.0.1 \
  -e plugins.security.allow_default_init_securityindex=true -e NODES_DN="CN=indexer,OU=Wazuh,O=Wazuh,L=California,C=US" \
  -e WAZUH_INDEXER_ADMIN_PASSWORD="$WAZUH_INDEXER_PASSWORD" \
  -e WAZUH_INDEXER_KIBANASERVER_PASSWORD="$(password)" \
  -e WAZUH_INDEXER_MANAGER_PASSWORD="$(password)" "$image")
python3 "$here/test_logtest.py" || { docker logs "$container" 2>&1 | grep ERROR | tail -5; exit 1; }
