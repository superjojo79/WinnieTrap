#!/usr/bin/env bash
# Chaîne réelle Filebeat -> Elasticsearch sur les fixtures de wt.siem/0.1.
# Demande Docker, curl et python3 ; n'est pas lancé en CI (ADR-0002 D29).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
version=${ELASTIC_VERSION:-9.6.0}
work=$(mktemp -d)
net="wt-elastic-$$"
trap 'docker rm -f "$net-es" "$net-fb" >/dev/null 2>&1; docker network rm "$net" >/dev/null 2>&1; rm -rf "$work"' EXIT

docker network create "$net" >/dev/null
docker run -d --name "$net-es" --network "$net" -p 127.0.0.1::9200 \
  -e discovery.type=single-node -e xpack.security.enabled=false \
  -e ES_JAVA_OPTS='-Xms1g -Xmx1g' "elasticsearch:$version" >/dev/null
url="http://$(docker port "$net-es" 9200)"
es() { curl -sS --fail-with-body --noproxy 127.0.0.1 -H 'Content-Type: application/json' "$@"; }
for _ in $(seq 60); do es "$url/_cluster/health" >/dev/null 2>&1 && break; sleep 1; done
es -XPUT "$url/_ingest/pipeline/winnietrap" -d @"$here/ingest-pipeline.json" >/dev/null
for name in event seal; do
  es -XPUT "$url/_index_template/winnietrap-$name" -d @"$here/index-template-$name.json" >/dev/null
done

mkdir "$work/export"
python3 "$here/test_lines.py" "$work/export/winnietrap.ndjson"
cp "$here/filebeat.yml" "$work/filebeat.yml"
chmod 755 "$work" "$work/export"
chmod 644 "$work/filebeat.yml" "$work/export/winnietrap.ndjson"
docker run -d --name "$net-fb" --network "$net" --user root \
  -e ES_HOST="http://$net-es:9200" -e ES_USER=none -e ES_PASSWORD=none \
  -v "$work/filebeat.yml:/usr/share/filebeat/filebeat.yml:ro" \
  -v "$work/export:/var/lib/wt-receiver/export:ro" \
  "elastic/filebeat:$version" -e --strict.perms=false >/dev/null

python3 "$here/test_lines.py" --check "$url" || { docker logs "$net-fb" 2>&1 | tail -5; exit 1; }
