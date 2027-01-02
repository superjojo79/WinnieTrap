#!/usr/bin/env bash
# Passe chaque fixture valide de wt.siem/0.1 dans wazuh-logtest et compare la règle obtenue
# à expected.tsv. Demande Docker et python3 ; n'est pas lancé en CI (ADR-0002 D29).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
fixtures="$here/../../../schema/siem/0.1/fixtures/valid"
image=${WAZUH_IMAGE:-wazuh/wazuh-manager:4.14.11}

container=$(docker run -d \
  -v "$here/winnietrap_rules.xml:/wazuh-config-mount/etc/rules/winnietrap_rules.xml:ro" "$image")
trap 'docker rm -f "$container" >/dev/null' EXIT
for _ in $(seq 60); do
  docker exec "$container" /var/ossec/bin/wazuh-control status 2>/dev/null |
    grep -q 'analysisd is running' && break
  sleep 1
done

actual=$(
  for file in "$fixtures"/*.json; do
    python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1])), separators=(",", ":")))' "$file"
  done | docker exec -i "$container" /var/ossec/bin/wazuh-logtest 2>&1 |
    sed -n "s/^\tid: '\([0-9]*\)'$/\1/p; s/^\tlevel: '\([0-9]*\)'$/\1/p" | paste - -
)
names=$(cd "$fixtures" && ls -- *.json)
diff "$here/expected.tsv" <(paste <(echo "$names") <(echo "$actual"))
echo "Wazuh : $(echo "$names" | wc -l) fixtures conformes"
