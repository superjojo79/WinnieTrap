"""Installe l'intégration dans un indexeur de test et vérifie chaque fixture."""

import json
import sys
import time
import urllib.error
from pathlib import Path

import deploy

FIXTURES = Path(__file__).resolve().parents[3] / "schema/siem/0.1/fixtures/valid"
SEVERITY = {"info": 0, "low": 21, "medium": 47, "high": 73, "critical": 99}
ROOT = {
    "name": "decoder/core-wazuh-message/0",
    "enabled": True,
    "normalize": [{"map": [{"_tmp_json": "parse_json($event.original)"}]}],
}


def policies():
    hits = deploy.call("GET", "/wazuh-threatintel-policies/_search?q=space.name:draft")["hits"]
    return [hit["_source"]["document"] for hit in hits["hits"]]


def wait_for_draft():
    for _ in range(90):
        try:
            if policies():
                return
        except (urllib.error.URLError, OSError, SystemExit):
            pass
        time.sleep(1)
    sys.exit("l'indexeur n'a pas créé l'espace draft")


def promote_to_test(integration):
    metadata = deploy.read("decoder.json")["metadata"]
    root = deploy.create("decoders", {**ROOT, "metadata": metadata}, integration)
    policy = policies()[0]
    policy.pop("id")
    policy["root_decoder"] = root
    deploy.call("PUT", f"{deploy.API}/policy/draft", {"resource": policy})
    changes = deploy.call("GET", f"{deploy.API}/promote?space=draft")["changes"]
    deploy.call("POST", f"{deploy.API}/promote", {"space": "draft", "changes": changes})


def logtest(integration, line):
    body = {
        "space": "test",
        "queue": 49,
        "location": "/var/lib/wt-receiver/export/winnietrap.ndjson",
        "event": json.dumps(line, separators=(",", ":"), ensure_ascii=False),
        "integration": integration,
    }
    result = deploy.call("POST", f"{deploy.API}/logtest", body)["message"]
    assert result["normalization"]["validation"]["valid"], result
    titles = [match["rule"]["title"] for match in result["detection"]["matches"]]
    return result["normalization"]["output"], titles


def expected_rule(line):
    if "alert" in line:
        return "alerte du récepteur"
    event = line.get("event", {})
    if event.get("defense_classification") == "exploit_attempt":
        return "tentative d'exploitation"
    if event.get("event_kind") == "engine_error":
        return "panne du leurre"
    if event.get("defense_classification") == "malicious_request_matched":
        return "requête malveillante"
    return None


def check(integration, line):
    output, titles = logtest(integration, line)
    event = line.get("event", {})
    ip = event.get("source", {}).get("ip")
    assert "source" not in output, "source.ip permettrait un blocage par block-ip"
    assert output.get("related", {}).get("ip") == ([ip] if ip else None)
    assert json.loads(output["event"]["original"]) == line
    nature = event.get(event.get("event_kind"), line.get("alert", {}))
    assert output["event"].get("severity") == SEVERITY.get(nature.get("severity"))
    rule = expected_rule(line)
    assert len(titles) == (1 if rule else 0), titles
    assert rule is None or rule in titles[0], titles


def main():
    wait_for_draft()
    integration = deploy.main()
    promote_to_test(integration)
    lines = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(FIXTURES.glob("*.json"))]
    malicious = json.loads(json.dumps(next(line for line in lines if expected_rule(line) == "tentative d'exploitation")))
    malicious["event"]["defense_classification"] = "malicious_request_matched"
    unknown = {"schema_version": "wt.siem/0.1", "record_kind": "unknown_kind", "unknown_kind": {}}
    lines += [malicious, unknown]
    for line in lines:
        check(integration, line)
    print(f"Wazuh 5.0 : {len(lines)} lignes conformes")


if __name__ == "__main__":
    main()
