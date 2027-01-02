"""Prépare les lignes d'essai, puis vérifie ce qu'Elasticsearch a indexé."""

import json
import sys
import time
import urllib.request
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[3] / "schema/siem/0.1/fixtures/valid"
UNKNOWN = {"schema_version": "wt.siem/0.1", "record_kind": "unknown_kind", "unknown_kind": {}}


def lines():
    out = []
    for rank, path in enumerate(sorted(FIXTURES.glob("*.json"))):
        line = json.loads(path.read_text(encoding="utf-8"))
        if "event" in line:  # les fixtures partagent leur event_id
            line["event"]["event_id"] = f"018f3c2a-7b1e-7c3d-8a4b-{rank:012x}"
        out.append(line)
    replay = next(line for line in out if "event" in line)
    return [*out, UNKNOWN, replay]


def search(url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    opener.open(urllib.request.Request(f"{url}/logs-winnietrap*/_refresh", method="POST")).read()
    with opener.open(f"{url}/logs-winnietrap*/_search?size=100") as answer:
        return json.load(answer)["hits"]["hits"]


def check(url):
    sent = lines()
    expected = len(sent)  # le rejeu disparaît, la ligne illisible s'ajoute
    for _ in range(40):
        hits = search(url)
        if len(hits) >= expected:
            break
        time.sleep(1)
    time.sleep(2)
    hits = search(url)
    assert len(hits) == expected, f"{len(hits)} documents, {expected} attendus"
    by_id = {hit["_id"]: hit["_source"] for hit in hits}
    for line in sent:
        event = line.get("event")
        if event is None:
            continue
        doc = by_id[event["event_id"]]
        assert doc["@timestamp"][:23] == event["occurred_at"][:23]
        assert doc.get("source", {}).get("ip") == event.get("source", {}).get("ip")
        assert doc["winnietrap"]["event"] == event, "l'événement d'origine est modifié"
        attack = event.get("rule_event", {}).get("category") == "attack"
        assert (doc["event"]["kind"] == "alert") == attack
    seals = [hit for hit in hits if "winnietrap.seal" in hit["_index"]]
    assert len(seals) == 1
    errors = [hit["_source"] for hit in hits if hit["_source"]["event"]["kind"] == "pipeline_error"]
    assert [doc["message"] for doc in errors] == ["ligne illisible"]
    print(f"Elastic : {len(hits)} documents conformes")


if __name__ == "__main__":
    if sys.argv[1] == "--check":
        check(sys.argv[2])
    else:
        body = [json.dumps(line, separators=(",", ":"), ensure_ascii=False) for line in lines()]
        Path(sys.argv[1]).write_text("\n".join([*body, "ligne illisible"]) + "\n", encoding="utf-8")
