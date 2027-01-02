"""Contrôle hors ligne des fichiers Splunk sur les fixtures du contrat, sans Splunk."""

import configparser
import json
import re
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parents[2] / "schema/siem/0.1/fixtures/valid"
DAY = 86400
EXPLOIT = {"event_boundary_max_event", "event_rule_event_code_injection_no_capture", "event_rule_event_path_traversal"}
FAILURE = {"alert_heartbeat_missing", "event_engine_error_with_session", "event_engine_error_without_session"}


def conf(name):
    parser = configparser.RawConfigParser(delimiters=("=",), comment_prefixes=("#",), strict=True)
    parser.optionxform = str
    parser.read_string((HERE / name).read_text("utf-8"))
    return parser


def value(line, path):
    for key in path.split("."):
        line = line.get(key) if isinstance(line, dict) else None
    return line


def main():
    inputs = conf("agent/inputs.conf")
    monitor = inputs[inputs.sections()[0]]
    indexes = conf("serveur/indexes.conf")
    props = conf("serveur/props.conf")[monitor["sourcetype"]]
    transform = conf("serveur/transforms.conf")[props["TRANSFORMS-winnietrap"]]
    searches = conf("serveur/savedsearches.conf")

    for name, days in (("winnietrap_event", 60), ("winnietrap_seal", 365)):
        index = indexes[name]
        assert int(index["maxHotIdleSecs"]) == DAY
        assert int(index["frozenTimePeriodInSecs"]) + int(index["maxHotSpanSecs"]) == days * DAY

    fixtures = {path.stem: json.loads(path.read_text("utf-8")) for path in sorted(FIXTURES.glob("*.json"))}
    for name, line in fixtures.items():
        for raw in (json.dumps(line), json.dumps(line, separators=(",", ":"))):
            assert len(raw.encode()) < int(props["TRUNCATE"])
            index = transform["FORMAT"] if re.search(transform["REGEX"], raw) else monitor["index"]
            assert index in indexes
            assert (index == "winnietrap_seal") == (line["record_kind"] == "seal"), name
            prefix = re.search(props["TIME_PREFIX"], raw)
            if line["record_kind"] != "seal":
                text = raw[prefix.end() :][: int(props["MAX_TIMESTAMP_LOOKAHEAD"])]
                datetime.strptime(text, props["TIME_FORMAT"].replace("%6N", "%f"))
                assert text == line[line["record_kind"]]["occurred_at"]

    found = []
    for section in searches.sections():
        search = searches[section]
        assert not [key for key in search if key.startswith("action")], "aucune action admise"
        terms = re.findall(r'"([a-z_.]+)"=(\w+)', search["search"])
        found.append({name for name, line in fixtures.items() if any(value(line, p) == v for p, v in terms)})
    assert found == [EXPLOIT, FAILURE], found
    print(f"Splunk : {len(fixtures)} fixtures conformes, {len(found)} alertes sans action")


if __name__ == "__main__":
    main()
