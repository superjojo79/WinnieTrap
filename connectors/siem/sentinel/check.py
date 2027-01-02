"""Contrôle statique : colonnes et chemins JSON du modèle, sans Azure."""

import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCHEMA = json.loads((HERE.parents[2] / "schema/siem/0.1/wt.siem-0.1.schema.json").read_text("utf-8"))
RESOURCES = json.loads((HERE / "template.json").read_text("utf-8"))["resources"]


def resolve(node):
    while "$ref" in node:
        node = SCHEMA["$defs"][node["$ref"].rsplit("/", 1)[-1]]
    for option in map(resolve, node.get("oneOf", [])):
        if "properties" in option:
            return option
    return node


def projected(query):
    names, depth = [""], 0
    for char in query.split("| project ")[1]:
        depth += (char == "(") - (char == ")")
        if char == "," and depth == 0:
            names.append("")
        else:
            names[-1] += char
    return [name.split("=")[0].strip() for name in names]


def main():
    tables = {}
    for resource in RESOURCES:
        if resource["type"].endswith("/tables"):
            schema = resource["properties"]["schema"]
            tables[schema["name"]] = [column["name"] for column in schema["columns"]]
    rule = next(item for item in RESOURCES if item["type"].endswith("dataCollectionRules"))
    paths = set()
    for flow in rule["properties"]["dataFlows"]:
        query = flow["transformKql"]
        assert projected(query) == tables[flow["outputStream"].removeprefix("Custom-")]
        for alias, root in (("e", "event"), ("a", "alert")):
            paths |= {(root, path) for path in re.findall(rf"\b{alias}\.([a-z_.]+)", query)}
    for root, path in sorted(paths):
        node = SCHEMA["$defs"][root]
        for key in path.split("."):
            node = resolve(node)["properties"][key]
    print(f"Sentinel : {len(tables)} tables et {len(paths)} chemins conformes au contrat")


if __name__ == "__main__":
    main()
