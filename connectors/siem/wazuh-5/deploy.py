"""Crée l'intégration WinnieTrap dans l'espace « draft » de Wazuh 5.0.

Usage : WAZUH_INDEXER_URL, WAZUH_INDEXER_USER, WAZUH_INDEXER_PASSWORD et
WAZUH_INDEXER_CA dans l'environnement, puis `python3 deploy.py`.
Rien n'est promu : l'activation reste un geste de l'administrateur.
"""

import base64
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
API = "/_plugins/_content_manager"


def call(method, path, body=None):
    user = f"{os.environ['WAZUH_INDEXER_USER']}:{os.environ['WAZUH_INDEXER_PASSWORD']}"
    request = urllib.request.Request(
        os.environ["WAZUH_INDEXER_URL"] + path,
        data=None if body is None else json.dumps(body).encode(),
        method=method,
        headers={
            "Content-Type": "application/json",
            "Authorization": "Basic " + base64.b64encode(user.encode()).decode(),
        },
    )
    context = ssl.create_default_context(cafile=os.environ["WAZUH_INDEXER_CA"])
    try:
        with urllib.request.urlopen(request, context=context) as answer:
            return json.load(answer)
    except urllib.error.HTTPError as error:
        sys.exit(f"{method} {path} : {error.code} {error.read().decode(errors='replace')}")


def read(name):
    return json.loads((HERE / name).read_text(encoding="utf-8"))


def create(kind, resource, integration=None):
    body = {"resource": resource}
    if integration:
        body["integration"] = integration
    return call("POST", f"{API}/{kind}", body)["message"]


def main():
    integration = create("integrations", read("integration.json"))
    create("decoders", read("decoder.json"), integration)
    for rule in read("rules.json"):
        create("rules", rule, integration)
    return integration


if __name__ == "__main__":
    print(main())
