#!/usr/bin/env python3
"""Sonde favicon T-012 : GET /favicon.ico avec en-tête Host explicite.

N'utilise que la bibliothèque standard, n'écrit aucun fichier hors du répertoire
de sortie fourni et n'affiche que des métadonnées normalisées (taille, SHA-256,
type, statut, en-têtes ordonnés). Le corps brut reste dans le fichier fourni.
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
import sys


def read_headers(resp):
    ordered = []
    for name, value in resp.getheaders():
        ordered.append([name, value])
    return ordered


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ip", required=True)
    ap.add_argument("--host", default="web-intranet-01")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--label", required=True)
    args = ap.parse_args()
    os.makedirs(args.out_dir, exist_ok=True)
    body_path = os.path.join(args.out_dir, "favicon_probe.body")
    meta_path = os.path.join(args.out_dir, "favicon_probe.json")
    result = {
        "tool": "favicon_probe.py",
        "label": args.label,
        "target_ip": args.ip,
        "host_header": args.host,
        "request": "GET /favicon.ico HTTP/1.1",
        "status": None,
        "http_version": None,
        "headers": [],
        "body_size": 0,
        "body_sha256": None,
        "ico_magic": False,
        "body_path": "favicon_probe.body",
        "error": None,
    }
    try:
        conn = http.client.HTTPConnection(args.ip, 80, timeout=10)
        conn.request("GET", "/favicon.ico", headers={
            "Host": args.host,
            "User-Agent": "wt-cal-favicon-probe/1.0",
            "Accept": "*/*",
        })
        resp = conn.getresponse()
        body = resp.read()
        with open(body_path, "wb") as f:
            f.write(body)
        result["status"] = resp.status
        result["reason"] = resp.reason
        result["http_version"] = "HTTP/1.1" if resp.version == 11 else f"HTTP/{resp.version}"
        result["headers"] = read_headers(resp)
        result["body_size"] = len(body)
        result["body_sha256"] = hashlib.sha256(body).hexdigest()
        result["ico_magic"] = body[:4] == b"\x00\x00\x01\x00"
        result["sha256_matches_profile_favicon"] = (
            result["body_sha256"] ==
            "11cbf830db3e729fd94ef14e3d284ed540cd44d9697a013d87baed0976d0b205"
        )
        conn.close()
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write("\n")
    json.dump(result, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
