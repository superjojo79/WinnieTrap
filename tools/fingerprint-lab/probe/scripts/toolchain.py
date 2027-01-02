#!/usr/bin/env python3
"""Collecte déterministe de l'outillage embarqué dans l'image de sonde T-012."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone

TEMPLATES_ROOT = "/opt/wt-cal/nuclei-templates"
SELECTED = "/opt/wt-cal/selected-templates.txt"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_tree(root, rel_paths=None):
    h = hashlib.sha256()
    paths = []
    if rel_paths is None:
        for base, _dirs, files in os.walk(root):
            for name in files:
                paths.append(os.path.relpath(os.path.join(base, name), root))
    else:
        paths = list(rel_paths)
    for rel in sorted(paths):
        full = os.path.join(root, rel)
        h.update(rel.replace(os.sep, "/").encode("utf-8") + b"\0")
        h.update(sha256_file(full).encode("ascii") + b"\0")
    return h.hexdigest(), len(paths)


def which(name):
    path = shutil.which(name)
    if not path:
        raise SystemExit(f"outil introuvable: {name}")
    return path


def run_cmd(argv):
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=20)
        return p.returncode, p.stdout.strip()
    except Exception as exc:  # pragma: no cover
        return 127, f"{type(exc).__name__}: {exc}"


def dpkg_version(pkg):
    code, out = run_cmd(["dpkg-query", "-W", "-f=${Version}", pkg])
    return out if code == 0 else None


def main():
    tool_names = {
        "nmap": which("nmap"),
        "p0f": which("p0f"),
        "whatweb": which("whatweb"),
        "curl": which("curl"),
        "python3": which("python3"),
        "nuclei": which("nuclei"),
        "httpx": which("httpx"),
        "ruby": which("ruby"),
        "ip": which("ip"),
    }
    version_cmds = {
        "nmap": ["nmap", "--version"],
        "p0f": ["p0f", "-h"],
        "whatweb": ["whatweb", "--version"],
        "curl": ["curl", "--version"],
        "python3": ["python3", "--version"],
        "nuclei": ["nuclei", "-version"],
        "httpx": ["httpx", "-version"],
        "ruby": ["ruby", "--version"],
        "ip": ["ip", "-V"],
    }
    tools = {}
    for name, path in tool_names.items():
        code, out = run_cmd(version_cmds[name])
        tools[name] = {
            "path": path,
            "sha256": sha256_file(path),
            "version_command": " ".join(version_cmds[name]),
            "version_exit_code": code,
            "version_output": out,
        }
    packages = {}
    for pkg in ["nmap", "nmap-common", "p0f", "whatweb", "curl", "libcurl4", "python3",
                "python3-minimal", "ruby", "iproute2", "ca-certificates", "libpcap0.8"]:
        packages[pkg] = dpkg_version(pkg)
    signature_bases = {}
    for key, path in [
        ("nmap_os_db", "/usr/share/nmap/nmap-os-db"),
        ("nmap_service_probes", "/usr/share/nmap/nmap-service-probes"),
        ("nmap_mac_prefixes", "/usr/share/nmap/nmap-mac-prefixes"),
        ("nmap_protocols", "/usr/share/nmap/nmap-protocols"),
    ]:
        if os.path.isfile(path):
            signature_bases[key] = {"path": path, "sha256": sha256_file(path)}
        else:
            signature_bases[key] = {"path": path, "sha256": None, "missing": True}
    for key, path in [("p0f_fp", "/etc/p0f/p0f.fp"), ("p0f_fp_alt", "/usr/share/p0f/p0f.fp")]:
        if os.path.isfile(path):
            signature_bases[key] = {"path": path, "sha256": sha256_file(path)}
    # Base whatweb : script + arborescence des plugins.
    whatweb_root = "/usr/share/whatweb"
    if os.path.isdir(whatweb_root):
        digest, count = sha256_tree(whatweb_root)
        signature_bases["whatweb_tree"] = {"path": whatweb_root, "tree_sha256": digest, "file_count": count}
    # Base nuclei : arborescence copiée + sélection verrouillée.
    full_tree_sha, full_count = sha256_tree(TEMPLATES_ROOT)
    selected = []
    with open(SELECTED, "r", encoding="utf-8") as f:
        for line in f:
            rel = line.strip()
            if rel:
                full = os.path.join(TEMPLATES_ROOT, rel)
                selected.append({"path": rel, "exists": os.path.isfile(full),
                                 "sha256": sha256_file(full) if os.path.isfile(full) else None})
    sel_digest, _ = sha256_tree(TEMPLATES_ROOT, [s["path"] for s in selected if s["exists"]])
    signature_bases["nuclei_tree"] = {
        "path": TEMPLATES_ROOT,
        "tree_sha256": full_tree_sha,
        "file_count": full_count,
        "selected_templates": selected,
        "selected_tree_sha256": sel_digest,
    }
    signature_bases["nuclei_tarball"] = {
        "source": "https://github.com/projectdiscovery/nuclei-templates/archive/8a6c3a6bee5498556e962bc8e4f61478a2d6ef99.tar.gz",
        "commit": "8a6c3a6bee5498556e962bc8e4f61478a2d6ef99",
        "sha256": "d01259bf4f82c21d920d002048905794ac9a9752e25993fe3322551738fb6b11",
    }
    scripts_dir = "/opt/wt-cal/scripts"
    scripts = {}
    for base, _dirs, files in os.walk(scripts_dir):
        for name in sorted(files):
            full = os.path.join(base, name)
            rel = os.path.relpath(full, scripts_dir)
            if "__pycache__" in rel:
                continue
            scripts[rel] = sha256_file(full)
    out = {
        "collected_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "os_release": open("/etc/os-release", encoding="utf-8").read().strip(),
        "uname": " ".join(os.uname()),
        "tools": tools,
        "debian_packages": packages,
        "signature_bases": signature_bases,
        "scripts": scripts,
    }
    json.dump(out, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
