#!/usr/bin/env python3
"""Normalise les sorties brutes T-012 en observations comparables.

Ne recopie ni pages produit réelles ni images ; conserve statuts, tailles,
SHA-256, en-têtes ordonnés et extraits d'erreur strictement nécessaires.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def read_text(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def local_tag(tag):
    return tag.split("}", 1)[-1] if "}" in tag else tag


def parse_curl_headers(raw):
    text = raw.decode("latin-1", "replace")
    lines = text.replace("\r\n", "\n").split("\n")
    status_line = ""
    headers = []
    for line in lines:
        if not line:
            continue
        if line.startswith("HTTP/"):
            status_line = line.strip()
            headers = []
            continue
        if ":" in line:
            name, value = line.split(":", 1)
            headers.append([name.strip(), value.strip()])
    status = None
    reason = ""
    http_version = None
    m = re.match(r"^(HTTP/\d(?:\.\d)?)\s+(\d{3})\s*(.*)$", status_line)
    if m:
        http_version, status, reason = m.group(1), int(m.group(2)), m.group(3)
    return {"status_line": status_line, "http_version": http_version,
            "status": status, "reason": reason, "headers": headers}


def normalize_curl_control(target_dir, control_id, info):
    header_path = os.path.join(target_dir, info["headers_file"])
    body_path = os.path.join(target_dir, info["body_file"])
    parsed_headers = parse_curl_headers(read_bytes(header_path))
    body = read_bytes(body_path)
    headers = parsed_headers["headers"]
    lower = {}
    for name, value in headers:
        lower.setdefault(name.lower(), []).append(value)
    result = {
        "control_id": control_id,
        "method": info["method"],
        "path": info["path"],
        "http_version_requested": info["http_version"],
        "host_header": info["host_header"],
        "http_version_response": parsed_headers["http_version"],
        "status_line": parsed_headers["status_line"],
        "status": parsed_headers["status"],
        "reason": parsed_headers["reason"],
        "headers_ordered": headers,
        "header_names_ordered": [h[0] for h in headers],
        "header_values": {
            k: (v[0] if len(v) == 1 else v)
            for k, v in lower.items()
            if k not in ("date",)
        },
        "date_present": "date" in lower,
        "body_size": len(body),
        "body_sha256": sha256_bytes(body),
    }
    # Extrait uniquement pour les erreurs, les fixtures synthétiques et la
    # commande inerte ; jamais le corps de la page d'accueil ou d'une image.
    excerpt_controls = {
        "C04_get_cgi_bin_slash", "C05_get_cgi_bin_noslash",
        "C07_get_nonexistent", "C08_put_root", "C09_unknown_method_root",
        "C11_alias_traversal_passwd", "C12_noalias_traversal_passwd",
        "C13_cgi_traversal_passwd", "C14_cgi_traversal_hostname",
        "C15_post_cgi_bin_sh_inert", "C22_post_root", "C23_delete_root",
        "C24_patch_root", "C06_options_cgi_bin_slash",
    }
    try:
        body_text = body.decode("utf-8")
    except UnicodeDecodeError:
        body_text = None
    if body_text is not None:
        result["body_utf8"] = True
        footer_match = re.search(r"<address>(.*?)</address>", body_text, re.S | re.I)
        result["error_footer_present"] = bool(footer_match)
        result["error_footer_excerpt"] = (
            re.sub(r"\s+", " ", footer_match.group(1)).strip()[:240] if footer_match else None)
        title_match = re.search(r"<title>(.*?)</title>", body_text, re.S | re.I)
        result["html_title"] = title_match.group(1).strip()[:160] if title_match else None
        paragraphs = re.findall(r"<p>(.*?)</p>", body_text, re.S | re.I)
        result["paragraph_excerpts"] = [
            re.sub(r"\s+", " ", p).strip()[:260] for p in paragraphs[:3]
        ] if (result["status"] not in (200,) or control_id in excerpt_controls) else []
        if control_id in excerpt_controls and len(body_text) <= 1200:
            result["body_excerpt"] = body_text[:1200]
    else:
        result["body_utf8"] = False
        result["error_footer_present"] = False
        result["html_title"] = None
        result["paragraph_excerpts"] = []
    return result


def normalize_nmap_xml(path):
    out = {"xml_present": os.path.isfile(path), "ports": [], "os_matches": [],
           "osclasses": [], "service_summary": [], "raw_text_markers": []}
    if not os.path.isfile(path):
        return out
    try:
        root = ET.parse(path).getroot()
    except Exception as exc:
        out["xml_error"] = f"{type(exc).__name__}: {exc}"
        return out
    for host in root:
        if local_tag(host.tag) != "host":
            continue
        for ports in host:
            if local_tag(ports.tag) != "ports":
                continue
            for port in ports:
                if local_tag(port.tag) != "port":
                    continue
                state_el = next((c for c in port if local_tag(c.tag) == "state"), None)
                svc_el = next((c for c in port if local_tag(c.tag) == "service"), None)
                state = dict(state_el.attrib) if state_el is not None else {}
                svc = dict(svc_el.attrib) if svc_el is not None else {}
                out["ports"].append({
                    "protocol": port.attrib.get("protocol"),
                    "portid": port.attrib.get("portid"),
                    "state": state.get("state"),
                    "reason": state.get("reason"),
                    "service": {k: svc.get(k) for k in
                                ("name", "product", "version", "extrainfo", "ostype", "method", "conf", "tunnel")
                                if svc.get(k) is not None},
                })
        for child in host:
            if local_tag(child.tag) != "os":
                continue
            for el in child:
                tag = local_tag(el.tag)
                if tag == "osmatch":
                    matches = []
                    for cls in el:
                        if local_tag(cls.tag) == "osclass":
                            matches.append(dict(cls.attrib))
                    out["os_matches"].append({"attrs": dict(el.attrib), "osclasses": matches})
                elif tag == "osclass":
                    out["osclasses"].append(dict(el.attrib))
    out["service_summary"] = [
        {"port": p["portid"], "state": p["state"], "service": p["service"]}
        for p in out["ports"]
    ]
    return out


def normalize_nmap_text(path):
    if not os.path.isfile(path):
        return {"present": False, "key_lines": []}
    text = read_text(path)
    keys = ("OS details", "Aggressive OS guesses", "No exact OS matches", "Network Distance",
            "TCP Sequence Prediction", "IP ID Sequence Generation", "OS fingerprint",
            "Service Info", "Nmap done", "Host is up", "PORT", "80/tcp", "81/tcp",
            "MAC Address", "Warning", "ERROR", "Too many fingerprints")
    lines = []
    for ln in text.splitlines():
        if any(k.lower() in ln.lower() for k in keys):
            lines.append(ln.rstrip()[:500])
    return {"present": True, "key_lines": lines[:200]}


def normalize_whatweb(target_dir):
    base = os.path.join(target_dir, "whatweb")
    stdout_path = os.path.join(base, "whatweb.stdout")
    json_path = os.path.join(base, "whatweb.json")
    out = {"stdout_present": os.path.isfile(stdout_path),
           "json_present": os.path.isfile(json_path),
           "plugins": [], "json_entries": [], "stdout_lines": []}
    if os.path.isfile(stdout_path):
        text = read_text(stdout_path)
        out["stdout_lines"] = [ln.rstrip()[:1000] for ln in text.splitlines() if ln.strip()][:80]
    if os.path.isfile(json_path):
        try:
            data = json.loads(read_text(json_path))
            if isinstance(data, dict):
                data = [data]
            for entry in data if isinstance(data, list) else []:
                if isinstance(entry, dict):
                    plugins = entry.get("plugins", {})
                    if isinstance(plugins, dict):
                        out["plugins"].extend(sorted(plugins.keys()))
                    out["json_entries"].append({
                        "target": entry.get("target"),
                        "plugins_names": sorted(plugins.keys()) if isinstance(plugins, dict) else [],
                        "plugins_versions": {
                            k: (v.get("version") if isinstance(v, dict) else None)
                            for k, v in (plugins.items() if isinstance(plugins, dict) else [])
                        },
                    })
        except Exception as exc:
            out["json_error"] = f"{type(exc).__name__}: {exc}"
    out["plugins"] = sorted(set(out["plugins"]))
    return out


def normalize_httpx(target_dir):
    base = os.path.join(target_dir, "httpx")
    stdout_path = os.path.join(base, "httpx.stdout")
    out = {"entries": [], "jsonl_lines": 0, "parse_errors": []}
    if os.path.isfile(stdout_path):
        for idx, line in enumerate(read_text(stdout_path).splitlines(), 1):
            if not line.strip():
                continue
            out["jsonl_lines"] += 1
            try:
                obj = json.loads(line)
            except Exception as exc:
                out["parse_errors"].append({"line": idx, "error": str(exc)})
                continue
            entry = {
                "input": obj.get("input"), "url": obj.get("url"),
                "method": obj.get("method"), "status_code": obj.get("status_code"),
                "content_length": obj.get("content_length"),
                "title": obj.get("title"),
                "webserver": obj.get("webserver"),
                "tech": obj.get("tech"),
                "favicon": obj.get("favicon"),
                "favicon_md5": obj.get("favicon_md5"),
                "favicon_mmh3": obj.get("favicon_mmh3"),
                "location": obj.get("location"),
                "host": obj.get("host"), "port": obj.get("port"),
                "scheme": obj.get("scheme"),
                "response_header": obj.get("header"),
                "header_sha256": obj.get("header_hash") or obj.get("response_header_hash"),
            }
            out["entries"].append(entry)
    return out


def normalize_nuclei(target_dir):
    base = os.path.join(target_dir, "nuclei")
    stdout_path = os.path.join(base, "nuclei.stdout")
    out = {"findings": [], "jsonl_lines": 0, "parse_errors": []}
    if os.path.isfile(stdout_path):
        for idx, line in enumerate(read_text(stdout_path).splitlines(), 1):
            if not line.strip():
                continue
            out["jsonl_lines"] += 1
            try:
                obj = json.loads(line)
            except Exception as exc:
                out["parse_errors"].append({"line": idx, "error": str(exc)})
                continue
            info = obj.get("info", {}) if isinstance(obj.get("info"), dict) else {}
            extracted = obj.get("extracted-results")
            finding = {
                "template_id": obj.get("template-id"),
                "template_path": obj.get("template-path"),
                "type": obj.get("type"),
                "matched_at": obj.get("matched-at"),
                "host": obj.get("host"),
                "matcher_name": obj.get("matcher-name"),
                "matcher_status": obj.get("matcher-status"),
                "severity": info.get("severity"),
                "name": info.get("name"),
                "tags": info.get("tags"),
                "extracted_count": len(extracted) if isinstance(extracted, list) else None,
                "extracted_sha256": [
                    sha256_bytes(str(x).encode("utf-8", "replace"))
                    for x in (extracted if isinstance(extracted, list) else [])
                ],
                "metadata": obj.get("metadata"),
            }
            out["findings"].append(finding)
    # Regrouper les findings par template pour la comparaison.
    grouped = {}
    for f in out["findings"]:
        key = f.get("template_id") or "unknown"
        grouped.setdefault(key, []).append(f)
    out["by_template"] = {k: len(v) for k, v in sorted(grouped.items())}
    out["template_ids"] = sorted(grouped.keys())
    return out


def normalize_favicon(target_dir):
    path = os.path.join(target_dir, "favicon", "favicon_probe.json")
    if os.path.isfile(path):
        try:
            return json.loads(read_text(path))
        except Exception as exc:
            return {"error": str(exc)}
    return {"error": "missing"}


def parse_p0f_line(line):
    if line.startswith("["):
        rest = line.split("]", 1)[1].strip() if "]" in line else line
    else:
        rest = line.strip()
    parts = {}
    for token in rest.split("|"):
        if "=" in token:
            k, v = token.split("=", 1)
            parts[k.strip()] = v.strip()
    return parts if parts else None


def normalize_p0f(round_dir, target_ips):
    base = os.path.join(round_dir, "p0f")
    log_path = os.path.join(base, "p0f.log")
    out = {"log_present": os.path.isfile(log_path), "target_counts": {},
           "signatures": {}, "raw_lines_count": 0, "lines_by_target": {}}
    lines = []
    if os.path.isfile(log_path):
        lines = [ln.rstrip("\n") for ln in read_text(log_path).splitlines() if ln.strip()]
    out["raw_lines_count"] = len(lines)
    per_target = {name: [] for name in target_ips}
    for ln in lines:
        fields = parse_p0f_line(ln)
        if not fields:
            continue
        for name, ip in target_ips.items():
            srv_ip = (fields.get("srv") or "").split("/", 1)[0]
            cli_ip = (fields.get("cli") or "").split("/", 1)[0]
            if srv_ip == ip or cli_ip == ip:
                role = "srv" if srv_ip == ip else "cli"
                entry = {
                    "role": role, "target": name,
                    "mod": fields.get("mod"), "os": fields.get("os"),
                    "dist": fields.get("dist"), "params": fields.get("params"),
                    "raw_sig": fields.get("raw_sig"),
                    "subj": fields.get("subj"), "cli": fields.get("cli"),
                    "srv": fields.get("srv"), "line": ln,
                }
                per_target[name].append(entry)
                sig = fields.get("raw_sig")
                if sig:
                    key = f"{name}|{role}|{sig}"
                    sigrec = out["signatures"].setdefault(key, {
                        "role": role, "raw_sig": sig, "count": 0, "os_values": [],
                        "dist_values": [], "params_values": [], "mtu_inferred_from_mss": [],
                    })
                    sigrec["count"] += 1
                    for fld, dest in [("os", "os_values"), ("dist", "dist_values"), ("params", "params_values")]:
                        val = fields.get(fld)
                        if val is not None and val not in sigrec[dest]:
                            sigrec[dest].append(val)
                    mss_match = re.search(r"(?:^|:)mss\*=?(\d+)", sig or "")
                    if mss_match:
                        mtu = int(mss_match.group(1)) + 40
                        if mtu not in sigrec["mtu_inferred_from_mss"]:
                            sigrec["mtu_inferred_from_mss"].append(mtu)
    for name in target_ips:
        entries = per_target[name]
        out["target_counts"][name] = {
            "total": len(entries),
            "srv": sum(1 for e in entries if e["role"] == "srv"),
            "cli": sum(1 for e in entries if e["role"] == "cli"),
        }
        out["lines_by_target"][name] = entries[:5]
    return out


def normalize_round(run_dir, round_no):
    round_dir = os.path.join(run_dir, f"round-{round_no}")
    result = {"round": round_no, "dir": f"round-{round_no}", "targets": {}}
    for meta_name in ("round.json", "isolation/isolation.json"):
        path = os.path.join(round_dir, meta_name)
        if os.path.isfile(path):
            result[meta_name.split("/")[0].replace(".json", "")] = json.loads(read_text(path))
    round_meta = result.get("round", {})
    target_ips = {"ref": round_meta.get("ref_ip"), "decoy": round_meta.get("decoy_ip")}
    result["target_ips"] = target_ips
    result["isolation"] = {}
    iso_path = os.path.join(round_dir, "isolation", "isolation.json")
    if os.path.isfile(iso_path):
        iso = json.loads(read_text(iso_path))
        result["isolation"] = {
            "default_route_present": iso.get("default_route_present"),
            "ipv6_default_route_present": iso.get("ipv6_default_route_present"),
            "egress_testnet": iso.get("egress_testnet"),
            "egress_testnet6": iso.get("egress_testnet6"),
            "ipv4_route": iso.get("ipv4_route"),
            "ipv6_route": iso.get("ipv6_route"),
            "addresses": iso.get("addresses"),
            "hostname": iso.get("hostname"),
        }
    for target in ("ref", "decoy"):
        tdir = os.path.join(round_dir, target)
        if not os.path.isdir(tdir):
            result["targets"][target] = {"missing": True}
            continue
        t = {}
        sv_xml = os.path.join(tdir, "nmap_sv", "nmap_sv.xml")
        sv_txt = os.path.join(tdir, "nmap_sv", "nmap_sv.txt")
        t["nmap_sv"] = normalize_nmap_xml(sv_xml)
        t["nmap_sv"]["text"] = normalize_nmap_text(sv_txt)
        os_xml = os.path.join(tdir, "nmap_o", "nmap_o.xml")
        os_txt = os.path.join(tdir, "nmap_o", "nmap_o.txt")
        t["nmap_o"] = normalize_nmap_xml(os_xml)
        t["nmap_o"]["text"] = normalize_nmap_text(os_txt)
        t["whatweb"] = normalize_whatweb(tdir)
        t["httpx"] = normalize_httpx(tdir)
        t["nuclei"] = normalize_nuclei(tdir)
        t["favicon"] = normalize_favicon(tdir)
        curl_controls = {}
        controls_path = os.path.join(tdir, "curl", "controls.json")
        if os.path.isfile(controls_path):
            controls = json.loads(read_text(controls_path))
            for cid, info in controls.items():
                try:
                    curl_controls[cid] = normalize_curl_control(tdir, cid, info)
                except Exception as exc:
                    curl_controls[cid] = {"error": f"{type(exc).__name__}: {exc}"}
        t["curl"] = curl_controls
        result["targets"][target] = t
    result["p0f"] = normalize_p0f(round_dir, {k: v for k, v in target_ips.items() if v})
    return result


def build_diff_summary(rounds):
    """Extrait les écarts stables entre cibles pour chaque contrôle et sonde."""
    diff = {"rounds": len(rounds), "curl_by_round": {}, "p0f_by_round": {},
            "nmap_sv_by_round": {}, "nmap_o_by_round": {}, "nuclei_by_round": {},
            "whatweb_by_round": {}, "httpx_by_round": {}, "favicon_by_round": {}}
    def project_curl(t):
        out = {}
        for cid, c in sorted((t or {}).get("curl", {}).items()):
            out[cid] = {
                "status": c.get("status"), "reason": c.get("reason"),
                "http_version_response": c.get("http_version_response"),
                "header_names_ordered": c.get("header_names_ordered"),
                "header_values": c.get("header_values"),
                "body_size": c.get("body_size"), "body_sha256": c.get("body_sha256"),
                "error_footer_present": c.get("error_footer_present"),
                "error_footer_excerpt": c.get("error_footer_excerpt"),
                "html_title": c.get("html_title"),
                "paragraph_excerpts": c.get("paragraph_excerpts"),
                "body_excerpt": c.get("body_excerpt"),
            }
        return out
    for r in rounds:
        n = r.get("round")
        ref_t = r.get("targets", {}).get("ref")
        dec_t = r.get("targets", {}).get("decoy")
        diff["curl_by_round"][str(n)] = {"ref": project_curl(ref_t), "decoy": project_curl(dec_t)}
        diff["p0f_by_round"][str(n)] = r.get("p0f", {})
        for key, field in [("nmap_sv", "nmap_sv"), ("nmap_o", "nmap_o")]:
            diff[key + "_by_round"][str(n)] = {
                "ref": (ref_t or {}).get(field), "decoy": (dec_t or {}).get(field)}
        diff["nuclei_by_round"][str(n)] = {
            "ref": (ref_t or {}).get("nuclei"), "decoy": (dec_t or {}).get("nuclei")}
        diff["whatweb_by_round"][str(n)] = {
            "ref": (ref_t or {}).get("whatweb"), "decoy": (dec_t or {}).get("whatweb")}
        diff["httpx_by_round"][str(n)] = {
            "ref": (ref_t or {}).get("httpx"), "decoy": (dec_t or {}).get("httpx")}
        diff["favicon_by_round"][str(n)] = {
            "ref": (ref_t or {}).get("favicon"), "decoy": (dec_t or {}).get("favicon")}
    return diff


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--rounds", type=int, default=3)
    args = ap.parse_args()
    rounds = []
    for n in range(1, args.rounds + 1):
        if os.path.isdir(os.path.join(args.run_dir, f"round-{n}")):
            rounds.append(normalize_round(args.run_dir, n))
    files = []
    for base, _dirs, names in os.walk(args.run_dir):
        for name in sorted(names):
            full = os.path.join(base, name)
            rel = os.path.relpath(full, args.run_dir).replace(os.sep, "/")
            if rel == os.path.relpath(args.out, args.run_dir).replace(os.sep, "/"):
                continue
            files.append({"path": rel, "size": os.path.getsize(full), "sha256": sha256_file(full)})
    files.sort(key=lambda x: x["path"])
    out = {
        "schema": "wt.calibration.t012.normalized/0.1",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rounds": rounds,
        "diff": build_diff_summary(rounds),
        "raw_file_count": len(files),
        "raw_files": files,
    }
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, sort_keys=True)
        f.write("\n")
    sys.stdout.write(f"normalized {len(rounds)} rounds, {len(files)} raw files -> {args.out}\n")


if __name__ == "__main__":
    main()
