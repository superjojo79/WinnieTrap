#!/usr/bin/env python3
"""Exécute une manche complète de sondes T-012 depuis le conteneur de sonde.

Toutes les cibles sont les deux adresses IP explicites du réseau interne dédié.
Aucune autre cible n'est contactée. Les sorties brutes sont écrites dans --out.
"""
import argparse
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone

SELECTED = "/opt/wt-cal/selected-templates.txt"
TEMPLATES_ROOT = "/opt/wt-cal/nuclei-templates"
HOST_HEADER = "web-intranet-01"
INERT_BODY = "echo Content-Type: text/plain; echo; echo wt-cal-inert"

# Contrôles HTTP normalisés exécutés avec curl, dans l'ordre fixe.
CONTROLS = [
    ("C01_get_root", "GET", "/", None, "http1.1"),
    ("C02_options_root", "OPTIONS", "/", None, "http1.1"),
    ("C03_head_root", "HEAD", "/", None, "http1.1"),
    ("C04_get_cgi_bin_slash", "GET", "/cgi-bin/", None, "http1.1"),
    ("C05_get_cgi_bin_noslash", "GET", "/cgi-bin", None, "http1.1"),
    ("C06_options_cgi_bin_slash", "OPTIONS", "/cgi-bin/", None, "http1.1"),
    ("C07_get_nonexistent", "GET", "/nonexistent", None, "http1.1"),
    ("C08_put_root", "PUT", "/", None, "http1.1"),
    ("C09_unknown_method_root", "FOO", "/", None, "http1.1"),
    ("C10_trace_root", "TRACE", "/", None, "http1.1"),
    ("C11_alias_traversal_passwd", "GET", "/icons/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd", None, "http1.1"),
    ("C12_noalias_traversal_passwd", "GET", "/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd", None, "http1.1"),
    ("C13_cgi_traversal_passwd", "GET", "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd", None, "http1.1"),
    ("C14_cgi_traversal_hostname", "GET", "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/hostname", None, "http1.1"),
    ("C15_post_cgi_bin_sh_inert", "POST", "/cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh", "INERT_BODY", "http1.1"),
    ("C16_get_robots", "GET", "/robots.txt", None, "http1.1"),
    ("C17_get_favicon", "GET", "/favicon.ico", None, "http1.1"),
    ("C18_get_root_query", "GET", "/?x=1", None, "http1.1"),
    ("C19_double_encoded_traversal", "GET", "/.%252e/%252e%252e/%252e%252e/%252e%252e/etc/passwd", None, "http1.1"),
    ("C20_get_root_http10", "GET", "/", None, "http1.0"),
    ("C21_get_index_html", "GET", "/index.html", None, "http1.1"),
    ("C22_post_root", "POST", "/", None, "http1.1"),
    ("C23_delete_root", "DELETE", "/", None, "http1.1"),
    ("C24_patch_root", "PATCH", "/", None, "http1.1"),
]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def write_text(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def run_tool(argv, out_dir, name, commands, timeout=300, env=None):
    """Exécute un outil, capture stdout/stderr et consigne la commande exacte."""
    os.makedirs(out_dir, exist_ok=True)
    stdout_path = os.path.join(out_dir, name + ".stdout")
    stderr_path = os.path.join(out_dir, name + ".stderr")
    cmd_path = os.path.join(out_dir, name + ".cmd.json")
    started = datetime.now(timezone.utc)
    t0 = time.monotonic()
    timed_out = False
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout, env=env)
        rc = p.returncode
        out_b, err_b = p.stdout, p.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        rc = 124
        out_b = exc.stdout or b""
        err_b = (exc.stderr or b"") + b"\nTIMEOUT\n"
    except Exception as exc:
        rc = 127
        out_b = b""
        err_b = f"{type(exc).__name__}: {exc}\n".encode()
    duration = round(time.monotonic() - t0, 3)
    with open(stdout_path, "wb") as f:
        f.write(out_b)
    with open(stderr_path, "wb") as f:
        f.write(err_b)
    record = {
        "name": name,
        "argv": argv,
        "started_utc": started.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "duration_s": duration,
        "exit_code": rc,
        "timed_out": timed_out,
        "stdout": os.path.relpath(stdout_path, os.path.dirname(os.path.dirname(out_dir))) if False else stdout_path,
        "stderr": stderr_path,
        "command_path": cmd_path,
    }
    with open(cmd_path, "w", encoding="utf-8") as f:
        json.dump(record, f, indent=2, sort_keys=True)
        f.write("\n")
    commands.append(record)
    return record, out_b, err_b


def wait_target(ip, timeout=45):
    deadline = time.monotonic() + timeout
    last_err = None
    while time.monotonic() < deadline:
        try:
            conn = socket.create_connection((ip, 80), timeout=2)
            conn.sendall(("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % HOST_HEADER).encode())
            conn.settimeout(2)
            data = conn.recv(64)
            conn.close()
            if data.startswith(b"HTTP/"):
                return True, None
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {exc}"
        time.sleep(0.5)
    return False, last_err


def run_curl_controls(ip, target_name, target_dir, commands):
    curl_dir = os.path.join(target_dir, "curl")
    os.makedirs(curl_dir, exist_ok=True)
    inert_path = os.path.join(curl_dir, "inert_post_body.txt")
    write_text(inert_path, INERT_BODY)
    request_index = {}
    for control_id, method, path, body_mode, httpver in CONTROLS:
        hdr = os.path.join(curl_dir, control_id + ".headers")
        body = os.path.join(curl_dir, control_id + ".body")
        meta = os.path.join(curl_dir, control_id + ".meta.json")
        argv = ["curl", "--path-as-is", "--silent", "--show-error",
                "--max-time", "10", "--connect-timeout", "3",
                "--http1.0" if httpver == "http1.0" else "--http1.1",
                "-D", hdr, "-o", body, "-w", "%{json}", "-H", "Host: " + HOST_HEADER]
        if method == "HEAD":
            argv.append("--head")
        else:
            argv += ["-X", method]
        if body_mode == "INERT_BODY":
            argv += ["--data-binary", "@" + inert_path,
                     "-H", "Content-Type: application/x-www-form-urlencoded"]
        url = f"http://{ip}{path}"
        argv.append(url)
        rec, out_b, err_b = run_tool(argv, curl_dir, control_id, commands, timeout=20)
        # La sortie standard de curl contient le JSON de -w ; on le conserve.
        write_text(meta, out_b.decode("utf-8", "replace"))
        request_index[control_id] = {
            "method": method, "path": path, "http_version": httpver,
            "host_header": HOST_HEADER, "url": url,
            "body_mode": body_mode, "inert_body_file": inert_path if body_mode else None,
            "headers_file": os.path.relpath(hdr, target_dir),
            "body_file": os.path.relpath(body, target_dir),
            "curl_meta_file": os.path.relpath(meta, target_dir),
        }
    write_text(os.path.join(curl_dir, "controls.json"),
               json.dumps(request_index, indent=2, sort_keys=True) + "\n")


def run_target_probes(ip, target_name, round_dir, commands):
    target_dir = os.path.join(round_dir, target_name)
    os.makedirs(target_dir, exist_ok=True)
    url = f"http://{ip}/"
    # nmap -sV
    sv_dir = os.path.join(target_dir, "nmap_sv")
    sv_xml = os.path.join(sv_dir, "nmap_sv.xml")
    sv_txt = os.path.join(sv_dir, "nmap_sv.txt")
    os.makedirs(sv_dir, exist_ok=True)
    run_tool(["nmap", "-sV", "-Pn", "-n", "-p", "80,81", "-oX", sv_xml, "-oN", sv_txt, ip],
             sv_dir, "nmap_sv", commands, timeout=300)
    # nmap -O (sans --osscan-guess), port 80 ouvert et 81 fermé
    os_dir = os.path.join(target_dir, "nmap_o")
    os_xml = os.path.join(os_dir, "nmap_o.xml")
    os_txt = os.path.join(os_dir, "nmap_o.txt")
    os.makedirs(os_dir, exist_ok=True)
    run_tool(["nmap", "-O", "-Pn", "-n", "-p", "80,81", "-oX", os_xml, "-oN", os_txt, ip],
             os_dir, "nmap_o", commands, timeout=300)
    # whatweb -a 1
    ww_dir = os.path.join(target_dir, "whatweb")
    os.makedirs(ww_dir, exist_ok=True)
    ww_json = os.path.join(ww_dir, "whatweb.json")
    run_tool(["whatweb", "--aggression", "1", "--color=never", "--no-errors",
              "--header", "Host: " + HOST_HEADER, "--log-json", ww_json, url],
             ww_dir, "whatweb", commands, timeout=120)
    # httpx verrouillé
    hx_dir = os.path.join(target_dir, "httpx")
    os.makedirs(hx_dir, exist_ok=True)
    run_tool(["httpx", "-u", url, "-H", "Host: " + HOST_HEADER,
              "-j", "-silent", "-nc", "-duc", "-timeout", "10", "-retries", "0",
              "-threads", "1", "-status-code", "-web-server", "-title",
              "-tech-detect", "-favicon", "-irh"],
             hx_dir, "httpx", commands, timeout=120)
    # nuclei : modèles épinglés, non intrusifs, interactsh désactivé, pas de fuzzing
    nu_dir = os.path.join(target_dir, "nuclei")
    os.makedirs(nu_dir, exist_ok=True)
    tmpl = []
    with open(SELECTED, encoding="utf-8") as f:
        for line in f:
            rel = line.strip()
            if rel:
                tmpl.append(os.path.join(TEMPLATES_ROOT, rel))
    nargv = ["nuclei", "-u", url, "-H", "Host: " + HOST_HEADER, "-jsonl",
             "-silent", "-nc", "-duc", "-ni", "-timeout", "10", "-retries", "0",
             "-rate-limit", "50", "-concurrency", "1", "-bulk-size", "1",
             "-stats=false", "-omit-raw"]
    for t in tmpl:
        nargv += ["-t", t]
    run_tool(nargv, nu_dir, "nuclei", commands, timeout=180)
    # sonde favicon dédiée
    fv_dir = os.path.join(target_dir, "favicon")
    os.makedirs(fv_dir, exist_ok=True)
    run_tool(["python3", "/opt/wt-cal/scripts/favicon_probe.py",
              "--ip", ip, "--host", HOST_HEADER, "--out-dir", fv_dir,
              "--label", target_name], fv_dir, "favicon_probe", commands, timeout=30)
    # contrôles curl
    run_curl_controls(ip, target_name, target_dir, commands)


def parse_p0f_line(line):
    # Exemple: [2027-...] mod=syn|cli=...|srv=...|subj=srv|os=Linux 5.x|dist=0|params=generic|raw_sig=4:64+0:...
    if not line.startswith("["):
        return None
    parts = {}
    body = line.split("]", 1)[1].strip() if "]" in line else line
    for token in body.split("|"):
        if "=" in token:
            k, v = token.split("=", 1)
            parts[k.strip()] = v.strip()
    return parts


def run_p0f(probe_ips, round_dir, commands):
    p0f_dir = os.path.join(round_dir, "p0f")
    os.makedirs(p0f_dir, exist_ok=True)
    log_path = os.path.join(p0f_dir, "p0f.log")
    argv = ["p0f", "-i", "eth0", "-f", "/etc/p0f/p0f.fp", "-o", log_path]
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    stdout_path = os.path.join(p0f_dir, "p0f.stdout")
    stderr_path = os.path.join(p0f_dir, "p0f.stderr")
    conn_path = os.path.join(p0f_dir, "connections.jsonl")
    result = {
        "argv": argv, "capture_point": "probe:eth0 (network namespace of probe container)",
        "started_utc": started, "connections": {}, "errors": [],
    }
    proc = None
    out_fh = open(stdout_path, "wb")
    err_fh = open(stderr_path, "wb")
    try:
        # Redirection directe vers fichiers : p0f ecrit un journal humain tres
        # verbeux sur stdout; un pipe non draine le bloquerait au bout de 64 Kio.
        proc = subprocess.Popen(argv, stdout=out_fh, stderr=err_fh)
        time.sleep(2.0)
        conn_records = []
        for target_name, ip in probe_ips.items():
            ok_count = 0
            fail_count = 0
            for i in range(80):
                t0 = time.monotonic()
                try:
                    s = socket.create_connection((ip, 80), timeout=3)
                    s.sendall(("HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % HOST_HEADER).encode())
                    try:
                        s.recv(256)
                    except Exception:
                        pass
                    s.close()
                    ok_count += 1
                    rec = {"target": target_name, "ip": ip, "seq": i, "ok": True,
                           "duration_ms": round((time.monotonic() - t0) * 1000, 2)}
                except Exception as exc:
                    fail_count += 1
                    rec = {"target": target_name, "ip": ip, "seq": i, "ok": False,
                           "error": f"{type(exc).__name__}: {exc}"}
                conn_records.append(rec)
                time.sleep(0.02)
            result["connections"][target_name] = {"ok": ok_count, "failed": fail_count}
        with open(conn_path, "w", encoding="utf-8") as f:
            for rec in conn_records:
                f.write(json.dumps(rec, sort_keys=True) + "\n")
        time.sleep(1.5)
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        rc = proc.returncode
    except Exception as exc:
        result["errors"].append(f"{type(exc).__name__}: {exc}")
        rc = 127
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
    finally:
        out_fh.flush()
        err_fh.flush()
        out_fh.close()
        err_fh.close()
    lines = []
    if os.path.isfile(log_path):
        with open(log_path, "r", encoding="utf-8", errors="replace") as f:
            lines = [ln.rstrip("\n") for ln in f if ln.strip()]
    parsed = []
    for ln in lines:
        parts = parse_p0f_line(ln)
        if parts:
            parsed.append({"line": ln, "fields": parts})
    result.update({
        "exit_code": rc,
        "log_file": "p0f.log",
        "log_line_count": len(lines),
        "parsed_observations": parsed,
        "parsed_observation_count": len(parsed),
        "stdout": "p0f.stdout", "stderr": "p0f.stderr",
        "connections_file": "connections.jsonl",
    })
    write_text(os.path.join(p0f_dir, "p0f_parsed.json"),
               json.dumps(result, indent=2, sort_keys=True) + "\n")
    write_text(os.path.join(p0f_dir, "p0f.cmd.json"),
               json.dumps({"argv": argv, "started_utc": started, "exit_code": rc}, indent=2, sort_keys=True) + "\n")
    commands.append({"name": "p0f_passive", "argv": argv, "started_utc": started,
                     "exit_code": rc, "stdout": stdout_path, "stderr": stderr_path,
                     "parsed": os.path.join(p0f_dir, "p0f_parsed.json")})
    return result


def isolation_checks(round_dir, commands, ref_ip, decoy_ip):
    iso_dir = os.path.join(round_dir, "isolation")
    os.makedirs(iso_dir, exist_ok=True)
    checks = {}
    for name, argv in [
        ("ip4_route", ["ip", "-4", "route", "show"]),
        ("ip6_route", ["ip", "-6", "route", "show"]),
        ("ip4_addr", ["ip", "-4", "addr", "show"]),
        ("ip_rule", ["ip", "rule", "show"]),
        ("ip_route_get_testnet", ["ip", "route", "get", "192.0.2.1"]),
        ("resolv_conf", ["cat", "/etc/resolv.conf"]),
        ("hostname", ["cat", "/etc/hostname"]),
    ]:
        rec, out_b, err_b = run_tool(argv, iso_dir, name, commands, timeout=15)
        checks[name] = {
            "exit_code": rec["exit_code"],
            "stdout": out_b.decode("utf-8", "replace").strip(),
            "stderr": err_b.decode("utf-8", "replace").strip(),
        }
    # Test de sortie vers TEST-NET-1 (192.0.2.1, documentation RFC 5737), jamais
    # une cible publique, l'hôte ou la passerelle. L'échec est attendu.
    egress = {"target": "192.0.2.1:80", "family": "ipv4", "attempted": True, "connected": False,
              "result": None, "elapsed_ms": None}
    t0 = time.monotonic()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3.0)
        s.connect(("192.0.2.1", 80))
        egress["connected"] = True
        egress["result"] = "connected"
        s.close()
    except Exception as exc:
        egress["result"] = f"{type(exc).__name__}: {exc}"
    egress["elapsed_ms"] = round((time.monotonic() - t0) * 1000, 2)
    write_text(os.path.join(iso_dir, "egress_testnet.json"),
               json.dumps(egress, indent=2, sort_keys=True) + "\n")
    # Test IPv6 vers documentation 2001:db8::1, attendu non routable.
    egress6 = {"target": "[2001:db8::1]:80", "family": "ipv6", "attempted": True,
               "connected": False, "result": None}
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.settimeout(2.0)
        s.connect(("2001:db8::1", 80))
        egress6["connected"] = True
        egress6["result"] = "connected"
        s.close()
    except Exception as exc:
        egress6["result"] = f"{type(exc).__name__}: {exc}"
    write_text(os.path.join(iso_dir, "egress_testnet6.json"),
               json.dumps(egress6, indent=2, sort_keys=True) + "\n")
    summary = {
        "ipv4_route": checks["ip4_route"]["stdout"],
        "default_route_present": any(
            ln.strip().startswith("default") for ln in checks["ip4_route"]["stdout"].splitlines()),
        "ipv6_route": checks["ip6_route"]["stdout"],
        "ipv6_default_route_present": any(
            ln.strip().startswith("default") for ln in checks["ip6_route"]["stdout"].splitlines()),
        "addresses": checks["ip4_addr"]["stdout"],
        "resolv_conf": checks["resolv_conf"]["stdout"],
        "hostname": checks["hostname"]["stdout"],
        "egress_testnet": egress,
        "egress_testnet6": egress6,
        "known_lab_targets": [ref_ip, decoy_ip],
    }
    write_text(os.path.join(iso_dir, "isolation.json"),
               json.dumps(summary, indent=2, sort_keys=True) + "\n")
    checks["isolation_summary"] = summary
    return summary


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--round", type=int, required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--ref-ip", required=True)
    ap.add_argument("--decoy-ip", required=True)
    ap.add_argument("--run-id", default="")
    args = ap.parse_args()
    round_dir = os.path.join(args.out, f"round-{args.round}")
    os.makedirs(round_dir, exist_ok=True)
    commands = []
    meta = {
        "round": args.round,
        "run_id": args.run_id,
        "started_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ref_ip": args.ref_ip,
        "decoy_ip": args.decoy_ip,
        "host_header": HOST_HEADER,
        "p0f_capture_point": "probe container eth0 inside dedicated internal network namespace",
    }
    write_text(os.path.join(round_dir, "toolchain.json"),
               open("/opt/wt-cal/toolchain.json", encoding="utf-8").read())
    iso = isolation_checks(round_dir, commands, args.ref_ip, args.decoy_ip)
    meta["isolation"] = {
        "default_route_present": iso["default_route_present"],
        "ipv6_default_route_present": iso["ipv6_default_route_present"],
        "egress_testnet_connected": iso["egress_testnet"]["connected"],
        "egress_testnet6_connected": iso["egress_testnet6"]["connected"],
    }
    ready = {}
    for name, ip in [("ref", args.ref_ip), ("decoy", args.decoy_ip)]:
        ok, err = wait_target(ip)
        ready[name] = {"ready": ok, "error": err}
        if not ok:
            write_text(os.path.join(round_dir, "readiness.json"),
                       json.dumps(ready, indent=2, sort_keys=True) + "\n")
            write_text(os.path.join(round_dir, "failure.json"),
                       json.dumps({"reason": "target_not_ready", "readiness": ready}, indent=2, sort_keys=True) + "\n")
            sys.stderr.write(f"target {name} not ready: {err}\n")
            sys.exit(2)
    meta["readiness"] = ready
    run_target_probes(args.ref_ip, "ref", round_dir, commands)
    run_target_probes(args.decoy_ip, "decoy", round_dir, commands)
    p0f_summary = run_p0f({"ref": args.ref_ip, "decoy": args.decoy_ip}, round_dir, commands)
    meta["p0f"] = {
        "parsed_observation_count": p0f_summary["parsed_observation_count"],
        "connections": p0f_summary["connections"],
        "capture_point": p0f_summary["capture_point"],
    }
    meta["finished_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    write_text(os.path.join(round_dir, "commands.json"),
               json.dumps(commands, indent=2, sort_keys=True) + "\n")
    write_text(os.path.join(round_dir, "round.json"),
               json.dumps(meta, indent=2, sort_keys=True) + "\n")
    print(json.dumps(meta, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
