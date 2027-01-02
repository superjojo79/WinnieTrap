#!/usr/bin/env python3
"""Validation hors-ligne (bibliothèque standard uniquement) du manifeste T-012 et du rapport versionné.

Portée structurelle et d'intégrité : ce validateur ne lance aucune sonde, n'écrit aucun fichier
et ne contacte aucun service. Il ne constitue pas une preuve de conformité sémantique du fond
du rapport (croisement exhaustif rapport/observations/champs bruts : voir #63).
Si le répertoire brut ignoré par git est présent, vérifie aussi les hashes et tailles des sorties brutes.
Un contrôle ignoré (--skip-raw ou absence de jsonschema) est signalé IGNORE, jamais OK.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import pathlib
import sys

LAB = pathlib.Path(__file__).resolve().parent
ROOT = LAB.parents[1]
DEFAULT_REPORT = LAB / "reports" / "T-012-2027-01-01"
SHA_LIST = [
    "manifest.json", "rule.json", "profile.json", "resolved_profile.json",
    "observations.json", "raw-capture-manifest.json", "p0f-summary.json",
    "nmap-raw-fields.json", "backend-descriptor.json", "cleanup-final.txt",
]


def sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load(path: pathlib.Path):
    with path.open(encoding="utf-8") as f:
        return json.load(f)


def walk_keys(obj, forbidden):
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in forbidden:
                return key
            hit = walk_keys(value, forbidden)
            if hit:
                return hit
    elif isinstance(obj, list):
        for item in obj:
            hit = walk_keys(item, forbidden)
            if hit:
                return hit
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report-dir", type=pathlib.Path, default=DEFAULT_REPORT)
    parser.add_argument("--skip-raw", action="store_true", help="ne pas vérifier les sorties brutes même si présentes")
    args = parser.parse_args()
    report_dir = args.report_dir.resolve()
    errors: list[str] = []
    checks: list[str] = []
    skips: list[str] = []

    def ok(message: str) -> None:
        checks.append(message)

    def skip(message: str) -> None:
        skips.append(message)

    def fail(message: str) -> None:
        errors.append(message)

    manifest_path = LAB / "manifest.json"
    manifest = load(manifest_path)
    report_path = report_dir / "report.json"
    if not report_path.is_file():
        print("ECHEC: report.json absent", file=sys.stderr)
        return 1
    report = load(report_path)

    required_report = [
        "report_format", "campaign_id", "issue", "quadruplet", "verdict_rationale",
        "verified_level", "fidelity_target", "campaign_objective_level", "conditions_d19", "versions", "images",
        "topology", "isolation_proof", "p0f_capture", "raw_capture", "results",
        "controls_matrix", "gaps", "accepted_gaps", "limitations_and_unresolved",
        "cleanup", "offline_validation", "artifacts", "proposed_issues", "reviewer",
    ]
    missing = [k for k in required_report if k not in report]
    if missing:
        fail("champs requis absents de report.json: " + ", ".join(missing))
    else:
        ok("champs requis de report.json présents")

    if report.get("campaign_id") != manifest.get("campaign_id") or report.get("issue") != manifest.get("issue"):
        fail("campaign_id/issue divergents entre manifeste et rapport")
    else:
        ok("campaign_id et issue cohérents")

    rule_doc = load(ROOT / "rules/WT-R-0001/rule.json")
    profile_doc = load(ROOT / "decoys/apache-2.4.49/profile.json")
    rule_target = rule_doc.get("manifest", {}).get("fidelity", {}).get("target")
    profile_target = profile_doc.get("fidelity", {}).get("target")
    if rule_target != profile_target:
        fail(f"cible normative fidelity.target divergente entre regle ({rule_target!r}) et profil ({profile_target!r})")
    elif report.get("fidelity_target") != rule_target:
        fail(f"fidelity_target du rapport ({report.get('fidelity_target')!r}) different de la cible normative ({rule_target!r})")
    else:
        ok(f"cible normative fidelity.target={rule_target} coherente avec la regle, le profil et le rapport")

    before = len(errors)
    for entry in manifest.get("locked_inputs", []):
        p = ROOT / entry["path"]
        if not p.is_file():
            fail("entrée verrouillée absente: " + entry["path"])
        elif sha256(p) != entry["sha256"]:
            fail("hash d'entrée verrouillée divergent: " + entry["path"])
    if len(errors) == before:
        ok(f"{len(manifest.get('locked_inputs', []))} entrées verrouillées vérifiées")

    expected_manifest = sha256(manifest_path)
    if report.get("quadruplet", {}).get("probe_manifest", {}).get("sha256") != expected_manifest:
        fail("hash du manifeste de sondes dans le rapport divergent")
    else:
        ok("hash du manifeste de sondes conforme")

    def locked(relpath: str) -> str:
        for e in manifest.get("locked_inputs", []):
            if e["path"] == relpath:
                return e["sha256"]
        fail("entrée verrouillée introuvable: " + relpath)
        return ""

    q = report.get("quadruplet", {})
    for label, actual, rel in [
        ("règle", q.get("rule", {}).get("sha256"), "rules/WT-R-0001/rule.json"),
        ("profil", q.get("profile", {}).get("sha256"), "decoys/apache-2.4.49/profile.json"),
        ("profil résolu", q.get("profile", {}).get("profile_digest"), "crates/wt-fingerprint/tests/golden/apache_resolved_profile.json"),
    ]:
        if actual != locked(rel):
            fail(f"hash {label} du quadruplet divergent")
    if q.get("rule", {}).get("version") != manifest.get("quadruplet", {}).get("rule", {}).get("version"):
        fail("version de règle divergente entre manifeste et rapport")
    else:
        ok("quadruplet règle/profil/manifeste cohérent")

    desc_path = report_dir / "backend-descriptor.json"
    desc_hash = sha256(desc_path) if desc_path.is_file() else ""
    if q.get("backend", {}).get("descriptor_sha256") != desc_hash:
        fail("hash du descripteur backend divergent")
    else:
        ok("hash du descripteur backend conforme")

    descriptor = load(desc_path)
    before = len(errors)
    if descriptor.get("descriptor_format") != "wt.backend-descriptor/0.1":
        fail("descriptor_format inattendu")
    if descriptor.get("backend_type") != "podman_container":
        fail("backend_type inattendu")
    iso = descriptor.get("isolation", {})
    expected_iso = {
        "network_namespace": "dedicated", "dedicated_network": True, "privileged": False,
        "host_network": False, "podman_socket_mount": False, "cap_net_admin": False,
        "rootfs_read_only": True, "user": "non_root", "ipv6_enabled": False,
        "default_route": False, "internet_route": False,
    }
    for key, value in expected_iso.items():
        if iso.get(key) != value:
            fail(f"isolation.{key} inattendu dans le descripteur: {iso.get(key)!r}")
    caps = descriptor.get("capabilities")
    if isinstance(caps, dict):
        cap_items = [{"capability": k, **v} if isinstance(v, dict) else {"capability": k} for k, v in caps.items()]
    elif isinstance(caps, list):
        cap_items = caps
    else:
        cap_items = []
    if len(cap_items) < 10:
        fail("capabilities du descripteur absentes ou trop courtes")
    else:
        allowed_modes = {"exact", "enum", "range", "derived", "calibrated", "observed", "unsupported"}
        for cap in cap_items:
            cap_name = cap.get("capability") if isinstance(cap, dict) else repr(cap)
            if not isinstance(cap, dict) or cap.get("mode") not in allowed_modes:
                fail(f"capacité invalide: {cap_name}")
                continue
            if cap.get("mode") in {"observed", "unsupported"} and cap.get("bounds") is not None:
                fail(f"borne interdite sur capacité {cap.get('mode')}: {cap_name}")
            if cap.get("mode") not in {"observed", "unsupported"} and cap.get("bounds") is None:
                fail(f"bornes requises pour le mode {cap.get('mode')}: {cap_name}")
    if len(errors) == before:
        ok("contraintes structurelles du descripteur backend vérifiées")
    try:
        import jsonschema  # type: ignore
        schema_path = ROOT / "schema" / "backend" / "0.1" / "descriptor.schema.json"
        if schema_path.is_file():
            jsonschema.validate(descriptor, load(schema_path))
            ok("descripteur backend validé par JSON Schema (jsonschema présent)")
    except ImportError:
        skip("jsonschema non installé: validation JSON Schema ignorée (hors-ligne stdlib)")
    except Exception as exc:  # noqa: BLE001
        fail(f"descripteur backend non conforme au JSON Schema: {exc}")

    obs_path = report_dir / "observations.json"
    observations = load(obs_path)
    bad_key = walk_keys(observations, {"body_excerpt"})
    if bad_key:
        fail("body_excerpt présent dans observations.json")
    else:
        ok("observations.json sans body_excerpt")
    raw_text = obs_path.read_text(encoding="utf-8")
    for needle in ("It works!", "<!DOCTYPE"):
        if needle in raw_text:
            fail(f"contenu de page réelle interdit détecté dans observations.json: {needle}")
    if "wt-cal-inert" not in raw_text:
        fail("preuve inerte C15 absente d'observations.json")
    else:
        ok("extrait inerte C15 présent, aucune page réelle copiée")

    artifacts = report.get("artifacts", {})
    locations = {
        "observations.json": report_dir / "observations.json",
        "raw-capture-manifest.json": report_dir / "raw-capture-manifest.json",
        "p0f-summary.json": report_dir / "p0f-summary.json",
        "nmap-raw-fields.json": report_dir / "nmap-raw-fields.json",
        "backend-descriptor.json": report_dir / "backend-descriptor.json",
        "cleanup-final.txt": report_dir / "cleanup-final.txt",
        "manifest.json": manifest_path,
        "rule.json": ROOT / "rules/WT-R-0001/rule.json",
        "profile.json": ROOT / "decoys/apache-2.4.49/profile.json",
        "resolved_profile.json": ROOT / "crates/wt-fingerprint/tests/golden/apache_resolved_profile.json",
    }
    before = len(errors)
    for name in SHA_LIST:
        p = locations[name]
        if not p.is_file():
            fail("artefact absent: " + name)
        elif artifacts.get(name) != sha256(p):
            fail("hash d'artefact divergent: " + name)
    if len(errors) == before:
        ok("hashes des artefacts du rapport conformes")

    raw_manifest = load(report_dir / "raw-capture-manifest.json")
    if raw_manifest.get("file_count") != len(raw_manifest.get("files", [])):
        fail("file_count du manifeste brut incohérent")
    else:
        ok(f"manifeste brut: {raw_manifest.get('file_count')} fichiers déclarés")
    raw_root = pathlib.Path(raw_manifest.get("raw_root", ""))
    if not raw_root.is_absolute():
        raw_root = ROOT / raw_root
    rc = report.get("raw_capture", {})
    if rc.get("manifest_sha256") != sha256(report_dir / "raw-capture-manifest.json"):
        fail("hash du manifeste brut dans raw_capture divergent")
    if rc.get("ignored_by_git") is not True:
        fail("raw_capture.ignored_by_git doit valoir true")
    try:
        inside_root = raw_root.resolve().is_relative_to(ROOT.resolve())
    except AttributeError:
        inside_root = str(raw_root.resolve()).lower().startswith(str(ROOT.resolve()).lower())
    if inside_root and rc.get("outside_repository") is True:
        fail("raw_capture.outside_repository=true alors que le repertoire brut est dans le worktree")
    if args.skip_raw:
        skip("sorties brutes: verification ignoree sur demande explicite (--skip-raw)")
    elif not raw_root.is_dir():
        fail(f"repertoire brut absent: {raw_root} (utiliser --skip-raw pour une validation structurelle explicite)")
    else:
        before = len(errors)
        checked = 0
        for entry in raw_manifest.get("files", []):
            p = raw_root / entry["path"]
            if not p.is_file():
                fail("fichier brut manquant: " + entry["path"])
                continue
            if p.stat().st_size != entry["size"] or sha256(p) != entry["sha256"]:
                fail("fichier brut modifié: " + entry["path"])
            checked += 1
            if len(errors) > 20:
                break
        if len(errors) == before and checked == raw_manifest.get("file_count"):
            ok(f"sorties brutes vérifiées (hors suivi Git, répertoire ignoré): {checked}/{raw_manifest.get('file_count')}")
        elif len(errors) == before:
            fail(f"sorties brutes incomplètement vérifiées: {checked}/{raw_manifest.get('file_count')}")

    gaps = report.get("gaps", [])
    accepted = report.get("accepted_gaps", [])
    before = len(errors)
    if not gaps or len(gaps) != len(accepted):
        fail("gaps/accepted_gaps vides ou de tailles différentes")
    gap_ids = [g.get("id") for g in gaps]
    accepted_ids = [g.get("id") for g in accepted]
    if len(set(gap_ids)) != len(gap_ids):
        fail("identifiants de gaps dupliqués")
    if set(accepted_ids) != set(gap_ids):
        fail("identifiants de accepted_gaps différents de ceux des gaps")
    accepted_by_id = {g.get("id"): g for g in accepted}
    gap_match_fields = ("control", "field", "cause", "decision", "required_field", "blocks_automated_surface")
    for g in gaps:
        a = accepted_by_id.get(g.get("id"), {})
        for k in gap_match_fields:
            if g.get(k) != a.get(k):
                fail(f"accepted_gaps divergent du gap {g.get('id')} pour {k}")
    for g in gaps:
        for k in ("id", "control", "field", "cause", "decision", "required_field", "blocks_automated_surface"):
            if k not in g:
                fail(f"champ {k} absent du gap {g.get('id')}")
        if g.get("decision") not in {"corriger", "accepter", "non applicable"}:
            fail(f"décision invalide pour {g.get('id')}: {g.get('decision')}")
    required_fail = any(g.get("required_field") and g.get("blocks_automated_surface") for g in gaps)
    if required_fail and report.get("verified_level") == "automated_surface":
        fail("verified_level=automated_surface revendiqué malgré des champs requis en échec")
    if required_fail and report.get("verified_level") != "not_claimed":
        fail("verified_level doit être not_claimed en présence de champs requis en échec")
    if len(errors) == before:
        ok(f"{len(gaps)} gaps cohérents; verdict {report.get('verified_level')} cohérent avec les champs requis")

    matrix = report.get("controls_matrix", [])
    before = len(errors)
    if len(matrix) < 24:
        fail("matrice de contrôles trop courte")
    matrix_ids = [m.get("id") for m in matrix]
    if len(set(matrix_ids)) != len(matrix_ids):
        fail("identifiants de contrôles dupliqués dans la matrice")
    c_prefixes = [mid.split("_", 1)[0] for mid in matrix_ids if isinstance(mid, str) and mid.startswith("C") and len(mid) >= 3 and mid[1:3].isdigit()]
    expected_c = {f"C{i:02d}" for i in range(1, 25)}
    if set(c_prefixes) != expected_c or len(c_prefixes) != 24:
        fail("matrice de contrôles: les 24 identifiants C01-C24 ne sont pas présents exactement une fois")
    for m in matrix:
        if not m.get("applicable") and not m.get("motif"):
            fail(f"motif not_applicable absent pour {m.get('id')}")
        if m.get("applicable") and m.get("motif") is not None:
            fail(f"motif présent sur contrôle applicable {m.get('id')}")
        if m.get("verdict") == "not_applicable" and m.get("applicable"):
            fail(f"contrôle applicable marqué not_applicable: {m.get('id')}")
    na = [m for m in matrix if not m.get("applicable")]
    if {m.get("id") for m in na} != {"tls", "openssl_s_client"}:
        fail("not_applicable doit contenir exactement tls et openssl_s_client avec motif")
    elif len(errors) == before:
        ok("matrice de contrôles: TLS/openssl not_applicable motivés, aucun abus")

    before = len(errors)
    rounds = report.get("isolation_proof", {}).get("rounds", [])
    if len(rounds) != 3:
        fail(f"preuve d'isolation: 3 manches attendues, {len(rounds)} trouvées")
    for r in rounds:
        if r.get("default_route_present") or r.get("ipv6_default_route_present"):
            fail("route par défaut présente dans une manche")
        if r.get("egress_testnet_connected") or r.get("egress_testnet6_connected"):
            fail("sortie Internet connectée dans une manche")
        if "Network is unreachable" not in str(r.get("egress_testnet_result", "")):
            fail("preuve d'échec de sortie IPv4 absente")
        if "Network is unreachable" not in str(r.get("egress_testnet6_result", "")):
            fail("preuve d'échec de sortie IPv6 absente")
    if len(errors) == before:
        ok("preuve d'isolation présente pour les 3 manches")

    before = len(errors)
    p0f = report.get("p0f_capture", {})
    if p0f.get("raw_mtu") != 65520:
        fail("raw_mtu p0f attendu 65520")
    observed = p0f.get("observed_connections_per_target_per_round", {})
    if not observed:
        fail("observations p0f absentes")
    elif any(v < 30 for v in observed.values()):
        fail("observations p0f inférieures au minimum de 30")
    if len(errors) == before:
        ok("minimum d'observations p0f satisfait")

    sums_path = report_dir / "SHA256SUMS"
    if not sums_path.is_file():
        fail("SHA256SUMS absent")
    else:
        before = len(errors)
        listed = {}
        for line in sums_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            digest, name = line.split(None, 1)
            listed[name.lstrip("*")] = digest
        present = {p.name for p in report_dir.iterdir() if p.is_file() and p.name != "SHA256SUMS"}
        if set(listed) != present:
            fail("SHA256SUMS ne couvre pas exactement les fichiers du rapport: manquants=" + str(sorted(present - set(listed))) + " en_trop=" + str(sorted(set(listed) - present)))
        else:
            for name, digest in listed.items():
                if not name.endswith(".json") and not name.endswith(".md") and not name.endswith(".txt"):
                    fail("extension inattendue dans SHA256SUMS: " + name)
                if sha256(report_dir / name) != digest:
                    fail("hash SHA256SUMS divergent: " + name)
            if len(errors) == before:
                ok("SHA256SUMS complet et conforme")

    print("VALIDATION HORS-LIGNE")
    for c in checks:
        print("  OK  " + c)
    for s in skips:
        print("  IGNORE  " + s)
    if errors:
        print(f"ECHEC: {len(errors)} erreur(s)")
        for e in errors:
            print("  ERREUR  " + e)
        return 1
    if skips:
        print(f"SUCCES PARTIEL: {len(checks)} contrôles réussis, {len(skips)} ignoré(s), 0 erreur")
    else:
        print(f"SUCCES: {len(checks)} contrôles réussis, 0 erreur")
    return 0


if __name__ == "__main__":
    sys.exit(main())
