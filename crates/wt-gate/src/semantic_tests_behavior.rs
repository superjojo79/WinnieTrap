use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use wt_core::{Behavior, RulePackage, TestRequest};

use super::*;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .map(PathBuf::from)
        .unwrap()
}

fn real_package() -> RulePackage {
    let root = repo_root();
    let value = parse_strict_file(&root.join("rules/WT-R-0001/rule.json"), "rule.json").unwrap();
    serde_json::from_value(value).unwrap()
}

fn parse<T: DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).unwrap()
}

struct Temp {
    path: PathBuf,
}

impl Temp {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("wt-gate-semantic-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn join(&self, relative: impl AsRef<Path>) -> PathBuf {
        self.path.join(relative)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_file(root: &Path, relative: &str, content: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn behavior(value: Value) -> Behavior {
    parse(value)
}

fn run_behavior(package: &RulePackage, behavior: &Behavior) -> Vec<Diagnostic> {
    let mut captures = BTreeMap::new();
    for selector in &package.capture {
        captures.insert(selector.id.clone(), selector);
    }
    let ctx = ResponseContext {
        fingerprint: &package.fingerprint,
        limits: &package.safety.limits,
        captures,
        has_engagement: package.engagement.is_some(),
        max_response_bytes: package.safety.limits.max_response_bytes,
    };
    check_behavior(
        behavior,
        &package.surface.matchers,
        &package.telemetry,
        &package.fingerprint,
        &ctx,
    )
}

fn valid_behavior() -> Behavior {
    behavior(json!({
        "states": ["start", "done"],
        "initial_state": "start",
        "responses": {
            "R-ok": {
                "type": "static",
                "status": 200,
                "headers": [],
                "body": {"inline": "ok"}
            }
        },
        "transitions": [{
            "id": "T-1",
            "from": "start",
            "when": "traversal_escape",
            "emit": ["EV-001"],
            "respond": "R-ok",
            "next": "done"
        }],
        "fallback": {"emit": ["EV-002"], "respond": "R-ok"}
    }))
}

#[test]
fn check_behavior_accepts_valid_cycles_and_single_state_without_edges() {
    let package = real_package();
    let out = run_behavior(&package, &valid_behavior());
    assert!(out.is_empty(), "{out:?}");

    let cyclic = behavior(json!({
        "states": ["start", "done"],
        "initial_state": "start",
        "responses": {
            "R-ok": {
                "type": "static",
                "status": 200,
                "headers": [],
                "body": {"empty": true}
            }
        },
        "transitions": [
            {"id": "T-1", "from": "start", "when": "traversal_escape", "emit": ["EV-001"], "respond": "R-ok", "next": "done"},
            {"id": "T-2", "from": "done", "when": "traversal_escape", "emit": ["EV-002"], "respond": "R-ok", "next": "start"}
        ],
        "fallback": {"emit": [], "respond": "R-ok"}
    }));
    let out = run_behavior(&package, &cyclic);
    assert!(out.is_empty(), "{out:?}");

    let single = behavior(json!({
        "states": ["start"],
        "initial_state": "start",
        "responses": {
            "R-ok": {"type": "static", "status": 200, "headers": [], "body": {"empty": true}}
        },
        "transitions": [],
        "fallback": {"emit": [], "respond": "R-ok"}
    }));
    let out = run_behavior(&package, &single);
    assert!(out.is_empty(), "{out:?}");
}

#[test]
fn check_behavior_reports_every_structural_error_and_unreachable_states() {
    let package = real_package();
    let mut bad = behavior(json!({
        "states": ["", "start", "start", "cycle", "ghost"],
        "initial_state": "start",
        "responses": {
            "R-ok": {"type": "static", "status": 200, "headers": [], "body": {"inline": "ok"}}
        },
        "transitions": [
            {"id": "T-1", "from": "start", "when": "traversal_escape", "emit": ["EV-001"], "respond": "R-ok", "next": "cycle"},
            {"id": "T-2", "from": "cycle", "when": "traversal_escape", "emit": ["EV-001"], "respond": "R-ok", "next": "start"},
            {"id": "T-1", "from": "unknown", "when": "unknown_matcher", "emit": ["EV-999", "EV-001"], "respond": "R-missing", "next": "nowhere"}
        ],
        "fallback": {"emit": ["EV-999"], "respond": "R-missing"}
    }));
    bad.responses.insert(
        "R-bad".to_owned(),
        parse(json!({
            "type": "static",
            "status": 200,
            "headers": [],
            "body": {"inline": "honeypot"}
        })),
    );
    let out = run_behavior(&package, &bad);
    assert!(
        out.iter()
            .any(|d| d.path == "behavior.states[0]" && d.message.contains("etat vide"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "behavior.states[2]" && d.message.contains("etat duplique: start"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "behavior.states" && d.message.contains("ghost"))
    );
    assert_eq!(
        out.iter()
            .filter(|d| d.path == "behavior.states" && d.message.contains("non atteignable"))
            .count(),
        2,
        "{out:?}"
    );
    assert!(
        out.iter()
            .any(|d| d.path == "behavior.transitions[2].id" && d.message.contains("T-1"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "behavior.transitions[2].from" && d.message.contains("unknown"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "behavior.transitions[2].next" && d.message.contains("nowhere"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "behavior.transitions[2].when"
                && d.message.contains("unknown_matcher"))
    );
    assert!(out.iter().any(|d| d.path == "behavior.transitions[2].respond"
        && d.message.contains("R-missing")));
    assert!(
        out.iter()
            .any(|d| d.path == "behavior.transitions[2].emit" && d.message.contains("EV-999"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "behavior.fallback.respond" && d.message.contains("R-missing"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "behavior.fallback.emit" && d.message.contains("EV-999"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "behavior.responses.R-bad.body" && d.code == "E_HONEYPOT_MARKER")
    );

    let mut unknown_initial = valid_behavior();
    unknown_initial.initial_state = "missing".to_owned();
    let out = run_behavior(&package, &unknown_initial);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].path, "behavior.initial_state");
    assert!(out[0].message.contains("missing"));
}

#[test]
fn check_behavior_requires_405_and_501_pages_only_when_used() {
    let package = real_package();

    let mut no_405 = package.clone();
    no_405.fingerprint.error_pages.remove("405");
    let mut uses_405 = valid_behavior();
    uses_405.responses.insert(
        "R-405".to_owned(),
        parse(json!({"type": "error_page", "status": 405})),
    );
    let mut transition = uses_405.transitions[0].clone();
    transition.respond = "R-405".to_owned();
    uses_405.transitions[0] = transition;
    let out = run_behavior(&no_405, &uses_405);
    assert!(
        out.iter()
            .any(|d| d.path == "fingerprint.error_pages" && d.message.contains("405"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "behavior.responses.R-405.status")
    );
    assert!(!out.iter().any(|d| d.message.contains("501")));

    let mut no_501 = package.clone();
    no_501.fingerprint.error_pages.remove("501");
    let mut uses_501 = valid_behavior();
    uses_501.responses.insert(
        "R-501".to_owned(),
        parse(json!({"type": "error_page", "status": 501})),
    );
    uses_501.fallback.respond = "R-501".to_owned();
    let out = run_behavior(&no_501, &uses_501);
    assert!(
        out.iter()
            .any(|d| d.path == "fingerprint.error_pages" && d.message.contains("501"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "behavior.responses.R-501.status")
    );

    let mut no_403 = package.clone();
    no_403.fingerprint.error_pages.remove("403");
    let mut uses_403 = valid_behavior();
    uses_403.responses.insert(
        "R-403".to_owned(),
        parse(json!({"type": "error_page", "status": 403})),
    );
    uses_403.fallback.respond = "R-403".to_owned();
    let out = run_behavior(&no_403, &uses_403);
    assert!(
        !out.iter()
            .any(|d| d.path == "fingerprint.error_pages" && d.message.contains("403"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "behavior.responses.R-403.status")
    );
}

#[test]
fn check_rule_id_covers_reserved_range_and_provenance_pairing() {
    let package = real_package();
    let clean = check_rule_id(&package);
    assert!(clean.is_empty(), "{clean:?}");

    for id in ["WT-R-9000", "WT-R-9999"] {
        let mut candidate = package.clone();
        candidate.manifest.id = id.to_owned();
        let out = check_rule_id(&candidate);
        assert_eq!(out.len(), 1, "{id}: {out:?}");
        assert_eq!(out[0].code, "E_RESERVED_ID");
        assert_eq!(out[0].path, "manifest.id");
        assert!(out[0].message.contains(id));
    }
    for id in [
        "WT-R-8999",
        "WT-R-10000",
        "WT-R-999999",
        "WT-R-9000x",
        "WT-R-",
        "OTHER",
    ] {
        let mut candidate = package.clone();
        candidate.manifest.id = id.to_owned();
        let out = check_rule_id(&candidate);
        assert!(out.is_empty(), "{id}: {out:?}");
    }

    let mut both_present = package.clone();
    both_present.manifest.provenance.skill = Some("fixture-skill".to_owned());
    both_present.manifest.provenance.skill_version = Some("0.1.0".to_owned());
    assert!(check_rule_id(&both_present).is_empty());

    let mut both_absent = package.clone();
    both_absent.manifest.provenance.skill = None;
    both_absent.manifest.provenance.skill_version = None;
    assert!(check_rule_id(&both_absent).is_empty());

    let mut skill_only = both_present.clone();
    skill_only.manifest.provenance.skill_version = None;
    let out = check_rule_id(&skill_only);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].path, "manifest.provenance");

    let mut version_only = both_present.clone();
    version_only.manifest.provenance.skill = None;
    let out = check_rule_id(&version_only);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].path, "manifest.provenance");
}

#[test]
fn load_event_registry_covers_real_missing_strict_and_shape_errors() {
    let registry = load_event_registry(&repo_root()).unwrap();
    assert!(!registry.events.is_empty());
    let input_error = registry
        .events
        .iter()
        .find(|event| event.event_type == "input.error")
        .unwrap();
    assert_eq!(input_error.kind, "input_error");
    assert_eq!(input_error.category, "error");
    assert_eq!(input_error.severity, "low");
    assert!(!input_error.attack_techniques_allowed);
    let traversal = registry
        .events
        .iter()
        .find(|event| event.event_type == "wt.http.path_traversal")
        .unwrap();
    assert_eq!(traversal.kind, "rule_event");
    assert_eq!(traversal.category, "attack");
    assert_eq!(traversal.severity, "high");
    assert!(traversal.attack_techniques_allowed);

    let missing = Temp::new("registry-missing");
    let error = load_event_registry(&missing.path).unwrap_err();
    assert_eq!(error.path, "schema/event/0.1/registry.json");
    assert_ne!(error.code, "E_REGISTRY");

    let malformed = Temp::new("registry-malformed");
    write_file(&malformed.path, "schema/event/0.1/registry.json", "{");
    let error = load_event_registry(&malformed.path).unwrap_err();
    assert!(error.code.starts_with("E_JSON"), "{error:?}");

    let duplicate = Temp::new("registry-duplicate");
    write_file(
        &duplicate.path,
        "schema/event/0.1/registry.json",
        r#"{"events":[],"events":[]}"#,
    );
    let error = load_event_registry(&duplicate.path).unwrap_err();
    assert!(error.code.starts_with("E_JSON"), "{error:?}");

    let shape = Temp::new("registry-shape");
    write_file(&shape.path, "schema/event/0.1/registry.json", "{}");
    let error = load_event_registry(&shape.path).unwrap_err();
    assert_eq!(error.code, "E_REGISTRY");
    assert_eq!(error.path, "schema/event/0.1/registry.json");

    let empty = Temp::new("registry-empty");
    write_file(
        &empty.path,
        "schema/event/0.1/registry.json",
        r#"{"events":[]}"#,
    );
    let error = load_event_registry(&empty.path).unwrap_err();
    assert_eq!(error.path, "schema/event/0.2/registry.json");
    write_file(
        &empty.path,
        "schema/event/0.2/registry.json",
        r#"{"events":[]}"#,
    );
    assert!(load_event_registry(&empty.path).unwrap().events.is_empty());

    let entry = r#"{"type":"t","kind":"rule_event","category":"probe","severity":"low"}"#;
    let diverging = Temp::new("registry-diverging");
    write_file(
        &diverging.path,
        "schema/event/0.1/registry.json",
        &format!(r#"{{"events":[{entry}]}}"#),
    );
    for other in [
        r#"{"events":[]}"#.to_owned(),
        format!(r#"{{"events":[{}]}}"#, entry.replace("low", "high")),
    ] {
        write_file(&diverging.path, "schema/event/0.2/registry.json", &other);
        let error = load_event_registry(&diverging.path).unwrap_err();
        assert_eq!(error.code, "E_REGISTRY");
        assert!(error.message.ends_with(": t"), "{error:?}");
    }
}

#[test]
fn check_tests_semantics_covers_duplicates_prefixes_fixtures_requests_and_covers() {
    let package = real_package();
    let mut out = Vec::new();
    check_tests_semantics(&package, &mut out);
    assert!(out.is_empty(), "{out:?}");

    let mut duplicate = package.clone();
    let clone = duplicate.tests[0].clone();
    duplicate.tests[1] = clone;
    let mut out = Vec::new();
    check_tests_semantics(&duplicate, &mut out);
    assert!(out.iter().any(|d| d.path == "tests[1].id"));
    assert!(out.iter().any(|d| d.message.contains("duplique")));

    for (kind, prefix) in [
        ("happy_path", "HP-"),
        ("error_path", "EP-"),
        ("boundaries", "BD-"),
        ("fingerprint", "FP-"),
    ] {
        let mut candidate = package.clone();
        candidate.tests[0].kind = parse(json!(kind));
        candidate.tests[0].id = format!("{prefix}999");
        let mut out = Vec::new();
        check_tests_semantics(&candidate, &mut out);
        assert!(out.is_empty(), "{kind}: {out:?}");
        candidate.tests[0].id = "ZZ-999".to_owned();
        let mut out = Vec::new();
        check_tests_semantics(&candidate, &mut out);
        assert!(
            out.iter()
                .any(|d| d.path == "tests[0].id" && d.message.contains("prefixe")),
            "{kind}: {out:?}"
        );
    }

    for invalid in [
        "0".repeat(63),
        "0".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
    ] {
        let mut candidate = package.clone();
        candidate.tests[0].fixture_sha256 = Some(invalid.clone());
        let mut out = Vec::new();
        check_tests_semantics(&candidate, &mut out);
        assert!(
            out.iter().any(|d| d.path == "tests[0].fixture_sha256"
                && d.message.contains("64 caracteres")),
            "{invalid}: {out:?}"
        );
    }
    for valid in [Some("0".repeat(64)), Some("a".repeat(64)), None] {
        let mut candidate = package.clone();
        candidate.tests[0].fixture_sha256 = valid.clone();
        let mut out = Vec::new();
        check_tests_semantics(&candidate, &mut out);
        assert!(out.is_empty(), "{valid:?}: {out:?}");
    }

    let mut invalid_body = package.clone();
    invalid_body.tests[0].request = parse::<TestRequest>(json!({
        "method": "GET",
        "target": "/",
        "http_version": "HTTP/1.1",
        "headers": [["Host", "example.test"]],
        "body_b64": "!!!"
    }));
    let mut out = Vec::new();
    check_tests_semantics(&invalid_body, &mut out);
    assert!(out.iter().any(|d| d.path == "tests[0].request"));

    let mut valid_structured = package.clone();
    valid_structured.tests[0].request = parse::<TestRequest>(json!({
        "method": "GET",
        "target": "/",
        "http_version": "HTTP/1.1",
        "headers": [["Host", "example.test"]]
    }));
    let mut out = Vec::new();
    check_tests_semantics(&valid_structured, &mut out);
    assert!(out.is_empty(), "{out:?}");

    let mut invalid_raw = package.clone();
    invalid_raw.tests[0].request = parse::<TestRequest>(json!({"raw_b64": "!!!"}));
    let mut out = Vec::new();
    check_tests_semantics(&invalid_raw, &mut out);
    assert!(
        out.iter()
            .any(|d| d.path == "tests[0].request.raw_b64" && d.message.contains("base64"))
    );

    let mut valid_raw = package.clone();
    valid_raw.tests[0].request = parse::<TestRequest>(json!({
        "raw_b64": "R0VUIC8gSFRUUC8xLjENCg0K"
    }));
    let mut out = Vec::new();
    check_tests_semantics(&valid_raw, &mut out);
    assert!(out.is_empty(), "{out:?}");

    let mut bad_covers = package.clone();
    bad_covers.tests[0].covers.matchers = vec!["unknown_matcher".to_owned()];
    bad_covers.tests[0].covers.transitions = vec!["T-999".to_owned()];
    bad_covers.tests[0].covers.responses = vec!["R-UNKNOWN".to_owned()];
    let mut out = Vec::new();
    check_tests_semantics(&bad_covers, &mut out);
    assert!(
        out.iter()
            .any(|d| d.path == "tests[0].covers.matchers" && d.message.contains("unknown_matcher"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "tests[0].covers.transitions" && d.message.contains("T-999"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "tests[0].covers.responses" && d.message.contains("R-UNKNOWN"))
    );

    let mut duplicate_event = package.clone();
    let first_event = duplicate_event.tests[0].expect.events[0].clone();
    duplicate_event.tests[0].expect.events.push(first_event);
    let mut out = Vec::new();
    check_tests_semantics(&duplicate_event, &mut out);
    assert!(
        out.iter()
            .any(|d| d.path == "tests[0].expect.events" && d.message.contains("duplique"))
    );

    let mut unknown_event = package.clone();
    unknown_event.tests[0].expect.events[0].event_type = "wt.unknown.event".to_owned();
    let mut out = Vec::new();
    check_tests_semantics(&unknown_event, &mut out);
    assert!(
        out.iter()
            .any(|d| d.path == "tests[0].expect.events" && d.message.contains("hors telemetrie"))
    );
}

#[test]
fn semantic_checks_accept_real_package_and_aggregate_every_control() {
    let package = real_package();
    let root = repo_root();
    let clean = semantic_checks(&package, &root);
    assert!(clean.is_empty(), "{clean:?}");

    let empty_root = Temp::new("semantic-missing-registry");
    let out = semantic_checks(&package, &empty_root.path);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].code, "E_IO");

    let mut bad = package.clone();
    bad.manifest.id = "WT-R-9000".to_owned();
    bad.safety.limits.max_delay_ms = MAX_DELAY_MS_CAP + 1;
    let duplicate_capture = bad.capture[0].clone();
    bad.capture.push(duplicate_capture);
    bad.safety.ignored_headers.push(String::new());
    bad.surface.matchers.insert(
        "bad_marker".to_owned(),
        parse(json!({"target": {"view": "raw", "op": "prefix", "value": "honeypot"}})),
    );
    bad.fingerprint.server_header = String::new();
    bad.engagement = Some(parse(json!({
        "tarpit": {"per_request_budget_ms": 5001, "per_session_budget_ms": 5000},
        "canaries": [
            {"canary_ref": "WT-C-0001"},
            {"canary_ref": "WT-C-0001"}
        ]
    })));
    bad.telemetry.events[0].event_type = "wt.unknown.event".to_owned();
    bad.behavior.initial_state = "ghost".to_owned();
    bad.tests[0].id = "EP-001".to_owned();
    let out = semantic_checks(&bad, &root);
    assert!(
        out.iter()
            .any(|d| d.code == "E_RESERVED_ID" && d.path == "manifest.id")
    );
    assert!(out.iter().any(|d| d.path == "safety.limits.max_delay_ms"));
    assert!(
        out.iter()
            .any(|d| d.path.contains("capture") && d.message.contains("dupliqu"))
    );
    assert!(
        out.iter()
            .any(|d| d.path.starts_with("safety.ignored_headers[")
                && d.message.contains("jeton minuscule"))
    );
    assert!(out.iter().any(
        |d| d.code == "E_HONEYPOT_MARKER" && d.path.starts_with("surface.matchers.bad_marker")
    ));
    assert!(out.iter().any(|d| d.path == "fingerprint.server_header"));
    assert!(
        out.iter()
            .any(|d| d.path == "engagement.tarpit" && d.message.contains("budget par requete"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "engagement.tarpit" && d.message.contains("hors plafond"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "engagement.canaries" && d.message.contains("canari duplique"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "telemetry.events[0].type" && d.message.contains("hors registre"))
    );
    assert!(out.iter().any(|d| d.path == "behavior.initial_state"));
    assert!(
        out.iter()
            .any(|d| d.path == "tests[0].id" && d.message.contains("prefixe"))
    );
}

#[test]
fn semantic_checks_validate_engagement_tarpit_canaries_and_delay_requirement() {
    let package = real_package();
    let root = repo_root();

    let with_engagement = |value: Value| {
        let mut candidate = package.clone();
        candidate.engagement = Some(parse(value));
        semantic_checks(&candidate, &root)
    };

    let clean = with_engagement(json!({
        "tarpit": {"per_request_budget_ms": 5000, "per_session_budget_ms": 60000}
    }));
    assert!(clean.is_empty(), "{clean:?}");

    let request_over_session = with_engagement(json!({
        "tarpit": {"per_request_budget_ms": 1, "per_session_budget_ms": 0}
    }));
    assert_eq!(request_over_session.len(), 1, "{request_over_session:?}");
    assert_eq!(request_over_session[0].path, "engagement.tarpit");
    assert!(
        request_over_session[0]
            .message
            .contains("budget par requete")
    );

    let request_over_cap = with_engagement(json!({
        "tarpit": {"per_request_budget_ms": 5001, "per_session_budget_ms": 60000}
    }));
    assert_eq!(request_over_cap.len(), 1, "{request_over_cap:?}");
    assert_eq!(request_over_cap[0].message, "budget hors plafond");

    let session_over_cap = with_engagement(json!({
        "tarpit": {"per_request_budget_ms": 0, "per_session_budget_ms": 60001}
    }));
    assert_eq!(session_over_cap.len(), 1, "{session_over_cap:?}");
    assert_eq!(session_over_cap[0].message, "budget hors plafond");

    let unique_canaries = with_engagement(json!({
        "tarpit": {"per_request_budget_ms": 0, "per_session_budget_ms": 0},
        "canaries": [{"canary_ref": "WT-C-0001"}, {"canary_ref": "WT-C-0002"}]
    }));
    assert!(unique_canaries.is_empty(), "{unique_canaries:?}");

    let duplicate_canaries = with_engagement(json!({
        "tarpit": {"per_request_budget_ms": 0, "per_session_budget_ms": 0},
        "canaries": [{"canary_ref": "WT-C-0001"}, {"canary_ref": "WT-C-0001"}]
    }));
    assert_eq!(duplicate_canaries.len(), 1, "{duplicate_canaries:?}");
    assert_eq!(duplicate_canaries[0].path, "engagement.canaries");

    let mut delayed = package.clone();
    delayed.safety.limits.max_delay_ms = 1;
    delayed.engagement = None;
    delayed.behavior.responses.insert(
        "R-delay".to_owned(),
        parse(json!({
            "type": "static",
            "status": 200,
            "headers": [],
            "body": {"empty": true},
            "delay_ms": {"min": 0, "max": 1}
        })),
    );
    let out = semantic_checks(&delayed, &root);
    assert!(
        out.iter()
            .any(|d| d.path == "behavior.responses.R-delay.delay_ms"
                && d.message.contains("bloc engagement"))
    );
    delayed.engagement = Some(parse(json!({
        "tarpit": {"per_request_budget_ms": 0, "per_session_budget_ms": 0}
    })));
    let out = semantic_checks(&delayed, &root);
    assert!(
        !out.iter()
            .any(|d| d.path.starts_with("behavior.responses.R-delay.delay_ms"))
    );
}

#[test]
fn check_layout_covers_missing_and_unreadable_rule_directory() {
    let package = real_package();
    let temp = Temp::new("layout-missing");
    let out = check_layout(&temp.join("does-not-exist"), &package);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].code, "E_LAYOUT");
    assert_eq!(out[0].path, ".");
    assert!(out[0].message.contains("illisible"));

    let empty = Temp::new("layout-empty");
    let out = check_layout(&empty.path, &package);
    assert_eq!(out.len(), 2, "{out:?}");
    assert!(
        out.iter()
            .any(|d| d.path == "rule.json" && d.message == "rule.json absent")
    );
    assert!(
        out.iter()
            .any(|d| d.path == "README.md" && d.message == "README.md absent")
    );
}

#[test]
fn check_layout_covers_valid_and_manifest_entry_kinds() {
    let package = real_package();

    let valid = Temp::new("layout-valid");
    write_file(&valid.path, "rule.json", "{}");
    write_file(&valid.path, "README.md", "documentation");
    fs::create_dir(valid.join("fixtures")).unwrap();
    let out = check_layout(&valid.path, &package);
    assert!(out.is_empty(), "{out:?}");

    let real = repo_root().join("rules/WT-R-0001");
    let out = check_layout(&real, &package);
    assert!(out.is_empty(), "{out:?}");

    let rule_is_dir = Temp::new("layout-rule-dir");
    fs::create_dir(rule_is_dir.join("rule.json")).unwrap();
    write_file(&rule_is_dir.path, "README.md", "documentation");
    let out = check_layout(&rule_is_dir.path, &package);
    assert!(
        out.iter()
            .any(|d| d.path == "rule.json" && d.message == "rule.json absent")
    );
    assert!(
        out.iter()
            .any(|d| d.path == "rule.json" && d.message.contains("inattendu"))
    );

    let readme_empty = Temp::new("layout-readme-empty");
    write_file(&readme_empty.path, "rule.json", "{}");
    write_file(&readme_empty.path, "README.md", "");
    let out = check_layout(&readme_empty.path, &package);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].path, "README.md");
    assert!(out[0].message.contains("vide"));

    let readme_is_dir = Temp::new("layout-readme-dir");
    write_file(&readme_is_dir.path, "rule.json", "{}");
    fs::create_dir(readme_is_dir.join("README.md")).unwrap();
    let out = check_layout(&readme_is_dir.path, &package);
    assert!(
        out.iter()
            .any(|d| d.path == "README.md" && d.message == "README.md absent")
    );
    assert!(
        out.iter()
            .any(|d| d.path == "README.md" && d.message.contains("inattendu"))
    );

    let fixtures_is_file = Temp::new("layout-fixtures-file");
    write_file(&fixtures_is_file.path, "rule.json", "{}");
    write_file(&fixtures_is_file.path, "README.md", "documentation");
    write_file(&fixtures_is_file.path, "fixtures", "not a directory");
    let out = check_layout(&fixtures_is_file.path, &package);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].path, "fixtures");
    assert!(out[0].message.contains("inattendu"));

    let extra = Temp::new("layout-extra");
    write_file(&extra.path, "rule.json", "{}");
    write_file(&extra.path, "README.md", "documentation");
    write_file(&extra.path, "notes.txt", "extra");
    fs::create_dir(extra.join("other")).unwrap();
    let out = check_layout(&extra.path, &package);
    assert!(
        out.iter()
            .any(|d| d.path == "notes.txt" && d.message.contains("inattendu"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "other" && d.message.contains("inattendu"))
    );
}

#[test]
fn check_layout_and_fixtures_cover_declared_undeclared_and_forbidden_entries() {
    let package = real_package();
    let root = Temp::new("fixtures-layout");
    write_file(&root.path, "rule.json", "{}");
    write_file(&root.path, "README.md", "documentation");
    write_file(&root.path, "fixtures/HP-001.txt", "fixture");
    fs::create_dir(root.join("fixtures/sub")).unwrap();
    fs::create_dir(root.join("fixtures/sub.txt")).unwrap();
    write_file(&root.path, "fixtures/blob.bin", "binary");
    write_file(&root.path, "fixtures/UNKNOWN.txt", "unknown");
    let out = check_layout(&root.path, &package);
    assert!(
        out.iter()
            .any(|d| d.path == "fixtures/sub" && d.message.contains("sous-repertoire"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "fixtures/sub.txt" && d.message.contains("sous-repertoire"))
    );
    assert!(
        !out.iter()
            .any(|d| d.path == "fixtures/sub.txt" && d.message.contains("seules"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "fixtures/blob.bin" && d.message.contains("seules les fixtures"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "fixtures/UNKNOWN.txt" && d.message.contains("non referencee"))
    );
    assert!(!out.iter().any(|d| d.path == "fixtures/HP-001.txt"));

    let mut undeclared = package.clone();
    for test in &mut undeclared.tests {
        test.fixture_sha256 = None;
    }
    let root_missing_decl = Temp::new("fixtures-undeclared");
    write_file(&root_missing_decl.path, "fixtures/HP-001.txt", "fixture");
    let out = check_fixtures_dir(&root_missing_decl.join("fixtures"), &undeclared).unwrap();
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].path, "fixtures/HP-001.txt");
    assert!(out[0].message.contains("non referencee"));

    let missing = Temp::new("fixtures-missing");
    let error = check_fixtures_dir(&missing.join("fixtures"), &package).unwrap_err();
    assert_eq!(error.code, "E_LAYOUT");
    assert_eq!(error.path, "fixtures");
    assert!(error.message.contains("illisible"));
}
