use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use wt_core::{
    DefaultResource, DelayMs, Fingerprint, HttpMethod, Limits, Response, RulePackage, StaticBody,
};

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

fn response(value: Value) -> Response {
    parse(value)
}

fn context<'a>(
    package: &'a RulePackage,
    has_engagement: bool,
    max_response_bytes: u64,
) -> ResponseContext<'a> {
    let mut captures = BTreeMap::new();
    for selector in &package.capture {
        captures.insert(selector.id.clone(), selector);
    }
    ResponseContext {
        fingerprint: &package.fingerprint,
        limits: &package.safety.limits,
        captures,
        has_engagement,
        max_response_bytes,
    }
}

fn minimal_limits(max_response_bytes: u64) -> Limits {
    parse(json!({
        "max_request_bytes": 4096,
        "max_match_bytes": 4096,
        "max_header_count": 64,
        "max_header_value_bytes": 1024,
        "max_body_bytes": 4096,
        "max_capture_bytes": 2048,
        "max_capture_budget_bytes": 8192,
        "max_event_bytes": 16384,
        "max_response_bytes": max_response_bytes,
        "max_delay_ms": 10000,
        "max_requests_per_session": 32,
        "max_session_duration_ms": 30000
    }))
}

fn minimal_fingerprint() -> Fingerprint {
    let page = json!({"content_type": "text/plain", "body_template": "v1"});
    parse(json!({
        "server_header": "Server v1",
        "default_headers": [],
        "allowed_methods": ["GET"],
        "error_pages": {
            "400": page, "403": page, "404": page,
            "431": page, "500": page, "505": page
        },
        "version_strings": ["v1"]
    }))
}

fn check(fp: &Fingerprint, limits: &Limits) -> Vec<Diagnostic> {
    check_fingerprint(fp, limits)
}

#[test]
fn delay_checks_cover_order_limit_engagement_and_zero() {
    let package = real_package();
    let ctx = context(&package, true, 100);
    let mut out = Vec::new();
    check_delay(None, "p", &ctx, &mut out);
    assert!(out.is_empty());

    let mut out = Vec::new();
    check_delay(Some(&DelayMs { min: 1, max: 0 }), "p", &ctx, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].path, "p.delay_ms");
    assert!(out[0].message.contains("min 1 superieur a delay_ms.max 0"));
    let mut raised = package.clone();
    raised.safety.limits.max_delay_ms = 10;
    let ctx_raised = context(&raised, true, 100);

    let mut out = Vec::new();
    check_delay(
        Some(&DelayMs { min: 3, max: 3 }),
        "p",
        &ctx_raised,
        &mut out,
    );
    assert!(out.is_empty());

    let mut out = Vec::new();
    check_delay(
        Some(&DelayMs {
            min: 0,
            max: package.safety.limits.max_delay_ms,
        }),
        "p",
        &ctx,
        &mut out,
    );
    assert!(out.is_empty());

    let mut out = Vec::new();
    check_delay(
        Some(&DelayMs {
            min: 0,
            max: package.safety.limits.max_delay_ms + 1,
        }),
        "p",
        &ctx,
        &mut out,
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].path, "p.delay_ms.max");
    assert!(out[0].message.contains("delai maximal"));

    let mut generous = package.clone();
    generous.safety.limits.max_delay_ms = 10;
    let no_engagement = context(&generous, false, 100);
    let mut out = Vec::new();
    check_delay(
        Some(&DelayMs { min: 0, max: 0 }),
        "p",
        &no_engagement,
        &mut out,
    );
    assert!(out.is_empty());

    let mut out = Vec::new();
    check_delay(
        Some(&DelayMs { min: 0, max: 1 }),
        "p",
        &no_engagement,
        &mut out,
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].path, "p.delay_ms");
    assert!(out[0].message.contains("bloc engagement"));

    let mut out = Vec::new();
    check_delay(
        Some(&DelayMs { min: 1, max: 1 }),
        "p",
        &ctx_raised,
        &mut out,
    );
    assert!(out.is_empty());
}

#[test]
fn check_response_static_checks_markers_size_decode_and_delay() {
    let package = real_package();
    let mut generous = package.clone();
    generous.safety.limits.max_delay_ms = 10;
    let ctx = context(&generous, false, 10);

    let ok = response(json!({
        "type": "static",
        "status": 200,
        "headers": [{"name": "X", "value": "ok"}],
        "body": {"inline": "1234567890"}
    }));
    let mut out = Vec::new();
    check_response(&ok, "resp", &ctx, 1, &mut out);
    assert!(out.is_empty(), "{out:?}");

    let empty = response(json!({
        "type": "static", "status": 200, "headers": [], "body": {"empty": true}
    }));
    let mut out = Vec::new();
    check_response(&empty, "resp", &ctx, 1, &mut out);
    assert!(out.is_empty());

    let marked = response(json!({
        "type": "static",
        "status": 200,
        "headers": [{"name": "X", "value": "Honeypot"}],
        "body": {"inline": "Decoy"},
        "delay_ms": {"min": 0, "max": 1}
    }));
    let mut out = Vec::new();
    check_response(&marked, "resp", &ctx, 1, &mut out);
    assert_eq!(out.len(), 3, "{out:?}");
    assert!(
        out.iter()
            .any(|d| d.code == "E_HONEYPOT_MARKER" && d.path == "resp.headers")
    );
    assert!(
        out.iter()
            .any(|d| d.code == "E_HONEYPOT_MARKER" && d.path == "resp.body")
    );
    assert!(
        out.iter()
            .any(|d| d.code == "E_SEMANTIC" && d.path == "resp.delay_ms")
    );

    let too_big = response(json!({
        "type": "static",
        "status": 200,
        "headers": [],
        "body": {"inline": "12345678901"}
    }));
    let mut out = Vec::new();
    check_response(&too_big, "resp", &ctx, 1, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].path, "resp.body");
    assert!(out[0].message.contains("corps statique de 11 octets"));

    let invalid = response(json!({
        "type": "static",
        "status": 200,
        "headers": [],
        "body": {"base64": "!!!"}
    }));
    let mut out = Vec::new();
    check_response(&invalid, "resp", &ctx, 1, &mut out);
    assert_eq!(out.len(), 2, "{out:?}");
    assert!(
        out.iter()
            .any(|d| d.message.contains("corps base64 invalide"))
    );
    assert!(out.iter().all(|d| d.path == "resp.body"));

    let base64_marker = response(json!({
        "type": "static",
        "status": 200,
        "headers": [],
        "body": {"base64": wt_core::base64_standard_encode(b"Canary")}
    }));
    let mut out = Vec::new();
    check_response(&base64_marker, "resp", &ctx, 1, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].code, "E_HONEYPOT_MARKER");

    let present = response(json!({"type": "error_page", "status": 404}));
    let mut out = Vec::new();
    check_response(&present, "resp", &ctx, 1, &mut out);
    assert!(out.is_empty());

    let absent = response(json!({"type": "error_page", "status": 418}));
    let mut out = Vec::new();
    check_response(&absent, "resp", &ctx, 1, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].path, "resp.status");
    assert!(out[0].message.contains("page d'erreur 418 absente"));
}

#[test]
fn check_response_template_checks_markers_placeholders_bindings_captures_and_worst_case() {
    let mut package = real_package();
    package.capture[0].max_bytes = 5;
    package.capture[1].max_bytes = 7;
    let exact = response(json!({
        "type": "template",
        "status": 200,
        "headers": [],
        "body_template": "1234567890{{a}}{{b}}",
        "bindings": {
            "a": {"capture": "target_raw", "encode": "text"},
            "b": {"capture": "target_decoded", "encode": "text"}
        }
    }));
    let ctx32 = context(&package, true, 32);
    let mut out = Vec::new();
    check_response(&exact, "resp", &ctx32, 1, &mut out);
    assert!(out.is_empty(), "{out:?}");

    let ctx31 = context(&package, true, 31);
    let mut out = Vec::new();
    check_response(&exact, "resp", &ctx31, 1, &mut out);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].path, "resp");
    assert!(out[0].message.contains("pire cas de gabarit 32 octets"));

    let unicode = response(json!({
        "type": "template",
        "status": 200,
        "headers": [],
        "body_template": "\u{00e9}",
        "bindings": {}
    }));
    let ctx2 = context(&package, true, 2);
    let mut out = Vec::new();
    check_response(&unicode, "resp", &ctx2, 1, &mut out);
    assert!(out.is_empty(), "{out:?}");
    let ctx1 = context(&package, true, 1);
    let mut out = Vec::new();
    check_response(&unicode, "resp", &ctx1, 1, &mut out);
    assert_eq!(out.len(), 1);
    assert!(out[0].message.contains("pire cas de gabarit 2 octets"));

    let bad = response(json!({
        "type": "template",
        "status": 200,
        "headers": [{"name": "X", "value": "Decoy"}],
        "body_template": "{{a}}{{missing}}{{}}",
        "bindings": {
            "a": {"capture": "target_raw", "encode": "text"},
            "unused": {"capture": "target_raw", "encode": "text"},
            "ghost": {"capture": "nope", "encode": "text"}
        }
    }));
    let big = context(&package, true, 100);
    let mut out = Vec::new();
    check_response(&bad, "resp", &big, 1, &mut out);
    assert_eq!(out.len(), 6, "{out:?}");
    assert!(
        out.iter()
            .any(|d| d.code == "E_HONEYPOT_MARKER" && d.path == "resp.headers")
    );
    assert!(out.iter().any(
        |d| d.path == "resp.body_template" && d.message.contains("placeholder de gabarit vide")
    ));
    assert!(
        out.iter().any(
            |d| d.path == "resp.body_template" && d.message.contains("placeholder non declare")
        )
    );
    assert!(
        out.iter()
            .any(|d| d.path == "resp.bindings.unused" && d.message.contains("non utilisee"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "resp.bindings.ghost.capture" && d.message.contains("nope"))
    );

    let marked = response(json!({
        "type": "template",
        "status": 200,
        "headers": [],
        "body_template": "Canary {{x",
        "bindings": {}
    }));
    let mut out = Vec::new();
    check_response(&marked, "resp", &big, 1, &mut out);
    assert_eq!(out.len(), 2, "{out:?}");
    assert!(out.iter().any(|d| d.code == "E_HONEYPOT_MARKER"));
    assert!(out.iter().any(|d| d.message.contains("non ferme")));

    let delay = response(json!({
        "type": "template",
        "status": 200,
        "headers": [],
        "body_template": "x",
        "bindings": {},
        "delay_ms": {"min": 0, "max": 1}
    }));
    let mut generous = package.clone();
    generous.safety.limits.max_delay_ms = 10;
    let no_engagement = context(&generous, false, 100);
    let mut out = Vec::new();
    check_response(&delay, "resp", &no_engagement, 1, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].path, "resp.delay_ms");
}

#[test]
fn check_response_table_checks_keys_markers_nesting_and_depth_limit() {
    let package = real_package();
    let ctx = context(&package, true, 1000);

    let ok = response(json!({
        "type": "table",
        "key_capture": "resolved_path",
        "match": "exact",
        "entries": [
            {"key": "a", "response": {"type": "static", "status": 200, "headers": [], "body": {"inline": "x"}}},
            {"key": "b", "response": {"type": "static", "status": 200, "headers": [], "body": {"inline": "y"}}}
        ],
        "default": {"type": "error_page", "status": 404}
    }));
    let mut out = Vec::new();
    check_response(&ok, "resp", &ctx, 1, &mut out);
    assert!(out.is_empty(), "{out:?}");

    let bad = response(json!({
        "type": "table",
        "key_capture": "missing_capture",
        "match": "exact",
        "entries": [
            {"key": "k", "response": {"type": "error_page", "status": 499}},
            {"key": "k", "response": {"type": "error_page", "status": 498}}
        ],
        "default": {"type": "error_page", "status": 497}
    }));
    let mut out = Vec::new();
    check_response(&bad, "resp", &ctx, 1, &mut out);
    assert!(
        out.iter()
            .any(|d| d.path == "resp.key_capture" && d.message.contains("missing_capture"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "resp.entries" && d.message.contains("cle de table dupliquee: k"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "entry.status" && d.message.contains("499"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "entry.status" && d.message.contains("498"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "default.status" && d.message.contains("497"))
    );

    let marked_key = response(json!({
        "type": "table",
        "key_capture": "resolved_path",
        "match": "exact",
        "entries": [
            {"key": "Honeypot", "response": {"type": "error_page", "status": 404}}
        ],
        "default": {"type": "error_page", "status": 404}
    }));
    let mut out = Vec::new();
    check_response(&marked_key, "resp", &ctx, 1, &mut out);
    assert_eq!(out.len(), 1);
    assert!(out[0].code == "E_HONEYPOT_MARKER" && out[0].path == "resp.entries");

    let nested = response(json!({
        "type": "table",
        "key_capture": "resolved_path",
        "match": "exact",
        "entries": [{
            "key": "a",
            "response": {
                "type": "table",
                "key_capture": "resolved_path",
                "match": "exact",
                "entries": [],
                "default": {"type": "static", "status": 200, "headers": [], "body": {"inline": "x"}}
            }
        }],
        "default": {"type": "static", "status": 200, "headers": [], "body": {"inline": "y"}}
    }));
    let mut out = Vec::new();
    check_response(&nested, "resp", &ctx, MAX_RESPONSE_DEPTH - 2, &mut out);
    assert!(out.is_empty(), "{out:?}");

    let mut out = Vec::new();
    check_response(&nested, "resp", &ctx, MAX_RESPONSE_DEPTH - 1, &mut out);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(
        out.iter()
            .any(|d| d.path == "default" && d.message.contains("profondeur de table"))
    );

    let depth_entry_and_default = response(json!({
        "type": "table",
        "key_capture": "resolved_path",
        "match": "exact",
        "entries": [{
            "key": "a",
            "response": {"type": "static", "status": 200, "headers": [], "body": {"inline": "x"}}
        }],
        "default": {"type": "static", "status": 200, "headers": [], "body": {"inline": "y"}}
    }));
    let mut out = Vec::new();
    check_response(
        &depth_entry_and_default,
        "resp",
        &ctx,
        MAX_RESPONSE_DEPTH,
        &mut out,
    );
    assert_eq!(out.len(), 2, "{out:?}");
    assert!(
        out.iter()
            .any(|d| d.path == "entry" && d.message.contains("profondeur de table"))
    );
    assert!(
        out.iter()
            .any(|d| d.path == "default" && d.message.contains("profondeur de table"))
    );

    let delayed = response(json!({
        "type": "table",
        "key_capture": "resolved_path",
        "match": "exact",
        "entries": [],
        "default": {"type": "error_page", "status": 404},
        "delay_ms": {"min": 0, "max": 1}
    }));
    let mut out = Vec::new();
    check_response(&delayed, "resp", &ctx, MAX_RESPONSE_DEPTH + 1, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].path, "resp");
    assert!(out[0].message.contains("profondeur de table"));

    let mut generous = package.clone();
    generous.safety.limits.max_delay_ms = 10;
    let no_engagement = context(&generous, false, 1000);
    let mut out = Vec::new();
    check_response(&delayed, "resp", &no_engagement, 1, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].path, "resp.delay_ms");
}

#[test]
fn placeholder_names_in_template_covers_env_other_empty_and_unclosed() {
    assert_eq!(
        placeholder_names_in_template("a{{env.hostname}}b{{env.port}}"),
        vec!["env.hostname".to_owned(), "env.port".to_owned()]
    );
    assert_eq!(
        placeholder_names_in_template("{{ env.hostname }}{{x}}"),
        vec!["env.hostname".to_owned(), "!x".to_owned()]
    );
    assert_eq!(
        placeholder_names_in_template("{{}}{{   }}{{env.port!}}"),
        vec!["!env.port!".to_owned()]
    );
    assert!(placeholder_names_in_template("plain").is_empty());
    assert!(placeholder_names_in_template("{{env.hostname").is_empty());
    assert_eq!(
        placeholder_names_in_template("{{x}}{{env.port"),
        vec!["!x".to_owned()]
    );
}

#[test]
fn check_fingerprint_covers_markers_methods_pages_versions_resources_and_limits() {
    let limits = minimal_limits(100);
    let base = minimal_fingerprint();
    assert!(check(&base, &limits).is_empty());

    let mut empty_server = base.clone();
    empty_server.server_header = "   ".to_owned();
    let diagnostics = check(&empty_server, &limits);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "fingerprint.server_header" && d.message.contains("vide"))
    );

    let mut marked_server = base.clone();
    marked_server.server_header = "Honeypot".to_owned();
    let diagnostics = check(&marked_server, &limits);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.code == "E_HONEYPOT_MARKER" && d.path == "fingerprint.server_header")
    );

    let mut marked_header = base.clone();
    marked_header.default_headers = vec![parse(json!({"name": "X", "value": "Canary"}))];
    let diagnostics = check(&marked_header, &limits);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.code == "E_HONEYPOT_MARKER" && d.path == "fingerprint.default_headers[0]")
    );

    let mut clean_header = base.clone();
    clean_header.default_headers = vec![parse(json!({"name": "X", "value": "ok"}))];
    assert!(check(&clean_header, &limits).is_empty());

    let mut duplicate_methods = base.clone();
    duplicate_methods.allowed_methods = vec![HttpMethod::Get, HttpMethod::Get];
    let diagnostics = check(&duplicate_methods, &limits);
    assert_eq!(diagnostics.len(), 1);
    assert!(diagnostics[0].message.contains("methode dupliquee"));
    let mut distinct_methods = base.clone();
    distinct_methods.allowed_methods = vec![HttpMethod::Get, HttpMethod::Head];
    assert!(check(&distinct_methods, &limits).is_empty());

    for status in BASE_ERROR_PAGES {
        let mut missing = base.clone();
        missing.error_pages.remove(&status.to_string());
        let diagnostics = check(&missing, &limits);
        assert!(
            diagnostics
                .iter()
                .any(|d| d.path == "fingerprint.error_pages"
                    && d.message.contains(&status.to_string())),
            "{status}: {diagnostics:?}"
        );
    }

    let mut bad_key = base.clone();
    bad_key.error_pages.insert(
        "abc".to_owned(),
        parse(json!({"content_type": "text/plain", "body_template": "v1"})),
    );
    let diagnostics = check(&bad_key, &limits);
    assert_eq!(diagnostics.len(), 1);
    assert!(diagnostics[0].message.contains("non numerique: abc"));

    for status in ["399", "418", "506"] {
        let mut out_of_matrix = base.clone();
        out_of_matrix.error_pages.insert(
            status.to_owned(),
            parse(json!({"content_type": "text/plain", "body_template": "v1"})),
        );
        let diagnostics = check(&out_of_matrix, &limits);
        assert_eq!(diagnostics.len(), 1, "{status}");
        assert!(diagnostics[0].message.contains("hors matrice"));
    }
    for status in ["405", "501"] {
        let mut allowed_extra = base.clone();
        allowed_extra.error_pages.insert(
            status.to_owned(),
            parse(json!({"content_type": "text/plain", "body_template": "v1"})),
        );
        assert!(check(&allowed_extra, &limits).is_empty());
    }

    let mut empty_content_type = base.clone();
    empty_content_type
        .error_pages
        .get_mut("400")
        .unwrap()
        .content_type = "  ".to_owned();
    let diagnostics = check(&empty_content_type, &limits);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(
        diagnostics[0].path,
        "fingerprint.error_pages.400.content_type"
    );

    let mut empty_body = base.clone();
    empty_body.error_pages.get_mut("400").unwrap().body_template = String::new();
    let diagnostics = check(&empty_body, &limits);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(
        diagnostics[0].path,
        "fingerprint.error_pages.400.body_template"
    );

    let mut marked_page = base.clone();
    marked_page
        .error_pages
        .get_mut("400")
        .unwrap()
        .body_template = "Decoy v1".to_owned();
    let diagnostics = check(&marked_page, &limits);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].code, "E_HONEYPOT_MARKER");

    let mut forbidden_substitution = base.clone();
    forbidden_substitution
        .error_pages
        .get_mut("400")
        .unwrap()
        .body_template = "v1 {{env.hostname}} {{other}}".to_owned();
    let diagnostics = check(&forbidden_substitution, &limits);
    assert_eq!(diagnostics.len(), 1);
    assert!(diagnostics[0].message.contains("substitution interdite"));
    assert!(diagnostics[0].message.contains("!other"));

    let mut allowed_substitution = base.clone();
    allowed_substitution
        .error_pages
        .get_mut("400")
        .unwrap()
        .body_template = "v1 {{env.hostname}} {{env.port}}".to_owned();
    assert!(check(&allowed_substitution, &limits).is_empty());

    let tight_limits = minimal_limits(5);
    let mut exact_page_size = base.clone();
    for page in exact_page_size.error_pages.values_mut() {
        page.body_template = "12345".to_owned();
    }
    assert!(check(&exact_page_size, &tight_limits).is_empty());
    exact_page_size
        .error_pages
        .get_mut("400")
        .unwrap()
        .body_template = "123456".to_owned();
    let diagnostics = check(&exact_page_size, &tight_limits);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].path, "fingerprint.error_pages.400");
    assert!(diagnostics[0].message.contains("6 octets"));

    let mut no_versions = base.clone();
    no_versions.version_strings = Vec::new();
    let diagnostics = check(&no_versions, &limits);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].path, "fingerprint.version_strings");

    let mut invalid_versions = base.clone();
    invalid_versions.version_strings = vec![String::new(), String::new()];
    let diagnostics = check(&invalid_versions, &limits);
    assert_eq!(
        diagnostics
            .iter()
            .filter(|d| d.path.starts_with("fingerprint.version_strings["))
            .count(),
        2,
        "{diagnostics:?}"
    );

    let mut duplicate_versions = base.clone();
    duplicate_versions.version_strings = vec!["v1".to_owned(), "v1".to_owned()];
    let diagnostics = check(&duplicate_versions, &limits);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].path, "fingerprint.version_strings[1]");
    assert!(diagnostics[0].message.contains("dupliquee"));

    let mut marked_version = base.clone();
    marked_version.version_strings = vec!["v1 Canary".to_owned()];
    let diagnostics = check(&marked_version, &limits);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.code == "E_HONEYPOT_MARKER" && d.path == "fingerprint.version_strings[0]")
    );

    let mut absent_version = base.clone();
    absent_version.version_strings = vec!["v1".to_owned(), "missing".to_owned()];
    let diagnostics = check(&absent_version, &limits);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].path, "fingerprint.version_strings[1]");
    assert!(diagnostics[0].message.contains("absente"));

    let mut in_header = base.clone();
    in_header.version_strings = vec!["v1".to_owned(), "hv".to_owned()];
    in_header.default_headers = vec![parse(json!({"name": "X", "value": "hv"}))];
    assert!(check(&in_header, &limits).is_empty());

    let mut in_page = base.clone();
    in_page.version_strings = vec!["v1".to_owned(), "pv".to_owned()];
    in_page.error_pages.get_mut("403").unwrap().body_template = "pv".to_owned();
    assert!(check(&in_page, &limits).is_empty());

    let mut resources = base.clone();
    resources.default_resources = None;
    assert!(check(&resources, &limits).is_empty());
    resources.default_resources = Some(Vec::new());
    assert!(check(&resources, &limits).is_empty());
    resources.default_resources = Some(vec![
        parse(json!({"path": "/a", "content_type": "text/plain", "body": {"inline": "x"}})),
        parse(json!({"path": "/a", "content_type": "text/plain", "body": {"inline": "y"}})),
    ]);
    let diagnostics = check(&resources, &limits);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].path, "fingerprint.default_resources[1].path");
    assert!(diagnostics[0].message.contains("chemin duplique"));

    let mut resource_issue = base.clone();
    resource_issue.default_resources = Some(vec![parse(json!({
        "path": "bad", "content_type": "text/plain", "body": {"inline": "x"}
    }))]);
    let diagnostics = check(&resource_issue, &limits);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "fingerprint.default_resources[0].path")
    );
}

#[test]
fn check_resource_covers_path_content_markers_body_and_limits() {
    let limits = minimal_limits(10);
    let valid: DefaultResource = parse(json!({
        "path": "/robots.txt", "content_type": "text/plain", "body": {"inline": "1234567890"}
    }));
    let mut out = Vec::new();
    check_resource(&valid, "res", &limits, &mut out);
    assert!(out.is_empty());

    for path in ["", "x", "/"] {
        let resource = DefaultResource {
            path: path.to_owned(),
            content_type: "text/plain".to_owned(),
            body: StaticBody::Empty,
        };
        let mut out = Vec::new();
        check_resource(&resource, "res", &limits, &mut out);
        assert_eq!(out.len(), 1, "{path}");
        assert_eq!(out[0].path, "res.path");
        assert!(out[0].message.contains("chemin de ressource invalide"));
    }

    for content_type in ["", "   "] {
        let resource = DefaultResource {
            path: "/a".to_owned(),
            content_type: content_type.to_owned(),
            body: StaticBody::Empty,
        };
        let mut out = Vec::new();
        check_resource(&resource, "res", &limits, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].path, "res.content_type");
        assert!(out[0].message.contains("content-type vide"));
    }

    let path_marker = DefaultResource {
        path: "/Honeypot".to_owned(),
        content_type: "text/plain".to_owned(),
        body: StaticBody::Empty,
    };
    let mut out = Vec::new();
    check_resource(&path_marker, "res", &limits, &mut out);
    assert_eq!(out.len(), 1);
    assert!(out[0].code == "E_HONEYPOT_MARKER" && out[0].path == "res.path");

    let content_marker = DefaultResource {
        path: "/a".to_owned(),
        content_type: "Canary".to_owned(),
        body: StaticBody::Empty,
    };
    let mut out = Vec::new();
    check_resource(&content_marker, "res", &limits, &mut out);
    assert_eq!(out.len(), 1);
    assert!(out[0].code == "E_HONEYPOT_MARKER" && out[0].path == "res.content_type");

    let inline_marker = DefaultResource {
        path: "/a".to_owned(),
        content_type: "text/plain".to_owned(),
        body: StaticBody::Inline("Decoy".to_owned()),
    };
    let mut out = Vec::new();
    check_resource(&inline_marker, "res", &limits, &mut out);
    assert_eq!(out.len(), 1);
    assert!(out[0].code == "E_HONEYPOT_MARKER" && out[0].path == "res.body");

    let base64_marker = DefaultResource {
        path: "/a".to_owned(),
        content_type: "text/plain".to_owned(),
        body: StaticBody::Base64(wt_core::base64_standard_encode(b"Leurre")),
    };
    let mut out = Vec::new();
    check_resource(&base64_marker, "res", &limits, &mut out);
    assert_eq!(out.len(), 1);
    assert!(out[0].code == "E_HONEYPOT_MARKER");

    let invalid_base64 = DefaultResource {
        path: "/a".to_owned(),
        content_type: "text/plain".to_owned(),
        body: StaticBody::Base64("!!!".to_owned()),
    };
    let mut out = Vec::new();
    check_resource(&invalid_base64, "res", &limits, &mut out);
    assert_eq!(out.len(), 2, "{out:?}");
    assert!(
        out.iter()
            .any(|d| d.path == "res.body" && d.message.contains("base64"))
    );

    let too_big_inline = DefaultResource {
        path: "/a".to_owned(),
        content_type: "text/plain".to_owned(),
        body: StaticBody::Inline("12345678901".to_owned()),
    };
    let mut out = Vec::new();
    check_resource(&too_big_inline, "res", &limits, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].path, "res");
    assert!(out[0].message.contains("ressource de 11 octets"));

    let too_big_base64 = DefaultResource {
        path: "/a".to_owned(),
        content_type: "text/plain".to_owned(),
        body: StaticBody::Base64(wt_core::base64_standard_encode(b"12345678901")),
    };
    let mut out = Vec::new();
    check_resource(&too_big_base64, "res", &limits, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].path, "res");
    assert!(out[0].message.contains("ressource de 11 octets"));
}
