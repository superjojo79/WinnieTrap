use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use wt_core::{
    CaptureFrom, CaptureSelector, EventCategory, FidelityTarget, Limits, Matcher, Response,
    RulePackage, Safety, Severity, StaticBody, Telemetry,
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

fn leaf(value: &str) -> Value {
    json!({"target": {"view": "raw", "op": "prefix", "value": value}})
}

fn matcher(value: Value) -> Matcher {
    parse(value)
}

#[test]
fn fidelity_rank_and_above_cover_variants() {
    assert_eq!(fidelity_rank(FidelityTarget::NotClaimed), 0);
    assert_eq!(fidelity_rank(FidelityTarget::AutomatedSurface), 1);
    assert_eq!(fidelity_rank(FidelityTarget::ManualInteraction), 2);
    assert_eq!(fidelity_rank(FidelityTarget::CompleteExploit), 3);
    assert!(!fidelity_above_not_claimed(FidelityTarget::NotClaimed));
    assert!(fidelity_above_not_claimed(FidelityTarget::AutomatedSurface));
    assert!(fidelity_above_not_claimed(
        FidelityTarget::ManualInteraction
    ));
    assert!(fidelity_above_not_claimed(FidelityTarget::CompleteExploit));
}

#[test]
fn enum_name_returns_snake_case_strings() {
    assert_eq!(enum_name(&EventCategory::Attack), "attack");
    assert_eq!(enum_name(&EventCategory::Probe), "probe");
    assert_eq!(enum_name(&EventCategory::Error), "error");
    assert_eq!(enum_name(&EventCategory::Info), "info");
    assert_eq!(enum_name(&Severity::High), "high");
}

#[test]
fn limit_caps_cover_exact_boundaries_over_caps_and_relations() {
    let baseline = parse::<Limits>(json!({
        "max_request_bytes": 4096,
        "max_match_bytes": 4096,
        "max_header_count": 64,
        "max_header_value_bytes": 1024,
        "max_body_bytes": 4096,
        "max_capture_bytes": 2048,
        "max_capture_budget_bytes": 8192,
        "max_event_bytes": 16384,
        "max_response_bytes": 16384,
        "max_delay_ms": 10000,
        "max_requests_per_session": 32,
        "max_session_duration_ms": 30000
    }));
    assert!(check_limit_caps(&baseline).is_empty());

    let mut equal_limits = baseline.clone();
    equal_limits.max_capture_bytes = 100;
    equal_limits.max_capture_budget_bytes = 100;
    equal_limits.max_event_bytes = 100;
    assert!(
        check_limit_caps(&equal_limits).is_empty(),
        "{:?}",
        check_limit_caps(&equal_limits)
    );

    let cases = [
        ("max_match_bytes", 4097, "safety.limits.max_match_bytes"),
        ("max_capture_bytes", 2049, "safety.limits.max_capture_bytes"),
        (
            "max_capture_budget_bytes",
            8193,
            "safety.limits.max_capture_budget_bytes",
        ),
        ("max_event_bytes", 16385, "safety.limits.max_event_bytes"),
        ("max_delay_ms", 10001, "safety.limits.max_delay_ms"),
    ];
    for (field, over, path) in cases {
        let mut value = serde_json::to_value(&baseline).unwrap();
        let o = value.as_object_mut().unwrap();
        match field {
            "max_capture_bytes" => {
                o.insert("max_capture_bytes".into(), json!(over));
                o.insert("max_capture_budget_bytes".into(), json!(over));
                o.insert("max_event_bytes".into(), json!(over));
            }
            "max_capture_budget_bytes" => {
                o.insert("max_capture_budget_bytes".into(), json!(over));
                o.insert("max_event_bytes".into(), json!(over));
            }
            "max_event_bytes" => {
                o.insert("max_event_bytes".into(), json!(over));
            }
            "max_match_bytes" => {
                o.insert("max_match_bytes".into(), json!(over));
                o.insert("max_request_bytes".into(), json!(over));
            }
            _ => {
                o.insert(field.into(), json!(over));
            }
        }
        let limits: Limits = serde_json::from_value(value).unwrap();
        let diagnostics = check_limit_caps(&limits);
        assert!(
            diagnostics.iter().any(|d| d.path == path),
            "{field}: {diagnostics:?}"
        );
    }

    let mut limits = baseline.clone();
    limits.max_request_bytes = 4095;
    limits.max_body_bytes = 4095;
    let diagnostics = check_limit_caps(&limits);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].path, "safety.limits.max_request_bytes");

    let mut limits = baseline.clone();
    limits.max_capture_bytes = 2048;
    limits.max_capture_budget_bytes = 2047;
    limits.max_event_bytes = 2046;
    let diagnostics = check_limit_caps(&limits);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "safety.limits.max_capture_budget_bytes")
    );
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "safety.limits.max_event_bytes")
    );

    let mut limits = baseline.clone();
    limits.max_capture_bytes = 100;
    limits.max_capture_budget_bytes = 99;
    limits.max_event_bytes = 200;
    let diagnostics = check_limit_caps(&limits);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(
        diagnostics[0].path,
        "safety.limits.max_capture_budget_bytes"
    );
    assert!(
        diagnostics[0]
            .message
            .contains("budget de captures inferieur")
    );

    let mut limits = baseline.clone();
    limits.max_capture_bytes = 50;
    limits.max_capture_budget_bytes = 101;
    limits.max_event_bytes = 100;
    let diagnostics = check_limit_caps(&limits);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].path, "safety.limits.max_event_bytes");
    assert!(
        diagnostics[0]
            .message
            .contains("budget de captures superieur")
    );

    let mut limits = baseline.clone();
    limits.max_body_bytes = 4097;
    let diagnostics = check_limit_caps(&limits);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].path, "safety.limits.max_body_bytes");

    let mut limits = baseline.clone();
    limits.max_session_duration_ms = 0;
    let diagnostics = check_limit_caps(&limits);
    assert_eq!(diagnostics.len(), 1);
    assert!(diagnostics[0].message.contains("budgets de session nuls"));

    let mut limits = baseline.clone();
    limits.max_requests_per_session = 0;
    let diagnostics = check_limit_caps(&limits);
    assert_eq!(diagnostics.len(), 1);
    assert!(diagnostics[0].message.contains("budgets de session nuls"));
}

#[test]
fn ignored_headers_cover_names_duplicates_captures_and_nested_matchers() {
    let package = real_package();
    let mut safety = package.safety.clone();
    safety.ignored_headers = vec![
        String::new(),
        "Host".to_owned(),
        "x-ok".to_owned(),
        "x-ok".to_owned(),
        "host".to_owned(),
    ];
    let captures = vec![
        CaptureSelector {
            id: "c-none".to_owned(),
            from: CaptureFrom::Header,
            view: None,
            name: None,
            encoding: package.capture[0].encoding,
            max_bytes: 16,
        },
        CaptureSelector {
            id: "c-host".to_owned(),
            from: CaptureFrom::Header,
            view: None,
            name: Some("HOST".to_owned()),
            encoding: package.capture[0].encoding,
            max_bytes: 16,
        },
        CaptureSelector {
            id: "c-method".to_owned(),
            from: CaptureFrom::Method,
            view: None,
            name: Some("host".to_owned()),
            encoding: package.capture[0].encoding,
            max_bytes: 16,
        },
    ];
    let mut matchers = BTreeMap::new();
    matchers.insert(
        "m-all".to_owned(),
        matcher(json!({"all": [
            {"method": {"in": ["GET"]}},
            {"header": {"name": "HOST", "op": "equals", "value": "x"}},
            {"not": {"target": {"view": "raw", "op": "prefix", "value": "/"}}}
        ]})),
    );
    matchers.insert(
        "m-any".to_owned(),
        matcher(json!({"any": [
            {"header": {"name": "host", "op": "contains", "value": "y"}},
            {"body": {"view": "raw", "op": "contains", "value": "z"}}
        ]})),
    );
    let diagnostics = check_ignored_headers(&safety, &captures, &matchers);
    assert_eq!(
        diagnostics
            .iter()
            .filter(|d| d.path.starts_with("safety.ignored_headers"))
            .count(),
        3
    );
    assert!(
        diagnostics
            .iter()
            .any(|d| d.message == "en-tete ignore doit etre un jeton minuscule non vide")
    );
    assert!(
        diagnostics
            .iter()
            .any(|d| d.message == "en-tete ignore duplique: x-ok")
    );
    assert!(
        diagnostics.iter().any(|d| d.path == "capture.c-host"
            && d.message.contains("capture d'en-tete ignore interdit"))
    );
    assert!(!diagnostics.iter().any(|d| d.path == "capture.c-none"));
    assert!(!diagnostics.iter().any(|d| d.path == "capture.c-method"));
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "surface.matchers.m-all")
    );
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "surface.matchers.m-any")
    );
    assert_eq!(
        diagnostics
            .iter()
            .filter(|d| d.path.starts_with("surface.matchers."))
            .count(),
        4
    );

    let empty_safety = Safety {
        limits: package.safety.limits.clone(),
        ignored_headers: Vec::new(),
    };
    let captures = [CaptureSelector {
        id: "c".to_owned(),
        from: CaptureFrom::Header,
        view: None,
        name: None,
        encoding: package.capture[0].encoding,
        max_bytes: 16,
    }];
    assert!(check_ignored_headers(&empty_safety, &captures, &BTreeMap::new()).is_empty());
    let mut only_empty = package.safety.clone();
    only_empty.ignored_headers = vec!["x".to_owned()];
    assert!(check_ignored_headers(&only_empty, &captures, &BTreeMap::new()).is_empty());
}

#[test]
fn collect_header_operands_visits_every_header_under_all_combinators() {
    let value = matcher(json!({"all": [
        {"method": {"in": ["GET"]}},
        {"target": {"view": "raw", "op": "prefix", "value": "/"}},
        {"target_len": {"op": "lte", "value": 10}},
        {"query": {"view": "raw", "op": "contains", "value": "q"}},
        {"headers_count": {"op": "lte", "value": 10}},
        {"body": {"view": "raw", "op": "contains", "value": "b"}},
        {"body_len": {"op": "lte", "value": 10}},
        {"any": [
            {"header": {"name": "a", "op": "equals", "value": "1"}},
            {"not": {"header": {"name": "b", "op": "equals", "value": "2"}}}
        ]}
    ]}));
    let mut names = Vec::new();
    collect_header_operands(&value, &mut |name| names.push(name.to_owned()));
    assert_eq!(names, vec!["a".to_owned(), "b".to_owned()]);

    let leaf_checks = [
        json!({"method": {"in": ["GET"]}}),
        json!({"target": {"view": "raw", "op": "prefix", "value": "/"}}),
        json!({"target_len": {"op": "lte", "value": 1}}),
        json!({"query": {"view": "raw", "op": "contains", "value": "q"}}),
        json!({"headers_count": {"op": "lte", "value": 1}}),
        json!({"body": {"view": "raw", "op": "contains", "value": "b"}}),
        json!({"body_len": {"op": "lte", "value": 1}}),
    ];
    for value in leaf_checks {
        let m = matcher(value);
        let mut names = Vec::new();
        collect_header_operands(&m, &mut |name| names.push(name.to_owned()));
        assert!(names.is_empty());
    }
    let header = matcher(json!({"header": {"name": "c", "op": "equals", "value": "3"}}));
    let mut names = Vec::new();
    collect_header_operands(&header, &mut |name| names.push(name.to_owned()));
    assert_eq!(names, vec!["c".to_owned()]);
}

#[test]
fn matcher_stats_and_checks_cover_limits_and_marker_paths() {
    let leaf_m = matcher(json!({"target": {"view": "raw", "op": "prefix", "value": "/"}}));
    assert_eq!(matcher_stats(&leaf_m), (1, 1));
    let empty_all = matcher(json!({"all": []}));
    assert_eq!(matcher_stats(&empty_all), (1, 1));
    let empty_any = matcher(json!({"any": []}));
    assert_eq!(matcher_stats(&empty_any), (1, 1));
    let composite = matcher(json!({"all": [
        {"any": [{"target": {"view": "raw", "op": "prefix", "value": "/"}}]},
        {"not": {"header": {"name": "x", "op": "equals", "value": "y"}}}
    ]}));
    assert_eq!(matcher_stats(&composite), (5, 3));

    let mut children = Vec::new();
    for i in 0..63 {
        children.push(leaf(&format!("/{i}")));
    }
    let exact_nodes = matcher(json!({"all": children}));
    assert_eq!(matcher_stats(&exact_nodes), (64, 2));
    let mut map = BTreeMap::new();
    map.insert("exact".to_owned(), exact_nodes);
    assert!(check_matchers(&map).is_empty());

    let mut children = Vec::new();
    for i in 0..64 {
        children.push(leaf(&format!("/{i}")));
    }
    let too_many = matcher(json!({"all": children}));
    assert_eq!(matcher_stats(&too_many), (65, 2));
    map.clear();
    map.insert("many".to_owned(), too_many);
    let diagnostics = check_matchers(&map);
    assert_eq!(diagnostics.len(), 1);
    assert!(diagnostics[0].message.contains("65 noeuds"));

    let mut nested = leaf("/z");
    for _ in 0..7 {
        nested = json!({"not": nested});
    }
    let exact_depth = matcher(nested);
    assert_eq!(matcher_stats(&exact_depth), (8, 8));
    map.clear();
    map.insert("depth".to_owned(), exact_depth);
    assert!(check_matchers(&map).is_empty());

    let mut nested = leaf("/z");
    for _ in 0..8 {
        nested = json!({"not": nested});
    }
    let too_deep = matcher(nested);
    assert_eq!(matcher_stats(&too_deep), (9, 9));
    map.clear();
    map.insert("deep".to_owned(), too_deep);
    let diagnostics = check_matchers(&map);
    assert_eq!(diagnostics.len(), 1);
    assert!(diagnostics[0].message.contains("profondeur 9"));

    let mut marker_matchers = BTreeMap::new();
    marker_matchers.insert(
        "m".to_owned(),
        matcher(json!({"all": [
            {"target": {"view": "raw", "op": "prefix", "value": "aWiNnIe"}},
            {"query": {"view": "raw", "op": "contains", "value": "bDecoy"}},
            {"body": {"view": "raw", "op": "contains", "value": "cCanary"}},
            {"header": {"name": "x", "op": "equals", "value": "dLeurre"}}
        ]})),
    );
    let diagnostics = check_matchers(&marker_matchers);
    assert_eq!(diagnostics.len(), 4);
    assert!(
        diagnostics
            .iter()
            .all(|d| d.code == "E_HONEYPOT_MARKER" && d.path == "surface.matchers.m.value")
    );
}

#[test]
fn collect_matcher_strings_visits_string_operands_and_skips_other_leaves() {
    let value = matcher(json!({"all": [
        {"method": {"in": ["GET"]}},
        {"target": {"view": "raw", "op": "prefix", "value": "t"}},
        {"target_len": {"op": "lte", "value": 1}},
        {"query": {"view": "raw", "op": "contains", "value": "q"}},
        {"headers_count": {"op": "lte", "value": 1}},
        {"body": {"view": "raw", "op": "contains", "value": "b"}},
        {"body_len": {"op": "lte", "value": 1}},
        {"any": [
            {"header": {"name": "h", "op": "equals", "value": "hv"}},
            {"not": {"query": {"view": "raw", "op": "equals", "value": "q2"}}}
        ]}
    ]}));
    let mut seen = Vec::new();
    collect_matcher_strings(&value, &mut |text, path| {
        seen.push((text.to_owned(), path.to_owned()));
    });
    assert_eq!(
        seen,
        vec![
            ("t".to_owned(), "value".to_owned()),
            ("q".to_owned(), "value".to_owned()),
            ("b".to_owned(), "value".to_owned()),
            ("hv".to_owned(), "value".to_owned()),
            ("q2".to_owned(), "value".to_owned()),
        ]
    );
}

#[test]
fn markers_and_static_body_scan_cover_all_markers_case_and_base64_errors() {
    for marker in HONEYPOT_MARKERS {
        let mut out = Vec::new();
        scan_markers(
            &format!("prefix-{}-suffix", marker.to_ascii_uppercase()),
            "p",
            &mut out,
        );
        assert!(!out.is_empty(), "{marker}");
        assert!(out.iter().all(|d| d.code == "E_HONEYPOT_MARKER"));
        assert!(
            out.iter()
                .any(|d| d.message.ends_with(&format!(": {marker}")))
        );
    }
    let mut out = Vec::new();
    scan_markers("Apache/2.4.49", "p", &mut out);
    assert!(out.is_empty());

    let mut out = Vec::new();
    scan_body_markers(&StaticBody::Inline("CANARY".to_owned()), "p", &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].code, "E_HONEYPOT_MARKER");

    let mut out = Vec::new();
    scan_body_markers(&StaticBody::Empty, "p", &mut out);
    assert!(out.is_empty());

    let mut out = Vec::new();
    scan_body_markers(
        &StaticBody::Base64(wt_core::base64_standard_encode(b"xx Honeypot yy")),
        "p",
        &mut out,
    );
    assert_eq!(out.len(), 1);
    assert!(out[0].message.contains("honeypot"));

    let mut out = Vec::new();
    scan_body_markers(&StaticBody::Base64("!!!".to_owned()), "p", &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].code, "E_SEMANTIC");
    assert!(out[0].message.contains("corps base64 invalide: !!!"));

    let mut out = Vec::new();
    scan_body_markers(
        &StaticBody::Base64(wt_core::base64_standard_encode(b"plain")),
        "p",
        &mut out,
    );
    assert!(out.is_empty());
}

#[test]
fn placeholders_cover_trim_empty_unclosed_multiple_and_unicode() {
    let mut out = Vec::new();
    let names = placeholders("{{ alpha }}-{{beta}}-{{ }}", "p", &mut out);
    assert_eq!(
        names.into_iter().collect::<Vec<_>>(),
        vec!["alpha".to_owned(), "beta".to_owned()]
    );
    assert_eq!(out.len(), 1);
    assert!(out[0].message.contains("placeholder de gabarit vide"));

    let mut out = Vec::new();
    let names = placeholders("plain", "p", &mut out);
    assert!(names.is_empty());
    assert!(out.is_empty());

    let mut out = Vec::new();
    let names = placeholders("{{x", "p", &mut out);
    assert!(names.is_empty());
    assert_eq!(out.len(), 1);
    assert!(out[0].message.contains("placeholder de gabarit non ferme"));

    let mut out = Vec::new();
    let names = placeholders("{{a}}{{b", "p", &mut out);
    assert_eq!(names.into_iter().collect::<Vec<_>>(), vec!["a".to_owned()]);
    assert_eq!(out.len(), 1);

    let mut out = Vec::new();
    let names = placeholders("x{{é}}y", "p", &mut out);
    assert_eq!(names.into_iter().collect::<Vec<_>>(), vec!["é".to_owned()]);
    assert!(out.is_empty());

    let mut out = Vec::new();
    let names = placeholders("{ {x}}", "p", &mut out);
    assert!(names.is_empty());
    assert!(out.is_empty());
}

#[test]
fn response_keys_and_collect_response_strings_cover_response_variants() {
    let static_inline = parse::<Response>(json!({
        "type": "static",
        "status": 200,
        "headers": [{"name": "X-A", "value": "v1"}],
        "body": {"inline": "body"}
    }));
    let static_base64 = parse::<Response>(json!({
        "type": "static",
        "status": 404,
        "headers": [{"name": "X-B", "value": "v2"}],
        "body": {"base64": "YWJj"}
    }));
    let static_empty = parse::<Response>(json!({
        "type": "static",
        "status": 204,
        "headers": [],
        "body": {"empty": true}
    }));
    let template = parse::<Response>(json!({
        "type": "template",
        "status": 200,
        "headers": [{"name": "X-C", "value": "v3"}],
        "body_template": "hello {{x}}",
        "bindings": {"x": {"capture": "cap", "encode": "text"}}
    }));
    let table = parse::<Response>(json!({
        "type": "table",
        "key_capture": "cap",
        "match": "exact",
        "entries": [{
            "key": "k1",
            "response": {
                "type": "static",
                "status": 200,
                "headers": [{"name": "X-D", "value": "v4"}],
                "body": {"inline": "e"}
            }
        }],
        "default": {
            "type": "template",
            "status": 200,
            "headers": [],
            "body_template": "def",
            "bindings": {}
        }
    }));
    let error_page = parse::<Response>(json!({"type": "error_page", "status": 404}));

    assert_eq!(
        response_keys(&static_inline)
            .into_iter()
            .collect::<Vec<_>>(),
        vec!["X-A:v1".to_owned()]
    );
    assert_eq!(
        response_keys(&static_base64)
            .into_iter()
            .collect::<Vec<_>>(),
        vec!["X-B:v2".to_owned()]
    );
    assert!(response_keys(&static_empty).is_empty());
    assert_eq!(
        response_keys(&template).into_iter().collect::<Vec<_>>(),
        vec!["X-C:v3".to_owned()]
    );
    assert_eq!(
        response_keys(&table).into_iter().collect::<Vec<_>>(),
        vec![
            "default:def".to_owned(),
            "entry:e".to_owned(),
            "entry:k1".to_owned(),
            "entry:v4".to_owned(),
        ]
    );
    assert!(response_keys(&error_page).is_empty());

    let mut seen = Vec::new();
    collect_response_strings(&static_inline, "p", &mut |text, path| {
        seen.push(format!("{path}:{text}"));
    });
    assert_eq!(seen, vec!["p:v1".to_owned(), "p:body".to_owned()]);
    seen.clear();
    collect_response_strings(&static_base64, "p", &mut |text, path| {
        seen.push(format!("{path}:{text}"));
    });
    assert_eq!(seen, vec!["p:v2".to_owned(), "p:YWJj".to_owned()]);
    seen.clear();
    collect_response_strings(&static_empty, "p", &mut |text, path| {
        seen.push(format!("{path}:{text}"));
    });
    assert!(seen.is_empty());
    seen.clear();
    collect_response_strings(&template, "p", &mut |text, path| {
        seen.push(format!("{path}:{text}"));
    });
    assert_eq!(seen, vec!["p:v3".to_owned(), "p:hello {{x}}".to_owned()]);
    seen.clear();
    collect_response_strings(&table, "p", &mut |text, path| {
        seen.push(format!("{path}:{text}"));
    });
    assert_eq!(
        seen,
        vec![
            "p:k1".to_owned(),
            "p:v4".to_owned(),
            "p:e".to_owned(),
            "p:def".to_owned(),
        ]
    );
    seen.clear();
    collect_response_strings(&error_page, "p", &mut |text, path| {
        seen.push(format!("{path}:{text}"));
    });
    assert!(seen.is_empty());
}

#[test]
fn capture_selectors_cover_duplicates_bounds_sources_and_budgets() {
    let limits = parse::<Limits>(json!({
        "max_request_bytes": 100,
        "max_match_bytes": 10,
        "max_header_count": 10,
        "max_header_value_bytes": 10,
        "max_body_bytes": 10,
        "max_capture_bytes": 10,
        "max_capture_budget_bytes": 20,
        "max_event_bytes": 30,
        "max_response_bytes": 10,
        "max_delay_ms": 0,
        "max_requests_per_session": 1,
        "max_session_duration_ms": 1
    }));
    let selector = |id: &str, from: &str, view: Option<&str>, name: Option<&str>, max: u64| {
        let mut value = json!({
            "id": id,
            "from": from,
            "encoding": "utf8_lossy",
            "max_bytes": max
        });
        if let Some(view) = view {
            value["view"] = json!(view);
        }
        if let Some(name) = name {
            value["name"] = json!(name);
        }
        parse::<CaptureSelector>(value)
    };
    let captures = vec![
        selector("dup", "header", None, Some("x"), 10),
        selector("dup", "header", None, Some("x"), 10),
        selector("empty-name", "header", None, None, 0),
        selector("empty-string-name", "header", None, Some(""), 1),
        selector("header-view", "header", Some("raw"), Some("h"), 1),
        selector("method-name", "method", None, Some("n"), 1),
        selector("method-view", "method", Some("raw"), None, 1),
        selector("target-no-view", "target", None, None, 1),
        selector("target-name", "target", Some("raw"), Some("n"), 1),
        selector("query-no-view", "query", None, None, 1),
        selector("body-no-view", "body", None, None, 1),
        selector("over", "method", None, None, 11),
        selector("valid-target", "target", Some("pct_decoded_once"), None, 10),
    ];
    let (diagnostics, by_id, total) = check_capture_selectors(&captures, &limits);
    assert!(by_id.contains_key("valid-target"));
    assert_eq!(total, 49);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "capture[1].id" && d.message.contains("duplique"))
    );
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "capture[2].max_bytes" && d.message.contains("hors bornes"))
    );
    assert!(diagnostics.iter().any(|d| d.path == "capture[2].name"));
    assert!(diagnostics.iter().any(|d| d.path == "capture[3].name"));
    assert!(diagnostics.iter().any(|d| d.path == "capture[4].view"));
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "capture[5]" && d.message.contains("n'admet ni vue ni nom"))
    );
    assert!(diagnostics.iter().any(|d| d.path == "capture[6]"));
    assert!(diagnostics.iter().any(|d| d.path == "capture[7].view"));
    assert!(diagnostics.iter().any(|d| d.path == "capture[8].name"));
    assert!(diagnostics.iter().any(|d| d.path == "capture[9].view"));
    assert!(diagnostics.iter().any(|d| d.path == "capture[10].view"));
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "capture[11].max_bytes")
    );
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "capture" && d.message.contains("somme des max_bytes 49"))
    );
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "capture" && d.message.contains("pire cas de captures 49"))
    );

    let clean = vec![
        selector("h", "header", None, Some("host"), 4),
        selector("m", "method", None, None, 4),
        selector("t", "target", Some("raw"), None, 4),
        selector("q", "query", Some("raw"), None, 4),
        selector("b", "body", Some("raw"), None, 4),
    ];
    let (diagnostics, by_id, total) = check_capture_selectors(&clean, &limits);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert_eq!(by_id.len(), 5);
    assert_eq!(total, 20);

    let mut exact_limits = limits.clone();
    exact_limits.max_capture_budget_bytes = 20;
    exact_limits.max_event_bytes = 20;
    let (diagnostics, _, total) = check_capture_selectors(&clean, &exact_limits);
    assert_eq!(total, 20);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
}

#[test]
fn telemetry_cover_duplicates_registry_fields_and_attack_rules() {
    let selector = parse::<CaptureSelector>(json!({
        "id": "cap",
        "from": "method",
        "encoding": "utf8_lossy",
        "max_bytes": 10
    }));
    let mut captures = BTreeMap::new();
    captures.insert("cap".to_owned(), &selector);

    let telemetry = parse::<Telemetry>(json!({
        "events": [
            {
                "id": "EV-1",
                "type": "wt.http.test",
                "category": "attack",
                "severity": "high",
                "attack": [{"framework": "mitre_attack", "technique": "T1190"}],
                "fields": ["cap", "cap", "missing"]
            },
            {
                "id": "EV-1",
                "type": "wt.http.test",
                "category": "attack",
                "severity": "high",
                "attack": [],
                "fields": []
            }
        ]
    }));
    let registry = parse::<EventRegistry>(json!({
        "events": [
            {
                "type": "wt.http.test",
                "kind": "rule_event",
                "category": "attack",
                "severity": "high",
                "attack_techniques_allowed": true
            }
        ]
    }));
    let diagnostics = check_telemetry(&telemetry, &captures, Some(&registry));
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "telemetry.events[1].id")
    );
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "telemetry.events[1].type" && d.message.contains("type duplique"))
    );
    assert!(diagnostics.iter().any(
        |d| d.path == "telemetry.events[0].fields" && d.message.contains("champ duplique: cap")
    ));
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "telemetry.events[0].fields"
                && d.message.contains("champ sans capture declaree: missing"))
    );
    assert!(!diagnostics.iter().any(|d| d.message.contains("ATT&CK")));
    assert!(!diagnostics.iter().any(|d| d.message.contains("triplet")));

    let no_registry = check_telemetry(&telemetry, &captures, None);
    assert_eq!(no_registry.len(), 4);

    let cases = [
        (
            json!({
                "events": [{
                    "type": "wt.http.missing", "kind": "rule_event",
                    "category": "attack", "severity": "high"
                }]
            }),
            json!({
                "events": [{
                    "id": "EV-1", "type": "wt.http.unknown", "category": "attack",
                    "severity": "high", "attack": [], "fields": []
                }]
            }),
            "hors registre",
        ),
        (
            json!({
                "events": [{
                    "type": "wt.http.test", "kind": "engine_event",
                    "category": "attack", "severity": "high"
                }]
            }),
            json!({
                "events": [{
                    "id": "EV-1", "type": "wt.http.test", "category": "attack",
                    "severity": "high", "attack": [], "fields": []
                }]
            }),
            "hors rule_event",
        ),
        (
            json!({
                "events": [{
                    "type": "wt.http.test", "kind": "rule_event",
                    "category": "probe", "severity": "high"
                }]
            }),
            json!({
                "events": [{
                    "id": "EV-1", "type": "wt.http.test", "category": "attack",
                    "severity": "high", "attack": [], "fields": []
                }]
            }),
            "triplet",
        ),
        (
            json!({
                "events": [{
                    "type": "wt.http.test", "kind": "rule_event",
                    "category": "attack", "severity": "low"
                }]
            }),
            json!({
                "events": [{
                    "id": "EV-1", "type": "wt.http.test", "category": "attack",
                    "severity": "high", "attack": [], "fields": []
                }]
            }),
            "triplet",
        ),
        (
            json!({
                "events": [{
                    "type": "wt.http.test", "kind": "rule_event",
                    "category": "attack", "severity": "high",
                    "attack_techniques_allowed": false
                }]
            }),
            json!({
                "events": [{
                    "id": "EV-1", "type": "wt.http.test", "category": "attack",
                    "severity": "high",
                    "attack": [{"framework": "mitre_attack", "technique": "T1190"}],
                    "fields": []
                }]
            }),
            "ATT&CK",
        ),
    ];
    for (registry_value, telemetry_value, needle) in cases {
        let registry = parse::<EventRegistry>(registry_value);
        let telemetry = parse::<Telemetry>(telemetry_value);
        let diagnostics = check_telemetry(&telemetry, &captures, Some(&registry));
        assert_eq!(diagnostics.len(), 1, "{needle}: {diagnostics:?}");
        assert!(diagnostics[0].message.contains(needle));
        if needle == "triplet" {
            assert!(diagnostics[0].required.is_some());
            assert!(diagnostics[0].announced.is_some());
        }
    }

    let allowed_empty_attack = parse::<Telemetry>(json!({
        "events": [{
            "id": "EV-1", "type": "wt.http.test", "category": "attack",
            "severity": "high", "attack": [], "fields": []
        }]
    }));
    let disallowed = parse::<EventRegistry>(json!({
        "events": [{
            "type": "wt.http.test", "kind": "rule_event",
            "category": "attack", "severity": "high"
        }]
    }));
    assert!(check_telemetry(&allowed_empty_attack, &captures, Some(&disallowed)).is_empty());
}
