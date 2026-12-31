//! Tests du modele de regle : conformite aux fixtures, noms serde, refus des
//! champs inconnus, corps statiques, requetes de test, accesseurs.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::model::{
    AuthorKind, BindingEncode, CaptureEncoding, CaptureFrom, EventCategory, FidelityTarget,
    HttpMethod, Matcher, NumOp, Response, RulePackage, Severity, SourceKind, StaticBody, StringOp,
    SurfaceProtocol, SurfaceTransport, TableMatch, TestKind, TestRequest, View,
};

fn example_1() -> RulePackage {
    let text = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schema/rule/0.1/examples/WT-R-0001.json"
    ));
    serde_json::from_str(text).unwrap()
}

fn example_2() -> RulePackage {
    let text = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schema/rule/0.1/examples/WT-R-9002.json"
    ));
    serde_json::from_str(text).unwrap()
}

fn minimal_value() -> Value {
    json!({
        "rule_schema": "wt.rule/0.1",
        "manifest": {
            "id": "WT-R-9999",
            "version": "0.1.0",
            "title": "Test",
            "product": {
                "vendor": "Vendor",
                "name": "Product",
                "emulated_version": "1.0",
                "versions_vulnerable": ["1.0"],
                "versions_fixed": ["1.1"]
            },
            "severity": "high",
            "provenance": {
                "author_kind": "human",
                "author": "tests",
                "generated_at": "2026-12-31"
            },
            "license": "MIT OR Apache-2.0",
            "sources": [
                {"url": "https://example.invalid/advisory", "retrieved_at": "2026-12-31", "kind": "advisory"}
            ],
            "fidelity": {"target": "not_claimed", "known_gaps": []}
        },
        "surface": {
            "protocol": "http",
            "transport": "cleartext",
            "matchers": {"m": {"method": {"in": ["GET"]}}}
        },
        "behavior": {
            "states": ["start", "done"],
            "initial_state": "start",
            "responses": {
                "R-1": {"type": "static", "status": 200, "headers": [], "body": {"inline": "ok"}}
            },
            "transitions": [
                {"id": "T-001", "from": "start", "when": "m", "emit": ["EV-1"], "respond": "R-1", "next": "done"}
            ],
            "fallback": {"emit": ["EV-1"], "respond": "R-1"}
        },
        "fingerprint": {
            "server_header": "Test/1.0",
            "default_headers": [],
            "allowed_methods": ["GET"],
            "error_pages": {},
            "version_strings": ["1.0"]
        },
        "capture": [
            {"id": "c1", "from": "target", "view": "raw", "encoding": "utf8_lossy", "max_bytes": 64}
        ],
        "telemetry": {
            "events": [
                {"id": "EV-1", "type": "wt.test.hit", "category": "attack", "severity": "high", "attack": [], "fields": ["c1"]}
            ]
        },
        "safety": {
            "ignored_headers": [],
            "limits": {
                "max_request_bytes": 4096,
                "max_match_bytes": 1024,
                "max_header_count": 16,
                "max_header_value_bytes": 256,
                "max_body_bytes": 1024,
                "max_capture_bytes": 64,
                "max_capture_budget_bytes": 256,
                "max_event_bytes": 4096,
                "max_response_bytes": 1024,
                "max_delay_ms": 100,
                "max_requests_per_session": 100,
                "max_session_duration_ms": 60000
            }
        },
        "tests": []
    })
}

fn minimal_rule() -> RulePackage {
    serde_json::from_value(minimal_value()).unwrap()
}

fn parse_value(value: Value) -> Result<RulePackage, serde_json::Error> {
    serde_json::from_value(value)
}

// ---------------------------------------------------------------------------
// Fixtures du schema
// ---------------------------------------------------------------------------

#[test]
fn parses_example_rule_1() {
    let rule = example_1();
    assert_eq!(rule.rule_schema, "wt.rule/0.1");
    assert_eq!(rule.rule_id(), "WT-R-0001");
    assert_eq!(rule.rule_version(), "0.1.0");
    assert_eq!(rule.initial_state(), "start");
    assert_eq!(
        rule.behavior.states,
        vec!["start".to_string(), "done".to_string()]
    );
    assert_eq!(rule.behavior.transitions.len(), 2);
    assert_eq!(rule.capture.len(), 4);
    assert_eq!(rule.tests.len(), 8);
    assert!(rule.engagement.is_none());
    assert_eq!(rule.surface.matchers.len(), 2);
    assert_eq!(rule.fingerprint.error_pages.len(), 6);
    assert_eq!(rule.fingerprint.server_header, "Apache/2.4.49 (Unix)");
    assert_eq!(rule.telemetry.events.len(), 2);
    assert_eq!(rule.manifest.severity, Severity::Critical);
    assert_eq!(rule.safety.limits.max_delay_ms, 0);
    assert!(rule.safety.limits.max_request_bytes > 0);

    // Matcher `traversal_escape` : All de 5 enfants dont un Any et un Not.
    let traversal = rule.surface.matchers.get("traversal_escape").unwrap();
    match traversal {
        Matcher::All(children) => {
            assert_eq!(children.len(), 5);
            assert!(matches!(children[0], Matcher::Method(_)));
            assert!(matches!(children[2], Matcher::Any(_)));
            assert!(matches!(children[4], Matcher::Not(_)));
        }
        other => panic!("matcher inattendu : {other:?}"),
    }

    // Reponse table R-FILE-READ avec entrees et defaut.
    match rule.response("R-FILE-READ").unwrap() {
        Response::Table {
            key_capture,
            match_kind,
            entries,
            default,
            delay_ms,
        } => {
            assert_eq!(key_capture, "resolved_path");
            assert_eq!(*match_kind, TableMatch::Exact);
            assert!(!entries.is_empty());
            assert!(matches!(**default, Response::ErrorPage { status: 404, .. }));
            assert!(delay_ms.is_none());
        }
        other => panic!("reponse inattendue : {other:?}"),
    }
    assert!(matches!(
        rule.response("R-404").unwrap(),
        Response::ErrorPage { status: 404, .. }
    ));

    // Selecteurs de capture.
    let target_raw = rule.capture_selector("target_raw").unwrap();
    assert_eq!(target_raw.from, CaptureFrom::Target);
    assert_eq!(target_raw.view, Some(View::Raw));
    assert_eq!(target_raw.name, None);
    assert_eq!(target_raw.encoding, CaptureEncoding::Utf8Lossy);
    let user_agent = rule.capture_selector("user_agent").unwrap();
    assert_eq!(user_agent.from, CaptureFrom::Header);
    assert_eq!(user_agent.view, None);
    assert_eq!(user_agent.name.as_deref(), Some("user-agent"));
    assert!(rule.capture_selector("missing").is_none());
    assert!(rule.telemetry_event("EV-001").is_some());
    assert!(rule.telemetry_event("EV-404").is_none());
    assert!(rule.response("R-UNKNOWN").is_none());
}

#[test]
fn parses_example_rule_2_with_engagement() {
    let rule = example_2();
    assert_eq!(rule.rule_id(), "WT-R-9002");
    assert_eq!(rule.rule_version(), "0.1.0");
    assert_eq!(rule.tests.len(), 7);
    assert_eq!(rule.capture.len(), 3);
    assert_eq!(rule.telemetry.events.len(), 3);
    assert_eq!(rule.safety.limits.max_delay_ms, 250);
    let engagement = rule.engagement.as_ref().unwrap();
    assert_eq!(engagement.tarpit.per_request_budget_ms, 250);
    assert_eq!(engagement.tarpit.per_session_budget_ms, 2000);
    assert_eq!(rule.fingerprint.server_header, "FictivePing/1.0");
    // Reponse table avec defaut gabarit et liaison.
    let canned = rule.response("R-CANNED").unwrap();
    match canned {
        Response::Table {
            key_capture,
            entries,
            default,
            ..
        } => {
            assert_eq!(key_capture, "query_decoded");
            assert!(!entries.is_empty());
            match &**default {
                Response::Template { bindings, .. } => {
                    assert!(!bindings.is_empty());
                    assert!(
                        bindings
                            .values()
                            .all(|binding| binding.encode == BindingEncode::Text
                                || binding.encode == BindingEncode::Html
                                || binding.encode == BindingEncode::JsonString
                                || binding.encode == BindingEncode::Percent)
                    );
                }
                other => panic!("defaut de table inattendu : {other:?}"),
            }
        }
        other => panic!("R-CANNED inattendu : {other:?}"),
    }
    // Chaque test embarque se relit en requete structuree.
    for test in &rule.tests {
        assert!(
            matches!(test.request, TestRequest::Structured(_)),
            "test {} brut",
            test.id
        );
    }
}

#[test]
fn examples_roundtrip_through_serde() {
    for rule in [example_1(), example_2()] {
        let json_text = serde_json::to_string(&rule).unwrap();
        let reparsed: RulePackage = serde_json::from_str(&json_text).unwrap();
        assert_eq!(reparsed, rule);
        let value = serde_json::to_value(&rule).unwrap();
        let from_value: RulePackage = serde_json::from_value(value).unwrap();
        assert_eq!(from_value, rule);
    }
}

// ---------------------------------------------------------------------------
// deny_unknown_fields
// ---------------------------------------------------------------------------

#[test]
fn minimal_rule_parses_and_serializes() {
    let rule = minimal_rule();
    let value = serde_json::to_value(&rule).unwrap();
    assert_eq!(value, minimal_value());
}

#[test]
fn rejects_unknown_fields_at_every_level() {
    // Racine.
    let mut v = minimal_value();
    v["extra"] = json!(1);
    assert!(parse_value(v).is_err());

    // Manifeste.
    let mut v = minimal_value();
    v["manifest"]["extra"] = json!(1);
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["manifest"]["product"]["extra"] = json!(1);
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["manifest"]["provenance"]["extra"] = json!(1);
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["manifest"]["sources"][0]["extra"] = json!(1);
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["manifest"]["fidelity"]["extra"] = json!(1);
    assert!(parse_value(v).is_err());

    // Surface et matchers.
    let mut v = minimal_value();
    v["surface"]["extra"] = json!(1);
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["surface"]["matchers"]["m"]["method"]["extra"] = json!(1);
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["surface"]["matchers"]["m"] = json!({"unknown": {"in": ["GET"]}});
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["surface"]["matchers"]["m"] = json!({"method": {"in": ["GET"]}, "any": []});
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["surface"]["matchers"]["m"] =
        json!({"target": {"view": "raw", "op": "contains", "value": "x", "extra": 1}});
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["surface"]["matchers"]["m"] =
        json!({"target": {"view": "raw", "op": "matches", "value": "x"}});
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["surface"]["matchers"]["m"] = json!({"target_len": {"op": "lte", "value": -1}});
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["surface"]["matchers"]["m"] = json!({"target_len": {"op": "lte", "value": 1.5}});
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["surface"]["matchers"]["m"] =
        json!({"header": {"name": "x", "op": "equals", "value": "y", "view": "raw"}});
    assert!(parse_value(v).is_err());

    // Comportement, reponses, transitions.
    let mut v = minimal_value();
    v["behavior"]["extra"] = json!(1);
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["behavior"]["transitions"][0]["extra"] = json!(1);
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["behavior"]["fallback"]["extra"] = json!(1);
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["behavior"]["responses"]["R-1"]["extra"] = json!(1);
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["behavior"]["responses"]["R-1"]["delay_ms"] = json!({"min": 1, "max": 2, "extra": 3});
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["behavior"]["responses"]["R-1"]["delay_ms"] = json!({"min": 1});
    assert!(parse_value(v).is_err());

    // Empreinte, capture, telemetrie, engagement, surete, tests.
    let mut v = minimal_value();
    v["fingerprint"]["extra"] = json!(1);
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["fingerprint"]["error_pages"] =
        json!({"404": {"content_type": "text/html", "body_template": "x", "extra": 1}});
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["capture"][0]["extra"] = json!(1);
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["telemetry"]["events"][0]["extra"] = json!(1);
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["safety"]["extra"] = json!(1);
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["safety"]["limits"]["extra"] = json!(1);
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["engagement"] =
        json!({"tarpit": {"per_request_budget_ms": 10, "per_session_budget_ms": 100, "extra": 1}});
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["engagement"] = json!({"tarpit": {"per_request_budget_ms": 10}});
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["tests"] = json!([{"id": "HP-001"}]);
    assert!(parse_value(v).is_err());
}

#[test]
fn rejects_missing_required_fields() {
    for path in [
        "rule_schema",
        "manifest",
        "surface",
        "behavior",
        "fingerprint",
        "capture",
        "telemetry",
        "safety",
        "tests",
    ] {
        let mut v = minimal_value();
        v.as_object_mut().unwrap().remove(path);
        assert!(
            parse_value(v).is_err(),
            "champ racine {path} manquant accepte"
        );
    }
    let mut v = minimal_value();
    v["safety"].as_object_mut().unwrap().remove("limits");
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["behavior"].as_object_mut().unwrap().remove("fallback");
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["capture"][0].as_object_mut().unwrap().remove("encoding");
    assert!(parse_value(v).is_err());
    let mut v = minimal_value();
    v["capture"][0].as_object_mut().unwrap().remove("max_bytes");
    assert!(parse_value(v).is_err());
    // `engagement`, `ignored_headers`, `attack`, `view`, `name` sont optionnels.
    let mut v = minimal_value();
    v["safety"]
        .as_object_mut()
        .unwrap()
        .remove("ignored_headers");
    let rule = parse_value(v).unwrap();
    assert!(rule.safety.ignored_headers.is_empty());
    let mut v = minimal_value();
    v["capture"][0].as_object_mut().unwrap().remove("view");
    let rule = parse_value(v).unwrap();
    assert_eq!(rule.capture[0].view, None);
    assert_eq!(rule.capture[0].name, None);
}

// ---------------------------------------------------------------------------
// Matchers
// ---------------------------------------------------------------------------

#[test]
fn matcher_variants_roundtrip() {
    let matchers = vec![
        json!({"all": [{"method": {"in": ["GET", "HEAD"]}}, {"not": {"target_len": {"op": "lte", "value": 10}}}]}),
        json!({"any": [{"target": {"view": "raw", "op": "prefix", "value": "/a"}}]}),
        json!({"not": {"method": {"in": ["POST"]}}}),
        json!({"method": {"in": ["GET", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH", "HEAD"]}}),
        json!({"target": {"view": "pct_decoded_normalized", "op": "contains", "value": "/../"}}),
        json!({"target_len": {"op": "gte", "value": 1}}),
        json!({"query": {"view": "pct_decoded_once", "op": "equals", "value": "q=1"}}),
        json!({"header": {"name": "user-agent", "op": "icontains", "value": "curl"}}),
        json!({"headers_count": {"op": "equals", "value": 2}}),
        json!({"body": {"view": "raw", "op": "not_contains", "value": "x"}}),
        json!({"body_len": {"op": "lte", "value": 0}}),
    ];
    for value in matchers {
        let matcher: Matcher = serde_json::from_value(value.clone()).unwrap();
        let serialized = serde_json::to_value(&matcher).unwrap();
        assert_eq!(serialized, value);
        let reparsed: Matcher = serde_json::from_value(serialized).unwrap();
        assert_eq!(reparsed, matcher);
    }
    // Variantes negations/composites verifiees structurellement.
    assert!(matches!(
        serde_json::from_value::<Matcher>(json!({"not": {"method": {"in": ["GET"]}}})).unwrap(),
        Matcher::Not(_)
    ));
    assert!(
        matches!(serde_json::from_value::<Matcher>(json!({"all": []})).unwrap(), Matcher::All(v) if v.is_empty())
    );
    assert!(
        matches!(serde_json::from_value::<Matcher>(json!({"any": []})).unwrap(), Matcher::Any(v) if v.is_empty())
    );
    assert!(
        matches!(serde_json::from_value::<Matcher>(json!({"method": {"in": []}})).unwrap(), Matcher::Method(m) if m.methods.is_empty())
    );
    // Chaque variante feuille avec un operande complet.
    for value in [
        json!({"method": {"in": ["GET"]}}),
        json!({"target": {"view": "raw", "op": "equals", "value": "a"}}),
        json!({"target_len": {"op": "lte", "value": 1}}),
        json!({"query": {"view": "raw", "op": "equals", "value": "a"}}),
        json!({"header": {"name": "x", "op": "equals", "value": "a"}}),
        json!({"headers_count": {"op": "lte", "value": 1}}),
        json!({"body": {"view": "raw", "op": "equals", "value": "a"}}),
        json!({"body_len": {"op": "lte", "value": 1}}),
    ] {
        let matcher: Matcher = serde_json::from_value(value).unwrap();
        let _ = format!("{matcher:?}");
    }
}

// ---------------------------------------------------------------------------
// StaticBody
// ---------------------------------------------------------------------------

#[test]
fn static_body_serializes_and_deserializes() {
    assert_eq!(
        serde_json::to_value(StaticBody::Inline("hi".into())).unwrap(),
        json!({"inline": "hi"})
    );
    assert_eq!(
        serde_json::to_value(StaticBody::Base64("YQ==".into())).unwrap(),
        json!({"base64": "YQ=="})
    );
    assert_eq!(
        serde_json::to_value(StaticBody::Empty).unwrap(),
        json!({"empty": true})
    );

    assert_eq!(
        serde_json::from_value::<StaticBody>(json!({"inline": "hi"})).unwrap(),
        StaticBody::Inline("hi".into())
    );
    assert_eq!(
        serde_json::from_value::<StaticBody>(json!({"base64": "YQ=="})).unwrap(),
        StaticBody::Base64("YQ==".into())
    );
    assert_eq!(
        serde_json::from_value::<StaticBody>(json!({"empty": true})).unwrap(),
        StaticBody::Empty
    );
    // La valeur de `empty` est ignoree (presente = vrai).
    assert_eq!(
        serde_json::from_value::<StaticBody>(json!({"empty": false})).unwrap(),
        StaticBody::Empty
    );
    assert_eq!(
        serde_json::from_value::<StaticBody>(json!({"empty": null})).unwrap(),
        StaticBody::Empty
    );

    assert_eq!(StaticBody::Inline("x".into()).as_inline(), Some("x"));
    assert_eq!(StaticBody::Base64("YQ==".into()).as_inline(), None);
    assert_eq!(StaticBody::Empty.as_inline(), None);
}

#[test]
fn static_body_rejects_invalid_forms() {
    for value in [
        json!({}),
        json!({"foo": "bar"}),
        json!({"inline": "a", "base64": "YQ=="}),
        json!({"empty": true, "extra": 1}),
        json!({"inline": 1}),
        json!({"base64": 1}),
        json!("plain"),
        json!(["inline", "x"]),
        json!(null),
        json!(42),
    ] {
        assert!(
            serde_json::from_value::<StaticBody>(value.clone()).is_err(),
            "forme acceptee : {value}"
        );
    }
}

#[test]
fn static_body_reports_expected_shape_on_wrong_type() {
    for value in [
        json!(42),
        json!("plain"),
        json!(["inline", "x"]),
        json!(null),
        json!(true),
    ] {
        let error = serde_json::from_value::<StaticBody>(value.clone())
            .expect_err("un type non objet doit etre refuse");
        assert!(
            error
                .to_string()
                .contains("un objet {inline | base64 | empty}"),
            "message sans l'attente du visiteur pour {value} : {error}"
        );
    }
}

// ---------------------------------------------------------------------------
// Reponses
// ---------------------------------------------------------------------------

#[test]
fn response_variants_parse_serialize_and_delay() {
    let static_value = json!({"type": "static", "status": 200, "headers": [{"name": "X-A", "value": "b"}], "body": {"inline": "ok"}});
    let response: Response = serde_json::from_value(static_value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&response).unwrap(), static_value);
    assert!(response.delay_ms().is_none());

    let static_delay = json!({"type": "static", "status": 201, "headers": [], "body": {"empty": true}, "delay_ms": {"min": 1, "max": 2}});
    let response: Response = serde_json::from_value(static_delay.clone()).unwrap();
    assert_eq!(serde_json::to_value(&response).unwrap(), static_delay);
    let delay = response.delay_ms().unwrap();
    assert_eq!((delay.min, delay.max), (1, 2));

    let template_value = json!({
        "type": "template", "status": 200, "headers": [], "body_template": "q={{q}}",
        "bindings": {"q": {"capture": "c1", "encode": "text"}}
    });
    let response: Response = serde_json::from_value(template_value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&response).unwrap(), template_value);
    assert!(response.delay_ms().is_none());
    let template_delay = json!({
        "type": "template", "status": 200, "headers": [], "body_template": "",
        "bindings": {}, "delay_ms": {"min": 0, "max": 0}
    });
    let response: Response = serde_json::from_value(template_delay).unwrap();
    assert_eq!(response.delay_ms().unwrap().max, 0);

    let table_value = json!({
        "type": "table", "key_capture": "k", "match": "exact",
        "entries": [{"key": "a", "response": {"type": "static", "status": 200, "headers": [], "body": {"inline": "A"}}}],
        "default": {"type": "error_page", "status": 404}
    });
    let response: Response = serde_json::from_value(table_value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&response).unwrap(), table_value);
    assert!(response.delay_ms().is_none());
    let table_delay = json!({
        "type": "table", "key_capture": "k", "match": "exact", "entries": [],
        "default": {"type": "static", "status": 200, "headers": [], "body": {"empty": true}},
        "delay_ms": {"min": 5, "max": 10}
    });
    let response: Response = serde_json::from_value(table_delay).unwrap();
    assert_eq!(response.delay_ms().unwrap().min, 5);

    let error_page_value = json!({"type": "error_page", "status": 404});
    let response: Response = serde_json::from_value(error_page_value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&response).unwrap(), error_page_value);
    assert!(response.delay_ms().is_none());
    let response: Response = serde_json::from_value(
        json!({"type": "error_page", "status": 404, "delay_ms": {"min": 3, "max": 4}}),
    )
    .unwrap();
    assert_eq!(response.delay_ms().unwrap().min, 3);
    assert!(matches!(response, Response::ErrorPage { status: 404, .. }));
}

#[test]
fn response_rejects_invalid_forms() {
    for value in [
        json!({"type": "teapot", "status": 200}),
        json!({"status": 200, "headers": [], "body": {"empty": true}}),
        json!({"type": "static", "status": 200, "headers": [], "body": {"inline": "x"}, "extra": 1}),
        json!({"type": "static", "status": 200, "headers": []}),
        json!({"type": "static", "status": "200", "headers": [], "body": {"empty": true}}),
        json!({"type": "static", "status": 70000, "headers": [], "body": {"empty": true}}),
        json!({"type": "template", "status": 200, "headers": [], "body_template": "x"}),
        json!({"type": "template", "status": 200, "headers": [], "body_template": "x", "bindings": {"q": {"capture": "c", "encode": "base64"}}}),
        json!({"type": "template", "status": 200, "headers": [], "body_template": "x", "bindings": {"q": {"capture": "c", "encode": "text", "extra": 1}}}),
        json!({"type": "table", "key_capture": "k", "entries": [], "default": {"type": "error_page", "status": 404}}),
        json!({"type": "table", "key_capture": "k", "match": "glob", "entries": [], "default": {"type": "error_page", "status": 404}}),
        json!({"type": "table", "key_capture": "k", "match": "exact", "entries": [{"key": "a", "response": {"type": "error_page", "status": 404}, "extra": 1}], "default": {"type": "error_page", "status": 404}}),
        json!({"type": "table", "key_capture": "k", "match": "exact", "entries": [], "default": {"type": "error_page", "status": 404}, "extra": 1}),
        json!({"type": "error_page", "status": 404, "extra": 1}),
        json!({"type": "error_page"}),
    ] {
        assert!(
            serde_json::from_value::<Response>(value.clone()).is_err(),
            "reponse acceptee : {value}"
        );
    }
}

// ---------------------------------------------------------------------------
// Enumerations : noms serde
// ---------------------------------------------------------------------------

#[test]
fn http_method_names_and_as_str() {
    let pairs = [
        (HttpMethod::Get, "GET"),
        (HttpMethod::Head, "HEAD"),
        (HttpMethod::Post, "POST"),
        (HttpMethod::Put, "PUT"),
        (HttpMethod::Delete, "DELETE"),
        (HttpMethod::Connect, "CONNECT"),
        (HttpMethod::Options, "OPTIONS"),
        (HttpMethod::Trace, "TRACE"),
        (HttpMethod::Patch, "PATCH"),
    ];
    for (method, name) in pairs {
        assert_eq!(method.as_str(), name);
        assert_eq!(serde_json::to_value(method).unwrap(), json!(name));
        assert_eq!(
            serde_json::from_value::<HttpMethod>(json!(name)).unwrap(),
            method
        );
    }
    for bad in ["get", "FOO", "", "GET ", "M-SEARCH"] {
        assert!(serde_json::from_value::<HttpMethod>(json!(bad)).is_err());
    }
}

#[test]
fn enum_serde_names() {
    let severities = [
        (Severity::Info, "info"),
        (Severity::Low, "low"),
        (Severity::Medium, "medium"),
        (Severity::High, "high"),
        (Severity::Critical, "critical"),
    ];
    for (value, name) in severities {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(name));
        assert_eq!(
            serde_json::from_value::<Severity>(json!(name)).unwrap(),
            value
        );
    }
    let categories = [
        (EventCategory::Attack, "attack"),
        (EventCategory::Probe, "probe"),
        (EventCategory::Error, "error"),
        (EventCategory::Info, "info"),
    ];
    for (value, name) in categories {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(name));
        assert_eq!(
            serde_json::from_value::<EventCategory>(json!(name)).unwrap(),
            value
        );
    }
    let targets = [
        (FidelityTarget::NotClaimed, "not_claimed"),
        (FidelityTarget::AutomatedSurface, "automated_surface"),
        (FidelityTarget::ManualInteraction, "manual_interaction"),
        (FidelityTarget::CompleteExploit, "complete_exploit"),
    ];
    for (value, name) in targets {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(name));
        assert_eq!(
            serde_json::from_value::<FidelityTarget>(json!(name)).unwrap(),
            value
        );
    }
    let kinds = [(AuthorKind::Human, "human"), (AuthorKind::Agent, "agent")];
    for (value, name) in kinds {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(name));
        assert_eq!(
            serde_json::from_value::<AuthorKind>(json!(name)).unwrap(),
            value
        );
    }
    let sources = [
        (SourceKind::Nvd, "nvd"),
        (SourceKind::Cna, "cna"),
        (SourceKind::Vendor, "vendor"),
        (SourceKind::Advisory, "advisory"),
        (SourceKind::Patch, "patch"),
        (SourceKind::Poc, "poc"),
        (SourceKind::Other, "other"),
    ];
    for (value, name) in sources {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(name));
        assert_eq!(
            serde_json::from_value::<SourceKind>(json!(name)).unwrap(),
            value
        );
    }
    let tests = [
        (TestKind::HappyPath, "happy_path"),
        (TestKind::ErrorPath, "error_path"),
        (TestKind::Boundaries, "boundaries"),
        (TestKind::Fingerprint, "fingerprint"),
    ];
    for (value, name) in tests {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(name));
        assert_eq!(
            serde_json::from_value::<TestKind>(json!(name)).unwrap(),
            value
        );
    }
    let froms = [
        (CaptureFrom::Header, "header"),
        (CaptureFrom::Method, "method"),
        (CaptureFrom::Target, "target"),
        (CaptureFrom::Query, "query"),
        (CaptureFrom::Body, "body"),
    ];
    for (value, name) in froms {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(name));
        assert_eq!(
            serde_json::from_value::<CaptureFrom>(json!(name)).unwrap(),
            value
        );
    }
    let encodings = [
        (BindingEncode::Html, "html"),
        (BindingEncode::Text, "text"),
        (BindingEncode::JsonString, "json_string"),
        (BindingEncode::Percent, "percent"),
    ];
    for (value, name) in encodings {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(name));
        assert_eq!(
            serde_json::from_value::<BindingEncode>(json!(name)).unwrap(),
            value
        );
    }
    let views = [
        (View::Raw, "raw"),
        (View::PctDecodedOnce, "pct_decoded_once"),
        (View::PctDecodedNormalized, "pct_decoded_normalized"),
    ];
    for (value, name) in views {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(name));
        assert_eq!(serde_json::from_value::<View>(json!(name)).unwrap(), value);
    }
    let string_ops = [
        (StringOp::Equals, "equals"),
        (StringOp::Prefix, "prefix"),
        (StringOp::Suffix, "suffix"),
        (StringOp::Contains, "contains"),
        (StringOp::NotContains, "not_contains"),
        (StringOp::Icontains, "icontains"),
    ];
    for (value, name) in string_ops {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(name));
        assert_eq!(
            serde_json::from_value::<StringOp>(json!(name)).unwrap(),
            value
        );
    }
    let num_ops = [
        (NumOp::Lte, "lte"),
        (NumOp::Gte, "gte"),
        (NumOp::Equals, "equals"),
    ];
    for (value, name) in num_ops {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(name));
        assert_eq!(serde_json::from_value::<NumOp>(json!(name)).unwrap(), value);
    }
    assert_eq!(
        serde_json::to_value(TableMatch::Exact).unwrap(),
        json!("exact")
    );
    assert_eq!(
        serde_json::from_value::<TableMatch>(json!("exact")).unwrap(),
        TableMatch::Exact
    );
    assert!(serde_json::from_value::<TableMatch>(json!("glob")).is_err());
    assert_eq!(
        serde_json::to_value(SurfaceProtocol::Http).unwrap(),
        json!("http")
    );
    assert_eq!(
        serde_json::from_value::<SurfaceProtocol>(json!("http")).unwrap(),
        SurfaceProtocol::Http
    );
    assert_eq!(
        serde_json::to_value(SurfaceTransport::Cleartext).unwrap(),
        json!("cleartext")
    );
    assert_eq!(
        serde_json::from_value::<SurfaceTransport>(json!("cleartext")).unwrap(),
        SurfaceTransport::Cleartext
    );
    assert!(serde_json::from_value::<SurfaceProtocol>(json!("https")).is_err());
    assert!(serde_json::from_value::<SurfaceTransport>(json!("tls")).is_err());
}

#[test]
fn capture_encoding_names_and_alias() {
    assert_eq!(
        serde_json::to_value(CaptureEncoding::Utf8Lossy).unwrap(),
        json!("utf8_lossy")
    );
    assert_eq!(
        serde_json::to_value(CaptureEncoding::Base64).unwrap(),
        json!("base64")
    );
    assert_eq!(
        serde_json::from_value::<CaptureEncoding>(json!("utf8_lossy")).unwrap(),
        CaptureEncoding::Utf8Lossy
    );
    assert_eq!(
        serde_json::from_value::<CaptureEncoding>(json!("base64")).unwrap(),
        CaptureEncoding::Base64
    );
    assert_eq!(
        serde_json::from_value::<CaptureEncoding>(json!("base64url")).unwrap(),
        CaptureEncoding::Base64
    );
    assert!(serde_json::from_value::<CaptureEncoding>(json!("hex")).is_err());
    assert_eq!(CaptureEncoding::Utf8Lossy.event_name(), "utf8_lossy");
    assert_eq!(CaptureEncoding::Base64.event_name(), "base64url");
}

// ---------------------------------------------------------------------------
// Tests embarques
// ---------------------------------------------------------------------------

#[test]
fn embedded_test_request_structured_and_raw() {
    let structured: TestRequest = serde_json::from_value(json!({
        "method": "POST",
        "target": "/a?b=1",
        "http_version": "HTTP/1.1",
        "headers": [["Host", "x"], ["Content-Length", "3"]],
        "body_b64": "YWJj"
    }))
    .unwrap();
    match structured {
        TestRequest::Structured(request) => {
            assert_eq!(request.method, "POST");
            assert_eq!(request.target, "/a?b=1");
            assert_eq!(request.http_version, "HTTP/1.1");
            assert_eq!(
                request.headers,
                vec![
                    ("Host".to_string(), "x".to_string()),
                    ("Content-Length".to_string(), "3".to_string())
                ]
            );
            assert_eq!(request.body_b64.as_deref(), Some("YWJj"));
        }
        TestRequest::Raw(_) => panic!("attendu structure"),
    }
    let structured_no_body: TestRequest = serde_json::from_value(json!({
        "method": "GET", "target": "/", "http_version": "HTTP/1.0", "headers": []
    }))
    .unwrap();
    match structured_no_body {
        TestRequest::Structured(request) => assert_eq!(request.body_b64, None),
        TestRequest::Raw(_) => panic!("attendu structure"),
    }
    let raw: TestRequest =
        serde_json::from_value(json!({"raw_b64": "R0VUIC8gSFRUUC8xLjENCg=="})).unwrap();
    assert_eq!(
        raw,
        TestRequest::Raw(crate::model::RawRequest {
            raw_b64: "R0VUIC8gSFRUUC8xLjENCg==".to_string()
        })
    );
    // Melange de cles ou cles inconnues refuses.
    assert!(serde_json::from_value::<TestRequest>(json!({"method": "GET", "target": "/", "http_version": "HTTP/1.1", "headers": [], "raw_b64": "eA=="})).is_err());
    assert!(serde_json::from_value::<TestRequest>(json!({"method": "GET"})).is_err());
    assert!(serde_json::from_value::<TestRequest>(json!({"raw_b64": "eA==", "extra": 1})).is_err());
    assert!(serde_json::from_value::<TestRequest>(json!({})).is_err());
    // Aller-retour.
    let value = serde_json::to_value(&raw).unwrap();
    assert_eq!(value, json!({"raw_b64": "R0VUIC8gSFRUUC8xLjENCg=="}));
}

#[test]
fn embedded_test_full_structure() {
    let mut v = minimal_value();
    v["tests"] = json!([{
        "id": "HP-001",
        "kind": "happy_path",
        "description": "cas nominal",
        "request": {
            "method": "GET", "target": "/a", "http_version": "HTTP/1.1",
            "headers": [["Host", "x"]]
        },
        "expect": {
            "response": {
                "status": 200,
                "headers_contain": [["Server", "Test/1.0"]],
                "headers_exact": [["Server", "Test/1.0"]],
                "body_contains": ["ok"],
                "body_equals": "ok",
                "body_sha256": "0000"
            },
            "events": [
                {"type": "wt.test.hit", "count": 1, "fields": {"c1": "/a"}}
            ]
        },
        "covers": {"matchers": ["m"], "transitions": ["T-001"], "responses": ["R-1"]}
    }]);
    let rule = parse_value(v.clone()).unwrap();
    let test = &rule.tests[0];
    assert_eq!(test.id, "HP-001");
    assert_eq!(test.kind, TestKind::HappyPath);
    assert_eq!(test.description, "cas nominal");
    assert_eq!(test.expect.response.status, 200);
    assert_eq!(
        test.expect.response.headers_contain,
        Some(vec![("Server".to_string(), "Test/1.0".to_string())])
    );
    assert_eq!(
        test.expect.response.headers_exact,
        Some(vec![("Server".to_string(), "Test/1.0".to_string())])
    );
    assert_eq!(
        test.expect.response.body_contains,
        Some(vec!["ok".to_string()])
    );
    assert_eq!(test.expect.response.body_equals.as_deref(), Some("ok"));
    assert_eq!(test.expect.response.body_sha256.as_deref(), Some("0000"));
    assert_eq!(test.expect.events.len(), 1);
    assert_eq!(test.expect.events[0].event_type, "wt.test.hit");
    assert_eq!(test.expect.events[0].count, 1);
    let fields: BTreeMap<String, String> = test.expect.events[0].fields.clone().unwrap();
    assert_eq!(fields.get("c1").map(String::as_str), Some("/a"));
    assert_eq!(test.covers.matchers, vec!["m".to_string()]);
    assert_eq!(test.covers.transitions, vec!["T-001".to_string()]);
    assert_eq!(test.covers.responses, vec!["R-1".to_string()]);
    assert_eq!(test.fixture_sha256, None);
    // Le champ `type` des evenements est bien serialise sous "type".
    let value = serde_json::to_value(&rule).unwrap();
    assert_eq!(
        value["tests"][0]["expect"]["events"][0]["type"],
        json!("wt.test.hit")
    );
    assert!(
        value["tests"][0]["expect"]["events"][0]
            .get("event_type")
            .is_none()
    );
    // `fixture_sha256` absent est omis a la serialisation.
    assert!(value["tests"][0].get("fixture_sha256").is_none());

    // `fixture_sha256` present est conserve tel quel (format valide par schema/gate).
    let digest = "0123456789abcdef".repeat(4);
    let mut with_digest = minimal_value();
    with_digest["tests"] = v["tests"].clone();
    with_digest["tests"][0]["fixture_sha256"] = json!(digest);
    let rule = parse_value(with_digest).unwrap();
    assert_eq!(
        rule.tests[0].fixture_sha256.as_deref(),
        Some(digest.as_str())
    );
    let value = serde_json::to_value(&rule).unwrap();
    assert_eq!(value["tests"][0]["fixture_sha256"], json!(digest));

    // Un champ inconnu sur un test reste refuse.
    let mut unknown = minimal_value();
    unknown["tests"] = v["tests"].clone();
    unknown["tests"][0]["extra"] = json!(true);
    assert!(parse_value(unknown).is_err());
}

// ---------------------------------------------------------------------------
// Divers : manifeste, engagement, limites, empreinte
// ---------------------------------------------------------------------------

#[test]
fn optional_manifest_and_engagement_fields() {
    let mut v = minimal_value();
    v["manifest"]["cves"] = json!(["CVE-2021-41773"]);
    v["manifest"]["cvss"] = json!({"version": "3.1", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "score": 7.5});
    v["manifest"]["requirements"] = json!(["exigence"]);
    v["manifest"]["product"]["component"] = json!("component");
    v["manifest"]["provenance"]["author_kind"] = json!("agent");
    v["manifest"]["provenance"]["skill"] = json!("cve-to-rule");
    v["manifest"]["provenance"]["skill_version"] = json!("0.1.0");
    v["manifest"]["provenance"]["model"] = json!("model-x");
    v["engagement"] = json!({
        "tarpit": {"per_request_budget_ms": 100, "per_session_budget_ms": 1000},
        "canaries": [{"canary_ref": "WT-C-0001"}]
    });
    v["fingerprint"]["default_resources"] = json!([
        {"path": "/index.html", "content_type": "text/html", "body": {"inline": "<html></html>"}}
    ]);
    v["telemetry"]["events"][0]["attack"] =
        json!([{"framework": "mitre_attack", "technique": "T1190"}]);
    let rule = parse_value(v.clone()).unwrap();
    assert_eq!(rule.manifest.cves, Some(vec!["CVE-2021-41773".to_string()]));
    let cvss = rule.manifest.cvss.as_ref().unwrap();
    assert_eq!(cvss.version, "3.1");
    assert_eq!(cvss.score, 7.5);
    assert_eq!(
        rule.manifest.requirements,
        Some(vec!["exigence".to_string()])
    );
    assert_eq!(
        rule.manifest.product.component.as_deref(),
        Some("component")
    );
    assert_eq!(rule.manifest.provenance.author_kind, AuthorKind::Agent);
    assert_eq!(
        rule.manifest.provenance.skill.as_deref(),
        Some("cve-to-rule")
    );
    assert_eq!(
        rule.manifest.provenance.skill_version.as_deref(),
        Some("0.1.0")
    );
    assert_eq!(rule.manifest.provenance.model.as_deref(), Some("model-x"));
    let engagement = rule.engagement.as_ref().unwrap();
    assert_eq!(engagement.tarpit.per_request_budget_ms, 100);
    assert_eq!(
        engagement.canaries.as_ref().unwrap()[0].canary_ref,
        "WT-C-0001"
    );
    let resources = rule.fingerprint.default_resources.as_ref().unwrap();
    assert_eq!(resources[0].path, "/index.html");
    assert_eq!(resources[0].body.as_inline(), Some("<html></html>"));
    assert_eq!(rule.telemetry.events[0].attack[0].technique, "T1190");
    assert_eq!(rule.telemetry.events[0].attack[0].framework, "mitre_attack");
    // Aller-retour sans perte.
    let round: RulePackage = serde_json::from_value(serde_json::to_value(&rule).unwrap()).unwrap();
    assert_eq!(round, rule);
    // Engagement sans canaris.
    let mut v2 = minimal_value();
    v2["engagement"] = json!({"tarpit": {"per_request_budget_ms": 0, "per_session_budget_ms": 0}});
    let rule = parse_value(v2).unwrap();
    assert_eq!(rule.engagement.unwrap().canaries, None);
    let _ = v;
}

#[test]
fn limits_and_safety_roundtrip() {
    let rule = minimal_rule();
    let limits = &rule.safety.limits;
    let value = serde_json::to_value(limits).unwrap();
    assert_eq!(value["max_request_bytes"], json!(4096));
    assert_eq!(value["max_match_bytes"], json!(1024));
    assert_eq!(value["max_header_count"], json!(16));
    assert_eq!(value["max_header_value_bytes"], json!(256));
    assert_eq!(value["max_body_bytes"], json!(1024));
    assert_eq!(value["max_capture_bytes"], json!(64));
    assert_eq!(value["max_capture_budget_bytes"], json!(256));
    assert_eq!(value["max_event_bytes"], json!(4096));
    assert_eq!(value["max_response_bytes"], json!(1024));
    assert_eq!(value["max_delay_ms"], json!(100));
    assert_eq!(value["max_requests_per_session"], json!(100));
    assert_eq!(value["max_session_duration_ms"], json!(60000));
    let reparsed: crate::model::Limits = serde_json::from_value(value).unwrap();
    assert_eq!(&reparsed, limits);
    // Un champ de limite manquant est refuse.
    let mut v = minimal_value();
    v["safety"]["limits"]
        .as_object_mut()
        .unwrap()
        .remove("max_delay_ms");
    assert!(parse_value(v).is_err());
}
