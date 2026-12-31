//! Tests de l'interpreteur pur : validation d'entree, matchers, captures,
//! reponses, delais, erreurs fail-closed et trace de couverture.

use std::collections::BTreeMap;

use rand_chacha::ChaCha12Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};

use crate::capture::project_bytes;
use crate::events::{EngineErrorCode, EventKind, InputErrorCode};
use crate::fingerprint::RenderEnv;
use crate::hash::{base64url_encode, sha256_hex};
use crate::interpreter::{
    BUILTIN_ERROR_BODY, BUILTIN_ERROR_CONTENT_TYPE, EffectiveLimits, EvalContext, Evaluation,
    EvaluationOutcome, Request, RequestBuildError, RequestHeader, STATUS_BAD_REQUEST,
    STATUS_HTTP_VERSION_NOT_SUPPORTED, STATUS_INTERNAL_SERVER_ERROR, STATUS_NOT_IMPLEMENTED,
    STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE, encode_binding, evaluate, evaluate_initial,
    request_from_structured, split_target,
};
use crate::model::{
    AttackTechnique, BindingEncode, CaptureEncoding, CaptureFrom, CaptureSelector, DelayMs,
    Engagement, ErrorPage, EventCategory, Fallback, Fingerprint, Header, HeaderOperand, HttpMethod,
    Matcher, MethodOperand, NumOp, NumericOperand, Response, RulePackage, Severity, StaticBody,
    StringOp, StringOperand, StructuredRequest, TableEntry, TableMatch, Tarpit, Telemetry,
    TelemetryEvent, TemplateBinding, Transition, View,
};
use crate::tests::support::minimal_rule;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn test_env() -> RenderEnv {
    RenderEnv::new("decoy.internal", 8080)
}

fn seed() -> [u8; 32] {
    [7u8; 32]
}

fn hdr(name: &str, value: &str) -> Header {
    Header {
        name: name.to_string(),
        value: value.to_string(),
    }
}

fn sp(view: View, op: StringOp, value: &str) -> StringOperand {
    StringOperand {
        view,
        op,
        value: value.to_string(),
    }
}

fn num(op: NumOp, value: u64) -> NumericOperand {
    NumericOperand { op, value }
}

fn header_op(name: &str, op: StringOp, value: &str) -> HeaderOperand {
    HeaderOperand {
        name: name.to_string(),
        op,
        value: value.to_string(),
    }
}

fn static_response(
    status: u16,
    headers: Vec<Header>,
    body: &str,
    delay_ms: Option<DelayMs>,
) -> Response {
    Response::Static {
        status,
        headers,
        body: StaticBody::Inline(body.to_string()),
        delay_ms,
    }
}

fn pages() -> BTreeMap<String, ErrorPage> {
    let mut map = BTreeMap::new();
    map.insert(
        "400".to_string(),
        ErrorPage {
            content_type: "text/html".to_string(),
            body_template: "<h1>400 Bad Request: {{env.hostname}}:{{env.port}}</h1>".to_string(),
        },
    );
    map.insert(
        "431".to_string(),
        ErrorPage {
            content_type: "text/html".to_string(),
            body_template: "<h1>431 Too Large</h1>".to_string(),
        },
    );
    map.insert(
        "404".to_string(),
        ErrorPage {
            content_type: "text/html".to_string(),
            body_template: "<h1>404 Not Found</h1>".to_string(),
        },
    );
    map.insert(
        "500".to_string(),
        ErrorPage {
            content_type: "text/html".to_string(),
            body_template: "<h1>500 Internal Error</h1>".to_string(),
        },
    );
    map.insert(
        "501".to_string(),
        ErrorPage {
            content_type: "text/html".to_string(),
            body_template: "<h1>501 Not Implemented</h1>".to_string(),
        },
    );
    map.insert(
        "505".to_string(),
        ErrorPage {
            content_type: "text/html".to_string(),
            body_template: "<h1>505 HTTP Version Not Supported</h1>".to_string(),
        },
    );
    map
}

fn telemetry(
    id: &str,
    event_type: &str,
    category: EventCategory,
    severity: Severity,
) -> TelemetryEvent {
    TelemetryEvent {
        id: id.to_string(),
        event_type: event_type.to_string(),
        category,
        severity,
        attack: vec![AttackTechnique {
            framework: "mitre_attack".to_string(),
            technique: "T1190".to_string(),
        }],
        fields: vec!["c1".to_string()],
    }
}

fn base_rule() -> RulePackage {
    let mut rule = minimal_rule("WT-R-9999", "0.1.0");
    rule.behavior.states = vec!["start".to_string(), "done".to_string()];
    rule.behavior.initial_state = "start".to_string();
    rule.behavior.responses.insert(
        "R-OK".to_string(),
        static_response(200, vec![hdr("Content-Type", "text/plain")], "hello", None),
    );
    rule.behavior.responses.insert(
        "R-404".to_string(),
        static_response(
            404,
            vec![hdr("Content-Type", "text/plain")],
            "not found",
            None,
        ),
    );
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-404".to_string(),
    };
    rule.fingerprint = Fingerprint {
        server_header: "Test/1.0".to_string(),
        default_headers: vec![hdr("Server", "Test/1.0")],
        allowed_methods: vec![HttpMethod::Get],
        error_pages: pages(),
        version_strings: vec!["1.0".to_string()],
        default_resources: None,
    };
    rule.telemetry = Telemetry {
        events: vec![
            telemetry(
                "EV-HIT",
                "wt.test.hit",
                EventCategory::Attack,
                Severity::High,
            ),
            telemetry(
                "EV-UNMATCHED",
                "wt.test.unmatched",
                EventCategory::Probe,
                Severity::Low,
            ),
        ],
    };
    rule
}

fn run_with(rule: &RulePackage, state: &str, request: &Request) -> Evaluation {
    let env = test_env();
    let ctx = EvalContext::new(&env, seed());
    evaluate(rule, state, request, &ctx)
}

fn run(rule: &RulePackage, request: &Request) -> Evaluation {
    run_with(rule, rule.initial_state(), request)
}

fn run_seed(rule: &RulePackage, request: &Request, delay_seed: [u8; 32]) -> Evaluation {
    let env = test_env();
    let ctx = EvalContext::new(&env, delay_seed);
    evaluate_initial(rule, request, &ctx)
}

fn get(target: &str) -> Request {
    Request::structured(
        "GET",
        target,
        "HTTP/1.1",
        &[("Host", "decoy.internal")],
        b"",
    )
}

fn req_headers(headers: &[(&str, &str)]) -> Request {
    Request::structured("GET", "/", "HTTP/1.1", headers, b"")
}

fn transition(
    id: &str,
    from: &str,
    when: &str,
    respond: &str,
    next: &str,
    emit: &[&str],
) -> Transition {
    Transition {
        id: id.to_string(),
        from: from.to_string(),
        when: when.to_string(),
        emit: emit.iter().map(|value| (*value).to_string()).collect(),
        respond: respond.to_string(),
        next: next.to_string(),
    }
}

fn matcher_rule(matcher: Matcher) -> RulePackage {
    let mut rule = base_rule();
    rule.surface.matchers.insert("m".to_string(), matcher);
    rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-OK", "done", &[])];
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-404".to_string(),
    };
    rule
}

fn matches(matcher: Matcher, request: &Request) -> bool {
    let rule = matcher_rule(matcher);
    let evaluation = run(&rule, request);
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    evaluation.response.status == 200
}

fn selector(
    id: &str,
    from: CaptureFrom,
    view: Option<View>,
    name: Option<&str>,
    encoding: CaptureEncoding,
    max_bytes: u64,
) -> CaptureSelector {
    CaptureSelector {
        id: id.to_string(),
        from,
        view,
        name: name.map(str::to_string),
        encoding,
        max_bytes,
    }
}

fn target_capture(
    id: &str,
    view: View,
    encoding: CaptureEncoding,
    max_bytes: u64,
) -> CaptureSelector {
    selector(
        id,
        CaptureFrom::Target,
        Some(view),
        None,
        encoding,
        max_bytes,
    )
}

fn expected_draw(delay_seed: [u8; 32], low: u64, high: u64) -> u64 {
    let span = high - low + 1;
    let mut rng = ChaCha12Rng::from_seed(delay_seed);
    low + (rng.next_u64() % span)
}

fn is_engine_error(evaluation: &Evaluation, code: EngineErrorCode, state: &str) {
    assert_eq!(evaluation.outcome, EvaluationOutcome::EngineError { code });
    assert_eq!(evaluation.kind(), EventKind::EngineError);
    assert_eq!(evaluation.engine_error(), Some(code));
    assert_eq!(evaluation.input_error(), None);
    assert!(evaluation.rule_events().is_empty());
    assert_eq!(evaluation.raw_capture, None);
    assert!(evaluation.captures.is_empty());
    assert_eq!(evaluation.state_after, state);
    assert_eq!(evaluation.response.status, STATUS_INTERNAL_SERVER_ERROR);
    assert_eq!(evaluation.response.delay_ms, 0);
}

fn is_input_error(evaluation: &Evaluation, code: InputErrorCode, status: u16, state: &str) {
    assert_eq!(evaluation.outcome, EvaluationOutcome::InputError { code });
    assert_eq!(evaluation.kind(), EventKind::InputError);
    assert_eq!(evaluation.input_error(), Some(code));
    assert_eq!(evaluation.engine_error(), None);
    assert!(evaluation.rule_events().is_empty());
    assert!(evaluation.captures.is_empty());
    assert_eq!(evaluation.state_after, state);
    assert_eq!(evaluation.response.status, status);
    assert_eq!(evaluation.response.delay_ms, 0);
    assert!(evaluation.field_value("c1").is_none());
}

// ---------------------------------------------------------------------------
// Requete normalisee
// ---------------------------------------------------------------------------

#[test]
fn structured_request_reconstructs_canonical_raw_bytes() {
    let request = Request::structured(
        "POST",
        "/a?b=1",
        "HTTP/1.1",
        &[("Host", "x"), ("Content-Length", "3")],
        b"abc",
    );
    assert_eq!(request.method, b"POST");
    assert_eq!(request.target, b"/a?b=1");
    assert_eq!(request.version, b"HTTP/1.1");
    assert_eq!(request.body, b"abc");
    assert_eq!(
        request.raw,
        b"POST /a?b=1 HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc".to_vec()
    );
    assert_eq!(
        request.headers,
        vec![
            RequestHeader {
                name: b"Host".to_vec(),
                value: b"x".to_vec()
            },
            RequestHeader {
                name: b"Content-Length".to_vec(),
                value: b"3".to_vec()
            },
        ]
    );

    let empty = Request::structured("GET", "/", "HTTP/1.1", &[], b"");
    assert_eq!(empty.raw, b"GET / HTTP/1.1\r\n\r\n".to_vec());
    assert!(empty.headers.is_empty());
    assert!(empty.body.is_empty());
}

#[test]
fn with_raw_replaces_raw_bytes_only() {
    let request = Request::structured("GET", "/", "HTTP/1.1", &[], b"").with_raw(b"RAW".to_vec());
    assert_eq!(request.raw, b"RAW");
    assert_eq!(request.method, b"GET");
    assert_eq!(request.target, b"/");
}

#[test]
fn header_values_are_case_insensitive_trimmed_and_ordered() {
    let request = Request::structured(
        "GET",
        "/",
        "HTTP/1.1",
        &[
            ("Host", "x"),
            ("User-Agent", "  first\t"),
            ("X-Other", "ignored"),
            ("user-agent", "\tsecond  "),
            ("USER-AGENT", "third"),
        ],
        b"",
    );
    let values = request.header_values("user-agent");
    assert_eq!(values, vec![&b"first"[..], &b"second"[..], &b"third"[..]]);
    assert_eq!(request.header_values("HOST"), vec![&b"x"[..]]);
    assert!(request.header_values("absent").is_empty());
    // Une valeur entierement composee d'OWS se rogne en vide.
    let blank = Request::structured("GET", "/", "HTTP/1.1", &[("X-Empty", " \t ")], b"");
    assert_eq!(blank.header_values("x-empty"), vec![&b""[..]]);
}

#[test]
fn request_from_structured_decodes_body_and_headers() {
    let structured = StructuredRequest {
        method: "POST".to_string(),
        target: "/submit?x=1".to_string(),
        http_version: "HTTP/1.1".to_string(),
        headers: vec![
            ("Host".to_string(), "h".to_string()),
            ("Content-Length".to_string(), "3".to_string()),
        ],
        body_b64: Some("YWJj".to_string()),
    };
    let request = request_from_structured(&structured).unwrap();
    assert_eq!(request.body, b"abc");
    assert_eq!(request.method, b"POST");
    assert_eq!(
        request.raw,
        b"POST /submit?x=1 HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc".to_vec()
    );

    let without_body = StructuredRequest {
        method: "GET".to_string(),
        target: "/".to_string(),
        http_version: "HTTP/1.0".to_string(),
        headers: vec![],
        body_b64: None,
    };
    let request = request_from_structured(&without_body).unwrap();
    assert!(request.body.is_empty());
    assert_eq!(request.raw, b"GET / HTTP/1.0\r\n\r\n".to_vec());
    assert_eq!(request.version, b"HTTP/1.0");
}

#[test]
fn request_from_structured_rejects_invalid_base64() {
    let structured = StructuredRequest {
        method: "POST".to_string(),
        target: "/".to_string(),
        http_version: "HTTP/1.1".to_string(),
        headers: vec![],
        body_b64: Some("!!!pas-base64".to_string()),
    };
    let error = request_from_structured(&structured).unwrap_err();
    assert_eq!(error, RequestBuildError::InvalidBodyBase64);
    assert_eq!(error.to_string(), "corps base64 invalide");
    let as_error: &dyn std::error::Error = &error;
    assert!(as_error.source().is_none());
}

#[test]
fn split_target_splits_at_first_question_mark() {
    let split = |target: &'static [u8]| {
        let (part, query) = split_target(target);
        (part.to_vec(), query.to_vec())
    };
    assert_eq!(split(b"/path"), (b"/path".to_vec(), Vec::new()));
    assert_eq!(split(b"/path?a=1"), (b"/path".to_vec(), b"a=1".to_vec()));
    assert_eq!(split(b"/path?"), (b"/path".to_vec(), Vec::new()));
    assert_eq!(split(b"?a=1"), (Vec::new(), b"a=1".to_vec()));
    assert_eq!(split(b"/p?a=1?b=2"), (b"/p".to_vec(), b"a=1?b=2".to_vec()));
    assert_eq!(split(b""), (Vec::new(), Vec::new()));
}

// ---------------------------------------------------------------------------
// Limites effectives
// ---------------------------------------------------------------------------

#[test]
fn effective_limits_cap_absolute_bounds() {
    let mut rule = base_rule();
    rule.safety.limits.max_request_bytes = 100_000;
    rule.safety.limits.max_match_bytes = 99_999;
    rule.safety.limits.max_header_count = 500;
    rule.safety.limits.max_header_value_bytes = 9_999;
    rule.safety.limits.max_body_bytes = 50_000;
    rule.safety.limits.max_capture_bytes = 9_999;
    rule.safety.limits.max_capture_budget_bytes = 99_999;
    rule.safety.limits.max_event_bytes = 99_999;
    rule.safety.limits.max_response_bytes = 77_777;
    rule.safety.limits.max_delay_ms = 99_999;
    rule.safety.limits.max_requests_per_session = 1_000;
    rule.safety.limits.max_session_duration_ms = 9_000_000;
    let limits = EffectiveLimits::from_rule(&rule);
    assert_eq!(limits.max_request_bytes, 100_000);
    assert_eq!(limits.max_match_bytes, 4096);
    assert_eq!(limits.max_header_count, 500);
    assert_eq!(limits.max_header_value_bytes, 9_999);
    assert_eq!(limits.max_body_bytes, 50_000);
    assert_eq!(limits.max_capture_bytes, 2048);
    assert_eq!(limits.max_capture_budget_bytes, 8192);
    assert_eq!(limits.max_event_bytes, 16_384);
    assert_eq!(limits.max_response_bytes, 77_777);
    assert_eq!(limits.max_delay_ms, 10_000);
    assert_eq!(limits.max_requests_per_session, 1_000);
    assert_eq!(limits.max_session_duration_ms, 9_000_000);

    // Les petites valeurs sont conservees telles quelles.
    let small = EffectiveLimits::from_rule(&base_rule());
    assert_eq!(small.max_match_bytes, 4096);
    assert_eq!(small.max_capture_bytes, 64);
    assert_eq!(small.max_capture_budget_bytes, 256);
    assert_eq!(small.max_event_bytes, 4096);
    assert_eq!(small.max_delay_ms, 100);
    assert_eq!(
        small.max_capture_bytes,
        base_rule().safety.limits.max_capture_bytes as usize
    );
}

#[test]
fn effective_limits_project_raw_caps_projection_and_budget() {
    let rule = base_rule();
    let limits = EffectiveLimits::from_rule(&rule);
    let raw = vec![b'a'; 100];
    let projected = limits.project_raw(&raw);
    assert_eq!(projected.observed_bytes, 100);
    assert_eq!(projected.stored_bytes, 64);
    assert!(projected.truncated);
    assert_eq!(projected.encoding, CaptureEncoding::Base64);
    assert_eq!(projected.value, base64url_encode(&raw[..64]));
    assert_eq!(projected.sha256, sha256_hex(&raw));
    assert_eq!(projected.encoding_name(), "base64url");

    // Budget plus petit que la borne par projection.
    let mut rule = base_rule();
    rule.safety.limits.max_capture_budget_bytes = 10;
    let limits = EffectiveLimits::from_rule(&rule);
    let projected = limits.project_raw(&raw);
    assert_eq!(projected.stored_bytes, 10);
    assert!(projected.truncated);
    let empty = limits.project_raw(b"");
    assert_eq!(empty.stored_bytes, 0);
    assert!(!empty.truncated);
    assert_eq!(empty.value, "");
}

// ---------------------------------------------------------------------------
// Validation d'entree (court-circuit input.error, HTTP 400 / 431)
// ---------------------------------------------------------------------------

#[test]
fn raw_request_limit_boundary() {
    let rule = base_rule();
    let request = get("/").with_raw(vec![b'a'; 8192]);
    let evaluation = run(&rule, &request);
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    assert_eq!(evaluation.response.status, 404);

    let request = get("/").with_raw(vec![b'a'; 8193]);
    let evaluation = run(&rule, &request);
    is_input_error(&evaluation, InputErrorCode::LimitExceeded, 400, "start");
    assert_eq!(
        evaluation.response.body,
        b"<h1>400 Bad Request: decoy.internal:8080</h1>".to_vec()
    );
    assert_eq!(
        evaluation.response.headers,
        vec![hdr("Server", "Test/1.0"), hdr("Content-Type", "text/html")]
    );
    assert_eq!(evaluation.trace.error_pages, [400u16].into_iter().collect());
    // La capture brute est projetee malgre l'erreur d'entree.
    let raw = evaluation.raw_capture.unwrap();
    assert_eq!(raw.observed_bytes, 8193);
    assert_eq!(raw.stored_bytes, 64);
    assert!(raw.truncated);
    assert_eq!(raw.value, base64url_encode(&[b'a'; 64]));
}

#[test]
fn raw_limit_wins_over_other_violations() {
    let rule = base_rule();
    let request = Request::structured("", "", "HTTP/9.9", &[], b"").with_raw(vec![b'a'; 9000]);
    let evaluation = run(&rule, &request);
    is_input_error(&evaluation, InputErrorCode::LimitExceeded, 400, "start");
}

#[test]
fn method_validation() {
    let rule = base_rule();
    for method in [
        "OPTIONS",
        "GET",
        "HEAD",
        "POST",
        "PUT",
        "DELETE",
        "TRACE",
        "CONNECT",
        "PATCH",
        "PROPFIND",
        "PROPPATCH",
        "MKCOL",
        "COPY",
        "MOVE",
        "LOCK",
        "UNLOCK",
    ] {
        let request = Request::structured(method, "/", "HTTP/1.1", &[], b"");
        let evaluation = run(&rule, &request);
        assert_eq!(
            evaluation.outcome,
            EvaluationOutcome::Rule { events: vec![] },
            "methode {method}"
        );
    }
    for method in ["get", "FOO", "M-SEARCH", "G", "Propfind", "GETS"] {
        let request = Request::structured(method, "/", "HTTP/1.1", &[], b"");
        let evaluation = run(&rule, &request);
        is_input_error(
            &evaluation,
            InputErrorCode::UnsupportedMethod,
            STATUS_NOT_IMPLEMENTED,
            "start",
        );
        assert_eq!(
            evaluation.response.body,
            b"<h1>501 Not Implemented</h1>".to_vec()
        );
        assert_eq!(evaluation.trace.error_pages, [501u16].into_iter().collect());
    }
    for method in ["", "G T", "GET\r", "G\tT", "GE/T", "G@T", "\u{e9}"] {
        let request = Request::structured(method, "/", "HTTP/1.1", &[], b"");
        let evaluation = run(&rule, &request);
        is_input_error(
            &evaluation,
            InputErrorCode::MalformedRequest,
            STATUS_BAD_REQUEST,
            "start",
        );
    }
    // La methode est sensible a la casse et une methode inconnue court-circuite les matchers.
    let rule = matcher_rule(Matcher::Method(MethodOperand {
        methods: vec![HttpMethod::Get],
    }));
    let post = Request::structured("POST", "/", "HTTP/1.1", &[], b"");
    let evaluation = run(&rule, &post);
    assert_eq!(evaluation.response.status, 404);
    assert!(evaluation.trace.matchers_true.is_empty());
    let unknown = Request::structured("FOO", "/", "HTTP/1.1", &[], b"");
    let evaluation = run(&rule, &unknown);
    is_input_error(
        &evaluation,
        InputErrorCode::UnsupportedMethod,
        STATUS_NOT_IMPLEMENTED,
        "start",
    );
}

#[test]
fn version_validation() {
    let rule = base_rule();
    for version in ["HTTP/1.1", "HTTP/1.0"] {
        let request = Request::structured("GET", "/", version, &[], b"");
        let evaluation = run(&rule, &request);
        assert_eq!(
            evaluation.outcome,
            EvaluationOutcome::Rule { events: vec![] }
        );
    }
    for version in [
        "",
        "HTTP/2.0",
        "HTTP/1.2",
        "http/1.1",
        "HTTP/1.1 ",
        "HTTP/0.9",
    ] {
        let request = Request::structured("GET", "/", version, &[], b"");
        let evaluation = run(&rule, &request);
        is_input_error(
            &evaluation,
            InputErrorCode::UnsupportedVersion,
            STATUS_HTTP_VERSION_NOT_SUPPORTED,
            "start",
        );
        assert_eq!(
            evaluation.response.body,
            b"<h1>505 HTTP Version Not Supported</h1>".to_vec()
        );
        assert_eq!(evaluation.trace.error_pages, [505u16].into_iter().collect());
    }
}

#[test]
fn truncated_request_line_stays_malformed() {
    let rule = base_rule();
    // Ligne de requete sans version : le parseur amont fournit method/target vides.
    let request = Request {
        method: Vec::new(),
        target: Vec::new(),
        version: Vec::new(),
        headers: Vec::new(),
        body: Vec::new(),
        raw: b"GET /cgi-bin/.%2e/.%2e/etc/passwd\r\n\r\n".to_vec(),
    };
    let evaluation = run(&rule, &request);
    is_input_error(&evaluation, InputErrorCode::MalformedRequest, 400, "start");
    assert_eq!(
        evaluation.response.body,
        b"<h1>400 Bad Request: decoy.internal:8080</h1>".to_vec()
    );
    assert_eq!(evaluation.trace.error_pages, [400u16].into_iter().collect());
    assert!(evaluation.raw_capture.is_some());
}

#[test]
fn target_validation() {
    let rule = base_rule();
    for target in ["/", "/a?b=c", "/x\x7e", "/a!$&'()*+,;=:@%"] {
        let request = Request::structured("GET", target, "HTTP/1.1", &[], b"");
        let evaluation = run(&rule, &request);
        assert_eq!(
            evaluation.outcome,
            EvaluationOutcome::Rule { events: vec![] },
            "cible {target:?}"
        );
    }
    for target in ["", "/a b", "/a\x00", "/a\x1f", "/a\x7f", "/a\r\nX: y"] {
        let request = Request::structured("GET", target, "HTTP/1.1", &[], b"");
        let evaluation = run(&rule, &request);
        is_input_error(&evaluation, InputErrorCode::MalformedRequest, 400, "start");
    }
}

#[test]
fn target_length_boundary() {
    let rule = base_rule();
    let ok_target = format!("/{}", "a".repeat(4095));
    assert_eq!(ok_target.len(), 4096);
    let evaluation = run(&rule, &get(&ok_target));
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );

    let too_long = format!("/{}", "a".repeat(4096));
    assert_eq!(too_long.len(), 4097);
    let evaluation = run(&rule, &get(&too_long));
    is_input_error(&evaluation, InputErrorCode::LimitExceeded, 400, "start");
}

#[test]
fn header_count_boundary() {
    let rule = base_rule();
    let mut headers: Vec<(String, String)> = (0..16)
        .map(|index| (format!("X-{index}"), "v".to_string()))
        .collect();
    let refs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let evaluation = run(
        &rule,
        &Request::structured("GET", "/", "HTTP/1.1", &refs, b""),
    );
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );

    headers.pop();
    headers.push(("X-15".to_string(), "v".to_string()));
    headers.push(("X-Extra".to_string(), "v".to_string()));
    assert_eq!(headers.len(), 17);
    let refs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let evaluation = run(
        &rule,
        &Request::structured("GET", "/", "HTTP/1.1", &refs, b""),
    );
    assert_eq!(headers.len(), 17);
    is_input_error(
        &evaluation,
        InputErrorCode::LimitExceeded,
        STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE,
        "start",
    );
    assert_eq!(evaluation.response.body, b"<h1>431 Too Large</h1>".to_vec());
    assert_eq!(evaluation.trace.error_pages, [431u16].into_iter().collect());
    assert_eq!(
        evaluation.response.headers[1],
        hdr("Content-Type", "text/html")
    );
}

#[test]
fn header_name_validation() {
    let rule = base_rule();
    for name in ["Host", "X-A_b.c", "!#$%&'*+-.^_`|~09AZaz"] {
        let request = Request::structured("GET", "/", "HTTP/1.1", &[(name, "v")], b"");
        let evaluation = run(&rule, &request);
        assert_eq!(
            evaluation.outcome,
            EvaluationOutcome::Rule { events: vec![] },
            "nom {name:?}"
        );
    }
    for name in ["", "Bad Name", "X:", "X\r\nY", "X@Y"] {
        let request = Request::structured("GET", "/", "HTTP/1.1", &[(name, "v")], b"");
        let evaluation = run(&rule, &request);
        is_input_error(&evaluation, InputErrorCode::MalformedRequest, 400, "start");
    }
}

#[test]
fn header_value_length_uses_trimmed_value_boundary() {
    let rule = base_rule();
    let exact = "v".repeat(256);
    let evaluation = run(
        &rule,
        &Request::structured("GET", "/", "HTTP/1.1", &[("X-Long", &exact)], b""),
    );
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );

    // Les OWS ne comptent pas dans la borne.
    let padded = format!("   {exact}\t\t");
    let evaluation = run(
        &rule,
        &Request::structured("GET", "/", "HTTP/1.1", &[("X-Long", &padded)], b""),
    );
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );

    let too_long = "v".repeat(257);
    let evaluation = run(
        &rule,
        &Request::structured("GET", "/", "HTTP/1.1", &[("X-Long", &too_long)], b""),
    );
    is_input_error(&evaluation, InputErrorCode::LimitExceeded, 431, "start");
    assert_eq!(evaluation.response.body, b"<h1>431 Too Large</h1>".to_vec());

    // Le controle de longueur precede l'analyse de Content-Length.
    let digits = "1".repeat(257);
    let evaluation = run(
        &rule,
        &Request::structured("GET", "/", "HTTP/1.1", &[("Content-Length", &digits)], b""),
    );
    is_input_error(&evaluation, InputErrorCode::LimitExceeded, 431, "start");
}

#[test]
fn header_name_is_checked_before_value_length() {
    let rule = base_rule();
    let long_value = "v".repeat(300);
    let request = Request::structured("GET", "/", "HTTP/1.1", &[("Bad Name", &long_value)], b"");
    let evaluation = run(&rule, &request);
    is_input_error(&evaluation, InputErrorCode::MalformedRequest, 400, "start");
}

#[test]
fn content_length_parsing_and_duplicates() {
    let rule = base_rule();
    // Content-Length valide et coherent.
    for (cl, body) in [("0", ""), ("3", "abc")] {
        let request = Request::structured(
            "POST",
            "/",
            "HTTP/1.1",
            &[("Content-Length", cl)],
            body.as_bytes(),
        );
        let evaluation = run(&rule, &request);
        assert_eq!(
            evaluation.outcome,
            EvaluationOutcome::Rule { events: vec![] },
            "CL {cl}"
        );
    }
    // Doublon (insensible a la casse) -> ambiguite de cadrage.
    for headers in [
        vec![("Content-Length", "0"), ("Content-Length", "0")],
        vec![("Content-Length", "0"), ("content-length", "0")],
    ] {
        let request = Request::structured("POST", "/", "HTTP/1.1", &headers, b"");
        let evaluation = run(&rule, &request);
        is_input_error(&evaluation, InputErrorCode::AmbiguousFraming, 400, "start");
    }
    // Valeurs non decimales ou hors bornes.
    for cl in [
        "",
        "abc",
        "12a",
        "-1",
        "+1",
        " 1 2",
        "1.0",
        "99999999999999999999999999",
    ] {
        let request = Request::structured("POST", "/", "HTTP/1.1", &[("Content-Length", cl)], b"");
        let evaluation = run(&rule, &request);
        is_input_error(&evaluation, InputErrorCode::MalformedRequest, 400, "start");
    }
    // Valeur rognee : les OWS sont toleres.
    let request = Request::structured(
        "POST",
        "/",
        "HTTP/1.1",
        &[("Content-Length", " 3 ")],
        b"abc",
    );
    let evaluation = run(&rule, &request);
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    // Desaccord avec la longueur du corps.
    for body in [&b"ab"[..], &b"abcd"[..], &b""[..]] {
        let request =
            Request::structured("POST", "/", "HTTP/1.1", &[("Content-Length", "3")], body);
        let evaluation = run(&rule, &request);
        is_input_error(&evaluation, InputErrorCode::MalformedRequest, 400, "start");
    }
    // Corps sans Content-Length : accepte tel quel (le cadrage appartient au moteur).
    let request = Request::structured("POST", "/", "HTTP/1.1", &[], b"abc");
    let evaluation = run(&rule, &request);
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
}

#[test]
fn transfer_encoding_rejected() {
    let rule = base_rule();
    for value in ["chunked", "gzip", ""] {
        let request = Request::structured(
            "POST",
            "/",
            "HTTP/1.1",
            &[("Transfer-Encoding", value)],
            b"",
        );
        let evaluation = run(&rule, &request);
        is_input_error(
            &evaluation,
            InputErrorCode::UnsupportedTransferCoding,
            STATUS_NOT_IMPLEMENTED,
            "start",
        );
        assert_eq!(
            evaluation.response.body,
            b"<h1>501 Not Implemented</h1>".to_vec()
        );
        assert_eq!(evaluation.trace.error_pages, [501u16].into_iter().collect());
    }
    // TE + CL dans les deux ordres -> cadrage ambigu.
    let te_first = Request::structured(
        "POST",
        "/",
        "HTTP/1.1",
        &[("transfer-encoding", "chunked"), ("Content-Length", "0")],
        b"",
    );
    is_input_error(
        &run(&rule, &te_first),
        InputErrorCode::AmbiguousFraming,
        400,
        "start",
    );
    let cl_first = Request::structured(
        "POST",
        "/",
        "HTTP/1.1",
        &[("Content-Length", "0"), ("Transfer-Encoding", "chunked")],
        b"",
    );
    is_input_error(
        &run(&rule, &cl_first),
        InputErrorCode::AmbiguousFraming,
        400,
        "start",
    );
}

#[test]
fn body_limit_boundary() {
    let rule = base_rule();
    let body = "b".repeat(1024);
    let request = Request::structured(
        "POST",
        "/",
        "HTTP/1.1",
        &[("Content-Length", "1024")],
        body.as_bytes(),
    );
    let evaluation = run(&rule, &request);
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );

    let body = "b".repeat(1025);
    let request = Request::structured(
        "POST",
        "/",
        "HTTP/1.1",
        &[("Content-Length", "1025")],
        body.as_bytes(),
    );
    let evaluation = run(&rule, &request);
    is_input_error(&evaluation, InputErrorCode::LimitExceeded, 400, "start");

    // Sans Content-Length, le corps reste borne par max_body_bytes.
    let request = Request::structured("POST", "/", "HTTP/1.1", &[], body.as_bytes());
    let evaluation = run(&rule, &request);
    is_input_error(&evaluation, InputErrorCode::LimitExceeded, 400, "start");
}

#[test]
fn input_error_without_raw_bytes_has_no_raw_capture() {
    let rule = base_rule();
    let request = Request::structured("GET", "/", "HTTP/2.0", &[], b"").with_raw(Vec::new());
    let evaluation = run(&rule, &request);
    is_input_error(
        &evaluation,
        InputErrorCode::UnsupportedVersion,
        STATUS_HTTP_VERSION_NOT_SUPPORTED,
        "start",
    );
    assert_eq!(evaluation.raw_capture, None);
}

#[test]
fn input_error_preserves_state_and_raw_capture_in_done_state() {
    let rule = base_rule();
    let request = Request::structured("G T", "/", "HTTP/1.1", &[], b"");
    let evaluation = run_with(&rule, "done", &request);
    is_input_error(&evaluation, InputErrorCode::MalformedRequest, 400, "done");
    let raw = evaluation.raw_capture.unwrap();
    assert_eq!(raw.observed_bytes, request.raw.len() as u64);
    assert_eq!(raw.stored_bytes, request.raw.len() as u64);
    assert!(!raw.truncated);
}

#[test]
fn error_page_falls_back_to_500_page_then_builtin() {
    // Page 400 absente, page 500 presente -> page 500 servie avec statut 500.
    let mut rule = base_rule();
    rule.fingerprint.error_pages.remove("400");
    let evaluation = run(&rule, &get("/"));
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    // Requete valide : pas d'erreur. On declenche une erreur 400 dont la page manque.
    let bad = Request::structured("G T", "/", "HTTP/1.1", &[], b"");
    let evaluation = run(&rule, &bad);
    is_input_error(&evaluation, InputErrorCode::MalformedRequest, 500, "start");
    assert_eq!(
        evaluation.response.body,
        b"<h1>500 Internal Error</h1>".to_vec()
    );
    assert_eq!(
        evaluation.response.headers,
        vec![hdr("Server", "Test/1.0"), hdr("Content-Type", "text/html")]
    );
    assert_eq!(evaluation.trace.error_pages, [500u16].into_iter().collect());

    // Ni page demandee ni page 500 -> repli neutre text/plain, sans en-tete par defaut.
    rule.fingerprint.error_pages.remove("500");
    let evaluation = run(&rule, &bad);
    is_input_error(&evaluation, InputErrorCode::MalformedRequest, 500, "start");
    assert_eq!(
        evaluation.response.body,
        BUILTIN_ERROR_BODY.as_bytes().to_vec()
    );
    assert_eq!(
        evaluation.response.headers,
        vec![hdr("Content-Type", BUILTIN_ERROR_CONTENT_TYPE)]
    );
    assert!(evaluation.trace.error_pages.is_empty());

    // Erreur interne sans page 500 -> repli neutre aussi.
    let evaluation = run_with(&rule, "unknown-state", &get("/"));
    is_engine_error(
        &evaluation,
        EngineErrorCode::InvariantViolation,
        "unknown-state",
    );
    assert_eq!(
        evaluation.response.body,
        BUILTIN_ERROR_BODY.as_bytes().to_vec()
    );
    assert!(evaluation.trace.error_pages.is_empty());
}

#[test]
fn engine_error_uses_rendered_500_page_when_present() {
    let rule = base_rule();
    let evaluation = run_with(&rule, "unknown-state", &get("/"));
    is_engine_error(
        &evaluation,
        EngineErrorCode::InvariantViolation,
        "unknown-state",
    );
    assert_eq!(
        evaluation.response.body,
        b"<h1>500 Internal Error</h1>".to_vec()
    );
    assert_eq!(
        evaluation.response.headers,
        vec![hdr("Server", "Test/1.0"), hdr("Content-Type", "text/html")]
    );
    assert_eq!(evaluation.trace.error_pages, [500u16].into_iter().collect());
    assert!(evaluation.trace.matchers_true.is_empty());
    assert!(evaluation.trace.responses_used.is_empty());
}

#[test]
fn error_page_template_substitutes_hostname_and_port_escaped() {
    let env = RenderEnv::new("a<b>&\"'", 80);
    assert_eq!(
        env.render_error_template("h={{env.hostname}} p={{env.port}}"),
        "h=a&lt;b&gt;&amp;&quot;&#39; p=80"
    );
    assert_eq!(
        env.render_error_template("{{other}}|{{env.unknown}}|{{unclosed|}}"),
        "{{other}}|{{env.unknown}}|{{unclosed|}}"
    );
    assert_eq!(env.render_error_template("{{unclosed"), "{{unclosed");
    assert_eq!(env.render_error_template("plain }} text"), "plain }} text");
    assert_eq!(env.render_error_template(""), "");
    assert_eq!(
        env.render_error_template("{{{{env.hostname}}}}"),
        "{{{{env.hostname}}}}"
    );
    assert_eq!(
        env.render_error_template("{{env.hostname}}{{env.port}}"),
        "a&lt;b&gt;&amp;&quot;&#39;80"
    );
}

// ---------------------------------------------------------------------------
// Matchers
// ---------------------------------------------------------------------------

#[test]
fn method_matcher_covers_all_http_methods() {
    let all = [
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
    for (method, text) in &all {
        let matcher = Matcher::Method(MethodOperand {
            methods: vec![*method],
        });
        let request = Request::structured(text, "/", "HTTP/1.1", &[], b"");
        assert!(matches(matcher.clone(), &request), "methode {text}");
        for (other, other_text) in &all {
            if other != method {
                let request = Request::structured(other_text, "/", "HTTP/1.1", &[], b"");
                assert!(
                    !matches(matcher.clone(), &request),
                    "{text} vs {other_text}"
                );
            }
        }
    }
    let multi = Matcher::Method(MethodOperand {
        methods: vec![HttpMethod::Head, HttpMethod::Post],
    });
    assert!(matches(
        multi.clone(),
        &Request::structured("HEAD", "/", "HTTP/1.1", &[], b"")
    ));
    assert!(matches(
        multi.clone(),
        &Request::structured("POST", "/", "HTTP/1.1", &[], b"")
    ));
    assert!(!matches(
        multi.clone(),
        &Request::structured("GET", "/", "HTTP/1.1", &[], b"")
    ));
    assert!(!matches(
        Matcher::Method(MethodOperand { methods: vec![] }),
        &get("/")
    ));
}

#[test]
fn string_operators_on_target_view() {
    let target_equals = |value: &str| Matcher::Target(sp(View::Raw, StringOp::Equals, value));
    assert!(matches(target_equals("/a"), &get("/a")));
    assert!(!matches(target_equals("/a"), &get("/ab")));
    assert!(matches(target_equals("/a"), &get("/a?x=1")));

    assert!(matches(
        Matcher::Target(sp(View::Raw, StringOp::Prefix, "/cgi")),
        &get("/cgi-bin/x")
    ));
    assert!(!matches(
        Matcher::Target(sp(View::Raw, StringOp::Prefix, "/cgi")),
        &get("/x/cgi")
    ));
    assert!(matches(
        Matcher::Target(sp(View::Raw, StringOp::Suffix, ".php")),
        &get("/index.php")
    ));
    assert!(!matches(
        Matcher::Target(sp(View::Raw, StringOp::Suffix, ".php")),
        &get("/index.php5")
    ));
    assert!(matches(
        Matcher::Target(sp(View::Raw, StringOp::Contains, "bin")),
        &get("/cgi-bin/x")
    ));
    assert!(!matches(
        Matcher::Target(sp(View::Raw, StringOp::Contains, "BIN")),
        &get("/cgi-bin/x")
    ));
    assert!(matches(
        Matcher::Target(sp(View::Raw, StringOp::NotContains, "BIN")),
        &get("/cgi-bin/x")
    ));
    assert!(!matches(
        Matcher::Target(sp(View::Raw, StringOp::NotContains, "bin")),
        &get("/cgi-bin/x")
    ));
    assert!(matches(
        Matcher::Target(sp(View::Raw, StringOp::Icontains, "BIN")),
        &get("/cgi-bin/x")
    ));
    assert!(!matches(
        Matcher::Target(sp(View::Raw, StringOp::Icontains, "zzz")),
        &get("/cgi-bin/x")
    ));
    // Operande vide.
    assert!(matches(
        Matcher::Target(sp(View::Raw, StringOp::Contains, "")),
        &get("/")
    ));
    assert!(matches(
        Matcher::Target(sp(View::Raw, StringOp::Prefix, "")),
        &get("/")
    ));
    assert!(matches(
        Matcher::Target(sp(View::Raw, StringOp::Suffix, "")),
        &get("/")
    ));
    assert!(!matches(
        Matcher::Target(sp(View::Raw, StringOp::NotContains, "")),
        &get("/")
    ));
    assert!(matches(
        Matcher::Target(sp(View::Raw, StringOp::Icontains, "")),
        &get("/")
    ));
}

#[test]
fn target_views_decode_once_and_normalize() {
    let request = get("/cgi-bin/.%2e/.%2e/%2e%2e/etc/passwd?x=%2f");
    assert!(matches(
        Matcher::Target(sp(View::Raw, StringOp::Contains, "%2e")),
        &request
    ));
    assert!(!matches(
        Matcher::Target(sp(View::Raw, StringOp::Contains, "/../")),
        &request
    ));
    assert!(matches(
        Matcher::Target(sp(View::PctDecodedOnce, StringOp::Contains, "/../")),
        &request
    ));
    assert!(matches(
        Matcher::Target(sp(View::PctDecodedOnce, StringOp::Prefix, "/cgi-bin/")),
        &request
    ));
    assert!(matches(
        Matcher::Target(sp(
            View::PctDecodedNormalized,
            StringOp::Equals,
            "/etc/passwd"
        )),
        &request
    ));
    assert!(!matches(
        Matcher::Target(sp(
            View::PctDecodedNormalized,
            StringOp::Prefix,
            "/cgi-bin/"
        )),
        &request
    ));
    // La requete ne contient que la partie apres le premier `?`.
    assert!(matches(
        Matcher::Query(sp(View::PctDecodedOnce, StringOp::Equals, "x=/")),
        &request
    ));
    assert!(!matches(
        Matcher::Query(sp(View::Raw, StringOp::Equals, "x=/")),
        &request
    ));
    // Cible sans `?` : requete vide.
    let plain = get("/a");
    assert!(matches(
        Matcher::Query(sp(View::Raw, StringOp::Equals, "")),
        &plain
    ));
    assert!(!matches(
        Matcher::Query(sp(View::Raw, StringOp::Contains, "a")),
        &plain
    ));
    // Double encodage : une seule passe de decodage.
    let double = get("/%252e%252e/");
    assert!(matches(
        Matcher::Target(sp(View::PctDecodedOnce, StringOp::Contains, "%2e%2e")),
        &double
    ));
    assert!(!matches(
        Matcher::Target(sp(View::PctDecodedOnce, StringOp::Contains, "..")),
        &double
    ));
}

#[test]
fn query_matcher_uses_part_after_first_question_mark() {
    let request = get("/path?a=1&b=2?c=3");
    assert!(matches(
        Matcher::Query(sp(View::Raw, StringOp::Equals, "a=1&b=2?c=3")),
        &request
    ));
    assert!(matches(
        Matcher::Target(sp(View::Raw, StringOp::Equals, "/path")),
        &request
    ));
}

#[test]
fn header_matcher_trims_joins_with_lf_and_ignores_case() {
    let request = req_headers(&[("X-A", " one "), ("x-other", "z"), ("x-a", "\ttwo")]);
    assert!(matches(
        Matcher::Header(header_op("x-a", StringOp::Equals, "one\ntwo")),
        &request
    ));
    assert!(matches(
        Matcher::Header(header_op("X-A", StringOp::Contains, "one\ntwo")),
        &request
    ));
    assert!(matches(
        Matcher::Header(header_op("x-a", StringOp::Icontains, "ONE\nTWO")),
        &request
    ));
    assert!(!matches(
        Matcher::Header(header_op("x-a", StringOp::Equals, "one two")),
        &request
    ));
    // En-tete absent : chaine vide, donc `equals ""` est vrai et `equals "x"` faux.
    assert!(matches(
        Matcher::Header(header_op("x-absent", StringOp::Equals, "")),
        &request
    ));
    assert!(!matches(
        Matcher::Header(header_op("x-absent", StringOp::Equals, "x")),
        &req_headers(&[("X-A", "v")])
    ));
    // Une seule valeur rognee.
    assert!(matches(
        Matcher::Header(header_op("x-a", StringOp::Equals, "one")),
        &req_headers(&[("X-A", "  one  ")])
    ));
}

#[test]
fn numeric_matchers_boundaries() {
    // TargetLen porte sur la cible avant `?`.
    let request = get("/abcd?query=long");
    let target_len = |op: NumOp, value: u64| Matcher::TargetLen(num(op, value));
    assert!(matches(target_len(NumOp::Equals, 5), &request));
    assert!(!matches(target_len(NumOp::Equals, 4), &request));
    assert!(!matches(target_len(NumOp::Equals, 6), &request));
    assert!(matches(target_len(NumOp::Lte, 5), &request));
    assert!(!matches(target_len(NumOp::Lte, 4), &request));
    assert!(matches(target_len(NumOp::Gte, 5), &request));
    assert!(!matches(target_len(NumOp::Gte, 6), &request));
    assert!(matches(target_len(NumOp::Lte, 1), &get("/")));
    assert!(!matches(target_len(NumOp::Lte, 0), &get("/")));

    // BodyLen.
    let post = Request::structured("POST", "/", "HTTP/1.1", &[("Content-Length", "3")], b"abc");
    assert!(matches(Matcher::BodyLen(num(NumOp::Equals, 3)), &post));
    assert!(!matches(Matcher::BodyLen(num(NumOp::Equals, 2)), &post));
    assert!(matches(Matcher::BodyLen(num(NumOp::Lte, 3)), &post));
    assert!(!matches(Matcher::BodyLen(num(NumOp::Lte, 2)), &post));
    assert!(matches(Matcher::BodyLen(num(NumOp::Gte, 3)), &post));
    assert!(!matches(Matcher::BodyLen(num(NumOp::Gte, 4)), &post));
    assert!(matches(Matcher::BodyLen(num(NumOp::Equals, 0)), &get("/")));

    // HeadersCount.
    let two = req_headers(&[("A", "1"), ("B", "2")]);
    assert!(matches(Matcher::HeadersCount(num(NumOp::Equals, 2)), &two));
    assert!(!matches(Matcher::HeadersCount(num(NumOp::Equals, 1)), &two));
    assert!(matches(Matcher::HeadersCount(num(NumOp::Gte, 2)), &two));
    assert!(!matches(Matcher::HeadersCount(num(NumOp::Gte, 3)), &two));
    assert!(matches(Matcher::HeadersCount(num(NumOp::Lte, 2)), &two));
    assert!(!matches(Matcher::HeadersCount(num(NumOp::Lte, 1)), &two));
    assert!(matches(
        Matcher::HeadersCount(num(NumOp::Equals, 0)),
        &Request::structured("GET", "/", "HTTP/1.1", &[], b"")
    ));
}

#[test]
fn body_matcher_views_and_operators() {
    let post = |body: &str| {
        Request::structured(
            "POST",
            "/",
            "HTTP/1.1",
            &[("Content-Length", &body.len().to_string())],
            body.as_bytes(),
        )
    };
    assert!(matches(
        Matcher::Body(sp(View::Raw, StringOp::Equals, "a=1")),
        &post("a=1")
    ));
    assert!(matches(
        Matcher::Body(sp(View::PctDecodedOnce, StringOp::Contains, "a=1")),
        &post("a%3D1")
    ));
    assert!(matches(
        Matcher::Body(sp(
            View::PctDecodedNormalized,
            StringOp::Equals,
            "/etc/passwd"
        )),
        &post("/a/../etc/passwd")
    ));
    assert!(!matches(
        Matcher::Body(sp(View::Raw, StringOp::Contains, "a=1")),
        &post("a%3D1")
    ));
    assert!(matches(
        Matcher::Body(sp(View::Raw, StringOp::NotContains, "zzz")),
        &get("/")
    ));
    assert!(matches(
        Matcher::Body(sp(View::Raw, StringOp::Icontains, "ABC")),
        &post("xxabcxx")
    ));
}

#[test]
fn body_matcher_limit_is_lazy() {
    let mut rule = base_rule();
    rule.safety.limits.max_body_bytes = 8192;
    rule.safety.limits.max_match_bytes = 4096;
    rule.surface.matchers.insert(
        "body_ok".to_string(),
        Matcher::Body(sp(View::Raw, StringOp::Contains, "needle")),
    );
    rule.surface.matchers.insert(
        "method_get".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition("T-001", "start", "body_ok", "R-OK", "done", &[])];
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-404".to_string(),
    };
    let body = vec![b'a'; 4097];
    let request = Request::structured(
        "POST",
        "/",
        "HTTP/1.1",
        &[("Content-Length", "4097")],
        &body,
    );
    // Corps > max_match_bytes (4096) mais <= max_body_bytes (8192) : refuse quand evalue.
    let evaluation = run(&rule, &request);
    is_input_error(&evaluation, InputErrorCode::LimitExceeded, 400, "start");

    // Exactement 4096 octets : evalue normalement.
    let ok_body = vec![b'a'; 4096];
    let request = Request::structured(
        "POST",
        "/",
        "HTTP/1.1",
        &[("Content-Length", "4096")],
        &ok_body,
    );
    let evaluation = run(&rule, &request);
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    assert_eq!(evaluation.response.status, 404);

    // Un matcher `body` jamais atteint (Any court-circuite par un premier enfant vrai) ne declenche pas l'erreur.
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Any(vec![
            Matcher::Method(MethodOperand {
                methods: vec![HttpMethod::Post],
            }),
            Matcher::Body(sp(View::Raw, StringOp::Contains, "needle")),
        ]),
    );
    rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-OK", "done", &[])];
    let request = Request::structured(
        "POST",
        "/",
        "HTTP/1.1",
        &[("Content-Length", "4097")],
        &vec![b'a'; 4097],
    );
    let evaluation = run(&rule, &request);
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    assert_eq!(evaluation.response.status, 200);
}

#[test]
fn all_any_not_semantics_and_short_circuit() {
    let t = Matcher::Method(MethodOperand {
        methods: vec![HttpMethod::Get],
    });
    let f = Matcher::Method(MethodOperand {
        methods: vec![HttpMethod::Post],
    });
    let request = get("/");
    assert!(matches(Matcher::All(vec![t.clone(), t.clone()]), &request));
    assert!(!matches(Matcher::All(vec![t.clone(), f.clone()]), &request));
    assert!(!matches(Matcher::All(vec![f.clone(), t.clone()]), &request));
    assert!(matches(Matcher::All(vec![]), &request));
    assert!(matches(Matcher::Any(vec![f.clone(), t.clone()]), &request));
    assert!(matches(Matcher::Any(vec![t.clone(), f.clone()]), &request));
    assert!(!matches(Matcher::Any(vec![f.clone(), f.clone()]), &request));
    assert!(!matches(Matcher::Any(vec![]), &request));
    assert!(matches(Matcher::Not(Box::new(f.clone())), &request));
    assert!(!matches(Matcher::Not(Box::new(t.clone())), &request));
    assert!(matches(
        Matcher::All(vec![
            Matcher::Any(vec![f.clone(), t.clone()]),
            Matcher::Not(Box::new(f))
        ]),
        &request
    ));
}

#[test]
fn matcher_depth_limit_boundary() {
    let leaf = Matcher::Method(MethodOperand {
        methods: vec![HttpMethod::Get],
    });
    let nested = |nots: usize| {
        let mut current = leaf.clone();
        for _ in 0..nots {
            current = Matcher::Not(Box::new(current));
        }
        current
    };
    // 8 niveaux au total (7 Not + Method) : accepte.
    let rule = matcher_rule(nested(7));
    let evaluation = run(&rule, &get("/"));
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    assert_eq!(evaluation.response.status, 404); // 7 negations d'un matcher vrai -> faux
    // 9 niveaux (8 Not + Method) : le noeud Method est a profondeur 9 > 8 -> erreur interne.
    let rule = matcher_rule(nested(8));
    let evaluation = run(&rule, &get("/"));
    is_engine_error(&evaluation, EngineErrorCode::InvariantViolation, "start");
    assert_eq!(
        evaluation.response.body,
        b"<h1>500 Internal Error</h1>".to_vec()
    );
}

#[test]
fn matcher_depth_exactly_eight_is_allowed() {
    let leaf = Matcher::Method(MethodOperand {
        methods: vec![HttpMethod::Post],
    });
    let mut current = Matcher::Not(Box::new(leaf));
    for _ in 0..6 {
        current = Matcher::Not(Box::new(current));
    }
    // 7 Not + Method = profondeur 8.
    let rule = matcher_rule(current);
    let evaluation = run(&rule, &get("/"));
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    assert_eq!(evaluation.response.status, 200);
    assert_eq!(
        evaluation.trace.matchers_true,
        ["m".to_string()].into_iter().collect()
    );
}

#[test]
fn matcher_node_limit_boundary() {
    let leaf = || {
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        })
    };
    // Racine + 63 enfants = 64 noeuds : accepte.
    let ok = Matcher::All((0..63).map(|_| leaf()).collect());
    let evaluation = run(&matcher_rule(ok), &get("/"));
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    assert_eq!(evaluation.response.status, 200);
    // Racine + 64 enfants = 65 noeuds : erreur interne.
    let too_many = Matcher::All((0..64).map(|_| leaf()).collect());
    let evaluation = run(&matcher_rule(too_many), &get("/"));
    is_engine_error(&evaluation, EngineErrorCode::InvariantViolation, "start");
}

#[test]
fn matcher_node_count_is_global_to_evaluation() {
    // m1 consomme 40 noeuds (Any de 39 enfants tous faux), m2 en consomme 24 :
    // 64 noeuds au total, accepte.
    let mut rule = base_rule();
    rule.surface.matchers.insert(
        "m1".to_string(),
        Matcher::Any(
            (0..39)
                .map(|_| {
                    Matcher::Method(MethodOperand {
                        methods: vec![HttpMethod::Post],
                    })
                })
                .collect(),
        ),
    );
    rule.surface.matchers.insert(
        "m2".to_string(),
        Matcher::All(
            (0..23)
                .map(|_| {
                    Matcher::Method(MethodOperand {
                        methods: vec![HttpMethod::Get],
                    })
                })
                .collect(),
        ),
    );
    rule.behavior.transitions = vec![
        transition("T-001", "start", "m1", "R-OK", "done", &[]),
        transition("T-002", "start", "m2", "R-OK", "done", &[]),
    ];
    let evaluation = run(&rule, &get("/"));
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    assert_eq!(evaluation.response.status, 200);
    assert_eq!(
        evaluation.trace.transitions_fired,
        ["T-002".to_string()].into_iter().collect()
    );

    // Un enfant de plus pour m2 (25 noeuds) : 65 au total -> erreur interne.
    rule.surface.matchers.insert(
        "m2".to_string(),
        Matcher::All(
            (0..24)
                .map(|_| {
                    Matcher::Method(MethodOperand {
                        methods: vec![HttpMethod::Get],
                    })
                })
                .collect(),
        ),
    );
    let evaluation = run(&rule, &get("/"));
    is_engine_error(&evaluation, EngineErrorCode::InvariantViolation, "start");
}

#[test]
fn matcher_node_count_saturates_per_transition() {
    // 64 noeuds consommes par le premier matcher (faux), puis 1 noeud par le second -> depassement.
    let mut rule = base_rule();
    rule.surface.matchers.insert(
        "m1".to_string(),
        Matcher::Any(
            (0..63)
                .map(|_| {
                    Matcher::Method(MethodOperand {
                        methods: vec![HttpMethod::Post],
                    })
                })
                .collect(),
        ),
    );
    rule.surface.matchers.insert(
        "m2".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![
        transition("T-001", "start", "m1", "R-OK", "done", &[]),
        transition("T-002", "start", "m2", "R-OK", "done", &[]),
    ];
    let evaluation = run(&rule, &get("/"));
    is_engine_error(&evaluation, EngineErrorCode::InvariantViolation, "start");
}

#[test]
fn matcher_short_circuit_all_stops_at_first_false() {
    // All [faux, Method(Post)] : le second enfant n'est pas compte si le premier est faux ?
    // Le compteur de noeuds est propre au matcher ; on verifie surtout le resultat faux.
    let matcher = Matcher::All(vec![
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Post],
        }),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    ]);
    assert!(!matches(matcher, &get("/")));
    let matcher = Matcher::Any(vec![
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Post],
        }),
    ]);
    assert!(matches(matcher, &get("/")));
}

#[test]
fn matcher_failure_cases_are_engine_errors() {
    // Matcher reference absent.
    let mut rule = base_rule();
    rule.behavior.transitions = vec![transition("T-001", "start", "absent", "R-OK", "done", &[])];
    let evaluation = run(&rule, &get("/"));
    is_engine_error(&evaluation, EngineErrorCode::InvariantViolation, "start");

    // Etat suivant inconnu.
    let mut rule = rule.clone();
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition(
        "T-001",
        "start",
        "m",
        "R-OK",
        "missing-state",
        &[],
    )];
    let evaluation = run(&rule, &get("/"));
    is_engine_error(&evaluation, EngineErrorCode::InvariantViolation, "start");
}

// ---------------------------------------------------------------------------
// FSM : transitions, repli, etats
// ---------------------------------------------------------------------------

#[test]
fn transitions_are_ordered_and_state_scoped() {
    let mut rule = base_rule();
    rule.surface.matchers.insert(
        "m_get".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.surface.matchers.insert(
        "m_any".to_string(),
        Matcher::Target(sp(View::Raw, StringOp::Contains, "")),
    );
    rule.behavior.transitions = vec![
        transition("T-000", "other", "m_any", "R-OK", "start", &[]),
        transition("T-001", "start", "m_get", "R-OK", "done", &[]),
        transition("T-002", "start", "m_any", "R-404", "start", &[]),
    ];
    let evaluation = run(&rule, &get("/x"));
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    assert_eq!(evaluation.response.status, 200);
    assert_eq!(evaluation.state_after, "done");
    assert_eq!(
        evaluation.trace.transitions_fired,
        ["T-001".to_string()].into_iter().collect()
    );
    assert_eq!(
        evaluation.trace.matchers_true,
        ["m_get".to_string()].into_iter().collect()
    );
    assert!(evaluation.trace.responses_used.contains("R-OK"));

    // Dans l'etat `done`, aucune transition ne correspond -> repli, etat inchange.
    let evaluation = run_with(&rule, "done", &get("/x"));
    assert_eq!(evaluation.response.status, 404);
    assert_eq!(evaluation.state_after, "done");
    assert!(evaluation.trace.transitions_fired.is_empty());
    assert!(evaluation.trace.matchers_true.is_empty());

    // POST dans `start` : m_get faux, m_any vrai -> T-002.
    let post = Request::structured("POST", "/x", "HTTP/1.1", &[], b"");
    let evaluation = run(&rule, &post);
    assert_eq!(evaluation.response.status, 404);
    assert_eq!(evaluation.state_after, "start");
    assert_eq!(
        evaluation.trace.transitions_fired,
        ["T-002".to_string()].into_iter().collect()
    );
    assert_eq!(
        evaluation.trace.matchers_true,
        ["m_any".to_string()].into_iter().collect()
    );
}

#[test]
fn false_matcher_is_not_recorded_in_trace() {
    let rule = matcher_rule(Matcher::Method(MethodOperand {
        methods: vec![HttpMethod::Post],
    }));
    let evaluation = run(&rule, &get("/"));
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    assert_eq!(evaluation.response.status, 404);
    assert!(evaluation.trace.matchers_true.is_empty());
    assert!(evaluation.trace.transitions_fired.is_empty());
    assert_eq!(evaluation.state_after, "start");
    assert!(evaluation.trace.responses_used.contains("R-404"));
}

#[test]
fn evaluate_initial_uses_rule_initial_state() {
    let mut rule = base_rule();
    rule.behavior.initial_state = "done".to_string();
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-OK", "done", &[])];
    let env = test_env();
    let ctx = EvalContext::new(&env, seed());
    let evaluation = evaluate_initial(&rule, &get("/"), &ctx);
    assert_eq!(evaluation.response.status, 404);
    assert_eq!(evaluation.state_after, "done");
    assert!(evaluation.trace.transitions_fired.is_empty());
}

#[test]
fn unknown_state_is_engine_error() {
    let rule = base_rule();
    let evaluation = run_with(&rule, "ghost", &get("/"));
    is_engine_error(&evaluation, EngineErrorCode::InvariantViolation, "ghost");
    assert_eq!(
        evaluation.response.body,
        b"<h1>500 Internal Error</h1>".to_vec()
    );
}

#[test]
fn missing_response_is_engine_error() {
    let mut rule = base_rule();
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-ABSENT".to_string(),
    };
    let evaluation = run(&rule, &get("/"));
    is_engine_error(&evaluation, EngineErrorCode::InvariantViolation, "start");
    assert_eq!(
        evaluation.response.body,
        b"<h1>500 Internal Error</h1>".to_vec()
    );

    // Reponse de transition absente.
    let mut rule = base_rule();
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-ABSENT", "done", &[])];
    let evaluation = run(&rule, &get("/"));
    is_engine_error(&evaluation, EngineErrorCode::InvariantViolation, "start");
}

// ---------------------------------------------------------------------------
// Captures
// ---------------------------------------------------------------------------

#[test]
fn captures_raw_first_then_selectors_with_budget() {
    let mut rule = base_rule();
    rule.safety.limits.max_capture_bytes = 8;
    rule.safety.limits.max_capture_budget_bytes = 20;
    rule.capture = vec![
        selector(
            "h",
            CaptureFrom::Header,
            None,
            Some("x-token"),
            CaptureEncoding::Utf8Lossy,
            100,
        ),
        target_capture("t", View::Raw, CaptureEncoding::Utf8Lossy, 5),
        selector(
            "q",
            CaptureFrom::Query,
            Some(View::Raw),
            None,
            CaptureEncoding::Utf8Lossy,
            100,
        ),
        selector(
            "z",
            CaptureFrom::Header,
            None,
            Some("x-empty"),
            CaptureEncoding::Base64,
            10,
        ),
    ];
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-OK", "done", &[])];
    let request = Request::structured(
        "GET",
        "/abcdefghij?q=123456789",
        "HTTP/1.1",
        &[("X-Token", "ABCDEFGH"), ("X-Empty", "")],
        b"",
    );
    let raw = request.raw.clone();
    let evaluation = run(&rule, &request);
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );

    let raw_capture = evaluation.raw_capture.clone().unwrap();
    assert_eq!(raw_capture.observed_bytes, raw.len() as u64);
    assert_eq!(raw_capture.stored_bytes, 8);
    assert!(raw_capture.truncated);
    assert_eq!(raw_capture.value, base64url_encode(&raw[..8]));
    assert_eq!(raw_capture.sha256, sha256_hex(&raw));

    // Budget restant : 20 - 8 = 12.
    let reports = &evaluation.captures;
    assert_eq!(reports.len(), 4);
    assert_eq!(
        reports
            .iter()
            .map(|report| report.id.as_str())
            .collect::<Vec<_>>(),
        vec!["h", "t", "q", "z"]
    );

    // h : max_bytes 100 plafonne a max_capture_bytes 8 -> stocke 8, budget restant 4.
    let h = &reports[0];
    assert_eq!(h.text, "ABCDEFGH");
    assert_eq!(h.capture.observed_bytes, 8);
    assert_eq!(h.capture.stored_bytes, 8);
    assert!(!h.capture.truncated);
    assert_eq!(h.capture.encoding, CaptureEncoding::Utf8Lossy);
    assert_eq!(h.capture.value, "ABCDEFGH");
    assert_eq!(h.capture.sha256, sha256_hex(b"ABCDEFGH"));

    // t : max_bytes 5 mais budget restant 4 -> stocke 4, budget restant 0.
    let t = &reports[1];
    assert_eq!(t.text, "/abc");
    assert_eq!(t.capture.observed_bytes, 11);
    assert_eq!(t.capture.stored_bytes, 4);
    assert!(t.capture.truncated);
    assert_eq!(t.capture.sha256, sha256_hex(b"/abcdefghij"));
    assert_eq!(t.capture.value, "/abc");

    // q : budget epuise -> stocke 0, mais SHA-256 des octets observes d'origine.
    let q = &reports[2];
    assert_eq!(q.text, "");
    assert_eq!(q.capture.observed_bytes, 11);
    assert_eq!(q.capture.stored_bytes, 0);
    assert!(q.capture.truncated);
    assert_eq!(q.capture.value, "");
    assert_eq!(q.capture.sha256, sha256_hex(b"q=123456789"));

    // z : observes vides -> non tronque, empreinte du vide.
    let z = &reports[3];
    assert_eq!(z.text, "");
    assert_eq!(z.capture.observed_bytes, 0);
    assert_eq!(z.capture.stored_bytes, 0);
    assert!(!z.capture.truncated);
    assert_eq!(z.capture.value, "");
    assert_eq!(z.capture.sha256, sha256_hex(b""));
    assert_eq!(z.capture.encoding, CaptureEncoding::Base64);
    assert_eq!(z.capture.encoding_name(), "base64url");

    // field_value retrouve les captures par identifiant.
    assert_eq!(evaluation.field_value("t"), Some("/abc"));
    assert_eq!(evaluation.field_value("z"), Some(""));
    assert_eq!(evaluation.field_value("absent"), None);
}

#[test]
fn capture_selector_max_bytes_zero_and_budget_zero() {
    // Budget nul : capture brute et selecteur a zero octet, mais empreintes calculees.
    let mut rule = base_rule();
    rule.safety.limits.max_capture_budget_bytes = 0;
    rule.capture = vec![target_capture(
        "t",
        View::Raw,
        CaptureEncoding::Utf8Lossy,
        64,
    )];
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-OK", "done", &[])];
    let request = get("/abc");
    let raw_len = request.raw.len() as u64;
    let evaluation = run(&rule, &request);
    let report = &evaluation.captures[0];
    assert_eq!(report.capture.stored_bytes, 0);
    assert_eq!(report.capture.observed_bytes, 4);
    assert!(report.capture.truncated);
    assert_eq!(report.text, "");
    assert_eq!(report.capture.sha256, sha256_hex(b"/abc"));
    let raw = evaluation.raw_capture.unwrap();
    assert_eq!(raw.stored_bytes, 0);
    assert_eq!(raw.observed_bytes, raw_len);
    assert!(raw.truncated);
    assert_eq!(raw.sha256, sha256_hex(&request.raw));

    // max_bytes 0 avec observation vide : non tronque.
    let mut rule = base_rule();
    rule.capture = vec![selector(
        "b",
        CaptureFrom::Body,
        Some(View::Raw),
        None,
        CaptureEncoding::Utf8Lossy,
        0,
    )];
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-OK", "done", &[])];
    let evaluation = run(&rule, &get("/"));
    let report = &evaluation.captures[0];
    assert_eq!(report.capture.observed_bytes, 0);
    assert_eq!(report.capture.stored_bytes, 0);
    assert!(!report.capture.truncated);
    assert_eq!(report.capture.sha256, sha256_hex(b""));

    // max_bytes 0 avec observation non vide : tronque.
    let mut rule = base_rule();
    rule.capture = vec![target_capture(
        "t",
        View::Raw,
        CaptureEncoding::Utf8Lossy,
        0,
    )];
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-OK", "done", &[])];
    let evaluation = run(&rule, &get("/"));
    let report = &evaluation.captures[0];
    assert_eq!(report.capture.observed_bytes, 1);
    assert_eq!(report.capture.stored_bytes, 0);
    assert!(report.capture.truncated);
}

#[test]
fn capture_all_sources_and_default_views() {
    let mut rule = base_rule();
    rule.capture = vec![
        selector(
            "m",
            CaptureFrom::Method,
            None,
            None,
            CaptureEncoding::Utf8Lossy,
            64,
        ),
        selector(
            "h",
            CaptureFrom::Header,
            None,
            Some("x-multi"),
            CaptureEncoding::Utf8Lossy,
            64,
        ),
        selector(
            "t_raw",
            CaptureFrom::Target,
            None,
            None,
            CaptureEncoding::Utf8Lossy,
            64,
        ),
        selector(
            "t_dec",
            CaptureFrom::Target,
            Some(View::PctDecodedOnce),
            None,
            CaptureEncoding::Utf8Lossy,
            64,
        ),
        selector(
            "t_norm",
            CaptureFrom::Target,
            Some(View::PctDecodedNormalized),
            None,
            CaptureEncoding::Utf8Lossy,
            64,
        ),
        selector(
            "q_raw",
            CaptureFrom::Query,
            None,
            None,
            CaptureEncoding::Base64,
            64,
        ),
        selector(
            "q_dec",
            CaptureFrom::Query,
            Some(View::PctDecodedOnce),
            None,
            CaptureEncoding::Utf8Lossy,
            64,
        ),
        selector(
            "b_raw",
            CaptureFrom::Body,
            None,
            None,
            CaptureEncoding::Utf8Lossy,
            64,
        ),
        selector(
            "b_dec",
            CaptureFrom::Body,
            Some(View::PctDecodedOnce),
            None,
            CaptureEncoding::Base64,
            64,
        ),
        selector(
            "h_absent",
            CaptureFrom::Header,
            None,
            Some("x-absent"),
            CaptureEncoding::Utf8Lossy,
            64,
        ),
        selector(
            "h_noname",
            CaptureFrom::Header,
            None,
            None,
            CaptureEncoding::Utf8Lossy,
            64,
        ),
    ];
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Post],
        }),
    );
    rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-OK", "done", &[])];
    let body = "a%20b";
    let request = Request::structured(
        "POST",
        "/a%2f%2e%2e/b?x=%41",
        "HTTP/1.1",
        &[
            ("X-Multi", " one "),
            ("Content-Length", "5"),
            ("x-multi", "\ttwo"),
        ],
        body.as_bytes(),
    );
    let evaluation = run(&rule, &request);
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    let texts: Vec<(&str, &str)> = evaluation
        .captures
        .iter()
        .map(|report| (report.id.as_str(), report.text.as_str()))
        .collect();
    assert_eq!(
        texts,
        vec![
            ("m", "POST"),
            ("h", "one\ntwo"),
            ("t_raw", "/a%2f%2e%2e/b"),
            ("t_dec", "/a/../b"),
            ("t_norm", "/b"),
            ("q_raw", "x=%41"),
            ("q_dec", "x=A"),
            ("b_raw", "a%20b"),
            ("b_dec", "a b"),
            ("h_absent", ""),
            ("h_noname", ""),
        ]
    );
    // q_raw est encode en base64url cote capture, mais text reste les octets stockes.
    let q_raw = &evaluation.captures[5];
    assert_eq!(q_raw.capture.encoding, CaptureEncoding::Base64);
    assert_eq!(q_raw.capture.value, base64url_encode(b"x=%41"));
    // b_dec : base64url de "a b" (sans remplissage).
    let b_dec = &evaluation.captures[8];
    assert_eq!(b_dec.capture.value, base64url_encode(b"a b"));
    assert_eq!(b_dec.text, "a b");
}

#[test]
fn capture_handles_invalid_utf8_and_truncation_mid_sequence() {
    let mut rule = base_rule();
    rule.capture = vec![selector(
        "h",
        CaptureFrom::Header,
        None,
        Some("x-bin"),
        CaptureEncoding::Utf8Lossy,
        64,
    )];
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-OK", "done", &[])];
    let request = Request {
        method: b"GET".to_vec(),
        target: b"/".to_vec(),
        version: b"HTTP/1.1".to_vec(),
        headers: vec![RequestHeader {
            name: b"X-Bin".to_vec(),
            value: vec![0xff, 0xfe, b'a'],
        }],
        body: Vec::new(),
        raw: b"RAW".to_vec(),
    };
    let evaluation = run(&rule, &request);
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    let report = &evaluation.captures[0];
    assert_eq!(report.capture.observed_bytes, 3);
    assert_eq!(report.capture.stored_bytes, 3);
    assert!(!report.capture.truncated);
    assert_eq!(report.capture.sha256, sha256_hex(&[0xff, 0xfe, b'a']));
    assert_eq!(report.text, "\u{fffd}\u{fffd}a");
    assert_eq!(report.capture.value, "\u{fffd}\u{fffd}a");

    // Troncature au milieu d'une sequence UTF-8 : le texte remplace, le hash porte sur l'original.
    let mut rule = base_rule();
    rule.capture = vec![selector(
        "h",
        CaptureFrom::Header,
        None,
        Some("x-bin"),
        CaptureEncoding::Utf8Lossy,
        1,
    )];
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-OK", "done", &[])];
    let request = Request {
        method: b"GET".to_vec(),
        target: b"/".to_vec(),
        version: b"HTTP/1.1".to_vec(),
        headers: vec![RequestHeader {
            name: b"X-Bin".to_vec(),
            value: "é".as_bytes().to_vec(),
        }],
        body: Vec::new(),
        raw: b"RAW".to_vec(),
    };
    let evaluation = run(&rule, &request);
    let report = &evaluation.captures[0];
    assert_eq!(report.capture.observed_bytes, 2);
    assert_eq!(report.capture.stored_bytes, 1);
    assert!(report.capture.truncated);
    assert_eq!(report.text, "\u{fffd}");
    assert_eq!(report.capture.sha256, sha256_hex("é".as_bytes()));
}

#[test]
fn captures_absent_when_raw_empty_but_selectors_keep_full_budget() {
    let mut rule = base_rule();
    rule.capture = vec![target_capture(
        "t",
        View::Raw,
        CaptureEncoding::Utf8Lossy,
        64,
    )];
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-OK", "done", &[])];
    let request = Request::structured("GET", "/abc", "HTTP/1.1", &[], b"").with_raw(Vec::new());
    let evaluation = run(&rule, &request);
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    assert_eq!(evaluation.raw_capture, None);
    assert_eq!(evaluation.captures[0].text, "/abc");

    // Budget = 0 : capture brute vide plus selecteur a zero.
    let mut rule = base_rule();
    rule.safety.limits.max_capture_budget_bytes = 0;
    rule.capture = vec![target_capture(
        "t",
        View::Raw,
        CaptureEncoding::Utf8Lossy,
        64,
    )];
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-OK", "done", &[])];
    let request = Request::structured("GET", "/abc", "HTTP/1.1", &[], b"").with_raw(Vec::new());
    let evaluation = run(&rule, &request);
    assert_eq!(evaluation.captures[0].capture.stored_bytes, 0);
    assert!(evaluation.captures[0].capture.truncated);
    assert_eq!(evaluation.captures[0].capture.observed_bytes, 4);
}

#[test]
fn capture_truncation_flag_false_when_exact_fit() {
    let mut rule = base_rule();
    rule.capture = vec![target_capture(
        "t",
        View::Raw,
        CaptureEncoding::Utf8Lossy,
        4,
    )];
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-OK", "done", &[])];
    let exact = run(&rule, &get("/abc"));
    let report = &exact.captures[0];
    assert_eq!(report.capture.observed_bytes, 4);
    assert_eq!(report.capture.stored_bytes, 4);
    assert!(!report.capture.truncated);
    let over = run(&rule, &get("/abcd"));
    let report = &over.captures[0];
    assert_eq!(report.capture.observed_bytes, 5);
    assert_eq!(report.capture.stored_bytes, 4);
    assert!(report.capture.truncated);
}

// ---------------------------------------------------------------------------
// Reponses statiques, gabarits, tables, pages d'erreur
// ---------------------------------------------------------------------------

#[test]
fn static_response_plan_default_headers_and_trace() {
    let mut rule = base_rule();
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition(
        "T-001",
        "start",
        "m",
        "R-OK",
        "done",
        &["EV-HIT"],
    )];
    let evaluation = run(&rule, &get("/"));
    assert_eq!(evaluation.response.status, 200);
    assert_eq!(
        evaluation.response.headers,
        vec![hdr("Server", "Test/1.0"), hdr("Content-Type", "text/plain")]
    );
    assert_eq!(evaluation.response.body, b"hello".to_vec());
    assert_eq!(evaluation.response.delay_ms, 0);
    assert_eq!(evaluation.state_after, "done");
    let trace = &evaluation.trace;
    assert_eq!(trace.matchers_true, ["m".to_string()].into_iter().collect());
    assert_eq!(
        trace.transitions_fired,
        ["T-001".to_string()].into_iter().collect()
    );
    assert_eq!(
        trace.responses_used,
        ["R-OK".to_string()].into_iter().collect()
    );
    assert_eq!(
        trace.events_emitted,
        ["EV-HIT".to_string()].into_iter().collect()
    );
    assert!(trace.error_pages.is_empty());
    assert!(trace.table_entries_hit.is_empty());
    assert!(trace.table_defaults_used.is_empty());
    assert!(trace.bindings_used.is_empty());
    assert_eq!(evaluation.kind(), EventKind::RuleEvent);
    assert_eq!(evaluation.rule_events().len(), 1);
    let emission = &evaluation.rule_events()[0];
    assert_eq!(emission.id, "EV-HIT");
    assert_eq!(emission.event_type, "wt.test.hit");
    assert_eq!(emission.category, EventCategory::Attack);
    assert_eq!(emission.severity, Severity::High);
    assert_eq!(
        emission.attack,
        vec![AttackTechnique {
            framework: "mitre_attack".to_string(),
            technique: "T1190".to_string()
        }]
    );
    assert_eq!(emission.fields, vec!["c1".to_string()]);
}

#[test]
fn static_body_variants_and_invalid_base64() {
    let mut rule = base_rule();
    rule.behavior.responses.insert(
        "R-B64".to_string(),
        Response::Static {
            status: 201,
            headers: vec![hdr("X-B", "1")],
            body: StaticBody::Base64("aGVsbG8=".to_string()),
            delay_ms: None,
        },
    );
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-B64".to_string(),
    };
    let evaluation = run(&rule, &get("/"));
    assert_eq!(evaluation.response.status, 201);
    assert_eq!(evaluation.response.body, b"hello".to_vec());
    assert_eq!(
        evaluation.response.headers,
        vec![hdr("Server", "Test/1.0"), hdr("X-B", "1")]
    );

    rule.behavior.responses.insert(
        "R-B64".to_string(),
        Response::Static {
            status: 200,
            headers: vec![],
            body: StaticBody::Base64("pas!base64".to_string()),
            delay_ms: None,
        },
    );
    let evaluation = run(&rule, &get("/"));
    is_engine_error(&evaluation, EngineErrorCode::InvariantViolation, "start");

    rule.behavior.responses.insert(
        "R-B64".to_string(),
        Response::Static {
            status: 204,
            headers: vec![],
            body: StaticBody::Empty,
            delay_ms: None,
        },
    );
    let evaluation = run(&rule, &get("/"));
    assert_eq!(evaluation.response.status, 204);
    assert!(evaluation.response.body.is_empty());
}

#[test]
fn response_body_limit_boundary() {
    let mut rule = base_rule();
    rule.behavior.responses.insert(
        "R-BIG".to_string(),
        static_response(200, vec![], &"x".repeat(1024), None),
    );
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-BIG".to_string(),
    };
    let evaluation = run(&rule, &get("/"));
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    assert_eq!(evaluation.response.body.len(), 1024);

    rule.behavior.responses.insert(
        "R-BIG".to_string(),
        static_response(200, vec![], &"x".repeat(1025), None),
    );
    let evaluation = run(&rule, &get("/"));
    is_engine_error(&evaluation, EngineErrorCode::InvariantViolation, "start");
    assert_eq!(
        evaluation.response.body,
        b"<h1>500 Internal Error</h1>".to_vec()
    );
}

#[test]
fn template_response_encodings_bindings_and_trace() {
    let mut rule = base_rule();
    rule.capture = vec![
        target_capture("t_html", View::Raw, CaptureEncoding::Utf8Lossy, 64),
        selector(
            "h_json",
            CaptureFrom::Header,
            None,
            Some("user-agent"),
            CaptureEncoding::Utf8Lossy,
            64,
        ),
        selector(
            "q_pct",
            CaptureFrom::Query,
            Some(View::PctDecodedOnce),
            None,
            CaptureEncoding::Utf8Lossy,
            64,
        ),
        selector(
            "m_txt",
            CaptureFrom::Method,
            None,
            None,
            CaptureEncoding::Utf8Lossy,
            64,
        ),
    ];
    let mut bindings = BTreeMap::new();
    bindings.insert(
        "a".to_string(),
        TemplateBinding {
            capture: "t_html".to_string(),
            encode: BindingEncode::Html,
        },
    );
    bindings.insert(
        "b".to_string(),
        TemplateBinding {
            capture: "h_json".to_string(),
            encode: BindingEncode::JsonString,
        },
    );
    bindings.insert(
        "c".to_string(),
        TemplateBinding {
            capture: "q_pct".to_string(),
            encode: BindingEncode::Percent,
        },
    );
    bindings.insert(
        "d".to_string(),
        TemplateBinding {
            capture: "m_txt".to_string(),
            encode: BindingEncode::Text,
        },
    );
    rule.behavior.responses.insert(
        "R-TPL".to_string(),
        Response::Template {
            status: 202,
            headers: vec![hdr("X-Tpl", "yes")],
            body_template: "A={{a}}|B={{b}}|C={{c}}|D={{d}}|{{a}}|literal }} {{tail".to_string(),
            bindings,
            delay_ms: None,
        },
    );
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-TPL".to_string(),
    };
    let request = Request::structured(
        "POST",
        "/a<b>&c?q=%2F%3D%20",
        "HTTP/1.1",
        &[("User-Agent", "UA \"q\" <x> \n\t\\")],
        b"",
    );
    let evaluation = run(&rule, &request);
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    assert_eq!(evaluation.response.status, 202);
    assert_eq!(
        evaluation.response.body,
        "A=/a&lt;b&gt;&amp;c|B=UA \\\"q\\\" <x> \\n\\t\\\\|C=q%3D%2F%3D%20|D=POST|/a&lt;b&gt;&amp;c|literal }} {{tail"
            .as_bytes()
            .to_vec()
    );
    assert_eq!(
        evaluation.response.headers,
        vec![hdr("Server", "Test/1.0"), hdr("X-Tpl", "yes")]
    );
    assert_eq!(
        evaluation.trace.responses_used,
        ["R-TPL".to_string()].into_iter().collect()
    );
    let expected_bindings: std::collections::BTreeSet<(String, String)> = ["a", "b", "c", "d"]
        .into_iter()
        .map(|name| ("R-TPL".to_string(), name.to_string()))
        .collect();
    assert_eq!(evaluation.trace.bindings_used, expected_bindings);
}

#[test]
fn template_errors_are_engine_errors() {
    // Placeholder sans liaison.
    let mut rule = base_rule();
    rule.behavior.responses.insert(
        "R-TPL".to_string(),
        Response::Template {
            status: 200,
            headers: vec![],
            body_template: "x={{p}}".to_string(),
            bindings: BTreeMap::new(),
            delay_ms: None,
        },
    );
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-TPL".to_string(),
    };
    let evaluation = run(&rule, &get("/"));
    is_engine_error(&evaluation, EngineErrorCode::InvariantViolation, "start");

    // Liaison vers une capture absente.
    let mut bindings = BTreeMap::new();
    bindings.insert(
        "p".to_string(),
        TemplateBinding {
            capture: "absent".to_string(),
            encode: BindingEncode::Text,
        },
    );
    rule.behavior.responses.insert(
        "R-TPL".to_string(),
        Response::Template {
            status: 200,
            headers: vec![],
            body_template: "x={{p}}".to_string(),
            bindings,
            delay_ms: None,
        },
    );
    let evaluation = run(&rule, &get("/"));
    is_engine_error(&evaluation, EngineErrorCode::InvariantViolation, "start");
}

#[test]
fn template_without_placeholders_is_copied_verbatim() {
    let mut rule = base_rule();
    rule.behavior.responses.insert(
        "R-TPL".to_string(),
        Response::Template {
            status: 200,
            headers: vec![],
            body_template: "no placeholders {{ here".to_string(),
            bindings: BTreeMap::new(),
            delay_ms: None,
        },
    );
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-TPL".to_string(),
    };
    let evaluation = run(&rule, &get("/"));
    assert_eq!(
        evaluation.response.body,
        b"no placeholders {{ here".to_vec()
    );
    assert!(evaluation.trace.bindings_used.is_empty());
}

#[test]
fn encode_binding_all_encodings() {
    assert_eq!(
        encode_binding("a<b>&\"'", BindingEncode::Html),
        "a&lt;b&gt;&amp;&quot;&#39;"
    );
    assert_eq!(encode_binding("a<b>", BindingEncode::Text), "a<b>");
    assert_eq!(
        encode_binding(
            "q\"b\\c\nd\re\tf\u{08}g\u{0c}h\u{01}i",
            BindingEncode::JsonString
        ),
        "q\\\"b\\\\c\\nd\\re\\tf\\bg\\fh\\u0001i"
    );
    assert_eq!(encode_binding("éü", BindingEncode::JsonString), "éü");
    assert_eq!(
        encode_binding("aZ09-._~ /=?&", BindingEncode::Percent),
        "aZ09-._~%20%2F%3D%3F%26"
    );
    assert_eq!(encode_binding("", BindingEncode::Percent), "");
    assert_eq!(encode_binding("", BindingEncode::Html), "");
    assert_eq!(encode_binding("", BindingEncode::JsonString), "");
}

fn table_rule(
    key_view: View,
    entries: Vec<(&str, Response)>,
    default: Response,
    delay_ms: Option<DelayMs>,
) -> RulePackage {
    let mut rule = base_rule();
    rule.capture = vec![target_capture(
        "key",
        key_view,
        CaptureEncoding::Utf8Lossy,
        64,
    )];
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-TBL", "done", &[])];
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-404".to_string(),
    };
    rule.behavior.responses.insert(
        "R-TBL".to_string(),
        Response::Table {
            key_capture: "key".to_string(),
            match_kind: TableMatch::Exact,
            entries: entries
                .into_iter()
                .map(|(key, response)| TableEntry {
                    key: key.to_string(),
                    response,
                })
                .collect(),
            default: Box::new(default),
            delay_ms,
        },
    );
    rule
}

#[test]
fn table_hit_first_match_and_default() {
    let rule = table_rule(
        View::PctDecodedNormalized,
        vec![
            (
                "/etc/passwd",
                static_response(200, vec![hdr("X-E", "1")], "root", None),
            ),
            ("/etc/hostname", static_response(200, vec![], "host", None)),
            (
                "/etc/passwd",
                static_response(500, vec![], "duplicate", None),
            ),
        ],
        static_response(404, vec![hdr("X-Default", "1")], "missing", None),
        None,
    );
    let first = run(&rule, &get("/cgi-bin/%2e%2e/%2e%2e/etc/passwd"));
    assert_eq!(first.outcome, EvaluationOutcome::Rule { events: vec![] });
    assert_eq!(first.response.status, 200);
    assert_eq!(first.response.body, b"root".to_vec());
    assert_eq!(
        first.response.headers,
        vec![hdr("Server", "Test/1.0"), hdr("X-E", "1")]
    );
    assert_eq!(
        first.trace.table_entries_hit,
        [("R-TBL".to_string(), "/etc/passwd".to_string())]
            .into_iter()
            .collect()
    );
    assert!(first.trace.table_defaults_used.is_empty());
    assert_eq!(
        first.trace.responses_used,
        ["R-TBL".to_string()].into_iter().collect()
    );

    let second = run(&rule, &get("/etc/hostname"));
    assert_eq!(second.response.body, b"host".to_vec());
    assert_eq!(
        second.trace.table_entries_hit,
        [("R-TBL".to_string(), "/etc/hostname".to_string())]
            .into_iter()
            .collect()
    );

    let default = run(&rule, &get("/etc/shadow"));
    assert_eq!(default.outcome, EvaluationOutcome::Rule { events: vec![] });
    assert_eq!(default.response.status, 404);
    assert_eq!(default.response.body, b"missing".to_vec());
    assert_eq!(
        default.response.headers,
        vec![hdr("Server", "Test/1.0"), hdr("X-Default", "1")]
    );
    assert!(default.trace.table_entries_hit.is_empty());
    assert_eq!(
        default.trace.table_defaults_used,
        ["R-TBL".to_string()].into_iter().collect()
    );
    assert_eq!(
        default.trace.responses_used,
        ["R-TBL".to_string()].into_iter().collect()
    );

    // La cle de table vient de la capture configuree (vue normalisee ici).
    let decoded = run(&rule, &get("/etc/passwd"));
    assert_eq!(decoded.response.status, 200);
    assert_eq!(
        decoded.trace.table_entries_hit,
        [("R-TBL".to_string(), "/etc/passwd".to_string())]
            .into_iter()
            .collect()
    );
}

#[test]
fn table_missing_key_capture_is_engine_error() {
    let mut rule = table_rule(
        View::Raw,
        vec![],
        static_response(404, vec![], "x", None),
        None,
    );
    rule.capture = vec![];
    let evaluation = run(&rule, &get("/"));
    is_engine_error(&evaluation, EngineErrorCode::InvariantViolation, "start");
}

#[test]
fn table_delay_overrides_inner_only_when_present() {
    let delay = |min: u64, max: u64| Some(DelayMs { min, max });
    let rule = table_rule(
        View::Raw,
        vec![(
            "/a",
            static_response(200, vec![], "inner-delay", delay(40, 40)),
        )],
        static_response(404, vec![], "default", delay(45, 45)),
        delay(30, 30),
    );
    // Table avec delay_ms : ecrase le delai de l'entree.
    let hit = run(&rule, &get("/a"));
    assert_eq!(hit.response.delay_ms, 30);
    let miss = run(&rule, &get("/b"));
    assert_eq!(miss.response.delay_ms, 30);

    // Table sans delay_ms : conserve le delai de l'entree ou du defaut.
    let rule = table_rule(
        View::Raw,
        vec![(
            "/a",
            static_response(200, vec![], "inner-delay", delay(40, 40)),
        )],
        static_response(404, vec![], "default", delay(45, 45)),
        None,
    );
    assert_eq!(run(&rule, &get("/a")).response.delay_ms, 40);
    assert_eq!(run(&rule, &get("/b")).response.delay_ms, 45);
}

#[test]
fn table_nested_delay_inner_preserved_without_outer_override() {
    let delay = |min: u64, max: u64| Some(DelayMs { min, max });
    let inner = Response::Table {
        key_capture: "key".to_string(),
        match_kind: TableMatch::Exact,
        entries: vec![TableEntry {
            key: "/a".to_string(),
            response: static_response(200, vec![], "deep", delay(40, 40)),
        }],
        default: Box::new(static_response(404, vec![], "inner-default", delay(44, 44))),
        delay_ms: delay(35, 35),
    };
    let rule = table_rule(
        View::Raw,
        vec![("/a", inner)],
        static_response(404, vec![], "outer-default", None),
        None,
    );
    let evaluation = run(&rule, &get("/a"));
    assert_eq!(evaluation.response.status, 200);
    assert_eq!(evaluation.response.body, b"deep".to_vec());
    assert_eq!(evaluation.response.delay_ms, 35);
    // Seule l'entree de la table de premier niveau est tracee.
    assert_eq!(
        evaluation.trace.table_entries_hit,
        [("R-TBL".to_string(), "/a".to_string())]
            .into_iter()
            .collect()
    );
    assert!(evaluation.trace.table_defaults_used.is_empty());
}

#[test]
fn table_nesting_depth_limit() {
    let nested = |depth: usize| {
        let mut rule = base_rule();
        rule.capture = vec![target_capture(
            "c",
            View::Raw,
            CaptureEncoding::Utf8Lossy,
            64,
        )];
        rule.surface.matchers.insert(
            "m".to_string(),
            Matcher::Method(MethodOperand {
                methods: vec![HttpMethod::Get],
            }),
        );
        rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-TOP", "done", &[])];
        rule.behavior.fallback = Fallback {
            emit: vec![],
            respond: "R-404".to_string(),
        };
        let mut current = static_response(200, vec![], "deep", None);
        for _ in 0..depth {
            current = Response::Table {
                key_capture: "c".to_string(),
                match_kind: TableMatch::Exact,
                entries: vec![TableEntry {
                    key: "/".to_string(),
                    response: current,
                }],
                default: Box::new(static_response(404, vec![], "miss", None)),
                delay_ms: None,
            };
        }
        rule.behavior.responses.insert("R-TOP".to_string(), current);
        rule
    };
    // Quatre tables imbriquees : accepte.
    let evaluation = run(&nested(4), &get("/"));
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    assert_eq!(evaluation.response.status, 200);
    assert_eq!(evaluation.response.body, b"deep".to_vec());
    // Cinq tables imbriquees : depasse MAX_RESPONSE_DEPTH (4).
    let evaluation = run(&nested(5), &get("/"));
    is_engine_error(&evaluation, EngineErrorCode::InvariantViolation, "start");
}

#[test]
fn table_inside_entry_does_not_record_inner_trace_bindings_or_table() {
    let mut rule = base_rule();
    rule.capture = vec![
        target_capture("key", View::Raw, CaptureEncoding::Utf8Lossy, 64),
        selector(
            "h",
            CaptureFrom::Header,
            None,
            Some("x-v"),
            CaptureEncoding::Utf8Lossy,
            64,
        ),
    ];
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-TBL", "done", &[])];
    let mut bindings = BTreeMap::new();
    bindings.insert(
        "p".to_string(),
        TemplateBinding {
            capture: "h".to_string(),
            encode: BindingEncode::Text,
        },
    );
    let tpl = Response::Template {
        status: 200,
        headers: vec![],
        body_template: "v={{p}}".to_string(),
        bindings,
        delay_ms: None,
    };
    rule.behavior.responses.insert(
        "R-TBL".to_string(),
        Response::Table {
            key_capture: "key".to_string(),
            match_kind: TableMatch::Exact,
            entries: vec![TableEntry {
                key: "/t".to_string(),
                response: tpl,
            }],
            default: Box::new(static_response(404, vec![], "no", None)),
            delay_ms: None,
        },
    );
    let request = Request::structured("GET", "/t", "HTTP/1.1", &[("X-V", "hi")], b"");
    let evaluation = run(&rule, &request);
    assert_eq!(evaluation.response.body, b"v=hi".to_vec());
    assert_eq!(evaluation.response.status, 200);
    assert_eq!(
        evaluation.trace.table_entries_hit,
        [("R-TBL".to_string(), "/t".to_string())]
            .into_iter()
            .collect()
    );
    assert!(evaluation.trace.bindings_used.is_empty());
    assert_eq!(
        evaluation.trace.responses_used,
        ["R-TBL".to_string()].into_iter().collect()
    );
}

#[test]
fn error_page_response_uses_fingerprint_page_and_env() {
    let mut rule = base_rule();
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-403".to_string(),
    };
    rule.behavior.responses.insert(
        "R-403".to_string(),
        Response::ErrorPage {
            status: 400,
            delay_ms: None,
        },
    );
    let evaluation = run(&rule, &get("/"));
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::Rule { events: vec![] }
    );
    assert_eq!(evaluation.response.status, 400);
    assert_eq!(
        evaluation.response.headers,
        vec![hdr("Server", "Test/1.0"), hdr("Content-Type", "text/html")]
    );
    assert_eq!(
        evaluation.response.body,
        b"<h1>400 Bad Request: decoy.internal:8080</h1>".to_vec()
    );
    assert_eq!(evaluation.response.delay_ms, 0);
    assert_eq!(evaluation.trace.error_pages, [400u16].into_iter().collect());
    assert_eq!(
        evaluation.trace.responses_used,
        ["R-403".to_string()].into_iter().collect()
    );
    // state_after inchange (repli).
    assert_eq!(evaluation.state_after, "start");

    // Page absente du profil d'empreinte -> erreur interne.
    rule.behavior.responses.insert(
        "R-403".to_string(),
        Response::ErrorPage {
            status: 418,
            delay_ms: None,
        },
    );
    let evaluation = run(&rule, &get("/"));
    is_engine_error(&evaluation, EngineErrorCode::InvariantViolation, "start");
    assert_eq!(
        evaluation.response.body,
        b"<h1>500 Internal Error</h1>".to_vec()
    );
    assert_eq!(evaluation.trace.error_pages, [500u16].into_iter().collect());
}

#[test]
fn error_page_response_delay_is_applied() {
    let mut rule = base_rule();
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-EP".to_string(),
    };
    rule.behavior.responses.insert(
        "R-EP".to_string(),
        Response::ErrorPage {
            status: 404,
            delay_ms: Some(DelayMs { min: 25, max: 25 }),
        },
    );
    let evaluation = run(&rule, &get("/"));
    assert_eq!(evaluation.response.status, 404);
    assert_eq!(evaluation.response.body, b"<h1>404 Not Found</h1>".to_vec());
    assert_eq!(evaluation.response.delay_ms, 25);
}

// ---------------------------------------------------------------------------
// Evenements
// ---------------------------------------------------------------------------

#[test]
fn emission_order_follows_emit_list_and_trace_records_ids() {
    let mut rule = base_rule();
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition(
        "T-001",
        "start",
        "m",
        "R-OK",
        "done",
        &["EV-UNMATCHED", "EV-HIT"],
    )];
    let evaluation = run(&rule, &get("/"));
    let events = evaluation.rule_events();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].id, "EV-UNMATCHED");
    assert_eq!(events[0].event_type, "wt.test.unmatched");
    assert_eq!(events[0].category, EventCategory::Probe);
    assert_eq!(events[0].severity, Severity::Low);
    assert_eq!(events[1].id, "EV-HIT");
    assert_eq!(events[1].event_type, "wt.test.hit");
    assert_eq!(
        evaluation.trace.events_emitted,
        ["EV-HIT".to_string(), "EV-UNMATCHED".to_string()]
            .into_iter()
            .collect()
    );

    // Repli : emet EV-UNMATCHED declare dans le repli.
    let fallback = run(
        &matcher_rule(Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        })),
        &Request::structured("POST", "/", "HTTP/1.1", &[], b""),
    );
    assert!(fallback.rule_events().is_empty());
    let mut rule = base_rule();
    rule.behavior.fallback = Fallback {
        emit: vec!["EV-UNMATCHED".to_string()],
        respond: "R-404".to_string(),
    };
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Post],
        }),
    );
    rule.behavior.transitions = vec![transition("T-001", "start", "m", "R-OK", "done", &[])];
    let fallback = run(&rule, &get("/"));
    assert_eq!(fallback.rule_events().len(), 1);
    assert_eq!(fallback.rule_events()[0].id, "EV-UNMATCHED");
    assert_eq!(
        fallback.trace.events_emitted,
        ["EV-UNMATCHED".to_string()].into_iter().collect()
    );
}

#[test]
fn missing_telemetry_event_is_engine_error() {
    let mut rule = base_rule();
    rule.behavior.fallback = Fallback {
        emit: vec!["EV-ABSENT".to_string()],
        respond: "R-404".to_string(),
    };
    let evaluation = run(&rule, &get("/"));
    is_engine_error(&evaluation, EngineErrorCode::InvariantViolation, "start");
    // La trace d'erreur est vierge : l'emission partielle n'est pas exposee.
    assert!(evaluation.trace.events_emitted.is_empty());
    assert!(evaluation.trace.responses_used.is_empty());
    assert_eq!(evaluation.trace.error_pages, [500u16].into_iter().collect());
}

// ---------------------------------------------------------------------------
// Delais (tirage deterministe, plafonds, engagement)
// ---------------------------------------------------------------------------

#[test]
fn delay_none_or_zero_max_is_zero() {
    let rule = base_rule();
    assert_eq!(run(&rule, &get("/")).response.delay_ms, 0);
    let mut rule = base_rule();
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-D".to_string(),
    };
    rule.behavior.responses.insert(
        "R-D".to_string(),
        static_response(200, vec![], "d", Some(DelayMs { min: 0, max: 0 })),
    );
    assert_eq!(run(&rule, &get("/")).response.delay_ms, 0);
}

#[test]
fn delay_single_value_is_deterministic() {
    let mut rule = base_rule();
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-D".to_string(),
    };
    rule.behavior.responses.insert(
        "R-D".to_string(),
        static_response(200, vec![], "d", Some(DelayMs { min: 7, max: 7 })),
    );
    for delay_seed in [[0u8; 32], [1u8; 32], [255u8; 32]] {
        assert_eq!(run_seed(&rule, &get("/"), delay_seed).response.delay_ms, 7);
    }
    // min > max : les bornes se resserrent sur max.
    rule.behavior.responses.insert(
        "R-D".to_string(),
        static_response(200, vec![], "d", Some(DelayMs { min: 50, max: 10 })),
    );
    assert_eq!(run(&rule, &get("/")).response.delay_ms, 10);
}

#[test]
fn delay_draw_matches_chacha12_golden() {
    let mut rule = base_rule();
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-D".to_string(),
    };
    for (min, max) in [(0u64, 100u64), (10, 99), (5, 6), (0, 1), (1, 100)] {
        rule.behavior.responses.insert(
            "R-D".to_string(),
            static_response(200, vec![], "d", Some(DelayMs { min, max })),
        );
        let expected = expected_draw(seed(), min, max);
        let first = run(&rule, &get("/"));
        let second = run(&rule, &get("/"));
        assert_eq!(
            first.response.delay_ms, expected,
            "intervalle [{min}, {max}]"
        );
        assert_eq!(first, second);
        assert!(first.response.delay_ms >= min && first.response.delay_ms <= max);
    }
}

#[test]
fn delay_seed_changes_draw() {
    let mut rule = base_rule();
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-D".to_string(),
    };
    rule.behavior.responses.insert(
        "R-D".to_string(),
        static_response(200, vec![], "d", Some(DelayMs { min: 0, max: 1000 })),
    );
    let seed_a = [1u8; 32];
    let seed_b = [2u8; 32];
    let a = run_seed(&rule, &get("/"), seed_a);
    let b = run_seed(&rule, &get("/"), seed_b);
    assert_eq!(a.response.delay_ms, expected_draw(seed_a, 0, 100));
    assert_eq!(b.response.delay_ms, expected_draw(seed_b, 0, 100));
    assert_ne!(a.response.delay_ms, b.response.delay_ms);
    assert_eq!(
        a.response.delay_ms,
        run_seed(&rule, &get("/"), seed_a).response.delay_ms
    );
}

#[test]
fn delay_clamped_by_max_delay_ms_and_capped_at_ten_seconds() {
    let mut rule = base_rule();
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-D".to_string(),
    };
    rule.behavior.responses.insert(
        "R-D".to_string(),
        static_response(200, vec![], "d", Some(DelayMs { min: 0, max: 500 })),
    );
    // max_delay_ms = 100 : tirage dans [0, 100].
    let evaluation = run(&rule, &get("/"));
    assert_eq!(evaluation.response.delay_ms, expected_draw(seed(), 0, 100));
    assert!(evaluation.response.delay_ms <= 100);

    // min au-dessus du plafond : high = low = 100.
    rule.behavior.responses.insert(
        "R-D".to_string(),
        static_response(200, vec![], "d", Some(DelayMs { min: 250, max: 500 })),
    );
    assert_eq!(run(&rule, &get("/")).response.delay_ms, 100);

    // max_delay_ms = 0 : tout delai est ramene a 0.
    rule.safety.limits.max_delay_ms = 0;
    rule.behavior.responses.insert(
        "R-D".to_string(),
        static_response(200, vec![], "d", Some(DelayMs { min: 5, max: 50 })),
    );
    assert_eq!(run(&rule, &get("/")).response.delay_ms, 0);

    // max_delay_ms au-dela de 10000 : plafonne a 10000.
    let mut rule = base_rule();
    rule.safety.limits.max_delay_ms = 99_999;
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-D".to_string(),
    };
    rule.behavior.responses.insert(
        "R-D".to_string(),
        static_response(
            200,
            vec![],
            "d",
            Some(DelayMs {
                min: 0,
                max: 50_000,
            }),
        ),
    );
    let evaluation = run(&rule, &get("/"));
    assert_eq!(
        evaluation.response.delay_ms,
        expected_draw(seed(), 0, 10_000)
    );
    assert!(evaluation.response.delay_ms <= 10_000);
}

#[test]
fn engagement_clamps_delay_to_per_request_budget() {
    let mut rule = base_rule();
    rule.behavior.fallback = Fallback {
        emit: vec![],
        respond: "R-D".to_string(),
    };
    rule.behavior.responses.insert(
        "R-D".to_string(),
        static_response(200, vec![], "d", Some(DelayMs { min: 50, max: 50 })),
    );
    rule.engagement = Some(Engagement {
        tarpit: Tarpit {
            per_request_budget_ms: 30,
            per_session_budget_ms: 10,
        },
        canaries: None,
    });
    // 30 < 50 : le budget par requete plafonne ; le budget de session n'a pas d'effet runtime en M0.
    assert_eq!(run(&rule, &get("/")).response.delay_ms, 30);

    rule.behavior.responses.insert(
        "R-D".to_string(),
        static_response(200, vec![], "d", Some(DelayMs { min: 20, max: 20 })),
    );
    assert_eq!(run(&rule, &get("/")).response.delay_ms, 20);

    rule.engagement = Some(Engagement {
        tarpit: Tarpit {
            per_request_budget_ms: 0,
            per_session_budget_ms: 100,
        },
        canaries: None,
    });
    assert_eq!(run(&rule, &get("/")).response.delay_ms, 0);
}

#[test]
fn delay_is_deterministic_for_identical_inputs() {
    let mut rule = base_rule();
    rule.capture = vec![target_capture(
        "t",
        View::Raw,
        CaptureEncoding::Utf8Lossy,
        64,
    )];
    rule.surface.matchers.insert(
        "m".to_string(),
        Matcher::Method(MethodOperand {
            methods: vec![HttpMethod::Get],
        }),
    );
    rule.behavior.transitions = vec![transition(
        "T-001",
        "start",
        "m",
        "R-OK",
        "done",
        &["EV-HIT"],
    )];
    rule.behavior.responses.insert(
        "R-OK".to_string(),
        static_response(200, vec![], "hello", Some(DelayMs { min: 1, max: 90 })),
    );
    let first = run(&rule, &get("/x"));
    let second = run(&rule, &get("/x"));
    assert_eq!(first, second);
    assert_eq!(first.response.delay_ms, expected_draw(seed(), 1, 90));
}

// ---------------------------------------------------------------------------
// Projection directe (complement)
// ---------------------------------------------------------------------------

#[test]
fn project_bytes_consumes_budget_and_encodes() {
    let mut budget = 5u64;
    let capture = project_bytes(b"abcdefgh", CaptureEncoding::Base64, 10, &mut budget);
    assert_eq!(capture.stored_bytes, 5);
    assert_eq!(capture.observed_bytes, 8);
    assert!(capture.truncated);
    assert_eq!(capture.value, base64url_encode(b"abcde"));
    assert_eq!(capture.sha256, sha256_hex(b"abcdefgh"));
    assert_eq!(budget, 0);
    let second = project_bytes(b"xyz", CaptureEncoding::Utf8Lossy, 10, &mut budget);
    assert_eq!(second.stored_bytes, 0);
    assert_eq!(second.observed_bytes, 3);
    assert!(second.truncated);
    assert_eq!(second.value, "");
    assert_eq!(second.sha256, sha256_hex(b"xyz"));
}
