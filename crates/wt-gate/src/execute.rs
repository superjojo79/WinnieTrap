//! Execution deterministe des tests embarques contre l'interpreteur pur de
//! `wt-core` et mesure de couverture D26.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use wt_core::{
    EvalContext, Evaluation, EvaluationOutcome, RawRequest, RenderEnv, Request, RequestHeader,
    ResponsePlan, RulePackage, RuleTest, StructuredRequest, TestKind, TestRequest, Trace,
    base64_standard_decode, evaluate, evaluate_initial, request_from_structured, sha256_hex,
};
use wt_fingerprint::{
    ConnectionPolicy, HttpVersion, RenderOptions, default_resource_plan, render_response,
};

use crate::error::Diagnostic;
use crate::semantic::HONEYPOT_MARKERS;

/// Date HTTP fixe et deterministe pour le rendu des reponses.
pub const FIXED_DATE_IMF: &str = "Thu, 01 Jan 1970 00:00:00 GMT";
/// Graine deterministe de tirage des delais.
pub const FIXED_DELAY_SEED: [u8; 32] = [0u8; 32];

/// Resultat d'execution d'un test embarque.
#[derive(Debug, Clone, Serialize)]
pub struct TestResult {
    /// Identifiant du test.
    pub id: String,
    /// Nature du test.
    pub kind: String,
    /// Succes.
    pub ok: bool,
    /// Statut effectif de la reponse.
    pub status: Option<u16>,
    /// Statut attendu.
    pub expected_status: u16,
    /// Type de resultat (rule, input_error, engine_error).
    pub outcome: String,
    /// Diagnostics.
    pub diagnostics: Vec<Diagnostic>,
}

/// Couverture d'une page d'erreur.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorPageCoverage {
    /// Page couverte.
    pub covered: bool,
    /// Sources de couverture (rule_test, engine_conformance).
    pub sources: Vec<String>,
}

/// Sonde de conformite moteur.
#[derive(Debug, Clone, Serialize)]
pub struct ConformanceCheck {
    /// Nom du chemin sonde.
    pub probe: String,
    /// Statut effectif.
    pub status: u16,
    /// Statut attendu.
    pub expected_status: u16,
    /// Succes.
    pub ok: bool,
}

/// Rapport de couverture D26 mesure a l'execution.
#[derive(Debug, Clone, Serialize)]
pub struct CoverageReport {
    /// Couverture complete.
    pub complete: bool,
    /// Elements manquants.
    pub missing: Vec<String>,
    /// Occurrences par kind.
    pub kinds: BTreeMap<String, u64>,
    /// Matchers exerces (matchers_true).
    pub matchers_exercised: BTreeMap<String, u64>,
    /// Matchers references par des transitions (exiges).
    pub matchers_required: Vec<String>,
    /// Transitions exercees.
    pub transitions_exercised: BTreeMap<String, u64>,
    /// HappyPath par transition.
    pub happy_path_per_transition: BTreeMap<String, u64>,
    /// Reponses exercees.
    pub responses_exercised: BTreeMap<String, u64>,
    /// Entrees de table exercees (`response/cle`).
    pub table_entries_exercised: Vec<String>,
    /// Replis de table exerces.
    pub table_defaults_exercised: Vec<String>,
    /// Liaisons de gabarit exercees (`response/placeholder`).
    pub bindings_exercised: Vec<String>,
    /// Evenements exerces.
    pub events_exercised: BTreeMap<String, u64>,
    /// Pages d'erreur et sources.
    pub error_pages: BTreeMap<String, ErrorPageCoverage>,
    /// Sondes de conformite executees.
    pub conformance: Vec<ConformanceCheck>,
    /// Test error_path avec reponse neutre 400 ou 404.
    pub error_path_neutral: bool,
    /// Test boundaries present.
    pub boundaries_present: bool,
    /// Test fingerprint verifiant en-tetes et version.
    pub fingerprint_verified: bool,
}

/// Resultat complet de l'execution des tests.
#[derive(Debug, Clone, Serialize)]
pub struct ExecutionReport {
    /// Nombre de tests executes.
    pub executed: usize,
    /// Nombre de tests verts.
    pub passed: usize,
    /// Nombre de tests rouges.
    pub failed: usize,
    /// Resultats individuels.
    pub results: Vec<TestResult>,
    /// Couverture D26.
    pub coverage: CoverageReport,
    /// Diagnostics globaux (conformite moteur).
    pub diagnostics: Vec<Diagnostic>,
}

fn kind_name(kind: TestKind) -> &'static str {
    match kind {
        TestKind::HappyPath => "happy_path",
        TestKind::ErrorPath => "error_path",
        TestKind::Boundaries => "boundaries",
        TestKind::Fingerprint => "fingerprint",
    }
}

fn bump_count(map: &mut BTreeMap<String, u64>, key: &str) {
    let entry = map.entry(key.to_owned()).or_insert(0);
    *entry = entry.saturating_add(1);
}

fn raw_request_to_wire(raw: &[u8]) -> Request {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut parsed = httparse::Request::new(&mut headers);
    match parsed.parse(raw) {
        Ok(httparse::Status::Complete(consumed)) => {
            let method = parsed.method.unwrap_or("").as_bytes().to_vec();
            let target = parsed.path.unwrap_or("").as_bytes().to_vec();
            let version = match parsed.version {
                Some(minor) => format!("HTTP/1.{minor}").into_bytes(),
                None => Vec::new(),
            };
            let parsed_headers: Vec<RequestHeader> = parsed
                .headers
                .iter()
                .map(|header| RequestHeader {
                    name: header.name.as_bytes().to_vec(),
                    value: header.value.to_vec(),
                })
                .collect();
            let body = raw.get(consumed..).unwrap_or(&[]).to_vec();
            Request {
                method,
                target,
                version,
                headers: parsed_headers,
                body,
                raw: raw.to_vec(),
            }
        }
        // Analyse partielle ou en erreur : requete volontairement vide, seuls
        // les octets bruts sont conserves pour que wt-core classe en
        // MalformedRequest (400) sans interpreter aucun objet de regle.
        Ok(httparse::Status::Partial) | Err(_) => Request {
            method: Vec::new(),
            target: Vec::new(),
            version: Vec::new(),
            headers: Vec::new(),
            body: Vec::new(),
            raw: raw.to_vec(),
        },
    }
}

/// Construit la requete d'un test ; documente le traitement des requetes brutes.
pub fn build_test_request(test: &RuleTest) -> Result<Request, Diagnostic> {
    match &test.request {
        TestRequest::Structured(structured) => structured_to_request(structured),
        TestRequest::Raw(raw) => raw_to_request(raw),
    }
}

fn structured_to_request(structured: &StructuredRequest) -> Result<Request, Diagnostic> {
    request_from_structured(structured).map_err(|error| {
        Diagnostic::new(
            "E_TEST_REQUEST",
            "request",
            format!("construction de requete impossible: {error}"),
        )
    })
}

fn raw_to_request(raw: &RawRequest) -> Result<Request, Diagnostic> {
    let decoded = base64_standard_decode(&raw.raw_b64).map_err(|error| {
        Diagnostic::new(
            "E_TEST_REQUEST",
            "request.raw_b64",
            format!("base64 brut invalide: {error}"),
        )
    })?;
    Ok(raw_request_to_wire(&decoded))
}

fn normalized_plan_with_default_resource(
    rule: &RulePackage,
    request: &Request,
) -> Option<ResponsePlan> {
    default_resource_plan(rule, &request.method, &request.target)
        .ok()
        .flatten()
}

fn effective_trace(trace: &Trace, default_resource: bool) -> Trace {
    if !default_resource {
        return trace.clone();
    }
    Trace {
        events_emitted: trace.events_emitted.clone(),
        ..Trace::default()
    }
}

fn header_present(plan: &ResponsePlan, name: &str, value: &str) -> bool {
    if plan
        .headers
        .iter()
        .any(|header| header.name.eq_ignore_ascii_case(name) && header.value == value)
    {
        return true;
    }
    match name.to_ascii_lowercase().as_str() {
        "content-length" => value == plan.body.len().to_string(),
        "connection" => value.eq_ignore_ascii_case("close"),
        "date" => value == FIXED_DATE_IMF,
        _ => false,
    }
}

fn header_exact_match(plan: &ResponsePlan, pairs: &[(String, String)]) -> bool {
    if plan.headers.len() != pairs.len() {
        return false;
    }
    plan.headers
        .iter()
        .zip(pairs.iter())
        .all(|(actual, (name, value))| {
            actual.name.eq_ignore_ascii_case(name) && actual.value == *value
        })
}

fn check_response_expectations(
    plain: &ResponsePlan,
    test: &RuleTest,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let expected = &test.expect.response;
    if plain.status != expected.status {
        diagnostics.push(
            Diagnostic::new(
                "E_TEST_STATUS",
                "expect.response.status",
                format!(
                    "statut attendu {}, obtenu {}",
                    expected.status, plain.status
                ),
            )
            .with_values(
                Some(&expected.status.to_string()),
                Some(&plain.status.to_string()),
            ),
        );
    }
    if let Some(contain) = &expected.headers_contain {
        for (name, value) in contain {
            if !header_present(plain, name, value) {
                diagnostics.push(
                    Diagnostic::new(
                        "E_TEST_HEADER",
                        "expect.response.headers_contain",
                        format!("en-tete attendu absent: {name}: {value}"),
                    )
                    .with_values(Some(&format!("{name}: {value}")), Some("absent")),
                );
            }
        }
    }
    if let Some(exact) = &expected.headers_exact
        && !header_exact_match(plain, exact)
    {
        diagnostics.push(Diagnostic::new(
            "E_TEST_HEADER",
            "expect.response.headers_exact",
            "liste exacte d'en-tetes divergente",
        ));
    }
    if let Some(contains) = &expected.body_contains {
        let body_text = String::from_utf8_lossy(&plain.body);
        for needle in contains {
            if !body_text.contains(needle) {
                diagnostics.push(Diagnostic::new(
                    "E_TEST_BODY",
                    "expect.response.body_contains",
                    format!("sous-chaine absente du corps: {needle}"),
                ));
            }
        }
    }
    if let Some(equals) = &expected.body_equals
        && plain.body.as_slice() != equals.as_bytes()
    {
        diagnostics.push(Diagnostic::new(
            "E_TEST_BODY",
            "expect.response.body_equals",
            "corps different de body_equals",
        ));
    }
    if let Some(hash) = &expected.body_sha256 {
        let actual = sha256_hex(&plain.body);
        if &actual != hash {
            diagnostics.push(
                Diagnostic::new(
                    "E_TEST_BODY",
                    "expect.response.body_sha256",
                    "SHA-256 du corps different",
                )
                .with_values(Some(hash), Some(&actual)),
            );
        }
    }
}

fn check_events(evaluation: &Evaluation, test: &RuleTest, diagnostics: &mut Vec<Diagnostic>) {
    let emissions = evaluation.rule_events();
    let mut actual_counts: BTreeMap<String, u64> = BTreeMap::new();
    for emission in emissions {
        bump_count(&mut actual_counts, &emission.event_type);
    }
    let mut expected_counts: BTreeMap<String, u64> = BTreeMap::new();
    for expected in &test.expect.events {
        expected_counts.insert(expected.event_type.clone(), expected.count);
        let count = actual_counts
            .get(&expected.event_type)
            .copied()
            .unwrap_or(0);
        if count != expected.count {
            diagnostics.push(
                Diagnostic::new(
                    "E_TEST_EVENT",
                    "expect.events",
                    format!(
                        "nombre d'evenements {} different: attendu {}, obtenu {}",
                        expected.event_type, expected.count, count
                    ),
                )
                .with_values(Some(&expected.count.to_string()), Some(&count.to_string())),
            );
        }
        if let Some(fields) = &expected.fields {
            let declared_emission = emissions
                .iter()
                .find(|emission| emission.event_type == expected.event_type);
            for (field, expected_value) in fields {
                if let Some(emission) = declared_emission
                    && !emission.fields.iter().any(|declared| declared == field)
                {
                    diagnostics.push(Diagnostic::new(
                        "E_TEST_EVENT",
                        "expect.events.fields",
                        format!(
                            "champ {field} non declare par l'evenement {}",
                            expected.event_type
                        ),
                    ));
                }
                match evaluation.field_value(field) {
                    Some(actual) if actual == expected_value => {}
                    Some(actual) => diagnostics.push(
                        Diagnostic::new(
                            "E_TEST_EVENT",
                            "expect.events.fields",
                            format!(
                                "valeur du champ {field} differente pour {}",
                                expected.event_type
                            ),
                        )
                        .with_values(Some(expected_value), Some(actual)),
                    ),
                    None => diagnostics.push(Diagnostic::new(
                        "E_TEST_EVENT",
                        "expect.events.fields",
                        format!("capture absente pour le champ {field}"),
                    )),
                }
            }
        }
    }
    for (event_type, count) in &actual_counts {
        if !expected_counts.contains_key(event_type) {
            diagnostics.push(Diagnostic::new(
                "E_TEST_EVENT",
                "expect.events",
                format!("evenement inattendu emis: {event_type} x{count}"),
            ));
        }
    }
}

fn check_covers(declared: &wt_core::TestCovers, trace: &Trace, diagnostics: &mut Vec<Diagnostic>) {
    let declared_matchers: BTreeSet<&str> = declared.matchers.iter().map(String::as_str).collect();
    let actual_matchers: BTreeSet<&str> = trace.matchers_true.iter().map(String::as_str).collect();
    if declared_matchers != actual_matchers {
        diagnostics.push(Diagnostic::new(
            "E_TEST_COVERS",
            "covers.matchers",
            format!(
                "covers.matchers incoherent: declare {:?}, exerce {:?}",
                declared.matchers, trace.matchers_true
            ),
        ));
    }
    let declared_transitions: BTreeSet<&str> =
        declared.transitions.iter().map(String::as_str).collect();
    let actual_transitions: BTreeSet<&str> =
        trace.transitions_fired.iter().map(String::as_str).collect();
    if declared_transitions != actual_transitions {
        diagnostics.push(Diagnostic::new(
            "E_TEST_COVERS",
            "covers.transitions",
            format!(
                "covers.transitions incoherent: declare {:?}, exerce {:?}",
                declared.transitions, trace.transitions_fired
            ),
        ));
    }
    let declared_responses: BTreeSet<&str> =
        declared.responses.iter().map(String::as_str).collect();
    let actual_responses: BTreeSet<&str> =
        trace.responses_used.iter().map(String::as_str).collect();
    if declared_responses != actual_responses {
        diagnostics.push(Diagnostic::new(
            "E_TEST_COVERS",
            "covers.responses",
            format!(
                "covers.responses incoherent: declare {:?}, exerce {:?}",
                declared.responses, trace.responses_used
            ),
        ));
    }
}

fn request_http_version(request: &Request) -> HttpVersion {
    if request.version.as_slice() == b"HTTP/1.0" {
        HttpVersion::Http10
    } else {
        HttpVersion::Http11
    }
}

fn is_head_request(request: &Request) -> bool {
    request.method.as_slice() == b"HEAD"
}
fn execute_single(
    rule: &RulePackage,
    test: &RuleTest,
    ctx: &EvalContext<'_>,
) -> (TestResult, Option<u16>, Option<Trace>, Option<Evaluation>) {
    let mut diagnostics = Vec::new();
    let request = match build_test_request(test) {
        Ok(request) => request,
        Err(diagnostic) => {
            let result = TestResult {
                id: test.id.clone(),
                kind: kind_name(test.kind).to_owned(),
                ok: false,
                status: None,
                expected_status: test.expect.response.status,
                outcome: "request_build_error".to_owned(),
                diagnostics: vec![diagnostic],
            };
            return (result, None, None, None);
        }
    };
    let evaluation = evaluate_initial(rule, &request, ctx);
    let default_resource = matches!(evaluation.outcome, EvaluationOutcome::Rule { .. })
        && normalized_plan_with_default_resource(rule, &request).is_some();
    let trace = effective_trace(&evaluation.trace, default_resource);
    let plain = if default_resource {
        match normalized_plan_with_default_resource(rule, &request) {
            Some(plan) => plan,
            None => evaluation.response.clone(),
        }
    } else {
        evaluation.response.clone()
    };
    let outcome_name = match &evaluation.outcome {
        EvaluationOutcome::Rule { .. } => "rule",
        EvaluationOutcome::InputError { .. } => "input_error",
        EvaluationOutcome::EngineError { .. } => "engine_error",
    };
    check_response_expectations(&plain, test, &mut diagnostics);
    check_events(&evaluation, test, &mut diagnostics);
    check_covers(&test.covers, &trace, &mut diagnostics);

    let options = RenderOptions {
        date_imf_fixdate: FIXED_DATE_IMF,
        version: request_http_version(&request),
        connection: ConnectionPolicy::Close,
        head_only: is_head_request(&request),
    };
    if let Err(error) = render_response(&plain, &options) {
        diagnostics.push(Diagnostic::new(
            "E_TEST_RENDER",
            "response",
            format!("rendu wt-fingerprint refuse: {error}"),
        ));
    }
    let input_error = evaluation.input_error().is_some();
    if input_error && !test.covers.matchers.is_empty() {
        diagnostics.push(Diagnostic::new(
            "E_TEST_COVERS",
            "covers",
            "un cas court-circuite par le moteur doit avoir des covers vides",
        ));
    }
    if input_error && !test.covers.transitions.is_empty() {
        diagnostics.push(Diagnostic::new(
            "E_TEST_COVERS",
            "covers",
            "un cas court-circuite par le moteur doit avoir des covers vides",
        ));
    }
    if input_error && !test.covers.responses.is_empty() {
        diagnostics.push(Diagnostic::new(
            "E_TEST_COVERS",
            "covers",
            "un cas court-circuite par le moteur doit avoir des covers vides",
        ));
    }
    let ok = diagnostics.is_empty();
    let result = TestResult {
        id: test.id.clone(),
        kind: kind_name(test.kind).to_owned(),
        ok,
        status: Some(plain.status),
        expected_status: test.expect.response.status,
        outcome: outcome_name.to_owned(),
        diagnostics,
    };
    (result, Some(plain.status), Some(trace), Some(evaluation))
}

fn run_conformance(
    rule: &RulePackage,
    env: &RenderEnv,
    diagnostics: &mut Vec<Diagnostic>,
) -> (Vec<ConformanceCheck>, BTreeSet<u16>) {
    let mut checks = Vec::new();
    let mut pages = BTreeSet::new();
    let ctx = EvalContext {
        env,
        delay_seed: FIXED_DELAY_SEED,
    };
    let valid = Request::structured("GET", "/", "HTTP/1.1", &[], &[]);
    let malformed = Request {
        method: Vec::new(),
        target: b"/".to_vec(),
        version: b"HTTP/1.1".to_vec(),
        headers: Vec::new(),
        body: Vec::new(),
        raw: b"BAD\r\n\r\n".to_vec(),
    };
    let mut many_headers: Vec<(&str, &str)> = Vec::new();
    let header_count = usize::try_from(rule.safety.limits.max_header_count)
        .unwrap_or(usize::MAX)
        .saturating_add(1);
    for index in 0..header_count {
        let _ = index;
        many_headers.push(("X-Probe", "v"));
    }
    let too_many_headers = Request::structured("GET", "/", "HTTP/1.1", &many_headers, &[]);
    let bad_version = Request::structured("GET", "/", "HTTP/9.9", &[], &[]);
    let unsupported_method = Request::structured("FOO", "/", "HTTP/1.1", &[], &[]);
    let probes: [(&str, &Request, u16, bool); 5] = [
        ("malformed_400", &malformed, 400, false),
        ("headers_431", &too_many_headers, 431, false),
        ("version_505", &bad_version, 505, false),
        ("method_501", &unsupported_method, 501, false),
        ("fail_closed_500", &valid, 500, true),
    ];
    for (probe, request, expected_status, unknown_state) in probes {
        let evaluation = if unknown_state {
            evaluate(rule, "__etat_inconnu_wt_gate__", request, &ctx)
        } else {
            evaluate_initial(rule, request, &ctx)
        };
        let status = evaluation.response.status;
        let ok = status == expected_status;
        if !ok {
            diagnostics.push(Diagnostic::new(
                "E_TEST_CONFORMANCE",
                probe,
                format!(
                    "sonde de conformite {probe}: statut attendu {expected_status}, obtenu {status}"
                ),
            ));
        }
        if ok {
            for page in &evaluation.trace.error_pages {
                pages.insert(*page);
            }
        }
        checks.push(ConformanceCheck {
            probe: probe.to_owned(),
            status,
            expected_status,
            ok,
        });
    }
    (checks, pages)
}

fn contains_version(rule: &RulePackage, text: &str) -> bool {
    rule.fingerprint
        .version_strings
        .iter()
        .any(|version| !version.is_empty() && text.contains(version))
}

fn fingerprint_test_verifies(rule: &RulePackage, test: &RuleTest) -> bool {
    let expected = &test.expect.response;
    let header_pairs: Vec<&(String, String)> = expected
        .headers_contain
        .iter()
        .flatten()
        .chain(expected.headers_exact.iter().flatten())
        .collect();
    let header_ok = !header_pairs.is_empty();
    let version_in_header = header_pairs
        .iter()
        .any(|(_, value)| contains_version(rule, value));
    let version_in_body = expected
        .body_contains
        .iter()
        .flatten()
        .any(|text| contains_version(rule, text))
        || expected
            .body_equals
            .as_deref()
            .is_some_and(|text| contains_version(rule, text));
    header_ok && (version_in_header || version_in_body)
}

/// Execute tous les tests embarques et calcule la couverture D26.
pub fn execute_tests(rule: &RulePackage, env: &RenderEnv) -> ExecutionReport {
    let ctx = EvalContext {
        env,
        delay_seed: FIXED_DELAY_SEED,
    };
    let mut results = Vec::new();
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut kinds: BTreeMap<String, u64> = BTreeMap::new();
    let mut matchers_exercised: BTreeMap<String, u64> = BTreeMap::new();
    let mut transitions_exercised: BTreeMap<String, u64> = BTreeMap::new();
    let mut happy_path_per_transition: BTreeMap<String, u64> = BTreeMap::new();
    let mut responses_exercised: BTreeMap<String, u64> = BTreeMap::new();
    let mut table_entries_exercised: BTreeSet<String> = BTreeSet::new();
    let mut table_defaults_exercised: BTreeSet<String> = BTreeSet::new();
    let mut bindings_exercised: BTreeSet<String> = BTreeSet::new();
    let mut events_exercised: BTreeMap<String, u64> = BTreeMap::new();
    let mut error_page_sources: BTreeMap<u16, BTreeSet<String>> = BTreeMap::new();
    let mut error_path_neutral = false;
    let mut boundaries_present = false;
    let mut fingerprint_verified = false;
    let request_matchers: BTreeSet<String> = rule
        .behavior
        .transitions
        .iter()
        .map(|transition| transition.when.clone())
        .collect();

    for test in &rule.tests {
        let (result, status, trace, _evaluation) = execute_single(rule, test, &ctx);
        if result.ok {
            passed = passed.saturating_add(1);
        } else {
            failed = failed.saturating_add(1);
        }
        bump_count(&mut kinds, kind_name(test.kind));
        if test.kind == TestKind::ErrorPath && matches!(status, Some(400 | 404)) {
            error_path_neutral = true;
        }
        if test.kind == TestKind::Boundaries {
            boundaries_present = true;
        }
        if test.kind == TestKind::Fingerprint && result.ok && fingerprint_test_verifies(rule, test)
        {
            fingerprint_verified = true;
        }
        if let Some(trace) = &trace {
            for matcher in &trace.matchers_true {
                bump_count(&mut matchers_exercised, matcher);
            }
            for transition in &trace.transitions_fired {
                bump_count(&mut transitions_exercised, transition);
                if test.kind == TestKind::HappyPath {
                    bump_count(&mut happy_path_per_transition, transition);
                }
            }
            for response in &trace.responses_used {
                bump_count(&mut responses_exercised, response);
            }
            for (response, key) in &trace.table_entries_hit {
                table_entries_exercised.insert(format!("{response}/{key}"));
            }
            for response in &trace.table_defaults_used {
                table_defaults_exercised.insert(response.clone());
            }
            for (response, placeholder) in &trace.bindings_used {
                bindings_exercised.insert(format!("{response}/{placeholder}"));
            }
            for event in &trace.events_emitted {
                bump_count(&mut events_exercised, event);
            }
            for page in &trace.error_pages {
                error_page_sources
                    .entry(*page)
                    .or_default()
                    .insert("rule_test".to_owned());
            }
        }
        results.push(result);
    }

    let mut global_diagnostics = Vec::new();
    let (conformance, conformance_pages) = run_conformance(rule, env, &mut global_diagnostics);
    for page in conformance_pages {
        error_page_sources
            .entry(page)
            .or_default()
            .insert("engine_conformance".to_owned());
    }

    let mut missing = Vec::new();
    for kind in ["happy_path", "error_path", "boundaries", "fingerprint"] {
        if kinds.get(kind).copied().unwrap_or(0) == 0 {
            missing.push(format!("aucun cas de kind {kind}"));
        }
    }
    for transition in &rule.behavior.transitions {
        if transitions_exercised
            .get(&transition.id)
            .copied()
            .unwrap_or(0)
            == 0
        {
            missing.push(format!("transition non exercee: {}", transition.id));
        }
        if happy_path_per_transition
            .get(&transition.id)
            .copied()
            .unwrap_or(0)
            == 0
        {
            missing.push(format!("transition sans happy_path: {}", transition.id));
        }
    }
    for matcher in &request_matchers {
        if matchers_exercised.get(matcher).copied().unwrap_or(0) == 0 {
            missing.push(format!("matcher non exerce: {matcher}"));
        }
    }
    for response in rule.behavior.responses.keys() {
        if responses_exercised.get(response).copied().unwrap_or(0) == 0 {
            missing.push(format!("reponse non exercee: {response}"));
        }
    }
    for (response_id, response) in &rule.behavior.responses {
        collect_table_requirements(
            response_id,
            response,
            &table_entries_exercised,
            &table_defaults_exercised,
            &bindings_exercised,
            &mut missing,
        );
    }
    for event in &rule.telemetry.events {
        if events_exercised.get(&event.id).copied().unwrap_or(0) == 0 {
            missing.push(format!("evenement non exerce: {}", event.id));
        }
    }
    if !error_path_neutral {
        missing.push("aucun test error_path avec reponse neutre 400 ou 404".to_owned());
    }
    if !boundaries_present {
        missing.push("aucun test boundaries".to_owned());
    }
    if !fingerprint_verified {
        missing.push("aucun test fingerprint verifiant en-tetes et chaines de version".to_owned());
    }
    let mut error_pages: BTreeMap<String, ErrorPageCoverage> = BTreeMap::new();
    for status in rule.fingerprint.error_pages.keys() {
        let numeric = status.parse::<u16>().ok();
        let sources = numeric
            .and_then(|value| error_page_sources.get(&value).cloned())
            .unwrap_or_default();
        let covered = !sources.is_empty();
        if !covered {
            missing.push(format!("page d'erreur non couverte: {status}"));
        }
        error_pages.insert(
            status.clone(),
            ErrorPageCoverage {
                covered,
                sources: sources.into_iter().collect(),
            },
        );
    }
    let complete = missing.is_empty();
    let executed = results.len();
    let coverage = CoverageReport {
        complete,
        missing,
        kinds,
        matchers_exercised,
        matchers_required: request_matchers.into_iter().collect(),
        transitions_exercised,
        happy_path_per_transition,
        responses_exercised,
        table_entries_exercised: table_entries_exercised.into_iter().collect(),
        table_defaults_exercised: table_defaults_exercised.into_iter().collect(),
        bindings_exercised: bindings_exercised.into_iter().collect(),
        events_exercised,
        error_pages,
        conformance,
        error_path_neutral,
        boundaries_present,
        fingerprint_verified,
    };
    ExecutionReport {
        executed,
        passed,
        failed,
        results,
        coverage,
        diagnostics: global_diagnostics,
    }
}

fn collect_table_requirements(
    response_id: &str,
    response: &wt_core::Response,
    table_entries_exercised: &BTreeSet<String>,
    table_defaults_exercised: &BTreeSet<String>,
    bindings_exercised: &BTreeSet<String>,
    missing: &mut Vec<String>,
) {
    match response {
        wt_core::Response::Table {
            entries, default, ..
        } => {
            for entry in entries {
                let key = format!("{response_id}/{}", entry.key);
                if !table_entries_exercised.contains(&key) {
                    missing.push(format!("entree de table non exercee: {key}"));
                }
                collect_table_requirements(
                    response_id,
                    &entry.response,
                    table_entries_exercised,
                    table_defaults_exercised,
                    bindings_exercised,
                    missing,
                );
            }
            if !table_defaults_exercised.contains(response_id) {
                missing.push(format!("repli de table non exerce: {response_id}"));
            }
            collect_table_requirements(
                response_id,
                default,
                table_entries_exercised,
                table_defaults_exercised,
                bindings_exercised,
                missing,
            );
        }
        wt_core::Response::Template { bindings, .. } => {
            for placeholder in bindings.keys() {
                let key = format!("{response_id}/{placeholder}");
                if !bindings_exercised.contains(&key) {
                    missing.push(format!("liaison de gabarit non exercee: {key}"));
                }
            }
        }
        wt_core::Response::Static { .. } | wt_core::Response::ErrorPage { .. } => {}
    }
}

/// Verifie qu'aucun marqueur de honeypot n'apparait dans les textes de reponse.
pub fn response_marker_check(package: &RulePackage) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for (id, response) in &package.behavior.responses {
        let mut scan = |text: &str, what: &str| {
            let lower = text.to_ascii_lowercase();
            for marker in HONEYPOT_MARKERS {
                if lower.contains(marker) {
                    out.push(Diagnostic::new(
                        "E_HONEYPOT_MARKER",
                        format!("behavior.responses.{id}.{what}"),
                        format!("marqueur interdit {marker}"),
                    ));
                }
            }
        };
        scan_response_strings(response, &mut scan);
    }
    out
}

fn scan_response_strings<F: FnMut(&str, &str)>(response: &wt_core::Response, scan: &mut F) {
    match response {
        wt_core::Response::Static { headers, body, .. } => {
            for header in headers {
                scan(&header.value, "headers");
            }
            match body {
                wt_core::StaticBody::Inline(text) | wt_core::StaticBody::Base64(text) => {
                    scan(text, "body");
                }
                wt_core::StaticBody::Empty => {}
            }
        }
        wt_core::Response::Template {
            headers,
            body_template,
            ..
        } => {
            for header in headers {
                scan(&header.value, "headers");
            }
            scan(body_template, "body_template");
        }
        wt_core::Response::Table {
            entries, default, ..
        } => {
            for entry in entries {
                scan(&entry.key, "entries");
                scan_response_strings(&entry.response, scan);
            }
            scan_response_strings(default, scan);
        }
        wt_core::Response::ErrorPage { .. } => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wt_core::{
        BoundedCapture, CaptureEncoding, CaptureReport, EventCategory, Header, RuleEventEmission,
        Severity,
    };

    fn plan(status: u16, headers: Vec<(&str, &str)>, body: &[u8]) -> ResponsePlan {
        ResponsePlan {
            status,
            headers: headers
                .into_iter()
                .map(|(name, value)| Header {
                    name: name.to_owned(),
                    value: value.to_owned(),
                })
                .collect(),
            body: body.to_vec(),
            delay_ms: 0,
        }
    }

    fn test_with(response: serde_json::Value, events: serde_json::Value) -> RuleTest {
        serde_json::from_value(json!({
            "id": "T-1",
            "kind": "happy_path",
            "description": "test",
            "request": {
                "method": "GET",
                "target": "/",
                "http_version": "HTTP/1.1",
                "headers": []
            },
            "expect": {"response": response, "events": events},
            "covers": {"matchers": [], "transitions": [], "responses": []}
        }))
        .unwrap()
    }

    fn emission(event_type: &str, fields: &[&str]) -> RuleEventEmission {
        RuleEventEmission {
            id: "EV-1".to_owned(),
            event_type: event_type.to_owned(),
            category: EventCategory::Attack,
            severity: Severity::High,
            attack: Vec::new(),
            fields: fields.iter().map(|field| (*field).to_owned()).collect(),
        }
    }

    fn evaluation_with(events: Vec<RuleEventEmission>, captures: &[(&str, &str)]) -> Evaluation {
        Evaluation {
            outcome: EvaluationOutcome::Rule { events },
            response: plan(200, Vec::new(), b""),
            raw_capture: None,
            captures: captures
                .iter()
                .map(|(id, text)| CaptureReport {
                    id: (*id).to_owned(),
                    text: (*text).to_owned(),
                    capture: BoundedCapture {
                        encoding: CaptureEncoding::Utf8Lossy,
                        value: (*text).to_owned(),
                        observed_bytes: text.len() as u64,
                        stored_bytes: text.len() as u64,
                        truncated: false,
                        sha256: "sha".to_owned(),
                    },
                })
                .collect(),
            trace: Trace::default(),
            state_after: "start".to_owned(),
        }
    }

    #[test]
    fn effective_trace_keeps_only_events_for_default_resource() {
        let mut trace = Trace::default();
        trace.matchers_true.insert("m1".to_owned());
        trace.events_emitted.insert("wt.test.a".to_owned());
        let kept = effective_trace(&trace, true);
        assert_eq!(
            kept,
            Trace {
                events_emitted: trace.events_emitted.clone(),
                ..Trace::default()
            }
        );
        assert!(kept.matchers_true.is_empty());
        let unchanged = effective_trace(&trace, false);
        assert_eq!(unchanged, trace);
    }

    #[test]
    fn header_present_handles_explicit_and_virtual_headers() {
        let response = plan(200, vec![("X-Test", "Yes")], b"abc");
        assert!(header_present(&response, "x-test", "Yes"));
        assert!(!header_present(&response, "x-test", "No"));
        assert!(!header_present(&response, "x-other", "Yes"));
        assert!(header_present(&response, "Content-Length", "3"));
        assert!(!header_present(&response, "Content-Length", "4"));
        assert!(header_present(&response, "connection", "close"));
        assert!(header_present(&response, "Connection", "CLOSE"));
        assert!(!header_present(&response, "Connection", "keep-alive"));
        assert!(header_present(&response, "DATE", FIXED_DATE_IMF));
        assert!(!header_present(
            &response,
            "Date",
            "Thu, 02 Jan 1970 00:00:00 GMT"
        ));
        assert!(!header_present(&response, "X-Unknown", "whatever"));
    }

    #[test]
    fn header_exact_match_checks_length_order_names_and_values() {
        let response = plan(200, vec![("X-A", "1"), ("Content-Type", "text/plain")], b"");
        assert!(header_exact_match(
            &response,
            &[
                ("x-a".to_owned(), "1".to_owned()),
                ("content-type".to_owned(), "text/plain".to_owned()),
            ]
        ));
        assert!(!header_exact_match(
            &response,
            &[("x-a".to_owned(), "1".to_owned())]
        ));
        assert!(!header_exact_match(
            &response,
            &[
                ("x-a".to_owned(), "1".to_owned()),
                ("content-type".to_owned(), "text/html".to_owned()),
            ]
        ));
        assert!(!header_exact_match(
            &response,
            &[
                ("x-a".to_owned(), "1".to_owned()),
                ("x-b".to_owned(), "text/plain".to_owned()),
            ]
        ));
        assert!(!header_exact_match(
            &response,
            &[
                ("content-type".to_owned(), "text/plain".to_owned()),
                ("x-a".to_owned(), "1".to_owned()),
            ]
        ));
    }

    #[test]
    fn response_expectations_accept_and_reject_every_field() {
        let matching_plan = plan(200, vec![("X-A", "1")], b"hello");
        let hash = sha256_hex(b"hello");
        let matching = test_with(
            json!({
                "status": 200,
                "headers_contain": [["x-a", "1"], ["content-length", "5"]],
                "headers_exact": [["x-a", "1"]],
                "body_contains": ["ell"],
                "body_equals": "hello",
                "body_sha256": hash
            }),
            json!([]),
        );
        let mut diagnostics = Vec::new();
        check_response_expectations(&matching_plan, &matching, &mut diagnostics);
        assert!(diagnostics.is_empty());

        let rejecting = test_with(
            json!({
                "status": 201,
                "headers_contain": [["X-B", "2"]],
                "headers_exact": [["x-a", "2"]],
                "body_contains": ["absent"],
                "body_equals": "other",
                "body_sha256": "deadbeef"
            }),
            json!([]),
        );
        let mut diagnostics = Vec::new();
        check_response_expectations(&matching_plan, &rejecting, &mut diagnostics);
        let codes: Vec<&str> = diagnostics.iter().map(|d| d.code.as_str()).collect();
        assert_eq!(
            codes,
            [
                "E_TEST_STATUS",
                "E_TEST_HEADER",
                "E_TEST_HEADER",
                "E_TEST_BODY",
                "E_TEST_BODY",
                "E_TEST_BODY"
            ]
        );
        assert_eq!(diagnostics[0].path, "expect.response.status");
        assert_eq!(diagnostics[1].path, "expect.response.headers_contain");
        assert_eq!(diagnostics[2].path, "expect.response.headers_exact");
    }

    #[test]
    fn events_check_accepts_matching_and_reports_every_divergence() {
        let event = emission("wt.test.a", &["declared", "captured"]);
        let eval = evaluation_with(
            vec![event.clone()],
            &[("captured", "value"), ("declared", "any")],
        );
        let matching = test_with(
            json!({"status": 200}),
            json!([{
                "type": "wt.test.a",
                "count": 1,
                "fields": {"declared": "any", "captured": "value"}
            }]),
        );
        let mut diagnostics = Vec::new();
        check_events(&eval, &matching, &mut diagnostics);
        assert!(diagnostics.is_empty());

        let rejecting = test_with(
            json!({"status": 200}),
            json!([{
                "type": "wt.test.a",
                "count": 2,
                "fields": {
                    "declared": "any",
                    "undeclared": "x",
                    "captured": "different",
                    "missing": "x"
                }
            }, {
                "type": "wt.test.never",
                "count": 1
            }]),
        );
        let mut diagnostics = Vec::new();
        check_events(&eval, &rejecting, &mut diagnostics);
        let messages: Vec<&str> = diagnostics.iter().map(|d| d.message.as_str()).collect();
        assert!(
            messages
                .iter()
                .any(|m| m.starts_with("nombre d'evenements wt.test.a"))
        );
        assert!(
            messages
                .iter()
                .any(|m| m.starts_with("champ undeclared non declare"))
        );
        assert!(
            messages
                .iter()
                .any(|m| m.starts_with("valeur du champ captured"))
        );
        assert!(
            messages
                .iter()
                .any(|m| m.starts_with("capture absente pour le champ missing"))
        );
        assert!(
            messages
                .iter()
                .any(|m| m.starts_with("nombre d'evenements wt.test.never"))
        );

        let unexpected = evaluation_with(vec![emission("wt.extra", &[])], &[]);
        let empty_expectation = test_with(json!({"status": 200}), json!([]));
        let mut diagnostics = Vec::new();
        check_events(&unexpected, &empty_expectation, &mut diagnostics);
        assert!(
            diagnostics
                .iter()
                .any(|d| d.message.starts_with("evenement inattendu emis: wt.extra"))
        );
    }

    fn real_rule() -> RulePackage {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .unwrap()
            .to_path_buf();
        let value = crate::json_strict::parse_strict_file(
            &root.join("rules/WT-R-0001/rule.json"),
            "rule.json",
        )
        .unwrap();
        serde_json::from_value(value).unwrap()
    }

    fn only_real_test(rule: RulePackage, id: &str) -> RulePackage {
        let mut rule = rule;
        rule.tests.retain(|test| test.id == id);
        rule
    }

    #[test]
    fn request_helpers_detect_version_and_head() {
        let old = Request::structured("GET", "/", "HTTP/1.0", &[], &[]);
        let modern = Request::structured("GET", "/", "HTTP/1.1", &[], &[]);
        let odd = Request::structured("GET", "/", "HTTP/0.9", &[], &[]);
        assert!(matches!(request_http_version(&old), HttpVersion::Http10));
        assert!(matches!(request_http_version(&modern), HttpVersion::Http11));
        assert!(matches!(request_http_version(&odd), HttpVersion::Http11));
        let head = Request::structured("HEAD", "/", "HTTP/1.1", &[], &[]);
        assert!(is_head_request(&head));
        assert!(!is_head_request(&modern));
        let candidate = Request::structured("HEADX", "/", "HTTP/1.1", &[], &[]);
        assert!(!is_head_request(&candidate));
    }

    #[test]
    fn check_covers_reports_mismatches_and_accepts_exact_match() {
        let covers = |matchers: &[&str], transitions: &[&str], responses: &[&str]| {
            serde_json::from_value::<wt_core::TestCovers>(json!({
                "matchers": matchers,
                "transitions": transitions,
                "responses": responses
            }))
            .unwrap()
        };
        let mut trace = Trace::default();
        trace.matchers_true.insert("M-1".to_owned());
        trace.transitions_fired.insert("T-1".to_owned());
        trace.responses_used.insert("R-1".to_owned());

        let mut diagnostics = Vec::new();
        check_covers(&covers(&[], &[], &[]), &trace, &mut diagnostics);
        let paths: Vec<&str> = diagnostics.iter().map(|d| d.path.as_str()).collect();
        assert!(paths.contains(&"covers.matchers"));
        assert!(paths.contains(&"covers.transitions"));
        assert!(paths.contains(&"covers.responses"));
        assert_eq!(diagnostics.len(), 3);

        let mut diagnostics = Vec::new();
        check_covers(
            &covers(&["M-OTHER"], &["T-OTHER"], &["R-OTHER"]),
            &trace,
            &mut diagnostics,
        );
        assert_eq!(diagnostics.len(), 3);

        let mut diagnostics = Vec::new();
        check_covers(
            &covers(&["M-1"], &["T-1"], &["R-1"]),
            &trace,
            &mut diagnostics,
        );
        assert!(diagnostics.is_empty());
    }

    #[test]
    fn contains_version_ignores_empty_versions_and_matches_substrings() {
        let mut rule = real_rule();
        rule.fingerprint.version_strings = vec![String::new(), "1.2.3".to_owned()];
        assert!(!contains_version(&rule, "abc"));
        assert!(contains_version(&rule, "prefix 1.2.3 suffix"));
        rule.fingerprint.version_strings = vec![String::new()];
        assert!(!contains_version(&rule, "anything"));
    }

    #[test]
    fn fingerprint_test_verifies_requires_header_and_version_somewhere() {
        let rule = real_rule();

        let mk = |response: serde_json::Value| {
            let mut test = test_with(json!({"status": 200}), json!([]));
            test.expect.response = serde_json::from_value(response).unwrap();
            test
        };
        let no_headers = mk(json!({"status": 200, "body_contains": ["Apache/2.4.49"]}));
        assert!(!fingerprint_test_verifies(&rule, &no_headers));

        let headers_no_version = mk(json!({
            "status": 200,
            "headers_contain": [["Server", "Other"]]
        }));
        assert!(!fingerprint_test_verifies(&rule, &headers_no_version));

        let header_version = mk(json!({
            "status": 200,
            "headers_contain": [["Server", "Apache/2.4.49 (Unix)"]]
        }));
        assert!(fingerprint_test_verifies(&rule, &header_version));

        let body_contains_version = mk(json!({
            "status": 200,
            "headers_contain": [["Server", "Other"]],
            "body_contains": ["Apache/2.4.49 (Unix)"]
        }));
        assert!(fingerprint_test_verifies(&rule, &body_contains_version));

        let body_equals_version = mk(json!({
            "status": 200,
            "headers_contain": [["Server", "Other"]],
            "body_equals": "Apache/2.4.49 (Unix)"
        }));
        assert!(fingerprint_test_verifies(&rule, &body_equals_version));

        let contains_no_equals_version = mk(json!({
            "status": 200,
            "headers_contain": [["Server", "Other"]],
            "body_contains": ["other"],
            "body_equals": "Apache/2.4.49 (Unix)"
        }));
        assert!(fingerprint_test_verifies(
            &rule,
            &contains_no_equals_version
        ));

        let contains_version_equals_other = mk(json!({
            "status": 200,
            "headers_contain": [["Server", "Other"]],
            "body_contains": ["Apache/2.4.49 (Unix)"],
            "body_equals": "other"
        }));
        assert!(fingerprint_test_verifies(
            &rule,
            &contains_version_equals_other
        ));
    }

    #[test]
    fn execute_tests_coverage_flags_follow_kind_and_result() {
        let env = RenderEnv::new("web-intranet-01", 80);
        let neutral = execute_tests(&only_real_test(real_rule(), "EP-002"), &env);
        assert!(neutral.coverage.error_path_neutral);

        let mut rule = only_real_test(real_rule(), "EP-002");
        rule.tests[0].kind = TestKind::HappyPath;
        let not_error_path = execute_tests(&rule, &env);
        assert!(!not_error_path.coverage.error_path_neutral);

        let boundaries = execute_tests(&only_real_test(real_rule(), "BD-001"), &env);
        assert!(boundaries.coverage.boundaries_present);

        let happy = execute_tests(&only_real_test(real_rule(), "HP-001"), &env);
        assert!(!happy.coverage.boundaries_present);
        assert_eq!(
            happy.coverage.happy_path_per_transition.get("T-001"),
            Some(&1)
        );

        let fingerprint = execute_tests(&only_real_test(real_rule(), "FP-003"), &env);
        assert!(fingerprint.coverage.fingerprint_verified);

        let happy_with_fingerprint = execute_tests(&only_real_test(real_rule(), "HP-001"), &env);
        assert!(!happy_with_fingerprint.coverage.fingerprint_verified);

        let mut rule = only_real_test(real_rule(), "HP-001");
        rule.tests[0].kind = TestKind::Fingerprint;
        let promoted = execute_tests(&rule, &env);
        assert!(promoted.coverage.fingerprint_verified);
    }

    #[test]
    fn collect_table_requirements_reports_missing_and_respects_exercised_sets() {
        let response: wt_core::Response = serde_json::from_value(json!({
            "type": "table",
            "key_capture": "key",
            "match": "exact",
            "entries": [{
                "key": "k",
                "response": {
                    "type": "template",
                    "status": 200,
                    "headers": [],
                    "body_template": "{{x}}",
                    "bindings": {"x": {"capture": "cap", "encode": "text"}}
                }
            }],
            "default": {"type": "static", "status": 200, "headers": [], "body": {"inline": "d"}}
        }))
        .unwrap();
        let empty = BTreeSet::new();
        let mut missing = Vec::new();
        collect_table_requirements("R", &response, &empty, &empty, &empty, &mut missing);
        assert!(missing.iter().any(|m| m.contains("R/k")));
        assert!(
            missing
                .iter()
                .any(|m| m.contains("repli de table non exerce: R"))
        );
        assert!(missing.iter().any(|m| m.contains("R/x")));

        let mut entries = BTreeSet::new();
        entries.insert("R/k".to_owned());
        let mut defaults = BTreeSet::new();
        defaults.insert("R".to_owned());
        let mut bindings = BTreeSet::new();
        bindings.insert("R/x".to_owned());
        let mut missing = Vec::new();
        collect_table_requirements("R", &response, &entries, &defaults, &bindings, &mut missing);
        assert!(missing.is_empty(), "missing: {missing:?}");
    }

    #[test]
    fn response_marker_check_scans_static_response_strings() {
        let mut rule = real_rule();
        let response: wt_core::Response = serde_json::from_value(json!({
            "type": "static",
            "status": 200,
            "headers": [{"name": "X-Test", "value": "WinnieTrap"}],
            "body": {"inline": "ok"}
        }))
        .unwrap();
        rule.behavior
            .responses
            .insert("R-MARK".to_owned(), response);
        let diagnostics = response_marker_check(&rule);
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == "E_HONEYPOT_MARKER" && d.path.contains("R-MARK"))
        );
    }
}
