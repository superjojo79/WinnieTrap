//! Tests sur les exemples de regle du schema (lus en lecture seule) : les tests
//! embarques des paquets servent de fixtures de conformite pour l'interpreteur.

use std::collections::BTreeSet;

use rand_chacha::ChaCha12Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};

use crate::events::{
    EventChain, EventEnvelope, INITIAL_PREV_HASH_HEX, InputErrorCode, pending_events,
};
use crate::fingerprint::RenderEnv;
use crate::hash::sha256_hex;
use crate::interpreter::{
    EvalContext, Evaluation, EvaluationOutcome, RuleEventEmission, evaluate_initial,
    request_from_structured,
};
use crate::model::{RulePackage, TestRequest};
use crate::tests::support::{FixedClock, RecordingIds, meta};

fn example_0001_text() -> &'static str {
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schema/rule/0.1/examples/WT-R-0001.json"
    ))
}

fn example_9002_text() -> &'static str {
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schema/rule/0.1/examples/WT-R-9002.json"
    ))
}

fn parse(text: &str) -> RulePackage {
    serde_json::from_str(text).unwrap()
}

fn fixture_env() -> RenderEnv {
    RenderEnv::new("web-intranet-01", 80)
}

fn fixture_seed() -> [u8; 32] {
    [7u8; 32]
}

fn evaluate_test(rule: &RulePackage, test_index: usize, seed: [u8; 32]) -> Evaluation {
    let test = &rule.tests[test_index];
    let request = match &test.request {
        TestRequest::Structured(structured) => {
            request_from_structured(structured).expect("requete structuree du test valide")
        }
        TestRequest::Raw(raw) => panic!(
            "test {} : requete brute inattendue (raw_b64={})",
            test.id, raw.raw_b64
        ),
    };
    let env = fixture_env();
    let ctx = EvalContext::new(&env, seed);
    evaluate_initial(rule, &request, &ctx)
}

fn emissions_of<'a>(evaluation: &'a Evaluation, event_type: &str) -> Vec<&'a RuleEventEmission> {
    evaluation
        .rule_events()
        .iter()
        .filter(|emission| emission.event_type == event_type)
        .collect()
}

fn check_rule_tests(rule: &RulePackage) {
    assert!(
        !rule.tests.is_empty(),
        "{} : aucun test embarque",
        rule.rule_id()
    );
    for (index, test) in rule.tests.iter().enumerate() {
        let evaluation = evaluate_test(rule, index, fixture_seed());
        let context = format!("{} {}", rule.rule_id(), test.id);
        let expected = &test.expect;

        // Reponse attendue.
        assert_eq!(
            evaluation.response.status, expected.response.status,
            "{context} : statut HTTP"
        );
        if let Some(required) = &expected.response.headers_contain {
            for (name, value) in required {
                let found =
                    evaluation.response.headers.iter().any(|header| {
                        header.name.eq_ignore_ascii_case(name) && header.value == *value
                    });
                assert!(found, "{context} : en-tete {name}: {value} absent");
            }
        }
        if let Some(exact) = &expected.response.headers_exact {
            let actual: Vec<(String, String)> = evaluation
                .response
                .headers
                .iter()
                .map(|header| (header.name.clone(), header.value.clone()))
                .collect();
            assert_eq!(&actual, exact, "{context} : liste exacte d'en-tetes");
        }
        let body = String::from_utf8_lossy(&evaluation.response.body).into_owned();
        if let Some(needles) = &expected.response.body_contains {
            for needle in needles {
                assert!(
                    body.contains(needle.as_str()),
                    "{context} : corps sans {needle:?} : {body:?}"
                );
            }
        }
        if let Some(equals) = &expected.response.body_equals {
            assert_eq!(&body, equals, "{context} : corps exact");
        }
        if let Some(sha) = &expected.response.body_sha256 {
            assert_eq!(
                &sha256_hex(&evaluation.response.body),
                sha,
                "{context} : sha256 du corps"
            );
        }
        // Le delai effectif ne depasse jamais max_delay_ms.
        assert!(
            evaluation.response.delay_ms <= rule.safety.limits.max_delay_ms.min(10_000),
            "{context} : delai {} hors borne {}",
            evaluation.response.delay_ms,
            rule.safety.limits.max_delay_ms
        );

        // Evenements attendus : un compte exact par type et un total coherent.
        for expected_event in &expected.events {
            let matching = emissions_of(&evaluation, &expected_event.event_type);
            assert_eq!(
                matching.len() as u64,
                expected_event.count,
                "{context} : nombre d'evenements {}",
                expected_event.event_type
            );
            let telemetry = rule
                .telemetry
                .events
                .iter()
                .find(|event| event.event_type == expected_event.event_type)
                .unwrap_or_else(|| {
                    panic!(
                        "{context} : type {} absent de la telemetrie",
                        expected_event.event_type
                    )
                });
            if let Some(fields) = &expected_event.fields {
                for (key, value) in fields {
                    assert!(
                        telemetry.fields.contains(key),
                        "{context} : champ {key} non declare pour {}",
                        expected_event.event_type
                    );
                    assert_eq!(
                        evaluation.field_value(key),
                        Some(value.as_str()),
                        "{context} : champ capture {key}"
                    );
                }
            }
        }
        let total_expected: u64 = expected.events.iter().map(|event| event.count).sum();
        assert_eq!(
            evaluation.rule_events().len() as u64,
            total_expected,
            "{context} : nombre total d'evenements de regle"
        );
        // Les identifiants d'evenements emis sont declares par la telemetrie.
        for emission in evaluation.rule_events() {
            let telemetry = rule
                .telemetry_event(&emission.id)
                .unwrap_or_else(|| panic!("{context} : identifiant {} inconnu", emission.id));
            assert_eq!(telemetry.event_type, emission.event_type);
            assert_eq!(telemetry.category, emission.category);
            assert_eq!(telemetry.severity, emission.severity);
            assert_eq!(telemetry.attack, emission.attack);
            assert_eq!(telemetry.fields, emission.fields);
        }

        // Couverture exacte : chaque element declare couvert a ete exerce, et rien d'autre.
        let trace = &evaluation.trace;
        let expected_matchers: BTreeSet<String> = test.covers.matchers.iter().cloned().collect();
        let expected_transitions: BTreeSet<String> =
            test.covers.transitions.iter().cloned().collect();
        let expected_responses: BTreeSet<String> = test.covers.responses.iter().cloned().collect();
        assert_eq!(
            trace.matchers_true, expected_matchers,
            "{context} : matchers couverts"
        );
        assert_eq!(
            trace.transitions_fired, expected_transitions,
            "{context} : transitions couvertes"
        );
        assert_eq!(
            trace.responses_used, expected_responses,
            "{context} : reponses couvertes"
        );
        // Les elements de couverture existent bien dans la regle.
        for name in &expected_matchers {
            assert!(
                rule.surface.matchers.contains_key(name),
                "{context} : matcher {name} inconnu"
            );
        }
        for id in &expected_transitions {
            assert!(
                rule.behavior
                    .transitions
                    .iter()
                    .any(|transition| transition.id == *id),
                "{context} : transition {id} inconnue"
            );
        }
        for id in &expected_responses {
            assert!(
                rule.response(id).is_some(),
                "{context} : reponse {id} inconnue"
            );
        }
        // Coherence des evenements emis avec la trace.
        let emitted_ids: BTreeSet<String> = trace.events_emitted.iter().cloned().collect();
        let actual_ids: BTreeSet<String> = evaluation
            .rule_events()
            .iter()
            .map(|emission| emission.id.clone())
            .collect();
        assert_eq!(emitted_ids, actual_ids, "{context} : trace.events_emitted");

        // Hors erreur d'entree, l'evaluation de regle expose la capture brute et les captures declarees.
        match &evaluation.outcome {
            EvaluationOutcome::Rule { .. } => {
                assert!(
                    evaluation.raw_capture.is_some(),
                    "{context} : capture brute absente"
                );
                assert!(
                    evaluation.captures.len() == rule.capture.len(),
                    "{context} : nombre de captures"
                );
            }
            EvaluationOutcome::InputError { .. } => {
                assert!(
                    evaluation.captures.is_empty(),
                    "{context} : captures en erreur d'entree"
                );
                assert!(evaluation.rule_events().is_empty());
            }
            EvaluationOutcome::EngineError { code } => {
                panic!("{context} : erreur interne inattendue {code:?}");
            }
        }
    }
}

fn expected_draw(delay_seed: [u8; 32], low: u64, high: u64) -> u64 {
    let span = high - low + 1;
    let mut rng = ChaCha12Rng::from_seed(delay_seed);
    low + (rng.next_u64() % span)
}

// ---------------------------------------------------------------------------
// WT-R-0001 : traversee de chemin Apache httpd 2.4.49
// ---------------------------------------------------------------------------

#[test]
fn wt_r_0001_embedded_tests_pass() {
    let rule = parse(example_0001_text());
    assert_eq!(rule.rule_id(), "WT-R-0001");
    assert_eq!(rule.tests.len(), 8);
    assert_eq!(
        rule.tests
            .iter()
            .map(|test| test.id.as_str())
            .collect::<Vec<_>>(),
        vec![
            "HP-001", "HP-002", "EP-001", "EP-002", "BD-001", "BD-002", "FP-001", "FP-002"
        ]
    );
    check_rule_tests(&rule);
    // max_delay_ms = 0 : aucun delai dans cette regle.
    for index in 0..rule.tests.len() {
        assert_eq!(
            evaluate_test(&rule, index, fixture_seed())
                .response
                .delay_ms,
            0
        );
    }
}

#[test]
fn wt_r_0001_happy_path_details() {
    let rule = parse(example_0001_text());
    let evaluation = evaluate_test(&rule, 0, fixture_seed()); // HP-001
    assert!(matches!(evaluation.outcome, EvaluationOutcome::Rule { .. }));
    assert_eq!(evaluation.response.status, 200);
    assert_eq!(evaluation.state_after, "done");
    assert_eq!(
        evaluation.response.headers,
        vec![
            crate::model::Header {
                name: "Server".to_string(),
                value: "Apache/2.4.49 (Unix)".to_string()
            },
            crate::model::Header {
                name: "Content-Type".to_string(),
                value: "text/plain".to_string()
            },
        ]
    );
    assert!(
        String::from_utf8_lossy(&evaluation.response.body).contains("svc-intranet:x:1000:1000")
    );
    assert_eq!(
        evaluation.trace.table_entries_hit,
        [("R-FILE-READ".to_string(), "/etc/passwd".to_string())]
            .into_iter()
            .collect()
    );
    assert!(evaluation.trace.table_defaults_used.is_empty());
    let events = evaluation.rule_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].id, "EV-001");
    assert_eq!(events[0].event_type, "wt.http.path_traversal");
    assert_eq!(events[0].category, crate::model::EventCategory::Attack);
    assert_eq!(events[0].severity, crate::model::Severity::High);
    assert_eq!(
        events[0].fields,
        vec![
            "target_raw",
            "target_decoded",
            "resolved_path",
            "user_agent"
        ]
    );
    assert_eq!(evaluation.field_value("resolved_path"), Some("/etc/passwd"));
    assert_eq!(
        evaluation.field_value("target_raw"),
        Some("/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd")
    );
    assert_eq!(
        evaluation.field_value("target_decoded"),
        Some("/cgi-bin/../../../../etc/passwd")
    );
    assert_eq!(evaluation.field_value("user_agent"), Some("curl/8.5.0"));
    assert_eq!(evaluation.captures.len(), 4);
    assert_eq!(evaluation.captures[0].id, "target_raw");
    assert_eq!(evaluation.captures[1].id, "target_decoded");
    assert_eq!(evaluation.captures[2].id, "resolved_path");
    assert_eq!(evaluation.captures[3].id, "user_agent");
    assert_eq!(
        evaluation.trace.events_emitted,
        ["EV-001".to_string()].into_iter().collect()
    );

    // HP-002 : seconde entree de la table.
    let evaluation = evaluate_test(&rule, 1, fixture_seed());
    assert_eq!(evaluation.response.status, 200);
    assert_eq!(evaluation.response.body, b"web-intranet-01\n".to_vec());
    assert_eq!(
        evaluation.trace.table_entries_hit,
        [("R-FILE-READ".to_string(), "/etc/hostname".to_string())]
            .into_iter()
            .collect()
    );
    assert_eq!(
        evaluation.field_value("resolved_path"),
        Some("/etc/hostname")
    );
}

#[test]
fn wt_r_0001_error_path_uses_neutral_error_pages() {
    let rule = parse(example_0001_text());
    // EP-001 : version non supportee -> input_error, page 505 de l'empreinte.
    let evaluation = evaluate_test(&rule, 2, fixture_seed());
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::InputError {
            code: InputErrorCode::UnsupportedVersion
        }
    );
    assert_eq!(
        evaluation.input_error(),
        Some(InputErrorCode::UnsupportedVersion)
    );
    assert_eq!(evaluation.response.status, 505);
    let body = String::from_utf8_lossy(&evaluation.response.body).into_owned();
    assert!(body.contains("<h1>HTTP Version Not Supported</h1>"));
    assert!(body.contains("Apache/2.4.49 (Unix) Server at web-intranet-01 Port 80"));
    assert!(evaluation.rule_events().is_empty());
    assert!(evaluation.raw_capture.is_some());
    assert!(evaluation.captures.is_empty());
    assert_eq!(evaluation.trace.error_pages, [505u16].into_iter().collect());
    assert_eq!(evaluation.state_after, "start");

    // EP-002 : methode hors perimetre -> repli 404, EV-002.
    let evaluation = evaluate_test(&rule, 3, fixture_seed());
    assert!(matches!(evaluation.outcome, EvaluationOutcome::Rule { .. }));
    assert_eq!(evaluation.response.status, 404);
    assert_eq!(evaluation.state_after, "start");
    assert!(evaluation.trace.transitions_fired.is_empty());
    assert!(evaluation.trace.matchers_true.is_empty());
    assert_eq!(
        evaluation.trace.responses_used,
        ["R-404".to_string()].into_iter().collect()
    );
    assert_eq!(evaluation.trace.error_pages, [404u16].into_iter().collect());
    assert_eq!(evaluation.rule_events().len(), 1);
    assert_eq!(evaluation.rule_events()[0].id, "EV-002");
    let body = String::from_utf8_lossy(&evaluation.response.body).into_owned();
    assert!(body.contains("<title>404 Not Found</title>"));
    assert!(body.contains("<h1>Not Found</h1>"));
    assert!(body.contains("Apache/2.4.49 (Unix) Server at web-intranet-01 Port 80"));
}

#[test]
fn wt_r_0001_boundaries_and_fingerprint_details() {
    let rule = parse(example_0001_text());
    // BD-001 : cible absente de la table -> defaut 404 mais evenement d'attaque.
    let evaluation = evaluate_test(&rule, 4, fixture_seed());
    assert_eq!(evaluation.response.status, 404);
    let body = String::from_utf8_lossy(&evaluation.response.body).into_owned();
    assert!(body.contains("<h1>Not Found</h1>"));
    assert!(body.contains("Apache/2.4.49 (Unix) Server at web-intranet-01 Port 80"));
    assert_eq!(
        evaluation.trace.transitions_fired,
        ["T-001".to_string()].into_iter().collect()
    );
    assert_eq!(
        evaluation.trace.responses_used,
        ["R-FILE-READ".to_string()].into_iter().collect()
    );
    assert_eq!(
        evaluation.trace.table_defaults_used,
        ["R-FILE-READ".to_string()].into_iter().collect()
    );
    assert!(evaluation.trace.table_entries_hit.is_empty());
    assert_eq!(evaluation.trace.error_pages, [404u16].into_iter().collect());
    assert_eq!(evaluation.field_value("resolved_path"), Some("/etc/shadow"));
    assert_eq!(
        evaluation.rule_events()[0].event_type,
        "wt.http.path_traversal"
    );

    // BD-002 : points litteraux -> aucun matcher vrai, repli.
    let evaluation = evaluate_test(&rule, 5, fixture_seed());
    assert_eq!(evaluation.response.status, 404);
    assert!(evaluation.trace.matchers_true.is_empty());
    assert_eq!(evaluation.rule_events()[0].event_type, "wt.http.unmatched");

    // FP-001 : route inconnue, page 404 avec substitution d'environnement.
    let evaluation = evaluate_test(&rule, 6, fixture_seed());
    assert_eq!(evaluation.response.status, 404);
    let body = String::from_utf8_lossy(&evaluation.response.body).into_owned();
    assert!(body.contains("Apache/2.4.49 (Unix) Server at web-intranet-01 Port 80"));
    assert_eq!(evaluation.response.headers[0].name, "Server");
    assert_eq!(evaluation.response.headers[0].value, "Apache/2.4.49 (Unix)");

    // FP-002 : /cgi-bin/ -> T-002, page 403, EV-002.
    let evaluation = evaluate_test(&rule, 7, fixture_seed());
    assert_eq!(evaluation.response.status, 403);
    assert_eq!(evaluation.state_after, "done");
    assert_eq!(
        evaluation.trace.matchers_true,
        ["alias_directory".to_string()].into_iter().collect()
    );
    assert_eq!(
        evaluation.trace.transitions_fired,
        ["T-002".to_string()].into_iter().collect()
    );
    let body = String::from_utf8_lossy(&evaluation.response.body).into_owned();
    assert!(body.contains("<h1>Forbidden</h1>"));
    assert!(body.contains("Apache/2.4.49 (Unix) Server at web-intranet-01 Port 80"));
    assert_eq!(evaluation.rule_events()[0].id, "EV-002");
    assert_eq!(evaluation.trace.error_pages, [403u16].into_iter().collect());
}

// ---------------------------------------------------------------------------
// WT-R-9002 : injection de commandes /ping (produit fictif)
// ---------------------------------------------------------------------------

#[test]
fn wt_r_9002_embedded_tests_pass() {
    let rule = parse(example_9002_text());
    assert_eq!(rule.rule_id(), "WT-R-9002");
    assert_eq!(rule.tests.len(), 7);
    assert_eq!(
        rule.tests
            .iter()
            .map(|test| test.id.as_str())
            .collect::<Vec<_>>(),
        vec![
            "HP-001", "HP-002", "HP-003", "EP-001", "BD-001", "BD-002", "FP-001"
        ]
    );
    check_rule_tests(&rule);
}

#[test]
fn wt_r_9002_delays_follow_table_and_engagement_bounds() {
    let rule = parse(example_9002_text());
    // HP-001 : R-CANNED (table, delay 40..90), engagement per_request 250, max_delay 250.
    let evaluation = evaluate_test(&rule, 0, fixture_seed());
    assert_eq!(
        evaluation.response.delay_ms,
        expected_draw(fixture_seed(), 40, 90)
    );
    assert!((40..=90).contains(&evaluation.response.delay_ms));
    // HP-002 : meme reponse table.
    let evaluation = evaluate_test(&rule, 1, fixture_seed());
    assert_eq!(
        evaluation.response.delay_ms,
        expected_draw(fixture_seed(), 40, 90)
    );
    // HP-003 : R-PONG statique sans delai.
    let evaluation = evaluate_test(&rule, 2, fixture_seed());
    assert_eq!(evaluation.response.delay_ms, 0);
    assert_eq!(
        evaluation.response.body,
        b"PONG 127.0.0.1: time=0.021 ms\n".to_vec()
    );
    // EP-001 : erreur d'entree, aucun delai.
    assert_eq!(evaluate_test(&rule, 3, fixture_seed()).response.delay_ms, 0);
    // BD-001 et BD-002 : R-CANNED via defaut de table et via entree de table.
    assert_eq!(
        evaluate_test(&rule, 4, fixture_seed()).response.delay_ms,
        expected_draw(fixture_seed(), 40, 90)
    );
    assert_eq!(
        evaluate_test(&rule, 5, fixture_seed()).response.delay_ms,
        expected_draw(fixture_seed(), 40, 90)
    );
    // FP-001 : page 404 sans delai.
    assert_eq!(evaluate_test(&rule, 6, fixture_seed()).response.delay_ms, 0);

    // Une autre graine change le tirage mais reste dans [40, 90].
    let other_seed = [9u8; 32];
    let evaluation = evaluate_test(&rule, 0, other_seed);
    assert_eq!(
        evaluation.response.delay_ms,
        expected_draw(other_seed, 40, 90)
    );
    assert!((40..=90).contains(&evaluation.response.delay_ms));
}

#[test]
fn wt_r_9002_table_template_and_error_page_details() {
    let rule = parse(example_9002_text());
    // HP-001 : entree de table exacte, pas de liaison de gabarit.
    let evaluation = evaluate_test(&rule, 0, fixture_seed());
    assert_eq!(
        evaluation.trace.table_entries_hit,
        [("R-CANNED".to_string(), "host=127.0.0.1;id".to_string())]
            .into_iter()
            .collect()
    );
    assert!(evaluation.trace.table_defaults_used.is_empty());
    assert!(evaluation.trace.bindings_used.is_empty());
    assert_eq!(evaluation.response.headers[0].value, "FictivePing/1.0");
    assert_eq!(evaluation.response.headers[1].value, "text/plain");

    // HP-003 : requete saine sur /ping.
    let evaluation = evaluate_test(&rule, 2, fixture_seed());
    assert_eq!(
        evaluation.trace.matchers_true,
        ["plain_ping".to_string()].into_iter().collect()
    );
    assert_eq!(
        evaluation.trace.transitions_fired,
        ["T-002".to_string()].into_iter().collect()
    );
    assert_eq!(
        evaluation.field_value("query_decoded"),
        Some("host=127.0.0.1")
    );
    assert_eq!(evaluation.rule_events()[0].event_type, "wt.http.ping_probe");
    assert_eq!(
        evaluation.rule_events()[0].severity,
        crate::model::Severity::Info
    );

    // BD-001 : repli de table -> gabarit avec liaison vers query_decoded.
    let evaluation = evaluate_test(&rule, 4, fixture_seed());
    assert_eq!(evaluation.response.status, 200);
    assert_eq!(
        evaluation.response.body,
        b"ping: invalid host argument: host=127.0.0.1;uname\n".to_vec()
    );
    assert_eq!(
        evaluation.trace.table_defaults_used,
        ["R-CANNED".to_string()].into_iter().collect()
    );
    assert!(evaluation.trace.table_entries_hit.is_empty());
    assert!(evaluation.trace.bindings_used.is_empty()); // gabarit rendu sous response_id None
    assert_eq!(
        evaluation.field_value("query_decoded"),
        Some("host=127.0.0.1;uname")
    );

    // BD-002 : %3B decode une fois pour le matcher et la cle de table.
    let evaluation = evaluate_test(&rule, 5, fixture_seed());
    assert_eq!(
        evaluation.trace.table_entries_hit,
        [("R-CANNED".to_string(), "host=127.0.0.1;id".to_string())]
            .into_iter()
            .collect()
    );
    assert_eq!(
        evaluation.field_value("query_decoded"),
        Some("host=127.0.0.1;id")
    );
    assert_eq!(evaluation.field_value("target_raw"), Some("/ping"));

    // EP-001 : page 505 text/plain du produit pour une version non supportee.
    let evaluation = evaluate_test(&rule, 3, fixture_seed());
    assert_eq!(
        evaluation.outcome,
        EvaluationOutcome::InputError {
            code: InputErrorCode::UnsupportedVersion
        }
    );
    assert_eq!(evaluation.response.status, 505);
    assert_eq!(
        evaluation.response.body,
        b"505 HTTP Version Not Supported\n".to_vec()
    );
    assert_eq!(evaluation.response.headers[1].value, "text/plain");
    assert!(evaluation.trace.error_pages.contains(&505));

    // FP-001 : page 404 substituee avec le nom d'hote du leurre.
    let evaluation = evaluate_test(&rule, 6, fixture_seed());
    assert_eq!(evaluation.response.status, 404);
    assert_eq!(
        evaluation.response.body,
        b"404 Not Found: no such route on web-intranet-01\n".to_vec()
    );
    assert_eq!(evaluation.response.headers[0].value, "FictivePing/1.0");
    assert_eq!(
        evaluation.trace.responses_used,
        ["R-404".to_string()].into_iter().collect()
    );
    assert!(evaluation.trace.matchers_true.is_empty());
    assert_eq!(evaluation.state_after, "start");
    assert_eq!(evaluation.rule_events()[0].event_type, "wt.http.unmatched");
}

// ---------------------------------------------------------------------------
// Determininisme et chaine d'evenements sur fixtures
// ---------------------------------------------------------------------------

#[test]
fn fixture_evaluations_are_deterministic() {
    for text in [example_0001_text(), example_9002_text()] {
        let rule = parse(text);
        for index in 0..rule.tests.len() {
            let first = evaluate_test(&rule, index, fixture_seed());
            let second = evaluate_test(&rule, index, fixture_seed());
            assert_eq!(
                first,
                second,
                "{} test #{} non deterministe",
                rule.rule_id(),
                index
            );
        }
    }
}

#[test]
fn fixture_events_chain_seals_wt_r_0001_happy_path() {
    let rule = parse(example_0001_text());
    let evaluation = evaluate_test(&rule, 0, fixture_seed());
    let pending = pending_events(&rule, &evaluation);
    assert_eq!(pending.len(), 1);
    let event = &pending[0];
    assert_eq!(
        event.rule.as_ref().map(|rule_ref| rule_ref.id.as_str()),
        Some("WT-R-0001")
    );
    assert_eq!(
        event
            .rule
            .as_ref()
            .map(|rule_ref| rule_ref.version.as_str()),
        Some("0.1.0")
    );
    let capture = event
        .capture
        .as_ref()
        .expect("capture d'evenement presente");
    assert!(capture.raw.observed_bytes > 0);
    assert_eq!(capture.captures.len(), 4);
    assert_eq!(capture.captures[0].id, "target_raw");
    assert_eq!(
        capture.captures[0].value,
        "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd"
    );
    assert_eq!(capture.captures[0].encoding, "utf8_lossy");
    assert_eq!(capture.raw.encoding, "base64url");

    let mut chain = EventChain::new("fixture-stream");
    let clock = FixedClock::new(1_700_000_000_000_000);
    let mut ids = RecordingIds::new("evt");
    let sealed = chain
        .seal(
            event,
            &meta(),
            1_700_000_000_000_000,
            &clock,
            &mut ids,
            rule.safety.limits.max_event_bytes,
        )
        .unwrap();
    assert_eq!(sealed.envelope.schema_version, "wt.event/0.1");
    assert_eq!(sealed.envelope.integrity.sequence, 1);
    assert_eq!(sealed.envelope.integrity.prev_hash, INITIAL_PREV_HASH_HEX);
    assert_eq!(
        sealed.envelope.rule_event.as_ref().unwrap().event_type,
        "wt.http.path_traversal"
    );
    assert!(sealed.line.len() as u64 <= rule.safety.limits.max_event_bytes.min(16_384));
    assert!(
        sealed
            .line
            .starts_with("{\"schema_version\":\"wt.event/0.1\",\"event_id\":\"evt-0001\"")
    );
    // L'enveloppe se relit telle quelle.
    let parsed: EventEnvelope = serde_json::from_str(&sealed.line).unwrap();
    assert_eq!(parsed, sealed.envelope);
    assert_eq!(chain.next_sequence(), 2);
    assert_eq!(chain.prev_hash_hex(), sealed.envelope.integrity.hash);
    assert_eq!(ids.seen, vec![1_700_000_000_000]);
}

#[test]
fn fixture_input_error_produces_input_error_event() {
    let rule = parse(example_0001_text());
    let evaluation = evaluate_test(&rule, 2, fixture_seed()); // EP-001
    let pending = pending_events(&rule, &evaluation);
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending[0].body,
        crate::events::EventPayload::InputError {
            code: InputErrorCode::UnsupportedVersion
        }
    );
    assert_eq!(
        pending[0]
            .rule
            .as_ref()
            .map(|rule_ref| rule_ref.id.as_str()),
        Some("WT-R-0001")
    );
    let capture = pending[0].capture.as_ref().expect("capture brute presente");
    assert!(capture.raw.observed_bytes > 0);
    assert!(capture.captures.is_empty());

    let mut chain = EventChain::new("fixture-stream");
    let clock = FixedClock::new(1_700_000_000_000_000);
    let mut ids = RecordingIds::new("evt");
    let sealed = chain
        .seal(
            &pending[0],
            &meta(),
            1_700_000_000_000_000,
            &clock,
            &mut ids,
            16_384,
        )
        .unwrap();
    assert!(sealed.line.contains("\"event_kind\":\"input_error\""));
    assert!(sealed.line.contains("\"input_error\":{\"type\":\"input.error\",\"category\":\"error\",\"severity\":\"low\",\"code\":\"unsupported_version\"}"));
    assert!(
        sealed
            .line
            .contains("\"rule\":{\"id\":\"WT-R-0001\",\"version\":\"0.1.0\"}")
    );
    assert!(!sealed.line.contains("rule_event"));
}

#[test]
fn fixture_9002_unmatched_produces_probe_event() {
    let rule = parse(example_9002_text());
    let evaluation = evaluate_test(&rule, 6, fixture_seed()); // FP-001
    let pending = pending_events(&rule, &evaluation);
    assert_eq!(pending.len(), 1);
    let body = match &pending[0].body {
        crate::events::EventPayload::RuleEvent(body) => body,
        other => panic!("corps inattendu : {other:?}"),
    };
    assert_eq!(body.event_type, "wt.http.unmatched");
    assert_eq!(body.category, crate::model::EventCategory::Probe);
    assert_eq!(body.severity, crate::model::Severity::Low);
    assert!(body.attack.is_empty());
}
