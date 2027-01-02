//! Contrat d'evenement et registres.

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::support::FixedClock;
use crate::events_v2::EVENT_SCHEMA_VERSION_V2;
use crate::{
    AttackTechnique, Backend, Clock, DecoyRef, DefenseClassification, EVENT_SCHEMA_VERSION,
    EnvelopeMeta, Environment, EvalContext, EventCategory, EventChain, EventContract,
    EventEnvelopeV2, EventKind, MAX_EVENT_BYTES_CAP, PendingEvent, RegistryEvent, RenderEnv,
    Request, RulePackage, SeededUuidV7, Severity, Source, Transport, ValidatedEvent,
    evaluate_initial, pending_events,
};

pub(super) fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub(super) fn json(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

pub(super) fn contract() -> EventContract {
    let read = |path: &str| json(&root().join("schema").join(path));
    EventContract::new(
        &read("event/0.1/wt.event-0.1.schema.json"),
        read("event/0.1/registry.json"),
        &read("event/0.2/wt.event-0.2.schema.json"),
        read("event/0.2/registry.json"),
    )
    .unwrap()
}

/// Contexte d'enveloppe conforme au schema.
pub(super) fn valid_meta() -> EnvelopeMeta {
    EnvelopeMeta {
        decoy: DecoyRef {
            id: "apache-2.4.49".to_owned(),
            instance_id: "01900000-0000-7000-8000-0000000000bb".to_owned(),
        },
        environment: Environment {
            backend: Backend::PodmanContainer,
            profile_id: "http-cleartext-apache-2-4-49-lab".to_owned(),
            profile_digest: "a".repeat(64),
        },
        source: Source {
            ip: "127.0.0.1".to_owned(),
            port: 40000,
            transport: Transport::Tcp,
            established: true,
        },
        session: None,
    }
}

pub(super) fn shipped_rule() -> RulePackage {
    serde_json::from_value(json(&root().join("rules/WT-R-0001/rule.json"))).unwrap()
}

/// Premier evenement d'une traversee contre la regle livree.
pub(super) fn traversal_pending() -> PendingEvent {
    let rule = shipped_rule();
    let env = RenderEnv::new("web-intranet-01", 80);
    let request = Request::structured(
        "GET",
        "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd",
        "HTTP/1.1",
        &[("Host", "web-intranet-01")],
        b"",
    );
    let evaluation = evaluate_initial(&rule, &request, &EvalContext::new(&env, [7u8; 32]));
    pending_events(&rule, &evaluation).remove(0)
}

fn seal_test_pending(set: &EventContract, pending: &PendingEvent) -> ValidatedEvent {
    let clock = FixedClock::new(1_700_000_000_000_000);
    let mut chain = EventChain::new("01900000-0000-7000-8000-000000000001");
    let mut ids = SeededUuidV7::from_seed([9u8; 32]);
    let sealed = chain
        .seal(
            pending,
            &valid_meta(),
            clock.epoch_micros(),
            &clock,
            &mut ids,
            MAX_EVENT_BYTES_CAP,
        )
        .unwrap();
    set.validate_line(&sealed.line).unwrap()
}

#[test]
fn validate_line_rejects_bad_inputs() {
    let set = contract();
    assert!(set.validate_line("").is_err());
    assert!(set.validate_line("{}").is_err());
    assert!(set.validate_line("{\"schema_version\":\"x\"}\n").is_err());
    assert!(
        set.validate_line(&format!(
            "{{\"schema_version\":\"wt.event/0.1\",\"x\":\"{}\"}}",
            "a".repeat(20_000)
        ))
        .is_err()
    );
    assert!(
        set.validate_line("{\"schema_version\":\"x\"} trailing")
            .is_err()
    );
}

fn valid_rule_event(set: &EventContract) -> ValidatedEvent {
    seal_test_pending(set, &traversal_pending())
}

fn valid_input_error(set: &EventContract) -> ValidatedEvent {
    let pending =
        crate::PendingEvent::input_error(None, crate::InputErrorCode::MalformedRequest, None);
    seal_test_pending(set, &pending)
}

#[test]
fn registry_find_kind_and_error_entries_work() {
    let set = contract();
    assert_eq!(
        set.registry.find_kind("input_error").unwrap().event_type,
        "input.error"
    );
    assert!(set.registry.find_kind("absent").is_none());
}

#[test]
fn registry_consistency_rejects_each_invariant_violation() {
    let set = contract();

    let mut missing_kind = set.registry.clone();
    missing_kind
        .event_kinds
        .retain(|kind| kind != "input_error");
    let error = missing_kind
        .validate_consistency(EVENT_SCHEMA_VERSION)
        .unwrap_err();
    assert!(error.contains("genre manquant input_error"));

    let mut bogus_kind = set.registry.clone();
    bogus_kind.events.push(RegistryEvent {
        event_type: "wt.test.bogus-kind".to_owned(),
        kind: "bogus".to_owned(),
        category: "attack".to_owned(),
        severity: "high".to_owned(),
        attack_techniques_allowed: false,
        description: "test".to_owned(),
        defense_classification: None,
        codes: Vec::new(),
    });
    let error = bogus_kind
        .validate_consistency(EVENT_SCHEMA_VERSION)
        .unwrap_err();
    assert!(error.contains("genre inconnu"));

    let mut bogus_category = set.registry.clone();
    bogus_category.events.push(RegistryEvent {
        event_type: "wt.test.bogus-category".to_owned(),
        kind: "rule_event".to_owned(),
        category: "bogus".to_owned(),
        severity: "high".to_owned(),
        attack_techniques_allowed: false,
        description: "test".to_owned(),
        defense_classification: None,
        codes: Vec::new(),
    });
    let error = bogus_category
        .validate_consistency(EVENT_SCHEMA_VERSION)
        .unwrap_err();
    assert!(error.contains("categorie inconnue"));

    let mut bogus_severity = set.registry.clone();
    bogus_severity.events.push(RegistryEvent {
        event_type: "wt.test.bogus-severity".to_owned(),
        kind: "rule_event".to_owned(),
        category: "attack".to_owned(),
        severity: "bogus".to_owned(),
        attack_techniques_allowed: false,
        description: "test".to_owned(),
        defense_classification: None,
        codes: Vec::new(),
    });
    let error = bogus_severity
        .validate_consistency(EVENT_SCHEMA_VERSION)
        .unwrap_err();
    assert!(error.contains("severite inconnue"));

    let mut empty = set.registry.clone();
    empty.events.clear();
    assert!(empty.validate_consistency(EVENT_SCHEMA_VERSION).is_err());
}

#[test]
fn event_line_rejects_cr_lf_and_length_boundaries() {
    let set = contract();
    for line in [
        "{\"schema_version\":\"x\"}\n",
        "{\"schema_version\":\"x\"}\r",
    ] {
        let error = set.validate_line(line).unwrap_err();
        assert!(error.contains("retour ligne interdit"), "{error}");
    }
    let prefix = "{\"schema_version\":\"wt.event/0.1\",\"x\":\"";
    let suffix = "\"}";
    let max = usize::try_from(MAX_EVENT_BYTES_CAP).unwrap();
    let padding = max - prefix.len() - suffix.len();
    let exact = format!("{prefix}{}{suffix}", "a".repeat(padding));
    assert_eq!(exact.len(), max);
    let error = set.validate_line(&exact).unwrap_err();
    assert!(!error.contains("trop longue"), "{error}");
    let over = format!("{prefix}{}{suffix}", "a".repeat(padding + 1));
    assert_eq!(over.len(), max + 1);
    let error = set.validate_line(&over).unwrap_err();
    assert!(error.contains("trop longue"), "{error}");
}

#[test]
fn check_registry_rejects_error_body_on_rule_event() {
    let set = contract();
    let validated = valid_rule_event(&set);
    let mut extra_input = validated.envelope.clone();
    extra_input.input_error = Some(
        serde_json::from_value(serde_json::json!({
            "type": "input.error",
            "category": "error",
            "severity": "low",
            "code": "malformed_request"
        }))
        .unwrap(),
    );
    assert!(EventContract::check_registry(&set.registry, &extra_input, &validated.value).is_err());
    let mut extra_engine = validated.envelope.clone();
    extra_engine.engine_error = Some(
        serde_json::from_value(serde_json::json!({
            "type": "engine.error",
            "category": "error",
            "severity": "medium",
            "code": "internal_error"
        }))
        .unwrap(),
    );
    assert!(EventContract::check_registry(&set.registry, &extra_engine, &validated.value).is_err());
}

#[test]
fn check_registry_rejects_single_divergent_field_of_triplet() {
    let set = contract();
    let validated = valid_rule_event(&set);
    let mut category_only = validated.envelope.clone();
    category_only.rule_event.as_mut().unwrap().category = EventCategory::Error;
    assert!(
        EventContract::check_registry(&set.registry, &category_only, &validated.value).is_err()
    );
    let mut severity_only = validated.envelope.clone();
    severity_only.rule_event.as_mut().unwrap().severity = Severity::Low;
    assert!(
        EventContract::check_registry(&set.registry, &severity_only, &validated.value).is_err()
    );
}

#[test]
fn check_registry_rejects_engine_error_mixed_with_either_other_body() {
    let set = contract();
    let validated_input = valid_input_error(&set);
    let engine_body: crate::events::ErrorBody = serde_json::from_value(serde_json::json!({
        "type": "engine.error",
        "category": "error",
        "severity": "medium",
        "code": "internal_error"
    }))
    .unwrap();
    let mut with_input = validated_input.envelope.clone();
    with_input.event_kind = EventKind::EngineError;
    with_input.engine_error = Some(engine_body.clone());
    let mut value = validated_input.value.clone();
    value.as_object_mut().unwrap().insert(
        "engine_error".to_owned(),
        serde_json::to_value(&engine_body).unwrap(),
    );
    assert_eq!(
        EventContract::check_registry(&set.registry, &with_input, &value),
        Err("corps multiples sur engine_error".to_owned())
    );

    let validated_rule = valid_rule_event(&set);
    let mut with_rule = validated_input.envelope.clone();
    with_rule.event_kind = EventKind::EngineError;
    with_rule.rule = validated_rule.envelope.rule.clone();
    with_rule.input_error = None;
    with_rule.engine_error = Some(engine_body);
    with_rule.rule_event = validated_rule.envelope.rule_event.clone();
    let mut value = validated_input.value.clone();
    value.as_object_mut().unwrap().insert(
        "engine_error".to_owned(),
        serde_json::to_value(with_rule.engine_error.as_ref().unwrap()).unwrap(),
    );
    value.as_object_mut().unwrap().remove("input_error");
    assert_eq!(
        EventContract::check_registry(&set.registry, &with_rule, &value),
        Err("corps multiples sur engine_error".to_owned())
    );
}

#[test]
fn check_registry_rejects_rule_or_engine_body_on_input_error() {
    let set = contract();
    let validated = valid_input_error(&set);
    let validated_rule = valid_rule_event(&set);
    let mut with_rule = validated.envelope.clone();
    with_rule.rule_event = validated_rule.envelope.rule_event.clone();
    with_rule.rule = validated_rule.envelope.rule.clone();
    assert_eq!(
        EventContract::check_registry(&set.registry, &with_rule, &validated.value),
        Err("corps multiples sur input_error".to_owned())
    );
    let mut with_engine = validated.envelope.clone();
    with_engine.engine_error = Some(
        serde_json::from_value(serde_json::json!({
            "type": "engine.error",
            "category": "error",
            "severity": "medium",
            "code": "internal_error"
        }))
        .unwrap(),
    );
    assert_eq!(
        EventContract::check_registry(&set.registry, &with_engine, &validated.value),
        Err("corps multiples sur input_error".to_owned())
    );
}

#[test]
fn check_error_body_validates_every_registry_field() {
    let set = contract();
    EventContract::check_error_body(
        &set.registry,
        "input.error",
        EventCategory::Error,
        Severity::Low,
        "malformed_request",
        "input_error",
        "malformed_request",
        "input.error",
    )
    .unwrap();
    assert!(
        EventContract::check_error_body(
            &set.registry,
            "engine.error",
            EventCategory::Error,
            Severity::Low,
            "malformed_request",
            "input_error",
            "malformed_request",
            "input.error",
        )
        .is_err()
    );
    assert!(
        EventContract::check_error_body(
            &set.registry,
            "input.error",
            EventCategory::Error,
            Severity::Low,
            "malformed_request",
            "input_error",
            "limit_exceeded",
            "input.error",
        )
        .is_err()
    );
    assert!(
        EventContract::check_error_body(
            &set.registry,
            "input.absent",
            EventCategory::Error,
            Severity::Low,
            "malformed_request",
            "input_error",
            "malformed_request",
            "input.absent",
        )
        .is_err()
    );
    assert!(
        EventContract::check_error_body(
            &set.registry,
            "input.error",
            EventCategory::Error,
            Severity::Low,
            "malformed_request",
            "rule_event",
            "malformed_request",
            "input.error",
        )
        .is_err()
    );
    assert!(
        EventContract::check_error_body(
            &set.registry,
            "input.error",
            EventCategory::Attack,
            Severity::Low,
            "malformed_request",
            "input_error",
            "malformed_request",
            "input.error",
        )
        .is_err()
    );
    assert!(
        EventContract::check_error_body(
            &set.registry,
            "input.error",
            EventCategory::Error,
            Severity::High,
            "malformed_request",
            "input_error",
            "malformed_request",
            "input.error",
        )
        .is_err()
    );
    assert!(
        EventContract::check_error_body(
            &set.registry,
            "input.error",
            EventCategory::Error,
            Severity::Low,
            "bogus_code",
            "input_error",
            "bogus_code",
            "input.error",
        )
        .is_err()
    );
    let validated = valid_input_error(&set);
    assert_eq!(validated.envelope.event_kind, EventKind::InputError);
}

#[test]
fn check_attack_rejects_incoherence_forbidden_and_unknown_framework() {
    let set = contract();
    let valid = AttackTechnique {
        framework: "mitre_attack".to_owned(),
        technique: "T1083".to_owned(),
    };
    let bad_framework = AttackTechnique {
        framework: "unknown".to_owned(),
        technique: "T1083".to_owned(),
    };
    EventContract::check_attack(&set.registry, &[], true, None).unwrap();
    EventContract::check_attack(&set.registry, std::slice::from_ref(&valid), true, None).unwrap();
    assert!(EventContract::check_attack(&set.registry, &[], false, None).is_ok());
    assert!(
        EventContract::check_attack(
            &set.registry,
            std::slice::from_ref(&valid),
            true,
            Some(&serde_json::json!([])),
        )
        .is_err()
    );
    assert!(EventContract::check_attack(&set.registry, &[valid], false, None).is_err());
    assert!(EventContract::check_attack(&set.registry, &[bad_framework], true, None).is_err());
}

#[test]
fn registry_0_2_requires_a_classification_for_every_type() {
    let set = contract();
    assert_eq!(
        set.registry_v2.classification("wt.http.path_traversal"),
        DefenseClassification::ExploitAttempt
    );
    assert_eq!(
        set.registry_v2.classification("inconnu"),
        DefenseClassification::NotEligible
    );
    let mut missing = set.registry_v2.clone();
    missing.events[0].defense_classification = None;
    assert!(
        missing
            .validate_consistency(EVENT_SCHEMA_VERSION_V2)
            .is_err()
    );
    let mut extra = set.registry.clone();
    extra.events[0].defense_classification = Some(DefenseClassification::NotEligible);
    assert!(extra.validate_consistency(EVENT_SCHEMA_VERSION).is_err());
    // Le registre d'une version n'est pas admis pour l'autre.
    assert!(
        set.registry
            .validate_consistency(EVENT_SCHEMA_VERSION_V2)
            .is_err()
    );
    assert!(
        set.registry_v2
            .validate_consistency(EVENT_SCHEMA_VERSION)
            .is_err()
    );
}

/// Les controles livres (schema, registre puis `verify_v2`) rendent le
/// verdict attendu sur chaque fixture du contrat 0.2.
#[test]
fn shipped_checks_agree_with_every_0_2_fixture() {
    let set = contract();
    let root = root().join("schema/event/0.2/fixtures");
    let index = json(&root.join("index.json"));
    for fixture in index["fixtures"].as_array().unwrap() {
        let path = fixture["path"].as_str().unwrap();
        let value = json(&root.join(path));
        // La fixture est indentee : la reception lit une ligne compacte
        // dont `schema_version` est la premiere cle.
        let text = std::fs::read_to_string(root.join(path)).unwrap();
        let envelope: Option<EventEnvelopeV2> = serde_json::from_str(&text).ok();
        let line = envelope
            .as_ref()
            .map(|envelope| serde_json::to_string(envelope).unwrap());
        let accepted = line.is_some_and(|line| set.validate_line(&line).is_ok())
            && crate::verify_v2(&value).is_ok();
        assert_eq!(accepted, fixture["expected"] == "valid", "{path}");
    }
}

#[test]
fn contract_refuses_unusable_inputs() {
    let read = |path: &str| json(&root().join("schema").join(path));
    let schema = read("event/0.1/wt.event-0.1.schema.json");
    let schema_v2 = read("event/0.2/wt.event-0.2.schema.json");
    let registry = read("event/0.1/registry.json");
    let registry_v2 = read("event/0.2/registry.json");
    let bad = serde_json::json!({ "type": 3 });
    assert!(EventContract::new(&bad, registry.clone(), &schema_v2, registry_v2.clone()).is_err());
    assert!(EventContract::new(&schema, registry.clone(), &bad, registry_v2.clone()).is_err());
    assert!(EventContract::new(&schema, bad.clone(), &schema_v2, registry_v2).is_err());
    assert!(EventContract::new(&schema, registry, &schema_v2, bad).is_err());
}
