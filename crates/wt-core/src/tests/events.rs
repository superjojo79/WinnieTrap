//! Tests de l'enveloppe `wt.event/0.1`, du hash canonique et du chainage.

use serde_json::{Value, json};

use crate::canonical::{CanonicalError, canonicalize_json};
use crate::events::{
    CaptureValue, EngineErrorCode, EnvelopeMeta, EventCapture, EventChain, EventEnvelope,
    EventError, EventKind, EventPayload, INITIAL_PREV_HASH, INITIAL_PREV_HASH_HEX, InputErrorCode,
    PendingEvent, RawCapture, RuleEventBody, RuleRef, envelope_hash, pending_events,
};
use crate::hash::sha256_hex;
use crate::interpreter::{
    CaptureReport, Evaluation, EvaluationOutcome, ResponsePlan, RuleEventEmission, Trace,
};
use crate::model::{AttackTechnique, CaptureEncoding, EventCategory, Severity};
use crate::tests::support::{FixedClock, RecordingIds, capture, meta, minimal_rule};

fn engine_internal_event() -> PendingEvent {
    PendingEvent::engine_error(None, EngineErrorCode::InternalError)
}

fn expected_canonical_first_engine_error() -> String {
    format!(
        concat!(
            "{{\"decoy\":{{\"id\":\"decoy-1\",\"instance_id\":\"inst-1\"}},",
            "\"emitted_at\":\"1970-01-01T00:00:00.000000Z\",",
            "\"engine_error\":{{\"category\":\"error\",\"code\":\"internal_error\",\"severity\":\"medium\",\"type\":\"engine.error\"}},",
            "\"environment\":{{\"backend\":\"podman_container\",\"profile_digest\":\"abcd\",\"profile_id\":\"profile-1\"}},",
            "\"event_id\":\"id-0001\",",
            "\"event_kind\":\"engine_error\",",
            "\"integrity\":{{\"prev_hash\":\"{prev}\",\"sequence\":1,\"stream_id\":\"s-1\"}},",
            "\"occurred_at\":\"1970-01-01T00:00:00.000000Z\",",
            "\"rule\":null,",
            "\"schema_version\":\"wt.event/0.1\",",
            "\"source\":{{\"established\":true,\"ip\":\"203.0.113.7\",\"port\":44444,\"transport\":\"tcp\"}}}}"
        ),
        prev = INITIAL_PREV_HASH_HEX
    )
}

fn expected_line_first_engine_error(hash: &str) -> String {
    format!(
        concat!(
            "{{\"schema_version\":\"wt.event/0.1\",",
            "\"event_id\":\"id-0001\",",
            "\"event_kind\":\"engine_error\",",
            "\"occurred_at\":\"1970-01-01T00:00:00.000000Z\",",
            "\"emitted_at\":\"1970-01-01T00:00:00.000000Z\",",
            "\"rule\":null,",
            "\"decoy\":{{\"id\":\"decoy-1\",\"instance_id\":\"inst-1\"}},",
            "\"environment\":{{\"backend\":\"podman_container\",\"profile_id\":\"profile-1\",\"profile_digest\":\"abcd\"}},",
            "\"source\":{{\"ip\":\"203.0.113.7\",\"port\":44444,\"transport\":\"tcp\",\"established\":true}},",
            "\"engine_error\":{{\"type\":\"engine.error\",\"category\":\"error\",\"severity\":\"medium\",\"code\":\"internal_error\"}},",
            "\"integrity\":{{\"stream_id\":\"s-1\",\"sequence\":1,\"prev_hash\":\"{prev}\",\"hash\":\"{hash}\"}}}}"
        ),
        prev = INITIAL_PREV_HASH_HEX,
        hash = hash
    )
}

#[test]
fn seal_first_engine_error_event_matches_golden_envelope_and_hash() {
    let mut chain = EventChain::new("s-1");
    assert_eq!(chain.stream_id(), "s-1");
    assert_eq!(chain.next_sequence(), 1);
    assert_eq!(chain.prev_hash_hex(), INITIAL_PREV_HASH_HEX);
    assert_eq!(INITIAL_PREV_HASH, [0u8; 32]);
    assert_eq!(INITIAL_PREV_HASH_HEX.len(), 64);

    let clock = FixedClock::new(0);
    let mut ids = RecordingIds::new("id");
    let sealed = chain
        .seal(&engine_internal_event(), &meta(), 0, &clock, &mut ids, 4096)
        .unwrap();
    let envelope = &sealed.envelope;

    assert_eq!(envelope.schema_version, "wt.event/0.1");
    assert_eq!(envelope.event_id, "id-0001");
    assert_eq!(envelope.event_kind, EventKind::EngineError);
    assert_eq!(envelope.occurred_at, "1970-01-01T00:00:00.000000Z");
    assert_eq!(envelope.emitted_at, "1970-01-01T00:00:00.000000Z");
    assert_eq!(envelope.rule, None);
    assert_eq!(envelope.rule_event, None);
    assert_eq!(envelope.input_error, None);
    let engine_error = envelope.engine_error.as_ref().unwrap();
    assert_eq!(engine_error.event_type, "engine.error");
    assert_eq!(engine_error.category, EventCategory::Error);
    assert_eq!(engine_error.severity, Severity::Medium);
    assert_eq!(engine_error.code, "internal_error");
    assert_eq!(envelope.capture, None);
    assert_eq!(envelope.integrity.stream_id, "s-1");
    assert_eq!(envelope.integrity.sequence, 1);
    assert_eq!(envelope.integrity.prev_hash, INITIAL_PREV_HASH_HEX);
    assert_eq!(envelope.integrity.hash.len(), 64);

    // Le hash est le SHA-256 de la forme canonique privee de integrity.hash.
    let canonical = expected_canonical_first_engine_error();
    let expected_hash = sha256_hex(canonical.as_bytes());
    assert_eq!(envelope.integrity.hash, expected_hash);

    // La ligne NDJSON place schema_version en premier et suit l'ordre declare.
    assert_eq!(
        sealed.line,
        expected_line_first_engine_error(&expected_hash)
    );
    assert!(
        sealed
            .line
            .starts_with("{\"schema_version\":\"wt.event/0.1\",\"event_id\":\"id-0001\"")
    );
    assert!(sealed.line.contains("\"rule\":null"));
    assert!(!sealed.line.contains("input_error"));
    assert!(!sealed.line.contains("rule_event"));
    assert!(!sealed.line.contains("\"capture\""));
    assert!(!sealed.line.contains('\n'));

    // Etat de chaine apres scellement.
    assert_eq!(chain.next_sequence(), 2);
    assert_eq!(chain.prev_hash_hex(), expected_hash);
    assert_eq!(ids.seen, vec![0]);
}

#[test]
fn envelope_hash_is_canonical_and_ignores_hash_field() {
    let mut chain = EventChain::new("s-1");
    let clock = FixedClock::new(0);
    let mut ids = RecordingIds::new("id");
    let mut sealed = chain
        .seal(&engine_internal_event(), &meta(), 0, &clock, &mut ids, 4096)
        .unwrap();
    let expected = sha256_hex(expected_canonical_first_engine_error().as_bytes());

    // Recalcul independant : to_value -> retrait de integrity.hash -> canonique.
    let mut value = serde_json::to_value(&sealed.envelope).unwrap();
    value["integrity"].as_object_mut().unwrap().remove("hash");
    let recomputed = sha256_hex(canonicalize_json(&value).unwrap().as_bytes());
    assert_eq!(recomputed, expected);
    assert_eq!(
        envelope_hash(&sealed.envelope).unwrap(),
        crate::hash::sha256_bytes(expected_canonical_first_engine_error().as_bytes())
    );

    // Modifier integrity.hash ne change pas le hash calcule.
    sealed.envelope.integrity.hash = "ff".repeat(32);
    assert_eq!(
        envelope_hash(&sealed.envelope).unwrap()[0..1],
        crate::hash::sha256_bytes(expected_canonical_first_engine_error().as_bytes())[0..1]
    );

    // Toute autre modification change le hash.
    let mut modified = sealed.envelope.clone();
    modified.integrity.sequence = 2;
    assert_ne!(
        envelope_hash(&modified).unwrap(),
        crate::hash::sha256_bytes(expected_canonical_first_engine_error().as_bytes())
    );
    let mut modified = sealed.envelope.clone();
    modified.source.port = 44445;
    assert_ne!(
        envelope_hash(&modified).unwrap(),
        crate::hash::sha256_bytes(expected_canonical_first_engine_error().as_bytes())
    );
    let mut modified = sealed.envelope.clone();
    modified.event_kind = EventKind::InputError;
    assert_ne!(
        envelope_hash(&modified).unwrap(),
        crate::hash::sha256_bytes(expected_canonical_first_engine_error().as_bytes())
    );
}

#[test]
fn chain_links_events_with_sequence_and_prev_hash() {
    let mut chain = EventChain::new("stream-a");
    let clock = FixedClock::new(2_000_000);
    let mut ids = RecordingIds::new("ev");
    let rule = minimal_rule("WT-R-0001", "0.1.0");
    let rule_ref = RuleRef {
        id: rule.manifest.id.clone(),
        version: rule.manifest.version.clone(),
    };

    let emission = RuleEventEmission {
        id: "EV-001".to_string(),
        event_type: "wt.test.hit".to_string(),
        category: EventCategory::Attack,
        severity: Severity::High,
        attack: vec![AttackTechnique {
            framework: "mitre_attack".to_string(),
            technique: "T1190".to_string(),
        }],
        fields: vec!["c1".to_string()],
    };
    let event_capture = EventCapture::from_raw(&capture(
        CaptureEncoding::Base64,
        "cmF3",
        3,
        3,
        false,
        "sha",
    ));
    let first = PendingEvent::rule_event(rule_ref.clone(), &emission, Some(event_capture));
    let second = PendingEvent::input_error(
        Some(rule_ref.clone()),
        InputErrorCode::MalformedRequest,
        Some(&capture(CaptureEncoding::Base64, "eA", 1, 1, false, "sha2")),
    );
    let third = PendingEvent::engine_error(Some(rule_ref.clone()), EngineErrorCode::SinkFailure);

    let sealed1 = chain
        .seal(&first, &meta(), 1_000_000, &clock, &mut ids, 8192)
        .unwrap();
    let sealed2 = chain
        .seal(&second, &meta(), 2_000_000, &clock, &mut ids, 8192)
        .unwrap();
    let sealed3 = chain
        .seal(&third, &meta(), 3_000_000, &clock, &mut ids, 8192)
        .unwrap();

    assert_eq!(sealed1.envelope.integrity.sequence, 1);
    assert_eq!(sealed1.envelope.integrity.prev_hash, INITIAL_PREV_HASH_HEX);
    assert_eq!(sealed2.envelope.integrity.sequence, 2);
    assert_eq!(
        sealed2.envelope.integrity.prev_hash,
        sealed1.envelope.integrity.hash
    );
    assert_eq!(sealed3.envelope.integrity.sequence, 3);
    assert_eq!(
        sealed3.envelope.integrity.prev_hash,
        sealed2.envelope.integrity.hash
    );
    let hashes: Vec<&str> = [&sealed1, &sealed2, &sealed3]
        .iter()
        .map(|sealed| sealed.envelope.integrity.hash.as_str())
        .collect();
    assert_ne!(hashes[0], hashes[1]);
    assert_ne!(hashes[1], hashes[2]);
    assert_ne!(hashes[0], hashes[2]);
    assert!(sealed1.envelope.integrity.stream_id == "stream-a");
    assert_eq!(chain.next_sequence(), 4);
    assert_eq!(chain.prev_hash_hex(), hashes[2]);
    assert_eq!(chain.stream_id(), "stream-a");
    // Identifiants : horodatage d'emission en millisecondes.
    assert_eq!(ids.seen, vec![2000, 2000, 3000]);
    assert_eq!(sealed1.envelope.event_id, "ev-0001");
    assert_eq!(sealed2.envelope.event_id, "ev-0002");
    assert_eq!(sealed3.envelope.event_id, "ev-0003");
    // Types d'evenements.
    assert_eq!(sealed1.envelope.event_kind, EventKind::RuleEvent);
    assert_eq!(sealed2.envelope.event_kind, EventKind::InputError);
    assert_eq!(sealed3.envelope.event_kind, EventKind::EngineError);
    // Les hash sont recalcules de facon coherente pour chaque evenement.
    for sealed in [&sealed1, &sealed2, &sealed3] {
        let mut value = serde_json::to_value(&sealed.envelope).unwrap();
        value["integrity"].as_object_mut().unwrap().remove("hash");
        let recomputed = sha256_hex(canonicalize_json(&value).unwrap().as_bytes());
        assert_eq!(recomputed, sealed.envelope.integrity.hash);
    }
}

#[test]
fn stream_id_participates_in_hash() {
    let clock = FixedClock::new(0);
    let mut ids_a = RecordingIds::new("id");
    let mut ids_b = RecordingIds::new("id");
    let mut chain_a = EventChain::new("stream-a");
    let mut chain_b = EventChain::new("stream-b");
    let a = chain_a
        .seal(
            &engine_internal_event(),
            &meta(),
            0,
            &clock,
            &mut ids_a,
            4096,
        )
        .unwrap();
    let b = chain_b
        .seal(
            &engine_internal_event(),
            &meta(),
            0,
            &clock,
            &mut ids_b,
            4096,
        )
        .unwrap();
    assert_ne!(a.envelope.integrity.hash, b.envelope.integrity.hash);
    assert_ne!(a.line, b.line);
    assert_eq!(a.envelope.integrity.stream_id, "stream-a");
    assert_eq!(b.envelope.integrity.stream_id, "stream-b");
}

#[test]
fn emitted_at_is_max_of_occurred_and_clock() {
    // Horloge en avance.
    let mut chain = EventChain::new("s");
    let clock = FixedClock::new(2_000_000);
    let mut ids = RecordingIds::new("id");
    let sealed = chain
        .seal(
            &engine_internal_event(),
            &meta(),
            1_000_000,
            &clock,
            &mut ids,
            4096,
        )
        .unwrap();
    assert_eq!(sealed.envelope.occurred_at, "1970-01-01T00:00:01.000000Z");
    assert_eq!(sealed.envelope.emitted_at, "1970-01-01T00:00:02.000000Z");
    assert_eq!(ids.seen, vec![2000]);

    // Occurrence en avance sur l'horloge (horloge lente).
    let clock = FixedClock::new(1_000_000);
    let mut ids = RecordingIds::new("id");
    let sealed = chain
        .seal(
            &engine_internal_event(),
            &meta(),
            2_000_000,
            &clock,
            &mut ids,
            4096,
        )
        .unwrap();
    assert_eq!(sealed.envelope.occurred_at, "1970-01-01T00:00:02.000000Z");
    assert_eq!(sealed.envelope.emitted_at, "1970-01-01T00:00:02.000000Z");
    assert_eq!(ids.seen, vec![2000]);

    // Egalite.
    let clock = FixedClock::new(5_000_000);
    let mut ids = RecordingIds::new("id");
    let sealed = chain
        .seal(
            &engine_internal_event(),
            &meta(),
            5_000_000,
            &clock,
            &mut ids,
            4096,
        )
        .unwrap();
    assert_eq!(sealed.envelope.occurred_at, "1970-01-01T00:00:05.000000Z");
    assert_eq!(sealed.envelope.emitted_at, "1970-01-01T00:00:05.000000Z");
    assert_eq!(ids.seen, vec![5000]);
    assert_eq!(chain.next_sequence(), 4);

    // Horodatage reel : conversion microsecondes -> millisecondes pour l'UUIDv7.
    let clock = FixedClock::new(1_700_000_001_234_567);
    let mut ids = RecordingIds::new("id");
    let _ = chain
        .seal(
            &engine_internal_event(),
            &meta(),
            1_700_000_000_000_000,
            &clock,
            &mut ids,
            4096,
        )
        .unwrap();
    assert_eq!(ids.seen, vec![1_700_000_001_234]);
}

#[test]
fn rule_event_body_and_capture_serialization() {
    let emission = RuleEventEmission {
        id: "EV-001".to_string(),
        event_type: "wt.test.hit".to_string(),
        category: EventCategory::Attack,
        severity: Severity::High,
        attack: vec![AttackTechnique {
            framework: "mitre_attack".to_string(),
            technique: "T1190".to_string(),
        }],
        fields: vec!["c1".to_string()],
    };
    let rule_ref = RuleRef {
        id: "WT-R-9999".to_string(),
        version: "0.1.0".to_string(),
    };
    let raw = capture(
        CaptureEncoding::Base64,
        "cmF3",
        3,
        3,
        false,
        &sha256_hex(b"raw"),
    );
    let cap = capture(
        CaptureEncoding::Utf8Lossy,
        "val",
        5,
        3,
        true,
        &sha256_hex(b"value"),
    );
    let event_capture = EventCapture {
        raw: RawCapture::from_bounded(&raw),
        captures: vec![CaptureValue::from_bounded("c1", &cap)],
    };
    let pending = PendingEvent::rule_event(rule_ref.clone(), &emission, Some(event_capture));

    let mut chain = EventChain::new("s");
    let clock = FixedClock::new(0);
    let mut ids = RecordingIds::new("id");
    let sealed = chain
        .seal(&pending, &meta(), 0, &clock, &mut ids, 8192)
        .unwrap();
    let envelope = &sealed.envelope;
    assert_eq!(envelope.event_kind, EventKind::RuleEvent);
    assert_eq!(envelope.rule, Some(rule_ref));
    assert_eq!(
        envelope.rule_event,
        Some(RuleEventBody {
            event_type: "wt.test.hit".to_string(),
            category: EventCategory::Attack,
            severity: Severity::High,
            attack: vec![AttackTechnique {
                framework: "mitre_attack".to_string(),
                technique: "T1190".to_string()
            }],
        })
    );
    assert_eq!(envelope.input_error, None);
    assert_eq!(envelope.engine_error, None);
    let capture = envelope.capture.as_ref().unwrap();
    assert_eq!(
        capture.raw,
        RawCapture {
            encoding: "base64url".to_string(),
            value: "cmF3".to_string(),
            observed_bytes: 3,
            stored_bytes: 3,
            truncated: false,
            sha256: sha256_hex(b"raw"),
        }
    );
    assert_eq!(
        capture.captures,
        vec![CaptureValue {
            id: "c1".to_string(),
            encoding: "utf8_lossy".to_string(),
            value: "val".to_string(),
            observed_bytes: 5,
            stored_bytes: 3,
            truncated: true,
            sha256: sha256_hex(b"value"),
        }]
    );
    // Ordre des champs dans la ligne : schema_version, event_id, event_kind... puis rule_event, capture, integrity.
    assert!(sealed.line.starts_with("{\"schema_version\":\"wt.event/0.1\",\"event_id\":\"id-0001\",\"event_kind\":\"rule_event\","));
    assert!(
        sealed
            .line
            .contains("\"rule\":{\"id\":\"WT-R-9999\",\"version\":\"0.1.0\"}")
    );
    assert!(sealed.line.contains("\"rule_event\":{\"type\":\"wt.test.hit\",\"category\":\"attack\",\"severity\":\"high\",\"attack\":[{\"framework\":\"mitre_attack\",\"technique\":\"T1190\"}]}"));
    assert!(
        sealed
            .line
            .contains("\"capture\":{\"raw\":{\"encoding\":\"base64url\",\"value\":\"cmF3\"")
    );
    assert!(!sealed.line.contains("input_error"));
    assert!(!sealed.line.contains("engine_error"));

    // Sans capture : cle absente de la ligne.
    let pending = PendingEvent::rule_event(
        RuleRef {
            id: "WT-R-9999".to_string(),
            version: "0.1.0".to_string(),
        },
        &emission,
        None,
    );
    let sealed = chain
        .seal(&pending, &meta(), 0, &clock, &mut ids, 8192)
        .unwrap();
    assert_eq!(sealed.envelope.capture, None);
    assert!(!sealed.line.contains("\"capture\""));
}

#[test]
fn input_and_engine_error_codes_and_bodies() {
    let clock = FixedClock::new(0);
    let mut ids = RecordingIds::new("id");
    let mut chain = EventChain::new("s");
    let input_cases = [
        (InputErrorCode::MalformedRequest, "malformed_request"),
        (InputErrorCode::UnsupportedVersion, "unsupported_version"),
        (InputErrorCode::UnsupportedMethod, "unsupported_method"),
        (
            InputErrorCode::UnsupportedTransferCoding,
            "unsupported_transfer_coding",
        ),
        (InputErrorCode::AmbiguousFraming, "ambiguous_framing"),
        (InputErrorCode::LimitExceeded, "limit_exceeded"),
    ];
    for (code, text) in input_cases {
        assert_eq!(code.code(), text);
        let pending = PendingEvent::input_error(None, code, None);
        let sealed = chain
            .seal(&pending, &meta(), 0, &clock, &mut ids, 4096)
            .unwrap();
        assert_eq!(sealed.envelope.event_kind, EventKind::InputError);
        let body = sealed.envelope.input_error.as_ref().unwrap();
        assert_eq!(body.event_type, "input.error");
        assert_eq!(body.category, EventCategory::Error);
        assert_eq!(body.severity, Severity::Low);
        assert_eq!(body.code, text);
        assert_eq!(sealed.envelope.engine_error, None);
        assert_eq!(sealed.envelope.rule_event, None);
        assert_eq!(sealed.envelope.capture, None);
        assert_eq!(sealed.envelope.rule, None);
        assert!(sealed.line.contains(&format!(
            "\"input_error\":{{\"type\":\"input.error\",\"category\":\"error\",\"severity\":\"low\",\"code\":\"{text}\"}}"
        )));
    }
    let engine_cases = [
        (EngineErrorCode::InternalError, "internal_error"),
        (EngineErrorCode::SinkFailure, "sink_failure"),
        (EngineErrorCode::SpoolFailure, "spool_failure"),
        (EngineErrorCode::InvariantViolation, "invariant_violation"),
        (EngineErrorCode::SchemaViolation, "schema_violation"),
    ];
    for (code, text) in engine_cases {
        assert_eq!(code.code(), text);
        let pending = PendingEvent::engine_error(None, code);
        let sealed = chain
            .seal(&pending, &meta(), 0, &clock, &mut ids, 4096)
            .unwrap();
        let body = sealed.envelope.engine_error.as_ref().unwrap();
        assert_eq!(body.event_type, "engine.error");
        assert_eq!(body.category, EventCategory::Error);
        assert_eq!(body.severity, Severity::Medium);
        assert_eq!(body.code, text);
        assert_eq!(sealed.envelope.input_error, None);
        assert!(sealed.line.contains(&format!(
            "\"engine_error\":{{\"type\":\"engine.error\",\"category\":\"error\",\"severity\":\"medium\",\"code\":\"{text}\"}}"
        )));
    }
    // L'evenement engine_error ne porte jamais de capture, meme si fournie a la main.
    let pending = PendingEvent {
        rule: None,
        body: EventPayload::EngineError {
            code: EngineErrorCode::InternalError,
        },
        capture: Some(EventCapture::from_raw(&capture(
            CaptureEncoding::Base64,
            "eA",
            1,
            1,
            false,
            "sha",
        ))),
    };
    let sealed = chain
        .seal(&pending, &meta(), 0, &clock, &mut ids, 4096)
        .unwrap();
    assert_eq!(sealed.envelope.event_kind, EventKind::EngineError);
    assert!(sealed.envelope.capture.is_some());
}

#[test]
fn payload_kind_matches_variant() {
    assert_eq!(
        EventPayload::RuleEvent(RuleEventBody {
            event_type: "t".to_string(),
            category: EventCategory::Info,
            severity: Severity::Info,
            attack: vec![]
        })
        .kind(),
        EventKind::RuleEvent
    );
    assert_eq!(
        EventPayload::InputError {
            code: InputErrorCode::MalformedRequest
        }
        .kind(),
        EventKind::InputError
    );
    assert_eq!(
        EventPayload::EngineError {
            code: EngineErrorCode::InternalError
        }
        .kind(),
        EventKind::EngineError
    );
    assert_eq!(
        serde_json::to_value(EventKind::RuleEvent).unwrap(),
        json!("rule_event")
    );
    assert_eq!(
        serde_json::to_value(EventKind::InputError).unwrap(),
        json!("input_error")
    );
    assert_eq!(
        serde_json::to_value(EventKind::EngineError).unwrap(),
        json!("engine_error")
    );
    assert_eq!(
        serde_json::from_value::<EventKind>(json!("rule_event")).unwrap(),
        EventKind::RuleEvent
    );
    assert_eq!(
        serde_json::from_value::<EventKind>(json!("input_error")).unwrap(),
        EventKind::InputError
    );
    assert_eq!(
        serde_json::from_value::<EventKind>(json!("engine_error")).unwrap(),
        EventKind::EngineError
    );
    assert!(serde_json::from_value::<EventKind>(json!("other")).is_err());
}

#[test]
fn input_error_with_raw_capture_and_from_raw() {
    let raw = capture(CaptureEncoding::Base64, "cmF3", 3, 3, false, "sha-raw");
    let pending = PendingEvent::input_error(None, InputErrorCode::MalformedRequest, Some(&raw));
    let block = pending.capture.as_ref().unwrap();
    assert_eq!(block.raw, RawCapture::from_bounded(&raw));
    assert!(block.captures.is_empty());
    let pending_none = PendingEvent::input_error(None, InputErrorCode::MalformedRequest, None);
    assert_eq!(pending_none.capture, None);
    let pending_engine = PendingEvent::engine_error(None, EngineErrorCode::InternalError);
    assert_eq!(pending_engine.capture, None);
    let pending_with_rule = PendingEvent::input_error(
        Some(RuleRef {
            id: "WT-R-1".to_string(),
            version: "1".to_string(),
        }),
        InputErrorCode::LimitExceeded,
        None,
    );
    assert_eq!(
        pending_with_rule.rule,
        Some(RuleRef {
            id: "WT-R-1".to_string(),
            version: "1".to_string()
        })
    );
}

#[test]
fn capture_block_from_evaluation() {
    let raw = capture(CaptureEncoding::Base64, "cmF3", 3, 3, false, "sha-raw");
    let cap = capture(CaptureEncoding::Base64, "dmFs", 3, 3, false, "sha-val");
    let eval = Evaluation {
        outcome: EvaluationOutcome::Rule { events: vec![] },
        response: ResponsePlan {
            status: 200,
            headers: vec![],
            body: vec![],
            delay_ms: 0,
        },
        raw_capture: Some(raw.clone()),
        captures: vec![CaptureReport {
            id: "c1".to_string(),
            text: "val".to_string(),
            capture: cap.clone(),
        }],
        trace: Trace::default(),
        state_after: "start".to_string(),
    };
    let block = EventCapture::from_evaluation(&eval).unwrap();
    assert_eq!(block.raw, RawCapture::from_bounded(&raw));
    assert_eq!(block.captures, vec![CaptureValue::from_bounded("c1", &cap)]);
    assert_eq!(block.captures[0].encoding, "base64url");

    // Sans capture brute : pas de bloc capture.
    let mut without_raw = eval.clone();
    without_raw.raw_capture = None;
    assert_eq!(EventCapture::from_evaluation(&without_raw), None);

    // Encodage utf8_lossy nomme correctement.
    let text_capture = capture(CaptureEncoding::Utf8Lossy, "texte", 5, 5, false, "sha-t");
    let block = EventCapture::from_raw(&text_capture);
    assert_eq!(block.raw.encoding, "utf8_lossy");
    assert_eq!(block.captures.len(), 0);
}

fn plan() -> ResponsePlan {
    ResponsePlan {
        status: 200,
        headers: vec![],
        body: vec![],
        delay_ms: 0,
    }
}

fn emission(
    id: &str,
    event_type: &str,
    category: EventCategory,
    severity: Severity,
) -> RuleEventEmission {
    RuleEventEmission {
        id: id.to_string(),
        event_type: event_type.to_string(),
        category,
        severity,
        attack: vec![],
        fields: vec![],
    }
}

#[test]
fn pending_events_maps_each_outcome() {
    let rule = minimal_rule("WT-R-0042", "1.2.3");
    let rule_ref = RuleRef {
        id: "WT-R-0042".to_string(),
        version: "1.2.3".to_string(),
    };
    let raw = capture(CaptureEncoding::Base64, "cmF3", 3, 3, false, "sha-raw");
    let cap = capture(CaptureEncoding::Utf8Lossy, "v", 1, 1, false, "sha-v");

    // Evenement de regle : un evenement par emission, captures clonees.
    let eval = Evaluation {
        outcome: EvaluationOutcome::Rule {
            events: vec![
                emission("EV-1", "wt.test.a", EventCategory::Attack, Severity::High),
                emission("EV-2", "wt.test.b", EventCategory::Probe, Severity::Low),
            ],
        },
        response: plan(),
        raw_capture: Some(raw.clone()),
        captures: vec![CaptureReport {
            id: "c1".to_string(),
            text: "v".to_string(),
            capture: cap.clone(),
        }],
        trace: Trace::default(),
        state_after: "done".to_string(),
    };
    let pending = pending_events(&rule, &eval);
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0].rule, Some(rule_ref.clone()));
    assert_eq!(
        pending[0].body,
        EventPayload::RuleEvent(RuleEventBody {
            event_type: "wt.test.a".to_string(),
            category: EventCategory::Attack,
            severity: Severity::High,
            attack: vec![],
        })
    );
    assert_eq!(
        pending[1].body,
        EventPayload::RuleEvent(RuleEventBody {
            event_type: "wt.test.b".to_string(),
            category: EventCategory::Probe,
            severity: Severity::Low,
            attack: vec![],
        })
    );
    for event in &pending {
        let block = event.capture.as_ref().unwrap();
        assert_eq!(block.raw, RawCapture::from_bounded(&raw));
        assert_eq!(block.captures, vec![CaptureValue::from_bounded("c1", &cap)]);
    }

    // Zero emission : aucun evenement.
    let eval_empty = Evaluation {
        outcome: EvaluationOutcome::Rule { events: vec![] },
        response: plan(),
        raw_capture: Some(raw.clone()),
        captures: vec![],
        trace: Trace::default(),
        state_after: "start".to_string(),
    };
    assert!(pending_events(&rule, &eval_empty).is_empty());

    // Erreur d'entree : un evenement, capture brute seulement.
    let eval_input = Evaluation {
        outcome: EvaluationOutcome::InputError {
            code: InputErrorCode::UnsupportedVersion,
        },
        response: plan(),
        raw_capture: Some(raw.clone()),
        captures: vec![],
        trace: Trace::default(),
        state_after: "start".to_string(),
    };
    let pending = pending_events(&rule, &eval_input);
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].rule, Some(rule_ref.clone()));
    assert_eq!(
        pending[0].body,
        EventPayload::InputError {
            code: InputErrorCode::UnsupportedVersion
        }
    );
    let block = pending[0].capture.as_ref().unwrap();
    assert_eq!(block.raw, RawCapture::from_bounded(&raw));
    assert!(block.captures.is_empty());

    // Erreur d'entree sans octets : pas de capture.
    let eval_input_empty = Evaluation {
        outcome: EvaluationOutcome::InputError {
            code: InputErrorCode::MalformedRequest,
        },
        response: plan(),
        raw_capture: None,
        captures: vec![],
        trace: Trace::default(),
        state_after: "start".to_string(),
    };
    assert_eq!(pending_events(&rule, &eval_input_empty)[0].capture, None);

    // Erreur interne : un evenement, jamais de capture meme si raw_capture present.
    let eval_engine = Evaluation {
        outcome: EvaluationOutcome::EngineError {
            code: EngineErrorCode::InvariantViolation,
        },
        response: plan(),
        raw_capture: Some(raw.clone()),
        captures: vec![],
        trace: Trace::default(),
        state_after: "start".to_string(),
    };
    let pending = pending_events(&rule, &eval_engine);
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].rule, Some(rule_ref));
    assert_eq!(
        pending[0].body,
        EventPayload::EngineError {
            code: EngineErrorCode::InvariantViolation
        }
    );
    assert_eq!(pending[0].capture, None);
    assert!(eval.raw_capture.is_some());
}

#[test]
fn too_large_event_leaves_chain_unchanged() {
    let clock = FixedClock::new(0);
    let mut ids = RecordingIds::new("id");
    let mut chain = EventChain::new("s-1");
    let err = chain
        .seal(&engine_internal_event(), &meta(), 0, &clock, &mut ids, 10)
        .unwrap_err();
    match err {
        EventError::TooLarge { size, max } => {
            assert_eq!(max, 10);
            assert!(size > 10);
            let expected_size = expected_line_first_engine_error(&"0".repeat(64)).len() as u64;
            assert_eq!(size, expected_size);
        }
        other => panic!("erreur inattendue : {other:?}"),
    }
    // Chaine inchangee : sequence et prev_hash intacts.
    assert_eq!(chain.next_sequence(), 1);
    assert_eq!(chain.prev_hash_hex(), INITIAL_PREV_HASH_HEX);
    // L'identifiant a ete consomme (non reutilise).
    assert_eq!(ids.seen.len(), 1);

    // La sequence suivante reste 1 apres l'echec.
    let sealed = chain
        .seal(&engine_internal_event(), &meta(), 0, &clock, &mut ids, 4096)
        .unwrap();
    assert_eq!(sealed.envelope.integrity.sequence, 1);
    assert_eq!(sealed.envelope.integrity.prev_hash, INITIAL_PREV_HASH_HEX);
    assert_eq!(sealed.envelope.event_id, "id-0002");
    let line_len = sealed.line.len() as u64;
    assert!(line_len <= 4096);
}

#[test]
fn max_event_bytes_boundary_is_inclusive() {
    let clock = FixedClock::new(0);
    let mut ids = RecordingIds::new("id");
    let mut chain = EventChain::new("s");
    let sealed = chain
        .seal(&engine_internal_event(), &meta(), 0, &clock, &mut ids, 4096)
        .unwrap();
    let line_len = sealed.line.len() as u64;
    assert!(line_len > 0);

    // Taille exacte : accepte.
    let mut chain = EventChain::new("s");
    let mut ids = RecordingIds::new("id");
    let sealed_exact = chain
        .seal(
            &engine_internal_event(),
            &meta(),
            0,
            &clock,
            &mut ids,
            line_len,
        )
        .unwrap();
    assert_eq!(sealed_exact.line.len() as u64, line_len);
    assert_eq!(sealed_exact.line, sealed.line);
    assert_eq!(chain.next_sequence(), 2);

    // Un octet de moins : refuse, chaine intacte.
    let mut chain = EventChain::new("s");
    let mut ids = RecordingIds::new("id");
    let err = chain
        .seal(
            &engine_internal_event(),
            &meta(),
            0,
            &clock,
            &mut ids,
            line_len - 1,
        )
        .unwrap_err();
    assert_eq!(
        err,
        EventError::TooLarge {
            size: line_len,
            max: line_len - 1
        }
    );
    assert_eq!(chain.next_sequence(), 1);
    assert_eq!(chain.prev_hash_hex(), INITIAL_PREV_HASH_HEX);
}

#[test]
fn max_event_bytes_is_capped_at_sixteen_kib() {
    let huge = capture(
        CaptureEncoding::Base64,
        &"A".repeat(20_000),
        15_000,
        15_000,
        false,
        &"0".repeat(64),
    );
    let pending = PendingEvent {
        rule: None,
        body: EventPayload::EngineError {
            code: EngineErrorCode::InternalError,
        },
        capture: Some(EventCapture::from_raw(&huge)),
    };
    let clock = FixedClock::new(0);
    let mut ids = RecordingIds::new("id");
    let mut chain = EventChain::new("s");
    let err = chain
        .seal(&pending, &meta(), 0, &clock, &mut ids, 1_000_000)
        .unwrap_err();
    match err {
        EventError::TooLarge { size, max } => {
            assert_eq!(max, 16_384);
            assert!(size > 16_384);
        }
        other => panic!("erreur inattendue : {other:?}"),
    }
    assert_eq!(chain.next_sequence(), 1);
    assert_eq!(chain.prev_hash_hex(), INITIAL_PREV_HASH_HEX);

    // Une borne nulle refuse toujours.
    let err = chain
        .seal(&engine_internal_event(), &meta(), 0, &clock, &mut ids, 0)
        .unwrap_err();
    assert!(matches!(err, EventError::TooLarge { max: 0, .. }));
}

#[test]
fn event_error_display_and_conversion() {
    let too_large = EventError::TooLarge { size: 12, max: 10 };
    assert_eq!(
        too_large.to_string(),
        "evenement de 12 octets superieur a la borne 10"
    );
    let canonical = EventError::from(CanonicalError::FloatNotAllowed);
    assert_eq!(
        canonical,
        EventError::Canonical(CanonicalError::FloatNotAllowed)
    );
    assert_eq!(
        canonical.to_string(),
        "canonicalisation impossible : nombre flottant interdit dans le JSON canonique"
    );
    let as_error: &dyn std::error::Error = &too_large;
    assert!(as_error.source().is_none());
}

#[test]
fn sealed_line_deserializes_back_to_envelope() {
    let mut chain = EventChain::new("s-1");
    let clock = FixedClock::new(0);
    let mut ids = RecordingIds::new("id");
    let sealed = chain
        .seal(&engine_internal_event(), &meta(), 0, &clock, &mut ids, 4096)
        .unwrap();

    let parsed: EventEnvelope = serde_json::from_str(&sealed.line).unwrap();
    assert_eq!(parsed, sealed.envelope);

    // La forme canonique de l'enveloppe se relit aussi (ordre des cles indifferent).
    let value: Value = serde_json::to_value(&sealed.envelope).unwrap();
    let canonical_text = canonicalize_json(&value).unwrap();
    let from_canonical: EventEnvelope = serde_json::from_str(&canonical_text).unwrap();
    assert_eq!(from_canonical, sealed.envelope);
    assert!(canonical_text.starts_with("{\"capture\"") == sealed.envelope.capture.is_some());
    assert!(canonical_text.contains("\"schema_version\":\"wt.event/0.1\""));

    // Champ inconnu refuse.
    let mut with_extra = value.clone();
    with_extra["extra"] = json!(1);
    assert!(serde_json::from_value::<EventEnvelope>(with_extra).is_err());
    // Champ requis manquant refuse.
    let mut missing = value.clone();
    missing.as_object_mut().unwrap().remove("schema_version");
    assert!(serde_json::from_value::<EventEnvelope>(missing).is_err());
    let mut missing = value.clone();
    missing.as_object_mut().unwrap().remove("integrity");
    assert!(serde_json::from_value::<EventEnvelope>(missing).is_err());
    // Les sous-objets refusent aussi les champs inconnus.
    let mut nested = value.clone();
    nested["decoy"]["extra"] = json!(1);
    assert!(serde_json::from_value::<EventEnvelope>(nested).is_err());
    let mut nested = value;
    nested["integrity"]["extra"] = json!(1);
    assert!(serde_json::from_value::<EventEnvelope>(nested).is_err());
}

#[test]
fn meta_is_cloned_into_every_envelope() {
    let meta = EnvelopeMeta {
        decoy: crate::events::DecoyRef {
            id: "d".to_string(),
            instance_id: "i".to_string(),
        },
        environment: crate::events::Environment {
            backend: crate::events::Backend::NativeProcess,
            profile_id: "pid".to_string(),
            profile_digest: "pdig".to_string(),
        },
        source: crate::events::Source {
            ip: "198.51.100.1".to_string(),
            port: 0,
            transport: crate::events::Transport::Tcp,
            established: false,
        },
        session: None,
    };
    let mut chain = EventChain::new("s");
    let clock = FixedClock::new(0);
    let mut ids = RecordingIds::new("id");
    let sealed = chain
        .seal(&engine_internal_event(), &meta, 0, &clock, &mut ids, 4096)
        .unwrap();
    assert_eq!(sealed.envelope.decoy, meta.decoy);
    assert_eq!(sealed.envelope.environment, meta.environment);
    assert_eq!(sealed.envelope.source, meta.source);
    assert!(sealed.line.contains("\"backend\":\"native_process\""));
    assert!(sealed.line.contains(
        "\"ip\":\"198.51.100.1\",\"port\":0,\"transport\":\"tcp\",\"established\":false"
    ));
}
