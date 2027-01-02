//! Enveloppe `wt.event/0.2` : sections effacables, engagements, session.

use serde_json::{Value, json};

use super::support::{FixedClock, RecordingIds, meta};
use crate::capture::project_bytes;
use crate::events::{
    CaptureValue, EngineErrorCode, EnvelopeMeta, EventChain, EventError, InputErrorCode,
    PendingEvent,
};
use crate::events_v2::{
    DefenseClassification, Salts, SealedEventV2, SessionMeta, section_commitment, skeleton_hash,
    verify_v2,
};
use crate::hash::hex_lower;
use crate::model::CaptureEncoding;

const SALTS: Salts = Salts {
    source: [0x11; 32],
    capture: [0x22; 32],
};
const ACCEPTED: u64 = 1_000_000_000_000;

fn session_meta() -> EnvelopeMeta {
    EnvelopeMeta {
        session: Some(SessionMeta {
            session_id: "01900000-0000-7000-8000-000000000001".to_owned(),
            accepted_micros: ACCEPTED,
            request_index: 3,
        }),
        ..meta()
    }
}

fn input_error() -> PendingEvent {
    let mut budget = 16;
    let raw = project_bytes(b"GET", CaptureEncoding::Base64, 16, &mut budget);
    PendingEvent::input_error(None, InputErrorCode::MalformedRequest, Some(&raw))
}

fn seal(
    chain: &mut EventChain,
    pending: &PendingEvent,
    meta: &EnvelopeMeta,
    occurred: u64,
    max: u64,
) -> Result<SealedEventV2, EventError> {
    let clock = FixedClock::new(ACCEPTED + 10);
    let mut ids = RecordingIds::new("id");
    chain.seal_v2(
        pending,
        meta,
        DefenseClassification::NotEligible,
        &SALTS,
        occurred,
        &clock,
        &mut ids,
        max,
    )
}

fn sealed_value() -> Value {
    let mut chain = EventChain::new("s");
    let sealed = seal(
        &mut chain,
        &input_error(),
        &session_meta(),
        ACCEPTED + 5,
        16_384,
    )
    .unwrap();
    serde_json::from_str(&sealed.line).unwrap()
}

/// Recalcule le hash d'ossature, pour isoler le controle qui le suit.
fn rehash(event: &mut Value) {
    let digest = skeleton_hash(event).unwrap();
    event["integrity"]["hash"] = json!(hex_lower(&digest));
}

#[test]
fn seal_v2_carries_session_evidence_and_commitments() {
    let value = sealed_value();
    assert_eq!(value["schema_version"], "wt.event/0.2");
    assert_eq!(value["session_id"], "01900000-0000-7000-8000-000000000001");
    assert_eq!(value["transport_evidence"]["transport"], "tcp");
    assert_eq!(value["transport_evidence"]["basis"], "tcp_accept");
    assert_eq!(value["transport_evidence"]["request_index"], 3);
    assert_eq!(value["defense_classification"], "not_eligible");
    assert_eq!(value["rule"], Value::Null);
    assert!(value.as_object().unwrap().contains_key("rule"));
    assert_eq!(
        value["source"],
        json!({"salt": "11".repeat(32), "ip": "203.0.113.7", "port": 44444})
    );
    assert_eq!(value["capture"]["salt"], "22".repeat(32));
    for section in ["source", "capture"] {
        assert_eq!(
            value["integrity"]["commitments"][section],
            section_commitment(section, &value[section]).unwrap()
        );
    }
    assert_eq!(verify_v2(&value), Ok(()));
}

#[test]
fn erasing_a_section_keeps_the_chain_verifiable() {
    let mut chain = EventChain::new("s");
    let meta = session_meta();
    let first = seal(&mut chain, &input_error(), &meta, ACCEPTED + 5, 16_384).unwrap();
    let second = seal(&mut chain, &input_error(), &meta, ACCEPTED + 6, 16_384).unwrap();
    assert_eq!(second.envelope.integrity.sequence, 2);
    assert_eq!(
        second.envelope.integrity.prev_hash,
        first.envelope.integrity.hash
    );
    let mut value: Value = serde_json::from_str(&first.line).unwrap();
    for section in ["source", "capture"] {
        value.as_object_mut().unwrap().remove(section);
        assert_eq!(
            hex_lower(&skeleton_hash(&value).unwrap()),
            first.envelope.integrity.hash
        );
        // A la reception, une section absente dont l'engagement existe est refusee.
        assert_eq!(verify_v2(&value), Err("engagement de section incoherent"));
    }
}

#[test]
fn a_candidate_value_cannot_be_tested_without_the_salt() {
    let value = sealed_value();
    let mut guess = value["source"].clone();
    guess["salt"] = json!("00".repeat(32));
    assert_ne!(
        section_commitment("source", &guess).unwrap(),
        value["integrity"]["commitments"]["source"]
    );
    assert_ne!(
        section_commitment("source", &value["source"]).unwrap(),
        section_commitment("capture", &value["source"]).unwrap()
    );
}

#[test]
fn verify_v2_refuses_every_alteration() {
    for (pointer, replacement, expected) in [
        (
            "/source/ip",
            json!("198.51.100.9"),
            "engagement de section incoherent",
        ),
        (
            "/source/salt",
            json!("33".repeat(32)),
            "engagement de section incoherent",
        ),
        (
            "/capture/raw/value",
            json!("AAAA"),
            "engagement de section incoherent",
        ),
        (
            "/integrity/commitments/capture",
            Value::Null,
            "engagement de section incoherent",
        ),
        ("/event_id", json!("autre"), "hash d'enveloppe incoherent"),
        (
            "/integrity/hash",
            json!("0".repeat(64)),
            "hash d'enveloppe incoherent",
        ),
    ] {
        let mut value = sealed_value();
        *value.pointer_mut(pointer).unwrap() = replacement;
        assert_eq!(verify_v2(&value), Err(expected), "{pointer}");
    }
}

#[test]
fn verify_v2_refuses_a_shared_salt_and_disordered_dates() {
    let mut value = sealed_value();
    value["capture"]["salt"] = value["source"]["salt"].clone();
    let commitment = section_commitment("capture", &value["capture"]).unwrap();
    value["integrity"]["commitments"]["capture"] = json!(commitment);
    rehash(&mut value);
    assert_eq!(verify_v2(&value), Err("sel partage entre sections"));

    for pointer in ["/occurred_at", "/transport_evidence/accepted_at"] {
        let mut value = sealed_value();
        *value.pointer_mut(pointer).unwrap() = json!("2999-01-01T00:00:00.000000Z");
        rehash(&mut value);
        assert_eq!(verify_v2(&value), Err("dates incoherentes"), "{pointer}");
    }
}

#[test]
fn verify_v2_refuses_incoherent_truncation() {
    for (key, value) in [
        ("truncated", json!(true)),
        ("stored_bytes", json!(4)),
        ("observed_bytes", Value::Null),
    ] {
        let mut event = sealed_value();
        event["capture"]["raw"][key] = value;
        let commitment = section_commitment("capture", &event["capture"]).unwrap();
        event["integrity"]["commitments"]["capture"] = json!(commitment);
        rehash(&mut event);
        assert_eq!(verify_v2(&event), Err("troncature incoherente"), "{key}");
    }
}

#[test]
fn dates_never_precede_the_accept() {
    let mut chain = EventChain::new("s");
    let sealed = seal(&mut chain, &input_error(), &session_meta(), 0, 16_384).unwrap();
    let accepted = sealed.envelope.transport_evidence.unwrap().accepted_at;
    assert_eq!(sealed.envelope.occurred_at, accepted);
    assert!(sealed.envelope.emitted_at >= sealed.envelope.occurred_at);
}

#[test]
fn equal_dates_are_coherent() {
    // L'horloge du test vaut `ACCEPTED + 10` : egale a l'acceptation puis a
    // l'emission.
    for occurred in [ACCEPTED, ACCEPTED + 100] {
        let mut chain = EventChain::new("s");
        let sealed = seal(
            &mut chain,
            &input_error(),
            &session_meta(),
            occurred,
            16_384,
        )
        .unwrap();
        assert_eq!(
            verify_v2(&serde_json::from_str(&sealed.line).unwrap()),
            Ok(())
        );
    }
}

#[test]
fn only_an_engine_error_may_lack_a_session() {
    let mut chain = EventChain::new("s");
    assert_eq!(
        seal(&mut chain, &input_error(), &meta(), ACCEPTED, 16_384),
        Err(EventError::MissingSession)
    );
    assert_eq!(chain.next_sequence(), 1);
    let pending = PendingEvent::engine_error(None, EngineErrorCode::SpoolFailure);
    let sealed = seal(&mut chain, &pending, &meta(), ACCEPTED, 16_384).unwrap();
    let value: Value = serde_json::from_str(&sealed.line).unwrap();
    for absent in ["session_id", "transport_evidence", "source", "capture"] {
        assert!(value.get(absent).is_none(), "{absent}");
    }
    assert_eq!(
        value["integrity"]["commitments"],
        json!({"source": null, "capture": null})
    );
    assert_eq!(verify_v2(&value), Ok(()));
    assert_eq!(chain.next_sequence(), 2);
}

#[test]
fn seal_v2_respects_the_size_bound() {
    let size = {
        let mut chain = EventChain::new("s");
        let sealed = seal(
            &mut chain,
            &input_error(),
            &session_meta(),
            ACCEPTED,
            16_384,
        )
        .unwrap();
        sealed.line.len() as u64
    };
    let mut chain = EventChain::new("s");
    assert_eq!(
        seal(
            &mut chain,
            &input_error(),
            &session_meta(),
            ACCEPTED,
            size - 1
        ),
        Err(EventError::TooLarge {
            size,
            max: size - 1
        })
    );
    assert_eq!(chain.next_sequence(), 1);
    assert!(seal(&mut chain, &input_error(), &session_meta(), ACCEPTED, size).is_ok());
}

/// Conformite avec les fixtures du contrat, calculees par une autre
/// implementation (`wt-gate`).
#[test]
fn verify_v2_agrees_with_the_schema_fixtures() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schema/event/0.2");
    let read = |path: &str| -> Value {
        serde_json::from_str(&std::fs::read_to_string(root.join("fixtures").join(path)).unwrap())
            .unwrap()
    };
    let mut accepted = 0;
    for fixture in read("index.json")["fixtures"].as_array().unwrap() {
        let path = fixture["path"].as_str().unwrap();
        if fixture["expected"] == "valid" {
            assert_eq!(verify_v2(&read(path)), Ok(()), "{path}");
            accepted += 1;
        }
    }
    assert!(accepted >= 8);
}

#[test]
fn shed_capture_empties_the_heaviest_json_value_first() {
    let value = |id: &str, value: &str| CaptureValue {
        id: id.to_owned(),
        encoding: "utf8_lossy".to_owned(),
        value: value.to_owned(),
        observed_bytes: 9,
        stored_bytes: 9,
        truncated: false,
        sha256: "0".repeat(64),
    };
    let mut pending = input_error();
    let capture = pending.capture.as_mut().unwrap();
    let raw = capture.raw.clone();
    // Quatre octets de controle pesent plus en JSON que dix lettres.
    capture.captures = vec![
        value("letters", "aaaaaaaaaa"),
        value("control", "\u{1}\u{1}\u{1}\u{1}"),
    ];
    for emptied in [1, 0] {
        assert!(pending.shed_capture());
        let capture = pending.capture.as_ref().unwrap();
        let item = &capture.captures[emptied];
        assert_eq!(
            (item.value.as_str(), item.stored_bytes, item.truncated),
            ("", 0, true),
            "{}",
            item.id
        );
        assert_eq!((item.observed_bytes, item.sha256.len()), (9, 64));
        assert_eq!(capture.raw, raw);
    }
    assert!(!pending.shed_capture());
    assert!(!PendingEvent::engine_error(None, EngineErrorCode::SpoolFailure).shed_capture());
}
