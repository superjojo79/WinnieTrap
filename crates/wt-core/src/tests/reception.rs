//! Reception : integrite, chaine, deduplication et sessions.

use serde_json::{Value, json};

use super::contract::{contract, shipped_rule, valid_meta};
use super::support::FixedClock;
use crate::{
    BatchError, Chains, DefenseClassification, EventChain, EventContract, InputErrorCode,
    KnownRules, PendingEvent, RuleRef, SINK_ACK_SCHEMA, Salts, SeededUuidV7, SessionMeta, SinkAck,
    check_event, section_commitment, skeleton_hash, split_batch,
};

const STREAM: &str = "01900000-0000-7000-8000-000000000210";
const SESSION: &str = "01900000-0000-7000-8000-000000000001";
const NOW: u64 = 1_798_761_600_000_000;

fn known() -> KnownRules {
    let rule = shipped_rule();
    [(rule.manifest.id, rule.manifest.version)].into()
}

fn pending() -> PendingEvent {
    let rule = shipped_rule();
    PendingEvent::input_error(
        Some(RuleRef {
            id: rule.manifest.id,
            version: rule.manifest.version,
        }),
        InputErrorCode::UnsupportedMethod,
        None,
    )
}

/// Evenements 0.2 d'une meme session : (rang de requete, port, acceptation).
fn seal_v2(stream: &str, steps: &[(u64, u16, u64)], seed: u8) -> Vec<String> {
    // Reception apres l'occurrence, pour pouvoir deplacer `occurred_at`.
    let clock = FixedClock::new(NOW + 100_000_000);
    let mut chain = EventChain::new(stream);
    let mut ids = SeededUuidV7::from_seed([seed; 32]);
    let salts = Salts {
        source: [1; 32],
        capture: [2; 32],
    };
    steps
        .iter()
        .map(|&(rank, port, accepted)| {
            let mut meta = valid_meta();
            meta.source.port = port;
            meta.session = Some(SessionMeta {
                session_id: SESSION.to_owned(),
                accepted_micros: accepted,
                request_index: rank,
            });
            chain
                .seal_v2(
                    &pending(),
                    &meta,
                    DefenseClassification::NotEligible,
                    &salts,
                    NOW,
                    &clock,
                    &mut ids,
                    16_384,
                )
                .unwrap()
                .line
        })
        .collect()
}

fn seal_v1(stream: &str, count: usize) -> Vec<String> {
    let clock = FixedClock::new(NOW);
    let mut chain = EventChain::new(stream);
    let mut ids = SeededUuidV7::from_seed([3; 32]);
    (0..count)
        .map(|_| {
            chain
                .seal(&pending(), &valid_meta(), NOW, &clock, &mut ids, 16_384)
                .unwrap()
                .line
        })
        .collect()
}

fn refs(lines: &[String]) -> Vec<&str> {
    lines.iter().map(String::as_str).collect()
}

/// Reecrit une ligne 0.2 en recalculant engagements et empreinte.
fn rewrite(line: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(line).unwrap();
    change(&mut value);
    for name in ["source", "capture"] {
        if let Some(section) = value.get(name) {
            let commitment = section_commitment(name, section).unwrap();
            value["integrity"]["commitments"][name] = json!(commitment);
        }
    }
    let hash = crate::hex_lower(&skeleton_hash(&value).unwrap());
    value["integrity"]["hash"] = json!(hash);
    let envelope: crate::EventEnvelopeV2 = serde_json::from_value(value).unwrap();
    serde_json::to_string(&envelope).unwrap()
}

fn refusal(contract: &EventContract, lines: &[String]) -> &'static str {
    Chains::default()
        .plan(contract, &known(), &refs(lines))
        .unwrap_err()
}

#[test]
fn split_batch_bounds_and_shape() {
    assert_eq!(split_batch(b"a\nb\n", 2), Ok(vec!["a", "b"]));
    assert_eq!(split_batch(b"a\nb\nc\n", 2), Err(BatchError::TooMany));
    for (body, code) in [
        (&b""[..], "lot sans saut de ligne final"),
        (b"a", "lot sans saut de ligne final"),
        (b"\n", "lot vide"),
        (b"a\n\nb\n", "ligne vide dans le lot"),
        (b"a\r\n", "retour chariot interdit"),
        (b"\xff\n", "utf8 invalide"),
    ] {
        assert_eq!(split_batch(body, 9), Err(BatchError::Invalid(code)));
    }
}

#[test]
fn check_event_verifies_rule_and_integrity() {
    let contract = contract();
    let v1 = seal_v1(STREAM, 1).remove(0);
    let v2 = seal_v2(STREAM, &[(1, 40_000, NOW)], 1).remove(0);
    for line in [&v1, &v2] {
        check_event(&contract, Some(&known()), line).unwrap();
        assert_eq!(
            check_event(&contract, Some(&KnownRules::new()), line).unwrap_err(),
            "regle inconnue"
        );
    }
    assert_eq!(
        check_event(&contract, Some(&known()), "{}").unwrap_err(),
        "schema ou registre invalide"
    );
    assert_eq!(
        check_event(&contract, Some(&known()), &v1.replace("40000", "40001")).unwrap_err(),
        "hash d'enveloppe incoherent"
    );
    assert!(check_event(&contract, Some(&known()), &v2.replace("40000", "40001")).is_err());
}

#[test]
fn plan_changes_nothing_until_commit_and_dedups() {
    let contract = contract();
    let lines = seal_v1(STREAM, 3);
    let mut chains = Chains::default();
    let plan = chains
        .plan(&contract, &known(), &refs(&lines[..2]))
        .unwrap();
    assert_eq!(
        (plan.stream_id.as_str(), plan.through_seq, plan.new_events()),
        (STREAM, 2, 2)
    );
    assert_eq!(plan.new_lines[1].line, lines[1]);
    assert_eq!(plan.new_lines[1].occurred_at, "2027-01-01T00:00:00.000000Z");
    assert_eq!((chains.accepted_events(), chains.streams_count()), (0, 0));
    chains.commit(plan);
    assert_eq!((chains.accepted_events(), chains.streams_count()), (2, 1));

    // Reprise : les deux premiers sont connus, le troisieme est neuf.
    let plan = chains.plan(&contract, &known(), &refs(&lines)).unwrap();
    assert_eq!((plan.through_seq, plan.new_events()), (3, 1));
    chains.commit(plan);
    assert_eq!(chains.accepted_events(), 3);
    let replayed = chains
        .plan(&contract, &known(), &refs(&lines[..1]))
        .unwrap();
    assert_eq!((replayed.through_seq, replayed.new_events()), (3, 0));
    assert_eq!(
        chains.replay(&contract, &lines[0]),
        Err("sequence non consecutive")
    );
}

#[test]
fn plan_refuses_breaks_in_the_chain() {
    let contract = contract();
    let lines = seal_v1(STREAM, 3);
    assert_eq!(refusal(&contract, &[]), "lot vide");
    assert_eq!(
        refusal(&contract, &[lines[1].clone()]),
        "sequence non consecutive"
    );
    assert_eq!(
        refusal(&contract, &[lines[0].clone(), lines[2].clone()]),
        "sequence non consecutive"
    );
    let other = seal_v1("01900000-0000-7000-8000-000000000211", 1);
    assert_eq!(
        refusal(&contract, &[lines[0].clone(), other[0].clone()]),
        "lot multi-flux"
    );
    // Meme flux et memes rangs, autre histoire : ni ajout ni redite.
    let forked = seal_v2(STREAM, &[(1, 40_000, NOW), (2, 40_000, NOW)], 7);
    let twin = seal_v2(STREAM, &[(1, 40_001, NOW), (2, 40_001, NOW)], 8);
    assert_eq!(
        refusal(&contract, &[forked[0].clone(), twin[1].clone()]),
        "prev_hash incoherent"
    );
    let mut chains = Chains::default();
    chains.replay(&contract, &forked[0]).unwrap();
    assert_eq!(
        chains.plan(&contract, &known(), &[&twin[0]]).unwrap_err(),
        "evenement deja acquitte divergent"
    );
}

#[test]
fn the_same_event_id_with_another_content_is_refused() {
    let contract = contract();
    let first = seal_v2(STREAM, &[(1, 40_000, NOW)], 1);
    // Meme graine, donc meme event_id ; seul le contenu change.
    let other = seal_v2(STREAM, &[(1, 40_001, NOW)], 1);
    let mut chains = Chains::default();
    chains.replay(&contract, &first[0]).unwrap();
    assert_eq!(
        chains.plan(&contract, &known(), &[&other[0]]).unwrap_err(),
        "evenement deja acquitte divergent"
    );
}

#[test]
fn an_event_id_is_unique_across_streams_and_batches() {
    let contract = contract();
    let first = seal_v2(STREAM, &[(1, 40_000, NOW)], 1);
    // Meme graine : meme event_id dans un autre flux.
    let second = seal_v2(
        "01900000-0000-7000-8000-000000000211",
        &[(1, 40_000, NOW)],
        1,
    );
    let mut chains = Chains::default();
    chains.replay(&contract, &first[0]).unwrap();
    assert_eq!(
        chains.replay(&contract, &second[0]),
        Err("event_id duplique")
    );
    let pair = seal_v2(STREAM, &[(1, 40_000, NOW), (2, 40_000, NOW)], 2);
    let first_id: Value = serde_json::from_str(&pair[0]).unwrap();
    let copy = rewrite(&pair[1], |value| {
        value["event_id"] = first_id["event_id"].clone();
    });
    assert_eq!(
        refusal(&contract, &[pair[0].clone(), copy]),
        "event_id duplique"
    );
}

#[test]
fn a_session_keeps_its_source_accept_time_and_rank_order() {
    let contract = contract();
    let good = seal_v2(
        STREAM,
        &[(1, 40_000, NOW), (1, 40_000, NOW), (2, 40_000, NOW)],
        1,
    );
    let plan = Chains::default()
        .plan(&contract, &known(), &refs(&good))
        .unwrap();
    assert_eq!(plan.new_events(), 3);
    for steps in [
        [(1, 40_000, NOW), (2, 40_001, NOW)],
        [(1, 40_000, NOW), (2, 40_000, NOW - 1)],
        [(2, 40_000, NOW), (1, 40_000, NOW)],
    ] {
        assert_eq!(
            refusal(&contract, &seal_v2(STREAM, &steps, 1)),
            "session incoherente",
            "{steps:?}"
        );
    }
    let ip = rewrite(&good[1], |value| {
        value["source"]["ip"] = json!("127.0.0.2");
    });
    assert_eq!(
        refusal(&contract, &[good[0].clone(), ip]),
        "session incoherente"
    );
    let later = rewrite(&good[1], |value| {
        value["occurred_at"] = json!("2027-01-01T00:00:50.000000Z");
    });
    assert_eq!(
        refusal(&contract, &[good[0].clone(), later]),
        "session incoherente"
    );
}

#[test]
fn a_stream_cannot_change_version() {
    let contract = contract();
    let clock = FixedClock::new(NOW);
    let mut chain = EventChain::new(STREAM);
    let mut ids = SeededUuidV7::from_seed([6; 32]);
    let mut meta = valid_meta();
    let first = chain
        .seal(&pending(), &meta, NOW, &clock, &mut ids, 16_384)
        .unwrap();
    meta.session = Some(SessionMeta {
        session_id: SESSION.to_owned(),
        accepted_micros: NOW,
        request_index: 1,
    });
    let second = chain
        .seal_v2(
            &pending(),
            &meta,
            DefenseClassification::NotEligible,
            &Salts {
                source: [1; 32],
                capture: [2; 32],
            },
            NOW,
            &clock,
            &mut ids,
            16_384,
        )
        .unwrap();
    assert_eq!(
        refusal(&contract, &[first.line.clone(), second.line.clone()]),
        "versions d'enveloppe melangees dans un flux"
    );
    // Le changement est refuse aussi d'un lot au suivant.
    let mut chains = Chains::default();
    chains.replay(&contract, &first.line).unwrap();
    assert_eq!(
        chains.replay(&contract, &second.line),
        Err("versions d'enveloppe melangees dans un flux")
    );
}

#[test]
fn the_ack_follows_its_contract() {
    let ack = SinkAck::new(STREAM.to_owned(), 4, 2);
    let value: Value = serde_json::from_str(&ack.to_json()).unwrap();
    assert_eq!(
        value,
        json!({
            "schema_version": SINK_ACK_SCHEMA,
            "stream_id": STREAM,
            "through_seq": 4,
            "accepted": 2
        })
    );
}

#[test]
fn only_the_compact_serialization_is_accepted() {
    let contract = contract();
    let v1 = seal_v1(STREAM, 1).remove(0);
    let v2 = seal_v2(STREAM, &[(1, 40_000, NOW)], 1).remove(0);
    for line in [&v1, &v2] {
        for altered in [
            // La derniere valeur l'emporte a la lecture : verdict inchange.
            line.replacen(
                "\"event_id\":",
                "\"event_kind\":\"input_error\",\"event_id\":",
                1,
            ),
            line.replacen(",\"integrity\":", " ,\"integrity\":", 1),
        ] {
            assert_ne!(&altered, line);
            assert_eq!(
                contract.validate_line(&altered).unwrap_err(),
                "ligne non canonique"
            );
        }
    }
}

#[test]
fn a_rule_is_checked_on_reception_not_on_replay() {
    let contract = contract();
    let line = seal_v2(STREAM, &[(1, 40_000, NOW)], 1).remove(0);
    let mut chains = Chains::default();
    assert_eq!(
        chains
            .plan(&contract, &KnownRules::new(), &[&line])
            .unwrap_err(),
        "regle inconnue"
    );
    chains.replay(&contract, &line).unwrap();
    check_event(&contract, None, &line).unwrap();
}

#[test]
fn a_session_and_a_chain_are_followed_across_batches() {
    let contract = contract();
    let lines = seal_v2(
        STREAM,
        &[(2, 40_000, NOW), (3, 40_000, NOW), (1, 40_000, NOW)],
        1,
    );
    let mut chains = Chains::default();
    for line in &lines[..2] {
        chains.replay(&contract, line).unwrap();
    }
    assert_eq!(
        chains.plan(&contract, &known(), &[&lines[2]]).unwrap_err(),
        "session incoherente"
    );
    // Les deux premiers restent connus apres fusion des lots.
    let plan = chains
        .plan(&contract, &known(), &refs(&lines[..2]))
        .unwrap();
    assert_eq!((plan.through_seq, plan.new_events()), (2, 0));
}
