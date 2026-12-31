//! Conformite du schema `wt.event/0.2` : fixtures, engagements et empreinte.
//!
//! Le controle semantique ci-dessous est une reference de test : il fixe le
//! contrat du README de `schema/event/0.2/` avant son implementation dans le
//! moteur et le recepteur.

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::float_cmp,
        clippy::too_many_lines,
        clippy::cast_possible_truncation,
        clippy::cast_lossless,
        clippy::cast_sign_loss,
        clippy::uninlined_format_args,
        clippy::manual_let_else,
        clippy::match_same_arms,
        clippy::items_after_statements,
        clippy::needless_range_loop,
        clippy::redundant_clone,
        clippy::field_reassign_with_default,
        clippy::similar_names,
        clippy::too_many_arguments,
        clippy::doc_markdown,
        clippy::missing_panics_doc
    )
)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use jsonschema::Validator;
use serde_json::{Value, json};
use wt_core::{canonicalize_json, sha256_hex};

const SECTIONS: [&str; 2] = ["source", "capture"];

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schema/event/0.2")
}

fn read(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn validator() -> Validator {
    jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&read(&dir().join("wt.event-0.2.schema.json")))
        .unwrap()
}

fn commitment(section: &str, value: &Value) -> String {
    let preimage = json!({"section": section, "value": value});
    sha256_hex(canonicalize_json(&preimage).unwrap().as_bytes())
}

/// Empreinte de l'ossature : sans `source`, `capture` ni `integrity.hash`.
fn skeleton_hash(event: &Value) -> String {
    let mut body = event.clone();
    let root = body.as_object_mut().unwrap();
    for section in SECTIONS {
        root.remove(section);
    }
    root["integrity"].as_object_mut().unwrap().remove("hash");
    sha256_hex(canonicalize_json(&body).unwrap().as_bytes())
}

fn sizes_coherent(item: &Value) -> bool {
    let observed = item["observed_bytes"].as_u64().unwrap();
    let stored = item["stored_bytes"].as_u64().unwrap();
    stored <= observed && item["truncated"] == json!(observed > stored)
}

fn semantic_ok(event: &Value, registry: &Value) -> bool {
    let kind = event["event_kind"].as_str().unwrap();
    let body = &event[kind];
    let registered = registry["events"].as_array().unwrap().iter().any(|entry| {
        entry["kind"] == event["event_kind"]
            && entry["type"] == body["type"]
            && entry["category"] == body["category"]
            && entry["severity"] == body["severity"]
            && entry["defense_classification"] == event["defense_classification"]
    });
    let committed = SECTIONS.iter().all(|section| {
        event.get(section).is_none_or(|value| {
            event["integrity"]["commitments"][section] == json!(commitment(section, value))
        })
    });
    let time = |value: &Value| value.as_str().map(str::to_owned);
    let occurred = time(&event["occurred_at"]);
    let ordered = occurred <= time(&event["emitted_at"])
        && event
            .get("transport_evidence")
            .is_none_or(|evidence| time(&evidence["accepted_at"]) <= occurred);
    let capture_ok = event.get("capture").is_none_or(|capture| {
        capture["salt"] != event["source"]["salt"]
            && sizes_coherent(&capture["raw"])
            && capture["captures"]
                .as_array()
                .unwrap()
                .iter()
                .all(sizes_coherent)
    });
    registered
        && committed
        && ordered
        && capture_ok
        && event["integrity"]["hash"] == json!(skeleton_hash(event))
        && serde_json::to_string(event).unwrap().len() < 16_384
}

#[test]
fn fixtures_match_expected_verdict() {
    let validator = validator();
    let registry = read(&dir().join("registry.json"));
    let index = read(&dir().join("fixtures/index.json"));
    let mut listed = BTreeSet::new();
    for fixture in index["fixtures"].as_array().unwrap() {
        let path = fixture["path"].as_str().unwrap();
        assert!(
            listed.insert(path.to_owned()),
            "doublon dans l'index : {path}"
        );
        let event = read(&dir().join("fixtures").join(path));
        let verdict = if !validator.is_valid(&event) {
            "invalid"
        } else if semantic_ok(&event, &registry) {
            "valid"
        } else {
            "semantic_invalid"
        };
        assert_eq!(
            fixture["expected"], verdict,
            "{path} : {}",
            fixture["reason"]
        );
    }
    let mut on_disk = BTreeSet::new();
    for sub in ["valid", "invalid", "semantic_invalid"] {
        for entry in fs::read_dir(dir().join("fixtures").join(sub)).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            on_disk.insert(format!("{sub}/{name}"));
        }
    }
    assert_eq!(listed, on_disk, "index et fichiers divergent");
}

#[test]
fn erasing_a_section_keeps_the_chain_verifiable() {
    let original = read(&dir().join("fixtures/valid/rule_event_path_traversal.json"));
    for section in SECTIONS {
        let mut erased = original.clone();
        erased.as_object_mut().unwrap().remove(section);
        assert_eq!(json!(skeleton_hash(&erased)), original["integrity"]["hash"]);
        assert!(erased["integrity"]["commitments"][section].is_string());
        // La forme effacee n'existe qu'au stockage : la reception la refuse.
        assert!(!validator().is_valid(&erased));
    }
}

#[test]
fn registry_and_schema_agree() {
    let registry = read(&dir().join("registry.json"));
    let schema = read(&dir().join("wt.event-0.2.schema.json"));
    let defs = &schema["$defs"];
    assert_eq!(registry["envelope_schema_id"], schema["$id"]);
    assert_eq!(
        registry["envelope_schema_version"],
        schema["properties"]["schema_version"]["const"]
    );
    assert_eq!(
        registry["defense_classifications"],
        defs["defense_classification"]["enum"]
    );
    for entry in registry["events"].as_array().unwrap() {
        let eligible = entry["defense_classification"] != "not_eligible";
        assert!(
            !eligible || entry["category"] == "attack",
            "{}",
            entry["type"]
        );
        if let Some(codes) = entry.get("codes") {
            let kind = entry["kind"].as_str().unwrap();
            assert_eq!(codes, &defs[kind]["properties"]["code"]["enum"]);
        }
    }
}
