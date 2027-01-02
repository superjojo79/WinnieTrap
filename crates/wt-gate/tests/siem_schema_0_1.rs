//! Conformite du contrat d'export `wt.siem/0.1` : fixtures, projection depuis
//! `wt.event/0.2` et absence de derive entre les deux schemas.
//!
//! La projection ci-dessous est une reference de test : elle fixe le contrat du
//! README de `schema/siem/0.1/` avant sa mise en oeuvre dans le recepteur.

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::doc_markdown
    )
)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use wt_core::{canonicalize_json, sha256_hex};

fn schema_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schema")
}

fn read(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn names(dir: &Path) -> BTreeSet<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

/// Ligne d'export : l'evenement recu, sans capture ni sel.
fn project(event: &Value) -> Value {
    let mut event = event.clone();
    let root = event.as_object_mut().unwrap();
    root.remove("capture");
    if let Some(source) = root.get_mut("source") {
        source.as_object_mut().unwrap().remove("salt");
    }
    json!({"schema_version": "wt.siem/0.1", "record_kind": "event", "event": event})
}

#[test]
fn fixtures_match_expected_verdict() {
    let dir = schema_dir().join("siem/0.1");
    let validator = jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&read(&dir.join("wt.siem-0.1.schema.json")))
        .unwrap();
    let index = read(&dir.join("fixtures/index.json"));
    let mut listed = BTreeSet::new();
    for fixture in index["fixtures"].as_array().unwrap() {
        let path = fixture["path"].as_str().unwrap();
        assert!(listed.insert(path.to_owned()), "doublon : {path}");
        let valid = validator.is_valid(&read(&dir.join("fixtures").join(path)));
        assert_eq!(fixture["expected"] == "valid", valid, "{path}");
    }
    let on_disk: BTreeSet<String> = ["valid", "invalid"]
        .iter()
        .flat_map(|sub| {
            names(&dir.join("fixtures").join(sub))
                .into_iter()
                .map(move |name| format!("{sub}/{name}"))
        })
        .collect();
    assert_eq!(listed, on_disk, "index et fichiers divergent");
}

#[test]
fn every_valid_event_projects_to_its_fixture_and_keeps_its_hash() {
    let events = schema_dir().join("event/0.2/fixtures/valid");
    let lines = schema_dir().join("siem/0.1/fixtures/valid");
    for name in names(&events) {
        let event = read(&events.join(&name));
        let line = project(&event);
        assert_eq!(
            line,
            read(&lines.join(format!("event_{name}"))),
            "projection de {name}"
        );
        // Le SIEM peut recalculer l'empreinte de l'ossature sans rien d'autre.
        let mut skeleton = line["event"].clone();
        skeleton.as_object_mut().unwrap().remove("source");
        skeleton["integrity"]
            .as_object_mut()
            .unwrap()
            .remove("hash");
        let hash = sha256_hex(canonicalize_json(&skeleton).unwrap().as_bytes());
        assert_eq!(json!(hash), event["integrity"]["hash"], "{name}");
    }
}

#[test]
fn shared_definitions_do_not_drift_from_the_event_schema() {
    let event = read(&schema_dir().join("event/0.2/wt.event-0.2.schema.json"));
    let siem = read(&schema_dir().join("siem/0.1/wt.siem-0.1.schema.json"));
    let own = BTreeSet::from(["event", "seal", "alert", "source"]);
    for (name, definition) in siem["$defs"].as_object().unwrap() {
        if !own.contains(name.as_str()) {
            assert_eq!(definition, &event["$defs"][name], "$defs/{name}");
        }
    }
    let mut expected = event["properties"].clone();
    expected.as_object_mut().unwrap().remove("capture");
    assert_eq!(siem["$defs"]["event"]["properties"], expected);
    assert_eq!(siem["$defs"]["event"]["required"], event["required"]);
}

/// Un connecteur SIEM lit : il ne porte ni reponse active, ni champ `srcip`.
#[test]
fn siem_connectors_declare_no_response() {
    let wazuh = schema_dir().join("../connectors/siem/wazuh-4");
    for name in ["winnietrap_rules.xml", "localfile.xml"] {
        let text = fs::read_to_string(wazuh.join(name)).unwrap();
        for forbidden in ["<active-response>", "<command>", "srcip"] {
            assert!(!text.contains(forbidden), "{name} contient {forbidden}");
        }
    }
    // Wazuh 5 : la reponse active `block-ip` lit l'adresse dans `source.ip`.
    let decoder = read(&wazuh.join("../wazuh-5/decoder.json"));
    for step in decoder["normalize"].as_array().unwrap() {
        for entry in step["map"].as_array().unwrap() {
            for field in entry.as_object().unwrap().keys() {
                assert!(!field.starts_with("source"), "champ interdit : {field}");
            }
        }
    }
}
