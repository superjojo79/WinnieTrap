use serde_json::json;

use super::support::{TempDir, repo_root};
use crate::json_strict::parse_strict_file;
use crate::schema::{build_validator, load_validator, validate_value};

const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

#[test]
fn draft_2020_12_format_assertions_work_without_default_features() {
    let schema = json!({
        "$schema": DRAFT_2020_12,
        "type": "object",
        "properties": {"ip": {"type": "string", "format": "ipv4"}},
        "required": ["ip"]
    });
    let validator = build_validator(&schema, "format-test").unwrap();
    assert!(validate_value(&validator, &json!({"ip": "192.0.2.1"})).is_empty());
    let errors = validate_value(&validator, &json!({"ip": "999.0.0.1"}));
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].code, "E_SCHEMA");
    assert_eq!(errors[0].path, "$/ip");
}

#[test]
fn validate_value_reports_root_path_and_multiple_errors() {
    let schema = json!({
        "$schema": DRAFT_2020_12,
        "type": "object",
        "required": ["a", "b"],
        "properties": {"a": {"type": "integer"}}
    });
    let validator = build_validator(&schema, "root-test").unwrap();
    let root_errors = validate_value(&validator, &json!("scalar"));
    assert_eq!(root_errors.len(), 1);
    assert_eq!(root_errors[0].path, "$");
    let errors = validate_value(&validator, &json!({"a": "texte"}));
    assert!(errors.len() >= 2);
    assert!(errors.iter().all(|error| error.code == "E_SCHEMA"));
    assert!(errors.iter().all(|error| error.path.starts_with('$')));
}

#[test]
fn invalid_schema_returns_compile_diagnostic() {
    let diagnostic = build_validator(&json!({"type": 42}), "bad-schema").unwrap_err();
    assert_eq!(diagnostic.code, "E_SCHEMA_COMPILE");
    assert_eq!(diagnostic.path, "bad-schema");
}

#[test]
fn load_validator_reports_json_and_io_errors() {
    let dir = TempDir::new("schema-load");
    let missing = load_validator(&dir.join("absent.json"), "absent").unwrap_err();
    assert_eq!(missing.code, "E_IO");

    let invalid_json = dir.join("bad.json");
    std::fs::write(&invalid_json, "{").unwrap();
    let syntax = load_validator(&invalid_json, "bad-json").unwrap_err();
    assert_eq!(syntax.code, "E_JSON_SYNTAX");

    let invalid_schema = dir.join("bad-schema.json");
    std::fs::write(&invalid_schema, r#"{"type":42}"#).unwrap();
    let compile = load_validator(&invalid_schema, "bad-schema").unwrap_err();
    assert_eq!(compile.code, "E_SCHEMA_COMPILE");
}

#[test]
fn rule_schema_accepts_valid_fixture_and_rejects_invalid_fixture() {
    let root = repo_root();
    let schema_path = root.join("schema/rule/0.1/rule.schema.json");
    let validator = load_validator(&schema_path, "schema/rule/0.1/rule.schema.json").unwrap();

    let valid_path = root.join("schema/rule/0.1/fixtures/valid/WT-R-9001-minimal.json");
    let valid = parse_strict_file(&valid_path, "valid").unwrap();
    assert!(validate_value(&validator, &valid).is_empty());

    let invalid_path =
        root.join("schema/rule/0.1/fixtures/invalid/invalid_manifest_id_bad_format.json");
    let invalid = parse_strict_file(&invalid_path, "invalid").unwrap();
    let errors = validate_value(&validator, &invalid);
    assert!(!errors.is_empty());
    assert!(errors.iter().all(|error| error.code == "E_SCHEMA"));
    assert!(errors.iter().all(|error| error.path.starts_with("$/")));
}

#[test]
fn rule_schema_matches_every_indexed_fixture() {
    let root = repo_root();
    let schema_path = root.join("schema/rule/0.1/rule.schema.json");
    let validator = load_validator(&schema_path, "schema/rule/0.1/rule.schema.json").unwrap();
    let base = root.join("schema/rule/0.1/fixtures");
    let index = parse_strict_file(&base.join("index.json"), "index").unwrap();

    let mut indexed = Vec::new();
    for fixture in index["fixtures"].as_array().unwrap() {
        let path = fixture["path"].as_str().unwrap();
        let value = parse_strict_file(&base.join(path), path).unwrap();
        let accepted = validate_value(&validator, &value).is_empty();
        assert_eq!(accepted, fixture["expected"] == "valid", "{path}");
        indexed.push(path.to_owned());
    }

    let mut on_disk = Vec::new();
    for kind in ["valid", "invalid"] {
        for entry in std::fs::read_dir(base.join(kind)).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            on_disk.push(format!("{kind}/{name}"));
        }
    }
    indexed.sort();
    on_disk.sort();
    assert_eq!(indexed, on_disk);
}
