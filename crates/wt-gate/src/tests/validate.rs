use std::fs;
use std::path::PathBuf;

use serde_json::Value;

use super::support::{TempDir, copy_dir_all, repo_root};
use crate::validate::{find_repo_root, run_validate};

fn copy_rule(dir: &TempDir, mutate: impl FnOnce(&mut Value)) -> PathBuf {
    let source = repo_root().join("rules/WT-R-0001");
    let target = dir.join("rules/WT-R-0001");
    copy_dir_all(&source, &target);
    let rule_path = target.join("rule.json");
    let text = fs::read_to_string(&rule_path).unwrap();
    let mut value: Value = serde_json::from_str(&text).unwrap();
    mutate(&mut value);
    fs::write(&rule_path, serde_json::to_vec(&value).unwrap()).unwrap();
    target
}

#[test]
fn find_repo_root_walks_up_and_falls_back_to_manifest_ancestor() {
    let root = repo_root();
    let from_root = find_repo_root(&root);
    assert!(from_root.join("schema/rule/0.1/rule.schema.json").is_file());
    let from_nested = find_repo_root(&root.join("crates/wt-gate"));
    assert!(
        from_nested
            .join("schema/rule/0.1/rule.schema.json")
            .is_file()
    );
    let fallback = find_repo_root(&std::env::temp_dir());
    assert!(fallback.join("schema/rule/0.1/rule.schema.json").is_file());
}

#[test]
fn schema_only_fixtures_succeed_without_semantic_or_execution() {
    let root = repo_root();
    let valid_dir = root.join("schema/rule/0.1/fixtures/valid");
    for entry in fs::read_dir(&valid_dir).unwrap() {
        let path = entry.unwrap().path();
        let report = run_validate(&path, None, None, &root);
        assert!(report.ok, "fixture {:?}: {:?}", path, report.diagnostics);
        assert!(!report.full_package);
        assert!(report.schema_valid);
        assert!(!report.semantic_valid);
        assert!(!report.layout_valid);
        assert!(report.execution.is_none());
        assert!(report.diagnostics.is_empty());
        assert!(report.rule_id.is_some());
        assert!(report.rule_version.is_some());
    }
}

#[test]
fn explicit_schema_override_accepts_valid_and_rejects_invalid_fixture() {
    let root = repo_root();
    let schema = root.join("schema/rule/0.1/rule.schema.json");
    let valid = root.join("schema/rule/0.1/fixtures/valid/WT-R-9003-full-features.json");
    let report = run_validate(&valid, Some(&schema), None, &root);
    assert!(report.ok);
    assert!(report.schema_valid);
    assert_eq!(report.schema, schema.to_string_lossy().replace('\\', "/"));

    let invalid = root.join("schema/rule/0.1/fixtures/invalid/invalid_manifest_id_bad_format.json");
    let report = run_validate(&invalid, Some(&schema), None, &root);
    assert!(!report.ok);
    assert!(!report.schema_valid);
    assert!(!report.full_package);
    assert!(report.diagnostics.iter().any(|d| d.code == "E_SCHEMA"));
}

#[test]
fn full_rule_package_passes_all_checks() {
    let root = repo_root();
    let report = run_validate(&root.join("rules/WT-R-0001"), None, None, &root);
    assert!(report.ok, "{:?}", report.diagnostics);
    assert!(report.full_package);
    assert!(report.schema_valid);
    assert!(report.semantic_valid);
    assert!(report.layout_valid);
    assert_eq!(report.rule_id.as_deref(), Some("WT-R-0001"));
    assert_eq!(report.fixtures_declared, 34);
    assert_eq!(report.fixtures_verified, 34);
    assert_eq!(report.profiles.len(), 1);
    assert!(report.profiles[0].ok);
    assert!(report.diagnostics.is_empty());
    let execution = report.execution.as_ref().unwrap();
    assert_eq!(execution.executed, 34);
    assert_eq!(execution.passed, 34);
    assert_eq!(execution.failed, 0);
    assert!(execution.coverage.complete);
    assert!(execution.coverage.missing.is_empty());
}

#[test]
fn missing_input_and_missing_schema_report_io_errors() {
    let root = repo_root();
    let dir = TempDir::new("validate-missing");
    let missing_input = dir.join("absent.json");
    let report = run_validate(&missing_input, None, None, &root);
    assert!(!report.ok);
    assert!(!report.full_package);
    assert_eq!(report.diagnostics[0].code, "E_IO");

    let valid = root.join("schema/rule/0.1/fixtures/valid/WT-R-9001-minimal.json");
    let missing_schema = dir.join("absent-schema.json");
    let report = run_validate(&valid, Some(&missing_schema), None, &root);
    assert!(!report.ok);
    assert_eq!(report.diagnostics[0].code, "E_IO");
}

#[test]
fn invalid_schema_override_reports_syntax_and_compile_errors() {
    let root = repo_root();
    let valid = root.join("schema/rule/0.1/fixtures/valid/WT-R-9001-minimal.json");
    let dir = TempDir::new("validate-schema");
    let bad_syntax = dir.join("syntax.json");
    fs::write(&bad_syntax, "{").unwrap();
    let report = run_validate(&valid, Some(&bad_syntax), None, &root);
    assert!(!report.ok);
    assert_eq!(report.diagnostics[0].code, "E_JSON_SYNTAX");

    let bad_compile = dir.join("compile.json");
    fs::write(&bad_compile, r#"{"type":42}"#).unwrap();
    let report = run_validate(&valid, Some(&bad_compile), None, &root);
    assert!(!report.ok);
    assert_eq!(report.diagnostics[0].code, "E_SCHEMA_COMPILE");
}

#[test]
fn schema_valid_but_model_invalid_reports_deserialize_error() {
    let root = repo_root();
    let dir = TempDir::new("validate-deserialize");
    let input = dir.join("rule.json");
    fs::write(&input, "{}").unwrap();
    let schema = dir.join("empty-schema.json");
    fs::write(&schema, "{}").unwrap();
    let report = run_validate(&input, Some(&schema), None, &root);
    assert!(!report.ok);
    assert!(report.full_package);
    assert!(report.schema_valid);
    assert_eq!(report.diagnostics[0].code, "E_DESERIALIZE");
    assert!(report.execution.is_none());
}

#[test]
fn semantic_reserved_id_failure_is_reported_without_stopping_other_checks() {
    let root = repo_root();
    let dir = TempDir::new("validate-semantic");
    let target = copy_rule(&dir, |value| {
        value["manifest"]["id"] = Value::String("WT-R-9001".to_owned());
    });
    let report = run_validate(&target, None, None, &root);
    assert!(!report.ok);
    assert!(report.schema_valid);
    assert!(!report.semantic_valid);
    assert!(report.diagnostics.iter().any(|d| d.code == "E_RESERVED_ID"));
    assert!(report.execution.is_some());
}

#[test]
fn layout_unexpected_file_fails_layout() {
    let root = repo_root();
    let dir = TempDir::new("validate-layout");
    let target = copy_rule(&dir, |_| {});
    fs::write(target.join("notes.txt"), "inattendu").unwrap();
    let report = run_validate(&target, None, None, &root);
    assert!(!report.ok);
    assert!(report.schema_valid);
    assert!(!report.layout_valid);
    assert!(report.diagnostics.iter().any(|d| d.code == "E_LAYOUT"));
}

#[test]
fn missing_fixture_fails_fixture_verification() {
    let root = repo_root();
    let dir = TempDir::new("validate-fixture");
    let target = copy_rule(&dir, |_| {});
    fs::remove_file(target.join("fixtures/HP-001.txt")).unwrap();
    let report = run_validate(&target, None, None, &root);
    assert!(!report.ok);
    assert_eq!(report.fixtures_declared, 34);
    assert_eq!(report.fixtures_verified, 33);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "E_FIXTURE_MISSING")
    );
    assert!(report.layout_valid);
}

#[test]
fn execution_status_mismatch_fails_test_without_semantic_error() {
    let root = repo_root();
    let dir = TempDir::new("validate-execution");
    let target = copy_rule(&dir, |value| {
        value["tests"][0]["expect"]["response"]["status"] = Value::from(500u64);
    });
    let report = run_validate(&target, None, None, &root);
    assert!(!report.ok);
    assert!(report.schema_valid);
    assert!(report.semantic_valid);
    assert!(report.layout_valid);
    assert_eq!(report.fixtures_verified, 34);
    assert!(report.diagnostics.iter().any(|d| d.code == "E_TEST_STATUS"));
    let execution = report.execution.as_ref().unwrap();
    assert_eq!(execution.failed, 1);
    assert_eq!(execution.passed, 33);
}

#[test]
fn descriptor_and_profile_checks_are_wired_into_validation() {
    let root = repo_root();
    let rule = root.join("rules/WT-R-0001");
    let ok_descriptor =
        root.join("schema/backend/0.1/fixtures/valid/backend_podman-container-features.json");
    let report = run_validate(&rule, None, Some(&ok_descriptor), &root);
    assert!(report.ok, "{:?}", report.diagnostics);
    let descriptor = report.descriptor.as_ref().unwrap();
    assert!(descriptor.schema_valid);
    assert!(descriptor.ok);
    assert_eq!(descriptor.backend_id.as_deref(), Some("podman-wsl2-lab-01"));

    let minimal = root.join("schema/backend/0.1/fixtures/valid/backend_minimal.json");
    let report = run_validate(&rule, None, Some(&minimal), &root);
    assert!(!report.ok);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "E_BACKEND_CAPABILITY_MISSING")
    );

    let invalid = root.join("schema/rule/0.1/fixtures/valid/WT-R-9001-minimal.json");
    let report = run_validate(&rule, None, Some(&invalid), &root);
    assert!(!report.ok);
    let descriptor = report.descriptor.as_ref().unwrap();
    assert!(!descriptor.schema_valid);
    assert!(!descriptor.ok);
    assert!(report.diagnostics.iter().any(|d| d.code == "E_SCHEMA"));
}

#[test]
fn temp_repo_profile_incoherence_is_reported() {
    let root = repo_root();
    let repo = TempDir::new("validate-profile");
    copy_dir_all(&root.join("schema"), &repo.join("schema"));
    let rule_target = repo.join("rules/WT-R-0001");
    copy_dir_all(&root.join("rules/WT-R-0001"), &rule_target);
    let decoy_dir = repo.join("decoys/apache-2.4.49");
    fs::create_dir_all(&decoy_dir).unwrap();
    let profile = fs::read_to_string(root.join("decoys/apache-2.4.49/profile.json")).unwrap();
    let mut value: Value = serde_json::from_str(&profile).unwrap();
    value["environment_markers"]["address"] = Value::String("8.8.8.8".to_owned());
    fs::write(
        decoy_dir.join("profile.json"),
        serde_json::to_vec(&value).unwrap(),
    )
    .unwrap();

    let report = run_validate(&rule_target, None, None, repo.path());
    assert!(!report.ok);
    assert_eq!(report.profiles.len(), 1);
    assert!(!report.profiles[0].ok);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "E_PROFILE_INCOHERENT")
    );
}

#[test]
fn invalid_profile_schema_is_reported() {
    let root = repo_root();
    let repo = TempDir::new("validate-profile-schema");
    copy_dir_all(&root.join("schema"), &repo.join("schema"));
    let rule_target = repo.join("rules/WT-R-0001");
    copy_dir_all(&root.join("rules/WT-R-0001"), &rule_target);
    let decoy_dir = repo.join("decoys/apache-2.4.49");
    fs::create_dir_all(&decoy_dir).unwrap();
    fs::write(
        decoy_dir.join("profile.json"),
        r#"{"profile_id":"x","rules":[{"id":"WT-R-0001"}]}"#,
    )
    .unwrap();

    let report = run_validate(&rule_target, None, None, repo.path());
    assert!(!report.ok);
    assert_eq!(report.profiles.len(), 1);
    assert!(!report.profiles[0].schema_valid);
    assert!(!report.profiles[0].ok);
    assert!(report.diagnostics.iter().any(|d| d.code == "E_SCHEMA"));
}

#[test]
fn schema_fixture_named_rule_json_inside_schema_stays_schema_only() {
    let root = repo_root();
    let schema = root.join("schema/rule/0.1/rule.schema.json");
    let report = run_validate(&schema, None, None, &root);
    assert!(!report.ok);
    assert!(!report.full_package);
    assert!(report.diagnostics.iter().any(|d| d.code == "E_SCHEMA"));
}

#[test]
fn rule_directory_missing_rule_json_reports_io() {
    let root = repo_root();
    let dir = TempDir::new("validate-empty-rule-dir");
    let report = run_validate(dir.path(), None, None, &root);
    assert!(!report.ok);
    assert!(report.full_package);
    assert_eq!(report.diagnostics[0].code, "E_IO");
}

#[test]
fn find_repo_root_ignores_partial_markers() {
    let dir = TempDir::new("validate-repo-root-partial");
    let schema_only = dir.join("schema-only");
    let schema_dir = schema_only.join("schema/rule/0.1");
    fs::create_dir_all(&schema_dir).unwrap();
    fs::write(schema_dir.join("rule.schema.json"), "{}").unwrap();
    let nested = schema_only.join("nested/deeper");
    fs::create_dir_all(&nested).unwrap();
    let found = find_repo_root(&nested);
    assert_ne!(
        fs::canonicalize(&found).unwrap(),
        fs::canonicalize(&schema_only).unwrap()
    );
    assert!(found.join("decoys").is_dir());

    let decoys_only = dir.join("decoys-only");
    let nested = decoys_only.join("nested");
    fs::create_dir_all(decoys_only.join("decoys")).unwrap();
    fs::create_dir_all(&nested).unwrap();
    let found = find_repo_root(&nested);
    assert_ne!(
        fs::canonicalize(&found).unwrap(),
        fs::canonicalize(&decoys_only).unwrap()
    );
    assert!(found.join("schema/rule/0.1/rule.schema.json").is_file());
}

#[test]
fn schema_directory_input_is_rejected_as_non_package_io_error() {
    let root = repo_root();
    let report = run_validate(&root.join("schema"), None, None, &root);
    assert!(!report.ok);
    assert!(!report.full_package);
    assert_eq!(report.diagnostics[0].code, "E_IO");
}
