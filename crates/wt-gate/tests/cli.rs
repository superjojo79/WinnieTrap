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

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("wt-gate-cli-{}-{}-{id}", label, std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .map(Path::to_path_buf)
        .unwrap()
}

fn run_wt(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wt"))
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap()
}

fn parse_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn write_json(path: &Path, value: &Value) {
    fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}

fn copy_dir_all(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = destination.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_all(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn received_outcome(name: &str, package: &str, summary: &str) -> Value {
    json!({
        "scenario": {"Mutant": {"name": name, "package": package}},
        "summary": summary
    })
}

#[test]
fn validate_full_rule_directory_and_file_are_deterministic_json() {
    let root = repo_root();
    let first = run_wt(&root, &["validate", "rules/WT-R-0001"]);
    assert!(first.status.success(), "{}", stderr_text(&first));
    assert!(first.stderr.is_empty());
    let report = parse_json(&first);
    assert_eq!(report["command"], "validate");
    assert_eq!(report["ok"], true);
    assert_eq!(report["full_package"], true);
    assert_eq!(report["rule_id"], "WT-R-0001");
    assert_eq!(report["rule_version"], "0.3.2");
    assert_eq!(report["schema_valid"], true);
    assert_eq!(report["semantic_valid"], true);
    assert_eq!(report["layout_valid"], true);
    assert_eq!(report["fixtures_declared"], 49);
    assert_eq!(report["fixtures_verified"], 49);
    assert_eq!(report["profiles"].as_array().unwrap().len(), 1);
    assert_eq!(report["profiles"][0]["ok"], true);
    assert_eq!(report["execution"]["executed"], 49);
    assert_eq!(report["execution"]["passed"], 49);
    assert_eq!(report["execution"]["failed"], 0);
    assert_eq!(report["execution"]["coverage"]["complete"], true);
    assert_eq!(report["diagnostics"].as_array().unwrap().len(), 0);

    let second = run_wt(&root, &["validate", "rules/WT-R-0001"]);
    assert!(second.status.success());
    assert_eq!(first.stdout, second.stdout);

    let from_file = run_wt(&root, &["validate", "rules/WT-R-0001/rule.json"]);
    assert!(from_file.status.success(), "{}", stderr_text(&from_file));
    let file_report = parse_json(&from_file);
    assert_eq!(file_report["ok"], true);
    assert_eq!(file_report["full_package"], true);
    assert_eq!(file_report["execution"]["passed"], 49);
}

#[test]
fn validate_schema_only_fixtures_and_override_follow_adr_form() {
    let root = repo_root();
    let valid_dir = root.join("schema/rule/0.1/fixtures/valid");
    let mut checked = 0usize;
    for entry in fs::read_dir(&valid_dir).unwrap() {
        let path = entry.unwrap().path();
        let relative = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let output = run_wt(&root, &["validate", &relative]);
        assert!(
            output.status.success(),
            "{}: {}",
            relative,
            stderr_text(&output)
        );
        let report = parse_json(&output);
        assert_eq!(report["ok"], true);
        assert_eq!(report["full_package"], false);
        assert_eq!(report["schema_valid"], true);
        assert_eq!(report["semantic_valid"], false);
        assert_eq!(report["layout_valid"], false);
        assert_eq!(report["execution"], Value::Null);
        assert_eq!(report["diagnostics"].as_array().unwrap().len(), 0);
        checked += 1;
    }
    assert_eq!(checked, 6);

    let minimal = "schema/rule/0.1/fixtures/valid/WT-R-9001-minimal.json";
    let adr_form = run_wt(
        &root,
        &[
            "validate",
            "--schema",
            "schema/rule/0.1/rule.schema.json",
            minimal,
        ],
    );
    assert!(adr_form.status.success(), "{}", stderr_text(&adr_form));
    let report = parse_json(&adr_form);
    assert_eq!(report["ok"], true);
    assert_eq!(report["schema"], "schema/rule/0.1/rule.schema.json");
    assert_eq!(report["full_package"], false);

    let option_after = run_wt(
        &root,
        &[
            "validate",
            minimal,
            "--schema",
            "schema/rule/0.1/rule.schema.json",
        ],
    );
    assert!(option_after.status.success());
    assert_eq!(option_after.stdout, adr_form.stdout);
}

#[test]
fn validate_invalid_schema_fixture_fails_with_json_report_and_stderr() {
    let root = repo_root();
    let output = run_wt(
        &root,
        &[
            "validate",
            "--schema",
            "schema/rule/0.1/rule.schema.json",
            "schema/rule/0.1/fixtures/invalid/invalid_manifest_id_bad_format.json",
        ],
    );
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(1));
    let report = parse_json(&output);
    assert_eq!(report["ok"], false);
    assert_eq!(report["full_package"], false);
    assert_eq!(report["schema_valid"], false);
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert!(!diagnostics.is_empty());
    assert!(diagnostics.iter().all(|d| d["code"] == "E_SCHEMA"));
    let stderr = stderr_text(&output);
    assert!(stderr.contains("E_SCHEMA"));
}

#[test]
fn validate_missing_input_and_schema_fail_with_exit_one() {
    let root = repo_root();
    let dir = TempDir::new("missing");
    let missing = dir.path().join("absent.json");
    let missing_arg = missing.to_string_lossy().to_string();
    let output = run_wt(&root, &["validate", &missing_arg]);
    assert_eq!(output.status.code(), Some(1));
    let report = parse_json(&output);
    assert_eq!(report["ok"], false);
    assert_eq!(report["diagnostics"][0]["code"], "E_IO");
    assert!(stderr_text(&output).contains("E_IO"));

    let schema_missing = dir.path().join("absent-schema.json");
    let schema_arg = schema_missing.to_string_lossy().to_string();
    let output = run_wt(
        &root,
        &[
            "validate",
            "--schema",
            &schema_arg,
            "schema/rule/0.1/fixtures/valid/WT-R-9001-minimal.json",
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    let report = parse_json(&output);
    assert_eq!(report["ok"], false);
    assert_eq!(report["diagnostics"][0]["code"], "E_IO");
}

#[test]
fn validate_descriptor_cli_accepts_features_and_rejects_missing_or_invalid() {
    let root = repo_root();
    let ok = run_wt(
        &root,
        &[
            "validate",
            "rules/WT-R-0001",
            "--descriptor",
            "schema/backend/0.1/fixtures/valid/backend_podman-container-features.json",
        ],
    );
    assert!(ok.status.success(), "{}", stderr_text(&ok));
    assert!(ok.stderr.is_empty());
    let report = parse_json(&ok);
    assert_eq!(report["ok"], true);
    assert_eq!(report["descriptor"]["schema_valid"], true);
    assert_eq!(report["descriptor"]["ok"], true);
    assert_eq!(report["descriptor"]["backend_id"], "podman-wsl2-lab-01");

    let minimal = run_wt(
        &root,
        &[
            "validate",
            "rules/WT-R-0001",
            "--descriptor",
            "schema/backend/0.1/fixtures/valid/backend_minimal.json",
        ],
    );
    assert_eq!(minimal.status.code(), Some(1));
    let report = parse_json(&minimal);
    assert_eq!(report["ok"], false);
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "E_BACKEND_CAPABILITY_MISSING")
    );
    assert!(stderr_text(&minimal).contains("E_BACKEND_CAPABILITY_MISSING"));

    let invalid = run_wt(
        &root,
        &[
            "validate",
            "rules/WT-R-0001",
            "--descriptor",
            "schema/rule/0.1/fixtures/valid/WT-R-9001-minimal.json",
        ],
    );
    assert_eq!(invalid.status.code(), Some(1));
    let report = parse_json(&invalid);
    assert_eq!(report["ok"], false);
    assert_eq!(report["descriptor"]["schema_valid"], false);
    assert_eq!(report["descriptor"]["ok"], false);
    assert!(stderr_text(&invalid).contains("E_SCHEMA"));
}

#[test]
fn validate_temp_package_reports_semantic_and_fixture_failures() {
    let root = repo_root();
    let dir = TempDir::new("package");
    let source = root.join("rules/WT-R-0001");
    let semantic_copy = dir.path().join("semantic/WT-R-0001");
    copy_dir_all(&source, &semantic_copy);
    let rule_path = semantic_copy.join("rule.json");
    let mut value: Value = serde_json::from_slice(&fs::read(&rule_path).unwrap()).unwrap();
    value["manifest"]["id"] = Value::String("WT-R-9001".to_owned());
    write_json(&rule_path, &value);
    let semantic_arg = semantic_copy.to_string_lossy().to_string();
    let output = run_wt(&root, &["validate", &semantic_arg]);
    assert_eq!(output.status.code(), Some(1));
    let report = parse_json(&output);
    assert_eq!(report["ok"], false);
    assert_eq!(report["full_package"], true);
    assert_eq!(report["schema_valid"], true);
    assert_eq!(report["semantic_valid"], false);
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "E_RESERVED_ID")
    );
    assert!(stderr_text(&output).contains("E_RESERVED_ID"));

    let fixture_copy = dir.path().join("fixture/WT-R-0001");
    copy_dir_all(&source, &fixture_copy);
    let fixture_path = fixture_copy.join("fixtures/HP-001.txt");
    let mut bytes = fs::read(&fixture_path).unwrap();
    bytes.extend_from_slice(b"octet en trop\n");
    fs::write(&fixture_path, bytes).unwrap();
    let fixture_arg = fixture_copy.to_string_lossy().to_string();
    let output = run_wt(&root, &["validate", &fixture_arg]);
    assert_eq!(output.status.code(), Some(1));
    let report = parse_json(&output);
    assert_eq!(report["ok"], false);
    assert_eq!(report["fixtures_declared"], 49);
    assert_eq!(report["fixtures_verified"], 48);
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "E_FIXTURE_HASH")
    );
    assert!(stderr_text(&output).contains("E_FIXTURE_HASH"));
}

#[test]
fn gate_deps_reports_active_graph_and_out_of_graph_information() {
    let root = repo_root();
    let output = run_wt(&root, &["gate", "deps"]);
    assert!(output.status.success(), "{}", stderr_text(&output));
    assert!(output.stderr.is_empty());
    let report = parse_json(&output);
    assert_eq!(report["command"], "gate deps");
    assert_eq!(report["ok"], true);
    assert_eq!(report["tls_absent"], true);
    assert_eq!(report["forbidden_active"].as_array().unwrap().len(), 0);
    assert_eq!(report["boundary_violations"].as_array().unwrap().len(), 0);
    assert_eq!(report["diagnostics"].as_array().unwrap().len(), 0);
    let members = report["workspace_members"].as_array().unwrap();
    assert_eq!(members.len(), 4);
    assert!(
        members
            .iter()
            .any(|member| member.as_str().unwrap().starts_with("wt-gate "))
    );
    assert!(
        members
            .iter()
            .any(|member| member.as_str().unwrap().starts_with("wt-engine "))
    );
    let active: Vec<&str> = report["active_packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|package| package["name"].as_str().unwrap())
        .collect();
    assert!(active.contains(&"jsonschema"));
    assert!(active.contains(&"borrow-or-share"));
    assert!(active.contains(&"httparse"));
    assert!(active.contains(&"clap"));
    assert!(active.contains(&"tokio"));
    assert!(active.contains(&"hyper"));
    assert!(active.contains(&"http-body"));
    assert!(!active.contains(&"reqwest"));
    assert!(!active.contains(&"jiff"));
    assert!(!active.contains(&"log"));
    assert!(active.len() > 50);
    let out_of_graph: Vec<&str> = report["out_of_graph_packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|package| package["name"].as_str().unwrap())
        .collect();
    assert!(!out_of_graph.is_empty());
    assert!(out_of_graph.contains(&"jiff"));
    assert!(out_of_graph.contains(&"log"));
    assert!(out_of_graph.contains(&"diesel"));
}

#[test]
fn gate_deps_outside_repository_fails_with_metadata_diagnostic() {
    let dir = TempDir::new("deps-outside");
    let output = run_wt(dir.path(), &["gate", "deps"]);
    assert_eq!(output.status.code(), Some(1));
    let report = parse_json(&output);
    assert_eq!(report["command"], "gate deps");
    assert_eq!(report["ok"], false);
    assert_eq!(report["tls_absent"], false);
    assert_eq!(report["diagnostics"][0]["code"], "E_CARGO_METADATA");
    assert!(stderr_text(&output).contains("E_CARGO_METADATA"));
}

#[test]
fn gate_mutation_uses_default_baseline_and_succeeds_with_equivalence() {
    let root = repo_root();
    let baseline: Value =
        serde_json::from_slice(&fs::read(root.join("gate/mutation-baseline.json")).unwrap())
            .unwrap();
    let baseline_ids: Vec<String> = baseline
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_str().unwrap().to_owned())
        .collect();
    let mut items = vec![json!({"scenario": "Baseline", "summary": "Success"})];
    for baseline_id in &baseline_ids {
        items.push(received_outcome(baseline_id, "wt-core", "CaughtMutant"));
    }
    for index in 0..19 {
        items.push(received_outcome(
            &format!("crates/wt-core/src/lib.rs:{index}:1: replace + with -"),
            "wt-core",
            "CaughtMutant",
        ));
    }
    let dir = TempDir::new("mutation-default");
    let outcomes_path = dir.path().join("outcomes.json");
    write_json(&outcomes_path, &json!({"outcomes": items}));
    let outcomes_arg = outcomes_path.to_string_lossy().to_string();
    let output = run_wt(&root, &["gate", "mutation", &outcomes_arg]);
    assert!(output.status.success(), "{}", stderr_text(&output));
    assert!(output.stderr.is_empty());
    let report = parse_json(&output);
    assert_eq!(report["command"], "gate mutation");
    assert_eq!(report["ok"], true);
    assert_eq!(report["threshold_percent"], 95);
    assert_eq!(
        report["global"]["total_mutants"],
        json!(19 + baseline_ids.len())
    );
    assert_eq!(report["global"]["caught"], 19);
    assert_eq!(report["global"]["equivalents"], json!(baseline_ids.len()));
    assert_eq!(report["global"]["viable_non_equivalent"], 19);
    assert_eq!(report["global"]["score"], "100.00%");
    assert_eq!(report["global"]["threshold_met"], true);
    let matched = report["matched_baseline"].as_array().unwrap();
    assert_eq!(matched.len(), baseline_ids.len());
    for baseline_id in &baseline_ids {
        assert!(
            matched
                .iter()
                .any(|value| value.as_str() == Some(baseline_id.as_str()))
        );
    }
    assert_eq!(report["unmatched_baseline"].as_array().unwrap().len(), 0);
    assert_eq!(report["diagnostics"].as_array().unwrap().len(), 0);
    assert!(
        report["baseline"]
            .as_str()
            .unwrap()
            .ends_with("gate/mutation-baseline.json")
    );
    assert_eq!(report["outcomes_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(report["baseline_sha256"].as_str().unwrap().len(), 64);

    let second = run_wt(&root, &["gate", "mutation", &outcomes_arg]);
    assert!(second.status.success());
    assert_eq!(output.stdout, second.stdout);
}

#[test]
fn gate_mutation_explicit_relative_baseline_and_failures() {
    let dir = TempDir::new("mutation-cli");
    let outcomes_path = dir.path().join("outcomes.json");
    let baseline_path = dir.path().join("baseline.json");
    let missed_id = "crates/wt-gate/src/lib.rs:1:1: replace + with -";
    write_json(
        &outcomes_path,
        &json!({"outcomes": [
            received_outcome("crates/wt-core/src/lib.rs:1:1: replace + with -", "wt-core", "Caught"),
            received_outcome(missed_id, "wt-gate", "Missed")
        ]}),
    );
    write_json(&baseline_path, &json!([]));
    let output = run_wt(
        dir.path(),
        &[
            "gate",
            "mutation",
            "--baseline",
            "baseline.json",
            "outcomes.json",
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    let report = parse_json(&output);
    assert_eq!(report["ok"], false);
    assert!(
        report["baseline"]
            .as_str()
            .unwrap()
            .ends_with("baseline.json")
    );
    assert_eq!(report["survivors"][0], missed_id);
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "E_MUTATION_THRESHOLD")
    );
    let stderr = stderr_text(&output);
    assert!(stderr.contains("E_MUTATION_THRESHOLD"));

    let orphan_id = "crates/wt-core/src/orphan.rs:1:1: replace + with -";
    write_json(
        &baseline_path,
        &json!([{
            "id": orphan_id,
            "justification": "equivalent",
            "reviewer": "revue"
        }]),
    );
    write_json(
        &outcomes_path,
        &json!({"outcomes": [received_outcome("m1", "wt-core", "Caught")]}),
    );
    let output = run_wt(
        dir.path(),
        &[
            "gate",
            "mutation",
            "outcomes.json",
            "--baseline",
            "baseline.json",
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    let report = parse_json(&output);
    assert_eq!(report["ok"], false);
    assert_eq!(report["unmatched_baseline"][0], orphan_id);
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "E_MUTATION_BASELINE_ORPHELIN")
    );
    assert!(stderr_text(&output).contains("E_MUTATION_BASELINE_ORPHELIN"));
}

#[test]
fn gate_mutation_invalid_inputs_fail_with_nonzero_and_diagnostics() {
    let dir = TempDir::new("mutation-invalid");
    let outcomes_path = dir.path().join("outcomes.json");
    let baseline_path = dir.path().join("baseline.json");
    write_json(&baseline_path, &json!([]));
    fs::write(&outcomes_path, b"\xEF\xBB\xBF{\"outcomes\":[]}").unwrap();
    let output = run_wt(
        dir.path(),
        &[
            "gate",
            "mutation",
            "--baseline",
            "baseline.json",
            "outcomes.json",
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    let report = parse_json(&output);
    assert_eq!(report["ok"], false);
    assert_eq!(report["outcomes_sha256"], Value::Null);
    assert_eq!(report["baseline_sha256"].as_str().unwrap().len(), 64);
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "E_JSON_BOM")
    );
    assert!(stderr_text(&output).contains("E_JSON_BOM"));

    fs::write(&outcomes_path, "{}").unwrap();
    let output = run_wt(
        dir.path(),
        &[
            "gate",
            "mutation",
            "--baseline",
            "baseline.json",
            "outcomes.json",
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    let report = parse_json(&output);
    assert_eq!(report["diagnostics"][0]["code"], "E_MUTATION_OUTCOMES");
    assert!(stderr_text(&output).contains("E_MUTATION_OUTCOMES"));

    let output = run_wt(
        dir.path(),
        &[
            "gate",
            "mutation",
            "--baseline",
            "baseline.json",
            "absent-outcomes.json",
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    let report = parse_json(&output);
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "E_IO")
    );
}

#[test]
fn corpus_replay_cli_reports_rates_and_enforces_explicit_waiver() {
    let root = repo_root();
    let corpus = "corpus/CVE-2021-41773";
    let rule = "rules/WT-R-0001";
    let allowed = "attack-custom-alias-get-passwd";

    let accepted = run_wt(
        &root,
        &[
            "corpus",
            "replay",
            corpus,
            "--rule",
            rule,
            "--allow-missed",
            allowed,
        ],
    );
    assert!(accepted.status.success(), "{}", stderr_text(&accepted));
    assert!(accepted.stderr.is_empty());
    let report = parse_json(&accepted);
    assert_eq!(report["command"], "corpus replay");
    assert_eq!(report["ok"], true);
    assert_eq!(report["entries_total"], 15);
    assert_eq!(report["attacks"], 8);
    assert_eq!(report["attacks_detected"], 7);
    assert_eq!(report["attacks_missed"], 1);
    assert_eq!(report["detection_rate_basis_points"], 8_750);
    assert_eq!(report["detection_rate"], "87.50%");
    assert_eq!(report["benign"], 7);
    assert_eq!(report["false_positives"], 0);
    assert_eq!(report["false_positive_rate"], "0.00%");
    assert_eq!(report["unwaived_missed"], 0);
    assert_eq!(report["missed_variants"][0]["id"], allowed);
    assert_eq!(report["missed_variants"][0]["waived"], true);
    assert_eq!(report["allowed_misses"], json!([allowed]));
    assert_eq!(report["diagnostics"], json!([]));

    let repeated = run_wt(
        &root,
        &[
            "corpus",
            "replay",
            "--rule",
            rule,
            "--allow-missed",
            allowed,
            corpus,
        ],
    );
    assert!(repeated.status.success(), "{}", stderr_text(&repeated));
    assert_eq!(accepted.stdout, repeated.stdout);

    let refused = run_wt(&root, &["corpus", "replay", corpus, "--rule", rule]);
    assert_eq!(refused.status.code(), Some(1));
    let report = parse_json(&refused);
    assert_eq!(report["ok"], false);
    assert_eq!(report["unwaived_missed"], 1);
    assert_eq!(report["missed_variants"][0]["id"], allowed);
    assert_eq!(report["missed_variants"][0]["waived"], false);
}

#[test]
fn corpus_replay_cli_error_path_emits_json_and_stderr_diagnostics() {
    let root = repo_root();
    let output = run_wt(
        &root,
        &[
            "corpus",
            "replay",
            "corpus/CVE-2021-41773",
            "--rule",
            "rules/WT-R-0001",
            "--allow-missed",
            "entry-absente",
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    let report = parse_json(&output);
    assert_eq!(report["ok"], false);
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diagnostic| diagnostic["code"] == "E_CORPUS_ALLOW_UNKNOWN")
    );
    assert!(stderr_text(&output).contains("E_CORPUS_ALLOW_UNKNOWN"));

    let missing = run_wt(
        &root,
        &[
            "corpus",
            "replay",
            "corpus/CVE-absent",
            "--rule",
            "rules/WT-R-0001",
        ],
    );
    assert_eq!(missing.status.code(), Some(1));
    let report = parse_json(&missing);
    assert_eq!(report["ok"], false);
    assert_eq!(report["diagnostics"][0]["code"], "E_IO");
    assert!(stderr_text(&missing).contains("E_IO"));
}

#[test]
fn cli_help_and_usage_errors_are_consistent() {
    let root = repo_root();
    let help = run_wt(&root, &["--help"]);
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("validate"));
    assert!(help_text.contains("corpus"));
    assert!(help_text.contains("gate"));

    let validate_help = run_wt(&root, &["validate", "--help"]);
    assert!(validate_help.status.success());
    assert!(String::from_utf8_lossy(&validate_help.stdout).contains("--schema"));

    let corpus_help = run_wt(&root, &["corpus", "replay", "--help"]);
    assert!(corpus_help.status.success());
    let corpus_help_text = String::from_utf8_lossy(&corpus_help.stdout);
    assert!(corpus_help_text.contains("--rule"));
    assert!(corpus_help_text.contains("--allow-missed"));

    let mutation_help = run_wt(&root, &["gate", "mutation", "--help"]);
    assert!(mutation_help.status.success());
    assert!(String::from_utf8_lossy(&mutation_help.stdout).contains("--baseline"));

    let deps_help = run_wt(&root, &["gate", "deps", "--help"]);
    assert!(deps_help.status.success());
    assert!(String::from_utf8_lossy(&deps_help.stdout).contains("deps"));

    for args in [
        &[][..],
        &["validate"][..],
        &["corpus"][..],
        &["corpus", "replay"][..],
        &["gate"][..],
        &["gate", "mutation"][..],
    ] {
        let output = run_wt(&root, args);
        assert!(!output.status.success(), "args: {:?}", args);
        assert!(!output.stderr.is_empty(), "args: {:?}", args);
    }
}

#[test]
fn gate_mutation_diff_reports_success_then_survivor() {
    let dir = TempDir::new("mutation-diff-cli");
    let id = "crates/wt-gate/src/lib.rs:1:1: replace + with -";
    write_json(&dir.path().join("list.json"), &json!([{"name": id}]));
    write_json(&dir.path().join("baseline.json"), &json!([]));
    for (summary, code) in [("CaughtMutant", 0), ("MissedMutant", 1)] {
        write_json(
            &dir.path().join("outcomes.json"),
            &json!({"outcomes": [received_outcome(id, "wt-gate", summary)]}),
        );
        let output = run_wt(
            dir.path(),
            &[
                "gate",
                "mutation-diff",
                "--baseline",
                "baseline.json",
                "--all",
                "list.json",
                "--expected",
                "list.json",
                "outcomes.json",
            ],
        );
        assert_eq!(output.status.code(), Some(code));
        assert_eq!(parse_json(&output)["ok"], json!(code == 0));
        assert_eq!(
            stderr_text(&output).contains("E_MUTATION_SURVIVOR"),
            code == 1
        );
    }
}
