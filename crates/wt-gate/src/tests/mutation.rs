use std::path::PathBuf;

use serde_json::{Value, json};

use super::support::TempDir;
use crate::mutation::{MutationReport, run_gate_mutation};

fn entry(id: &str) -> Value {
    json!({
        "id": id,
        "justification": "equivalent documente",
        "reviewer": "revue"
    })
}

fn mutant_with(name: &str, package: &str, summary: Value) -> Value {
    json!({
        "scenario": {"Mutant": {"name": name, "package": package}},
        "summary": summary
    })
}

fn mutant(name: &str, package: &str, summary: &str) -> Value {
    mutant_with(name, package, Value::String(summary.to_owned()))
}

fn named(prefix: &str, index: usize) -> String {
    format!("crates/wt-core/src/{prefix}.rs:{index}:1: replace + with -")
}

fn write_json(path: &PathBuf, value: &Value) {
    std::fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}

fn run_values(label: &str, outcomes: Value, baseline: Value) -> MutationReport {
    let dir = TempDir::new(label);
    let outcomes_path = dir.join("outcomes.json");
    let baseline_path = dir.join("baseline.json");
    write_json(&outcomes_path, &outcomes);
    write_json(&baseline_path, &baseline);
    run_gate_mutation(&outcomes_path, &baseline_path)
}

#[test]
fn success_counts_thresholds_baseline_and_hashes() {
    let baseline_id = "crates/wt-core/src/ids.rs:52:40: replace | with ^ in uuid_v7";
    let timeout_id = "crates/wt-core/src/timeout.rs:1:1: replace + with -";
    let mut items = vec![
        json!({"scenario": "Baseline", "summary": "Success"}),
        mutant(baseline_id, "wt-core", "CaughtMutant"),
    ];
    for index in 0..19 {
        items.push(mutant(&named("caught", index), "wt-core", "CaughtMutant"));
    }
    items.push(mutant(timeout_id, "wt-core", "Timeout"));
    items.push(mutant(
        "crates/wt-core/src/unviable.rs:1:1: replace + with -",
        "wt-core",
        "Unviable",
    ));
    let report = run_values(
        "mutation-success",
        json!({"outcomes": items}),
        json!([entry(baseline_id)]),
    );
    assert!(report.ok, "{:?}", report.diagnostics);
    assert_eq!(report.command, "gate mutation");
    assert_eq!(report.threshold_percent, 95);
    assert_eq!(report.global.total_mutants, 22);
    assert_eq!(report.global.caught, 19);
    assert_eq!(report.global.missed, 0);
    assert_eq!(report.global.timeout, 1);
    assert_eq!(report.global.unviable, 1);
    assert_eq!(report.global.equivalents, 1);
    assert_eq!(report.global.viable_non_equivalent, 20);
    assert_eq!(report.global.score_basis_points, 9500);
    assert_eq!(report.global.score, "95.00%");
    assert!(report.global.threshold_met);
    let crate_counts = report.per_crate.get("wt-core").unwrap();
    assert_eq!(crate_counts.total_mutants, 22);
    assert_eq!(crate_counts.caught, 19);
    assert!(crate_counts.threshold_met);
    assert_eq!(report.matched_baseline, vec![baseline_id.to_owned()]);
    assert!(report.unmatched_baseline.is_empty());
    assert!(report.survivors.is_empty());
    assert_eq!(report.timeouts, vec![timeout_id.to_owned()]);
    assert_eq!(report.outcomes_sha256.as_deref().map(str::len), Some(64));
    assert_eq!(report.baseline_sha256.as_deref().map(str::len), Some(64));
    assert!(report.diagnostics.is_empty());
}

#[test]
fn per_crate_failure_fails_even_when_global_threshold_met() {
    let mut items = Vec::new();
    for index in 0..19 {
        items.push(mutant(&named("caught", index), "wt-core", "CaughtMutant"));
    }
    let missed_id = "crates/wt-gate/src/lib.rs:1:1: replace + with -";
    items.push(mutant(missed_id, "wt-gate", "MissedMutant"));
    let report = run_values("mutation-per-crate", json!({"outcomes": items}), json!([]));
    assert!(!report.ok);
    assert_eq!(report.global.viable_non_equivalent, 20);
    assert_eq!(report.global.score, "95.00%");
    assert!(report.global.threshold_met);
    assert!(report.per_crate.get("wt-core").unwrap().threshold_met);
    assert_eq!(report.per_crate.get("wt-core").unwrap().score, "100.00%");
    assert!(!report.per_crate.get("wt-gate").unwrap().threshold_met);
    assert_eq!(report.per_crate.get("wt-gate").unwrap().score, "0.00%");
    assert_eq!(report.survivors, vec![missed_id.to_owned()]);
    let threshold_diags: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code == "E_MUTATION_THRESHOLD")
        .collect();
    assert_eq!(threshold_diags.len(), 1);
    assert_eq!(threshold_diags[0].path, "wt-gate");
}

#[test]
fn global_threshold_failure_reports_survivor_and_both_diagnostics() {
    let mut items = Vec::new();
    for index in 0..18 {
        items.push(mutant(&named("caught", index), "wt-core", "CaughtMutant"));
    }
    let missed_id = "crates/wt-core/src/missed.rs:1:1: replace + with -";
    items.push(mutant(missed_id, "wt-core", "MissedMutant"));
    let report = run_values("mutation-threshold", json!({"outcomes": items}), json!([]));
    assert!(!report.ok);
    assert_eq!(report.global.viable_non_equivalent, 19);
    assert_eq!(report.global.score_basis_points, 9473);
    assert_eq!(report.global.score, "94.73%");
    assert!(!report.global.threshold_met);
    assert_eq!(report.survivors, vec![missed_id.to_owned()]);
    assert!(report.timeouts.is_empty());
    let paths: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code == "E_MUTATION_THRESHOLD")
        .map(|diagnostic| diagnostic.path.clone())
        .collect();
    assert_eq!(paths, vec!["global".to_owned(), "wt-core".to_owned()]);
}

#[test]
fn score_formatting_truncates_fractional_percent() {
    let outcomes = json!({"outcomes": [
        mutant("m1", "wt-core", "Caught"),
        mutant("m2", "wt-core", "Caught"),
        mutant("m3", "wt-core", "Missed")
    ]});
    let report = run_values("mutation-score", outcomes, json!([]));
    assert_eq!(report.global.score_basis_points, 6666);
    assert_eq!(report.global.score, "66.66%");
    assert!(!report.global.threshold_met);
}

#[test]
fn timeouts_are_in_denominator_and_never_survivors() {
    let report = run_values(
        "mutation-timeout",
        json!({"outcomes": [
            mutant("t1", "wt-core", "Timeout"),
            mutant("t2", "wt-core", "timeout")
        ]}),
        json!([]),
    );
    assert_eq!(report.global.timeout, 2);
    assert_eq!(report.global.viable_non_equivalent, 2);
    assert_eq!(report.global.score, "0.00%");
    assert!(report.survivors.is_empty());
    assert_eq!(report.timeouts.len(), 2);
    assert!(!report.global.threshold_met);
}

#[test]
fn unviable_mutants_are_counted_but_excluded_from_denominator() {
    let report = run_values(
        "mutation-unviable",
        json!({"outcomes": [
            mutant("u1", "wt-core", "Unviable"),
            mutant("c1", "wt-core", "Caught")
        ]}),
        json!([]),
    );
    assert!(report.ok, "{:?}", report.diagnostics);
    assert_eq!(report.global.total_mutants, 2);
    assert_eq!(report.global.caught, 1);
    assert_eq!(report.global.unviable, 1);
    assert_eq!(report.global.viable_non_equivalent, 1);
    assert_eq!(report.global.score, "100.00%");
    assert!(report.global.threshold_met);
    assert!(report.survivors.is_empty());
}

#[test]
fn only_unviable_or_empty_outcomes_report_empty_viable_set() {
    let empty = run_values(
        "mutation-empty",
        json!({"outcomes": [{"scenario": "Baseline", "summary": "Success"}]}),
        json!([]),
    );
    assert!(!empty.ok);
    assert_eq!(empty.global.viable_non_equivalent, 0);
    assert_eq!(empty.global.score, "0.00%");
    assert!(!empty.global.threshold_met);
    assert!(
        empty
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "E_MUTATION_EMPTY")
    );
    assert!(empty.per_crate.is_empty());

    let unviable_only = run_values(
        "mutation-empty-unviable",
        json!({"outcomes": [mutant("u", "wt-core", "Unviable")]}),
        json!([]),
    );
    assert!(!unviable_only.ok);
    assert_eq!(unviable_only.global.total_mutants, 1);
    assert_eq!(unviable_only.global.unviable, 1);
    assert_eq!(unviable_only.global.viable_non_equivalent, 0);
    assert!(
        unviable_only
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "E_MUTATION_EMPTY")
    );
}

#[test]
fn baseline_entries_are_validated_with_strict_fields_and_duplicates() {
    let caught = json!({"outcomes": [mutant("m1", "wt-core", "Caught")]});
    let cases = vec![
        json!({}),
        json!([{"id": "x", "justification": "j"}]),
        json!([{"id": "x", "justification": "j", "reviewer": "r", "extra": true}]),
        json!([{"id": "   ", "justification": "j", "reviewer": "r"}]),
        json!([{"id": "x", "justification": " ", "reviewer": "r"}]),
        json!([{"id": "x", "justification": "j", "reviewer": ""}]),
        json!([entry("x"), entry("x")]),
    ];
    for (index, baseline) in cases.into_iter().enumerate() {
        let report = run_values(
            &format!("mutation-baseline-bad-{index}"),
            caught.clone(),
            baseline,
        );
        assert!(!report.ok, "case {index}");
        assert!(
            report
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "E_MUTATION_BASELINE"),
            "case {index}: {:?}",
            report.diagnostics
        );
    }
}

#[test]
fn orphan_baseline_entry_fails_and_is_reported() {
    let orphan = "crates/wt-core/src/absent.rs:1:1: replace + with -";
    let report = run_values(
        "mutation-orphan",
        json!({"outcomes": [mutant("m1", "wt-core", "Caught")]}),
        json!([entry(orphan)]),
    );
    assert!(!report.ok);
    assert!(report.global.threshold_met);
    assert!(report.matched_baseline.is_empty());
    assert_eq!(report.unmatched_baseline, vec![orphan.to_owned()]);
    let diagnostic = report
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "E_MUTATION_BASELINE_ORPHELIN")
        .unwrap();
    assert_eq!(diagnostic.path, "baseline");
    assert!(diagnostic.message.contains(orphan));
}

#[test]
fn baseline_matched_id_is_excluded_even_if_outcome_is_missed() {
    let equivalent = "crates/wt-core/src/eq.rs:1:1: replace + with -";
    let report = run_values(
        "mutation-baseline-missed",
        json!({"outcomes": [
            mutant(equivalent, "wt-core", "Missed"),
            mutant("c1", "wt-core", "Caught")
        ]}),
        json!([entry(equivalent)]),
    );
    assert!(report.ok, "{:?}", report.diagnostics);
    assert_eq!(report.global.equivalents, 1);
    assert_eq!(report.global.missed, 0);
    assert!(report.survivors.is_empty());
    assert_eq!(report.matched_baseline, vec![equivalent.to_owned()]);
    assert_eq!(report.global.score, "100.00%");
}

#[test]
fn baseline_scenario_failure_and_unknown_summary_fail() {
    let failure = run_values(
        "mutation-baseline-failure",
        json!({"outcomes": [
            {"scenario": {"Baseline": {}}, "summary": "Failure"},
            mutant("c1", "wt-core", "Caught")
        ]}),
        json!([]),
    );
    assert!(!failure.ok);
    assert!(
        failure
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "E_MUTATION_BASELINE")
    );
    assert_eq!(failure.global.caught, 1);

    let unknown_baseline = run_values(
        "mutation-baseline-unknown",
        json!({"outcomes": [{"scenario": "Baseline", "summary": "Bizarre"}]}),
        json!([]),
    );
    assert!(!unknown_baseline.ok);
    assert_eq!(unknown_baseline.diagnostics[0].code, "E_MUTATION_OUTCOMES");
}

#[test]
fn scenario_and_summary_shapes_are_supported() {
    let report = run_values(
        "mutation-shapes",
        json!({"outcomes": [
            {"scenario": {"Baseline": null}, "outcome": {"Success": {}}},
            {
                "scenario": {"Mutant": {"name": "m1", "package": "wt-core"}},
                "outcome": {"CaughtMutant": null}
            }
        ]}),
        json!([]),
    );
    assert!(report.ok, "{:?}", report.diagnostics);
    assert_eq!(report.global.caught, 1);
    assert_eq!(report.global.total_mutants, 1);
}

#[test]
fn invalid_outcomes_structures_report_diagnostic_and_stop() {
    let cases = vec![
        json!([]),
        json!({}),
        json!({"outcomes": "pas un tableau"}),
        json!({"outcomes": [{"summary": "CaughtMutant"}]}),
        json!({"outcomes": [{"scenario": "Mutant"}]}),
        json!({"outcomes": [{"scenario": "Mutant", "summary": 42}]}),
        json!({"outcomes": [{"scenario": "Mutant", "summary": {}}]}),
        json!({"outcomes": [{"scenario": "Mutant", "summary": {"a": 1, "b": 2}}]}),
        json!({"outcomes": [{"scenario": "Inconnu", "summary": "Caught"}]}),
        json!({"outcomes": [{"scenario": {"Inconnu": {}}, "summary": "Caught"}]}),
        json!({"outcomes": [{"scenario": 42, "summary": "Caught"}]}),
        json!({"outcomes": [{"scenario": null, "summary": "Caught"}]}),
    ];
    for (index, outcomes) in cases.into_iter().enumerate() {
        let report = run_values(&format!("mutation-bad-shape-{index}"), outcomes, json!([]));
        assert!(!report.ok, "case {index}");
        assert!(!report.diagnostics.is_empty(), "case {index}");
        assert_eq!(
            report.diagnostics[0].code, "E_MUTATION_OUTCOMES",
            "case {index}"
        );
        assert_eq!(report.global.total_mutants, 0, "case {index}");
    }
}

#[test]
fn outcome_label_aliases_and_invalid_mutant_labels() {
    let outcomes = json!({"outcomes": [
        mutant("a1", "wt-core", "Caught"),
        mutant("a2", "wt-core", "caught"),
        mutant("a3", "wt-core", "Missed"),
        mutant("a4", "wt-core", "missed"),
        mutant("a5", "wt-core", "Timeout"),
        mutant("a6", "wt-core", "timeout"),
        mutant("a7", "wt-core", "Unviable"),
        mutant("a8", "wt-core", "unviable"),
        mutant_with("a9", "wt-core", json!({"CaughtMutant": null})),
        mutant("a10", "wt-core", "Success"),
        mutant("a11", "wt-core", "Failure"),
        mutant("a12", "wt-core", "Inconnu")
    ]});
    let report = run_values("mutation-labels", outcomes, json!([]));
    assert!(!report.ok);
    assert_eq!(report.global.total_mutants, 11);
    assert_eq!(report.global.caught, 3);
    assert_eq!(report.global.missed, 2);
    assert_eq!(report.global.timeout, 2);
    assert_eq!(report.global.unviable, 2);
    assert_eq!(report.global.viable_non_equivalent, 7);
    assert_eq!(report.global.score_basis_points, 4285);
    assert_eq!(report.global.score, "42.85%");
    assert_eq!(report.survivors, vec!["a3".to_owned(), "a4".to_owned()]);
    assert_eq!(report.timeouts, vec!["a5".to_owned(), "a6".to_owned()]);
    let outcome_errors = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code == "E_MUTATION_OUTCOMES")
        .count();
    assert_eq!(outcome_errors, 3);
}

#[test]
fn mutant_identity_and_package_fallbacks() {
    let outcomes = json!({"outcomes": [
        {
            "scenario": {"Mutant": {
                "file": "crates/wt-core/src/a.rs",
                "line": 7,
                "column": 2,
                "replacement": "replace + with -"
            }},
            "summary": "caught"
        },
        {
            "scenario": {"Mutant": {
                "source_file": "crates/wt-gate/src/b.rs",
                "line": 1,
                "column": 3,
                "replacement": "x"
            }},
            "summary": "missed"
        },
        {
            "scenario": {"Mutant": {}},
            "summary": "unviable"
        },
        {
            "scenario": {"Mutant": {
                "name": "sans-package",
                "package": "",
                "file": "hors/crates.rs"
            }},
            "summary": "caught"
        },
        {
            "scenario": {"Mutant": {
                "name": "crates/wt-fingerprint/src/c.rs:1:1: x",
                "file": "chemin/inconnu.rs"
            }},
            "summary": "caught"
        },
        {
            "scenario": {"Mutant": {
                "name": "avec-fichier",
                "file": "crates/wt-core/src/d.rs"
            }},
            "summary": "caught"
        }
    ]});
    let report = run_values("mutation-fallbacks", outcomes, json!([]));
    assert!(!report.ok);
    assert_eq!(report.global.total_mutants, 6);
    assert_eq!(report.global.caught, 4);
    assert_eq!(report.global.missed, 1);
    assert_eq!(report.global.unviable, 1);
    assert_eq!(report.global.viable_non_equivalent, 5);
    assert_eq!(report.global.score, "80.00%");
    assert_eq!(
        report.survivors,
        vec!["crates/wt-gate/src/b.rs:1:3: replace with x".to_owned()]
    );
    assert!(report.per_crate.contains_key("wt-core"));
    assert!(report.per_crate.contains_key("wt-gate"));
    assert!(report.per_crate.contains_key("wt-fingerprint"));
    assert!(report.per_crate.contains_key("inconnu"));
}

#[test]
fn missing_and_malformed_files_are_reported() {
    let dir = TempDir::new("mutation-files");
    let missing = run_gate_mutation(&dir.join("absent-out.json"), &dir.join("absent-base.json"));
    assert!(!missing.ok);
    assert!(missing.outcomes_sha256.is_none());
    assert!(missing.baseline_sha256.is_none());
    let io_errors = missing
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code == "E_IO")
        .count();
    assert_eq!(io_errors, 2);

    let malformed_outcomes = dir.join("malformed-out.json");
    let valid_baseline = dir.join("valid-base.json");
    std::fs::write(&malformed_outcomes, "{").unwrap();
    std::fs::write(&valid_baseline, "[]").unwrap();
    let report = run_gate_mutation(&malformed_outcomes, &valid_baseline);
    assert!(!report.ok);
    assert!(report.outcomes_sha256.is_none());
    assert_eq!(report.baseline_sha256.as_deref().map(str::len), Some(64));
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "E_JSON_SYNTAX")
    );

    let valid_outcomes = dir.join("valid-out.json");
    let malformed_baseline = dir.join("malformed-base.json");
    std::fs::write(
        &valid_outcomes,
        serde_json::to_vec(&json!({"outcomes": [mutant("m", "wt-core", "Caught")]})).unwrap(),
    )
    .unwrap();
    std::fs::write(&malformed_baseline, "[").unwrap();
    let report = run_gate_mutation(&valid_outcomes, &malformed_baseline);
    assert!(!report.ok);
    assert!(report.outcomes_sha256.is_some());
    assert!(report.baseline_sha256.is_none());
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "E_JSON_SYNTAX")
    );
    assert!(report.global.threshold_met);
}

#[test]
fn multi_key_and_empty_summary_objects_use_unrecognized_format_message() {
    for summary in [json!({"a": 1, "b": 2}), json!({})] {
        let report = run_values(
            "mutation-summary-shape",
            json!({"outcomes": [{"scenario": "Mutant", "summary": summary}]}),
            json!([]),
        );
        assert!(!report.ok);
        assert!(
            report.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == "E_MUTATION_OUTCOMES"
                    && diagnostic
                        .message
                        .contains("format de resume d'outcome non reconnu")
            }),
            "{:?}",
            report.diagnostics
        );
    }
}
