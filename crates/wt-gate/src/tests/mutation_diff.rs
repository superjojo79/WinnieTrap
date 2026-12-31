use serde_json::{Value, json};

use super::support::TempDir;
use crate::mutation_diff::{MutationDiffReport, run_gate_mutation_diff};

const KILLED: &str = "crates/a/src/lib.rs:1:1: tue";
const OTHER: &str = "crates/a/src/lib.rs:2:1: autre";
const EQUIVALENT: &str = "crates/a/src/lib.rs:3:1: equivalent";

fn list(names: &[&str]) -> Value {
    names.iter().map(|name| json!({"name": name})).collect()
}

fn outcomes(items: &[(&str, &str)]) -> Value {
    let mut all = vec![json!({"scenario": "Baseline", "summary": "Success"})];
    all.extend(items.iter().map(|(name, summary)| {
        json!({"scenario": {"Mutant": {"name": name, "package": "a"}}, "summary": summary})
    }));
    json!({"outcomes": all})
}

fn run(all: &Value, expected: &Value, results: Option<&Value>) -> MutationDiffReport {
    let dir = TempDir::new("mutation-diff");
    let baseline =
        json!([{"id": EQUIVALENT, "justification": "equivalent", "reviewer": "relecteur"}]);
    for (name, value) in [
        ("all.json", Some(all)),
        ("expected.json", Some(expected)),
        ("outcomes.json", results),
        ("baseline.json", Some(&baseline)),
    ] {
        if let Some(value) = value {
            std::fs::write(dir.join(name), value.to_string()).unwrap();
        }
    }
    run_gate_mutation_diff(
        &dir.join("all.json"),
        &dir.join("expected.json"),
        &dir.join("outcomes.json"),
        &dir.join("baseline.json"),
    )
}

fn codes(report: &MutationDiffReport) -> Vec<&str> {
    report
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.code.as_str())
        .collect()
}

fn workspace() -> Value {
    list(&[KILLED, OTHER, EQUIVALENT])
}

#[test]
fn killed_unviable_timeout_and_equivalent_mutants_pass() {
    let timeout = "crates/a/src/lib.rs:4:1: timeout";
    let report = run(
        &list(&[KILLED, OTHER, EQUIVALENT, timeout]),
        &list(&[KILLED, OTHER, EQUIVALENT, timeout]),
        Some(&outcomes(&[
            (KILLED, "CaughtMutant"),
            (OTHER, "Unviable"),
            (EQUIVALENT, "MissedMutant"),
            (timeout, "Timeout"),
        ])),
    );
    assert!(report.ok, "{:?}", report.diagnostics);
    assert_eq!(report.command, "gate mutation-diff");
    assert_eq!((report.all_mutants, report.expected_mutants), (4, 4));
    assert_eq!((report.caught, report.unviable), (1, 1));
    assert_eq!(report.equivalents, [EQUIVALENT]);
    assert_eq!(report.timeouts, [timeout]);
}

#[test]
fn diff_without_mutant_passes_without_outcomes() {
    let report = run(&workspace(), &json!([]), None);
    assert!(report.ok, "{:?}", report.diagnostics);
    assert_eq!((report.all_mutants, report.expected_mutants), (3, 0));
}

#[test]
fn single_survivor_fails_even_above_95_percent() {
    let names: Vec<String> = (0..99).map(|index| format!("m{index}")).collect();
    let mut all: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut results: Vec<(&str, &str)> = all.iter().map(|name| (*name, "CaughtMutant")).collect();
    all.extend([OTHER, EQUIVALENT]);
    results.push((OTHER, "MissedMutant"));
    let report = run(&list(&all), &list(&all[..100]), Some(&outcomes(&results)));
    assert!(!report.ok);
    assert_eq!(report.caught, 99);
    assert_eq!(report.survivors, [OTHER]);
    assert_eq!(codes(&report), ["E_MUTATION_SURVIVOR"]);
}

#[test]
fn mutants_without_result_fail_even_when_in_baseline() {
    let report = run(
        &workspace(),
        &workspace(),
        Some(&outcomes(&[(KILLED, "Success")])),
    );
    assert!(!report.ok);
    assert_eq!(report.not_evaluated, [KILLED, OTHER, EQUIVALENT]);
    assert_eq!(codes(&report), ["E_MUTATION_NOT_EVALUATED"; 3]);
}

#[test]
fn missing_outcomes_fail_when_mutants_are_expected() {
    let report = run(&workspace(), &list(&[KILLED]), None);
    assert!(!report.ok);
    assert_eq!(codes(&report), ["E_IO", "E_MUTATION_NOT_EVALUATED"]);
}

#[test]
fn stale_baseline_entry_fails_without_any_expected_mutant() {
    let report = run(&list(&[KILLED]), &json!([]), None);
    assert!(!report.ok);
    assert_eq!(report.unmatched_baseline, [EQUIVALENT]);
    assert_eq!(codes(&report), ["E_MUTATION_BASELINE_ORPHELIN"]);
}

#[test]
fn invalid_or_empty_lists_fail_closed() {
    for invalid in [json!({}), json!([{"nom": "x"}]), json!([1])] {
        let report = run(&workspace(), &invalid, None);
        assert!(!report.ok);
        assert_eq!(codes(&report), ["E_MUTATION_LIST"]);
    }
    let report = run(&json!([]), &json!([]), None);
    assert_eq!(
        codes(&report),
        ["E_MUTATION_EMPTY", "E_MUTATION_BASELINE_ORPHELIN"]
    );
}

#[test]
fn invalid_outcomes_fail_closed() {
    let expected = list(&[KILLED]);
    let failed_baseline = json!({"outcomes": [
        {"scenario": "Baseline", "summary": "Failure"},
        {"scenario": {"Mutant": {"name": KILLED}}, "summary": "CaughtMutant"}
    ]});
    let unnamed = json!({"outcomes": [
        {"scenario": {"Mutant": {"name": KILLED}}, "summary": "CaughtMutant"},
        {"scenario": {"Mutant": {"name": OTHER}}, "summary": "Inconnu"}
    ]});
    for results in [failed_baseline, unnamed] {
        let report = run(&workspace(), &expected, Some(&results));
        assert_eq!(report.caught, 1);
        assert_eq!(codes(&report), ["E_MUTATION_OUTCOMES"]);
    }
    let report = run(&workspace(), &expected, Some(&json!({})));
    assert_eq!(
        codes(&report),
        ["E_MUTATION_OUTCOMES", "E_MUTATION_NOT_EVALUATED"]
    );
}
