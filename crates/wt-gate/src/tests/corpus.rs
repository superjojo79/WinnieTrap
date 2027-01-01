use std::collections::BTreeSet;
use std::fs;

use serde_json::{Value, json};
use wt_core::base64_standard_decode;

use super::support::{TempDir, copy_dir_all, repo_root};
use crate::corpus::run_corpus_replay;

const CUSTOM_ALIAS: &str = "attack-custom-alias-get-passwd";

fn corpus_dir() -> std::path::PathBuf {
    repo_root().join("corpus/CVE-2021-41773")
}

fn rule_path() -> std::path::PathBuf {
    repo_root().join("rules/WT-R-0001")
}

fn allowed(ids: &[&str]) -> BTreeSet<String> {
    ids.iter().map(|id| (*id).to_owned()).collect()
}

fn copy_corpus(label: &str) -> TempDir {
    let temp = TempDir::new(label);
    copy_dir_all(&corpus_dir(), temp.path());
    temp
}

fn read_manifest(corpus: &std::path::Path) -> Value {
    serde_json::from_slice(&fs::read(corpus.join("manifest.json")).unwrap()).unwrap()
}

fn write_manifest(corpus: &std::path::Path, value: &Value) {
    fs::write(
        corpus.join("manifest.json"),
        serde_json::to_vec_pretty(value).unwrap(),
    )
    .unwrap();
}

fn decode_request(corpus: &std::path::Path, entry: &Value) -> Vec<u8> {
    let file = entry["request_file"].as_str().unwrap();
    let encoded = fs::read_to_string(corpus.join(file)).unwrap();
    base64_standard_decode(encoded.trim()).unwrap()
}

fn replace_request(corpus: &std::path::Path, entry_index: usize, raw: &[u8]) {
    let manifest = read_manifest(corpus);
    let file = manifest["entries"][entry_index]["request_file"]
        .as_str()
        .unwrap()
        .to_owned();
    fs::write(corpus.join(file), wt_core::base64_standard_encode(raw)).unwrap();
}

fn entry_index(manifest: &Value, id: &str) -> usize {
    manifest["entries"]
        .as_array()
        .unwrap()
        .iter()
        .position(|entry| entry["id"] == id)
        .unwrap()
}

#[cfg(windows)]
fn make_directory_link(link: &std::path::Path, target: &std::path::Path) {
    use std::os::windows::process::CommandExt;
    let command = format!("mklink /J \"{}\" \"{}\"", link.display(), target.display());
    let status = std::process::Command::new("cmd")
        .arg("/C")
        .raw_arg(command)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "creation du lien de repertoire impossible"
    );
}

#[cfg(unix)]
fn make_directory_link(link: &std::path::Path, target: &std::path::Path) {
    std::os::unix::fs::symlink(target, link).unwrap();
}

#[cfg(windows)]
fn remove_directory_link(link: &std::path::Path) {
    let _ = fs::remove_dir(link);
}

#[cfg(unix)]
fn remove_directory_link(link: &std::path::Path) {
    let _ = fs::remove_file(link);
}

#[test]
fn corpus_replay_happy_path_measures_detection_and_explicit_waiver() {
    let report = run_corpus_replay(&corpus_dir(), &rule_path(), &allowed(&[CUSTOM_ALIAS]));
    assert!(report.ok, "{:?}", report.diagnostics);
    assert_eq!(report.command, "corpus replay");
    assert_eq!(report.cve.as_deref(), Some("CVE-2021-41773"));
    assert_eq!(report.corpus_version.as_deref(), Some("1.0.0"));
    assert_eq!(report.rule_id.as_deref(), Some("WT-R-0001"));
    assert_eq!(report.rule_version.as_deref(), Some("0.3.2"));
    assert_eq!(report.entries_total, 15);
    assert_eq!(report.entries_replayed, 15);
    assert_eq!(report.entries_invalid, 0);
    assert_eq!(report.evaluation_errors, 0);
    assert_eq!(report.attacks, 8);
    assert_eq!(report.attacks_detected, 7);
    assert_eq!(report.attacks_missed, 1);
    assert_eq!(report.detection_rate_basis_points, 8_750);
    assert_eq!(report.detection_rate, "87.50%");
    assert_eq!(report.benign, 7);
    assert_eq!(report.false_positives, 0);
    assert_eq!(report.false_positive_rate_basis_points, 0);
    assert_eq!(report.false_positive_rate, "0.00%");
    assert_eq!(report.unwaived_missed, 0);
    assert_eq!(report.allowed_misses, vec![CUSTOM_ALIAS.to_owned()]);
    assert_eq!(report.missed_variants.len(), 1);
    assert_eq!(report.missed_variants[0].id, CUSTOM_ALIAS);
    assert!(report.missed_variants[0].waived);
    assert!(report.false_positive_entries.is_empty());
    assert!(report.diagnostics.is_empty());
    assert!(report.summary.contains("8 attaques"));
    assert!(report.summary.contains("7 detectees"));
    assert!(report.summary.contains("1 manquees"));
    assert!(report.summary.contains("87.50%"));
    assert!(report.summary.contains("0 faux positifs"));
    assert!(report.summary.contains("0 manque(s) non couvert(s)"));
    assert!(report.summary.contains("1 derogation(s)"));
    assert!(report.summary.contains("15/15 entrees rejouees"));

    let no_alias = report
        .entries
        .iter()
        .find(|entry| entry.id == "attack-no-alias-get-passwd")
        .unwrap();
    assert!(no_alias.detected);
    assert_eq!(no_alias.status, 403);
    assert_eq!(no_alias.outcome, "rule");
    assert_eq!(
        no_alias.attack_event_types,
        vec!["wt.http.path_traversal".to_owned()]
    );

    let custom = report
        .entries
        .iter()
        .find(|entry| entry.id == CUSTOM_ALIAS)
        .unwrap();
    assert_eq!(custom.verdict, "attack");
    assert!(custom.required_detection);
    assert!(!custom.detected);
    assert_eq!(custom.result, "missed");
    assert!(custom.waived);
    assert!(custom.ok);
    assert_eq!(custom.event_types, vec!["wt.http.unmatched".to_owned()]);
    assert!(custom.attack_event_types.is_empty());

    let benign = report
        .entries
        .iter()
        .find(|entry| entry.id == "benign-root-get")
        .unwrap();
    assert_eq!(benign.verdict, "benign");
    assert!(!benign.detected);
    assert_eq!(benign.result, "true_negative");
    assert_eq!(benign.status, 200);
    assert!(benign.attack_event_types.is_empty());
}

#[test]
fn corpus_replay_error_path_fails_without_explicit_waiver() {
    let report = run_corpus_replay(&corpus_dir(), &rule_path(), &BTreeSet::new());
    assert!(!report.ok);
    assert_eq!(report.unwaived_missed, 1);
    assert_eq!(report.attacks_detected, 7);
    assert_eq!(report.attacks_missed, 1);
    assert!(report.allowed_misses.is_empty());
    assert_eq!(report.missed_variants.len(), 1);
    assert!(!report.missed_variants[0].waived);
    assert!(report.summary.contains("1 manque(s) non couvert(s)"));
    assert!(
        report
            .entries
            .iter()
            .any(|entry| entry.id == CUSTOM_ALIAS && !entry.ok && !entry.waived)
    );
}

#[test]
fn corpus_replay_error_path_reports_unreadable_and_malformed_manifests() {
    let temp = TempDir::new("corpus-manifest-missing");
    let missing = run_corpus_replay(temp.path(), &rule_path(), &allowed(&["kept-on-failure"]));
    assert!(!missing.ok);
    assert_eq!(missing.entries_total, 0);
    assert_eq!(missing.detection_rate, "0.00%");
    assert_eq!(missing.false_positive_rate, "0.00%");
    assert_eq!(missing.allowed_misses, vec!["kept-on-failure".to_owned()]);
    assert_eq!(missing.diagnostics.len(), 1);
    assert_eq!(missing.diagnostics[0].code, "E_IO");
    assert_eq!(
        missing.summary,
        "Rejeu impossible : manifeste ou regle illisible."
    );

    let temp = TempDir::new("corpus-manifest-json");
    fs::write(temp.path().join("manifest.json"), "{ invalid").unwrap();
    let malformed = run_corpus_replay(temp.path(), &rule_path(), &BTreeSet::new());
    assert!(!malformed.ok);
    assert_eq!(malformed.diagnostics[0].code, "E_JSON_SYNTAX");

    let temp = TempDir::new("corpus-manifest-shape");
    fs::write(temp.path().join("manifest.json"), "{\"format\": 1}").unwrap();
    let shape = run_corpus_replay(temp.path(), &rule_path(), &BTreeSet::new());
    assert!(!shape.ok);
    assert_eq!(shape.diagnostics[0].code, "E_CORPUS_MANIFEST");
}

#[test]
fn corpus_replay_error_path_reports_invalid_manifest_before_loading_rule() {
    let temp = copy_corpus("corpus-not-frozen");
    let mut manifest = read_manifest(temp.path());
    manifest["frozen"] = json!(false);
    write_manifest(temp.path(), &manifest);

    let missing_rule = temp.path().join("absent-rule");
    let report = run_corpus_replay(temp.path(), &missing_rule, &BTreeSet::new());
    assert!(!report.ok);
    assert_eq!(report.cve.as_deref(), Some("CVE-2021-41773"));
    assert_eq!(report.corpus_version.as_deref(), Some("1.0.0"));
    assert_eq!(report.rule_id, None);
    assert_eq!(
        report.summary,
        "Rejeu impossible : manifeste de corpus invalide."
    );
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "E_CORPUS_NOT_FROZEN")
    );
}

#[test]
fn corpus_replay_error_path_rejects_unknown_and_non_attack_waivers() {
    let report = run_corpus_replay(
        &corpus_dir(),
        &rule_path(),
        &allowed(&["absent-entry", "benign-root-get"]),
    );
    assert!(!report.ok);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "E_CORPUS_ALLOW_UNKNOWN")
    );
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "E_CORPUS_ALLOW_NOT_ATTACK")
    );
    assert_eq!(report.entries_total, 15);
    assert!(report.summary.contains("0 derogation(s)"));
    assert_eq!(report.unwaived_missed, 1);
}

#[test]
fn corpus_replay_error_path_rejects_rule_without_corpus_cve() {
    let temp_corpus = copy_corpus("corpus-rule-cve");
    for (index, cves) in [json!(["CVE-1999-0001"]), json!([]), json!(null)]
        .into_iter()
        .enumerate()
    {
        let temp_rule = TempDir::new(&format!("rule-cve-{index}"));
        copy_dir_all(&rule_path(), temp_rule.path());
        let rule_file = temp_rule.path().join("rule.json");
        let mut rule: Value = serde_json::from_slice(&fs::read(&rule_file).unwrap()).unwrap();
        rule["manifest"]["cves"] = cves;
        fs::write(&rule_file, serde_json::to_vec(&rule).unwrap()).unwrap();

        let report = run_corpus_replay(temp_corpus.path(), &rule_file, &allowed(&[CUSTOM_ALIAS]));
        assert!(!report.ok);
        assert_eq!(report.rule_id.as_deref(), Some("WT-R-0001"));
        assert_eq!(report.attacks_detected, 7);
        assert_eq!(report.unwaived_missed, 0);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "E_CORPUS_RULE_CVE")
        );
    }
}

#[test]
fn corpus_replay_error_path_rejects_invalid_base64_and_bad_hash() {
    let temp = copy_corpus("corpus-invalid-base64");
    let manifest = read_manifest(temp.path());
    let first_file = manifest["entries"][0]["request_file"].as_str().unwrap();
    fs::write(temp.path().join(first_file), "!!!!").unwrap();
    let report = run_corpus_replay(temp.path(), &rule_path(), &BTreeSet::new());
    assert!(!report.ok);
    assert_eq!(report.entries_total, 15);
    assert_eq!(report.entries_replayed, 14);
    assert_eq!(report.entries_invalid, 1);
    assert_eq!(report.evaluation_errors, 0);
    assert_eq!(report.attacks, 8);
    assert_eq!(report.attacks_detected, 6);
    assert_eq!(report.attacks_missed, 2);
    assert_eq!(report.unwaived_missed, 2);
    assert_eq!(report.detection_rate_basis_points, 7_500);
    assert_eq!(report.detection_rate, "75.00%");
    assert_eq!(report.missed_variants.len(), 2);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "E_CORPUS_BASE64")
    );

    let temp = copy_corpus("corpus-bad-hash");
    replace_request(
        temp.path(),
        0,
        b"GET /changed HTTP/1.1\r\nHost: corpus.invalid\r\n\r\n",
    );
    let report = run_corpus_replay(temp.path(), &rule_path(), &BTreeSet::new());
    assert!(!report.ok);
    assert_eq!(report.entries_total, 15);
    assert_eq!(report.entries_replayed, 14);
    assert_eq!(report.entries_invalid, 1);
    assert_eq!(report.attacks_detected, 6);
    assert_eq!(report.attacks_missed, 2);
    assert_eq!(report.unwaived_missed, 2);
    assert_eq!(report.detection_rate, "75.00%");
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "E_CORPUS_HASH")
    );
}

#[test]
fn corpus_replay_error_path_rejects_target_mismatch_after_hash_update() {
    let temp = copy_corpus("corpus-target-mismatch");
    let manifest = read_manifest(temp.path());
    let original = decode_request(temp.path(), &manifest["entries"][0]);
    let old_target = b"/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd";
    let new_target = b"/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/shadow";
    assert_eq!(old_target.len(), new_target.len());
    let position = original
        .windows(old_target.len())
        .position(|window| window == old_target)
        .unwrap();
    let mut changed = original;
    changed[position..position + old_target.len()].copy_from_slice(new_target);
    replace_request(temp.path(), 0, &changed);
    let mut manifest = read_manifest(temp.path());
    manifest["entries"][0]["request_sha256"] = json!(wt_core::sha256_hex(&changed));
    write_manifest(temp.path(), &manifest);

    let report = run_corpus_replay(temp.path(), &rule_path(), &BTreeSet::new());
    assert!(!report.ok);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "E_CORPUS_TARGET")
    );
}

#[test]
fn corpus_replay_error_path_rejects_content_length_mismatch_after_hash_update() {
    let temp = copy_corpus("corpus-length-mismatch");
    let manifest = read_manifest(temp.path());
    let entry_index = manifest["entries"]
        .as_array()
        .unwrap()
        .iter()
        .position(|entry| entry["id"] == "attack-cgi-bin-post-bin-sh")
        .unwrap();
    let original = decode_request(temp.path(), &manifest["entries"][entry_index]);
    let text = String::from_utf8(original).unwrap();
    let marker = "Content-Length: ";
    let start = text.find(marker).unwrap() + marker.len();
    let end = text[start..].find("\r\n").unwrap() + start;
    let length: usize = text[start..end].parse().unwrap();
    let changed = format!("{}{}{}", &text[..start], length + 1, &text[end..]);
    replace_request(temp.path(), entry_index, changed.as_bytes());
    let mut manifest = read_manifest(temp.path());
    manifest["entries"][entry_index]["request_sha256"] =
        json!(wt_core::sha256_hex(changed.as_bytes()));
    write_manifest(temp.path(), &manifest);

    let report = run_corpus_replay(temp.path(), &rule_path(), &BTreeSet::new());
    assert!(!report.ok);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "E_CORPUS_REQUEST")
    );
}

#[test]
fn corpus_replay_error_path_counts_benign_detected_entry_as_false_positive() {
    let temp = copy_corpus("corpus-false-positive");
    let manifest = read_manifest(temp.path());
    let entries = manifest["entries"].as_array().unwrap();
    let attack_index = entries
        .iter()
        .position(|entry| entry["id"] == "attack-cgi-bin-get-passwd")
        .unwrap();
    let benign_index = entries
        .iter()
        .position(|entry| entry["id"] == "benign-root-get")
        .unwrap();
    let attack_request = decode_request(temp.path(), &entries[attack_index]);
    let attack_target = entries[attack_index]["request_target"]
        .as_str()
        .unwrap()
        .to_owned();
    let benign_file = entries[benign_index]["request_file"]
        .as_str()
        .unwrap()
        .to_owned();
    fs::write(
        temp.path().join(benign_file),
        wt_core::base64_standard_encode(&attack_request),
    )
    .unwrap();
    let mut manifest = manifest;
    manifest["entries"][benign_index]["request_sha256"] =
        json!(wt_core::sha256_hex(&attack_request));
    manifest["entries"][benign_index]["request_target"] = json!(attack_target);
    write_manifest(temp.path(), &manifest);

    let report = run_corpus_replay(temp.path(), &rule_path(), &BTreeSet::new());
    assert!(!report.ok);
    assert_eq!(report.attacks, 8);
    assert_eq!(report.attacks_detected, 7);
    assert_eq!(report.attacks_missed, 1);
    assert_eq!(report.unwaived_missed, 1);
    assert_eq!(report.benign, 7);
    assert_eq!(report.false_positives, 1);
    assert_eq!(report.false_positive_rate_basis_points, 1_429);
    assert_eq!(report.false_positive_rate, "14.29%");
    assert_eq!(report.false_positive_entries.len(), 1);
    assert_eq!(report.false_positive_entries[0].id, "benign-root-get");
    assert_eq!(report.false_positive_entries[0].target, attack_target);
    assert_eq!(
        report.false_positive_entries[0].attack_event_types,
        vec!["wt.http.path_traversal".to_owned()]
    );
    let entry = report
        .entries
        .iter()
        .find(|entry| entry.id == "benign-root-get")
        .unwrap();
    assert_eq!(entry.result, "false_positive");
    assert!(entry.detected);
    assert!(!entry.ok);
    assert!(!entry.waived);
    assert!(report.diagnostics.is_empty());
}

#[test]
fn corpus_replay_error_path_does_not_waive_unloaded_attack_or_inflate_rates() {
    let temp = copy_corpus("corpus-unloaded-waived");
    let manifest = read_manifest(temp.path());
    let index = entry_index(&manifest, CUSTOM_ALIAS);
    let file = manifest["entries"][index]["request_file"].as_str().unwrap();
    fs::write(temp.path().join(file), "!!!!").unwrap();

    let report = run_corpus_replay(temp.path(), &rule_path(), &allowed(&[CUSTOM_ALIAS]));
    assert!(!report.ok);
    assert_eq!(report.entries_total, 15);
    assert_eq!(report.entries_replayed, 14);
    assert_eq!(report.entries_invalid, 1);
    assert_eq!(report.evaluation_errors, 0);
    assert_eq!(report.attacks, 8);
    assert_eq!(report.attacks_detected, 7);
    assert_eq!(report.attacks_missed, 1);
    assert_eq!(report.detection_rate_basis_points, 8_750);
    assert_eq!(report.detection_rate, "87.50%");
    assert_eq!(report.unwaived_missed, 1);
    assert_eq!(report.missed_variants.len(), 1);
    assert_eq!(report.missed_variants[0].id, CUSTOM_ALIAS);
    assert!(!report.missed_variants[0].waived);
    assert!(report.summary.contains("0 derogation(s)"));
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "E_CORPUS_BASE64")
    );
}

#[test]
fn corpus_replay_error_path_never_waives_or_counts_engine_errors_as_clean() {
    let corpus = copy_corpus("corpus-engine-error");
    let rule_dir = TempDir::new("rule-engine-error");
    copy_dir_all(&rule_path(), rule_dir.path());
    let rule_file = rule_dir.path().join("rule.json");
    let mut rule: Value = serde_json::from_slice(&fs::read(&rule_file).unwrap()).unwrap();
    rule["behavior"]["initial_state"] = json!("ghost");
    fs::write(&rule_file, serde_json::to_vec(&rule).unwrap()).unwrap();

    let report = run_corpus_replay(corpus.path(), &rule_file, &allowed(&[CUSTOM_ALIAS]));
    assert!(!report.ok);
    assert_eq!(report.entries_total, 15);
    assert_eq!(report.entries_replayed, 15);
    assert_eq!(report.entries_invalid, 0);
    assert_eq!(report.evaluation_errors, 15);
    assert_eq!(report.attacks, 8);
    assert_eq!(report.attacks_detected, 0);
    assert_eq!(report.attacks_missed, 8);
    assert_eq!(report.unwaived_missed, 8);
    assert_eq!(report.missed_variants.len(), 8);
    assert!(report.missed_variants.iter().all(|variant| !variant.waived));
    assert_eq!(report.benign, 7);
    assert_eq!(report.false_positives, 0);
    assert_eq!(report.false_positive_rate_basis_points, 0);
    assert_eq!(report.detection_rate_basis_points, 0);
    assert!(
        report
            .entries
            .iter()
            .all(|entry| entry.outcome == "engine_error"
                && entry.result == "engine_error"
                && !entry.ok
                && !entry.waived)
    );
    assert!(
        !report
            .entries
            .iter()
            .any(|entry| entry.result == "true_negative")
    );
    assert_eq!(report.diagnostics.len(), 15);
    assert!(
        report
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.code == "E_CORPUS_ENGINE_ERROR")
    );
    assert!(report.summary.contains("15 erreur(s) d'evaluation"));
}

#[test]
fn corpus_replay_error_path_sends_cl_te_to_interpreter_and_never_waives_input_error() {
    let temp = copy_corpus("corpus-cl-te");
    let mut manifest = read_manifest(temp.path());
    let selected = "attack-cgi-bin-post-bin-sh";
    let index = entry_index(&manifest, selected);
    let target = manifest["entries"][index]["request_target"]
        .as_str()
        .unwrap();
    let raw = format!(
        "POST {target} HTTP/1.1\r\nHost: corpus.invalid\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nabc"
    );
    replace_request(temp.path(), index, raw.as_bytes());
    manifest["entries"][index]["request_sha256"] = json!(wt_core::sha256_hex(raw.as_bytes()));
    write_manifest(temp.path(), &manifest);

    let report = run_corpus_replay(
        temp.path(),
        &rule_path(),
        &allowed(&[CUSTOM_ALIAS, selected]),
    );
    assert!(!report.ok);
    assert_eq!(report.entries_total, 15);
    assert_eq!(report.entries_replayed, 15);
    assert_eq!(report.entries_invalid, 0);
    assert_eq!(report.evaluation_errors, 1);
    assert_eq!(report.attacks, 8);
    assert_eq!(report.attacks_detected, 6);
    assert_eq!(report.attacks_missed, 2);
    assert_eq!(report.detection_rate_basis_points, 7_500);
    assert_eq!(report.unwaived_missed, 1);
    assert_eq!(report.missed_variants.len(), 2);
    let selected_variant = report
        .missed_variants
        .iter()
        .find(|variant| variant.id == selected)
        .unwrap();
    assert!(!selected_variant.waived);
    assert_eq!(report.diagnostics.len(), 1);
    assert_eq!(report.diagnostics[0].code, "E_CORPUS_INPUT_ERROR");
    assert!(
        !report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "E_CORPUS_REQUEST")
    );
    let entry = report
        .entries
        .iter()
        .find(|entry| entry.id == selected)
        .unwrap();
    assert_eq!(entry.outcome, "input_error");
    assert_eq!(entry.result, "input_error");
    assert!(!entry.waived);
    assert!(!entry.ok);
}

#[test]
fn corpus_replay_error_path_rejects_requests_directory_link_outside_corpus() {
    let temp = copy_corpus("corpus-requests-link");
    let link = temp.path().join("requests");
    fs::remove_dir_all(&link).unwrap();
    make_directory_link(&link, &corpus_dir().join("requests"));

    let report = run_corpus_replay(temp.path(), &rule_path(), &allowed(&[CUSTOM_ALIAS]));
    remove_directory_link(&link);
    assert!(!report.ok);
    assert_eq!(report.entries_total, 15);
    assert_eq!(report.entries_replayed, 0);
    assert_eq!(report.entries_invalid, 15);
    assert_eq!(report.attacks, 8);
    assert_eq!(report.attacks_detected, 0);
    assert_eq!(report.unwaived_missed, 8);
    assert_eq!(report.detection_rate_basis_points, 0);
    assert_eq!(report.benign, 7);
    assert_eq!(report.false_positives, 0);
    assert_eq!(report.diagnostics.len(), 15);
    assert!(
        report
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.code == "E_CORPUS_PATH")
    );
}

#[test]
fn corpus_replay_boundaries_reports_zero_rates_for_empty_failed_corpus() {
    let temp = TempDir::new("corpus-empty-rate");
    let report = run_corpus_replay(temp.path(), &rule_path(), &BTreeSet::new());
    assert!(!report.ok);
    assert_eq!(report.attacks, 0);
    assert_eq!(report.benign, 0);
    assert_eq!(report.detection_rate_basis_points, 0);
    assert_eq!(report.detection_rate, "0.00%");
    assert_eq!(report.false_positive_rate_basis_points, 0);
    assert_eq!(report.false_positive_rate, "0.00%");
}
