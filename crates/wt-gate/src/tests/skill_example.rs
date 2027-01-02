//! L'exemple du skill `cve-to-rule` reste une regle et un profil valides.

use std::path::{Path, PathBuf};

use wt_core::RulePackage;

use crate::json_strict::parse_strict_file;
use crate::profile::check_profile;
use crate::schema::load_validator;
use crate::validate::run_validate;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn example_rule_passes_the_gate() {
    let root = repo_root();
    let report = run_validate(
        &root.join("skills/cve-to-rule/example/rules/WT-R-0000"),
        None,
        None,
        &root,
    );
    assert!(report.ok, "{:#?}", report.diagnostics);
    assert!(report.full_package);
    assert!(report.fixtures_verified > 0);
}

#[test]
fn example_profile_matches_the_example_rule() {
    let root = repo_root();
    let example = root.join("skills/cve-to-rule/example");
    let rule = parse_strict_file(&example.join("rules/WT-R-0000/rule.json"), "rule.json").unwrap();
    let package: RulePackage = serde_json::from_value(rule).unwrap();
    let validator = load_validator(
        &root.join("schema/decoy/0.1/profile.schema.json"),
        "profile",
    )
    .unwrap();
    let check = check_profile(
        &root,
        &example.join("decoys/example-console/profile.json"),
        &package,
        &validator,
        None,
    );
    assert!(check.ok, "{:#?}", check.diagnostics);
}
