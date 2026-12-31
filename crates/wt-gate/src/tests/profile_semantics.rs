use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use wt_core::{FidelityTarget, RulePackage};
use wt_fingerprint::{Capability, DecoyProfile};

use crate::error::Diagnostic;
use crate::json_strict::parse_strict_file;
use crate::profile::{
    DescriptorCapability, DescriptorData, cap_name, compare_capability, validate_profile_semantics,
};

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .to_path_buf()
}

fn real_profile() -> DecoyProfile {
    let path = repo_root().join("decoys/apache-2.4.49/profile.json");
    DecoyProfile::from_json_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn real_rule() -> RulePackage {
    let path = repo_root().join("rules/WT-R-0001/rule.json");
    let value = parse_strict_file(&path, "rule.json").unwrap();
    serde_json::from_value(value).unwrap()
}

fn temp_dir(tag: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir =
        std::env::temp_dir().join(format!("wt-gate-sem-{}-{}-{}", tag, std::process::id(), id));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn cap(value: Value) -> Capability {
    serde_json::from_value(value).unwrap()
}

fn cap_json(
    capability: &str,
    mode: &str,
    required: bool,
    target: Value,
    proof: Value,
) -> Capability {
    cap(json!({
        "capability": capability,
        "mode": mode,
        "required": required,
        "target": target,
        "proof": proof
    }))
}

fn compare_with(capability: Capability, mode: &str, bounds: Value) -> Vec<Diagnostic> {
    let profile = real_profile();
    let name = cap_name(&capability.capability);
    let mut capabilities = BTreeMap::new();
    capabilities.insert(
        name,
        DescriptorCapability {
            mode: mode.to_owned(),
            bounds,
        },
    );
    let descriptor = DescriptorData {
        backend_type: "podman_container".to_owned(),
        backend_id: "backend-test".to_owned(),
        capabilities,
        raw: Value::Null,
    };
    let mut diagnostics = Vec::new();
    compare_capability(&profile, 0, &capability, &descriptor, &mut diagnostics);
    diagnostics
}

fn compare_missing(capability: Capability) -> Vec<Diagnostic> {
    let profile = real_profile();
    let descriptor = DescriptorData {
        backend_type: "podman_container".to_owned(),
        backend_id: "backend-test".to_owned(),
        capabilities: BTreeMap::new(),
        raw: Value::Null,
    };
    let mut diagnostics = Vec::new();
    compare_capability(&profile, 0, &capability, &descriptor, &mut diagnostics);
    diagnostics
}

#[test]
fn compare_capability_handles_missing_optional_and_mode_compatibility() {
    let missing_required = cap_json(
        "net.ipv4.ttl",
        "range",
        true,
        json!({"min": 1, "max": 255, "value": 64}),
        Value::Null,
    );
    let diagnostics = compare_missing(missing_required);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].code, "E_BACKEND_CAPABILITY_MISSING");
    let missing_optional = cap_json(
        "net.ipv4.ttl",
        "range",
        false,
        json!({"min": 1, "max": 255, "value": 64}),
        Value::Null,
    );
    assert!(compare_missing(missing_optional).is_empty());

    let optional_present = cap_json(
        "net.ipv4.ttl",
        "range",
        false,
        json!({"min": 1, "max": 255, "value": 64}),
        Value::Null,
    );
    assert!(compare_with(optional_present, "exact", json!({"value": 999})).is_empty());

    let exact = cap_json(
        "net.interface.mtu",
        "exact",
        true,
        json!({"value": 1500, "tolerance": 0}),
        Value::Null,
    );
    assert!(compare_with(exact.clone(), "exact", json!({"value": 1500})).is_empty());
    let wrong = compare_with(exact.clone(), "enum", json!({"allowed": [1500]}));
    assert_eq!(wrong.len(), 1);
    assert_eq!(wrong[0].code, "E_BACKEND_CAPABILITY_RANGE");
    assert!(wrong[0].message.contains("mode annonce incompatible"));
    let observed = compare_with(exact, "observed", Value::Null);
    assert_eq!(observed.len(), 1);
    assert!(
        observed[0]
            .message
            .contains("observed ne satisfait jamais exact")
    );

    let range_vs_observed = compare_with(
        cap_json(
            "net.ipv4.ttl",
            "range",
            true,
            json!({"min": 1, "max": 255, "value": 64}),
            Value::Null,
        ),
        "observed",
        Value::Null,
    );
    assert_eq!(range_vs_observed.len(), 1);
    assert!(
        !range_vs_observed[0]
            .message
            .contains("observed ne satisfait jamais exact")
    );

    let enum_cap = cap_json(
        "net.tcp.timestamps",
        "enum",
        true,
        json!({"value": 1, "allowed": [0, 1]}),
        Value::Null,
    );
    assert!(compare_with(enum_cap.clone(), "enum", json!({"allowed": [0, 1]})).is_empty());
    assert_eq!(
        compare_with(enum_cap, "range", json!({"min": 0, "max": 1})).len(),
        1
    );
    let range_cap = cap_json(
        "net.ipv4.ttl",
        "range",
        true,
        json!({"min": 1, "max": 255, "value": 64}),
        Value::Null,
    );
    assert!(compare_with(range_cap.clone(), "range", json!({"min": 1, "max": 255})).is_empty());
    assert_eq!(
        compare_with(range_cap, "enum", json!({"allowed": [1, 64, 255]})).len(),
        1
    );
    let derived_cap = cap_json(
        "net.tcp.mss",
        "derived",
        true,
        json!({"formula": "mtu_minus_40"}),
        Value::Null,
    );
    assert!(
        compare_with(
            derived_cap.clone(),
            "derived",
            json!({"formula": "mtu_minus_40"})
        )
        .is_empty()
    );
    assert_eq!(
        compare_with(derived_cap, "exact", json!({"value": 1})).len(),
        1
    );
    let calibrated_cap = cap_json(
        "net.tcp.initial_window",
        "calibrated",
        true,
        json!({"value": 50, "tolerance": 5, "calibration_digest": "c".repeat(64)}),
        Value::Null,
    );
    assert!(
        compare_with(
            calibrated_cap.clone(),
            "calibrated",
            json!({"min": 0, "max": 100})
        )
        .is_empty()
    );
    assert_eq!(
        compare_with(calibrated_cap, "range", json!({"min": 0, "max": 100})).len(),
        1
    );
    let observed_required = cap_json(
        "net.interface.mtu",
        "observed",
        true,
        Value::Null,
        Value::Null,
    );
    assert!(compare_with(observed_required.clone(), "observed", Value::Null).is_empty());
    assert!(compare_with(observed_required, "exact", json!({"value": 1})).is_empty());
    let unsupported_required = cap_json(
        "net.interface.mtu",
        "unsupported",
        true,
        Value::Null,
        Value::Null,
    );
    assert!(compare_with(unsupported_required.clone(), "unsupported", Value::Null).is_empty());
    assert!(compare_with(unsupported_required, "exact", json!({"value": 1})).is_empty());
}

#[test]
fn compare_capability_checks_exact_enum_range_derived_calibrated_bounds() {
    let exact_tol = cap_json(
        "net.interface.mtu",
        "exact",
        true,
        json!({"value": 1500, "tolerance": 2}),
        Value::Null,
    );
    assert!(compare_with(exact_tol.clone(), "exact", json!({"value": 1502})).is_empty());
    assert_eq!(
        compare_with(exact_tol.clone(), "exact", json!({"value": 1503})).len(),
        1
    );
    assert_eq!(compare_with(exact_tol, "exact", Value::Null).len(), 1);
    let exact_bool = cap_json(
        "net.tcp.sack",
        "exact",
        true,
        json!({"value": true}),
        Value::Null,
    );
    assert!(compare_with(exact_bool.clone(), "exact", json!({"value": true})).is_empty());
    assert_eq!(
        compare_with(exact_bool.clone(), "exact", json!({"value": false})).len(),
        1
    );
    assert_eq!(
        compare_with(exact_bool, "exact", json!({"value": "true"})).len(),
        1
    );
    let exact_non_integer_target = cap_json(
        "net.tcp.sack",
        "exact",
        true,
        json!({"value": true, "tolerance": 1}),
        Value::Null,
    );
    assert!(compare_with(exact_non_integer_target, "exact", json!({"value": true})).is_empty());

    let enum_cap = cap_json(
        "net.tcp.timestamps",
        "enum",
        true,
        json!({"value": 1, "allowed": [0, 1, 2]}),
        Value::Null,
    );
    assert!(compare_with(enum_cap.clone(), "enum", json!({"allowed": [0, 1, 2]})).is_empty());
    assert_eq!(
        compare_with(enum_cap.clone(), "enum", json!({"allowed": [1]})).len(),
        1
    );
    assert_eq!(
        compare_with(enum_cap, "enum", json!({"allowed": [0, 2]})).len(),
        1
    );
    let enum_absent_but_covers = cap_json(
        "net.tcp.timestamps",
        "enum",
        true,
        json!({"value": 9, "allowed": [0, 1]}),
        Value::Null,
    );
    assert_eq!(
        compare_with(enum_absent_but_covers, "enum", json!({"allowed": [0, 1]})).len(),
        1
    );
    let enum_no_bounds = cap_json(
        "net.tcp.timestamps",
        "enum",
        true,
        json!({"value": 1, "allowed": [0, 1]}),
        Value::Null,
    );
    assert_eq!(compare_with(enum_no_bounds, "enum", json!({})).len(), 1);

    let range_cap = cap_json(
        "net.ipv4.ttl",
        "range",
        true,
        json!({"min": 1, "max": 255, "value": 64}),
        Value::Null,
    );
    assert!(compare_with(range_cap.clone(), "range", json!({"min": 1, "max": 255})).is_empty());
    assert_eq!(
        compare_with(range_cap.clone(), "range", json!({"min": 1, "max": 100})).len(),
        1
    );
    assert_eq!(
        compare_with(range_cap.clone(), "range", json!({"min": 10, "max": 255})).len(),
        1
    );
    assert_eq!(compare_with(range_cap.clone(), "range", json!({})).len(), 1);
    assert_eq!(
        compare_with(range_cap.clone(), "range", json!({"min": "x", "max": 255})).len(),
        1
    );
    let range_reversed = compare_with(range_cap.clone(), "range", json!({"min": 300, "max": 100}));
    assert_eq!(
        range_reversed.first().map(|d| d.code.as_str()),
        Some("E_BACKEND_CAPABILITY_RANGE")
    );
    let range_outside = cap_json(
        "net.ipv4.ttl",
        "range",
        true,
        json!({"min": 1, "max": 10, "value": 20}),
        Value::Null,
    );
    assert_eq!(
        compare_with(range_outside, "range", json!({"min": 1, "max": 10})).len(),
        1
    );
    let range_boundary = cap_json(
        "net.ipv4.ttl",
        "range",
        true,
        json!({"min": 5, "max": 5, "value": 5}),
        Value::Null,
    );
    assert!(compare_with(range_boundary, "range", json!({"min": 5, "max": 5})).is_empty());

    let derived = cap_json(
        "net.tcp.mss",
        "derived",
        true,
        json!({"formula": "mtu_minus_40"}),
        Value::Null,
    );
    assert!(
        compare_with(
            derived.clone(),
            "derived",
            json!({"formula": "mtu_minus_40"})
        )
        .is_empty()
    );
    assert_eq!(
        compare_with(derived.clone(), "derived", json!({"formula": "other"})).len(),
        1
    );
    assert_eq!(compare_with(derived, "derived", json!({})).len(), 1);

    let calibrated = cap_json(
        "net.tcp.initial_window",
        "calibrated",
        true,
        json!({"value": 29200, "tolerance": 512, "calibration_digest": "c".repeat(64)}),
        Value::Null,
    );
    assert!(
        compare_with(
            calibrated.clone(),
            "calibrated",
            json!({"min": 28688, "max": 29712})
        )
        .is_empty()
    );
    assert_eq!(
        compare_with(
            calibrated.clone(),
            "calibrated",
            json!({"min": 28689, "max": 29712})
        )
        .len(),
        1
    );
    assert_eq!(
        compare_with(
            calibrated.clone(),
            "calibrated",
            json!({"min": 28688, "max": 29711})
        )
        .len(),
        1
    );
    assert_eq!(
        compare_with(calibrated.clone(), "calibrated", json!({})).len(),
        1
    );
    assert_eq!(
        compare_with(calibrated, "calibrated", json!({"min": 10, "max": 20})).len(),
        1
    );
    let calibrated_non_integer = cap_json(
        "net.tcp.initial_window",
        "calibrated",
        true,
        json!({"value": true, "tolerance": 5, "calibration_digest": "c".repeat(64)}),
        Value::Null,
    );
    assert!(
        compare_with(
            calibrated_non_integer.clone(),
            "calibrated",
            json!({"min": 0, "max": 10})
        )
        .is_empty()
    );
    assert_eq!(
        compare_with(calibrated_non_integer.clone(), "calibrated", json!({})).len(),
        1
    );
    assert_eq!(
        compare_with(calibrated_non_integer, "calibrated", json!({"min": 0})).len(),
        1
    );
    let calibrated_zero = cap_json(
        "net.tcp.initial_window",
        "calibrated",
        true,
        json!({"value": 0, "tolerance": 5, "calibration_digest": "c".repeat(64)}),
        Value::Null,
    );
    assert!(
        compare_with(
            calibrated_zero.clone(),
            "calibrated",
            json!({"min": 0, "max": 5})
        )
        .is_empty()
    );
    assert_eq!(
        compare_with(calibrated_zero, "calibrated", json!({"min": 0, "max": 4})).len(),
        1
    );
    let calibrated_max = cap_json(
        "net.tcp.initial_window",
        "calibrated",
        true,
        json!({"value": 4294967295u64, "tolerance": 1, "calibration_digest": "c".repeat(64)}),
        Value::Null,
    );
    assert!(
        compare_with(
            calibrated_max.clone(),
            "calibrated",
            json!({"min": 4294967294u64, "max": 4294967295u64})
        )
        .is_empty()
    );
    assert_eq!(
        compare_with(
            calibrated_max,
            "calibrated",
            json!({"min": 4294967294u64, "max": 4294967294u64})
        )
        .len(),
        1
    );

    let fallback = cap_json("net.interface.mtu", "exact", true, Value::Null, Value::Null);
    assert!(compare_with(fallback, "exact", json!({"value": 1500})).is_empty());
    let fallback_calibrated = cap_json(
        "net.tcp.initial_window",
        "calibrated",
        true,
        Value::Null,
        Value::Null,
    );
    assert!(
        compare_with(
            fallback_calibrated,
            "calibrated",
            json!({"min": 0, "max": 1})
        )
        .is_empty()
    );
}

#[test]
fn profile_semantics_detect_all_incoherences_and_accept_real_profile() {
    let root = repo_root();
    let rule = real_rule();
    let profile = real_profile();
    let profile_path = root.join("decoys/apache-2.4.49/profile.json");
    let mut diagnostics = Vec::new();
    validate_profile_semantics(&root, &profile_path, &profile, &rule, &mut diagnostics);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");

    let mut mismatch = profile.clone();
    mismatch.decoy_id = "other".to_owned();
    let mut diagnostics = Vec::new();
    validate_profile_semantics(&root, &profile_path, &mismatch, &rule, &mut diagnostics);
    assert!(diagnostics.iter().any(|d| d.path == "decoy_id"));

    let mut empty_rules = profile.clone();
    empty_rules.rules.clear();
    let mut diagnostics = Vec::new();
    validate_profile_semantics(&root, &profile_path, &empty_rules, &rule, &mut diagnostics);
    assert!(diagnostics.iter().any(|d| d.path == "rules"));

    let mut duplicated = profile.clone();
    duplicated.rules.push(profile.rules[0].clone());
    let mut diagnostics = Vec::new();
    validate_profile_semantics(&root, &profile_path, &duplicated, &rule, &mut diagnostics);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.message.contains("reference de regle dupliquee"))
    );

    let mut wrong_rule = profile.clone();
    wrong_rule.rules[0].id = "WT-R-9999".to_owned();
    wrong_rule.rules[0].version = "9.9.9".to_owned();
    wrong_rule.rules[0].artifact = "rules/other/rule.json".to_owned();
    let mut diagnostics = Vec::new();
    validate_profile_semantics(&root, &profile_path, &wrong_rule, &rule, &mut diagnostics);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.message.contains("autre regle"))
    );
    assert!(
        diagnostics
            .iter()
            .any(|d| d.message.contains("version de regle"))
    );
    assert!(
        diagnostics
            .iter()
            .any(|d| d.message.contains("chemin d'artefact"))
    );

    let mut backslash_rule = profile.clone();
    backslash_rule.rules[0].artifact = "rules\\WT-R-0001\\rule.json".to_owned();
    let mut diagnostics = Vec::new();
    validate_profile_semantics(
        &root,
        &profile_path,
        &backslash_rule,
        &rule,
        &mut diagnostics,
    );
    assert!(!diagnostics.iter().any(|d| d.path.ends_with(".artifact")));

    let mut wrong_rule_schema = rule.clone();
    wrong_rule_schema.rule_schema = "wt.rule/9.9".to_owned();
    let mut diagnostics = Vec::new();
    validate_profile_semantics(
        &root,
        &profile_path,
        &profile,
        &wrong_rule_schema,
        &mut diagnostics,
    );
    assert!(diagnostics.iter().any(|d| d.path.ends_with(".rule_schema")));

    let mut profile_fidelity = profile.clone();
    profile_fidelity.fidelity.target = FidelityTarget::AutomatedSurface;
    let mut diagnostics = Vec::new();
    validate_profile_semantics(
        &root,
        &profile_path,
        &profile_fidelity,
        &rule,
        &mut diagnostics,
    );
    assert!(diagnostics.iter().any(|d| d.path == "fidelity.target"));
    assert!(diagnostics.iter().any(|d| d.code == "E_CALIBRATION_STALE"));

    let mut rule_fidelity = rule.clone();
    rule_fidelity.manifest.fidelity.target = FidelityTarget::AutomatedSurface;
    let mut diagnostics = Vec::new();
    validate_profile_semantics(
        &root,
        &profile_path,
        &profile,
        &rule_fidelity,
        &mut diagnostics,
    );
    assert!(diagnostics.iter().any(|d| d.path == "fidelity.target"));
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "manifest.fidelity.target")
    );

    let mut both_high = rule.clone();
    both_high.manifest.fidelity.target = FidelityTarget::AutomatedSurface;
    let mut high_profile = profile.clone();
    high_profile.fidelity.target = FidelityTarget::AutomatedSurface;
    let mut diagnostics = Vec::new();
    validate_profile_semantics(
        &root,
        &profile_path,
        &high_profile,
        &both_high,
        &mut diagnostics,
    );
    assert_eq!(
        diagnostics
            .iter()
            .filter(|d| d.code == "E_CALIBRATION_STALE")
            .count(),
        2
    );

    let mut empty_host = profile.clone();
    empty_host.environment_markers.hostname.clear();
    let mut diagnostics = Vec::new();
    validate_profile_semantics(&root, &profile_path, &empty_host, &rule, &mut diagnostics);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "environment_markers.hostname")
    );
    let mut spaces_host = profile.clone();
    spaces_host.environment_markers.hostname = "   ".to_owned();
    let mut diagnostics = Vec::new();
    validate_profile_semantics(&root, &profile_path, &spaces_host, &rule, &mut diagnostics);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "environment_markers.hostname")
    );

    let mut bad_address = profile.clone();
    bad_address.environment_markers.address = "8.8.8.8".to_owned();
    let mut diagnostics = Vec::new();
    validate_profile_semantics(&root, &profile_path, &bad_address, &rule, &mut diagnostics);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path == "environment_markers.address")
    );
    let mut neighbour = profile.clone();
    neighbour.environment_markers.neighbours = vec![wt_fingerprint::Neighbour {
        hostname: "n.intranet.invalid".to_owned(),
        address: "8.8.4.4".to_owned(),
    }];
    let mut diagnostics = Vec::new();
    validate_profile_semantics(&root, &profile_path, &neighbour, &rule, &mut diagnostics);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.path.contains("neighbours[0].address"))
    );

    let mut duplicate_cap = profile.clone();
    let first = duplicate_cap.capabilities[0].clone();
    duplicate_cap.capabilities.push(first);
    let mut diagnostics = Vec::new();
    validate_profile_semantics(
        &root,
        &profile_path,
        &duplicate_cap,
        &rule,
        &mut diagnostics,
    );
    assert!(
        diagnostics
            .iter()
            .any(|d| d.message.contains("capacite dupliquee"))
    );
    let _ = temp_dir;
}
