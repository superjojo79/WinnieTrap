use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use wt_core::RulePackage;
use wt_fingerprint::{Capability, CapabilityValue};

use crate::json_strict::parse_strict_file;
use crate::profile::{
    DescriptorData, backend_name, bounds_allowed_contains, bounds_allowed_covers, bounds_range,
    cap_name, cap_value_json, check_descriptor_semantics, check_profile, discover_profiles,
    fidelity_name, is_documentation_address, load_descriptor, parse_descriptor_data,
    relative_label, validate_capability_semantics, value_equals,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .to_path_buf()
}

fn real_rule() -> RulePackage {
    let path = repo_root().join("rules/WT-R-0001/rule.json");
    let value = parse_strict_file(&path, "rule.json").unwrap();
    serde_json::from_value(value).unwrap()
}

fn temp_dir(tag: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "wt-gate-profile-{}-{}-{}",
        tag,
        std::process::id(),
        id
    ));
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

#[test]
fn name_helpers_and_fidelity_helpers_cover_all_variants() {
    assert_eq!(
        fidelity_name(wt_core::FidelityTarget::NotClaimed),
        "not_claimed"
    );
    assert_eq!(
        fidelity_name(wt_core::FidelityTarget::AutomatedSurface),
        "automated_surface"
    );
    assert_eq!(
        fidelity_name(wt_core::FidelityTarget::ManualInteraction),
        "manual_interaction"
    );
    assert_eq!(
        fidelity_name(wt_core::FidelityTarget::CompleteExploit),
        "complete_exploit"
    );
    assert_eq!(
        backend_name(wt_fingerprint::BackendType::PodmanContainer),
        "podman_container"
    );
    assert_eq!(
        backend_name(wt_fingerprint::BackendType::NativeProcess),
        "native_process"
    );
    assert_eq!(backend_name(wt_fingerprint::BackendType::Vm), "vm");
    let capability = cap_json(
        "net.ipv4.ttl",
        "range",
        true,
        json!({"min": 1, "max": 255, "value": 64}),
        Value::Null,
    );
    assert_eq!(cap_name(&capability.capability), "net.ipv4.ttl");
    assert_eq!(cap_value_json(&CapabilityValue::Integer(7)), json!(7));
    assert_eq!(cap_value_json(&CapabilityValue::Bool(true)), json!(true));
    assert_eq!(
        cap_value_json(&CapabilityValue::Text("x".to_owned())),
        json!("x")
    );
    assert!(!crate::semantic::fidelity_above_not_claimed(
        wt_core::FidelityTarget::NotClaimed
    ));
    assert!(crate::semantic::fidelity_above_not_claimed(
        wt_core::FidelityTarget::AutomatedSurface
    ));
    assert!(crate::semantic::fidelity_above_not_claimed(
        wt_core::FidelityTarget::ManualInteraction
    ));
    assert!(crate::semantic::fidelity_above_not_claimed(
        wt_core::FidelityTarget::CompleteExploit
    ));
}

#[test]
fn documentation_addresses_accept_exact_ranges_and_reject_near_misses() {
    for good in [
        "192.0.2.80",
        "192.0.2.1",
        "198.51.100.7",
        "203.0.113.9",
        "2001:db8::1",
        "2001:db8:ffff:1::2",
    ] {
        assert!(is_documentation_address(good), "{good}");
    }
    for bad in [
        "8.8.8.8",
        "192.0.1.1",
        "192.0.3.1",
        "192.1.2.1",
        "193.0.2.1",
        "198.51.101.1",
        "198.52.100.1",
        "199.51.100.1",
        "203.0.114.1",
        "203.1.113.1",
        "204.0.113.1",
        "2001:db7::1",
        "2001:db9::1",
        "2000:db8::1",
        "2001::1",
        "::ffff:192.0.2.1",
        "not-an-address",
        "",
    ] {
        assert!(!is_documentation_address(bad), "{bad}");
    }
}

#[test]
fn capability_semantics_cover_range_enum_calibration_and_fallback() {
    let mut diags = Vec::new();
    validate_capability_semantics(
        0,
        &cap_json(
            "net.ipv4.ttl",
            "range",
            true,
            json!({"min": 1, "max": 255, "value": 1}),
            Value::Null,
        ),
        &mut diags,
    );
    validate_capability_semantics(
        1,
        &cap_json(
            "net.ipv4.ttl",
            "range",
            true,
            json!({"min": 1, "max": 255, "value": 255}),
            Value::Null,
        ),
        &mut diags,
    );
    assert!(diags.is_empty());
    validate_capability_semantics(
        2,
        &cap_json(
            "net.ipv4.ttl",
            "range",
            true,
            json!({"min": 255, "max": 1, "value": 64}),
            Value::Null,
        ),
        &mut diags,
    );
    validate_capability_semantics(
        3,
        &cap_json(
            "net.ipv4.ttl",
            "range",
            true,
            json!({"min": 10, "max": 20, "value": 9}),
            Value::Null,
        ),
        &mut diags,
    );
    validate_capability_semantics(
        4,
        &cap_json(
            "net.ipv4.ttl",
            "range",
            true,
            json!({"min": 10, "max": 20, "value": 21}),
            Value::Null,
        ),
        &mut diags,
    );
    assert_eq!(diags.len(), 4);
    assert!(diags.iter().all(|d| d.code == "E_PROFILE_INCOHERENT"));

    diags.clear();
    validate_capability_semantics(
        0,
        &cap_json(
            "net.tcp.timestamps",
            "enum",
            true,
            json!({"value": 1, "allowed": [0, 1, 2]}),
            Value::Null,
        ),
        &mut diags,
    );
    assert!(diags.is_empty());
    validate_capability_semantics(
        1,
        &cap_json(
            "net.tcp.timestamps",
            "enum",
            true,
            json!({"value": 3, "allowed": [0, 1, 2]}),
            Value::Null,
        ),
        &mut diags,
    );
    validate_capability_semantics(
        2,
        &cap_json(
            "net.tcp.timestamps",
            "enum",
            true,
            json!({"value": 3, "allowed": []}),
            Value::Null,
        ),
        &mut diags,
    );
    assert_eq!(diags.len(), 1);

    diags.clear();
    let digest = "c".repeat(64);
    validate_capability_semantics(
        0,
        &cap_json(
            "net.tcp.initial_window",
            "calibrated",
            true,
            json!({"value": 10, "tolerance": 1, "calibration_digest": digest}),
            json!("proof"),
        ),
        &mut diags,
    );
    validate_capability_semantics(
        1,
        &cap_json(
            "net.tcp.initial_window",
            "calibrated",
            true,
            json!({"value": 10, "tolerance": 1, "calibration_digest": digest}),
            Value::Null,
        ),
        &mut diags,
    );
    validate_capability_semantics(
        2,
        &cap_json(
            "net.tcp.initial_window",
            "calibrated",
            true,
            Value::Null,
            Value::Null,
        ),
        &mut diags,
    );
    validate_capability_semantics(
        3,
        &cap_json(
            "net.tcp.initial_window",
            "calibrated",
            true,
            Value::Null,
            json!("proof"),
        ),
        &mut diags,
    );
    assert_eq!(diags.len(), 3);
    assert!(diags.iter().all(|d| d.code == "E_CALIBRATION_STALE"));

    diags.clear();
    validate_capability_semantics(
        0,
        &cap_json(
            "net.interface.mtu",
            "observed",
            true,
            Value::Null,
            Value::Null,
        ),
        &mut diags,
    );
    validate_capability_semantics(
        1,
        &cap_json(
            "net.interface.mtu",
            "unsupported",
            true,
            Value::Null,
            Value::Null,
        ),
        &mut diags,
    );
    validate_capability_semantics(
        2,
        &cap_json(
            "net.interface.mtu",
            "observed",
            false,
            Value::Null,
            Value::Null,
        ),
        &mut diags,
    );
    assert_eq!(diags.len(), 2);
    diags.clear();
    validate_capability_semantics(
        0,
        &cap_json(
            "net.interface.mtu",
            "observed",
            true,
            json!({"min": 1, "max": 2, "value": 1}),
            Value::Null,
        ),
        &mut diags,
    );
    assert!(diags.is_empty());
}

#[test]
fn bounds_helpers_cover_all_shapes_and_types() {
    assert!(value_equals(&json!(1), &json!(1)));
    assert!(!value_equals(&json!(1), &json!(2)));
    let bounds = json!({"allowed": [1, "x", true]});
    assert!(bounds_allowed_contains(&bounds, &json!(1)));
    assert!(bounds_allowed_contains(&bounds, &json!("x")));
    assert!(bounds_allowed_contains(&bounds, &json!(true)));
    assert!(!bounds_allowed_contains(&bounds, &json!(2)));
    assert!(!bounds_allowed_contains(&json!({}), &json!(1)));
    assert!(!bounds_allowed_contains(&json!({"allowed": 1}), &json!(1)));

    assert!(!bounds_allowed_covers(
        &json!({}),
        &[CapabilityValue::Integer(1)]
    ));
    assert!(bounds_allowed_covers(&json!({"allowed": [1]}), &[]));
    assert!(bounds_allowed_covers(
        &bounds,
        &[
            CapabilityValue::Integer(1),
            CapabilityValue::Text("x".to_owned()),
            CapabilityValue::Bool(true),
        ]
    ));
    assert!(!bounds_allowed_covers(
        &json!({"allowed": [1, "y"]}),
        &[
            CapabilityValue::Integer(1),
            CapabilityValue::Text("x".to_owned()),
        ]
    ));

    assert_eq!(bounds_range(&json!({"min": 0, "max": 5})), Some((0, 5)));
    assert_eq!(bounds_range(&json!({"min": 5})), None);
    assert_eq!(bounds_range(&json!({"max": 5})), None);
    assert_eq!(bounds_range(&json!({"min": -1, "max": 5})), None);
    assert_eq!(bounds_range(&json!({"min": 1, "max": "5"})), None);
    assert_eq!(
        bounds_range(&json!({"min": 4_294_967_296u64, "max": 5})),
        None
    );
    assert_eq!(
        bounds_range(&json!({"min": 1, "max": 4_294_967_296u64})),
        None
    );
}

#[test]
fn descriptor_parsing_and_semantics_cover_shapes_and_duplicates() {
    assert!(parse_descriptor_data(&json!([])).is_none());
    assert!(parse_descriptor_data(&json!({})).is_none());
    assert!(parse_descriptor_data(&json!({"backend_type": "vm"})).is_none());
    assert!(parse_descriptor_data(&json!({"backend_type": "vm", "backend_id": "x"})).is_none());
    assert!(
        parse_descriptor_data(&json!({
            "backend_type": "vm", "backend_id": "x", "capabilities": {}
        }))
        .is_none()
    );
    assert!(
        parse_descriptor_data(&json!({
            "backend_type": "vm", "backend_id": "x", "capabilities": [1]
        }))
        .is_none()
    );
    assert!(
        parse_descriptor_data(&json!({
            "backend_type": "vm", "backend_id": "x", "capabilities": [{}]
        }))
        .is_none()
    );
    assert!(
        parse_descriptor_data(&json!({
            "backend_type": "vm",
            "backend_id": "x",
            "capabilities": [{"capability": "net.ipv4.ttl"}]
        }))
        .is_none()
    );
    let parsed = parse_descriptor_data(&json!({
        "backend_type": "vm",
        "backend_id": "x",
        "capabilities": [
            {"capability": "net.ipv4.ttl", "mode": "range", "bounds": {"min": 1, "max": 2}},
            {"capability": "net.interface.mtu", "mode": "observed"}
        ]
    }))
    .unwrap();
    assert_eq!(parsed.backend_type, "vm");
    assert_eq!(parsed.backend_id, "x");
    assert_eq!(parsed.capabilities.len(), 2);
    assert_eq!(parsed.capabilities["net.ipv4.ttl"].mode, "range");
    assert_eq!(parsed.capabilities["net.interface.mtu"].bounds, Value::Null);

    let diagnostics = check_descriptor_semantics(&DescriptorData {
        backend_type: "vm".to_owned(),
        backend_id: "x".to_owned(),
        capabilities: BTreeMap::new(),
        raw: json!({"capabilities": [
            1,
            {"capability": "net.ipv4.ttl", "mode": "range", "bounds": {"min": 5, "max": 1}},
            {"capability": "net.ipv4.ttl", "mode": "calibrated", "bounds": {"min": 9, "max": 2}},
            {"capability": "net.tcp.sack", "mode": "range", "bounds": {"min": 2, "max": 2}},
            {"capability": "net.tcp.mss", "mode": "range"}
        ]}),
    });
    assert_eq!(diagnostics.len(), 3);
    assert!(diagnostics.iter().any(|d| d.code == "E_PROFILE_INCOHERENT"));
    assert_eq!(
        diagnostics
            .iter()
            .filter(|d| d.code == "E_BACKEND_CAPABILITY_RANGE")
            .count(),
        2
    );
    let clean = check_descriptor_semantics(&DescriptorData {
        backend_type: "vm".to_owned(),
        backend_id: "x".to_owned(),
        capabilities: BTreeMap::new(),
        raw: json!({"capabilities": [
            {"capability": "net.ipv4.ttl", "mode": "range", "bounds": {"min": 2, "max": 2}},
            {"capability": "net.tcp.timestamps", "mode": "enum", "bounds": {"allowed": [1]}}
        ]}),
    });
    assert!(clean.is_empty());
}

#[test]
fn load_descriptor_covers_real_fixtures_and_schema_valid_malformed_data() {
    let root = repo_root();
    let validator = crate::schema::load_validator(
        &root.join("schema/backend/0.1/descriptor.schema.json"),
        "descriptor",
    )
    .unwrap();
    let features =
        root.join("schema/backend/0.1/fixtures/valid/backend_podman-container-features.json");
    let check = load_descriptor(&features, "features", &validator);
    assert!(check.ok && check.schema_valid);
    assert_eq!(check.backend_id.as_deref(), Some("podman-wsl2-lab-01"));
    assert_eq!(check.backend_type.as_deref(), Some("podman_container"));
    assert!(check.data.is_some());
    assert!(check.diagnostics.is_empty());

    let invalid = root.join("schema/backend/0.1/fixtures/invalid/invalid_mode_unknown.json");
    let check = load_descriptor(&invalid, "invalid", &validator);
    assert!(!check.ok && !check.schema_valid);
    assert!(check.data.is_none());
    assert!(check.diagnostics.iter().any(|d| d.code == "E_SCHEMA"));

    let missing = root.join("schema/backend/0.1/fixtures/valid/absent.json");
    let check = load_descriptor(&missing, "missing", &validator);
    assert!(!check.ok && !check.schema_valid);
    assert_eq!(check.diagnostics[0].code, "E_IO");

    let open = crate::schema::build_validator(&json!({}), "open").unwrap();
    let dir = temp_dir("descriptor");
    let malformed = dir.join("malformed.json");
    fs::write(&malformed, b"{}").unwrap();
    let check = load_descriptor(&malformed, "malformed", &open);
    assert!(check.schema_valid && !check.ok);
    assert_eq!(check.diagnostics[0].code, "E_PROFILE_INCOHERENT");
    assert!(check.data.is_none());

    let duplicate = dir.join("duplicate.json");
    fs::write(
        &duplicate,
        serde_json::to_vec(&json!({
            "backend_type": "vm",
            "backend_id": "x",
            "capabilities": [
                {"capability": "net.ipv4.ttl", "mode": "range", "bounds": {"min": 1, "max": 2}},
                {"capability": "net.ipv4.ttl", "mode": "range", "bounds": {"min": 1, "max": 2}},
                {"capability": "net.tcp.initial_window", "mode": "calibrated", "bounds": {"min": 5, "max": 1}}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let check = load_descriptor(&duplicate, "duplicate", &open);
    assert!(check.schema_valid && !check.ok);
    assert!(
        check
            .diagnostics
            .iter()
            .any(|d| d.code == "E_PROFILE_INCOHERENT")
    );
    assert!(
        check
            .diagnostics
            .iter()
            .any(|d| d.code == "E_BACKEND_CAPABILITY_RANGE")
    );
    assert_eq!(check.backend_id.as_deref(), Some("x"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn discover_and_label_helpers_cover_valid_invalid_and_sorted_entries() {
    let dir = temp_dir("discover");
    assert!(discover_profiles(&dir, "WT-R-1").is_empty());
    let decoys = dir.join("decoys");
    fs::create_dir_all(decoys.join("empty")).unwrap();
    fs::create_dir_all(decoys.join("valid")).unwrap();
    fs::write(
        decoys.join("valid/profile.json"),
        br#"{"rules":[{"id":"WT-R-1"}]}"#,
    )
    .unwrap();
    fs::create_dir_all(decoys.join("other")).unwrap();
    fs::write(
        decoys.join("other/profile.json"),
        br#"{"rules":[{"id":"WT-R-2"}]}"#,
    )
    .unwrap();
    fs::create_dir_all(decoys.join("broken")).unwrap();
    fs::write(decoys.join("broken/profile.json"), b"{ not json WT-R-1").unwrap();
    fs::create_dir_all(decoys.join("broken-other")).unwrap();
    fs::write(decoys.join("broken-other/profile.json"), b"{ not json").unwrap();
    fs::create_dir_all(decoys.join("rules-not-array")).unwrap();
    fs::write(
        decoys.join("rules-not-array/profile.json"),
        br#"{"rules":{}}"#,
    )
    .unwrap();
    let found = discover_profiles(&dir, "WT-R-1");
    assert_eq!(
        found,
        vec![
            decoys.join("broken/profile.json"),
            decoys.join("valid/profile.json")
        ]
    );
    assert_eq!(relative_label(&dir, &found[1]), "decoys/valid/profile.json");
    let outside = relative_label(&dir.join("sub"), &found[1]);
    assert!(!outside.contains('\\'));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn check_profile_covers_schema_parse_resolution_and_descriptor_branches() {
    let root = repo_root();
    let rule = real_rule();
    let profile_validator = crate::schema::load_validator(
        &root.join("schema/decoy/0.1/profile.schema.json"),
        "profile",
    )
    .unwrap();
    let descriptor_validator = crate::schema::load_validator(
        &root.join("schema/backend/0.1/descriptor.schema.json"),
        "descriptor",
    )
    .unwrap();
    let features_path =
        root.join("schema/backend/0.1/fixtures/valid/backend_podman-container-features.json");
    let descriptor = load_descriptor(&features_path, "features", &descriptor_validator);
    let descriptor_data = descriptor.data.unwrap();
    let profile_path = root.join("decoys/apache-2.4.49/profile.json");
    let check = check_profile(&root, &profile_path, &rule, &profile_validator, None);
    assert!(check.ok, "{:?}", check.diagnostics);
    assert!(check.schema_valid);
    assert_eq!(check.profile_id, "http-cleartext-apache-2-4-49-lab");
    assert_eq!(check.decoy_id, "apache-2.4.49");
    assert_eq!(check.port, Some(80));
    assert_eq!(check.fidelity_target.as_deref(), Some("not_claimed"));
    assert_eq!(check.backend_type.as_deref(), Some("podman_container"));
    assert_eq!(check.resolved_digest.as_ref().map(String::len), Some(64));
    let indexed = check_profile(
        &root,
        &profile_path,
        &rule,
        &profile_validator,
        Some(&descriptor_data),
    );
    assert!(indexed.ok, "{:?}", indexed.diagnostics);
    let mut missing_capability = descriptor_data.clone();
    missing_capability.capabilities.remove("net.ipv4.ttl");
    let indexed = check_profile(
        &root,
        &profile_path,
        &rule,
        &profile_validator,
        Some(&missing_capability),
    );
    assert!(!indexed.ok);
    assert!(
        indexed
            .diagnostics
            .iter()
            .any(|d| d.code == "E_BACKEND_CAPABILITY_MISSING")
    );

    let missing = root.join("decoys/absent/profile.json");
    let check = check_profile(&root, &missing, &rule, &profile_validator, None);
    assert!(!check.ok && !check.schema_valid);
    assert_eq!(check.diagnostics[0].code, "E_IO");

    let mut wrong_backend = descriptor_data.clone();
    wrong_backend.backend_type = "vm".to_owned();
    let check = check_profile(
        &root,
        &profile_path,
        &rule,
        &profile_validator,
        Some(&wrong_backend),
    );
    assert!(!check.ok);
    assert!(check.diagnostics.iter().any(|d| d.path == "backend.type"));

    let open = crate::schema::build_validator(&json!({}), "open").unwrap();
    let dir = temp_dir("check-profile");
    let malformed = dir.join("profile.json");
    fs::write(&malformed, b"{}").unwrap();
    let check = check_profile(&dir, &malformed, &rule, &open, None);
    assert!(check.schema_valid && !check.ok);
    assert!(
        check
            .diagnostics
            .iter()
            .any(|d| d.message.contains("illisible par wt-fingerprint"))
    );

    let invalid = dir.join("invalid.json");
    fs::write(&invalid, b"{}").unwrap();
    let check = check_profile(&dir, &invalid, &rule, &profile_validator, None);
    assert!(!check.schema_valid && !check.ok);
    assert!(check.diagnostics.iter().any(|d| d.code == "E_SCHEMA"));

    let decoy_dir = dir.join("apache-2.4.49");
    fs::create_dir_all(&decoy_dir).unwrap();
    let mut value: Value =
        serde_json::from_str(&fs::read_to_string(&profile_path).unwrap()).unwrap();
    value["rules"][0]["version"] = json!("9.9.9");
    let mismatch_path = decoy_dir.join("profile.json");
    fs::write(&mismatch_path, serde_json::to_vec(&value).unwrap()).unwrap();
    let check = check_profile(&dir, &mismatch_path, &rule, &profile_validator, None);
    assert!(!check.ok);
    assert!(check.resolved_digest.is_none());
    assert!(check.hostname.is_none());
    assert!(check.port.is_none());
    assert_eq!(check.fidelity_target.as_deref(), Some("not_claimed"));
    assert_eq!(check.backend_type.as_deref(), Some("podman_container"));
    assert!(
        check
            .diagnostics
            .iter()
            .any(|d| d.message.contains("resolution wt-fingerprint refusee"))
    );

    let folder_mismatch = dir.join("wrong-folder");
    fs::create_dir_all(&folder_mismatch).unwrap();
    let wrong_folder_path = folder_mismatch.join("profile.json");
    fs::copy(&profile_path, &wrong_folder_path).unwrap();
    let check = check_profile(&dir, &wrong_folder_path, &rule, &profile_validator, None);
    assert!(check.diagnostics.iter().any(|d| d.path == "decoy_id"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn environment_selection_uses_first_complete_check_or_defaults() {
    fn check(hostname: Option<&str>, port: Option<u16>) -> crate::profile::ProfileCheck {
        crate::profile::ProfileCheck {
            path: "p".to_owned(),
            profile_id: "id".to_owned(),
            decoy_id: "d".to_owned(),
            schema_valid: true,
            resolved_digest: None,
            hostname: hostname.map(str::to_owned),
            port,
            fidelity_target: None,
            backend_type: None,
            ok: true,
            diagnostics: Vec::new(),
        }
    }
    assert_eq!(
        crate::profile::environment_from_profiles(&[]),
        ("localhost".to_owned(), 80)
    );
    assert_eq!(
        crate::profile::environment_from_profiles(&[check(Some("h"), None), check(None, Some(81))]),
        ("localhost".to_owned(), 80)
    );
    assert_eq!(
        crate::profile::environment_from_profiles(&[
            check(Some("h1"), None),
            check(None, Some(82)),
            check(Some("h2"), Some(83)),
            check(Some("h3"), Some(84)),
        ]),
        ("h2".to_owned(), 83)
    );
}

#[test]
fn capability_range_and_enum_boundaries_are_inclusive() {
    let mut diags = Vec::new();
    validate_capability_semantics(
        0,
        &cap_json(
            "net.ipv4.ttl",
            "range",
            true,
            json!({"min": 5, "max": 5, "value": 5}),
            Value::Null,
        ),
        &mut diags,
    );
    assert!(diags.is_empty(), "{diags:?}");

    validate_capability_semantics(
        1,
        &cap_json(
            "net.tcp.timestamps",
            "enum",
            true,
            json!({"value": 3, "allowed": []}),
            Value::Null,
        ),
        &mut diags,
    );
    assert!(diags.is_empty(), "enum vide accepte: {diags:?}");

    validate_capability_semantics(
        2,
        &cap_json(
            "net.tcp.timestamps",
            "enum",
            true,
            json!({"value": 3, "allowed": [1, 2]}),
            Value::Null,
        ),
        &mut diags,
    );
    assert_eq!(diags.len(), 1, "{diags:?}");
    assert_eq!(diags[0].code, "E_PROFILE_INCOHERENT");
    assert_eq!(diags[0].path, "capabilities[2].target.value");
}
