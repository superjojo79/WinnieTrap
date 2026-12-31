//! Non-regression sur les fixtures valides des schemas 0.1 et coherence des
//! constantes de format.

use super::*;
use crate::{
    BackendType, CapabilityMode, CapabilityName, CapabilityTarget, CapabilityValue,
    DECOY_PROFILE_FORMAT, Fidelity, LatencyMode, Nullable, ProfileFormat, RULE_SCHEMA_FORMAT,
    RangeTarget, RuleSchemaFormat,
};
use wt_core::FidelityTarget;

#[test]
fn parses_all_valid_rule_fixtures() {
    let rule_9001 = parse_rule(RULE_9001_JSON);
    assert_eq!(rule_9001.manifest.id, "WT-R-9001");
    assert_eq!(rule_9001.rule_version(), "0.1.0");
    assert!(rule_9001.fingerprint.default_resources.is_none());
    assert_eq!(rule_9001.fingerprint.allowed_methods.len(), 1);

    let rule_9003 = parse_rule(RULE_9003_JSON);
    assert_eq!(rule_9003.manifest.id, "WT-R-9003");
    assert_eq!(rule_9003.rule_version(), "0.2.0");
    assert_eq!(
        rule_9003
            .fingerprint
            .default_resources
            .as_ref()
            .map(Vec::len),
        Some(2)
    );
    assert_eq!(rule_9003.fingerprint.default_headers.len(), 2);

    let rule_9004 = parse_rule(RULE_9004_JSON);
    assert_eq!(rule_9004.manifest.id, "WT-R-9004");
    assert_eq!(rule_9004.rule_version(), "0.1.0");
    assert_eq!(
        rule_9004
            .fingerprint
            .default_resources
            .as_ref()
            .map(Vec::len),
        Some(16)
    );
    assert_eq!(rule_9004.fingerprint.default_headers.len(), 32);
    assert_eq!(rule_9004.fingerprint.allowed_methods.len(), 9);

    let rule_9005 = parse_rule(RULE_9005_JSON);
    assert_eq!(rule_9005.manifest.id, "WT-R-9005");
    assert_eq!(rule_9005.rule_version(), "0.2.0");
    assert_eq!(
        rule_9005
            .fingerprint
            .default_resources
            .as_ref()
            .map(Vec::len),
        Some(2)
    );

    let rule_9006 = parse_rule(RULE_9006_JSON);
    assert_eq!(rule_9006.manifest.id, "WT-R-9006");
    assert_eq!(rule_9006.rule_version(), "0.1.0");
    assert!(rule_9006.fingerprint.default_resources.is_none());

    let rule_0001 = parse_rule(RULE_0001_JSON);
    assert_eq!(rule_0001.manifest.id, "WT-R-0001");
    let resources = rule_0001
        .fingerprint
        .default_resources
        .as_ref()
        .expect("ressources WT-R-0001");
    assert_eq!(resources.len(), 2);
    assert_eq!(resources[0].path, "/robots.txt");
    assert_eq!(resources[1].path, "/favicon.ico");
    assert_eq!(rule_0001.fingerprint.allowed_methods.len(), 4);
    assert_eq!(rule_0001.fingerprint.error_pages.len(), 8);
}

#[test]
fn parses_all_valid_profile_fixtures() {
    assert_eq!(DECOY_PROFILE_FORMAT, "wt.decoy-profile/0.1");
    assert_eq!(RULE_SCHEMA_FORMAT, "wt.rule/0.1");
    assert_eq!(
        serde_json::to_string(&ProfileFormat::Current).expect("format profile"),
        "\"wt.decoy-profile/0.1\""
    );
    assert_eq!(
        serde_json::to_string(&RuleSchemaFormat::Current).expect("format schema"),
        "\"wt.rule/0.1\""
    );

    let apache = parse_profile(APACHE_PROFILE_JSON);
    assert_eq!(apache.profile_format, ProfileFormat::Current);
    assert_eq!(apache.profile_id, "http-cleartext-apache-2-4-49-lab");
    assert_eq!(apache.profile_version, "0.1.0");
    assert_eq!(apache.decoy_id, "apache-2.4.49");
    assert!(apache.description.is_some());
    assert_eq!(apache.rules.len(), 1);
    assert_eq!(apache.rules[0].id, "WT-R-0001");
    assert_eq!(apache.rules[0].version, "0.3.1");
    assert_eq!(apache.rules[0].rule_schema, RuleSchemaFormat::Current);
    assert_eq!(apache.rules[0].artifact, "rules/WT-R-0001/rule.json");
    assert_eq!(
        apache.fidelity,
        Fidelity {
            target: FidelityTarget::NotClaimed
        }
    );
    assert_eq!(apache.backend.backend_type, BackendType::PodmanContainer);
    assert_eq!(apache.environment_markers.hostname, "web-intranet-01");
    assert_eq!(
        apache.environment_markers.aliases,
        vec!["web-intranet-01.intranet.invalid".to_owned()]
    );
    assert_eq!(apache.environment_markers.address, "192.0.2.80");
    assert_eq!(apache.environment_markers.port.get(), 80);
    assert_eq!(apache.environment_markers.certificate, crate::NullOnly);
    assert_eq!(apache.environment_markers.theme, Nullable::Null);
    assert!(apache.environment_markers.compatible_modules.is_empty());
    assert_eq!(
        apache.environment_markers.latency.mode,
        LatencyMode::DocumentedNotMeasured
    );
    assert_eq!(apache.environment_markers.latency.target_ms, Nullable::Null);
    assert_eq!(
        apache.environment_markers.latency.tolerance_ms,
        Nullable::Null
    );
    assert!(apache.environment_markers.neighbours.is_empty());
    assert_eq!(apache.capabilities.len(), 15);
    assert_eq!(
        apache.capabilities[0].capability,
        CapabilityName::NetIpv4Ttl
    );
    assert_eq!(apache.capabilities[0].mode, CapabilityMode::Range);
    assert!(apache.capabilities[0].required);
    assert_eq!(
        apache.capabilities[0].target,
        Nullable::Value(CapabilityTarget::Range(RangeTarget {
            min: 1,
            max: 255,
            value: 64,
        }))
    );
    assert_eq!(apache.capabilities[0].proof, Nullable::Null);
    assert_eq!(
        apache.capabilities[2].target,
        Nullable::Value(CapabilityTarget::Enum(crate::EnumTarget {
            value: CapabilityValue::Integer(1),
            allowed: vec![
                CapabilityValue::Integer(0),
                CapabilityValue::Integer(1),
                CapabilityValue::Integer(2),
            ],
        }))
    );
    assert_eq!(
        apache.capabilities[3].target,
        Nullable::Value(CapabilityTarget::Enum(crate::EnumTarget {
            value: CapabilityValue::Bool(true),
            allowed: vec![CapabilityValue::Bool(false), CapabilityValue::Bool(true)],
        }))
    );
    assert_eq!(apache.capabilities[1].target, Nullable::Null);
    assert_eq!(apache.accepted_gaps.len(), 6);

    let minimal = parse_profile(MINIMAL_PROFILE_JSON);
    assert_eq!(minimal.profile_id, "fixture-minimal");
    assert!(minimal.description.is_none());
    assert_eq!(minimal.rules[0].id, "WT-R-9001");
    assert_eq!(minimal.environment_markers.port.get(), 8080);
    assert_eq!(minimal.capabilities.len(), 1);
    assert_eq!(
        minimal.capabilities[0].capability,
        CapabilityName::NetIpv6HopLimit
    );
    assert_eq!(minimal.capabilities[0].mode, CapabilityMode::Unsupported);
    assert!(minimal.accepted_gaps.is_empty());
    let minimal_value = serde_json::to_value(&minimal).expect("profil minimal");
    assert!(
        minimal_value
            .as_object()
            .expect("objet")
            .get("description")
            .is_none()
    );

    let features = parse_profile(FEATURES_PROFILE_JSON);
    assert_eq!(features.profile_id, "http-cleartext-fixture-lab");
    assert_eq!(features.fidelity.target, FidelityTarget::AutomatedSurface);
    assert_eq!(
        features.environment_markers.theme,
        Nullable::Value("corporate-neutral".to_owned())
    );
    assert_eq!(
        features.environment_markers.compatible_modules,
        vec!["mod_rewrite".to_owned(), "mod_headers".to_owned()]
    );
    assert_eq!(
        features.environment_markers.latency.target_ms,
        Nullable::Value(5)
    );
    assert_eq!(
        features.environment_markers.latency.tolerance_ms,
        Nullable::Value(2)
    );
    assert_eq!(features.environment_markers.neighbours.len(), 1);
    assert_eq!(
        features.capabilities[5].target,
        Nullable::Value(CapabilityTarget::Exact(crate::ExactTarget {
            value: CapabilityValue::Integer(1500),
            tolerance: Some(0),
        }))
    );
    assert_eq!(
        features.capabilities[6].target,
        Nullable::Value(CapabilityTarget::Derived(crate::DerivedTarget {
            formula: "mtu_minus_40".to_owned(),
        }))
    );
    assert_eq!(
        features.capabilities[7].target,
        Nullable::Value(CapabilityTarget::Calibrated(crate::CalibratedTarget {
            value: CapabilityValue::Integer(29200),
            tolerance: 512,
            calibration_digest: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                .to_owned(),
        }))
    );
    assert_eq!(
        features.capabilities[7].proof,
        Nullable::Value("fixture:calibration:initial-window".to_owned())
    );

    let boundaries = parse_profile(BOUNDARIES_PROFILE_JSON);
    assert_eq!(boundaries.rules.len(), 8);
    assert_eq!(boundaries.profile_version, "1.2.3-rc.1+build.5");
    assert_eq!(boundaries.fidelity.target, FidelityTarget::CompleteExploit);
    assert_eq!(boundaries.environment_markers.port.get(), 65535);
    assert_eq!(
        boundaries.environment_markers.latency.target_ms,
        Nullable::Value(60000)
    );
    assert_eq!(
        boundaries.environment_markers.latency.tolerance_ms,
        Nullable::Value(60000)
    );
    assert_eq!(boundaries.environment_markers.aliases.len(), 8);
    assert_eq!(boundaries.environment_markers.compatible_modules.len(), 16);
    assert_eq!(boundaries.environment_markers.neighbours.len(), 8);
    assert_eq!(boundaries.capabilities.len(), 15);
    assert_eq!(boundaries.accepted_gaps.len(), 32);
}

#[test]
fn apache_decoy_profile_matches_valid_fixture() {
    let decoy = json_value(APACHE_PROFILE_JSON);
    let fixture = json_value(APACHE_PROFILE_FIXTURE_JSON);
    assert_eq!(decoy, fixture);

    let from_decoy = parse_profile(APACHE_PROFILE_JSON);
    let from_fixture = parse_profile(APACHE_PROFILE_FIXTURE_JSON);
    assert_eq!(from_decoy, from_fixture);
}

#[test]
fn profile_serialization_roundtrips_fixtures() {
    for (text, profile) in [
        (APACHE_PROFILE_JSON, parse_profile(APACHE_PROFILE_JSON)),
        (MINIMAL_PROFILE_JSON, parse_profile(MINIMAL_PROFILE_JSON)),
        (FEATURES_PROFILE_JSON, parse_profile(FEATURES_PROFILE_JSON)),
        (
            BOUNDARIES_PROFILE_JSON,
            parse_profile(BOUNDARIES_PROFILE_JSON),
        ),
    ] {
        let original = json_value(text);
        let serialized = serde_json::to_value(&profile).expect("serialisation profil");
        assert_eq!(serialized, original);
        let reparsed = parse_profile_value(&serialized).expect("relecture profil");
        assert_eq!(reparsed, profile);
    }
}

#[test]
fn backend_and_fidelity_serialize_snake_case() {
    assert_eq!(
        serde_json::to_string(&BackendType::PodmanContainer).expect("backend"),
        "\"podman_container\""
    );
    assert_eq!(
        serde_json::to_string(&BackendType::NativeProcess).expect("backend"),
        "\"native_process\""
    );
    assert_eq!(
        serde_json::to_string(&BackendType::Vm).expect("backend"),
        "\"vm\""
    );
    let targets = [
        (FidelityTarget::NotClaimed, "\"not_claimed\""),
        (FidelityTarget::AutomatedSurface, "\"automated_surface\""),
        (FidelityTarget::ManualInteraction, "\"manual_interaction\""),
        (FidelityTarget::CompleteExploit, "\"complete_exploit\""),
    ];
    for (target, expected) in targets {
        assert_eq!(
            serde_json::to_string(&Fidelity { target }).expect("fidelite"),
            format!("{{\"target\":{expected}}}")
        );
    }
}
