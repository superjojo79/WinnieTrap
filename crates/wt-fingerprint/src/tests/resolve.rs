//! Resolution de profil : golden Apache, invariance d'ordre et d'espaces,
//! sensibilite du digest, composition regle -> leurre et refus types.

use std::collections::BTreeSet;
use std::num::NonZeroU16;

use super::*;
use crate::{
    BackendType, CalibratedTarget, Capability, CapabilityMode, CapabilityName, CapabilityTarget,
    CapabilityValue, DerivedTarget, EnumTarget, EnvironmentMarkers, ExactTarget, Latency,
    LatencyMode, Neighbour, Nullable, ProductMarkers, ProfileError, RangeTarget, ResolvedProfile,
    decode_static_body, resolve_profile,
};
use wt_core::{
    DefaultResource, FidelityTarget, Header, RulePackage, StaticBody, canonical_profile_digest,
    canonicalize_json, profile_digest, sha256_hex,
};

fn capability(
    name: CapabilityName,
    mode: CapabilityMode,
    required: bool,
    target: Nullable<CapabilityTarget>,
    proof: Nullable<String>,
) -> Capability {
    Capability {
        capability: name,
        mode,
        required,
        target,
        proof,
    }
}

fn sample_target(kind: usize) -> Nullable<CapabilityTarget> {
    match kind {
        0 => Nullable::Null,
        1 => Nullable::Value(CapabilityTarget::Exact(ExactTarget {
            value: CapabilityValue::Integer(1),
            tolerance: None,
        })),
        2 => Nullable::Value(CapabilityTarget::Enum(EnumTarget {
            value: CapabilityValue::Integer(1),
            allowed: vec![CapabilityValue::Integer(1), CapabilityValue::Integer(2)],
        })),
        3 => Nullable::Value(CapabilityTarget::Range(RangeTarget {
            min: 0,
            max: 10,
            value: 5,
        })),
        4 => Nullable::Value(CapabilityTarget::Derived(DerivedTarget {
            formula: "mtu_minus_40".to_owned(),
        })),
        5 => Nullable::Value(CapabilityTarget::Calibrated(CalibratedTarget {
            value: CapabilityValue::Integer(7),
            tolerance: 1,
            calibration_digest: "c".repeat(64),
        })),
        _ => panic!("type de cible inconnu"),
    }
}

fn assert_product_markers_match(rule: &RulePackage, marker: &ProductMarkers) {
    assert_eq!(marker.rule_id, rule.rule_id());
    assert_eq!(marker.server_header, rule.fingerprint.server_header);
    assert_eq!(marker.default_headers, rule.fingerprint.default_headers);
    assert_eq!(marker.allowed_methods, rule.fingerprint.allowed_methods);
    assert_eq!(marker.error_pages, rule.fingerprint.error_pages);
    assert_eq!(marker.version_strings, rule.fingerprint.version_strings);
    let expected: Vec<(String, String, String)> = rule
        .fingerprint
        .default_resources
        .as_ref()
        .map(|resources| {
            resources
                .iter()
                .map(|resource| {
                    let body = decode_static_body(&resource.body).expect("corps de ressource");
                    (
                        resource.path.clone(),
                        resource.content_type.clone(),
                        sha256_hex(&body),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let actual: Vec<(String, String, String)> = marker
        .default_resources
        .iter()
        .map(|resource| {
            assert_eq!(resource.body_sha256.len(), 64);
            assert!(
                resource
                    .body_sha256
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            );
            (
                resource.path.clone(),
                resource.content_type.clone(),
                resource.body_sha256.clone(),
            )
        })
        .collect();
    assert_eq!(actual, expected);
}

fn boundaries_rules() -> Vec<RulePackage> {
    (1..=8)
        .map(|index| {
            let mut rule = fixture_rule_0001();
            rule.manifest.id = format!("WT-R-{index:04}");
            rule
        })
        .collect()
}

fn resolve_boundaries() -> ResolvedProfile {
    let profile = parse_profile(BOUNDARIES_PROFILE_JSON);
    let rules = boundaries_rules();
    let refs: Vec<&RulePackage> = rules.iter().collect();
    resolve_profile(&profile, &refs).expect("profil des bornes resolu")
}

#[test]
fn golden_apache_resolved_profile_and_digest() {
    let profile = apache_profile();
    let rule = apache_rule();
    let resolved = resolve_profile(&profile, &[&rule]).expect("resolution Apache");

    assert_eq!(
        resolved.to_canonical_json().expect("canonique"),
        GOLDEN_APACHE_CANONICAL
    );
    assert_eq!(resolved.digest().expect("digest"), golden_digest());
    assert_eq!(golden_digest().len(), 64);
    assert_eq!(
        sha256_hex(GOLDEN_APACHE_CANONICAL.as_bytes()),
        golden_digest()
    );
    assert_eq!(profile_digest(GOLDEN_APACHE_CANONICAL), golden_digest());
    assert_eq!(
        canonical_profile_digest(&resolved.to_json_value().expect("valeur"))
            .expect("digest wt-core"),
        golden_digest()
    );

    let value = resolved.to_json_value().expect("valeur JSON");
    let keys: BTreeSet<&str> = value
        .as_object()
        .expect("objet")
        .keys()
        .map(String::as_str)
        .collect();
    let expected_keys: BTreeSet<&str> = [
        "accepted_gaps",
        "backend",
        "capabilities",
        "decoy_id",
        "description",
        "environment_markers",
        "fidelity",
        "product_markers",
        "profile_format",
        "profile_id",
        "profile_version",
        "rules",
    ]
    .into_iter()
    .collect();
    assert_eq!(keys, expected_keys);
    assert_eq!(
        canonicalize_json(&value).expect("canonicalisation"),
        GOLDEN_APACHE_CANONICAL
    );

    assert_eq!(resolved.profile_format, profile.profile_format);
    assert_eq!(resolved.profile_id, profile.profile_id);
    assert_eq!(resolved.profile_version, profile.profile_version);
    assert_eq!(resolved.decoy_id, profile.decoy_id);
    assert_eq!(resolved.description, profile.description);
    assert_eq!(resolved.rules, profile.rules);
    assert_eq!(resolved.fidelity, profile.fidelity);
    assert_eq!(resolved.backend, profile.backend);
    assert_eq!(resolved.environment_markers, profile.environment_markers);
    assert_eq!(resolved.capabilities, profile.capabilities);
    assert_eq!(resolved.accepted_gaps, profile.accepted_gaps);

    assert_eq!(resolved.product_markers.len(), 1);
    let marker = &resolved.product_markers[0];
    assert_product_markers_match(&rule, marker);
    assert_eq!(marker.rule_id, "WT-R-0001");
    assert_eq!(marker.server_header, "Apache/2.4.49 (Unix)");
    assert_eq!(marker.default_headers.len(), 1);
    assert_eq!(marker.default_headers[0].name, "Server");
    assert_eq!(marker.default_headers[0].value, "Apache/2.4.49 (Unix)");
    assert_eq!(marker.allowed_methods.len(), 4);
    assert_eq!(marker.error_pages.len(), 8);
    assert_eq!(marker.version_strings, vec!["Apache/2.4.49".to_owned()]);
    assert_eq!(marker.default_resources.len(), 2);
    assert_eq!(marker.default_resources[0].path, "/robots.txt");
    assert_eq!(marker.default_resources[0].content_type, "text/plain");
    assert_eq!(
        marker.default_resources[0].body_sha256,
        sha256_hex(b"User-agent: *\nDisallow: /cgi-bin/\n")
    );
    assert_eq!(marker.default_resources[1].path, "/favicon.ico");
    assert_eq!(marker.default_resources[1].content_type, "image/x-icon");
    assert_eq!(
        marker.default_resources[1].body_sha256,
        "11cbf830db3e729fd94ef14e3d284ed540cd44d9697a013d87baed0976d0b205"
    );

    let again = resolve_profile(&profile, &[&rule]).expect("resolution deterministe");
    assert_eq!(again, resolved);
    assert_eq!(
        again.to_canonical_json().expect("canonique"),
        GOLDEN_APACHE_CANONICAL
    );
    assert_eq!(again.digest().expect("digest"), golden_digest());
}

#[test]
fn minimal_profile_resolution_and_absent_description() {
    let profile = parse_profile(MINIMAL_PROFILE_JSON);
    let rule = parse_rule(RULE_9001_JSON);
    let resolved = resolve_profile(&profile, &[&rule]).expect("resolution minimale");

    assert_eq!(resolved.profile_id, "fixture-minimal");
    assert!(resolved.description.is_none());
    let value = resolved.to_json_value().expect("valeur");
    assert!(
        !value
            .as_object()
            .expect("objet")
            .contains_key("description")
    );
    let canonical = resolved.to_canonical_json().expect("canonique");
    assert!(!canonical.contains("\"description\""));
    assert_eq!(resolved.rules, profile.rules);
    assert_eq!(resolved.fidelity.target, FidelityTarget::NotClaimed);
    assert_eq!(resolved.backend, profile.backend);
    assert_eq!(resolved.environment_markers, profile.environment_markers);
    assert_eq!(resolved.environment_markers.port.get(), 8080);
    assert_eq!(resolved.capabilities, profile.capabilities);
    assert_eq!(resolved.capabilities.len(), 1);
    assert!(resolved.accepted_gaps.is_empty());
    assert_eq!(resolved.product_markers.len(), 1);
    assert_eq!(resolved.product_markers[0].rule_id, "WT-R-9001");
    assert!(resolved.product_markers[0].default_resources.is_empty());
    assert_product_markers_match(&rule, &resolved.product_markers[0]);

    let digest = resolved.digest().expect("digest");
    assert_eq!(digest, profile_digest(&canonical));
    assert_eq!(digest.len(), 64);
    assert_ne!(digest, golden_digest());

    let with_extra = resolve_profile(&profile, &[&apache_rule(), &rule]).expect("extra ignoree");
    assert_eq!(with_extra, resolved);
    assert_eq!(with_extra.digest().expect("digest"), digest);
}

#[test]
fn features_profile_multi_rule_alignment_and_extra_rules() {
    let profile = parse_profile(FEATURES_PROFILE_JSON);
    let rule_0001 = fixture_rule_0001();
    let rule_9003 = parse_rule(RULE_9003_JSON);
    let rule_9004 = parse_rule(RULE_9004_JSON);
    let rule_9005 = parse_rule(RULE_9005_JSON);
    let rule_9006 = parse_rule(RULE_9006_JSON);

    let resolved = resolve_profile(&profile, &[&rule_0001, &rule_9003]).expect("features");
    assert_eq!(resolved.rules, profile.rules);
    assert_eq!(resolved.rules.len(), 2);
    assert_eq!(resolved.rules[0].id, "WT-R-0001");
    assert_eq!(resolved.rules[1].id, "WT-R-9003");
    assert_eq!(resolved.product_markers.len(), 2);
    assert_eq!(resolved.product_markers[0].rule_id, "WT-R-0001");
    assert_eq!(resolved.product_markers[1].rule_id, "WT-R-9003");
    assert_eq!(resolved.product_markers[0].default_resources.len(), 2);
    assert_eq!(resolved.product_markers[1].default_resources.len(), 2);
    assert_product_markers_match(&rule_0001, &resolved.product_markers[0]);
    assert_product_markers_match(&rule_9003, &resolved.product_markers[1]);

    assert_eq!(resolved.fidelity.target, FidelityTarget::AutomatedSurface);
    assert!(resolved.description.is_some());
    assert_eq!(resolved.profile_version, "0.2.0");
    assert_eq!(
        resolved.environment_markers.theme,
        Nullable::Value("corporate-neutral".to_owned())
    );
    assert_eq!(
        resolved.environment_markers.compatible_modules,
        vec!["mod_rewrite".to_owned(), "mod_headers".to_owned()]
    );
    assert_eq!(
        resolved.environment_markers.latency,
        Latency {
            mode: LatencyMode::Calibrated,
            target_ms: Nullable::Value(5),
            tolerance_ms: Nullable::Value(2),
        }
    );
    assert_eq!(resolved.environment_markers.neighbours.len(), 1);
    assert_eq!(resolved.capabilities.len(), 15);
    assert_eq!(resolved.accepted_gaps.len(), 2);
    assert_eq!(
        resolved.digest().expect("digest"),
        profile_digest(&resolved.to_canonical_json().expect("canonique"))
    );
    assert_ne!(resolved.digest().expect("digest"), golden_digest());
    assert_ne!(
        resolved.to_canonical_json().expect("canonique"),
        GOLDEN_APACHE_CANONICAL
    );

    let reversed_args =
        resolve_profile(&profile, &[&rule_9003, &rule_0001]).expect("ordre des arguments");
    assert_eq!(reversed_args, resolved);
    assert_eq!(
        reversed_args.to_canonical_json().expect("canonique"),
        resolved.to_canonical_json().expect("canonique")
    );

    let with_extras = resolve_profile(
        &profile,
        &[&rule_9004, &rule_9005, &rule_9006, &rule_9003, &rule_0001],
    )
    .expect("regles non referencees ignorees");
    assert_eq!(with_extras, resolved);
    assert_eq!(
        with_extras.digest().expect("digest"),
        resolved.digest().expect("digest")
    );
}

#[test]
fn boundaries_profile_resolves_eight_rules_and_ignores_extras() {
    let profile = parse_profile(BOUNDARIES_PROFILE_JSON);
    let rules = boundaries_rules();
    let refs: Vec<&RulePackage> = rules.iter().collect();
    let resolved = resolve_profile(&profile, &refs).expect("profil des bornes");

    assert_eq!(resolved.rules, profile.rules);
    assert_eq!(resolved.rules.len(), 8);
    assert_eq!(resolved.product_markers.len(), 8);
    for index in 0..8 {
        assert_eq!(
            resolved.product_markers[index].rule_id,
            format!("WT-R-{:04}", index + 1)
        );
        assert_product_markers_match(&rules[index], &resolved.product_markers[index]);
        assert_eq!(resolved.product_markers[index].default_resources.len(), 2);
    }

    assert_eq!(resolved.profile_version, "1.2.3-rc.1+build.5");
    assert_eq!(resolved.decoy_id, "a".repeat(64));
    assert_eq!(resolved.fidelity.target, FidelityTarget::CompleteExploit);
    assert_eq!(resolved.environment_markers.hostname, "a".repeat(63));
    assert_eq!(resolved.environment_markers.address, "203.0.113.255");
    assert_eq!(resolved.environment_markers.port.get(), 65535);
    assert_eq!(
        resolved.environment_markers.theme,
        Nullable::Value("t".repeat(64))
    );
    assert_eq!(resolved.environment_markers.aliases.len(), 8);
    assert_eq!(resolved.environment_markers.compatible_modules.len(), 16);
    assert_eq!(resolved.environment_markers.neighbours.len(), 8);
    assert_eq!(
        resolved.environment_markers.latency,
        Latency {
            mode: LatencyMode::Calibrated,
            target_ms: Nullable::Value(60000),
            tolerance_ms: Nullable::Value(60000),
        }
    );
    assert_eq!(resolved.capabilities.len(), 15);
    assert_eq!(resolved.accepted_gaps.len(), 32);
    assert!(resolved.description.is_some());

    let digest = resolved.digest().expect("digest");
    assert_eq!(digest.len(), 64);
    assert_eq!(
        digest,
        profile_digest(&resolved.to_canonical_json().expect("canonique"))
    );
    assert_ne!(digest, golden_digest());
    let again = resolve_boundaries();
    assert_eq!(again, resolved);
    assert_eq!(again.digest().expect("digest"), digest);

    let extra_rule = parse_rule(RULE_9001_JSON);
    let mut with_extra_refs = refs.clone();
    with_extra_refs.push(&extra_rule);
    let with_extra = resolve_profile(&profile, &with_extra_refs).expect("extra ignoree");
    assert_eq!(with_extra, resolved);

    let without_five: Vec<&RulePackage> = refs
        .iter()
        .copied()
        .filter(|rule| rule.rule_id() != "WT-R-0005")
        .collect();
    assert_eq!(
        resolve_profile(&profile, &without_five),
        Err(ProfileError::RuleNotFound {
            rule_id: "WT-R-0005".to_owned(),
        })
    );
}

#[test]
fn rule_selection_errors_are_typed() {
    assert_eq!(
        resolve_profile(&apache_profile(), &[]),
        Err(ProfileError::RuleNotFound {
            rule_id: "WT-R-0001".to_owned(),
        })
    );
    let minimal_rule = parse_rule(RULE_9001_JSON);
    assert_eq!(
        resolve_profile(&apache_profile(), &[&minimal_rule]),
        Err(ProfileError::RuleNotFound {
            rule_id: "WT-R-0001".to_owned(),
        })
    );
    let features = parse_profile(FEATURES_PROFILE_JSON);
    let rule_0001 = apache_rule();
    assert_eq!(
        resolve_profile(&features, &[&fixture_rule_0001()]),
        Err(ProfileError::RuleNotFound {
            rule_id: "WT-R-9003".to_owned(),
        })
    );

    let duplicate = resolve_profile(&apache_profile(), &[&rule_0001, &rule_0001]);
    assert_eq!(
        duplicate,
        Err(ProfileError::DuplicateRule {
            rule_id: "WT-R-0001".to_owned(),
        })
    );
    let rule_9003 = parse_rule(RULE_9003_JSON);
    let interleaved = resolve_profile(
        &apache_profile(),
        &[&rule_0001, &minimal_rule, &rule_9003, &rule_0001],
    );
    assert_eq!(
        interleaved,
        Err(ProfileError::DuplicateRule {
            rule_id: "WT-R-0001".to_owned(),
        })
    );

    let mut wrong_version = apache_rule();
    wrong_version.manifest.version = "9.9.9".to_owned();
    assert_eq!(
        resolve_profile(&apache_profile(), &[&rule_0001, &wrong_version]),
        Err(ProfileError::DuplicateRule {
            rule_id: "WT-R-0001".to_owned(),
        })
    );

    let ignored_duplicates = resolve_profile(
        &apache_profile(),
        &[&minimal_rule, &minimal_rule, &rule_0001],
    );
    assert_eq!(
        ignored_duplicates
            .expect("doublons non references ignores")
            .to_canonical_json()
            .expect("canonique"),
        GOLDEN_APACHE_CANONICAL
    );

    let mut profile_version = apache_profile();
    profile_version.rules[0].version = "9.0.0".to_owned();
    let mismatch = resolve_profile(&profile_version, &[&rule_0001]);
    assert_eq!(
        mismatch,
        Err(ProfileError::RuleVersionMismatch {
            rule_id: "WT-R-0001".to_owned(),
            expected: "9.0.0".to_owned(),
            actual: "0.3.0".to_owned(),
        })
    );

    let mut rule_version = apache_rule();
    rule_version.manifest.version = "0.1.1".to_owned();
    let mismatch = resolve_profile(&apache_profile(), &[&rule_version]);
    assert_eq!(
        mismatch,
        Err(ProfileError::RuleVersionMismatch {
            rule_id: "WT-R-0001".to_owned(),
            expected: "0.3.0".to_owned(),
            actual: "0.1.1".to_owned(),
        })
    );

    let mut both_bad = apache_rule();
    both_bad.manifest.version = "2.0.0".to_owned();
    both_bad.rule_schema = "wt.rule/0.2".to_owned();
    assert_eq!(
        resolve_profile(&apache_profile(), &[&both_bad]),
        Err(ProfileError::RuleVersionMismatch {
            rule_id: "WT-R-0001".to_owned(),
            expected: "0.3.0".to_owned(),
            actual: "2.0.0".to_owned(),
        })
    );

    let mut bad_schema = apache_rule();
    bad_schema.rule_schema = "wt.rule/0.2".to_owned();
    assert_eq!(
        resolve_profile(&apache_profile(), &[&bad_schema]),
        Err(ProfileError::RuleSchemaMismatch {
            rule_id: "WT-R-0001".to_owned(),
            expected: "wt.rule/0.1".to_owned(),
            actual: "wt.rule/0.2".to_owned(),
        })
    );

    let mut rule_9003_wrong = rule_9003.clone();
    rule_9003_wrong.manifest.version = "0.2.1".to_owned();
    assert_eq!(
        resolve_profile(&features, &[&fixture_rule_0001(), &rule_9003_wrong]),
        Err(ProfileError::RuleVersionMismatch {
            rule_id: "WT-R-9003".to_owned(),
            expected: "0.2.0".to_owned(),
            actual: "0.2.1".to_owned(),
        })
    );
}

#[test]
fn invalid_default_resource_bodies_are_rejected() {
    let mut bad_robots = apache_rule();
    bad_robots
        .fingerprint
        .default_resources
        .as_mut()
        .expect("ressources")[0]
        .body = StaticBody::Base64("%%%".to_owned());
    let error = resolve_profile(&apache_profile(), &[&bad_robots]).expect_err("base64 invalide");
    match &error {
        ProfileError::ResourceBodyInvalid {
            rule_id,
            path,
            detail,
        } => {
            assert_eq!(rule_id, "WT-R-0001");
            assert_eq!(path, "/robots.txt");
            assert!(!detail.is_empty());
        }
        other => panic!("erreur inattendue : {other:?}"),
    }
    assert_eq!(error.to_string(), format!("{error:?}"));

    let mut bad_favicon = apache_rule();
    bad_favicon
        .fingerprint
        .default_resources
        .as_mut()
        .expect("ressources")[1]
        .body = StaticBody::Base64("aGVsbG8".to_owned());
    let error = resolve_profile(&apache_profile(), &[&bad_favicon]).expect_err("padding manquant");
    match error {
        ProfileError::ResourceBodyInvalid {
            rule_id,
            path,
            detail,
        } => {
            assert_eq!(rule_id, "WT-R-0001");
            assert_eq!(path, "/favicon.ico");
            assert!(!detail.is_empty());
        }
        other => panic!("erreur inattendue : {other:?}"),
    }

    let features = parse_profile(FEATURES_PROFILE_JSON);
    let rule_9003 = parse_rule(RULE_9003_JSON);
    let expected_path = rule_9003
        .fingerprint
        .default_resources
        .as_ref()
        .expect("ressources 9003")[0]
        .path
        .clone();
    let mut bad_9003 = rule_9003.clone();
    bad_9003
        .fingerprint
        .default_resources
        .as_mut()
        .expect("ressources")[0]
        .body = StaticBody::Base64("!!!!".to_owned());
    let error =
        resolve_profile(&features, &[&fixture_rule_0001(), &bad_9003]).expect_err("9003 invalide");
    match error {
        ProfileError::ResourceBodyInvalid {
            rule_id,
            path,
            detail,
        } => {
            assert_eq!(rule_id, "WT-R-9003");
            assert_eq!(path, expected_path);
            assert!(!detail.is_empty());
        }
        other => panic!("erreur inattendue : {other:?}"),
    }

    let mut bad_unreferenced = parse_rule(RULE_9001_JSON);
    bad_unreferenced.fingerprint.default_resources = Some(vec![DefaultResource {
        path: "/bad.bin".to_owned(),
        content_type: "application/octet-stream".to_owned(),
        body: StaticBody::Base64("%%%".to_owned()),
    }]);
    let resolved = resolve_profile(&apache_profile(), &[&apache_rule(), &bad_unreferenced])
        .expect("regle non referencee ignoree");
    assert_eq!(
        resolved.to_canonical_json().expect("canonique"),
        GOLDEN_APACHE_CANONICAL
    );
}

#[test]
fn latency_validation_matrix() {
    let resolve_with = |latency: Latency| {
        let mut profile = apache_profile();
        profile.environment_markers.latency = latency.clone();
        let rule = apache_rule();
        resolve_profile(&profile, &[&rule]).map(|resolved| (resolved, latency))
    };

    let documented = Latency {
        mode: LatencyMode::DocumentedNotMeasured,
        target_ms: Nullable::Null,
        tolerance_ms: Nullable::Null,
    };
    let (resolved, latency) = resolve_with(documented.clone()).expect("documente non mesure");
    assert_eq!(resolved.environment_markers.latency, latency);

    for (target_ms, tolerance_ms) in [
        (Nullable::Value(5), Nullable::Null),
        (Nullable::Null, Nullable::Value(2)),
        (Nullable::Value(5), Nullable::Value(2)),
    ] {
        let latency = Latency {
            mode: LatencyMode::DocumentedNotMeasured,
            target_ms,
            tolerance_ms,
        };
        assert_eq!(
            resolve_with(latency),
            Err(ProfileError::LatencyMeasurementMismatch {
                mode: LatencyMode::DocumentedNotMeasured,
            })
        );
    }

    for (target_ms, tolerance_ms) in [
        (Nullable::Value(0), Nullable::Value(0)),
        (Nullable::Value(5), Nullable::Value(2)),
        (Nullable::Value(60000), Nullable::Value(60000)),
    ] {
        let latency = Latency {
            mode: LatencyMode::Calibrated,
            target_ms,
            tolerance_ms,
        };
        let (resolved, expected) = resolve_with(latency).expect("calibree valide");
        assert_eq!(resolved.environment_markers.latency, expected);
    }

    for (target_ms, tolerance_ms) in [
        (Nullable::Null, Nullable::Null),
        (Nullable::Null, Nullable::Value(2)),
        (Nullable::Value(5), Nullable::Null),
    ] {
        let latency = Latency {
            mode: LatencyMode::Calibrated,
            target_ms,
            tolerance_ms,
        };
        assert_eq!(
            resolve_with(latency),
            Err(ProfileError::LatencyMeasurementMismatch {
                mode: LatencyMode::Calibrated,
            })
        );
    }

    let mut invalid_profile = apache_profile();
    invalid_profile.environment_markers.latency = Latency {
        mode: LatencyMode::Calibrated,
        target_ms: Nullable::Value(5),
        tolerance_ms: Nullable::Null,
    };
    assert_eq!(
        resolve_profile(&invalid_profile, &[]),
        Err(ProfileError::LatencyMeasurementMismatch {
            mode: LatencyMode::Calibrated,
        })
    );
}

#[test]
fn capability_validation_matrix() {
    let rule = apache_rule();
    let modes = [
        CapabilityMode::Exact,
        CapabilityMode::Enum,
        CapabilityMode::Range,
        CapabilityMode::Derived,
        CapabilityMode::Calibrated,
        CapabilityMode::Observed,
        CapabilityMode::Unsupported,
    ];
    for mode in modes {
        for kind in 0..=5 {
            let valid = matches!(
                (mode, kind),
                (CapabilityMode::Exact, 1)
                    | (CapabilityMode::Enum, 2)
                    | (CapabilityMode::Range, 3)
                    | (CapabilityMode::Derived, 4)
                    | (CapabilityMode::Calibrated, 5)
                    | (CapabilityMode::Observed, 0)
                    | (CapabilityMode::Unsupported, 0)
            );
            let cap = capability(
                CapabilityName::NetIpv4Ttl,
                mode,
                false,
                sample_target(kind),
                Nullable::Value("calibration-proof".to_owned()),
            );
            let mut profile = apache_profile();
            profile.capabilities = vec![cap];
            let result = resolve_profile(&profile, &[&rule]);
            if valid {
                let resolved = result.unwrap_or_else(|error| {
                    panic!("combinaison valide refusee : {mode:?}/{kind} : {error:?}")
                });
                assert_eq!(resolved.capabilities.len(), 1);
                assert_eq!(resolved.capabilities[0].mode, mode);
                assert_eq!(resolved.capabilities[0].target, sample_target(kind));
            } else {
                assert_eq!(
                    result,
                    Err(ProfileError::CapabilityTargetMismatch {
                        capability: CapabilityName::NetIpv4Ttl,
                        mode,
                    }),
                    "combinaison invalide : {mode:?}/{kind}"
                );
            }
        }
    }

    let calibrated_target = sample_target(5);
    let mut profile = apache_profile();
    profile.capabilities = vec![capability(
        CapabilityName::NetIpv4Ttl,
        CapabilityMode::Calibrated,
        false,
        calibrated_target.clone(),
        Nullable::Null,
    )];
    assert_eq!(
        resolve_profile(&profile, &[&rule]),
        Err(ProfileError::CalibrationProofMissing {
            capability: CapabilityName::NetIpv4Ttl,
        })
    );

    profile.capabilities = vec![capability(
        CapabilityName::NetIpv4Ttl,
        CapabilityMode::Calibrated,
        false,
        calibrated_target,
        Nullable::Value("proof".to_owned()),
    )];
    assert!(resolve_profile(&profile, &[&rule]).is_ok());

    profile.capabilities = vec![capability(
        CapabilityName::NetIpv4Ttl,
        CapabilityMode::Calibrated,
        false,
        sample_target(1),
        Nullable::Null,
    )];
    assert_eq!(
        resolve_profile(&profile, &[&rule]),
        Err(ProfileError::CapabilityTargetMismatch {
            capability: CapabilityName::NetIpv4Ttl,
            mode: CapabilityMode::Calibrated,
        })
    );

    for mode in [CapabilityMode::Observed, CapabilityMode::Unsupported] {
        profile.capabilities = vec![capability(
            CapabilityName::NetIpv4Ttl,
            mode,
            true,
            Nullable::Null,
            Nullable::Null,
        )];
        assert_eq!(
            resolve_profile(&profile, &[&rule]),
            Err(ProfileError::ObservedCapabilityRequired {
                capability: CapabilityName::NetIpv4Ttl,
            })
        );

        profile.capabilities = vec![capability(
            CapabilityName::NetIpv4Ttl,
            mode,
            true,
            sample_target(1),
            Nullable::Null,
        )];
        assert_eq!(
            resolve_profile(&profile, &[&rule]),
            Err(ProfileError::CapabilityTargetMismatch {
                capability: CapabilityName::NetIpv4Ttl,
                mode,
            })
        );

        profile.capabilities = vec![capability(
            CapabilityName::NetIpv4Ttl,
            mode,
            false,
            Nullable::Null,
            Nullable::Value("proof".to_owned()),
        )];
        assert!(resolve_profile(&profile, &[&rule]).is_ok());
    }

    let mut profile = apache_profile();
    let first = profile.capabilities[0].clone();
    profile.capabilities.push(first);
    assert_eq!(
        resolve_profile(&profile, &[]),
        Err(ProfileError::DuplicateCapability {
            capability: CapabilityName::NetIpv4Ttl,
        })
    );

    profile.capabilities = vec![
        capability(
            CapabilityName::NetIpv4Ttl,
            CapabilityMode::Range,
            true,
            sample_target(3),
            Nullable::Null,
        ),
        capability(
            CapabilityName::NetTcpSack,
            CapabilityMode::Enum,
            true,
            sample_target(2),
            Nullable::Null,
        ),
        capability(
            CapabilityName::NetIpv4Ttl,
            CapabilityMode::Exact,
            false,
            Nullable::Null,
            Nullable::Null,
        ),
    ];
    assert_eq!(
        resolve_profile(&profile, &[]),
        Err(ProfileError::DuplicateCapability {
            capability: CapabilityName::NetIpv4Ttl,
        })
    );

    profile.capabilities = vec![capability(
        CapabilityName::NetIpv4Ttl,
        CapabilityMode::Exact,
        false,
        Nullable::Null,
        Nullable::Null,
    )];
    assert_eq!(
        resolve_profile(&profile, &[]),
        Err(ProfileError::CapabilityTargetMismatch {
            capability: CapabilityName::NetIpv4Ttl,
            mode: CapabilityMode::Exact,
        })
    );

    profile.capabilities = vec![
        capability(
            CapabilityName::NetIpv4Ttl,
            CapabilityMode::Range,
            true,
            sample_target(3),
            Nullable::Null,
        ),
        capability(
            CapabilityName::NetTcpSack,
            CapabilityMode::Enum,
            true,
            sample_target(2),
            Nullable::Null,
        ),
    ];
    assert!(resolve_profile(&profile, &[&rule]).is_ok());
}

#[test]
fn environment_markers_change_the_digest_not_product_markers() {
    let baseline = resolve_profile(&apache_profile(), &[&apache_rule()]).expect("reference");

    let check = |label: &str, mutate: &dyn Fn(&mut EnvironmentMarkers)| {
        let mut profile = apache_profile();
        mutate(&mut profile.environment_markers);
        let resolved = resolve_profile(&profile, &[&apache_rule()])
            .unwrap_or_else(|error| panic!("{label} : {error:?}"));
        assert_eq!(
            resolved.environment_markers, profile.environment_markers,
            "{label}"
        );
        assert_eq!(
            resolved.product_markers, baseline.product_markers,
            "{label} : marqueurs produit modifies par l'environnement"
        );
        assert_ne!(
            resolved.digest().expect("digest"),
            golden_digest(),
            "{label}"
        );
        assert_ne!(
            resolved.to_canonical_json().expect("canonique"),
            GOLDEN_APACHE_CANONICAL,
            "{label}"
        );
    };

    check("hostname", &|env| env.hostname.push_str("-bis"));
    check("aliases", &|env| {
        env.aliases.push("alias.intranet.invalid".to_owned());
    });
    check("address", &|env| env.address = "192.0.2.81".to_owned());
    check("port", &|env| {
        env.port = NonZeroU16::new(8080).expect("port non nul");
    });
    check("theme", &|env| {
        env.theme = Nullable::Value("corporate-neutral".to_owned());
    });
    check("compatible_modules", &|env| {
        env.compatible_modules.push("mod_rewrite".to_owned());
    });
    check("latency", &|env| {
        env.latency = Latency {
            mode: LatencyMode::Calibrated,
            target_ms: Nullable::Value(5),
            tolerance_ms: Nullable::Value(2),
        };
    });
    check("neighbours", &|env| {
        env.neighbours.push(Neighbour {
            hostname: "peer.intranet.invalid".to_owned(),
            address: "192.0.2.81".to_owned(),
        });
    });
    assert_eq!(baseline.environment_markers.certificate, crate::NullOnly);
}

#[test]
fn all_profile_fields_participate_in_digest() {
    let check = |label: &str,
                 mutate: &dyn Fn(&mut DecoyProfile),
                 expect_resolved: &dyn Fn(&ResolvedProfile)| {
        let mut profile = apache_profile();
        mutate(&mut profile);
        let resolved = resolve_profile(&profile, &[&apache_rule()])
            .unwrap_or_else(|error| panic!("{label} : {error:?}"));
        let canonical = resolved.to_canonical_json().expect("canonique");
        let digest = resolved.digest().expect("digest");
        assert_ne!(canonical, GOLDEN_APACHE_CANONICAL, "{label}");
        assert_ne!(digest, golden_digest(), "{label}");
        assert_eq!(digest, profile_digest(&canonical), "{label}");
        expect_resolved(&resolved);
    };
    let no_check = |_: &ResolvedProfile| {};

    check(
        "profile_id",
        &|profile| profile.profile_id.push_str("-bis"),
        &no_check,
    );
    check(
        "profile_version",
        &|profile| {
            profile.profile_version = "0.1.1".to_owned();
        },
        &no_check,
    );
    check(
        "decoy_id",
        &|profile| profile.decoy_id.push_str("-bis"),
        &no_check,
    );
    check(
        "description",
        &|profile| {
            profile.description = Some("changed".to_owned());
        },
        &no_check,
    );
    check(
        "description absente",
        &|profile| {
            profile.description = None;
        },
        &|resolved| {
            assert!(resolved.description.is_none());
            let canonical = resolved.to_canonical_json().expect("canonique");
            assert!(!canonical.contains("\"description\""));
        },
    );
    check(
        "rule artifact",
        &|profile| {
            profile.rules[0].artifact = "rules/WT-R-0001/other.json".to_owned();
        },
        &|resolved| {
            assert_eq!(resolved.rules[0].artifact, "rules/WT-R-0001/other.json");
        },
    );
    check(
        "fidelity",
        &|profile| {
            profile.fidelity.target = FidelityTarget::AutomatedSurface;
        },
        &no_check,
    );
    check(
        "backend",
        &|profile| {
            profile.backend.backend_type = BackendType::NativeProcess;
        },
        &no_check,
    );
    check(
        "capability target",
        &|profile| {
            if let Nullable::Value(CapabilityTarget::Range(range)) =
                &mut profile.capabilities[0].target
            {
                range.value = 65;
            }
        },
        &no_check,
    );
    check(
        "capability required",
        &|profile| {
            profile.capabilities[0].required = false;
        },
        &no_check,
    );
    check(
        "capability proof",
        &|profile| {
            profile.capabilities[0].proof = Nullable::Value("proof".to_owned());
        },
        &no_check,
    );
    check(
        "accepted_gaps ajout",
        &|profile| {
            profile
                .accepted_gaps
                .push("ecart supplementaire".to_owned());
        },
        &no_check,
    );
    check(
        "accepted_gaps ordre",
        &|profile| {
            profile.accepted_gaps.reverse();
        },
        &no_check,
    );

    let mut swapped = parse_profile(FEATURES_PROFILE_JSON);
    swapped.rules.reverse();
    let rule_0001 = fixture_rule_0001();
    let rule_9003 = parse_rule(RULE_9003_JSON);
    let resolved = resolve_profile(&swapped, &[&rule_0001, &rule_9003]).expect("ordre des regles");
    assert_eq!(resolved.rules[0].id, "WT-R-9003");
    assert_eq!(resolved.rules[1].id, "WT-R-0001");
    assert_eq!(resolved.product_markers[0].rule_id, "WT-R-9003");
    assert_eq!(resolved.product_markers[1].rule_id, "WT-R-0001");
    assert_product_markers_match(&rule_9003, &resolved.product_markers[0]);
    assert_product_markers_match(&rule_0001, &resolved.product_markers[1]);

    let mut features_value = json_value(FEATURES_PROFILE_JSON);
    features_value["rules"]
        .as_array_mut()
        .expect("tableau")
        .reverse();
    let features_reversed = parse_profile_value(&features_value).expect("profil inverse");
    assert_eq!(features_reversed.rules, swapped.rules);
    assert_ne!(
        resolved.digest().expect("digest"),
        resolve_profile(
            &parse_profile(FEATURES_PROFILE_JSON),
            &[&rule_0001, &rule_9003]
        )
        .expect("reference")
        .digest()
        .expect("digest")
    );
}

#[test]
fn product_markers_come_only_from_the_rule() {
    let baseline = resolve_profile(&apache_profile(), &[&apache_rule()]).expect("reference");
    let check = |label: &str, mutate: &dyn Fn(&mut RulePackage)| {
        let mut rule = apache_rule();
        mutate(&mut rule);
        let resolved = resolve_profile(&apache_profile(), &[&rule])
            .unwrap_or_else(|error| panic!("{label} : {error:?}"));
        assert_eq!(
            resolved.environment_markers, baseline.environment_markers,
            "{label}"
        );
        assert_product_markers_match(&rule, &resolved.product_markers[0]);
        assert_ne!(
            resolved.product_markers, baseline.product_markers,
            "{label}"
        );
        assert_ne!(
            resolved.digest().expect("digest"),
            golden_digest(),
            "{label}"
        );
        assert_ne!(
            resolved.to_canonical_json().expect("canonique"),
            GOLDEN_APACHE_CANONICAL,
            "{label}"
        );
    };

    check("server_header", &|rule| {
        rule.fingerprint.server_header = "Other/1.0".to_owned();
    });
    check("default_headers valeur", &|rule| {
        rule.fingerprint.default_headers[0].value = "Apache/2.4.49 (Unix) Bis".to_owned();
    });
    check("default_headers ajout", &|rule| {
        rule.fingerprint.default_headers.push(Header {
            name: "X-Extra".to_owned(),
            value: "1".to_owned(),
        });
    });
    check("default_headers ordre", &|rule| {
        rule.fingerprint.default_headers.push(Header {
            name: "Server".to_owned(),
            value: "Autre/1.0".to_owned(),
        });
    });
    check("allowed_methods", &|rule| {
        rule.fingerprint.allowed_methods.truncate(1);
    });
    check("error_pages contenu", &|rule| {
        let page = rule
            .fingerprint
            .error_pages
            .get_mut("404")
            .expect("page 404");
        page.content_type = "text/plain".to_owned();
        page.body_template.push_str("<!-- mutation -->");
    });
    check("error_pages suppression", &|rule| {
        rule.fingerprint.error_pages.remove("505");
    });
    check("error_pages ajout", &|rule| {
        let page = rule
            .fingerprint
            .error_pages
            .get("404")
            .expect("page 404")
            .clone();
        rule.fingerprint.error_pages.insert("418".to_owned(), page);
    });
    check("version_strings", &|rule| {
        rule.fingerprint
            .version_strings
            .push("Apache/2.4.49-bis".to_owned());
    });
    check("default_resources ajout", &|rule| {
        rule.fingerprint
            .default_resources
            .as_mut()
            .expect("ressources")
            .push(DefaultResource {
                path: "/extra.txt".to_owned(),
                content_type: "text/plain".to_owned(),
                body: StaticBody::Inline("hello".to_owned()),
            });
    });
    check("default_resources corps", &|rule| {
        rule.fingerprint
            .default_resources
            .as_mut()
            .expect("ressources")[1]
            .body = StaticBody::Inline("icone-modifiee".to_owned());
    });
    check("default_resources type", &|rule| {
        rule.fingerprint
            .default_resources
            .as_mut()
            .expect("ressources")[0]
            .content_type = "application/octet-stream".to_owned();
    });
    check("default_resources vide", &|rule| {
        rule.fingerprint.default_resources = Some(Vec::new());
    });
    check("default_resources absent", &|rule| {
        rule.fingerprint.default_resources = None;
    });

    let mut rule = apache_rule();
    rule.manifest.title.push_str(" (titre modifie)");
    rule.manifest.sources.clear();
    let resolved = resolve_profile(&apache_profile(), &[&rule]).expect("hors empreinte");
    assert_eq!(
        resolved.to_canonical_json().expect("canonique"),
        GOLDEN_APACHE_CANONICAL
    );
    assert_eq!(resolved.digest().expect("digest"), golden_digest());
    assert_product_markers_match(&rule, &resolved.product_markers[0]);

    let mut renamed_profile = apache_profile();
    renamed_profile.rules[0].id = "WT-R-0002".to_owned();
    renamed_profile.rules[0].artifact = "rules/WT-R-0002/rule.json".to_owned();
    let mut renamed_rule = apache_rule();
    renamed_rule.manifest.id = "WT-R-0002".to_owned();
    let resolved = resolve_profile(&renamed_profile, &[&renamed_rule]).expect("regle renommee");
    assert_eq!(resolved.product_markers[0].rule_id, "WT-R-0002");
    assert_eq!(resolved.rules[0].id, "WT-R-0002");
    assert_eq!(resolved.environment_markers, baseline.environment_markers);
    assert_product_markers_match(&renamed_rule, &resolved.product_markers[0]);
    assert_ne!(resolved.digest().expect("digest"), golden_digest());
}

#[test]
fn canonical_value_and_digest_are_consistent_across_profiles() {
    let rules_boundaries = boundaries_rules();
    let refs_boundaries: Vec<&RulePackage> = rules_boundaries.iter().collect();
    let rule_0001 = apache_rule();
    let rule_9003 = parse_rule(RULE_9003_JSON);
    let rule_9001 = parse_rule(RULE_9001_JSON);
    let profiles = [
        resolve_profile(&apache_profile(), &[&rule_0001]).expect("apache"),
        resolve_profile(&parse_profile(MINIMAL_PROFILE_JSON), &[&rule_9001]).expect("minimal"),
        resolve_profile(
            &parse_profile(FEATURES_PROFILE_JSON),
            &[&fixture_rule_0001(), &rule_9003],
        )
        .expect("features"),
        resolve_profile(&parse_profile(BOUNDARIES_PROFILE_JSON), &refs_boundaries).expect("bornes"),
    ];

    let mut digests = BTreeSet::new();
    for resolved in &profiles {
        let value = resolved.to_json_value().expect("valeur");
        let canonical = resolved.to_canonical_json().expect("canonique");
        let digest = resolved.digest().expect("digest");
        assert_eq!(canonical, canonicalize_json(&value).expect("canonique"));
        assert_eq!(digest, wt_core::profile_digest(&canonical));
        assert_eq!(digest, sha256_hex(canonical.as_bytes()));
        assert_eq!(
            digest,
            canonical_profile_digest(&value).expect("digest wt-core")
        );
        assert_eq!(
            canonical,
            canonicalize_json(&json_value(&canonical)).expect("canonique idempotente")
        );
        assert!(!canonical.contains('\n'));
        assert!(canonical.starts_with('{'));
        assert!(canonical.ends_with('}'));
        assert_eq!(digest.len(), 64);
        assert!(
            digest
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        digests.insert(digest);
    }
    assert_eq!(digests.len(), 4);

    assert!(GOLDEN_APACHE_CANONICAL.contains("défaut"));
    assert!(!GOLDEN_APACHE_CANONICAL.contains("\\u00e9"));
}
