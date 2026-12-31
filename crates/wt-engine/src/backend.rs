//! Backend minimal M0 conforme au contrat ADR-0004 (D5, D8-D13, D17-D18).
//!
//! Le binaire `winnietrap-decoy` ne lance aucun cycle de vie de conteneur :
//! il valide un descripteur declare `wt.backend-descriptor/0.1` contre le
//! schema normatif et verifie que les capacites exigees par le profil resolu
//! sont couvertes par les modes et bornes declares. Le descripteur Podman
//! integre est un descripteur **declare** de banc M0 (non sonde sur un hote
//! reel) ; il porte des valeurs de reference documentees.

use serde_json::{Value, json};
use wt_core::sha256_hex;
use wt_fingerprint::{
    BackendType, Capability, CapabilityMode, CapabilityName, CapabilityTarget, CapabilityValue,
    ResolvedProfile,
};

use crate::error::{EngineError, Result};
use crate::schema::SchemaSet;

/// Identifiant du backend declare M0.
pub const DECLARED_BACKEND_ID: &str = "podman-container-m0-declared";
/// Version declaree du backend.
pub const DECLARED_BACKEND_VERSION: &str = "5.8.0";
/// Architecture declaree du banc M0.
pub const DECLARED_ARCHITECTURE: &str = "x86_64";
/// Version de noyau declaree du banc M0.
pub const DECLARED_KERNEL_VERSION: &str = "6.6.0-declared-m0";

/// Descripteur de backend valide.
#[derive(Debug, Clone)]
pub struct BackendDescriptor {
    value: Value,
}

impl BackendDescriptor {
    /// Construit le descripteur Podman declare M0 et le valide contre le
    /// schema `schema/backend/0.1/descriptor.schema.json`.
    pub fn declared_podman(schemas: &SchemaSet) -> Result<Self> {
        let kernel_digest = sha256_hex(b"winnietrap-m0-declared-kernel-config");
        let value = json!({
            "descriptor_format": "wt.backend-descriptor/0.1",
            "backend_id": DECLARED_BACKEND_ID,
            "backend_type": "podman_container",
            "backend_version": DECLARED_BACKEND_VERSION,
            "architecture": DECLARED_ARCHITECTURE,
            "kernel": {
                "version": DECLARED_KERNEL_VERSION,
                "config_digest": kernel_digest
            },
            "network_driver": {
                "name": "netavark",
                "version": "1.14.1"
            },
            "isolation": {
                "network_namespace": "dedicated",
                "dedicated_network": true,
                "privileged": false,
                "host_network": false,
                "podman_socket_mount": false,
                "cap_net_admin": false,
                "rootfs_read_only": true,
                "user": "non_root",
                "ipv6_enabled": false,
                "default_route": false,
                "internet_route": false
            },
            "capabilities": [
                {"capability": "net.ipv4.ttl", "mode": "range", "bounds": {"min": 1, "max": 255}},
                {"capability": "net.ipv6.hop_limit", "mode": "unsupported", "bounds": null},
                {"capability": "net.tcp.timestamps", "mode": "enum", "bounds": {"allowed": [0, 1, 2]}},
                {"capability": "net.tcp.sack", "mode": "enum", "bounds": {"allowed": [false, true]}},
                {"capability": "net.tcp.window_scaling", "mode": "enum", "bounds": {"allowed": [false, true]}},
                {"capability": "net.interface.mtu", "mode": "exact", "bounds": {"value": 1500}},
                {"capability": "net.tcp.mss", "mode": "derived", "bounds": {"formula": "mtu_minus_40"}},
                {"capability": "net.tcp.initial_window", "mode": "calibrated", "bounds": {"min": 1024, "max": 65535}},
                {"capability": "net.tcp.window_scale_value", "mode": "calibrated", "bounds": {"min": 0, "max": 14}},
                {"capability": "net.tcp.option_order", "mode": "observed", "bounds": null},
                {"capability": "net.ipv4.ip_id", "mode": "observed", "bounds": null},
                {"capability": "net.tcp.isn", "mode": "observed", "bounds": null},
                {"capability": "net.tcp.quirks", "mode": "observed", "bounds": null},
                {"capability": "net.icmp.responses", "mode": "observed", "bounds": null},
                {"capability": "net.tcp.rst", "mode": "observed", "bounds": null}
            ]
        });
        Self::from_value(&value, schemas)
    }

    /// Valide et emballe un descripteur JSON arbitraire.
    pub fn from_value(value: &Value, schemas: &SchemaSet) -> Result<Self> {
        schemas.validate_backend_value(value)?;
        let Some(capabilities) = value.get("capabilities").and_then(Value::as_array) else {
            return Err(EngineError::new(
                "backend",
                "descripteur: table de capacites absente",
            ));
        };
        let mut seen: Vec<&str> = Vec::with_capacity(capabilities.len());
        for entry in capabilities {
            let Some(name) = entry.get("capability").and_then(Value::as_str) else {
                return Err(EngineError::new("backend", "capacite sans nom"));
            };
            if seen.contains(&name) {
                return Err(EngineError::new(
                    "backend",
                    format!("capacite dupliquee dans le descripteur: {name}"),
                ));
            }
            seen.push(name);
        }
        Ok(Self {
            value: value.clone(),
        })
    }

    /// Valeur JSON du descripteur.
    pub fn value(&self) -> &Value {
        &self.value
    }

    /// Type de backend declare.
    pub fn backend_type(&self) -> Option<&str> {
        self.value.get("backend_type").and_then(Value::as_str)
    }

    /// Verifie la compatibilite descripteur declare / profil resolu pour le
    /// backend exige et les capacites exigees (`required: true`).
    pub fn check_profile(&self, resolved: &ResolvedProfile) -> Result<()> {
        let expected_backend = backend_type_name(resolved.backend.backend_type);
        if self.backend_type() != Some(expected_backend) {
            return Err(EngineError::new(
                "backend",
                format!(
                    "type de backend declare {:?} incompatible avec le profil ({expected_backend})",
                    self.backend_type()
                ),
            ));
        }
        for capability in &resolved.capabilities {
            if !capability.required {
                continue;
            }
            self.check_required_capability(capability)?;
        }
        Ok(())
    }

    fn check_required_capability(&self, requirement: &Capability) -> Result<()> {
        let name = capability_name(requirement.capability);
        let Some(entry) = self.find_capability(&name) else {
            return Err(EngineError::new(
                "backend",
                format!("capacite requise absente du descripteur declare: {name}"),
            ));
        };
        let descriptor_mode = entry.get("mode").and_then(Value::as_str).unwrap_or("");
        let bounds = entry.get("bounds").unwrap_or(&Value::Null);
        if requirement.mode == CapabilityMode::Observed {
            return Ok(());
        }
        if requirement.mode == CapabilityMode::Unsupported {
            if descriptor_mode != "unsupported" {
                return Err(EngineError::new(
                    "backend",
                    format!(
                        "capacite {name}: le profil exige l'absence (unsupported), descripteur {descriptor_mode}"
                    ),
                ));
            }
            return Ok(());
        }
        if descriptor_mode == "unsupported" || descriptor_mode == "observed" {
            return Err(EngineError::new(
                "backend",
                format!(
                    "capacite requise {name}: mode descripteur {descriptor_mode} insuffisant pour {:?}",
                    requirement.mode
                ),
            ));
        }
        let target = match &requirement.target {
            wt_fingerprint::Nullable::Value(target) => target,
            wt_fingerprint::Nullable::Null => {
                return Err(EngineError::new(
                    "backend",
                    format!("capacite requise {name}: cible absente du profil"),
                ));
            }
        };
        let satisfied = match (requirement.mode, target) {
            (CapabilityMode::Exact, CapabilityTarget::Exact(exact)) => {
                exact_satisfied(descriptor_mode, bounds, &exact.value)
            }
            (CapabilityMode::Enum, CapabilityTarget::Enum(enum_target)) => {
                enum_satisfied(descriptor_mode, bounds, enum_target)
            }
            (CapabilityMode::Range, CapabilityTarget::Range(range)) => {
                range_satisfied(descriptor_mode, bounds, range)
            }
            (CapabilityMode::Derived, CapabilityTarget::Derived(derived)) => {
                descriptor_mode == "derived"
                    && bounds.get("formula").and_then(Value::as_str)
                        == Some(derived.formula.as_str())
            }
            (CapabilityMode::Calibrated, CapabilityTarget::Calibrated(calibrated)) => {
                calibrated_satisfied(descriptor_mode, bounds, calibrated)
            }
            _ => false,
        };
        if satisfied {
            Ok(())
        } else {
            Err(EngineError::new(
                "backend",
                format!(
                    "capacite requise {name} non couverte par le descripteur declare (mode {descriptor_mode})"
                ),
            ))
        }
    }

    fn find_capability(&self, name: &str) -> Option<&Value> {
        self.value
            .get("capabilities")
            .and_then(Value::as_array)?
            .iter()
            .find(|entry| entry.get("capability").and_then(Value::as_str) == Some(name))
    }
}

fn backend_type_name(backend: BackendType) -> &'static str {
    match backend {
        BackendType::PodmanContainer => "podman_container",
        BackendType::NativeProcess => "native_process",
        BackendType::Vm => "vm",
    }
}

/// Nom textuel du registre d'une capacite.
pub fn capability_name(name: CapabilityName) -> String {
    serde_json::to_value(name)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn capability_value_json(value: &CapabilityValue) -> Option<Value> {
    serde_json::to_value(value).ok()
}

fn exact_satisfied(descriptor_mode: &str, bounds: &Value, target: &CapabilityValue) -> bool {
    let Some(target_json) = capability_value_json(target) else {
        return false;
    };
    match descriptor_mode {
        "exact" => bounds.get("value") == Some(&target_json),
        "enum" => bounds
            .get("allowed")
            .and_then(Value::as_array)
            .is_some_and(|allowed| allowed.contains(&target_json)),
        "range" | "calibrated" => bounds_contains_integer(bounds, &target_json),
        _ => false,
    }
}

fn enum_satisfied(
    descriptor_mode: &str,
    bounds: &Value,
    target: &wt_fingerprint::EnumTarget,
) -> bool {
    let Some(target_json) = capability_value_json(&target.value) else {
        return false;
    };
    if !target
        .allowed
        .iter()
        .any(|value| capability_value_json(value).as_ref() == Some(&target_json))
    {
        return false;
    }
    match descriptor_mode {
        "enum" => {
            let Some(allowed) = bounds.get("allowed").and_then(Value::as_array) else {
                return false;
            };
            if !allowed.contains(&target_json) {
                return false;
            }
            target.allowed.iter().all(|value| {
                capability_value_json(value).is_some_and(|json| allowed.contains(&json))
            })
        }
        "exact" => bounds.get("value") == Some(&target_json),
        _ => false,
    }
}

fn range_satisfied(
    descriptor_mode: &str,
    bounds: &Value,
    target: &wt_fingerprint::RangeTarget,
) -> bool {
    if descriptor_mode != "range" {
        return false;
    }
    let (Some(min), Some(max)) = (
        bounds.get("min").and_then(Value::as_u64),
        bounds.get("max").and_then(Value::as_u64),
    ) else {
        return false;
    };
    let target_min = u64::from(target.min);
    let target_max = u64::from(target.max);
    let value = u64::from(target.value);
    min <= target_min && target_max <= max && min <= value && value <= max
}

fn calibrated_satisfied(
    descriptor_mode: &str,
    bounds: &Value,
    target: &wt_fingerprint::CalibratedTarget,
) -> bool {
    if descriptor_mode != "calibrated" {
        return false;
    }
    let CapabilityValue::Integer(value) = &target.value else {
        return false;
    };
    let (Some(min), Some(max)) = (
        bounds.get("min").and_then(Value::as_u64),
        bounds.get("max").and_then(Value::as_u64),
    ) else {
        return false;
    };
    let value_u64 = u64::from(*value);
    let tolerance = u64::from(target.tolerance);
    let low = value_u64.saturating_sub(tolerance);
    let high = value_u64.saturating_add(tolerance);
    // low <= value_u64 <= high est vrai par construction (soustraction et
    // addition saturees) ; seules les bornes du descripteur contraignent la
    // valeur et sa tolerance.
    min <= low && high <= max
}

fn bounds_contains_integer(bounds: &Value, value: &Value) -> bool {
    let Some(integer) = value.as_u64() else {
        return false;
    };
    let (Some(min), Some(max)) = (
        bounds.get("min").and_then(Value::as_u64),
        bounds.get("max").and_then(Value::as_u64),
    ) else {
        return false;
    };
    min <= integer && integer <= max
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use wt_fingerprint::{CalibratedTarget, DerivedTarget, EnumTarget, ExactTarget, Nullable};

    fn schema_set() -> SchemaSet {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schema");
        SchemaSet::load(&root).unwrap()
    }

    fn resolved_profile() -> ResolvedProfile {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let rule_value =
            crate::schema::read_bounded_json(&root.join("rules/WT-R-0001/rule.json"), "regle")
                .unwrap();
        let rule_pkg: wt_core::RulePackage = serde_json::from_value(rule_value).unwrap();
        let profile_text =
            std::fs::read_to_string(root.join("decoys/apache-2.4.49/profile.json")).unwrap();
        let profile = wt_fingerprint::DecoyProfile::from_json_str(&profile_text).unwrap();
        wt_fingerprint::resolve_profile(&profile, &[&rule_pkg]).unwrap()
    }

    #[test]
    fn declared_podman_descriptor_is_valid_and_covers_profile() {
        let schemas = schema_set();
        let descriptor = BackendDescriptor::declared_podman(&schemas).unwrap();
        let resolved = resolved_profile();
        descriptor.check_profile(&resolved).unwrap();
        assert_eq!(descriptor.backend_type(), Some("podman_container"));
        assert_eq!(
            descriptor.value()["isolation"]["internet_route"],
            Value::Bool(false)
        );
    }

    #[test]
    fn descriptor_rejects_invalid_schema() {
        let schemas = schema_set();
        let mut value = BackendDescriptor::declared_podman(&schemas)
            .unwrap()
            .value()
            .clone();
        value["isolation"]["privileged"] = Value::Bool(true);
        assert!(BackendDescriptor::from_value(&value, &schemas).is_err());
    }

    #[test]
    fn descriptor_rejects_duplicate_capability() {
        let schemas = schema_set();
        let mut value = BackendDescriptor::declared_podman(&schemas)
            .unwrap()
            .value()
            .clone();
        let caps = value["capabilities"].as_array_mut().unwrap();
        caps.push(json!({"capability": "net.tcp.sack", "mode": "enum", "bounds": {"allowed": [false, true]}}));
        assert!(BackendDescriptor::from_value(&value, &schemas).is_err());
    }

    #[test]
    fn profile_check_rejects_wrong_backend_type() {
        let schemas = schema_set();
        let descriptor = BackendDescriptor::declared_podman(&schemas).unwrap();
        let mut resolved = resolved_profile();
        resolved.backend.backend_type = BackendType::NativeProcess;
        let error = descriptor.check_profile(&resolved).unwrap_err();
        assert!(error.message.contains("incompatible"));
    }

    #[test]
    fn profile_check_rejects_missing_or_insufficient_capabilities() {
        let schemas = schema_set();
        let descriptor = BackendDescriptor::declared_podman(&schemas).unwrap();
        let resolved = resolved_profile();

        let mut reduced_value = descriptor.value().clone();
        if let Some(caps) = reduced_value
            .get_mut("capabilities")
            .and_then(Value::as_array_mut)
        {
            caps.retain(|entry| {
                entry.get("capability").and_then(Value::as_str) != Some("net.tcp.sack")
            });
        }
        let reduced = BackendDescriptor::from_value(&reduced_value, &schemas).unwrap();
        let missing = resolved.clone();
        assert!(reduced.check_profile(&missing).is_err());

        let mut unsupported = resolved.clone();
        for cap in &mut unsupported.capabilities {
            if cap.capability == CapabilityName::NetIpv4Ttl {
                cap.mode = CapabilityMode::Unsupported;
                cap.target = Nullable::Null;
            }
        }
        assert!(descriptor.check_profile(&unsupported).is_err());

        let mut narrowed = resolved.clone();
        for cap in &mut narrowed.capabilities {
            if let Nullable::Value(CapabilityTarget::Range(range)) = &mut cap.target
                && cap.capability == CapabilityName::NetIpv4Ttl
            {
                range.min = 0;
            }
        }
        assert!(descriptor.check_profile(&narrowed).is_err());

        let mut enum_gap = resolved.clone();
        for cap in &mut enum_gap.capabilities {
            if let Nullable::Value(CapabilityTarget::Enum(target)) = &mut cap.target
                && cap.capability == CapabilityName::NetTcpTimestamps
            {
                target.allowed.push(CapabilityValue::Integer(3));
            }
        }
        assert!(descriptor.check_profile(&enum_gap).is_err());
    }

    #[test]
    fn non_required_capability_gaps_are_ignored() {
        let schemas = schema_set();
        let descriptor = BackendDescriptor::declared_podman(&schemas).unwrap();
        let mut resolved = resolved_profile();
        for cap in &mut resolved.capabilities {
            cap.required = false;
        }
        descriptor.check_profile(&resolved).unwrap();
    }

    #[test]
    fn capability_helper_modes_behave() {
        let bounds = json!({"min": 1, "max": 255});
        assert!(bounds_contains_integer(&bounds, &json!(64)));
        assert!(!bounds_contains_integer(&bounds, &json!(0)));
        assert!(!bounds_contains_integer(&bounds, &json!("64")));
        assert!(exact_satisfied(
            "exact",
            &json!({"value": 1500}),
            &CapabilityValue::Integer(1500)
        ));
        assert!(!exact_satisfied(
            "exact",
            &json!({"value": 1500}),
            &CapabilityValue::Integer(1501)
        ));
        assert!(exact_satisfied(
            "enum",
            &json!({"allowed": [1, 2]}),
            &CapabilityValue::Integer(2)
        ));
        assert!(exact_satisfied(
            "range",
            &json!({"min": 1, "max": 3}),
            &CapabilityValue::Integer(2)
        ));
        assert!(!exact_satisfied(
            "observed",
            &Value::Null,
            &CapabilityValue::Integer(2)
        ));
    }

    #[test]
    fn enum_helper_checks_target_membership_and_descriptor_bounds() {
        let target = EnumTarget {
            value: CapabilityValue::Integer(2),
            allowed: vec![CapabilityValue::Integer(2)],
        };
        assert!(enum_satisfied("enum", &json!({"allowed": [2]}), &target));
        assert!(!enum_satisfied("enum", &json!({"allowed": [3]}), &target));
        assert!(!enum_satisfied("exact", &json!({"value": 3}), &target));
        assert!(!enum_satisfied("observed", &Value::Null, &target));

        let exact_mode = EnumTarget {
            value: CapabilityValue::Integer(2),
            allowed: vec![CapabilityValue::Integer(2)],
        };
        assert!(enum_satisfied("exact", &json!({"value": 2}), &exact_mode));
        assert!(!enum_satisfied("exact", &json!({"value": 3}), &exact_mode));

        let value_missing = EnumTarget {
            value: CapabilityValue::Integer(1),
            allowed: vec![CapabilityValue::Integer(2)],
        };
        assert!(!enum_satisfied(
            "enum",
            &json!({"allowed": [1, 2]}),
            &value_missing
        ));

        let extra_allowed = EnumTarget {
            value: CapabilityValue::Integer(2),
            allowed: vec![CapabilityValue::Integer(2), CapabilityValue::Integer(3)],
        };
        assert!(!enum_satisfied(
            "enum",
            &json!({"allowed": [2]}),
            &extra_allowed
        ));
        assert!(enum_satisfied(
            "enum",
            &json!({"allowed": [2, 3]}),
            &extra_allowed
        ));
        assert!(!enum_satisfied("enum", &json!({}), &extra_allowed));
    }

    #[test]
    fn calibrated_helper_checks_mode_bounds_and_saturation() {
        let target = CalibratedTarget {
            value: CapabilityValue::Integer(100),
            tolerance: 5,
            calibration_digest: "a".repeat(64),
        };
        assert!(calibrated_satisfied(
            "calibrated",
            &json!({"min": 95, "max": 105}),
            &target
        ));
        assert!(!calibrated_satisfied(
            "exact",
            &json!({"min": 95, "max": 105}),
            &target
        ));
        assert!(!calibrated_satisfied(
            "calibrated",
            &json!({"min": 96, "max": 105}),
            &target
        ));
        assert!(!calibrated_satisfied(
            "calibrated",
            &json!({"min": 95, "max": 104}),
            &target
        ));
        assert!(!calibrated_satisfied(
            "calibrated",
            &json!({"min": 95}),
            &target
        ));

        let zero = CalibratedTarget {
            value: CapabilityValue::Integer(100),
            tolerance: 0,
            calibration_digest: "b".repeat(64),
        };
        assert!(calibrated_satisfied(
            "calibrated",
            &json!({"min": 100, "max": 100}),
            &zero
        ));
        assert!(!calibrated_satisfied(
            "calibrated",
            &json!({"min": 100, "max": 99}),
            &zero
        ));

        let saturated = CalibratedTarget {
            value: CapabilityValue::Integer(1),
            tolerance: 5,
            calibration_digest: "c".repeat(64),
        };
        assert!(calibrated_satisfied(
            "calibrated",
            &json!({"min": 0, "max": 10}),
            &saturated
        ));

        let text = CalibratedTarget {
            value: CapabilityValue::Text("x".to_owned()),
            tolerance: 1,
            calibration_digest: "d".repeat(64),
        };
        assert!(!calibrated_satisfied(
            "calibrated",
            &json!({"min": 0, "max": 10}),
            &text
        ));
    }

    fn requirement(
        capability: CapabilityName,
        mode: CapabilityMode,
        target: CapabilityTarget,
    ) -> Capability {
        Capability {
            capability,
            mode,
            required: true,
            target: Nullable::Value(target),
            proof: Nullable::Null,
        }
    }

    #[test]
    fn required_exact_derived_and_calibrated_capabilities_are_checked() {
        let schemas = schema_set();
        let descriptor = BackendDescriptor::declared_podman(&schemas).unwrap();

        let exact = requirement(
            CapabilityName::NetInterfaceMtu,
            CapabilityMode::Exact,
            CapabilityTarget::Exact(ExactTarget {
                value: CapabilityValue::Integer(1500),
                tolerance: None,
            }),
        );
        descriptor.check_required_capability(&exact).unwrap();
        let exact_wrong = requirement(
            CapabilityName::NetInterfaceMtu,
            CapabilityMode::Exact,
            CapabilityTarget::Exact(ExactTarget {
                value: CapabilityValue::Integer(1501),
                tolerance: None,
            }),
        );
        assert!(descriptor.check_required_capability(&exact_wrong).is_err());

        let derived = requirement(
            CapabilityName::NetTcpMss,
            CapabilityMode::Derived,
            CapabilityTarget::Derived(DerivedTarget {
                formula: "mtu_minus_40".to_owned(),
            }),
        );
        descriptor.check_required_capability(&derived).unwrap();
        let derived_wrong = requirement(
            CapabilityName::NetTcpMss,
            CapabilityMode::Derived,
            CapabilityTarget::Derived(DerivedTarget {
                formula: "other".to_owned(),
            }),
        );
        assert!(
            descriptor
                .check_required_capability(&derived_wrong)
                .is_err()
        );

        let calibrated = requirement(
            CapabilityName::NetTcpInitialWindow,
            CapabilityMode::Calibrated,
            CapabilityTarget::Calibrated(CalibratedTarget {
                value: CapabilityValue::Integer(2048),
                tolerance: 0,
                calibration_digest: "e".repeat(64),
            }),
        );
        descriptor.check_required_capability(&calibrated).unwrap();
        let calibrated_low = requirement(
            CapabilityName::NetTcpInitialWindow,
            CapabilityMode::Calibrated,
            CapabilityTarget::Calibrated(CalibratedTarget {
                value: CapabilityValue::Integer(1023),
                tolerance: 1,
                calibration_digest: "f".repeat(64),
            }),
        );
        assert!(
            descriptor
                .check_required_capability(&calibrated_low)
                .is_err()
        );
    }

    #[test]
    fn required_exact_capability_rejects_observed_and_unsupported_descriptor_modes() {
        let schemas = schema_set();
        let descriptor = BackendDescriptor::declared_podman(&schemas).unwrap();
        let exact = requirement(
            CapabilityName::NetInterfaceMtu,
            CapabilityMode::Exact,
            CapabilityTarget::Exact(ExactTarget {
                value: CapabilityValue::Integer(1500),
                tolerance: None,
            }),
        );
        for mode in ["observed", "unsupported"] {
            let mut value = descriptor.value().clone();
            if let Some(capabilities) = value.get_mut("capabilities").and_then(Value::as_array_mut)
            {
                for entry in capabilities {
                    if entry.get("capability").and_then(Value::as_str) == Some("net.interface.mtu")
                        && let Some(object) = entry.as_object_mut()
                    {
                        object.insert("mode".to_owned(), json!(mode));
                        object.insert("bounds".to_owned(), Value::Null);
                    }
                }
            }
            let descriptor = BackendDescriptor::from_value(&value, &schemas).unwrap();
            let error = descriptor.check_required_capability(&exact).unwrap_err();
            assert!(
                error.message.contains("mode descripteur") && error.message.contains("insuffisant"),
                "{mode}: {}",
                error.message
            );
        }
    }
}
