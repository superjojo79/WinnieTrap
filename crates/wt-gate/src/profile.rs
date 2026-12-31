//! Coherence profil de leurre / regle / descripteur de backend (ADR-0004 D16).

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use jsonschema::Validator;
use serde::Serialize;
use serde_json::Value;
use wt_core::{FidelityTarget, RulePackage};
use wt_fingerprint::{
    BackendType, Capability, CapabilityMode, CapabilityTarget, CapabilityValue, DecoyProfile,
    Nullable, resolve_profile,
};

use crate::error::Diagnostic;
use crate::json_strict::parse_strict_file;
use crate::schema::validate_value;
use crate::semantic::fidelity_above_not_claimed;

/// Resultat de verification d'un profil de leurre.
#[derive(Debug, Clone, Serialize)]
pub struct ProfileCheck {
    /// Chemin relatif du profil.
    pub path: String,
    /// Identifiant du profil.
    pub profile_id: String,
    /// Identifiant du leurre.
    pub decoy_id: String,
    /// Schema valide.
    pub schema_valid: bool,
    /// Empreinte canonique du profil resolu.
    pub resolved_digest: Option<String>,
    /// Nom d'hote du profil.
    pub hostname: Option<String>,
    /// Port du profil.
    pub port: Option<u16>,
    /// Cible de fidelite.
    pub fidelity_target: Option<String>,
    /// Type de backend requis.
    pub backend_type: Option<String>,
    /// Statut global.
    pub ok: bool,
    /// Diagnostics.
    pub diagnostics: Vec<Diagnostic>,
}

/// Capacite d'un descripteur de backend (apres validation de schema).
#[derive(Debug, Clone)]
pub struct DescriptorCapability {
    /// Mode annonce.
    pub mode: String,
    /// Bornes JSON brutes.
    pub bounds: Value,
}

/// Descripteur de backend valide.
#[derive(Debug, Clone)]
pub struct DescriptorData {
    /// Type de backend.
    pub backend_type: String,
    /// Identifiant de backend.
    pub backend_id: String,
    /// Capacites par nom.
    pub capabilities: BTreeMap<String, DescriptorCapability>,
    /// Valeur JSON complete.
    pub raw: Value,
}

/// Resultat de verification d'un descripteur.
#[derive(Debug, Clone, Serialize)]
pub struct DescriptorCheck {
    /// Chemin du descripteur.
    pub path: String,
    /// Validite du schema.
    pub schema_valid: bool,
    /// Identifiant backend.
    pub backend_id: Option<String>,
    /// Type backend.
    pub backend_type: Option<String>,
    /// Statut global.
    pub ok: bool,
    /// Diagnostics.
    pub diagnostics: Vec<Diagnostic>,
    #[serde(skip)]
    /// Donnees extraites si valide.
    pub data: Option<DescriptorData>,
}

pub(crate) fn fidelity_name(target: FidelityTarget) -> String {
    serde_json::to_value(target)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

pub(crate) fn backend_name(backend: BackendType) -> String {
    serde_json::to_value(backend)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

pub(crate) fn cap_name<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

pub(crate) fn cap_value_json(value: &CapabilityValue) -> Value {
    serde_json::to_value(value).unwrap_or(Value::Null)
}

/// Decouvre les profils de leurre qui citent la regle.
pub fn discover_profiles(repo_root: &Path, rule_id: &str) -> Vec<PathBuf> {
    let decoys_dir = repo_root.join("decoys");
    let Ok(entries) = fs::read_dir(&decoys_dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let profile_path = entry.path().join("profile.json");
        if !profile_path.is_file() {
            continue;
        }
        let Ok(bytes) = fs::read(&profile_path) else {
            continue;
        };
        match crate::json_strict::parse_strict_bytes(&bytes, &profile_path.to_string_lossy()) {
            Ok(value) => {
                let cites = value
                    .get("rules")
                    .and_then(Value::as_array)
                    .is_some_and(|rules| {
                        rules
                            .iter()
                            .any(|rule| rule.get("id").and_then(Value::as_str) == Some(rule_id))
                    });
                if cites {
                    found.push(profile_path);
                }
            }
            Err(_) => {
                let lossy = String::from_utf8_lossy(&bytes);
                if lossy.contains(rule_id) {
                    found.push(profile_path);
                }
            }
        }
    }
    found.sort();
    found
}

pub(crate) fn relative_label(repo_root: &Path, path: &Path) -> String {
    path.strip_prefix(repo_root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

pub(crate) fn is_documentation_address(address: &str) -> bool {
    let Ok(ip) = address.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let first = octets.first().copied().unwrap_or(0);
            let second = octets.get(1).copied().unwrap_or(0);
            let third = octets.get(2).copied().unwrap_or(0);
            (first == 192 && second == 0 && third == 2)
                || (first == 198 && second == 51 && third == 100)
                || (first == 203 && second == 0 && third == 113)
        }
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            segments.first().copied() == Some(0x2001) && segments.get(1).copied() == Some(0x0db8)
        }
    }
}

pub(crate) fn validate_capability_semantics(
    index: usize,
    capability: &Capability,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let path = format!("capabilities[{index}]");
    match (capability.mode, &capability.target) {
        (CapabilityMode::Range, Nullable::Value(CapabilityTarget::Range(range))) => {
            if range.min > range.max {
                diagnostics.push(
                    Diagnostic::new(
                        "E_PROFILE_INCOHERENT",
                        format!("{path}.target"),
                        "bornes de capacite range inversees (min > max)",
                    )
                    .with_values(
                        Some(&format!("{}..={}", range.min, range.max)),
                        Some("min > max"),
                    ),
                );
            }
            if range.value < range.min || range.value > range.max {
                diagnostics.push(
                    Diagnostic::new(
                        "E_PROFILE_INCOHERENT",
                        format!("{path}.target.value"),
                        "valeur cible hors de l'intervalle declare",
                    )
                    .with_values(
                        Some(&format!("{}..={}", range.min, range.max)),
                        Some(&range.value.to_string()),
                    ),
                );
            }
        }
        (CapabilityMode::Enum, Nullable::Value(CapabilityTarget::Enum(enumeration))) => {
            if !enumeration.allowed.is_empty() && !enumeration.allowed.contains(&enumeration.value)
            {
                diagnostics.push(
                    Diagnostic::new(
                        "E_PROFILE_INCOHERENT",
                        format!("{path}.target.value"),
                        "valeur cible hors de l'enumeration declaree",
                    )
                    .with_values(Some("valeur dans allowed"), Some("valeur absente")),
                );
            }
        }
        (CapabilityMode::Calibrated, Nullable::Value(CapabilityTarget::Calibrated(target))) => {
            if matches!(capability.proof, Nullable::Null) {
                diagnostics.push(
                    Diagnostic::new(
                        "E_CALIBRATION_STALE",
                        format!("{path}.proof"),
                        "capacite calibrated sans preuve de calibration",
                    )
                    .with_values(Some("preuve de calibration"), Some("null")),
                );
            } else {
                diagnostics.push(
                    Diagnostic::new(
                        "E_CALIBRATION_STALE",
                        format!("{path}.proof"),
                        "aucun rapport de calibration frais ne permet une capacite calibrated en M0",
                    )
                    .with_values(
                        Some(&format!("calibration_digest {}", target.calibration_digest)),
                        Some("aucun rapport frais"),
                    ),
                );
            }
        }
        (CapabilityMode::Calibrated, _) => {
            if matches!(capability.proof, Nullable::Null) {
                diagnostics.push(
                    Diagnostic::new(
                        "E_CALIBRATION_STALE",
                        format!("{path}.proof"),
                        "capacite calibrated sans preuve de calibration",
                    )
                    .with_values(Some("preuve de calibration"), Some("null")),
                );
            }
        }
        (CapabilityMode::Observed, Nullable::Null)
        | (CapabilityMode::Unsupported, Nullable::Null)
            if capability.required =>
        {
            diagnostics.push(
                Diagnostic::new(
                    "E_PROFILE_INCOHERENT",
                    format!("{path}.required"),
                    "capacite observed/unsupported ne peut etre requise",
                )
                .with_values(Some("required=false"), Some("required=true")),
            );
        }
        _ => {}
    }
}

pub(crate) fn validate_profile_semantics(
    repo_root: &Path,
    profile_path: &Path,
    profile: &DecoyProfile,
    rule: &RulePackage,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let folder = profile_path
        .parent()
        .and_then(Path::file_name)
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    if folder != profile.decoy_id {
        diagnostics.push(
            Diagnostic::new(
                "E_PROFILE_INCOHERENT",
                "decoy_id",
                "le dossier du profil doit correspondre a decoy_id",
            )
            .with_values(Some(&folder), Some(&profile.decoy_id)),
        );
    }
    if profile.rules.len() != 1 {
        diagnostics.push(
            Diagnostic::new(
                "E_PROFILE_INCOHERENT",
                "rules",
                "le profil doit referencer exactement la regle fournie",
            )
            .with_values(Some("1 reference"), Some(&profile.rules.len().to_string())),
        );
    }
    let mut seen_rules = std::collections::BTreeSet::new();
    for (index, rule_ref) in profile.rules.iter().enumerate() {
        if !seen_rules.insert(rule_ref.id.clone()) {
            diagnostics.push(Diagnostic::new(
                "E_PROFILE_INCOHERENT",
                format!("rules[{index}].id"),
                "reference de regle dupliquee",
            ));
        }
        if rule_ref.id != rule.rule_id() {
            diagnostics.push(
                Diagnostic::new(
                    "E_PROFILE_INCOHERENT",
                    format!("rules[{index}].id"),
                    "le profil reference une autre regle",
                )
                .with_values(Some(rule.rule_id()), Some(&rule_ref.id)),
            );
        }
        if rule_ref.version != rule.rule_version() {
            diagnostics.push(
                Diagnostic::new(
                    "E_PROFILE_INCOHERENT",
                    format!("rules[{index}].version"),
                    "version de regle incoherente entre profil et regle",
                )
                .with_values(Some(rule.rule_version()), Some(&rule_ref.version)),
            );
        }
        let schema_ref = serde_json::to_value(rule_ref.rule_schema)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        if schema_ref != "wt.rule/0.1" || rule.rule_schema != "wt.rule/0.1" {
            diagnostics.push(
                Diagnostic::new(
                    "E_PROFILE_INCOHERENT",
                    format!("rules[{index}].rule_schema"),
                    "schema de regle different de wt.rule/0.1",
                )
                .with_values(Some("wt.rule/0.1"), Some(&schema_ref)),
            );
        }
        let expected_artifact = format!("rules/{}/rule.json", rule.rule_id());
        let normalized = rule_ref.artifact.replace('\\', "/");
        if normalized != expected_artifact {
            diagnostics.push(
                Diagnostic::new(
                    "E_PROFILE_INCOHERENT",
                    format!("rules[{index}].artifact"),
                    "chemin d'artefact de regle incoherent",
                )
                .with_values(Some(&expected_artifact), Some(&rule_ref.artifact)),
            );
        }
    }
    if profile.fidelity.target != rule.manifest.fidelity.target {
        diagnostics.push(
            Diagnostic::new(
                "E_PROFILE_INCOHERENT",
                "fidelity.target",
                "fidelity.target du profil different de celui de la regle",
            )
            .with_values(
                Some(&fidelity_name(rule.manifest.fidelity.target)),
                Some(&fidelity_name(profile.fidelity.target)),
            ),
        );
    }
    if fidelity_above_not_claimed(rule.manifest.fidelity.target) {
        diagnostics.push(
            Diagnostic::new(
                "E_CALIBRATION_STALE",
                "manifest.fidelity.target",
                "aucun rapport de calibration frais: cible superieure a not_claimed refusee",
            )
            .with_values(
                Some(&fidelity_name(rule.manifest.fidelity.target)),
                Some("not_claimed"),
            ),
        );
    }
    if fidelity_above_not_claimed(profile.fidelity.target) {
        diagnostics.push(
            Diagnostic::new(
                "E_CALIBRATION_STALE",
                "fidelity.target",
                "aucun rapport de calibration frais: cible du profil superieure a not_claimed refusee",
            )
            .with_values(
                Some(&fidelity_name(profile.fidelity.target)),
                Some("not_claimed"),
            ),
        );
    }
    if profile.environment_markers.hostname.trim().is_empty() {
        diagnostics.push(Diagnostic::new(
            "E_PROFILE_INCOHERENT",
            "environment_markers.hostname",
            "nom d'hote vide",
        ));
    }
    if !is_documentation_address(&profile.environment_markers.address) {
        diagnostics.push(
            Diagnostic::new(
                "E_PROFILE_INCOHERENT",
                "environment_markers.address",
                "adresse doit appartenir aux plages documentaires fictives",
            )
            .with_values(
                Some("192.0.2.0/24 ou 198.51.100.0/24 ou 203.0.113.0/24 ou 2001:db8::/32"),
                Some(&profile.environment_markers.address),
            ),
        );
    }
    for (index, neighbour) in profile.environment_markers.neighbours.iter().enumerate() {
        if !is_documentation_address(&neighbour.address) {
            diagnostics.push(Diagnostic::new(
                "E_PROFILE_INCOHERENT",
                format!("environment_markers.neighbours[{index}].address"),
                "adresse de voisin hors plage documentaire",
            ));
        }
    }
    let mut seen_caps = std::collections::BTreeSet::new();
    for (index, capability) in profile.capabilities.iter().enumerate() {
        let name = cap_name(&capability.capability);
        if !seen_caps.insert(name.clone()) {
            diagnostics.push(Diagnostic::new(
                "E_PROFILE_INCOHERENT",
                format!("capabilities[{index}].capability"),
                format!("capacite dupliquee: {name}"),
            ));
        }
        validate_capability_semantics(index, capability, diagnostics);
    }
    let _ = repo_root;
}

pub(crate) fn parse_descriptor_data(value: &Value) -> Option<DescriptorData> {
    let object = value.as_object()?;
    let backend_type = object.get("backend_type")?.as_str()?.to_owned();
    let backend_id = object.get("backend_id")?.as_str()?.to_owned();
    let caps = object.get("capabilities")?.as_array()?;
    let mut capabilities = BTreeMap::new();
    for cap in caps {
        let cap_obj = cap.as_object()?;
        let name = cap_obj.get("capability")?.as_str()?.to_owned();
        let mode = cap_obj.get("mode")?.as_str()?.to_owned();
        let bounds = cap_obj.get("bounds").cloned().unwrap_or(Value::Null);
        capabilities.insert(name, DescriptorCapability { mode, bounds });
    }
    Some(DescriptorData {
        backend_type,
        backend_id,
        capabilities,
        raw: value.clone(),
    })
}

pub(crate) fn check_descriptor_semantics(data: &DescriptorData) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let caps = data
        .raw
        .get("capabilities")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut seen = std::collections::BTreeSet::new();
    for (index, cap) in caps.iter().enumerate() {
        let path = format!("capabilities[{index}]");
        let Some(name) = cap.get("capability").and_then(Value::as_str) else {
            continue;
        };
        if !seen.insert(name.to_owned()) {
            out.push(Diagnostic::new(
                "E_PROFILE_INCOHERENT",
                format!("{path}.capability"),
                format!("capacite de descripteur dupliquee: {name}"),
            ));
        }
        let mode = cap.get("mode").and_then(Value::as_str).unwrap_or("");
        let bounds = cap.get("bounds").unwrap_or(&Value::Null);
        if matches!(mode, "range" | "calibrated") {
            let min = bounds.get("min").and_then(Value::as_u64);
            let max = bounds.get("max").and_then(Value::as_u64);
            if let (Some(min), Some(max)) = (min, max)
                && min > max
            {
                out.push(
                    Diagnostic::new(
                        "E_BACKEND_CAPABILITY_RANGE",
                        format!("{path}.bounds"),
                        format!("bornes du descripteur inversees pour {name} (min > max)"),
                    )
                    .with_values(Some("min <= max"), Some(&format!("{min} > {max}"))),
                );
            }
        }
    }
    out
}

/// Charge, valide et analyse un descripteur de backend.
pub fn load_descriptor(path: &Path, label: &str, validator: &Validator) -> DescriptorCheck {
    let mut diagnostics = Vec::new();
    let value = match parse_strict_file(path, label) {
        Ok(value) => value,
        Err(diagnostic) => {
            diagnostics.push(diagnostic);
            return DescriptorCheck {
                path: label.to_owned(),
                schema_valid: false,
                backend_id: None,
                backend_type: None,
                ok: false,
                diagnostics,
                data: None,
            };
        }
    };
    let schema_errors = validate_value(validator, &value);
    let schema_valid = schema_errors.is_empty();
    diagnostics.extend(schema_errors);
    if !schema_valid {
        return DescriptorCheck {
            path: label.to_owned(),
            schema_valid,
            backend_id: None,
            backend_type: None,
            ok: false,
            diagnostics,
            data: None,
        };
    }
    let Some(data) = parse_descriptor_data(&value) else {
        diagnostics.push(Diagnostic::new(
            "E_PROFILE_INCOHERENT",
            label,
            "descripteur valide mais champs obligatoires illisibles",
        ));
        return DescriptorCheck {
            path: label.to_owned(),
            schema_valid,
            backend_id: None,
            backend_type: None,
            ok: false,
            diagnostics,
            data: None,
        };
    };
    diagnostics.extend(check_descriptor_semantics(&data));
    let ok = diagnostics.is_empty();
    DescriptorCheck {
        path: label.to_owned(),
        schema_valid,
        backend_id: Some(data.backend_id.clone()),
        backend_type: Some(data.backend_type.clone()),
        ok,
        diagnostics,
        data: Some(data),
    }
}

pub(crate) fn value_equals(a: &Value, b: &Value) -> bool {
    a == b
}

pub(crate) fn bounds_allowed_contains(bounds: &Value, value: &Value) -> bool {
    bounds
        .get("allowed")
        .and_then(Value::as_array)
        .is_some_and(|allowed| allowed.iter().any(|item| value_equals(item, value)))
}

pub(crate) fn bounds_allowed_covers(bounds: &Value, required: &[CapabilityValue]) -> bool {
    let Some(allowed) = bounds.get("allowed").and_then(Value::as_array) else {
        return false;
    };
    required.iter().all(|value| {
        let json = cap_value_json(value);
        allowed.iter().any(|item| value_equals(item, &json))
    })
}

pub(crate) fn bounds_range(bounds: &Value) -> Option<(u32, u32)> {
    let min = bounds
        .get("min")?
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())?;
    let max = bounds
        .get("max")?
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())?;
    Some((min, max))
}

pub(crate) fn compare_capability(
    profile: &DecoyProfile,
    index: usize,
    capability: &Capability,
    descriptor: &DescriptorData,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let name = cap_name(&capability.capability);
    let path = format!("capabilities[{name}]");
    let Some(desc_cap) = descriptor.capabilities.get(&name) else {
        if capability.required {
            diagnostics.push(
                Diagnostic::new(
                    "E_BACKEND_CAPABILITY_MISSING",
                    &path,
                    format!("capacite requise absente du descripteur: {name}"),
                )
                .with_values(Some(&cap_name(&capability.mode)), Some("absente")),
            );
        }
        return;
    };
    if !capability.required {
        return;
    }
    let required_mode = cap_name(&capability.mode);
    let announced_mode = desc_cap.mode.clone();
    let required_label = format!("{required_mode} (profil {})", profile.profile_id);
    let mode_compatible = match capability.mode {
        CapabilityMode::Exact => announced_mode == "exact",
        CapabilityMode::Enum => announced_mode == "enum",
        CapabilityMode::Range => announced_mode == "range",
        CapabilityMode::Derived => announced_mode == "derived",
        CapabilityMode::Calibrated => announced_mode == "calibrated",
        CapabilityMode::Observed | CapabilityMode::Unsupported => true,
    };
    if !mode_compatible {
        let detail = if capability.mode == CapabilityMode::Exact && announced_mode == "observed" {
            "observed ne satisfait jamais exact"
        } else {
            "mode annonce incompatible avec le mode requis"
        };
        diagnostics.push(
            Diagnostic::new(
                "E_BACKEND_CAPABILITY_RANGE",
                format!("{path}.mode"),
                format!("{detail} pour {name}"),
            )
            .with_values(Some(&required_label), Some(&announced_mode)),
        );
        return;
    }
    match (capability.mode, &capability.target) {
        (CapabilityMode::Exact, Nullable::Value(CapabilityTarget::Exact(target))) => {
            let required = cap_value_json(&target.value);
            let announced = desc_cap.bounds.get("value").cloned().unwrap_or(Value::Null);
            let within_tolerance = match (&target.value, announced.as_u64(), target.tolerance) {
                (CapabilityValue::Integer(actual), Some(announced_int), Some(tolerance)) => {
                    let diff = actual.abs_diff(u32::try_from(announced_int).unwrap_or(u32::MAX));
                    diff <= tolerance
                }
                _ => false,
            };
            if !value_equals(&required, &announced) && !within_tolerance {
                diagnostics.push(
                    Diagnostic::new(
                        "E_BACKEND_CAPABILITY_RANGE",
                        format!("{path}.bounds.value"),
                        format!("valeur exacte annoncee differente pour {name}"),
                    )
                    .with_values(Some(&required.to_string()), Some(&announced.to_string())),
                );
            }
        }
        (CapabilityMode::Enum, Nullable::Value(CapabilityTarget::Enum(target))) => {
            let required = cap_value_json(&target.value);
            let contains_value = bounds_allowed_contains(&desc_cap.bounds, &required);
            let covers_allowed = bounds_allowed_covers(&desc_cap.bounds, &target.allowed);
            if !contains_value || !covers_allowed {
                diagnostics.push(
                    Diagnostic::new(
                        "E_BACKEND_CAPABILITY_RANGE",
                        format!("{path}.bounds.allowed"),
                        format!("enumeration annoncee ne couvre pas l'exigence pour {name}"),
                    )
                    .with_values(
                        Some(&format!("valeur {required} dans allowed")),
                        Some(&desc_cap.bounds.to_string()),
                    ),
                );
            }
        }
        (CapabilityMode::Range, Nullable::Value(CapabilityTarget::Range(target))) => {
            let Some((min, max)) = bounds_range(&desc_cap.bounds) else {
                diagnostics.push(
                    Diagnostic::new(
                        "E_BACKEND_CAPABILITY_RANGE",
                        format!("{path}.bounds"),
                        format!("bornes range illisibles pour {name}"),
                    )
                    .with_values(Some("bornes {min,max}"), Some(&desc_cap.bounds.to_string())),
                );
                return;
            };
            if min > target.min || max < target.max || target.value < min || target.value > max {
                diagnostics.push(
                    Diagnostic::new(
                        "E_BACKEND_CAPABILITY_RANGE",
                        format!("{path}.bounds"),
                        format!("intervalle annonce ne couvre pas l'exigence pour {name}"),
                    )
                    .with_values(
                        Some(&format!(
                            "{}..={} (valeur {})",
                            target.min, target.max, target.value
                        )),
                        Some(&format!("{min}..={max}")),
                    ),
                );
            }
        }
        (CapabilityMode::Derived, Nullable::Value(CapabilityTarget::Derived(target))) => {
            let announced_formula = desc_cap
                .bounds
                .get("formula")
                .and_then(Value::as_str)
                .unwrap_or("");
            if announced_formula != target.formula {
                diagnostics.push(
                    Diagnostic::new(
                        "E_BACKEND_CAPABILITY_RANGE",
                        format!("{path}.bounds.formula"),
                        format!("formule derivee differente pour {name}"),
                    )
                    .with_values(Some(&target.formula), Some(announced_formula)),
                );
            }
        }
        (CapabilityMode::Calibrated, Nullable::Value(CapabilityTarget::Calibrated(target))) => {
            let required_value = match &target.value {
                CapabilityValue::Integer(v) => Some(*v),
                _ => None,
            };
            let Some((min, max)) = bounds_range(&desc_cap.bounds) else {
                diagnostics.push(
                    Diagnostic::new(
                        "E_BACKEND_CAPABILITY_RANGE",
                        format!("{path}.bounds"),
                        format!("bornes calibrees illisibles pour {name}"),
                    )
                    .with_values(Some("bornes {min,max}"), Some(&desc_cap.bounds.to_string())),
                );
                return;
            };
            if let Some(value) = required_value {
                let low = value.saturating_sub(target.tolerance);
                let high = value.saturating_add(target.tolerance);
                if low < min || high > max {
                    diagnostics.push(
                        Diagnostic::new(
                            "E_BACKEND_CAPABILITY_RANGE",
                            format!("{path}.bounds"),
                            format!("valeurs calibrees hors bornes du descripteur pour {name}"),
                        )
                        .with_values(
                            Some(&format!("{low}..={high}")),
                            Some(&format!("{min}..={max}")),
                        ),
                    );
                }
            }
        }
        _ => {}
    }
    let _ = index;
}

/// Verifie un profil de leurre contre le schema, la regle et le descripteur.
pub fn check_profile(
    repo_root: &Path,
    profile_path: &Path,
    rule: &RulePackage,
    profile_validator: &Validator,
    descriptor: Option<&DescriptorData>,
) -> ProfileCheck {
    let label = relative_label(repo_root, profile_path);
    let mut diagnostics = Vec::new();
    let value = match parse_strict_file(profile_path, &label) {
        Ok(value) => value,
        Err(diagnostic) => {
            diagnostics.push(diagnostic);
            return ProfileCheck {
                path: label,
                profile_id: String::new(),
                decoy_id: String::new(),
                schema_valid: false,
                resolved_digest: None,
                hostname: None,
                port: None,
                fidelity_target: None,
                backend_type: None,
                ok: false,
                diagnostics,
            };
        }
    };
    let schema_errors = validate_value(profile_validator, &value);
    let schema_valid = schema_errors.is_empty();
    diagnostics.extend(schema_errors);
    if !schema_valid {
        return ProfileCheck {
            path: label,
            profile_id: String::new(),
            decoy_id: String::new(),
            schema_valid,
            resolved_digest: None,
            hostname: None,
            port: None,
            fidelity_target: None,
            backend_type: None,
            ok: false,
            diagnostics,
        };
    }
    let raw_text = match fs::read_to_string(profile_path) {
        Ok(text) => text,
        Err(error) => {
            diagnostics.push(Diagnostic::new(
                "E_IO",
                &label,
                format!("lecture texte impossible: {error}"),
            ));
            return ProfileCheck {
                path: label,
                profile_id: String::new(),
                decoy_id: String::new(),
                schema_valid,
                resolved_digest: None,
                hostname: None,
                port: None,
                fidelity_target: None,
                backend_type: None,
                ok: false,
                diagnostics,
            };
        }
    };
    let profile = match DecoyProfile::from_json_str(&raw_text) {
        Ok(profile) => profile,
        Err(error) => {
            diagnostics.push(Diagnostic::new(
                "E_PROFILE_INCOHERENT",
                &label,
                format!("profil illisible par wt-fingerprint: {error}"),
            ));
            return ProfileCheck {
                path: label,
                profile_id: String::new(),
                decoy_id: String::new(),
                schema_valid,
                resolved_digest: None,
                hostname: None,
                port: None,
                fidelity_target: None,
                backend_type: None,
                ok: false,
                diagnostics,
            };
        }
    };
    let profile_id = profile.profile_id.clone();
    let decoy_id = profile.decoy_id.clone();
    let fidelity_target = fidelity_name(profile.fidelity.target);
    let backend_type = backend_name(profile.backend.backend_type);
    validate_profile_semantics(repo_root, profile_path, &profile, rule, &mut diagnostics);
    if let Some(descriptor) = descriptor {
        if descriptor.backend_type != backend_type {
            diagnostics.push(
                Diagnostic::new(
                    "E_PROFILE_INCOHERENT",
                    "backend.type",
                    "type de backend du descripteur different de celui du profil",
                )
                .with_values(Some(&backend_type), Some(&descriptor.backend_type)),
            );
        }
        for (index, capability) in profile.capabilities.iter().enumerate() {
            compare_capability(&profile, index, capability, descriptor, &mut diagnostics);
        }
    }
    match resolve_profile(&profile, &[rule]) {
        Ok(resolved) => {
            let digest = resolved.digest().ok();
            if digest.is_none() {
                diagnostics.push(Diagnostic::new(
                    "E_PROFILE_INCOHERENT",
                    &label,
                    "digest du profil resolu impossible",
                ));
            }
            let ok = diagnostics.is_empty();
            ProfileCheck {
                path: label,
                profile_id,
                decoy_id,
                schema_valid,
                resolved_digest: digest,
                hostname: Some(resolved.environment_markers.hostname.clone()),
                port: Some(resolved.environment_markers.port.get()),
                fidelity_target: Some(fidelity_target),
                backend_type: Some(backend_type),
                ok,
                diagnostics,
            }
        }
        Err(error) => {
            diagnostics.push(Diagnostic::new(
                "E_PROFILE_INCOHERENT",
                &label,
                format!("resolution wt-fingerprint refusee: {error}"),
            ));
            ProfileCheck {
                path: label,
                profile_id,
                decoy_id,
                schema_valid,
                resolved_digest: None,
                hostname: None,
                port: None,
                fidelity_target: Some(fidelity_target),
                backend_type: Some(backend_type),
                ok: false,
                diagnostics,
            }
        }
    }
}

/// Extrait un nom d'hote/port d'environnement par defaut deterministe.
pub fn environment_from_profiles(checks: &[ProfileCheck]) -> (String, u16) {
    for check in checks {
        if let (Some(hostname), Some(port)) = (&check.hostname, check.port) {
            return (hostname.clone(), port);
        }
    }
    ("localhost".to_owned(), 80u16)
}
