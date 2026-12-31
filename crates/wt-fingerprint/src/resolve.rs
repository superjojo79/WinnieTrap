//! Composition `regle -> leurre` et production du `ResolvedProfile` canonique.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;
use wt_core::{
    ErrorPage, Header, HttpMethod, RulePackage, canonical_profile_digest, canonicalize_json,
    sha256_hex,
};

use crate::error::{ProfileError, ResourceError};
use crate::profile::{
    Backend, Capability, CapabilityMode, CapabilityName, CapabilityTarget, DecoyProfile,
    EnvironmentMarkers, Fidelity, Latency, LatencyMode, Nullable, ProfileFormat,
    RULE_SCHEMA_FORMAT, RuleRef,
};
use crate::resources::decode_static_body;

/// Marqueurs produit extraits d'une regle emulate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProductMarkers {
    /// Identifiant de la regle source.
    pub rule_id: String,
    /// En-tete `Server` declare par la regle.
    pub server_header: String,
    /// En-tetes par defaut ordonnes.
    pub default_headers: Vec<Header>,
    /// Methodes autorisees.
    pub allowed_methods: Vec<HttpMethod>,
    /// Pages d'erreur par statut.
    pub error_pages: BTreeMap<String, ErrorPage>,
    /// Chaines de version.
    pub version_strings: Vec<String>,
    /// Ressources par defaut reduites a leur SHA-256 de corps.
    pub default_resources: Vec<ResourceMarker>,
}

/// Empreinte d'une ressource par defaut (corps decode hashe).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResourceMarker {
    /// Chemin exact.
    pub path: String,
    /// Type de contenu.
    pub content_type: String,
    /// SHA-256 hexadecimal minuscule du corps decode.
    pub body_sha256: String,
}

/// Profil resolu, pret pour la canonicalisation et le digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedProfile {
    /// Format du profil source (`wt.decoy-profile/0.1`).
    pub profile_format: ProfileFormat,
    /// Identifiant du profil.
    pub profile_id: String,
    /// Version du profil.
    pub profile_version: String,
    /// Identifiant du leurre.
    pub decoy_id: String,
    /// Description optionnelle du profil.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// References des regles emulees, dans l'ordre du profil.
    pub rules: Vec<RuleRef>,
    /// Cible de fidelite declarative.
    pub fidelity: Fidelity,
    /// Backend requis.
    pub backend: Backend,
    /// Marqueurs d'environnement du leurre.
    pub environment_markers: EnvironmentMarkers,
    /// Capacites declarees.
    pub capabilities: Vec<Capability>,
    /// Ecarts assumes.
    pub accepted_gaps: Vec<String>,
    /// Marqueurs produit, alignes sur `rules` (meme ordre).
    pub product_markers: Vec<ProductMarkers>,
}

impl ResolvedProfile {
    /// Valeur JSON du profil resolu (cles d'objets triees par `serde_json`).
    pub fn to_json_value(&self) -> Result<Value, ProfileError> {
        serde_json::to_value(self).map_err(|error| ProfileError::Canonical(error.to_string()))
    }

    /// Forme canonique (sous-ensemble RFC 8785 de `wt-core`).
    pub fn to_canonical_json(&self) -> Result<String, ProfileError> {
        let value = self.to_json_value()?;
        canonicalize_json(&value).map_err(|error| ProfileError::Canonical(error.to_string()))
    }

    /// Digest SHA-256 hexadecimal minuscule du profil canonique.
    pub fn digest(&self) -> Result<String, ProfileError> {
        let value = self.to_json_value()?;
        canonical_profile_digest(&value).map_err(|error| ProfileError::Canonical(error.to_string()))
    }
}

/// Compose un profil de leurre et les paquets de regles fournis.
///
/// Chaque reference de `profile.rules` doit trouver exactement un paquet de
/// meme identifiant, de meme version et de schema `wt.rule/0.1`. Les paquets
/// fournis non references sont ignores. Les marqueurs produit proviennent
/// exclusivement de `rule.fingerprint` ; les marqueurs d'environnement, la cible
/// de fidelite, le backend, les capacites et les ecarts proviennent du profil.
pub fn resolve_profile(
    profile: &DecoyProfile,
    rules: &[&RulePackage],
) -> Result<ResolvedProfile, ProfileError> {
    validate_profile(profile)?;
    let mut product_markers = Vec::with_capacity(profile.rules.len());
    for rule_ref in &profile.rules {
        let rule = select_rule(rule_ref, rules)?;
        product_markers.push(build_product_markers(rule_ref, rule)?);
    }
    Ok(ResolvedProfile {
        profile_format: profile.profile_format,
        profile_id: profile.profile_id.clone(),
        profile_version: profile.profile_version.clone(),
        decoy_id: profile.decoy_id.clone(),
        description: profile.description.clone(),
        rules: profile.rules.clone(),
        fidelity: profile.fidelity.clone(),
        backend: profile.backend.clone(),
        environment_markers: profile.environment_markers.clone(),
        capabilities: profile.capabilities.clone(),
        accepted_gaps: profile.accepted_gaps.clone(),
        product_markers,
    })
}

fn select_rule<'a>(
    rule_ref: &RuleRef,
    rules: &[&'a RulePackage],
) -> Result<&'a RulePackage, ProfileError> {
    let mut found: Option<&'a RulePackage> = None;
    for &candidate in rules {
        if candidate.rule_id() == rule_ref.id.as_str() {
            if found.is_some() {
                return Err(ProfileError::DuplicateRule {
                    rule_id: rule_ref.id.clone(),
                });
            }
            found = Some(candidate);
        }
    }
    let Some(rule) = found else {
        return Err(ProfileError::RuleNotFound {
            rule_id: rule_ref.id.clone(),
        });
    };
    if rule.rule_version() != rule_ref.version.as_str() {
        return Err(ProfileError::RuleVersionMismatch {
            rule_id: rule_ref.id.clone(),
            expected: rule_ref.version.clone(),
            actual: rule.rule_version().to_owned(),
        });
    }
    if rule.rule_schema.as_str() != RULE_SCHEMA_FORMAT {
        return Err(ProfileError::RuleSchemaMismatch {
            rule_id: rule_ref.id.clone(),
            expected: RULE_SCHEMA_FORMAT.to_owned(),
            actual: rule.rule_schema.clone(),
        });
    }
    Ok(rule)
}

fn build_product_markers(
    rule_ref: &RuleRef,
    rule: &RulePackage,
) -> Result<ProductMarkers, ProfileError> {
    let fingerprint = &rule.fingerprint;
    let mut default_resources = Vec::new();
    if let Some(resources) = &fingerprint.default_resources {
        for resource in resources {
            let body = decode_static_body(&resource.body).map_err(
                |ResourceError::InvalidBase64 { detail }| ProfileError::ResourceBodyInvalid {
                    rule_id: rule_ref.id.clone(),
                    path: resource.path.clone(),
                    detail,
                },
            )?;
            default_resources.push(ResourceMarker {
                path: resource.path.clone(),
                content_type: resource.content_type.clone(),
                body_sha256: sha256_hex(&body),
            });
        }
    }
    Ok(ProductMarkers {
        rule_id: rule_ref.id.clone(),
        server_header: fingerprint.server_header.clone(),
        default_headers: fingerprint.default_headers.clone(),
        allowed_methods: fingerprint.allowed_methods.clone(),
        error_pages: fingerprint.error_pages.clone(),
        version_strings: fingerprint.version_strings.clone(),
        default_resources,
    })
}

fn validate_profile(profile: &DecoyProfile) -> Result<(), ProfileError> {
    validate_latency(&profile.environment_markers.latency)?;
    let mut seen: BTreeSet<CapabilityName> = BTreeSet::new();
    for capability in &profile.capabilities {
        if !seen.insert(capability.capability) {
            return Err(ProfileError::DuplicateCapability {
                capability: capability.capability,
            });
        }
        validate_capability(capability)?;
    }
    Ok(())
}

fn validate_latency(latency: &Latency) -> Result<(), ProfileError> {
    let target_missing = matches!(latency.target_ms, Nullable::Null);
    let tolerance_missing = matches!(latency.tolerance_ms, Nullable::Null);
    match latency.mode {
        LatencyMode::DocumentedNotMeasured => {
            if !target_missing || !tolerance_missing {
                return Err(ProfileError::LatencyMeasurementMismatch { mode: latency.mode });
            }
        }
        LatencyMode::Calibrated => {
            if target_missing || tolerance_missing {
                return Err(ProfileError::LatencyMeasurementMismatch { mode: latency.mode });
            }
        }
    }
    Ok(())
}

fn validate_capability(capability: &Capability) -> Result<(), ProfileError> {
    match (capability.mode, &capability.target) {
        (CapabilityMode::Exact, Nullable::Value(CapabilityTarget::Exact(_)))
        | (CapabilityMode::Enum, Nullable::Value(CapabilityTarget::Enum(_)))
        | (CapabilityMode::Range, Nullable::Value(CapabilityTarget::Range(_)))
        | (CapabilityMode::Derived, Nullable::Value(CapabilityTarget::Derived(_))) => Ok(()),
        (CapabilityMode::Calibrated, Nullable::Value(CapabilityTarget::Calibrated(_))) => {
            if matches!(capability.proof, Nullable::Null) {
                return Err(ProfileError::CalibrationProofMissing {
                    capability: capability.capability,
                });
            }
            Ok(())
        }
        (CapabilityMode::Observed | CapabilityMode::Unsupported, Nullable::Null) => {
            if capability.required {
                return Err(ProfileError::ObservedCapabilityRequired {
                    capability: capability.capability,
                });
            }
            Ok(())
        }
        _ => Err(ProfileError::CapabilityTargetMismatch {
            capability: capability.capability,
            mode: capability.mode,
        }),
    }
}
