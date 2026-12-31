//! Modele type ferme du profil de leurre `wt.decoy-profile/0.1`.
//!
//! Tous les objets refusent les champs inconnus. Les champs requis sont
//! strictement obligatoires, y compris ceux dont la seule valeur admise est
//! `null` en 0.1 (`certificate`, cibles `observed`/`unsupported`).

use std::fmt;
use std::num::NonZeroU16;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use wt_core::FidelityTarget;

use crate::error::ProfileError;

/// Constante de format du profil de leurre.
pub const DECOY_PROFILE_FORMAT: &str = "wt.decoy-profile/0.1";
/// Constante de schema de regle acceptee par la resolution.
pub const RULE_SCHEMA_FORMAT: &str = "wt.rule/0.1";

/// Format du profil de leurre (une seule valeur en 0.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProfileFormat {
    /// `wt.decoy-profile/0.1`.
    #[serde(rename = "wt.decoy-profile/0.1")]
    Current,
}

/// Format de schema de regle reference par un profil.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleSchemaFormat {
    /// `wt.rule/0.1`.
    #[serde(rename = "wt.rule/0.1")]
    Current,
}

/// Valeur nullable dont la cle reste obligatoire a la deserialisation.
///
/// Contrairement a `Option<T>`, l'absence de la cle est une erreur ; seule sa
/// valeur JSON `null` produit [`Nullable::Null`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Nullable<T> {
    /// Valeur JSON `null`.
    Null,
    /// Valeur presente.
    Value(T),
}

impl<T: Serialize> Serialize for Nullable<T> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Null => serializer.serialize_none(),
            Self::Value(value) => value.serialize(serializer),
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum NullableRepr<T> {
    Null(NullOnly),
    Value(T),
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Nullable<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match NullableRepr::<T>::deserialize(deserializer)? {
            NullableRepr::Null(NullOnly) => Ok(Self::Null),
            NullableRepr::Value(value) => Ok(Self::Value(value)),
        }
    }
}

fn deserialize_present_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

fn deserialize_present_u32<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: Deserializer<'de>,
{
    u32::deserialize(deserializer).map(Some)
}

/// Champ requis dont la seule valeur admise est `null` en 0.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NullOnly;

impl Serialize for NullOnly {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_unit()
    }
}

impl<'de> Deserialize<'de> for NullOnly {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct NullVisitor;

        impl<'de> Visitor<'de> for NullVisitor {
            type Value = NullOnly;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("null")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(NullOnly)
            }
        }

        deserializer.deserialize_unit(NullVisitor)
    }
}

/// Profil normatif d'un leurre (`decoys/<decoy_id>/profile.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecoyProfile {
    /// Format `wt.decoy-profile/0.1`.
    pub profile_format: ProfileFormat,
    /// Identifiant stable du profil.
    pub profile_id: String,
    /// Version semver du profil.
    pub profile_version: String,
    /// Identifiant du leurre.
    pub decoy_id: String,
    /// Description libre optionnelle (absente ou chaine, jamais `null`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_string"
    )]
    pub description: Option<String>,
    /// Regles emulees, dans l'ordre declare.
    pub rules: Vec<RuleRef>,
    /// Cible de fidelite declarative (jamais un niveau verifie).
    pub fidelity: Fidelity,
    /// Backend requis.
    pub backend: Backend,
    /// Marqueurs d'environnement fictifs.
    pub environment_markers: EnvironmentMarkers,
    /// Capacites declarees avec mode, cible et preuve.
    pub capabilities: Vec<Capability>,
    /// Ecarts de fidelite assumes.
    pub accepted_gaps: Vec<String>,
}

impl DecoyProfile {
    /// Deserialise un profil depuis une chaine JSON.
    ///
    /// Le monde est ferme : tout champ inconnu, toute valeur manquante ou mal
    /// typee est refuse par [`ProfileError::Json`]. Les coherences croisees
    /// (latence, capacites, correspondance avec les regles) sont verifiees par
    /// [`crate::resolve_profile`].
    pub fn from_json_str(json: &str) -> Result<Self, ProfileError> {
        serde_json::from_str(json).map_err(|error| ProfileError::Json(error.to_string()))
    }
}

/// Reference d'une regle emulee.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleRef {
    /// Identifiant `WT-R-xxxx`.
    pub id: String,
    /// Version semver de la regle.
    pub version: String,
    /// Schema de regle (`wt.rule/0.1`).
    pub rule_schema: RuleSchemaFormat,
    /// Chemin de l'artefact de regle.
    pub artifact: String,
}

/// Fidelite declarative du profil.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fidelity {
    /// Cible de fidelite (sans attestation de niveau).
    pub target: FidelityTarget,
}

/// Backend requis par le profil.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backend {
    /// Type de backend (`podman_container`, `native_process`, `vm`).
    #[serde(rename = "type")]
    pub backend_type: BackendType,
}

/// Type de backend admis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendType {
    /// Conteneur Podman dedie.
    PodmanContainer,
    /// Processus natif.
    NativeProcess,
    /// Machine virtuelle.
    Vm,
}

/// Marqueurs d'environnement fictifs du leurre.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentMarkers {
    /// Nom d'hote fictif.
    pub hostname: String,
    /// Alias d'hotes fictifs.
    pub aliases: Vec<String>,
    /// Adresse fictive (IPv4 ou IPv6).
    pub address: String,
    /// Port d'ecoute (1..=65535).
    pub port: NonZeroU16,
    /// Certificat (toujours `null` en 0.1).
    pub certificate: NullOnly,
    /// Theme optionnel.
    pub theme: Nullable<String>,
    /// Modules compatibles declares.
    pub compatible_modules: Vec<String>,
    /// Latence declaree.
    pub latency: Latency,
    /// Voisins fictifs.
    pub neighbours: Vec<Neighbour>,
}

/// Latence declaree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Latency {
    /// Mode de latence.
    pub mode: LatencyMode,
    /// Cible en millisecondes (obligatoire si `calibrated`, sinon `null`).
    pub target_ms: Nullable<u32>,
    /// Tolerance en millisecondes (obligatoire si `calibrated`, sinon `null`).
    pub tolerance_ms: Nullable<u32>,
}

/// Mode de latence admis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyMode {
    /// Documentee non mesuree : cibles nulles.
    DocumentedNotMeasured,
    /// Calibree : cibles entieres obligatoires.
    Calibrated,
}

/// Voisin fictif.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Neighbour {
    /// Nom d'hote du voisin.
    pub hostname: String,
    /// Adresse du voisin.
    pub address: String,
}

/// Capacite declaree par le profil.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    /// Nom de capacite issu du registre ferme.
    pub capability: CapabilityName,
    /// Mode de la capacite.
    pub mode: CapabilityMode,
    /// Exigence obligatoire ou non.
    pub required: bool,
    /// Cible (obligatoire sauf `observed`/`unsupported`).
    pub target: Nullable<CapabilityTarget>,
    /// Preuve ou reference de calibration.
    pub proof: Nullable<String>,
}

/// Nom de capacite du registre `wt.decoy.registry/0.1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CapabilityName {
    /// `net.ipv4.ttl`.
    #[serde(rename = "net.ipv4.ttl")]
    NetIpv4Ttl,
    /// `net.ipv6.hop_limit`.
    #[serde(rename = "net.ipv6.hop_limit")]
    NetIpv6HopLimit,
    /// `net.tcp.timestamps`.
    #[serde(rename = "net.tcp.timestamps")]
    NetTcpTimestamps,
    /// `net.tcp.sack`.
    #[serde(rename = "net.tcp.sack")]
    NetTcpSack,
    /// `net.tcp.window_scaling`.
    #[serde(rename = "net.tcp.window_scaling")]
    NetTcpWindowScaling,
    /// `net.interface.mtu`.
    #[serde(rename = "net.interface.mtu")]
    NetInterfaceMtu,
    /// `net.tcp.mss`.
    #[serde(rename = "net.tcp.mss")]
    NetTcpMss,
    /// `net.tcp.initial_window`.
    #[serde(rename = "net.tcp.initial_window")]
    NetTcpInitialWindow,
    /// `net.tcp.window_scale_value`.
    #[serde(rename = "net.tcp.window_scale_value")]
    NetTcpWindowScaleValue,
    /// `net.tcp.option_order`.
    #[serde(rename = "net.tcp.option_order")]
    NetTcpOptionOrder,
    /// `net.ipv4.ip_id`.
    #[serde(rename = "net.ipv4.ip_id")]
    NetIpv4IpId,
    /// `net.tcp.quirks`.
    #[serde(rename = "net.tcp.quirks")]
    NetTcpQuirks,
    /// `net.tcp.isn`.
    #[serde(rename = "net.tcp.isn")]
    NetTcpIsn,
    /// `net.icmp.responses`.
    #[serde(rename = "net.icmp.responses")]
    NetIcmpResponses,
    /// `net.tcp.rst`.
    #[serde(rename = "net.tcp.rst")]
    NetTcpRst,
}

/// Mode de capacite du registre `wt.decoy.registry/0.1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityMode {
    /// Valeur exacte.
    Exact,
    /// Valeur parmi une enumeration.
    Enum,
    /// Valeur dans un intervalle.
    Range,
    /// Valeur derivee par formule.
    Derived,
    /// Valeur calibree avec tolerance et preuve.
    Calibrated,
    /// Comportement observe, non exigible.
    Observed,
    /// Comportement non supporte.
    Unsupported,
}

/// Cible typee d'une capacite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CapabilityTarget {
    /// Cible du mode `exact`.
    Exact(ExactTarget),
    /// Cible du mode `enum`.
    Enum(EnumTarget),
    /// Cible du mode `range`.
    Range(RangeTarget),
    /// Cible du mode `derived`.
    Derived(DerivedTarget),
    /// Cible du mode `calibrated`.
    Calibrated(CalibratedTarget),
}

/// Cible exacte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExactTarget {
    /// Valeur cible.
    pub value: CapabilityValue,
    /// Tolerance optionnelle (absente ou entier, jamais `null`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_u32"
    )]
    pub tolerance: Option<u32>,
}

/// Cible enumeree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnumTarget {
    /// Valeur cible.
    pub value: CapabilityValue,
    /// Valeurs admises.
    pub allowed: Vec<CapabilityValue>,
}

/// Cible intervalle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RangeTarget {
    /// Borne basse.
    pub min: u32,
    /// Borne haute.
    pub max: u32,
    /// Valeur cible.
    pub value: u32,
}

/// Cible derivee.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DerivedTarget {
    /// Formule declaree.
    pub formula: String,
}

/// Cible calibree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibratedTarget {
    /// Valeur cible.
    pub value: CapabilityValue,
    /// Tolerance.
    pub tolerance: u32,
    /// Digest SHA-256 de la calibration.
    pub calibration_digest: String,
}

/// Valeur de capacite : entier non signe 32 bits, booleen ou chaine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityValue {
    /// Entier 0..=4294967295.
    Integer(u32),
    /// Booleen.
    Bool(bool),
    /// Chaine.
    Text(String),
}

impl Serialize for CapabilityValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Integer(value) => serializer.serialize_u32(*value),
            Self::Bool(value) => serializer.serialize_bool(*value),
            Self::Text(value) => serializer.serialize_str(value),
        }
    }
}

impl<'de> Deserialize<'de> for CapabilityValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ValueVisitor;

        impl<'de> Visitor<'de> for ValueVisitor {
            type Value = CapabilityValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("un entier 0..=4294967295, un booleen ou une chaine")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(CapabilityValue::Bool(value))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match u32::try_from(value) {
                    Ok(integer) => Ok(CapabilityValue::Integer(integer)),
                    Err(_) => Err(E::invalid_value(de::Unexpected::Unsigned(value), &self)),
                }
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match u32::try_from(value) {
                    Ok(integer) => Ok(CapabilityValue::Integer(integer)),
                    Err(_) => Err(E::invalid_value(de::Unexpected::Signed(value), &self)),
                }
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(CapabilityValue::Text(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(CapabilityValue::Text(value))
            }
        }

        deserializer.deserialize_any(ValueVisitor)
    }
}
