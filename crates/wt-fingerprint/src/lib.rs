//! Empreinte pure et synchrone de WinnieTrap (ADR-0002 D4/D18, ADR-0004).
//!
//! Aucune I/O, aucun acces reseau, aucun thread, aucune lecture d'horloge :
//! la date HTTP, la version HTTP et la politique de connexion sont injectees
//! dans [`RenderOptions`].
//!
//! Modules :
//! - [`profile`] : modele type ferme du profil de leurre `wt.decoy-profile/0.1` ;
//! - [`resolve`] : composition `regle -> leurre`, `ResolvedProfile` canonique et digest ;
//! - [`http`] : rendu octet-exact d'un `wt_core::ResponsePlan` en HTTP/1.x ;
//! - [`resources`] : decodage des corps statiques et lookup des ressources par defaut ;
//! - [`error`] : erreurs typees (fail-closed).

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::float_cmp,
        clippy::too_many_lines,
        clippy::cast_possible_truncation,
        clippy::cast_lossless,
        clippy::cast_sign_loss,
        clippy::uninlined_format_args,
        clippy::manual_let_else,
        clippy::match_same_arms,
        clippy::items_after_statements,
        clippy::needless_range_loop,
        clippy::redundant_clone,
        clippy::field_reassign_with_default,
        clippy::similar_names,
        clippy::too_many_arguments,
        clippy::doc_markdown,
        clippy::missing_panics_doc
    )
)]

#[cfg(test)]
mod tests;

pub mod error;
pub mod http;
pub mod profile;
pub mod resolve;
pub mod resources;

pub use error::{ProfileError, RenderError, ResourceError};
pub use http::{ConnectionPolicy, HttpVersion, RenderOptions, reason_phrase, render_response};
pub use profile::{
    Backend, BackendType, CalibratedTarget, Capability, CapabilityMode, CapabilityName,
    CapabilityTarget, CapabilityValue, DECOY_PROFILE_FORMAT, DecoyProfile, DerivedTarget,
    EnumTarget, EnvironmentMarkers, ExactTarget, Fidelity, Latency, LatencyMode, Neighbour,
    NullOnly, Nullable, ProfileFormat, RULE_SCHEMA_FORMAT, RangeTarget, RuleRef, RuleSchemaFormat,
};
pub use resolve::{ProductMarkers, ResolvedProfile, ResourceMarker, resolve_profile};
pub use resources::{decode_static_body, default_resource_plan};
