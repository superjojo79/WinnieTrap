//! Empreinte : environnement de rendu des pages d'erreur (D16) et digest de
//! profil resolu.
//!
//! Le profil resolu (`ResolvedProfile`) et sa canonicalisation appartiennent a
//! `wt-fingerprint` (ADR-0004) ; `wt-core` ne fournit que le digest SHA-256
//! d'une forme canonique deja calculee.

use serde_json::Value;

use crate::canonical::{CanonicalError, canonicalize_json};
use crate::hash::sha256_hex;
use crate::text::html_escape;

/// Environnement de leurre injecte dans le rendu des pages d'erreur.
///
/// Seules les substitutions `{{env.hostname}}` et `{{env.port}}` sont
/// autorisees dans les gabarits de pages d'erreur (ADR-0001 D16) ; leurs
/// valeurs sont echappees HTML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderEnv {
    /// Nom d'hote du leurre.
    pub hostname: String,
    /// Port d'ecoute du leurre.
    pub port: u16,
}

impl RenderEnv {
    /// Construit un environnement de rendu.
    pub fn new(hostname: impl Into<String>, port: u16) -> Self {
        Self {
            hostname: hostname.into(),
            port,
        }
    }

    /// Remplace `{{env.hostname}}` et `{{env.port}}` (valeurs echappees HTML).
    ///
    /// Tout autre placeholder est conserve litteralement ; un `{{` non ferme
    /// reste litteral.
    pub fn render_error_template(&self, template: &str) -> String {
        let hostname = html_escape(&self.hostname);
        let port = self.port.to_string();
        let mut out = String::with_capacity(template.len());
        let mut rest = template;
        while let Some((before, after_open)) = rest.split_once("{{") {
            out.push_str(before);
            match after_open.split_once("}}") {
                Some((name, after)) => {
                    match name {
                        "env.hostname" => out.push_str(&hostname),
                        "env.port" => out.push_str(&port),
                        other => {
                            out.push_str("{{");
                            out.push_str(other);
                            out.push_str("}}");
                        }
                    }
                    rest = after;
                }
                None => {
                    out.push_str("{{");
                    rest = after_open;
                }
            }
        }
        out.push_str(rest);
        out
    }
}

/// Digest SHA-256 hexadecimal (64 caracteres) d'un profil resolu, calcule sur
/// sa forme JSON canonique (sous-ensemble RFC 8785 sans flottants).
pub fn profile_digest(canonical_profile_json: &str) -> String {
    sha256_hex(canonical_profile_json.as_bytes())
}

/// Digest SHA-256 hexadecimal d'un profil resolu represente en JSON : la
/// valeur est d'abord canonicalisee, puis hashee.
pub fn canonical_profile_digest(profile: &Value) -> Result<String, CanonicalError> {
    Ok(sha256_hex(canonicalize_json(profile)?.as_bytes()))
}
