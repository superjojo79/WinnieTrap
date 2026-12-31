//! Validation JSON Schema 2020-12 hors ligne avec assertion des formats.
//!
//! `jsonschema` 0.68.0 est compile sans fonctionnalites par defaut
//! (ADR-0002 D22/A-05) : aucune resolution HTTP, aucun TLS, aucun acces reseau.

use std::path::Path;

use jsonschema::Validator;
use serde_json::Value;

use crate::error::Diagnostic;
use crate::json_strict::parse_strict_file;

/// Construit un validateur Draft 2020-12 avec formats actifs.
pub fn build_validator(schema: &Value, label: &str) -> Result<Validator, Diagnostic> {
    jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(schema)
        .map_err(|error| {
            Diagnostic::new(
                "E_SCHEMA_COMPILE",
                label,
                format!("schema invalide ou non compilable: {error}"),
            )
        })
}

/// Erreur de schema structuree (chemin d'instance et message).
pub fn validate_value(validator: &Validator, instance: &Value) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for error in validator.iter_errors(instance) {
        let instance_path = error.instance_path().to_string();
        let path = if instance_path.is_empty() {
            "$".to_owned()
        } else if instance_path.starts_with('/') {
            format!("${instance_path}")
        } else {
            instance_path
        };
        diagnostics.push(Diagnostic::new("E_SCHEMA", path, error.to_string()));
    }
    diagnostics
}

/// Charge un schema strict depuis un fichier et le compile.
pub fn load_validator(file: &Path, label: &str) -> Result<Validator, Diagnostic> {
    let schema = parse_strict_file(file, label)?;
    build_validator(&schema, label)
}
