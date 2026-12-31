//! Canonicalisation JSON (sous-ensemble RFC 8785, ADR-0005 D10) :
//! cles triees par point de code, aucun espace, entiers uniquement.
//!
//! Le sous-ensemble refuse tout nombre flottant. Les chaines utilisent les
//! echappements courts et `\u00xx` minuscules ; les caracteres non ASCII sont
//! emis tels quels (UTF-8). L'ordre des cles provient de `serde_json::Map`
//! (implementation `BTreeMap`, ordre des points de code ; la fonctionnalite
//! `preserve_order` de `serde_json` ne doit jamais etre activee).

use std::fmt::{self, Display};

use serde_json::Value;

use crate::text::json_string_escape;

/// Erreur de canonicalisation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalError {
    /// Un nombre non entier (flottant) a ete rencontre : refuse par le sous-ensemble.
    FloatNotAllowed,
    /// Erreur de serialisation interne.
    Serialization(String),
}

impl Display for CanonicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CanonicalError::FloatNotAllowed => {
                f.write_str("nombre flottant interdit dans le JSON canonique")
            }
            CanonicalError::Serialization(message) => {
                write!(f, "erreur de serialisation JSON : {message}")
            }
        }
    }
}

impl std::error::Error for CanonicalError {}

/// Produit la forme canonique d'une valeur JSON.
pub fn canonicalize_json(value: &Value) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &Value, out: &mut String) -> Result<(), CanonicalError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => {
            if let Some(signed) = number.as_i64() {
                out.push_str(&signed.to_string());
            } else if let Some(unsigned) = number.as_u64() {
                out.push_str(&unsigned.to_string());
            } else {
                return Err(CanonicalError::FloatNotAllowed);
            }
        }
        Value::String(text) => {
            out.push('"');
            out.push_str(&json_string_escape(text));
            out.push('"');
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (index, (key, item)) in map.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(&json_string_escape(key));
                out.push_str("\":");
                write_canonical(item, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}
