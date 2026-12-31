//! Lecture JSON stricte du gate (ADR-0001 D29).
//!
//! Refuse BOM, UTF-8 invalide, cles dupliquees, nombres non finis, taille
//! maximale et profondeur maximale. Aucune I/O n'est effectuee ici hors
//! lecture explicite d'un fichier borne.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::Path;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::error::Diagnostic;

/// Taille maximale d'un document JSON lu par le gate (8 Mio).
pub const MAX_JSON_BYTES: u64 = 8 * 1024 * 1024;
/// Profondeur maximale d'imbrication JSON (racine au niveau 0).
pub const MAX_JSON_DEPTH: usize = 64;

struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ValueVisitor;

        impl<'de> Visitor<'de> for ValueVisitor {
            type Value = StrictValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("une valeur JSON stricte")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Bool(value)))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(Number::from(value))))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(Number::from(value))))
            }

            fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if !value.is_finite() {
                    return Err(E::custom("nombre non fini interdit (NaN/Inf)"));
                }
                let number = Number::from_f64(value)
                    .ok_or_else(|| E::custom("nombre non fini interdit (NaN/Inf)"))?;
                Ok(StrictValue(Value::Number(number)))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(value.to_owned())))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(value)))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut values = Vec::new();
                while let Some(item) = seq.next_element::<StrictValue>()? {
                    values.push(item.0);
                }
                Ok(StrictValue(Value::Array(values)))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut object = Map::new();
                let mut seen: BTreeSet<String> = BTreeSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom(format!("cle dupliquee: {key}")));
                    }
                    let value = map.next_value::<StrictValue>()?;
                    object.insert(key, value.0);
                }
                Ok(StrictValue(Value::Object(object)))
            }
        }

        deserializer.deserialize_any(ValueVisitor)
    }
}

/// Valide la profondeur maximale d'une valeur JSON deja analysee.
pub fn check_depth(value: &Value) -> Result<(), Diagnostic> {
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];
    while let Some((current, depth)) = stack.pop() {
        match current {
            Value::Array(items) => {
                let next = depth
                    .checked_add(1)
                    .ok_or_else(|| Diagnostic::new("E_JSON_DEPTH", "$", "profondeur depassee"))?;
                if next > MAX_JSON_DEPTH {
                    return Err(Diagnostic::new(
                        "E_JSON_DEPTH",
                        "$",
                        format!("profondeur JSON superieure a {MAX_JSON_DEPTH}"),
                    ));
                }
                for item in items.iter().rev() {
                    stack.push((item, next));
                }
            }
            Value::Object(entries) => {
                let next = depth
                    .checked_add(1)
                    .ok_or_else(|| Diagnostic::new("E_JSON_DEPTH", "$", "profondeur depassee"))?;
                if next > MAX_JSON_DEPTH {
                    return Err(Diagnostic::new(
                        "E_JSON_DEPTH",
                        "$",
                        format!("profondeur JSON superieure a {MAX_JSON_DEPTH}"),
                    ));
                }
                for item in entries.values().rev() {
                    stack.push((item, next));
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    Ok(())
}

/// Analyse des octets JSON avec toutes les regles strictes D29.
pub fn parse_strict_bytes(bytes: &[u8], path: &str) -> Result<Value, Diagnostic> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(Diagnostic::new(
            "E_JSON_BOM",
            path,
            "BOM UTF-8 interdit dans un document JSON",
        ));
    }
    if let Err(error) = std::str::from_utf8(bytes) {
        return Err(Diagnostic::new(
            "E_JSON_UTF8",
            path,
            format!("UTF-8 invalide: {error}"),
        ));
    }
    let parsed: StrictValue = serde_json::from_slice(bytes).map_err(|error| {
        let message = error.to_string();
        let code = if message.contains("cle dupliquee") {
            "E_JSON_DUPLICATE_KEY"
        } else if message.contains("non fini") || message.contains("number out of range") {
            "E_JSON_NON_FINITE"
        } else {
            "E_JSON_SYNTAX"
        };
        Diagnostic::new(code, path, message)
    })?;
    check_depth(&parsed.0).map_err(|diagnostic| Diagnostic {
        path: path.to_owned(),
        ..diagnostic
    })?;
    Ok(parsed.0)
}

/// Lit et analyse un fichier JSON strict avec borne de taille et de profondeur.
pub fn parse_strict_file(file: &Path, label: &str) -> Result<Value, Diagnostic> {
    let metadata = fs::metadata(file).map_err(|error| {
        Diagnostic::new(
            "E_IO",
            label,
            format!("fichier inaccessible {}: {error}", file.display()),
        )
    })?;
    if !metadata.is_file() {
        return Err(Diagnostic::new(
            "E_IO",
            label,
            format!("chemin non regulier: {}", file.display()),
        ));
    }
    if metadata.len() > MAX_JSON_BYTES {
        return Err(Diagnostic::new(
            "E_JSON_SIZE",
            label,
            format!(
                "document de {} octets superieur a la borne {MAX_JSON_BYTES}",
                metadata.len()
            ),
        ));
    }
    let bytes = fs::read(file).map_err(|error| {
        Diagnostic::new(
            "E_IO",
            label,
            format!("lecture impossible {}: {error}", file.display()),
        )
    })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_JSON_BYTES {
        return Err(Diagnostic::new(
            "E_JSON_SIZE",
            label,
            format!("document superieur a la borne {MAX_JSON_BYTES}"),
        ));
    }
    parse_strict_bytes(&bytes, label)
}

/// Analyse stricte d'une chaine JSON (usage interne et tests).
pub fn parse_strict_str(text: &str, label: &str) -> Result<Value, Diagnostic> {
    parse_strict_bytes(text.as_bytes(), label)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingDeserializer;

    impl<'de> Deserializer<'de> for FailingDeserializer {
        type Error = de::value::Error;

        fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
        where
            V: Visitor<'de>,
        {
            Err(de::Error::invalid_type(
                de::Unexpected::Other("test"),
                &visitor,
            ))
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map struct enum identifier ignored_any
        }
    }

    #[test]
    fn max_json_bytes_is_exact_eight_mebibytes() {
        assert_eq!(MAX_JSON_BYTES, 8_388_608);
    }

    #[test]
    fn parse_strict_file_accepts_document_at_exact_size_bound() {
        let path =
            std::env::temp_dir().join(format!("wt-gate-json-exact-{}.json", std::process::id()));
        let mut content = vec![b' '; usize::try_from(MAX_JSON_BYTES).unwrap()];
        content[0] = b'{';
        content[1] = b'}';
        std::fs::write(&path, content).unwrap();
        let parsed = parse_strict_file(&path, "exact").unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(parsed, Value::Object(Map::new()));
    }

    #[test]
    fn strict_value_expecting_describes_expected_shape() {
        let error = match StrictValue::deserialize(FailingDeserializer) {
            Ok(_) => panic!("le deserialiseur doit echouer"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("une valeur JSON stricte"),
            "message inattendu: {error}"
        );
    }
}
