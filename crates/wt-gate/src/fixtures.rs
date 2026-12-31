//! Verification D-028 des fixtures de tests : presence, SHA-256, marqueurs et
//! egalite octet pour octet avec la serialisation fil de fer canonique.

use std::fs;
use std::path::Path;

use serde::Serialize;
use wt_core::{
    RawRequest, RuleTest, StructuredRequest, TestRequest, base64_standard_decode,
    request_from_structured, sha256_hex,
};

use crate::error::Diagnostic;

/// Marqueur d'ouverture des octets de requete dans une fixture.
pub const START_MARKER: &[u8] = "----- DEBUT OCTETS DE LA REQUETE -----".as_bytes();
/// Marqueur de fermeture des octets de requete dans une fixture.
pub const END_MARKER: &[u8] = "----- FIN OCTETS DE LA REQUETE -----".as_bytes();

/// Resultat de verification d'une fixture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FixtureCheck {
    /// Identifiant de test.
    pub test_id: String,
    /// Chemin relatif de la fixture.
    pub path: String,
    /// SHA-256 attendu (declare).
    pub expected_sha256: String,
    /// SHA-256 calcule du fichier.
    pub actual_sha256: Option<String>,
    /// Octets de requete extraits et compares.
    pub bytes_verified: bool,
    /// Statut global.
    pub ok: bool,
    /// Diagnostic(s) associes.
    pub diagnostics: Vec<Diagnostic>,
}

/// Serialisation fil de fer canonique attendue pour un test.
///
/// Requete structuree : `METHOD SP target SP version CRLF` puis chaque
/// en-tete `Name: value CRLF` dans l'ordre, puis CRLF, puis corps decode de
/// `body_b64` (via `wt_core::request_from_structured`). Requete brute :
/// octets decodes de `raw_b64`.
pub fn canonical_request_bytes(request: &TestRequest) -> Result<Vec<u8>, Diagnostic> {
    match request {
        TestRequest::Structured(structured) => canonical_structured_wire(structured),
        TestRequest::Raw(raw) => decode_raw(raw),
    }
}

fn canonical_structured_wire(structured: &StructuredRequest) -> Result<Vec<u8>, Diagnostic> {
    let request = request_from_structured(structured).map_err(|error| {
        Diagnostic::new(
            "E_FIXTURE_REQUEST",
            "request",
            format!("requete structuree non serialisable: {error}"),
        )
    })?;
    Ok(request.raw)
}

fn decode_raw(raw: &RawRequest) -> Result<Vec<u8>, Diagnostic> {
    base64_standard_decode(&raw.raw_b64).map_err(|error| {
        Diagnostic::new(
            "E_FIXTURE_REQUEST",
            "request.raw_b64",
            format!("base64 brut invalide: {error}"),
        )
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Extrait les octets entre les marqueurs de fixture.
pub fn extract_request_bytes(content: &[u8]) -> Result<Vec<u8>, Diagnostic> {
    let start_marker = find_subslice(content, START_MARKER).ok_or_else(|| {
        Diagnostic::new(
            "E_FIXTURE_MARKER",
            "fixture",
            "marqueur de debut absent: ----- DEBUT OCTETS DE LA REQUETE -----",
        )
    })?;
    let after_start = start_marker.saturating_add(START_MARKER.len());
    let rest = content.get(after_start..).ok_or_else(|| {
        Diagnostic::new("E_FIXTURE_MARKER", "fixture", "marqueur de debut tronque")
    })?;
    let mut data_start = 0usize;
    if rest.starts_with(b"\r\n") {
        data_start = 2;
    } else if rest.starts_with(b"\n") {
        data_start = 1;
    }
    let body_and_end = rest.get(data_start..).ok_or_else(|| {
        Diagnostic::new("E_FIXTURE_MARKER", "fixture", "position de debut invalide")
    })?;
    let end_relative = find_subslice(body_and_end, END_MARKER).ok_or_else(|| {
        Diagnostic::new(
            "E_FIXTURE_MARKER",
            "fixture",
            "marqueur de fin absent: ----- FIN OCTETS DE LA REQUETE -----",
        )
    })?;
    let data = body_and_end
        .get(..end_relative)
        .ok_or_else(|| Diagnostic::new("E_FIXTURE_MARKER", "fixture", "bornes invalides"))?;
    let data = data
        .strip_suffix(b"\r\n")
        .or_else(|| data.strip_suffix(b"\n"))
        .unwrap_or(data);
    Ok(data.to_vec())
}

/// Verifie une fixture declaree par un test.
pub fn verify_fixture(rule_dir: &Path, test: &RuleTest, declared_sha256: &str) -> FixtureCheck {
    let relative = format!("fixtures/{}.txt", test.id);
    let path = rule_dir.join("fixtures").join(format!("{}.txt", test.id));
    let mut diagnostics = Vec::new();
    let mut actual_sha256 = None;
    let mut bytes_verified = false;

    match fs::read(&path) {
        Ok(content) => {
            let actual = sha256_hex(&content);
            actual_sha256 = Some(actual.clone());
            if actual != declared_sha256 {
                diagnostics.push(
                    Diagnostic::new(
                        "E_FIXTURE_HASH",
                        &relative,
                        "SHA-256 de la fixture divergent de fixture_sha256",
                    )
                    .with_values(Some(declared_sha256), Some(actual)),
                );
            }
            match extract_request_bytes(&content) {
                Ok(extracted) => match canonical_request_bytes(&test.request) {
                    Ok(expected) => {
                        if extracted == expected {
                            bytes_verified = true;
                        } else {
                            diagnostics.push(Diagnostic::new(
                                "E_FIXTURE_BYTES",
                                &relative,
                                format!(
                                    "octets de requete divergents: fixture {} octets, canonique {} octets",
                                    extracted.len(),
                                    expected.len()
                                ),
                            ));
                        }
                    }
                    Err(diagnostic) => diagnostics.push(Diagnostic {
                        path: relative.clone(),
                        ..diagnostic
                    }),
                },
                Err(diagnostic) => diagnostics.push(Diagnostic {
                    path: relative.clone(),
                    ..diagnostic
                }),
            }
        }
        Err(error) => {
            diagnostics.push(Diagnostic::new(
                "E_FIXTURE_MISSING",
                &relative,
                format!("fixture absente ou illisible: {error}"),
            ));
        }
    }

    let ok = diagnostics.is_empty() && bytes_verified;
    FixtureCheck {
        test_id: test.id.clone(),
        path: relative,
        expected_sha256: declared_sha256.to_owned(),
        actual_sha256,
        bytes_verified,
        ok,
        diagnostics,
    }
}

#[cfg(test)]
mod tests {
    use super::find_subslice;

    #[test]
    fn find_subslice_handles_empty_short_and_offsets() {
        assert_eq!(find_subslice(b"abc", b""), None);
        assert_eq!(find_subslice(b"ab", b"abc"), None);
        assert_eq!(find_subslice(b"abc", b"abc"), Some(0));
        assert_eq!(find_subslice(b"xxabcyy", b"abc"), Some(2));
        assert_eq!(find_subslice(b"abcab", b"ab"), Some(0));
    }
}
