use std::fs;
use std::path::Path;

use wt_core::{
    RawRequest, RulePackage, StructuredRequest, TestRequest, base64_standard_encode, sha256_hex,
};

use super::support::{TempDir, repo_root};
use crate::fixtures::{
    END_MARKER, START_MARKER, canonical_request_bytes, extract_request_bytes, verify_fixture,
};
use crate::json_strict::parse_strict_file;

fn load_package(root: &Path) -> RulePackage {
    let value = parse_strict_file(&root.join("rules/WT-R-0001/rule.json"), "rule.json").unwrap();
    serde_json::from_value(value).unwrap()
}

fn fixture_file(bytes: &[u8]) -> Vec<u8> {
    let mut content = Vec::new();
    content.extend_from_slice(START_MARKER);
    content.extend_from_slice(b"\r\n");
    content.extend_from_slice(bytes);
    content.extend_from_slice(b"\r\n");
    content.extend_from_slice(END_MARKER);
    content
}

#[test]
fn extract_handles_crlf_lf_and_missing_newlines() {
    let crlf = fixture_file(b"abc");
    assert_eq!(extract_request_bytes(&crlf).unwrap(), b"abc");

    let mut lf = Vec::new();
    lf.extend_from_slice(START_MARKER);
    lf.extend_from_slice(b"\nline1\nline2\n");
    lf.extend_from_slice(END_MARKER);
    assert_eq!(extract_request_bytes(&lf).unwrap(), b"line1\nline2");

    let mut no_newline = Vec::new();
    no_newline.extend_from_slice(START_MARKER);
    no_newline.extend_from_slice(b"data");
    no_newline.extend_from_slice(END_MARKER);
    assert_eq!(extract_request_bytes(&no_newline).unwrap(), b"data");

    let mut bare_cr = Vec::new();
    bare_cr.extend_from_slice(START_MARKER);
    bare_cr.extend_from_slice(b"\r\nraw\r");
    bare_cr.extend_from_slice(END_MARKER);
    assert_eq!(extract_request_bytes(&bare_cr).unwrap(), b"raw\r");

    let mut empty = Vec::new();
    empty.extend_from_slice(START_MARKER);
    empty.extend_from_slice(b"\r\n");
    empty.extend_from_slice(END_MARKER);
    assert!(extract_request_bytes(&empty).unwrap().is_empty());
}

#[test]
fn extract_rejects_missing_start_end_and_non_utf8_bytes_are_fine() {
    let missing_start = extract_request_bytes(b"aucun marqueur").unwrap_err();
    assert_eq!(missing_start.code, "E_FIXTURE_MARKER");

    let missing_end = extract_request_bytes(START_MARKER).unwrap_err();
    assert_eq!(missing_end.code, "E_FIXTURE_MARKER");

    let mut binary = fixture_file(&[0xFF, 0x00, 0x7F]);
    binary.extend_from_slice(b"\r\n");
    binary.extend_from_slice(END_MARKER);
    assert_eq!(
        extract_request_bytes(&binary).unwrap(),
        vec![0xFF, 0x00, 0x7F]
    );
}

#[test]
fn canonical_structured_and_raw_requests_are_exact() {
    let structured = StructuredRequest {
        method: "POST".to_owned(),
        target: "/a?b=1".to_owned(),
        http_version: "HTTP/1.1".to_owned(),
        headers: vec![("Host".to_owned(), "example.test".to_owned())],
        body_b64: Some(base64_standard_encode(b"abc")),
    };
    let bytes = canonical_request_bytes(&TestRequest::Structured(structured)).unwrap();
    assert_eq!(
        bytes,
        b"POST /a?b=1 HTTP/1.1\r\nHost: example.test\r\n\r\nabc"
    );

    let empty = StructuredRequest {
        method: "GET".to_owned(),
        target: "/".to_owned(),
        http_version: "HTTP/1.0".to_owned(),
        headers: Vec::new(),
        body_b64: None,
    };
    let bytes = canonical_request_bytes(&TestRequest::Structured(empty)).unwrap();
    assert_eq!(bytes, b"GET / HTTP/1.0\r\n\r\n");

    let raw = RawRequest {
        raw_b64: base64_standard_encode(b"GET /raw HTTP/1.1\r\n\r\n"),
    };
    assert_eq!(
        canonical_request_bytes(&TestRequest::Raw(raw)).unwrap(),
        b"GET /raw HTTP/1.1\r\n\r\n"
    );
}

#[test]
fn canonical_rejects_invalid_base64_for_structured_body_and_raw() {
    let bad_body = StructuredRequest {
        method: "POST".to_owned(),
        target: "/".to_owned(),
        http_version: "HTTP/1.1".to_owned(),
        headers: Vec::new(),
        body_b64: Some("!!!".to_owned()),
    };
    let diagnostic = canonical_request_bytes(&TestRequest::Structured(bad_body)).unwrap_err();
    assert_eq!(diagnostic.code, "E_FIXTURE_REQUEST");
    assert_eq!(diagnostic.path, "request");

    let bad_raw = RawRequest {
        raw_b64: "***".to_owned(),
    };
    let diagnostic = canonical_request_bytes(&TestRequest::Raw(bad_raw)).unwrap_err();
    assert_eq!(diagnostic.code, "E_FIXTURE_REQUEST");
    assert_eq!(diagnostic.path, "request.raw_b64");
}

#[test]
fn verify_real_rule_fixture_succeeds() {
    let root = repo_root();
    let package = load_package(&root);
    let test = package
        .tests
        .iter()
        .find(|test| test.id == "HP-001")
        .unwrap();
    let declared = test.fixture_sha256.clone().unwrap();
    let check = verify_fixture(&root.join("rules/WT-R-0001"), test, &declared);
    assert!(check.ok);
    assert!(check.bytes_verified);
    assert!(check.diagnostics.is_empty());
    assert_eq!(check.path, "fixtures/HP-001.txt");
    assert_eq!(check.expected_sha256, declared);
    assert_eq!(check.actual_sha256.as_deref(), Some(declared.as_str()));
}

#[test]
fn verify_reports_missing_fixture() {
    let root = repo_root();
    let package = load_package(&root);
    let test = package
        .tests
        .iter()
        .find(|test| test.id == "HP-001")
        .unwrap();
    let declared = test.fixture_sha256.clone().unwrap();
    let dir = TempDir::new("fixture-missing");
    let check = verify_fixture(dir.path(), test, &declared);
    assert!(!check.ok);
    assert!(!check.bytes_verified);
    assert!(check.actual_sha256.is_none());
    assert_eq!(check.diagnostics.len(), 1);
    assert_eq!(check.diagnostics[0].code, "E_FIXTURE_MISSING");
    assert_eq!(check.diagnostics[0].path, "fixtures/HP-001.txt");
}

#[test]
fn verify_reports_hash_mismatch_while_bytes_still_verify() {
    let root = repo_root();
    let package = load_package(&root);
    let test = package
        .tests
        .iter()
        .find(|test| test.id == "HP-001")
        .unwrap();
    let dir = TempDir::new("fixture-hash");
    let content = fs::read(root.join("rules/WT-R-0001/fixtures/HP-001.txt")).unwrap();
    let target = dir.join("fixtures/HP-001.txt");
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    fs::write(&target, &content).unwrap();
    let fake = "0".repeat(64);
    let check = verify_fixture(dir.path(), test, &fake);
    assert!(!check.ok);
    assert!(check.bytes_verified);
    assert_eq!(
        check.actual_sha256.as_deref(),
        Some(sha256_hex(&content).as_str())
    );
    assert_eq!(check.diagnostics.len(), 1);
    assert_eq!(check.diagnostics[0].code, "E_FIXTURE_HASH");
    assert_eq!(
        check.diagnostics[0].required.as_deref(),
        Some(fake.as_str())
    );
    assert_eq!(
        check.diagnostics[0].announced.as_deref(),
        Some(sha256_hex(&content).as_str())
    );
}

fn write_single_fixture(dir: &TempDir, content: &[u8]) -> String {
    let target = dir.join("fixtures/HP-001.txt");
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    fs::write(&target, content).unwrap();
    sha256_hex(content)
}

#[test]
fn verify_reports_marker_bytes_and_request_errors_with_consistent_hash() {
    let root = repo_root();
    let package = load_package(&root);
    let test = package
        .tests
        .iter()
        .find(|test| test.id == "HP-001")
        .unwrap();

    let dir_marker = TempDir::new("fixture-marker");
    let sha = write_single_fixture(&dir_marker, b"pas de marqueurs");
    let check = verify_fixture(dir_marker.path(), test, &sha);
    assert!(!check.ok);
    assert!(!check.bytes_verified);
    assert_eq!(check.diagnostics.len(), 1);
    assert_eq!(check.diagnostics[0].code, "E_FIXTURE_MARKER");
    assert_eq!(check.diagnostics[0].path, "fixtures/HP-001.txt");

    let dir_bytes = TempDir::new("fixture-bytes");
    let content = fixture_file(b"GET /autre HTTP/1.1\r\n\r\n");
    let sha = write_single_fixture(&dir_bytes, &content);
    let check = verify_fixture(dir_bytes.path(), test, &sha);
    assert!(!check.ok);
    assert!(!check.bytes_verified);
    assert_eq!(check.diagnostics.len(), 1);
    assert_eq!(check.diagnostics[0].code, "E_FIXTURE_BYTES");

    let dir_request = TempDir::new("fixture-request");
    let content = fixture_file(b"contenu");
    let sha = write_single_fixture(&dir_request, &content);
    let mut invalid = test.clone();
    invalid.request = TestRequest::Raw(RawRequest {
        raw_b64: "???".to_owned(),
    });
    let check = verify_fixture(dir_request.path(), &invalid, &sha);
    assert!(!check.ok);
    assert!(!check.bytes_verified);
    assert_eq!(check.diagnostics.len(), 1);
    assert_eq!(check.diagnostics[0].code, "E_FIXTURE_REQUEST");
    assert_eq!(check.diagnostics[0].path, "fixtures/HP-001.txt");
}

#[test]
fn verify_reports_structured_canonical_error() {
    let root = repo_root();
    let mut package = load_package(&root);
    let test = package
        .tests
        .iter_mut()
        .find(|test| test.id == "HP-001")
        .unwrap();
    test.request = TestRequest::Structured(StructuredRequest {
        method: "GET".to_owned(),
        target: "/".to_owned(),
        http_version: "HTTP/1.1".to_owned(),
        headers: Vec::new(),
        body_b64: Some("!!!".to_owned()),
    });
    let dir = TempDir::new("fixture-request-structured");
    let content = fixture_file(b"GET / HTTP/1.1\r\n\r\n");
    let sha = write_single_fixture(&dir, &content);
    let check = verify_fixture(dir.path(), test, &sha);
    assert!(!check.ok);
    assert!(!check.bytes_verified);
    assert_eq!(check.diagnostics[0].code, "E_FIXTURE_REQUEST");
    assert_eq!(check.diagnostics[0].path, "fixtures/HP-001.txt");
}
