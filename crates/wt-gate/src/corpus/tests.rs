use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use wt_core::base64_standard_encode;

use super::*;

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wt-corpus-unit-{}-{label}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, relative: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn attack_entry() -> Value {
    json!({
        "id": "attack-one",
        "verdict": "attack",
        "required_detection": true,
        "request_file": "requests/attack.b64",
        "request_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "request_target": "/cgi-bin/.%2e/etc/passwd",
        "source_id": "source-one"
    })
}

fn benign_entry() -> Value {
    json!({
        "id": "benign-one",
        "verdict": "benign",
        "required_detection": false,
        "request_file": "requests/benign.b64",
        "request_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "request_target": "/",
        "source_id": "source-one"
    })
}

fn manifest_value() -> Value {
    json!({
        "format": CORPUS_FORMAT,
        "cve": "CVE-2021-41773",
        "version": "1.0.0",
        "frozen": true,
        "independence": {"rule_or_detection_code_read_before_freeze": false},
        "sources": [{
            "id": "source-one",
            "url": "https://example.test/advisory",
            "consulted_at": "2027-01-01",
            "license": "MIT"
        }],
        "entries": [attack_entry(), benign_entry()]
    })
}

fn unique_manifest_entries(count: usize) -> Vec<Value> {
    (0..count)
        .map(|index| {
            let mut entry = if index % 2 == 0 {
                attack_entry()
            } else {
                benign_entry()
            };
            entry["id"] = json!(format!("entry-{index}"));
            entry["request_file"] = json!(format!("requests/entry-{index}.b64"));
            entry["request_target"] = json!(format!("/entry-{index}"));
            entry
        })
        .collect()
}

fn parse_manifest(value: &Value) -> CorpusManifest {
    serde_json::from_value(value.clone()).unwrap()
}

fn validation_errors(value: &Value) -> Vec<Diagnostic> {
    validate_manifest(&parse_manifest(value), Path::new(".")).unwrap_err()
}

fn assert_validation_code(value: &Value, code: &str) {
    let errors = validation_errors(value);
    assert!(
        errors.iter().any(|error| error.code == code),
        "code {code} attendu, obtenu {errors:?}"
    );
}

fn wire_request(method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut raw = format!("{method} {target} HTTP/1.1\r\nHost: corpus.invalid\r\n").into_bytes();
    for (name, value) in headers {
        raw.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(body);
    raw
}

#[test]
fn percentage_handles_boundaries_and_rounds_to_basis_points() {
    assert_eq!(percentage(0, 0), (0, "0.00%".to_owned()));
    assert_eq!(percentage(1, 2), (5_000, "50.00%".to_owned()));
    assert_eq!(percentage(7, 8), (8_750, "87.50%".to_owned()));
    assert_eq!(percentage(1, 3), (3_333, "33.33%".to_owned()));
    assert_eq!(percentage(2, 3), (6_667, "66.67%".to_owned()));
    assert_eq!(percentage(1, 7), (1_429, "14.29%".to_owned()));
    assert_eq!(percentage(1, 1), (10_000, "100.00%".to_owned()));
}

#[test]
fn display_path_normalizes_windows_separators() {
    assert_eq!(
        display_path(Path::new("corpus\\CVE\\rule.json")),
        "corpus/CVE/rule.json"
    );
    assert_eq!(display_path(Path::new("corpus/CVE")), "corpus/CVE");
}

#[test]
fn validate_manifest_happy_path_accepts_frozen_independent_corpus() {
    assert!(validate_manifest(&parse_manifest(&manifest_value()), Path::new(".")).is_ok());
}

#[test]
fn validate_manifest_error_path_rejects_header_fields() {
    let mut value = manifest_value();
    value["format"] = json!("winnietrap-corpus/9.9");
    assert_validation_code(&value, "E_CORPUS_FORMAT");

    let mut value = manifest_value();
    value["cve"] = json!(" ");
    assert_validation_code(&value, "E_CORPUS_MANIFEST");

    let mut value = manifest_value();
    value["version"] = json!("");
    assert_validation_code(&value, "E_CORPUS_MANIFEST");

    let mut value = manifest_value();
    value["frozen"] = json!(false);
    assert_validation_code(&value, "E_CORPUS_NOT_FROZEN");

    let mut value = manifest_value();
    value["independence"]["rule_or_detection_code_read_before_freeze"] = json!(true);
    assert_validation_code(&value, "E_CORPUS_INDEPENDENCE");
}

#[test]
fn validate_manifest_boundaries_enforce_entry_count() {
    let mut value = manifest_value();
    value["entries"] = json!([]);
    assert_validation_code(&value, "E_CORPUS_SIZE");

    let mut at_limit = manifest_value();
    at_limit["entries"] = json!(unique_manifest_entries(MAX_CORPUS_ENTRIES));
    assert!(
        validate_manifest(&parse_manifest(&at_limit), Path::new(".")).is_ok(),
        "la borne exacte de {MAX_CORPUS_ENTRIES} entrees doit etre acceptee"
    );

    let mut over_limit = manifest_value();
    over_limit["entries"] = json!(unique_manifest_entries(MAX_CORPUS_ENTRIES + 1));
    assert_validation_code(&over_limit, "E_CORPUS_SIZE");
}

#[test]
fn validate_manifest_error_path_rejects_incomplete_or_duplicate_sources() {
    for field in ["id", "url", "consulted_at", "license"] {
        let mut value = manifest_value();
        value["sources"][0][field] = json!("");
        assert_validation_code(&value, "E_CORPUS_SOURCE");
    }

    let mut value = manifest_value();
    value["sources"][0]["url"] = json!("http://example.test/advisory");
    assert_validation_code(&value, "E_CORPUS_SOURCE");

    let mut value = manifest_value();
    let duplicate = value["sources"][0].clone();
    value["sources"].as_array_mut().unwrap().push(duplicate);
    assert_validation_code(&value, "E_CORPUS_SOURCE");
}

#[test]
fn validate_manifest_error_path_rejects_unknown_source_and_bad_verdicts() {
    let mut value = manifest_value();
    value["entries"][0]["source_id"] = json!("absent");
    assert_validation_code(&value, "E_CORPUS_SOURCE");

    let mut value = manifest_value();
    value["entries"][0]["verdict"] = json!("unknown");
    assert_validation_code(&value, "E_CORPUS_VERDICT");
}

#[test]
fn validate_manifest_error_path_rejects_required_detection_mismatch() {
    let mut value = manifest_value();
    value["entries"][0]["required_detection"] = json!(false);
    assert_validation_code(&value, "E_CORPUS_ENTRY");

    let mut value = manifest_value();
    value["entries"][1]["required_detection"] = json!(true);
    assert_validation_code(&value, "E_CORPUS_ENTRY");
}

#[test]
fn validate_manifest_error_path_rejects_duplicate_ids_targets_and_files() {
    let mut value = manifest_value();
    value["entries"][0]["id"] = json!("");
    assert_validation_code(&value, "E_CORPUS_ENTRY");

    let mut value = manifest_value();
    value["entries"][1]["id"] = value["entries"][0]["id"].clone();
    assert_validation_code(&value, "E_CORPUS_ENTRY");

    let mut value = manifest_value();
    value["entries"][1]["request_file"] = value["entries"][0]["request_file"].clone();
    assert_validation_code(&value, "E_CORPUS_ENTRY");

    let mut value = manifest_value();
    value["entries"][0]["request_target"] = json!("");
    assert_validation_code(&value, "E_CORPUS_ENTRY");

    let mut value = manifest_value();
    value["entries"][0]["request_target"] = json!("cgi-bin/no-leading-slash");
    assert_validation_code(&value, "E_CORPUS_ENTRY");
}

#[test]
fn validate_manifest_error_path_rejects_bad_hashes_and_missing_verdict_classes() {
    for hash in [
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
    ] {
        let mut value = manifest_value();
        value["entries"][0]["request_sha256"] = json!(hash);
        assert_validation_code(&value, "E_CORPUS_HASH");
    }

    let mut value = manifest_value();
    value["entries"] = json!([benign_entry()]);
    assert_validation_code(&value, "E_CORPUS_ENTRY");

    let mut value = manifest_value();
    value["entries"] = json!([attack_entry()]);
    assert_validation_code(&value, "E_CORPUS_ENTRY");
}

#[test]
fn validate_manifest_error_path_rejects_unsafe_request_paths() {
    for request_file in [
        "../outside.b64",
        "elsewhere/attack.b64",
        "/absolute.b64",
        "requests/../outside.b64",
        "requests//empty-segment.b64",
        "requests/./dot-segment.b64",
        "requests\\windows.b64",
        "requests/no-extension.txt",
        "requests/é-non-ascii.b64",
    ] {
        let mut value = manifest_value();
        value["entries"][0]["request_file"] = json!(request_file);
        assert_validation_code(&value, "E_CORPUS_PATH");
    }
}

#[test]
fn safe_request_path_accepts_relative_ascii_path_under_requests() {
    assert_eq!(
        safe_request_path(Path::new("corpus"), "requests/nested/attack.b64").unwrap(),
        Path::new("corpus").join("requests/nested/attack.b64")
    );
}

#[test]
fn read_request_bytes_happy_path_decodes_trimmed_base64() {
    let temp = TestTempDir::new("read-ok");
    temp.write(
        "requests/ok.b64",
        format!("{}\n", base64_standard_encode(b"GET / HTTP/1.1\r\n\r\n")),
    );
    assert_eq!(
        read_request_bytes(temp.path(), "requests/ok.b64", "entry").unwrap(),
        b"GET / HTTP/1.1\r\n\r\n"
    );
}

#[test]
fn read_request_bytes_error_path_rejects_io_base64_and_non_utf8() {
    let temp = TestTempDir::new("read-errors");
    temp.write("requests/present.b64", "R0VUIC8gSFRUUC8xLjENCg0K");
    assert_eq!(
        read_request_bytes(temp.path(), "requests/missing.b64", "entry")
            .unwrap_err()
            .code,
        "E_IO"
    );

    let directory = temp.path().join("requests/directory.b64");
    fs::create_dir_all(&directory).unwrap();
    assert_eq!(
        read_request_bytes(temp.path(), "requests/directory.b64", "entry")
            .unwrap_err()
            .code,
        "E_IO"
    );

    temp.write("requests/invalid.b64", "!!!!");
    assert_eq!(
        read_request_bytes(temp.path(), "requests/invalid.b64", "entry")
            .unwrap_err()
            .code,
        "E_CORPUS_BASE64"
    );

    temp.write("requests/non-utf8.b64", [0xff, 0xfe]);
    assert_eq!(
        read_request_bytes(temp.path(), "requests/non-utf8.b64", "entry")
            .unwrap_err()
            .code,
        "E_IO"
    );
}

#[cfg(windows)]
fn make_directory_link(link: &Path, target: &Path) {
    use std::os::windows::process::CommandExt;
    let command = format!("mklink /J \"{}\" \"{}\"", link.display(), target.display());
    let status = std::process::Command::new("cmd")
        .arg("/C")
        .raw_arg(command)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "creation du lien de repertoire impossible"
    );
}

#[cfg(unix)]
fn make_directory_link(link: &Path, target: &Path) {
    std::os::unix::fs::symlink(target, link).unwrap();
}

#[cfg(windows)]
fn remove_directory_link(link: &Path) {
    let _ = fs::remove_dir(link);
}

#[cfg(unix)]
fn remove_directory_link(link: &Path) {
    let _ = fs::remove_file(link);
}

#[test]
fn read_request_bytes_error_path_rejects_directory_links_outside_corpus() {
    let corpus = TestTempDir::new("read-link-root");
    corpus.write("manifest.json", "{}");
    let outside = TestTempDir::new("read-link-outside");
    outside.write(
        "requests/escape.b64",
        base64_standard_encode(b"GET / HTTP/1.1\r\n\r\n"),
    );
    let root_link = corpus.path().join("requests");
    make_directory_link(&root_link, &outside.path().join("requests"));
    assert_eq!(
        read_request_bytes(corpus.path(), "requests/escape.b64", "entry")
            .unwrap_err()
            .code,
        "E_CORPUS_PATH"
    );
    remove_directory_link(&root_link);

    let nested_corpus = TestTempDir::new("read-link-nested");
    nested_corpus.write("requests/present.b64", "R0VUIC8gSFRUUC8xLjENCg0K");
    let nested_outside = TestTempDir::new("read-link-nested-outside");
    nested_outside.write(
        "leak.b64",
        base64_standard_encode(b"GET / HTTP/1.1\r\n\r\n"),
    );
    let nested_link = nested_corpus.path().join("requests/escape");
    make_directory_link(&nested_link, nested_outside.path());
    assert_eq!(
        read_request_bytes(nested_corpus.path(), "requests/escape/leak.b64", "entry")
            .unwrap_err()
            .code,
        "E_CORPUS_PATH"
    );
    remove_directory_link(&nested_link);
}

#[test]
fn read_request_bytes_boundaries_enforce_file_and_decoded_sizes() {
    const MAX_BASE64_FILE_LITERAL: usize = 128 * 1024;
    const MAX_REQUEST_LITERAL: usize = 64 * 1024;

    let temp = TestTempDir::new("read-boundaries");
    temp.write(
        "requests/large-file.b64",
        vec![b'A'; MAX_BASE64_FILE_LITERAL + 1],
    );
    assert_eq!(
        read_request_bytes(temp.path(), "requests/large-file.b64", "entry")
            .unwrap_err()
            .code,
        "E_CORPUS_SIZE"
    );

    let mut oversized_padding = vec![b' '; MAX_BASE64_FILE_LITERAL];
    oversized_padding.push(b'A');
    temp.write("requests/oversized-padding.b64", oversized_padding);
    assert_eq!(
        read_request_bytes(temp.path(), "requests/oversized-padding.b64", "entry")
            .unwrap_err()
            .code,
        "E_CORPUS_SIZE"
    );

    temp.write(
        "requests/boundary-file.b64",
        vec![b' '; MAX_BASE64_FILE_LITERAL],
    );
    assert!(
        read_request_bytes(temp.path(), "requests/boundary-file.b64", "entry")
            .unwrap()
            .is_empty(),
        "un fichier base64 de {MAX_BASE64_FILE_LITERAL} octets doit atteindre le decodage"
    );

    let decoded = vec![b'X'; MAX_REQUEST_LITERAL + 1];
    temp.write(
        "requests/large-decoded.b64",
        base64_standard_encode(&decoded),
    );
    assert_eq!(
        read_request_bytes(temp.path(), "requests/large-decoded.b64", "entry")
            .unwrap_err()
            .code,
        "E_CORPUS_SIZE"
    );

    temp.write(
        "requests/boundary.b64",
        base64_standard_encode(&vec![b'X'; MAX_REQUEST_LITERAL]),
    );
    assert_eq!(
        read_request_bytes(temp.path(), "requests/boundary.b64", "entry")
            .unwrap()
            .len(),
        MAX_REQUEST_LITERAL
    );
    assert_eq!(MAX_BASE64_FILE_BYTES as usize, MAX_BASE64_FILE_LITERAL);
    assert_eq!(MAX_REQUEST_BYTES, MAX_REQUEST_LITERAL);
}

#[test]
fn request_line_completeness_checks_each_component_independently() {
    assert!(request_line_is_complete(b"GET", b"/", b"HTTP/1.1"));
    assert!(!request_line_is_complete(b"", b"/", b"HTTP/1.1"));
    assert!(!request_line_is_complete(b"GET", b"", b"HTTP/1.1"));
    assert!(!request_line_is_complete(b"GET", b"/", b""));
}

#[test]
fn parse_wire_request_happy_path_builds_headers_body_and_raw_bytes() {
    let raw = wire_request(
        "POST",
        "/cgi-bin/printenv",
        &[("Content-Length", "3")],
        b"a=1",
    );
    let request = parse_wire_request(&raw, "entry").unwrap();
    assert_eq!(request.method, b"POST");
    assert_eq!(request.target, b"/cgi-bin/printenv");
    assert_eq!(request.version, b"HTTP/1.1");
    assert_eq!(request.body, b"a=1");
    assert_eq!(request.raw, raw);
    assert!(
        request
            .headers
            .iter()
            .any(|header| header.name == b"Content-Length" && header.value == b"3")
    );
}

#[test]
fn parse_wire_request_error_path_rejects_incomplete_and_malformed_http() {
    let partial = b"GET / HTTP/1.1\r\nHost: corpus.invalid\r\n";
    let error = parse_wire_request(partial, "entry").unwrap_err();
    assert_eq!(error.code, "E_CORPUS_REQUEST");
    assert!(error.message.contains("incomplete"));

    let malformed = b"this is not http\r\n\r\n";
    assert_eq!(
        parse_wire_request(malformed, "entry").unwrap_err().code,
        "E_CORPUS_REQUEST"
    );
}

#[test]
fn parse_wire_request_error_path_rejects_bad_content_length_framing() {
    let duplicate = wire_request(
        "POST",
        "/",
        &[("Content-Length", "1"), ("Content-Length", "1")],
        b"x",
    );
    assert!(
        parse_wire_request(&duplicate, "entry")
            .unwrap_err()
            .message
            .contains("duplique")
    );

    let invalid = wire_request("POST", "/", &[("Content-Length", "abc")], b"");
    assert!(
        parse_wire_request(&invalid, "entry")
            .unwrap_err()
            .message
            .contains("invalide")
    );

    let mismatch = wire_request("POST", "/", &[("Content-Length", "4")], b"abc");
    assert!(
        parse_wire_request(&mismatch, "entry")
            .unwrap_err()
            .message
            .contains("cadrage incoherent")
    );

    let both = wire_request(
        "POST",
        "/",
        &[("Content-Length", "5"), ("Transfer-Encoding", "chunked")],
        b"abc",
    );
    let parsed = parse_wire_request(&both, "entry").unwrap();
    assert_eq!(parsed.body, b"abc");
    assert!(
        parsed
            .headers
            .iter()
            .any(|header| header.name.eq_ignore_ascii_case(b"transfer-encoding"))
    );

    let te_only = wire_request(
        "POST",
        "/",
        &[("Transfer-Encoding", "chunked")],
        b"0\r\n\r\n",
    );
    let parsed = parse_wire_request(&te_only, "entry").unwrap();
    assert_eq!(parsed.body, b"0\r\n\r\n");

    let unannounced = wire_request("POST", "/", &[], b"abc");
    assert!(
        parse_wire_request(&unannounced, "entry")
            .unwrap_err()
            .message
            .contains("sans Content-Length")
    );
}

#[test]
fn parse_wire_request_boundaries_reject_non_utf8_content_length() {
    let mut raw = b"POST / HTTP/1.1\r\nContent-Length: \xff\r\n\r\n".to_vec();
    raw.extend_from_slice(b"x");
    assert!(
        parse_wire_request(&raw, "entry")
            .unwrap_err()
            .message
            .contains("invalide")
    );
}

#[test]
fn parse_wire_request_accepts_empty_body_with_transfer_encoding() {
    let raw = wire_request("POST", "/", &[("Transfer-Encoding", "chunked")], b"");
    let request = parse_wire_request(&raw, "entry").unwrap();
    assert!(request.body.is_empty());
    assert!(
        request
            .headers
            .iter()
            .any(|header| header.name.eq_ignore_ascii_case(b"transfer-encoding"))
    );
}

#[test]
fn entry_result_happy_path_and_error_path_cover_detection_matrix() {
    let rule_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/WT-R-0001");
    let rule = load_rule(&rule_path).unwrap();
    let env = RenderEnv::new("corpus.invalid", 80);
    let ctx = EvalContext {
        env: &env,
        delay_seed: FIXED_DELAY_SEED,
    };
    let attack_request = parse_wire_request(
        &wire_request("GET", "/cgi-bin/.%2e/%2e%2e/etc/passwd", &[], b""),
        "attack-one",
    )
    .unwrap();
    let benign_request =
        parse_wire_request(&wire_request("GET", "/", &[], b""), "benign-one").unwrap();
    let attack = parse_manifest(&manifest_value()).entries.remove(0);
    let benign = parse_manifest(&manifest_value()).entries.remove(1);

    let detected = entry_result(
        &attack,
        Verdict::Attack,
        &attack_request,
        &rule,
        &ctx,
        false,
    );
    assert!(detected.detected);
    assert_eq!(detected.result, "detected");
    assert!(detected.ok);
    assert!(!detected.waived);
    assert_eq!(
        detected.attack_event_types,
        vec!["wt.http.path_traversal".to_owned()]
    );

    let detected_with_waiver =
        entry_result(&attack, Verdict::Attack, &attack_request, &rule, &ctx, true);
    assert!(detected_with_waiver.detected);
    assert_eq!(detected_with_waiver.result, "detected");
    assert!(detected_with_waiver.ok);
    assert!(!detected_with_waiver.waived);

    let false_positive = entry_result(
        &benign,
        Verdict::Benign,
        &attack_request,
        &rule,
        &ctx,
        false,
    );
    assert!(false_positive.detected);
    assert_eq!(false_positive.result, "false_positive");
    assert!(!false_positive.ok);

    let missed = entry_result(
        &attack,
        Verdict::Attack,
        &benign_request,
        &rule,
        &ctx,
        false,
    );
    assert!(!missed.detected);
    assert_eq!(missed.result, "missed");
    assert!(!missed.ok);
    assert!(missed.attack_event_types.is_empty());

    let waived = entry_result(&attack, Verdict::Attack, &benign_request, &rule, &ctx, true);
    assert_eq!(waived.result, "missed");
    assert!(waived.ok);
    assert!(waived.waived);

    let true_negative = entry_result(
        &benign,
        Verdict::Benign,
        &benign_request,
        &rule,
        &ctx,
        false,
    );
    assert!(!true_negative.detected);
    assert_eq!(true_negative.result, "true_negative");
    assert!(true_negative.ok);
    let benign_with_waiver =
        entry_result(&benign, Verdict::Benign, &benign_request, &rule, &ctx, true);
    assert_eq!(benign_with_waiver.result, "true_negative");
    assert!(!benign_with_waiver.waived);
    assert_eq!(
        true_negative.event_types,
        vec!["wt.http.unmatched".to_owned()]
    );
}

fn ghost_state_rule(temp: &TestTempDir) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/WT-R-0001/rule.json");
    let mut value: Value = serde_json::from_str(&fs::read_to_string(source).unwrap()).unwrap();
    value["behavior"]["initial_state"] = json!("ghost");
    temp.write("rule.json", serde_json::to_string(&value).unwrap())
}

#[test]
fn entry_result_error_path_never_waives_or_counts_errors_as_clean() {
    let real_rule =
        load_rule(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/WT-R-0001")).unwrap();
    let temp = TestTempDir::new("entry-ghost");
    let ghost_rule = load_rule(&ghost_state_rule(&temp)).unwrap();
    let env = RenderEnv::new("corpus.invalid", 80);
    let ctx = EvalContext {
        env: &env,
        delay_seed: FIXED_DELAY_SEED,
    };
    let benign_request =
        parse_wire_request(&wire_request("GET", "/", &[], b""), "benign-one").unwrap();
    let cl_te_request = parse_wire_request(
        &wire_request(
            "POST",
            "/cgi-bin/printenv",
            &[("Content-Length", "3"), ("Transfer-Encoding", "chunked")],
            b"abc",
        ),
        "attack-one",
    )
    .unwrap();
    let attack = parse_manifest(&manifest_value()).entries.remove(0);
    let benign = parse_manifest(&manifest_value()).entries.remove(1);

    let engine_attack = entry_result(
        &attack,
        Verdict::Attack,
        &benign_request,
        &ghost_rule,
        &ctx,
        true,
    );
    assert_eq!(engine_attack.outcome, "engine_error");
    assert_eq!(engine_attack.result, "engine_error");
    assert!(!engine_attack.detected);
    assert!(!engine_attack.waived);
    assert!(!engine_attack.ok);

    let engine_benign = entry_result(
        &benign,
        Verdict::Benign,
        &benign_request,
        &ghost_rule,
        &ctx,
        false,
    );
    assert_eq!(engine_benign.outcome, "engine_error");
    assert_eq!(engine_benign.result, "engine_error");
    assert_ne!(engine_benign.result, "true_negative");
    assert!(!engine_benign.ok);

    let input_attack = entry_result(
        &attack,
        Verdict::Attack,
        &cl_te_request,
        &real_rule,
        &ctx,
        true,
    );
    assert_eq!(input_attack.outcome, "input_error");
    assert_eq!(input_attack.result, "input_error");
    assert!(!input_attack.waived);
    assert!(!input_attack.ok);

    let input_benign = entry_result(
        &benign,
        Verdict::Benign,
        &cl_te_request,
        &real_rule,
        &ctx,
        false,
    );
    assert_eq!(input_benign.outcome, "input_error");
    assert_eq!(input_benign.result, "input_error");
    assert!(!input_benign.ok);
}

#[test]
fn entry_result_uses_default_resource_status_for_rule_outcome() {
    let rule_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/WT-R-0001");
    let rule = load_rule(&rule_path).unwrap();
    let env = RenderEnv::new("corpus.invalid", 80);
    let ctx = EvalContext {
        env: &env,
        delay_seed: FIXED_DELAY_SEED,
    };
    let request = parse_wire_request(&wire_request("GET", "/", &[], b""), "benign-one").unwrap();
    let mut benign = parse_manifest(&manifest_value()).entries.remove(1);
    benign.id = "benign-root".to_owned();
    benign.request_target = "/".to_owned();
    let result = entry_result(&benign, Verdict::Benign, &request, &rule, &ctx, false);
    assert_eq!(result.outcome, "rule");
    assert_eq!(result.status, 200);
}

#[test]
fn load_rule_happy_path_reads_directory_and_file() {
    let rule_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/WT-R-0001");
    let from_dir = load_rule(&rule_dir).unwrap();
    let from_file = load_rule(&rule_dir.join("rule.json")).unwrap();
    assert_eq!(from_dir.manifest.id, "WT-R-0001");
    assert_eq!(from_file.manifest.id, "WT-R-0001");
}

#[test]
fn load_rule_error_path_rejects_missing_and_invalid_rule() {
    let temp = TestTempDir::new("rule-errors");
    let missing = load_rule(&temp.path().join("missing")).unwrap_err();
    assert_eq!(missing.code, "E_IO");

    let invalid = temp.write("rule.json", "{\"not\": \"a rule\"}");
    let error = load_rule(&invalid).unwrap_err();
    assert_eq!(error.code, "E_CORPUS_RULE");
}
