use std::fs::File;

use serde_json::{Value, json};

use super::support::TempDir;
use crate::json_strict::{
    MAX_JSON_BYTES, MAX_JSON_DEPTH, check_depth, parse_strict_bytes, parse_strict_file,
    parse_strict_str,
};

#[test]
fn parse_accepts_all_json_scalar_and_container_types() {
    let value = parse_strict_str(
        r#"{"a":[true,false,null,0,-12,3.5,"texte",{"b":[]}],"c":{}}"#,
        "test.json",
    )
    .unwrap();
    assert_eq!(value["a"][0], Value::Bool(true));
    assert_eq!(value["a"][2], Value::Null);
    assert_eq!(value["a"][4], json!(-12));
    assert_eq!(value["a"][5], json!(3.5));
    assert_eq!(parse_strict_bytes(b"[]", "x").unwrap(), json!([]));
    assert_eq!(parse_strict_bytes(b"null", "x").unwrap(), Value::Null);
}

#[test]
fn parse_rejects_bom_with_dedicated_code_and_path() {
    let diagnostic = parse_strict_bytes(&[0xEF, 0xBB, 0xBF, b'{', b'}'], "bom.json").unwrap_err();
    assert_eq!(diagnostic.code, "E_JSON_BOM");
    assert_eq!(diagnostic.path, "bom.json");
}

#[test]
fn parse_rejects_invalid_utf8_and_reports_path() {
    let diagnostic = parse_strict_bytes(&[0x7B, 0xFF, 0x7D], "utf8.json").unwrap_err();
    assert_eq!(diagnostic.code, "E_JSON_UTF8");
    assert_eq!(diagnostic.path, "utf8.json");
}

#[test]
fn parse_rejects_duplicate_keys_at_any_depth() {
    let diagnostic = parse_strict_str(r#"{"a":1,"a":2}"#, "dup.json").unwrap_err();
    assert_eq!(diagnostic.code, "E_JSON_DUPLICATE_KEY");
    assert_eq!(diagnostic.path, "dup.json");
    let nested = parse_strict_str(r#"{"x":{"b":1,"b":true}}"#, "nested.json").unwrap_err();
    assert_eq!(nested.code, "E_JSON_DUPLICATE_KEY");
}

#[test]
fn parse_rejects_syntax_errors_and_non_finite_numbers() {
    let syntax = parse_strict_str(r#"{"a":}"#, "syntax.json").unwrap_err();
    assert_eq!(syntax.code, "E_JSON_SYNTAX");
    assert_eq!(syntax.path, "syntax.json");
    let trailing = parse_strict_str("[1,2] [3]", "trailing.json").unwrap_err();
    assert_eq!(trailing.code, "E_JSON_SYNTAX");
    let overflow = parse_strict_str("1e400", "overflow.json").unwrap_err();
    assert_eq!(overflow.code, "E_JSON_NON_FINITE");
    let negative_overflow = parse_strict_str("-1e400", "overflow.json").unwrap_err();
    assert_eq!(negative_overflow.code, "E_JSON_NON_FINITE");
}

#[test]
fn parse_enforces_maximum_depth_for_arrays_and_objects() {
    let arrays_ok = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH),
        "]".repeat(MAX_JSON_DEPTH)
    );
    assert!(parse_strict_str(&arrays_ok, "depth-ok").is_ok());
    let arrays_too_deep = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    let diagnostic = parse_strict_str(&arrays_too_deep, "depth.json").unwrap_err();
    assert_eq!(diagnostic.code, "E_JSON_DEPTH");
    assert_eq!(diagnostic.path, "depth.json");

    let objects_ok = format!(
        "{}1{}",
        "{\"a\":".repeat(MAX_JSON_DEPTH),
        "}".repeat(MAX_JSON_DEPTH)
    );
    assert!(parse_strict_str(&objects_ok, "depth-obj-ok").is_ok());
    let objects_too_deep = format!(
        "{}1{}",
        "{\"a\":".repeat(MAX_JSON_DEPTH + 1),
        "}".repeat(MAX_JSON_DEPTH + 1)
    );
    let diagnostic = parse_strict_str(&objects_too_deep, "depth-obj.json").unwrap_err();
    assert_eq!(diagnostic.code, "E_JSON_DEPTH");
}

#[test]
fn check_depth_handles_scalars_arrays_and_objects_directly() {
    assert!(check_depth(&json!(42)).is_ok());
    assert!(check_depth(&json!([{"a": [1, 2, 3]}, null])).is_ok());

    let mut deep_array = json!(1);
    for _ in 0..=MAX_JSON_DEPTH {
        deep_array = Value::Array(vec![deep_array]);
    }
    assert_eq!(check_depth(&deep_array).unwrap_err().code, "E_JSON_DEPTH");

    let mut deep_object = json!(1);
    for _ in 0..=MAX_JSON_DEPTH {
        let mut map = serde_json::Map::new();
        map.insert("k".to_owned(), deep_object);
        deep_object = Value::Object(map);
    }
    assert_eq!(check_depth(&deep_object).unwrap_err().code, "E_JSON_DEPTH");
}

#[test]
fn parse_file_reads_valid_document_and_rejects_missing_or_directory() {
    let dir = TempDir::new("json-file");
    let path = dir.join("valid.json");
    std::fs::write(&path, br#"{"ok":true}"#).unwrap();
    let value = parse_strict_file(&path, "valid.json").unwrap();
    assert_eq!(value, json!({"ok": true}));

    let missing = parse_strict_file(&dir.join("absent.json"), "absent").unwrap_err();
    assert_eq!(missing.code, "E_IO");
    assert_eq!(missing.path, "absent");

    let directory = parse_strict_file(dir.path(), "dir").unwrap_err();
    assert_eq!(directory.code, "E_IO");
    assert_eq!(directory.path, "dir");
}

#[test]
fn parse_file_rejects_document_over_size_bound() {
    let dir = TempDir::new("json-size");
    let path = dir.join("huge.json");
    let file = File::create(&path).unwrap();
    file.set_len(MAX_JSON_BYTES + 1).unwrap();
    drop(file);
    let diagnostic = parse_strict_file(&path, "huge").unwrap_err();
    assert_eq!(diagnostic.code, "E_JSON_SIZE");
    assert_eq!(diagnostic.path, "huge");
}
