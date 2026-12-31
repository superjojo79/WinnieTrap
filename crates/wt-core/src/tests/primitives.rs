//! Tests des primitives : texte, hash, vues, canonicalisation, temps, ids, capture, empreinte.

use serde_json::json;
use uuid::Uuid;

use crate::canonical::{CanonicalError, canonicalize_json};
use crate::capture::{BoundedCapture, project_bytes};
use crate::fingerprint::{RenderEnv, canonical_profile_digest, profile_digest};
use crate::hash::{
    base64_standard_decode, base64_standard_encode, base64url_encode, hex_lower, sha256_bytes,
    sha256_hex,
};
use crate::ids::{IdSource, SeededUuidV7, derive_seed, uuid_v7};
use crate::model::{CaptureEncoding, StringOp, View};
use crate::text::{html_escape, json_string_escape, percent_encode, trim_ows};
use crate::time::format_rfc3339_micros;
use crate::views::{apply_view, pct_decode_once, remove_dot_segments, string_op_matches};

// ---------------------------------------------------------------------------
// text
// ---------------------------------------------------------------------------

#[test]
fn trim_ows_spaces_and_tabs_only() {
    assert_eq!(trim_ows(b""), b"");
    assert_eq!(trim_ows(b"abc"), b"abc");
    assert_eq!(trim_ows(b" abc "), b"abc");
    assert_eq!(trim_ows(b"\tabc\t"), b"abc");
    assert_eq!(trim_ows(b" \t abc \t "), b"abc");
    assert_eq!(trim_ows(b" \t "), b"");
    assert_eq!(trim_ows(b" "), b"");
    assert_eq!(trim_ows(b"\t"), b"");
    assert_eq!(trim_ows(b" a"), b"a");
    assert_eq!(trim_ows(b"a "), b"a");
    assert_eq!(trim_ows(b"\ta"), b"a");
    assert_eq!(trim_ows(b"a\t"), b"a");
    assert_eq!(trim_ows(b"a b"), b"a b");
    assert_eq!(trim_ows(b" a b "), b"a b");
    assert_eq!(trim_ows(b" a\r\n"), b"a\r\n");
    assert_eq!(trim_ows(b"\r\na"), b"\r\na");
}

#[test]
fn html_escape_covers_all_special_characters() {
    assert_eq!(html_escape(""), "");
    assert_eq!(html_escape("plain text"), "plain text");
    assert_eq!(html_escape("&"), "&amp;");
    assert_eq!(html_escape("<"), "&lt;");
    assert_eq!(html_escape(">"), "&gt;");
    assert_eq!(html_escape("\""), "&quot;");
    assert_eq!(html_escape("'"), "&#39;");
    assert_eq!(html_escape("&<>\"'"), "&amp;&lt;&gt;&quot;&#39;");
    assert_eq!(
        html_escape("a&b<c>d\"e'f"),
        "a&amp;b&lt;c&gt;d&quot;e&#39;f"
    );
    assert_eq!(html_escape("é"), "é");
    assert_eq!(html_escape("&amp;"), "&amp;amp;");
}

#[test]
fn json_string_escape_short_and_unicode_escapes() {
    assert_eq!(json_string_escape(""), "");
    assert_eq!(json_string_escape("abc"), "abc");
    assert_eq!(json_string_escape("\""), "\\\"");
    assert_eq!(json_string_escape("\\"), "\\\\");
    assert_eq!(json_string_escape("\u{08}"), "\\b");
    assert_eq!(json_string_escape("\u{0c}"), "\\f");
    assert_eq!(json_string_escape("\n"), "\\n");
    assert_eq!(json_string_escape("\r"), "\\r");
    assert_eq!(json_string_escape("\t"), "\\t");
    assert_eq!(json_string_escape("\u{00}"), "\\u0000");
    assert_eq!(json_string_escape("\u{01}"), "\\u0001");
    assert_eq!(json_string_escape("\u{0b}"), "\\u000b");
    assert_eq!(json_string_escape("\u{1f}"), "\\u001f");
    // DEL et caracteres non ASCII restent litteraux.
    assert_eq!(json_string_escape("\u{7f}"), "\u{7f}");
    assert_eq!(json_string_escape("é"), "é");
    assert_eq!(json_string_escape("<>&/'"), "<>&/'");
    assert_eq!(
        json_string_escape("a\"b\\c\nd\u{01}é"),
        "a\\\"b\\\\c\\nd\\u0001é"
    );
}

#[test]
fn percent_encode_keeps_only_unreserved() {
    assert_eq!(percent_encode(b""), "");
    assert_eq!(percent_encode(b"AZaz09-._~"), "AZaz09-._~");
    for byte in 0u8..=255 {
        let encoded = percent_encode(&[byte]);
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            assert_eq!(encoded, char::from(byte).to_string());
            assert_eq!(encoded.len(), 1);
        } else {
            assert_eq!(encoded, format!("%{byte:02X}"));
            assert_eq!(encoded.len(), 3);
        }
    }
    assert_eq!(percent_encode(b" "), "%20");
    assert_eq!(percent_encode(b"/"), "%2F");
    assert_eq!(percent_encode(b"%"), "%25");
    assert_eq!(percent_encode("é".as_bytes()), "%C3%A9");
    assert_eq!(percent_encode(b"a b/c"), "a%20b%2Fc");
    assert_eq!(percent_encode(b"\x00\x7f\xff"), "%00%7F%FF");
}

// ---------------------------------------------------------------------------
// hash
// ---------------------------------------------------------------------------

#[test]
fn sha256_known_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"hello"),
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    assert_eq!(hex_lower(&sha256_bytes(b"abc")), sha256_hex(b"abc"));
    assert_eq!(sha256_bytes(b"abc").len(), 32);
    assert_eq!(sha256_bytes(b"abc")[0], 0xba);
    assert_eq!(sha256_bytes(b"abc")[31], 0xad);
    assert_ne!(sha256_bytes(b"abc"), sha256_bytes(b"abd"));
}

#[test]
fn hex_lower_is_lowercase_zero_padded() {
    assert_eq!(hex_lower(&[]), "");
    assert_eq!(hex_lower(&[0x00]), "00");
    assert_eq!(hex_lower(&[0x0f]), "0f");
    assert_eq!(hex_lower(&[0xa5, 0xff]), "a5ff");
    assert_eq!(hex_lower(&[0, 15, 16, 255]), "000f10ff");
}

#[test]
fn base64url_no_padding() {
    assert_eq!(base64url_encode(b""), "");
    assert_eq!(base64url_encode(b"f"), "Zg");
    assert_eq!(base64url_encode(b"fo"), "Zm8");
    assert_eq!(base64url_encode(b"foo"), "Zm9v");
    assert_eq!(base64url_encode(b"foob"), "Zm9vYg");
    assert_eq!(base64url_encode(b"fooba"), "Zm9vYmE");
    assert_eq!(base64url_encode(b"foobar"), "Zm9vYmFy");
    assert_eq!(base64url_encode(&[0xfb, 0xff]), "-_8");
    assert_eq!(base64url_encode(b"hello"), "aGVsbG8");
    for value in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
        assert!(!base64url_encode(value).contains('='));
    }
}

#[test]
fn base64_standard_roundtrip_and_errors() {
    assert_eq!(base64_standard_encode(b""), "");
    assert_eq!(base64_standard_encode(b"f"), "Zg==");
    assert_eq!(base64_standard_encode(b"fo"), "Zm8=");
    assert_eq!(base64_standard_encode(b"foo"), "Zm9v");
    assert_eq!(base64_standard_encode(&[0xfb, 0xff]), "+/8=");
    assert_eq!(base64_standard_decode("").unwrap(), b"");
    assert_eq!(base64_standard_decode("Zg==").unwrap(), b"f");
    assert_eq!(base64_standard_decode("Zm8=").unwrap(), b"fo");
    assert_eq!(base64_standard_decode("Zm9v").unwrap(), b"foo");
    assert_eq!(base64_standard_decode("+/8=").unwrap(), vec![0xfb, 0xff]);
    assert_eq!(
        base64_standard_decode(&base64_standard_encode("é".as_bytes())).unwrap(),
        "é".as_bytes()
    );
    assert!(base64_standard_decode("!!!").is_err());
    assert!(base64_standard_decode("Zg").is_err());
    assert!(base64_standard_decode("Zg=").is_err());
    assert!(base64_standard_decode("Zg===").is_err());
    assert!(base64_standard_decode("Zm9v\n").is_err());
    assert!(base64_standard_decode("Zh==").is_err());
    assert!(base64_standard_decode("-_-_").is_err());
}

// ---------------------------------------------------------------------------
// views
// ---------------------------------------------------------------------------

#[test]
fn pct_decode_once_decodes_valid_sequences() {
    assert_eq!(pct_decode_once(b""), b"");
    assert_eq!(pct_decode_once(b"abc"), b"abc");
    assert_eq!(pct_decode_once(b"%2e"), b".");
    assert_eq!(pct_decode_once(b"%2E"), b".");
    assert_eq!(pct_decode_once(b"%2e%2e"), b"..");
    assert_eq!(pct_decode_once(b"%2f"), b"/");
    assert_eq!(pct_decode_once(b"%2F"), b"/");
    assert_eq!(pct_decode_once(b"%41"), b"A");
    assert_eq!(pct_decode_once(b"%61%62%63"), b"abc");
    assert_eq!(pct_decode_once(b"%20"), b" ");
    assert_eq!(pct_decode_once(b"%25"), b"%");
    assert_eq!(pct_decode_once(b"%00"), b"\x00");
    assert_eq!(pct_decode_once(b"%ff"), b"\xff");
    assert_eq!(pct_decode_once(b"%Ff"), b"\xff");
    assert_eq!(
        pct_decode_once(b"/cgi-bin/.%2e/.%2e/etc/passwd"),
        b"/cgi-bin/../../etc/passwd"
    );
    assert_eq!(pct_decode_once(b"a%41b"), b"aAb");
}

#[test]
fn pct_decode_once_is_single_pass_and_literal_on_invalid() {
    // Une seule passe : %252e devient %2e, jamais ".".
    assert_eq!(pct_decode_once(b"%252e"), b"%2e");
    assert_eq!(pct_decode_once(b"%25252e"), b"%252e");
    // Sequences invalides : litterales, octet par octet.
    assert_eq!(pct_decode_once(b"%zz"), b"%zz");
    assert_eq!(pct_decode_once(b"%2"), b"%2");
    assert_eq!(pct_decode_once(b"%"), b"%");
    assert_eq!(pct_decode_once(b"%g0"), b"%g0");
    assert_eq!(pct_decode_once(b"%0g"), b"%0g");
    assert_eq!(pct_decode_once(b"%2g%41"), b"%2gA");
    assert_eq!(pct_decode_once(b"%41%"), b"A%");
    assert_eq!(pct_decode_once(b"%%41"), b"%A");
    assert_eq!(pct_decode_once(b"%41%zz%42"), b"A%zzB");
    // Tous les octets non ASCII restent intacts.
    assert_eq!(
        pct_decode_once(&[0x80, 0xff, b'%', b'4', b'1']),
        vec![0x80, 0xff, b'A']
    );
}

#[test]
fn remove_dot_segments_rfc3986_examples() {
    assert_eq!(remove_dot_segments(b"/a/b/c/./../../g"), b"/a/g");
    assert_eq!(remove_dot_segments(b"mid/content=5/../6"), b"mid/6");
}

#[test]
fn remove_dot_segments_rules() {
    let cases: &[(&[u8], &[u8])] = &[
        (b"", b""),
        (b"/", b"/"),
        (b"abc", b"abc"),
        (b"abc/def", b"abc/def"),
        (b"a/b/", b"a/b/"),
        (b".", b""),
        (b"..", b""),
        (b"./", b""),
        (b"../", b""),
        (b"./a", b"a"),
        (b"../a", b"a"),
        (b"a/./b", b"a/b"),
        (b"a/../b", b"/b"),
        (b"a/..", b"/"),
        (b"a/b/..", b"a/"),
        (b"/a/./b", b"/a/b"),
        (b"/a/b/.", b"/a/b/"),
        (b"/a/b/..", b"/a/"),
        (b"/.", b"/"),
        (b"/..", b"/"),
        (b"/./", b"/"),
        (b"/../", b"/"),
        (b"/./a", b"/a"),
        (b"/../a", b"/a"),
        (b"/a//b", b"/a//b"),
        (b"///", b"///"),
        (b"/a/b/../../..", b"/"),
        (b"/a/b/c/./../../g", b"/a/g"),
        (b"/cgi-bin/../../../../etc/passwd", b"/etc/passwd"),
        (b"/cgi-bin/../../../../etc/passwd/", b"/etc/passwd/"),
        (b"/a/b/../../../c", b"/c"),
        (b"/a/b/../..", b"/"),
        (b"/a/b/../../..", b"/"),
    ];
    for (input, expected) in cases {
        assert_eq!(
            remove_dot_segments(input),
            *expected,
            "input {:?}",
            String::from_utf8_lossy(input)
        );
    }
}

#[test]
fn remove_dot_segments_preserves_first_segment_boundaries() {
    // Premiers segments de longueur > 1, avec ou sans barre oblique initiale.
    assert_eq!(remove_dot_segments(b"/abc/def"), b"/abc/def");
    assert_eq!(remove_dot_segments(b"/alpha/./beta"), b"/alpha/beta");
    assert_eq!(remove_dot_segments(b"abc/def"), b"abc/def");
    assert_eq!(remove_dot_segments(b"alpha/./beta"), b"alpha/beta");
    // Un point final dans un segment ordinaire n'est pas un segment point.
    assert_eq!(remove_dot_segments(b"/alpha./beta"), b"/alpha./beta");
    assert_eq!(remove_dot_segments(b"alpha./beta"), b"alpha./beta");
    assert_eq!(remove_dot_segments(b"/abc/def."), b"/abc/def.");
    assert_eq!(remove_dot_segments(b"abc/def."), b"abc/def.");
    assert_eq!(remove_dot_segments(b"/abc/def.."), b"/abc/def..");
    assert_eq!(remove_dot_segments(b"abc/def.."), b"abc/def..");
}

#[test]
fn apply_view_dispatches() {
    let input = b"/cgi-bin/.%2e/.%2e/etc/passwd";
    assert_eq!(apply_view(input, View::Raw), input.to_vec());
    assert_eq!(
        apply_view(input, View::PctDecodedOnce),
        b"/cgi-bin/../../etc/passwd".to_vec()
    );
    assert_eq!(
        apply_view(input, View::PctDecodedNormalized),
        b"/etc/passwd".to_vec()
    );
    assert_eq!(apply_view(b"%252e", View::Raw), b"%252e".to_vec());
    assert_eq!(apply_view(b"%252e", View::PctDecodedOnce), b"%2e".to_vec());
    assert_eq!(
        apply_view(b"%252e", View::PctDecodedNormalized),
        b"%2e".to_vec()
    );
}

#[test]
fn string_op_matches_all_operators() {
    // equals
    assert!(string_op_matches(StringOp::Equals, b"abc", b"abc"));
    assert!(!string_op_matches(StringOp::Equals, b"abc", b"abd"));
    assert!(!string_op_matches(StringOp::Equals, b"abc", b"ab"));
    assert!(string_op_matches(StringOp::Equals, b"", b""));
    assert!(!string_op_matches(StringOp::Equals, b"a", b""));
    // prefix
    assert!(string_op_matches(StringOp::Prefix, b"abc", b"ab"));
    assert!(string_op_matches(StringOp::Prefix, b"abc", b""));
    assert!(string_op_matches(StringOp::Prefix, b"abc", b"abc"));
    assert!(!string_op_matches(StringOp::Prefix, b"abc", b"bc"));
    assert!(!string_op_matches(StringOp::Prefix, b"abc", b"abcd"));
    // suffix
    assert!(string_op_matches(StringOp::Suffix, b"abc", b"bc"));
    assert!(string_op_matches(StringOp::Suffix, b"abc", b""));
    assert!(string_op_matches(StringOp::Suffix, b"abc", b"abc"));
    assert!(!string_op_matches(StringOp::Suffix, b"abc", b"ab"));
    assert!(!string_op_matches(StringOp::Suffix, b"abc", b"zabc"));
    // contains
    assert!(string_op_matches(StringOp::Contains, b"abc", b"b"));
    assert!(string_op_matches(StringOp::Contains, b"abc", b"abc"));
    assert!(string_op_matches(StringOp::Contains, b"abc", b""));
    assert!(!string_op_matches(StringOp::Contains, b"abc", b"d"));
    assert!(!string_op_matches(StringOp::Contains, b"abc", b"abcd"));
    assert!(!string_op_matches(StringOp::Contains, b"", b"a"));
    assert!(string_op_matches(StringOp::Contains, b"", b""));
    // not_contains
    assert!(string_op_matches(StringOp::NotContains, b"abc", b"d"));
    assert!(!string_op_matches(StringOp::NotContains, b"abc", b"b"));
    assert!(!string_op_matches(StringOp::NotContains, b"abc", b""));
    assert!(string_op_matches(StringOp::NotContains, b"", b"a"));
    // icontains
    assert!(string_op_matches(StringOp::Icontains, b"xxABCxx", b"abc"));
    assert!(string_op_matches(StringOp::Icontains, b"xxabcxx", b"ABC"));
    assert!(string_op_matches(StringOp::Icontains, b"ABC", b"abc"));
    assert!(string_op_matches(StringOp::Icontains, b"abc", b""));
    assert!(!string_op_matches(StringOp::Icontains, b"abc", b"d"));
    assert!(!string_op_matches(StringOp::Icontains, b"abc", b"abcd"));
    assert!(!string_op_matches(StringOp::Icontains, b"abc", b"aBcD"));
    // Insensible a la casse ASCII uniquement : É (C3 89) ne correspond pas a é (C3 A9).
    assert!(!string_op_matches(
        StringOp::Icontains,
        "É".as_bytes(),
        "é".as_bytes()
    ));
    assert!(string_op_matches(
        StringOp::Icontains,
        "É".as_bytes(),
        "É".as_bytes()
    ));
    // Bytes non ASCII : la casse ASCII ne touche pas les octets >= 0x80.
    assert!(string_op_matches(
        StringOp::Icontains,
        &[0xC3, 0x89, b'A'],
        &[0xC3, 0x89, b'a']
    ));
    assert!(!string_op_matches(
        StringOp::Icontains,
        &[0xC3, 0x89],
        &[0xC3, 0xa9]
    ));
}

// ---------------------------------------------------------------------------
// canonical
// ---------------------------------------------------------------------------

fn canonical(input: &str) -> String {
    let value: serde_json::Value = serde_json::from_str(input).unwrap();
    canonicalize_json(&value).unwrap()
}

#[test]
fn canonical_sorts_keys_and_removes_whitespace() {
    assert_eq!(canonical("{\"b\":1,\"a\":2}"), "{\"a\":2,\"b\":1}");
    assert_eq!(
        canonical("  { \"z\" : [ 1 , 2 ] , \"a\" : { \"y\" : 1 , \"x\" : 2 } }  "),
        "{\"a\":{\"x\":2,\"y\":1},\"z\":[1,2]}"
    );
    assert_eq!(canonical("{\"a\":{},\"b\":[]}"), "{\"a\":{},\"b\":[]}");
    assert_eq!(canonical("[]"), "[]");
    assert_eq!(canonical("{}"), "{}");
    assert_eq!(canonical("null"), "null");
    assert_eq!(canonical("true"), "true");
    assert_eq!(canonical("false"), "false");
    assert_eq!(
        canonical("{\"z\":[true,false,null],\"a\":{\"y\":\"x\",\"b\":-5}}"),
        "{\"a\":{\"b\":-5,\"y\":\"x\"},\"z\":[true,false,null]}"
    );
}

#[test]
fn canonical_strings_follow_rfc8785_subset() {
    assert_eq!(
        canonical("{\"k\":\"a\\\"b\\\\c\\n\\u0001\"}"),
        "{\"k\":\"a\\\"b\\\\c\\n\\u0001\"}"
    );
    assert_eq!(
        canonical("{\"k\":\"\\u0008\\u000c\\r\\t\"}"),
        "{\"k\":\"\\b\\f\\r\\t\"}"
    );
    assert_eq!(canonical("{\"k\":\"\\u001f\"}"), "{\"k\":\"\\u001f\"}");
    assert_eq!(canonical("{\"a\\\"b\":1}"), "{\"a\\\"b\":1}");
    assert_eq!(
        canonical("{\"é\":\"ü\",\"a\":\"z\"}"),
        "{\"a\":\"z\",\"é\":\"ü\"}"
    );
    assert_eq!(canonical("{\"k\":\"<>&/\"}"), "{\"k\":\"<>&/\"}");
}

#[test]
fn canonical_orders_keys_by_code_point_not_utf16() {
    // U+FFFF precede U+1D11E par point de code, alors qu'en UTF-16 le surrogate
    // pair (D834 DD1E) precede FFFF.
    let input = "{\"\\uffff\":1,\"\\ud834\\udd1e\":2}";
    let expected = format!("{{\"{}\":1,\"{}\":2}}", '\u{FFFF}', '\u{1D11E}');
    assert_eq!(canonical(input), expected);
    // Verification d'ordre : b < a faux, mais prefixed names tries proprement.
    assert_eq!(canonical("{\"ab\":1,\"a\":2}"), "{\"a\":2,\"ab\":1}");
    assert_eq!(canonical("{\"a10\":1,\"a2\":2}"), "{\"a10\":1,\"a2\":2}");
}

#[test]
fn canonical_integers_only() {
    assert_eq!(canonical("0"), "0");
    assert_eq!(canonical("-1"), "-1");
    assert_eq!(canonical("42"), "42");
    assert_eq!(canonical("18446744073709551615"), "18446744073709551615");
    assert_eq!(canonical("-9223372036854775808"), "-9223372036854775808");
    assert_eq!(canonical("9223372036854775807"), "9223372036854775807");
    assert_eq!(canonical("[1,-2,3]"), "[1,-2,3]");
}

#[test]
fn canonical_refuses_floats() {
    let one_point_five = json!({ "a": 1.5 });
    assert_eq!(
        canonicalize_json(&one_point_five),
        Err(CanonicalError::FloatNotAllowed)
    );
    let one_point_zero = json!({ "a": 1.0 });
    assert_eq!(
        canonicalize_json(&one_point_zero),
        Err(CanonicalError::FloatNotAllowed)
    );
    let nested = json!({ "a": [1, { "b": 2.5 }] });
    assert_eq!(
        canonicalize_json(&nested),
        Err(CanonicalError::FloatNotAllowed)
    );
    let parsed: serde_json::Value = serde_json::from_str("{\"x\":1e3}").unwrap();
    assert_eq!(
        canonicalize_json(&parsed),
        Err(CanonicalError::FloatNotAllowed)
    );
    assert_eq!(
        canonicalize_json(&json!(0.5)),
        Err(CanonicalError::FloatNotAllowed)
    );
}

#[test]
fn canonical_error_display() {
    assert_eq!(
        CanonicalError::FloatNotAllowed.to_string(),
        "nombre flottant interdit dans le JSON canonique"
    );
    assert_eq!(
        CanonicalError::Serialization("boom".to_string()).to_string(),
        "erreur de serialisation JSON : boom"
    );
    let as_error: &dyn std::error::Error = &CanonicalError::FloatNotAllowed;
    assert!(as_error.source().is_none());
}

// ---------------------------------------------------------------------------
// time
// ---------------------------------------------------------------------------

#[test]
fn format_rfc3339_micros_reference_vectors() {
    let cases: &[(u64, &str)] = &[
        (0, "1970-01-01T00:00:00.000000Z"),
        (1, "1970-01-01T00:00:00.000001Z"),
        (999, "1970-01-01T00:00:00.000999Z"),
        (999_999, "1970-01-01T00:00:00.999999Z"),
        (1_000_000, "1970-01-01T00:00:01.000000Z"),
        (59_999_999, "1970-01-01T00:00:59.999999Z"),
        (60_000_000, "1970-01-01T00:01:00.000000Z"),
        (3_600_000_000, "1970-01-01T01:00:00.000000Z"),
        (86_399_999_999, "1970-01-01T23:59:59.999999Z"),
        (86_400_000_000, "1970-01-02T00:00:00.000000Z"),
        (3_661_000_000, "1970-01-01T01:01:01.000000Z"),
        (946_684_799_999_999, "1999-12-31T23:59:59.999999Z"),
        (951_782_400_000_000, "2000-02-29T00:00:00.000000Z"),
        (951_868_800_000_000, "2000-03-01T00:00:00.000000Z"),
        (1_700_000_000_000_000, "2023-11-14T22:13:20.000000Z"),
        (1_704_067_200_000_000, "2024-01-01T00:00:00.000000Z"),
        (1_709_164_799_999_999, "2024-02-28T23:59:59.999999Z"),
        (1_709_210_096_789_012, "2024-02-29T12:34:56.789012Z"),
        (1_709_251_200_000_000, "2024-03-01T00:00:00.000000Z"),
        (1_735_689_599_999_999, "2024-12-31T23:59:59.999999Z"),
        (1_798_761_599_999_999, "2026-12-31T23:59:59.999999Z"),
        (4_107_542_400_000_000, "2100-03-01T00:00:00.000000Z"),
    ];
    for (micros, expected) in cases {
        assert_eq!(format_rfc3339_micros(*micros), *expected, "micros {micros}");
    }
}

#[test]
fn format_rfc3339_micros_total_on_u64_max() {
    let text = format_rfc3339_micros(u64::MAX);
    assert!(text.ends_with('Z'));
    assert!(text.contains('T'));
    assert!(text.contains('.'));
    assert!(text.len() > 20);
    let year: u64 = text[..4].parse().unwrap();
    assert!(year >= 1970);
}

// ---------------------------------------------------------------------------
// ids
// ---------------------------------------------------------------------------

#[test]
fn derive_seed_is_sha256_parent_nul_label() {
    let parent = [0x11u8; 32];
    let expected_input = {
        let mut input = Vec::new();
        input.extend_from_slice(&parent);
        input.push(0x00);
        input.extend_from_slice(b"session-1");
        input
    };
    assert_eq!(
        derive_seed(&parent, b"session-1"),
        sha256_bytes(&expected_input)
    );
    assert_eq!(
        derive_seed(&parent, b"session-1"),
        derive_seed(&parent, b"session-1")
    );
    assert_ne!(
        derive_seed(&parent, b"session-1"),
        derive_seed(&parent, b"session-2")
    );
    assert_ne!(derive_seed(&parent, b""), derive_seed(&[0x12u8; 32], b""));
    // La separation par 0x00 distingue des decoupages differents du meme libelle.
    assert_ne!(derive_seed(&parent, b"ab"), derive_seed(&parent, b"a\x00b"));
    // Le resultat n'est pas la concatenation triviale.
    assert_ne!(derive_seed(&parent, b""), parent);
    let empty_label = derive_seed(&parent, b"");
    let mut expected_empty = Vec::new();
    expected_empty.extend_from_slice(&parent);
    expected_empty.push(0x00);
    assert_eq!(empty_label, sha256_bytes(&expected_empty));
}

#[test]
fn uuid_v7_layout_and_masking() {
    assert_eq!(uuid_v7(0, 0, 0), "00000000-0000-7000-8000-000000000000");
    assert_eq!(
        uuid_v7(0x0123_4567_89AB, 0xABC, 0x0123_4567_89AB_CDEF),
        "01234567-89ab-7abc-8123-456789abcdef"
    );
    // Valeurs maximales des champs utiles.
    assert_eq!(
        uuid_v7(0xFFFF_FFFF_FFFF, 0x0FFF, 0x3FFF_FFFF_FFFF_FFFF),
        "ffffffff-ffff-7fff-bfff-ffffffffffff"
    );
    // Bits surnumeraires de rand_a ignores (12 bits utiles).
    assert_eq!(
        uuid_v7(0, 0xFFFF, 0),
        "00000000-0000-7fff-8000-000000000000"
    );
    assert_eq!(
        uuid_v7(0, 0x1000, 0),
        "00000000-0000-7000-8000-000000000000"
    );
    assert_eq!(
        uuid_v7(0, 0xF123, 0),
        "00000000-0000-7123-8000-000000000000"
    );
    // Bits surnumeraires de rand_b ignores (62 bits utiles).
    assert_eq!(
        uuid_v7(0, 0, u64::MAX),
        "00000000-0000-7000-bfff-ffffffffffff"
    );
    // Horodatage tronque a 48 bits.
    assert_eq!(
        uuid_v7(0x1_0000_0000_0000, 0, 0),
        "00000000-0000-7000-8000-000000000000"
    );
    assert_eq!(
        uuid_v7(0x1_0123_4567_89AB, 0, 0),
        "01234567-89ab-7000-8000-000000000000"
    );
}

#[test]
fn uuid_v7_parses_as_rfc9562_v7() {
    let id = uuid_v7(1_700_000_000_123, 0x123, 0x0042_0000_0000_0001);
    let parsed = Uuid::parse_str(&id).unwrap();
    assert_eq!(parsed.get_version_num(), 7);
    assert_eq!(parsed.get_variant(), uuid::Variant::RFC4122);
    let (secs, nanos) = parsed.get_timestamp().unwrap().to_unix();
    assert_eq!(secs, 1_700_000_000);
    assert_eq!(nanos, 123_000_000);
    assert_eq!(parsed.simple().to_string(), id.replace('-', ""));
}

#[test]
fn seeded_uuid_v7_is_deterministic_and_unique() {
    let mut first = SeededUuidV7::from_seed([7u8; 32]);
    let mut second = SeededUuidV7::from_seed([7u8; 32]);
    let mut other = SeededUuidV7::from_seed([8u8; 32]);
    let mut ids_a = Vec::new();
    let mut ids_b = Vec::new();
    for millis in [1_700_000_000_000u64, 1_700_000_000_001, 1_700_000_000_002] {
        ids_a.push(first.next_id(millis));
        ids_b.push(second.next_id(millis));
    }
    assert_eq!(ids_a, ids_b);
    assert_eq!(ids_a.len(), 3);
    assert_ne!(ids_a[0], ids_a[1]);
    assert_ne!(ids_a[1], ids_a[2]);
    assert_ne!(ids_a[0], ids_a[2]);
    assert_ne!(ids_a[0], other.next_id(1_700_000_000_000));
    for (index, id) in ids_a.iter().enumerate() {
        let parsed = Uuid::parse_str(id).unwrap();
        let millis = 1_700_000_000_000u64 + index as u64;
        assert_eq!(parsed.get_version_num(), 7);
        assert_eq!(parsed.get_variant(), uuid::Variant::RFC4122);
        let (secs, nanos) = parsed.get_timestamp().unwrap().to_unix();
        assert_eq!(secs, millis / 1_000);
        assert_eq!(nanos, ((millis % 1_000) * 1_000_000) as u32);
    }
    // Valeurs de reference (golden) : tout changement de flux ou de masque casse.
    assert_eq!(ids_a[0], "018bcfe5-6800-72f6-bc15-0b6a10cde4a3");
    assert_eq!(ids_a[1], "018bcfe5-6801-7736-8174-ec738879b009");
}

// ---------------------------------------------------------------------------
// capture
// ---------------------------------------------------------------------------

#[test]
fn project_bytes_without_truncation() {
    let mut budget = 100u64;
    let capture = project_bytes(b"hello", CaptureEncoding::Utf8Lossy, 10, &mut budget);
    assert_eq!(capture.encoding, CaptureEncoding::Utf8Lossy);
    assert_eq!(capture.value, "hello");
    assert_eq!(capture.observed_bytes, 5);
    assert_eq!(capture.stored_bytes, 5);
    assert!(!capture.truncated);
    assert_eq!(capture.sha256, sha256_hex(b"hello"));
    assert_eq!(budget, 95);
    assert_eq!(capture.encoding_name(), "utf8_lossy");
}

#[test]
fn project_bytes_truncation_boundaries_and_hash_of_observed() {
    let mut budget = 100u64;
    let exact = project_bytes(b"hello", CaptureEncoding::Utf8Lossy, 5, &mut budget);
    assert!(!exact.truncated);
    assert_eq!(exact.stored_bytes, 5);
    assert_eq!(exact.value, "hello");
    assert_eq!(budget, 95);

    let mut budget = 100u64;
    let truncated = project_bytes(b"hello", CaptureEncoding::Utf8Lossy, 4, &mut budget);
    assert!(truncated.truncated);
    assert_eq!(truncated.observed_bytes, 5);
    assert_eq!(truncated.stored_bytes, 4);
    assert_eq!(truncated.value, "hell");
    // Le hash porte sur les octets observes d'origine, pas sur le stock.
    assert_eq!(truncated.sha256, sha256_hex(b"hello"));
    assert_ne!(truncated.sha256, sha256_hex(b"hell"));
    assert_eq!(budget, 96);

    // Taille nulle : tout est tronque, valeur vide.
    let mut budget = 100u64;
    let zero = project_bytes(b"hello", CaptureEncoding::Utf8Lossy, 0, &mut budget);
    assert!(zero.truncated);
    assert_eq!(zero.stored_bytes, 0);
    assert_eq!(zero.observed_bytes, 5);
    assert_eq!(zero.value, "");
    assert_eq!(zero.sha256, sha256_hex(b"hello"));
    assert_eq!(budget, 100);
}

#[test]
fn project_bytes_budget_boundaries() {
    let mut budget = 3u64;
    let limited = project_bytes(b"hello", CaptureEncoding::Utf8Lossy, 10, &mut budget);
    assert_eq!(limited.stored_bytes, 3);
    assert_eq!(limited.value, "hel");
    assert!(limited.truncated);
    assert_eq!(budget, 0);

    // Budget epuise : stock 0.
    let limited = project_bytes(b"hello", CaptureEncoding::Utf8Lossy, 10, &mut budget);
    assert_eq!(limited.stored_bytes, 0);
    assert_eq!(limited.value, "");
    assert!(limited.truncated);
    assert_eq!(budget, 0);

    // Budget exactement egal a la taille observee.
    let mut budget = 5u64;
    let exact = project_bytes(b"hello", CaptureEncoding::Utf8Lossy, 10, &mut budget);
    assert!(!exact.truncated);
    assert_eq!(exact.stored_bytes, 5);
    assert_eq!(budget, 0);
}

#[test]
fn project_bytes_base64url_encoding() {
    let mut budget = 100u64;
    let capture = project_bytes(b"foo", CaptureEncoding::Base64, 10, &mut budget);
    assert_eq!(capture.value, "Zm9v");
    assert_eq!(capture.encoding_name(), "base64url");
    assert_eq!(capture.observed_bytes, 3);
    assert_eq!(capture.stored_bytes, 3);
    assert!(!capture.truncated);
    assert_eq!(capture.sha256, sha256_hex(b"foo"));

    let mut budget = 100u64;
    let truncated = project_bytes(b"abc", CaptureEncoding::Base64, 2, &mut budget);
    assert_eq!(truncated.value, "YWI");
    assert_eq!(truncated.stored_bytes, 2);
    assert_eq!(truncated.observed_bytes, 3);
    assert!(truncated.truncated);
    assert_eq!(truncated.sha256, sha256_hex(b"abc"));

    let mut budget = 100u64;
    let bytes = project_bytes(&[0xfb, 0xff], CaptureEncoding::Base64, 10, &mut budget);
    assert_eq!(bytes.value, "-_8");
}

#[test]
fn project_bytes_utf8_lossy_and_invalid_sequences() {
    let mut budget = 100u64;
    let invalid = project_bytes(&[0xff, b'a'], CaptureEncoding::Utf8Lossy, 10, &mut budget);
    assert_eq!(invalid.value, "\u{FFFD}a");
    assert_eq!(invalid.observed_bytes, 2);
    assert_eq!(invalid.stored_bytes, 2);
    assert!(!invalid.truncated);
    assert_eq!(invalid.sha256, sha256_hex(&[0xff, b'a']));

    // Troncature au milieu d'une sequence UTF-8 : remplacement U+FFFD.
    let mut budget = 100u64;
    let cut = project_bytes("é".as_bytes(), CaptureEncoding::Utf8Lossy, 1, &mut budget);
    assert_eq!(cut.value, "\u{FFFD}");
    assert_eq!(cut.stored_bytes, 1);
    assert_eq!(cut.observed_bytes, 2);
    assert!(cut.truncated);

    // Sequence complete conservee.
    let mut budget = 100u64;
    let full = project_bytes("é".as_bytes(), CaptureEncoding::Utf8Lossy, 2, &mut budget);
    assert_eq!(full.value, "é");
    assert!(!full.truncated);
}

#[test]
fn project_bytes_empty_observed() {
    let mut budget = 0u64;
    let empty = project_bytes(b"", CaptureEncoding::Utf8Lossy, 10, &mut budget);
    assert_eq!(empty.value, "");
    assert_eq!(empty.observed_bytes, 0);
    assert_eq!(empty.stored_bytes, 0);
    assert!(!empty.truncated);
    assert_eq!(empty.sha256, sha256_hex(b""));
    assert_eq!(budget, 0);
    let manual = BoundedCapture {
        encoding: CaptureEncoding::Base64,
        value: "eA".to_string(),
        observed_bytes: 1,
        stored_bytes: 1,
        truncated: false,
        sha256: sha256_hex(b"x"),
    };
    assert_eq!(manual.encoding_name(), "base64url");
}

// ---------------------------------------------------------------------------
// fingerprint
// ---------------------------------------------------------------------------

#[test]
fn render_error_template_substitutes_env_only() {
    let env = RenderEnv::new("web-intranet-01", 8080);
    assert_eq!(env.render_error_template("plain"), "plain");
    assert_eq!(env.render_error_template(""), "");
    assert_eq!(
        env.render_error_template("{{env.hostname}}"),
        "web-intranet-01"
    );
    assert_eq!(env.render_error_template("{{env.port}}"), "8080");
    assert_eq!(
        env.render_error_template("Host {{env.hostname}} on port {{env.port}}!"),
        "Host web-intranet-01 on port 8080!"
    );
    assert_eq!(
        env.render_error_template("{{env.hostname}}{{env.hostname}}:{{env.port}}{{env.port}}"),
        "web-intranet-01web-intranet-01:80808080"
    );
    // Placeholders inconnus conserves litteralement.
    assert_eq!(env.render_error_template("{{other}}"), "{{other}}");
    assert_eq!(
        env.render_error_template("{{ env.hostname }}"),
        "{{ env.hostname }}"
    );
    assert_eq!(
        env.render_error_template("{{ENV.HOSTNAME}}"),
        "{{ENV.HOSTNAME}}"
    );
    assert_eq!(
        env.render_error_template("a{{x}}b{{env.hostname}}c{{y}}d"),
        "a{{x}}bweb-intranet-01c{{y}}d"
    );
    assert_eq!(env.render_error_template("{{}}"), "{{}}");
    // Un {{ non ferme reste litteral.
    assert_eq!(
        env.render_error_template("x{{env.hostname"),
        "x{{env.hostname"
    );
    assert_eq!(env.render_error_template("x{{y"), "x{{y");
    assert_eq!(env.render_error_template("{{"), "{{");
    assert_eq!(env.render_error_template("{single}"), "{single}");
    assert_eq!(env.render_error_template("a}}b"), "a}}b");
    assert_eq!(
        env.render_error_template("{{{{env.hostname}}}}"),
        "{{{{env.hostname}}}}"
    );
    // Kills span.
    let _ = RenderEnv::new(String::from("owned"), 0);
    let zero_port = RenderEnv::new("h", 0);
    assert_eq!(zero_port.render_error_template("[{{env.port}}]"), "[0]");
}

#[test]
fn render_error_template_escapes_hostname() {
    let env = RenderEnv::new("a&b<c>\"d'e", 65535);
    assert_eq!(
        env.render_error_template("<p>{{env.hostname}}:{{env.port}}</p>"),
        "<p>a&amp;b&lt;c&gt;&quot;d&#39;e:65535</p>"
    );
    let env = RenderEnv::new("safe.example", 80);
    assert_eq!(
        env.render_error_template("<p>{{env.hostname}}:{{env.port}}</p>"),
        "<p>safe.example:80</p>"
    );
}

#[test]
fn profile_digest_and_canonical_profile_digest() {
    assert_eq!(profile_digest("abc"), sha256_hex(b"abc"));
    assert_eq!(
        profile_digest("{\"a\":1}"),
        "015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862"
    );
    assert_eq!(profile_digest(""), sha256_hex(b""));

    let profile = json!({"b": 2, "a": 1});
    let digest = canonical_profile_digest(&profile).unwrap();
    assert_eq!(digest, profile_digest("{\"a\":1,\"b\":2}"));
    assert_eq!(digest, sha256_hex(b"{\"a\":1,\"b\":2}"));
    let nested = json!({"z": [1, true, null], "a": {"y": "x", "b": -5}});
    assert_eq!(
        canonical_profile_digest(&nested).unwrap(),
        sha256_hex(b"{\"a\":{\"b\":-5,\"y\":\"x\"},\"z\":[1,true,null]}".as_slice())
    );
    let float_profile = json!({"cpu": 1.5});
    assert_eq!(
        canonical_profile_digest(&float_profile),
        Err(CanonicalError::FloatNotAllowed)
    );
    // Un objet non canonique et sa forme canonique donnent le meme digest.
    let raw = json!({"b": {"d": 4, "c": 3}, "a": 1});
    let canonical_value: serde_json::Value =
        serde_json::from_str(&canonicalize_json(&raw).unwrap()).unwrap();
    assert_eq!(
        canonical_profile_digest(&raw).unwrap(),
        canonical_profile_digest(&canonical_value).unwrap()
    );
}
