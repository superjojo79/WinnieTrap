//! Helpers textuels purs : rognage OWS, echappements HTML/JSON, encodage pourcent.

/// Rogne les espaces (SP) et tabulations horizontales (HTAB) en tete et en queue
/// (ADR-0001 D12 : les valeurs d'en-tetes sont rognees avant comparaison et capture).
pub fn trim_ows(mut value: &[u8]) -> &[u8] {
    while let Some((first, rest)) = value.split_first() {
        if *first != b' ' && *first != b'\t' {
            break;
        }
        value = rest;
    }
    while let Some((last, rest)) = value.split_last() {
        if *last != b' ' && *last != b'\t' {
            break;
        }
        value = rest;
    }
    value
}

/// Echappe une chaine pour une insertion dans un contenu HTML (`& < > " '`).
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Echappe le contenu d'une chaine JSON (sans les guillemets englobants).
///
/// Suit le sous-ensemble RFC 8785 : echappements courts `\b \f \n \r \t`,
/// `\"`, `\\`, et `\u00xx` (hexadecimal minuscule) pour les autres caracteres
/// de controle. Les caracteres non ASCII restent tels quels.
pub fn json_string_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => {
                let code = u32::from(other);
                if code < 0x20 {
                    out.push_str(&format!("\\u{code:04x}"));
                } else {
                    out.push(other);
                }
            }
        }
    }
    out
}

/// Encodage pourcent RFC 3986 : seuls les caracteres non reserves
/// (`ALPHA / DIGIT / - . _ ~`) restent litteraux, les autres octets deviennent `%HH`
/// (hexadecimal majuscule).
pub fn percent_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len());
    for &byte in input {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
