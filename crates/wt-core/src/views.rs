//! Vues de correspondance (ADR-0001 D11) : brut, decode pourcent une passe,
//! decode puis normalisation de chemin (retrait des segments point, RFC 3986 section 5.2.4).
//!
//! Aucune boucle de decodage : une seule passe de decodage pourcent au maximum.

use crate::model::{StringOp, View};

/// Decode pourcent une seule passe (RFC 3986 section 2.1).
///
/// Les sequences invalides (`%` non suivi de deux chiffres hexadecimaux) restent
/// litterales, octet par octet. Aucune panique possible.
pub fn pct_decode_once(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut index = 0usize;
    while let Some(&byte) = input.get(index) {
        if byte == b'%' {
            let high = input
                .get(index.saturating_add(1))
                .copied()
                .and_then(hex_value);
            let low = input
                .get(index.saturating_add(2))
                .copied()
                .and_then(hex_value);
            if let (Some(high), Some(low)) = (high, low) {
                out.push(high.wrapping_shl(4) | low);
                index = index.saturating_add(3);
                continue;
            }
        }
        out.push(byte);
        index = index.saturating_add(1);
    }
    out
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte
            .checked_sub(b'a')
            .and_then(|value| value.checked_add(10)),
        b'A'..=b'F' => byte
            .checked_sub(b'A')
            .and_then(|value| value.checked_add(10)),
        _ => None,
    }
}

/// Retire les segments `.` et `..` d'un chemin (RFC 3986 section 5.2.4).
///
/// Les `..` au-dessus de la racine sont absorbes (la racine reste racine) et
/// une barre oblique finale est preservee.
pub fn remove_dot_segments(input: &[u8]) -> Vec<u8> {
    let mut remaining = input;
    let mut output: Vec<u8> = Vec::with_capacity(input.len());
    while !remaining.is_empty() {
        if let Some(rest) = remaining.strip_prefix(b"../") {
            remaining = rest;
        } else if let Some(rest) = remaining.strip_prefix(b"./") {
            remaining = rest;
        } else if remaining == b"/." {
            remaining = b"/";
        } else if remaining.starts_with(b"/./") {
            remaining = advance(remaining, 2);
        } else if remaining == b"/.." {
            pop_last_segment(&mut output);
            remaining = b"/";
        } else if remaining.starts_with(b"/../") {
            pop_last_segment(&mut output);
            remaining = advance(remaining, 3);
        } else if remaining == b"." || remaining == b".." {
            remaining = b"";
        } else {
            let segment_end = first_segment_len(remaining);
            output.extend_from_slice(remaining.get(..segment_end).unwrap_or(remaining));
            remaining = advance(remaining, segment_end);
        }
    }
    output
}

fn advance(slice: &[u8], count: usize) -> &[u8] {
    slice.get(count..).unwrap_or(&[])
}

fn pop_last_segment(output: &mut Vec<u8>) {
    match output.iter().rposition(|&byte| byte == b'/') {
        Some(position) => output.truncate(position),
        None => output.clear(),
    }
}

/// Longueur du premier segment de chemin, barre oblique initiale comprise,
/// jusqu'a la barre oblique suivante exclue (regle E de la RFC 3986 5.2.4).
fn first_segment_len(remaining: &[u8]) -> usize {
    let search_from = usize::from(remaining.starts_with(b"/"));
    remaining
        .iter()
        .skip(search_from)
        .position(|&byte| byte == b'/')
        .map_or(remaining.len(), |position| {
            position.saturating_add(search_from)
        })
}

/// Applique une vue de correspondance a des octets.
pub fn apply_view(input: &[u8], view: View) -> Vec<u8> {
    match view {
        View::Raw => input.to_vec(),
        View::PctDecodedOnce => pct_decode_once(input),
        View::PctDecodedNormalized => remove_dot_segments(&pct_decode_once(input)),
    }
}

/// Compare une valeur (deja vue) a l'operande d'un matcher de chaine.
///
/// `contains` avec un operande vide est vrai ; `icontains` compare en ASCII
/// insensible a la casse ; aucune comparaison n'est sensible a l'Unicode.
pub fn string_op_matches(op: StringOp, haystack: &[u8], needle: &[u8]) -> bool {
    match op {
        StringOp::Equals => haystack == needle,
        StringOp::Prefix => haystack.starts_with(needle),
        StringOp::Suffix => haystack.ends_with(needle),
        StringOp::Contains => contains_bytes(haystack, needle),
        StringOp::NotContains => !contains_bytes(haystack, needle),
        StringOp::Icontains => contains_bytes_ignore_ascii_case(haystack, needle),
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn contains_bytes_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    let needle_lower: Vec<u8> = needle.iter().map(u8::to_ascii_lowercase).collect();
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(&needle_lower))
}
