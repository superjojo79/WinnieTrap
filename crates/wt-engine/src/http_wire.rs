//! Analyse HTTP/1.x en clair cote requete, bornee et sans allocation
//! disproportionnee (ADR-0002 D19, ADR-0005 D15, D19).
//!
//! Le parseur ne rejette jamais lui-meme une requete syntaxiquement
//! reconnaissable : il transmet les champs bruts a `wt-core` qui classe les
//! erreurs d'entree (`malformed_request`, `unsupported_version`,
//! `unsupported_method`, `unsupported_transfer_coding`, `ambiguous_framing`,
//! `limit_exceeded`) et produit la reponse neutre. Seules les lignes
//! impossibles a structurer (ligne de requete sans 3 champs, en-tete sans
//! `:`, octet de controle interdit) sont transmises avec des champs vides et
//! les octets bruts, ce qui conduit `wt-core` a `malformed_request`.

use wt_core::EffectiveLimits;
use wt_core::interpreter::{Request, RequestHeader};

/// Resultat de l'analyse d'un tampon de lecture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseOutcome {
    /// Il faut lire davantage d'octets (ou attendre EOF/timeout).
    NeedMore,
    /// Une requete est prete (ou doit etre classee en erreur d'entree).
    Ready(ParsedRequest),
}

/// Requete analysee, avec metadonnees de connexion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRequest {
    /// Requete normalisee prete pour `wt-core`.
    pub request: Request,
    /// Nombre d'octets consommes dans le tampon.
    pub consumed: usize,
    /// Politique de maintien de connexion demandee par le client.
    pub keep_alive: bool,
    /// Vrai pour la methode `HEAD` (aucun corps de reponse).
    pub head_only: bool,
    /// Vrai si les champs n'ont pas pu etre structures (octets bruts seuls).
    pub degraded: bool,
}

#[derive(Debug, Clone)]
struct HeadFields {
    method: Vec<u8>,
    target: Vec<u8>,
    version: Vec<u8>,
    headers: Vec<RequestHeader>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    None,
    ContentLength(u64),
    ImmediateError,
}

fn to_usize(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

fn to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// Rogne les espaces et tabulations en debut et fin.
pub fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if *first == b' ' || *first == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = bytes.split_last() {
        if *last == b' ' || *last == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn parse_decimal_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    for &byte in bytes {
        let digit = byte.checked_sub(b'0')?;
        if digit > 9 {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(digit))?;
    }
    Some(value)
}

fn split_crlf(head: &[u8]) -> Option<Vec<&[u8]>> {
    let mut lines = Vec::new();
    let mut rest = head;
    loop {
        if let Some(position) = find_subslice(rest, b"\r\n") {
            let line = rest.get(..position)?;
            if line.contains(&b'\r') || line.contains(&b'\n') {
                return None;
            }
            lines.push(line);
            let next = position.checked_add(2)?;
            rest = rest.get(next..)?;
        } else {
            if rest.contains(&b'\r') || rest.contains(&b'\n') {
                return None;
            }
            lines.push(rest);
            break;
        }
    }
    Some(lines)
}

fn valid_header_value(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&byte| byte == b'\t' || (byte >= 0x20 && byte != 0x7F))
}

fn parse_head(head: &[u8]) -> Option<HeadFields> {
    if head.is_empty() {
        return None;
    }
    let lines = split_crlf(head)?;
    let request_line = lines.first()?;
    let parts: Vec<&[u8]> = request_line.split(|&byte| byte == b' ').collect();
    if parts.len() != 3 {
        return None;
    }
    let method = parts.first()?;
    let target = parts.get(1)?;
    let version = parts.get(2)?;
    if method.is_empty() || target.is_empty() || version.is_empty() {
        return None;
    }
    let mut headers = Vec::new();
    for line in lines.iter().skip(1) {
        if line.is_empty() {
            return None;
        }
        let colon = line.iter().position(|&byte| byte == b':')?;
        if colon == 0 {
            return None;
        }
        let name = line.get(..colon)?;
        let raw_value = line.get(colon.checked_add(1)?..)?;
        if !valid_header_value(raw_value) {
            return None;
        }
        let value = trim_ows(raw_value);
        headers.push(RequestHeader {
            name: name.to_vec(),
            value: value.to_vec(),
        });
    }
    Some(HeadFields {
        method: method.to_vec(),
        target: target.to_vec(),
        version: version.to_vec(),
        headers,
    })
}

fn analyze_framing(headers: &[RequestHeader]) -> Framing {
    let mut has_te = false;
    let mut cl_count = 0usize;
    let mut cl_value: Option<u64> = None;
    let mut cl_invalid = false;
    for header in headers {
        if header.name.eq_ignore_ascii_case(b"transfer-encoding") {
            has_te = true;
        } else if header.name.eq_ignore_ascii_case(b"content-length") {
            cl_count = cl_count.saturating_add(1);
            match parse_decimal_u64(trim_ows(&header.value)) {
                Some(value) => cl_value = Some(value),
                None => cl_invalid = true,
            }
        }
    }
    if has_te || cl_count > 1 || cl_invalid {
        return Framing::ImmediateError;
    }
    match cl_value {
        // cl_value n'est renseigne qu'apres un unique Content-Length valide,
        // car plus d'un en-tete ou une valeur invalide declenche ImmediateError.
        Some(value) => Framing::ContentLength(value),
        None => Framing::None,
    }
}

/// Politique de maintien de connexion HTTP/1.x : HTTP/1.1 persiste sauf
/// `Connection: close` ; HTTP/1.0 se ferme sauf `Connection: keep-alive`.
pub fn connection_keep_alive(version: &[u8], headers: &[RequestHeader]) -> bool {
    let mut has_close = false;
    let mut has_keep_alive = false;
    for header in headers {
        if header.name.eq_ignore_ascii_case(b"connection") {
            for token in header.value.split(|&byte| byte == b',') {
                let token = trim_ows(token);
                if token.eq_ignore_ascii_case(b"close") {
                    has_close = true;
                } else if token.eq_ignore_ascii_case(b"keep-alive") {
                    has_keep_alive = true;
                }
            }
        }
    }
    if version == b"HTTP/1.1" {
        !has_close
    } else if version == b"HTTP/1.0" {
        has_keep_alive && !has_close
    } else {
        false
    }
}

fn raw_only_request(raw: Vec<u8>) -> Request {
    Request {
        method: Vec::new(),
        target: Vec::new(),
        version: Vec::new(),
        headers: Vec::new(),
        body: Vec::new(),
        raw,
    }
}

fn structured_request(fields: &HeadFields, raw: Vec<u8>, body: Vec<u8>) -> Request {
    Request {
        method: fields.method.clone(),
        target: fields.target.clone(),
        version: fields.version.clone(),
        headers: fields.headers.clone(),
        body,
        raw,
    }
}

fn degraded_outcome(buffer: &[u8], max_request_bytes: usize) -> ParseOutcome {
    let cap = max_request_bytes.saturating_add(1);
    let raw_len = buffer.len().min(cap);
    let raw = buffer.get(..raw_len).unwrap_or(buffer).to_vec();
    let consumed = raw.len();
    ParseOutcome::Ready(ParsedRequest {
        request: raw_only_request(raw),
        consumed,
        keep_alive: false,
        head_only: false,
        degraded: true,
    })
}

/// Analyse le prochain debut de requete dans `buffer`.
///
/// Retourne `NeedMore` si la requete n'est pas encore complete (tete absente
/// et taille sous la borne, ou corps `Content-Length` incomplet).
///
/// `max_request_bytes` borne la premiere requete, pas le tampon : les octets
/// qui suivent une requete complete n'influencent pas son evaluation.
pub fn parse_next(buffer: &[u8], limits: &EffectiveLimits) -> ParseOutcome {
    let max_request_bytes = to_usize(limits.max_request_bytes);
    if buffer.is_empty() {
        return ParseOutcome::NeedMore;
    }
    let Some(delimiter) = find_subslice(buffer, b"\r\n\r\n") else {
        if buffer.len() > max_request_bytes {
            return degraded_outcome(buffer, max_request_bytes);
        }
        return ParseOutcome::NeedMore;
    };
    let Some(head_total) = delimiter.checked_add(4) else {
        return degraded_outcome(buffer, max_request_bytes);
    };
    if head_total > max_request_bytes {
        return degraded_outcome(buffer, max_request_bytes);
    }
    let Some(head) = buffer.get(..delimiter) else {
        return degraded_outcome(buffer, max_request_bytes);
    };
    // Tete complete sous la borne : les octets transmis en cas d'erreur sont
    // coupes a la borne, pour que l'erreur reelle ne devienne pas un
    // `limit_exceeded` cause par les octets suivants.
    let bounded = buffer.get(..max_request_bytes).unwrap_or(buffer);
    let Some(fields) = parse_head(head) else {
        return degraded_outcome(bounded, max_request_bytes);
    };
    let keep_alive = connection_keep_alive(&fields.version, &fields.headers);
    let head_only = fields.method == b"HEAD";
    match analyze_framing(&fields.headers) {
        Framing::ImmediateError => {
            // Fin de requete indeterminable : tout le tampon est consomme.
            let body = bounded.get(head_total..).unwrap_or(&[]).to_vec();
            ParseOutcome::Ready(ParsedRequest {
                request: structured_request(&fields, bounded.to_vec(), body),
                consumed: buffer.len(),
                keep_alive,
                head_only,
                degraded: false,
            })
        }
        Framing::None => {
            let Some(raw) = buffer.get(..head_total) else {
                return degraded_outcome(buffer, max_request_bytes);
            };
            ParseOutcome::Ready(ParsedRequest {
                request: structured_request(&fields, raw.to_vec(), Vec::new()),
                consumed: head_total,
                keep_alive,
                head_only,
                degraded: false,
            })
        }
        Framing::ContentLength(declared) => {
            let Some(needed_u64) = to_u64(head_total).checked_add(declared) else {
                if buffer.len() > max_request_bytes {
                    return degraded_outcome(buffer, max_request_bytes);
                }
                return ParseOutcome::NeedMore;
            };
            if needed_u64 > to_u64(max_request_bytes) {
                if buffer.len() > max_request_bytes {
                    return degraded_outcome(buffer, max_request_bytes);
                }
                return ParseOutcome::NeedMore;
            }
            let needed = to_usize(needed_u64);
            if buffer.len() < needed {
                return ParseOutcome::NeedMore;
            }
            let Some(raw) = buffer.get(..needed) else {
                return degraded_outcome(buffer, max_request_bytes);
            };
            let Some(body) = buffer.get(head_total..needed) else {
                return degraded_outcome(buffer, max_request_bytes);
            };
            ParseOutcome::Ready(ParsedRequest {
                request: structured_request(&fields, raw.to_vec(), body.to_vec()),
                consumed: needed,
                keep_alive,
                head_only,
                degraded: false,
            })
        }
    }
}

/// Construit une requete en erreur pour un tampon restant a EOF/timeout.
///
/// Si le tampon ne contient pas d'en-tete complet, les octets sont transmis
/// tels quels a `wt-core` (champs vides) pour classification `malformed_request`.
pub fn incomplete_outcome(buffer: &[u8], limits: &EffectiveLimits) -> Option<ParsedRequest> {
    if buffer.is_empty() {
        return None;
    }
    let _max_request_bytes = to_usize(limits.max_request_bytes);
    match parse_next(buffer, limits) {
        ParseOutcome::Ready(parsed) => Some(parsed),
        ParseOutcome::NeedMore => {
            // parse_next ne renvoie NeedMore que si buffer.len() <=
            // max_request_bytes : le tampon ne peut donc jamais depasser
            // la borne max+1 ici.
            let raw = buffer.to_vec();
            let consumed = raw.len();
            Some(ParsedRequest {
                request: raw_only_request(raw),
                consumed,
                keep_alive: false,
                head_only: false,
                degraded: true,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use wt_core::{EvalContext, InputErrorCode, RenderEnv, RulePackage, evaluate_initial};

    fn rule() -> RulePackage {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules/WT-R-0001/rule.json");
        let value = crate::schema::read_bounded_json(&path, "regle").unwrap();
        serde_json::from_value(value).unwrap()
    }

    fn limits() -> EffectiveLimits {
        EffectiveLimits::from_rule(&rule())
    }

    fn parse(raw: &[u8]) -> Option<ParsedRequest> {
        match parse_next(raw, &limits()) {
            ParseOutcome::Ready(parsed) => Some(parsed),
            ParseOutcome::NeedMore => None,
        }
    }

    fn evaluate(raw: &[u8]) -> wt_core::Evaluation {
        let rule = rule();
        let limits = EffectiveLimits::from_rule(&rule);
        let parsed = match parse_next(raw, &limits) {
            ParseOutcome::Ready(parsed) => parsed,
            ParseOutcome::NeedMore => incomplete_outcome(raw, &limits).unwrap(),
        };
        let env = RenderEnv::new("web-intranet-01", 80);
        let ctx = EvalContext::new(&env, [3u8; 32]);
        evaluate_initial(&rule, &parsed.request, &ctx)
    }

    #[test]
    fn parses_simple_get() {
        let raw = b"GET / HTTP/1.1\r\nHost: web-intranet-01\r\n\r\n";
        let parsed = parse(raw).unwrap();
        assert_eq!(parsed.request.method, b"GET");
        assert_eq!(parsed.request.target, b"/");
        assert_eq!(parsed.request.version, b"HTTP/1.1");
        assert_eq!(parsed.request.headers.len(), 1);
        assert_eq!(parsed.request.headers[0].name, b"Host");
        assert_eq!(parsed.request.headers[0].value, b"web-intranet-01");
        assert!(parsed.request.body.is_empty());
        assert_eq!(parsed.request.raw, raw);
        assert_eq!(parsed.consumed, raw.len());
        assert!(parsed.keep_alive);
        assert!(!parsed.head_only);
        assert!(!parsed.degraded);
    }

    #[test]
    fn parses_pipelined_requests_with_consumption() {
        let first = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        let second = b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n";
        let mut buffer = Vec::new();
        buffer.extend_from_slice(first);
        buffer.extend_from_slice(second);
        let parsed = parse(&buffer).unwrap();
        assert_eq!(parsed.consumed, first.len());
        assert_eq!(parsed.request.raw, first);
        let rest = &buffer[parsed.consumed..];
        let next = parse(rest).unwrap();
        assert_eq!(next.request.target, b"/x");
    }

    #[test]
    fn needs_more_for_partial_head() {
        let raw = b"GET / HTTP/1.1\r\nHost: a\r\n";
        assert!(matches!(parse_next(raw, &limits()), ParseOutcome::NeedMore));
        assert!(incomplete_outcome(raw, &limits()).unwrap().degraded);
    }

    #[test]
    fn head_terminator_alone_is_a_request_without_headers() {
        let raw = b"GET / HTTP/1.1\r\n\r\n";
        let parsed = parse(raw).unwrap();
        assert!(parsed.request.headers.is_empty());
        assert_eq!(parsed.request.method, b"GET");
    }

    #[test]
    fn post_with_content_length_waits_for_body_and_trims_ows() {
        let raw = b"POST /cgi-bin/ HTTP/1.1\r\nHost:\tweb-intranet-01  \r\nContent-Length: 5\r\n\r\nhello";
        let parsed = parse(raw).unwrap();
        assert_eq!(parsed.request.body, b"hello");
        assert_eq!(parsed.request.headers[0].value, b"web-intranet-01");
        assert_eq!(parsed.request.raw, raw);
        let partial = &raw[..raw.len() - 2];
        assert!(matches!(
            parse_next(partial, &limits()),
            ParseOutcome::NeedMore
        ));
    }

    #[test]
    fn content_length_zero_is_complete() {
        let raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n";
        let parsed = parse(raw).unwrap();
        assert!(parsed.request.body.is_empty());
        assert_eq!(parsed.consumed, raw.len());
    }

    #[test]
    fn malformed_request_lines_degrade_to_raw_only() {
        let cases: &[&[u8]] = &[
            b"GET\r\n\r\n",
            b"GET /\r\n\r\n",
            b"GET / HTTP/1.1 extra\r\n\r\n",
            b"GET  / HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1\r\nBrokenHeader\r\n\r\n",
            b"GET / HTTP/1.1\r\n: value\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\x00b\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\nb\r\n\r\n",
        ];
        for raw in cases {
            let parsed = parse(raw).unwrap();
            assert!(parsed.degraded, "cas {:?}", String::from_utf8_lossy(raw));
            assert!(parsed.request.method.is_empty());
            assert_eq!(parsed.request.raw, *raw);
        }
    }

    #[test]
    fn known_method_version_errors_are_passed_to_core() {
        let version = evaluate(b"GET /cgi-bin/ HTTP/9.9\r\nHost: a\r\n\r\n");
        assert_eq!(
            version.input_error(),
            Some(InputErrorCode::UnsupportedVersion)
        );
        let method = evaluate(b"FOO /cgi-bin/ HTTP/1.1\r\nHost: a\r\n\r\n");
        assert_eq!(
            method.input_error(),
            Some(InputErrorCode::UnsupportedMethod)
        );
        let badline = evaluate(b"GET / HTTP/1.1\r\nBroken\r\n\r\n");
        assert_eq!(
            badline.input_error(),
            Some(InputErrorCode::MalformedRequest)
        );
    }

    #[test]
    fn framing_errors_are_passed_to_core() {
        let both = evaluate(
            b"POST /cgi-bin/ HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello",
        );
        assert_eq!(both.input_error(), Some(InputErrorCode::AmbiguousFraming));
        let chunked = evaluate(
            b"POST /cgi-bin/ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        );
        assert_eq!(
            chunked.input_error(),
            Some(InputErrorCode::UnsupportedTransferCoding)
        );
        let gzip =
            evaluate(b"POST /cgi-bin/ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n");
        assert_eq!(
            gzip.input_error(),
            Some(InputErrorCode::UnsupportedTransferCoding)
        );
        let duplicate = evaluate(
            b"POST /cgi-bin/ HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
        );
        assert_eq!(
            duplicate.input_error(),
            Some(InputErrorCode::AmbiguousFraming)
        );
        let invalid_cl =
            evaluate(b"POST /cgi-bin/ HTTP/1.1\r\nHost: a\r\nContent-Length: abc\r\n\r\n");
        assert_eq!(
            invalid_cl.input_error(),
            Some(InputErrorCode::MalformedRequest)
        );
    }

    #[test]
    fn declared_body_larger_than_limit_waits_then_limits() {
        let mut raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 20000\r\n\r\n".to_vec();
        assert!(matches!(
            parse_next(&raw, &limits()),
            ParseOutcome::NeedMore
        ));
        raw.extend_from_slice(&vec![b'a'; 16_384]);
        let outcome = parse_next(&raw, &limits());
        let ParseOutcome::Ready(parsed) = outcome else {
            panic!("attendu Ready");
        };
        assert_eq!(parsed.request.raw.len(), 16_385);
        let evaluation = evaluate(&raw);
        assert_eq!(
            evaluation.input_error(),
            Some(InputErrorCode::LimitExceeded)
        );
        assert_eq!(evaluation.response.status, 400);
    }

    #[test]
    fn declared_body_under_raw_limit_but_over_body_limit_is_limit_exceeded() {
        let mut raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9000\r\n\r\n".to_vec();
        raw.extend_from_slice(&vec![b'a'; 9000]);
        let evaluation = evaluate(&raw);
        assert_eq!(
            evaluation.input_error(),
            Some(InputErrorCode::LimitExceeded)
        );
        assert_eq!(evaluation.response.status, 400);
    }

    #[test]
    fn truncated_after_head_with_content_length_is_malformed_on_eof() {
        let raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhe";
        let evaluation = evaluate(raw);
        assert_eq!(
            evaluation.input_error(),
            Some(InputErrorCode::MalformedRequest)
        );
    }

    #[test]
    fn oversized_without_terminator_degrades_to_limit() {
        let raw = vec![b'A'; 20_000];
        let evaluation = evaluate(&raw);
        assert_eq!(
            evaluation.input_error(),
            Some(InputErrorCode::LimitExceeded)
        );
        assert_eq!(evaluation.response.status, 400);
    }

    #[test]
    fn target_and_header_limits_are_left_to_core() {
        let mut target = b"GET /cgi-bin/".to_vec();
        target.extend_from_slice(&vec![b'a'; 4087]);
        target.extend_from_slice(b" HTTP/1.1\r\nHost: a\r\n\r\n");
        let ok_result = evaluate(&target);
        assert!(ok_result.input_error().is_none());

        let mut long_target = b"GET /cgi-bin/".to_vec();
        long_target.extend_from_slice(&vec![b'a'; 4088]);
        long_target.extend_from_slice(b" HTTP/1.1\r\nHost: a\r\n\r\n");
        let too_long = evaluate(&long_target);
        assert_eq!(too_long.input_error(), Some(InputErrorCode::LimitExceeded));
        assert_eq!(too_long.response.status, 400);

        let mut headers = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec();
        for i in 1..=64 {
            headers.extend_from_slice(format!("X-Pad-{i:02}: v\r\n").as_bytes());
        }
        headers.extend_from_slice(b"\r\n");
        // Host + 64 = 65 en-tetes > 64.
        let too_many = evaluate(&headers);
        assert_eq!(too_many.input_error(), Some(InputErrorCode::LimitExceeded));
        assert_eq!(too_many.response.status, 431);
    }

    #[test]
    fn keep_alive_policy_variants() {
        let v11 = b"HTTP/1.1";
        let v10 = b"HTTP/1.0";
        let none: Vec<RequestHeader> = Vec::new();
        let header = |value: &str| RequestHeader {
            name: b"Connection".to_vec(),
            value: value.as_bytes().to_vec(),
        };
        assert!(connection_keep_alive(v11, &none));
        assert!(!connection_keep_alive(v10, &none));
        assert!(connection_keep_alive(v10, &[header("keep-alive")]));
        assert!(connection_keep_alive(v10, &[header("Keep-Alive, X")]));
        assert!(!connection_keep_alive(v11, &[header("close")]));
        assert!(!connection_keep_alive(v11, &[header("Close, keep-alive")]));
        assert!(!connection_keep_alive(v10, &[header("close")]));
        assert!(!connection_keep_alive(b"HTTP/9.9", &[header("keep-alive")]));
        assert!(connection_keep_alive(
            v11,
            &[header("upgrade"), header("x-close")]
        ));
    }

    #[test]
    fn head_only_flag_and_http10_render() {
        let head = parse(b"HEAD /robots.txt HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
        assert!(head.head_only);
        assert!(head.keep_alive);
        let http10 = parse(b"GET / HTTP/1.0\r\n\r\n").unwrap();
        assert!(!http10.keep_alive);
        assert!(!http10.head_only);
    }

    #[test]
    fn trim_ows_and_decimal_helpers() {
        assert_eq!(trim_ows(b"  \t value \t "), b"value");
        assert_eq!(trim_ows(b""), b"");
        assert_eq!(parse_decimal_u64(b"0"), Some(0));
        assert_eq!(parse_decimal_u64(b"123"), Some(123));
        assert_eq!(parse_decimal_u64(b""), None);
        assert_eq!(parse_decimal_u64(b"12a"), None);
        assert_eq!(parse_decimal_u64(b"-1"), None);
        assert_eq!(parse_decimal_u64(b"999999999999999999999999999"), None);
        assert_eq!(parse_decimal_u64(b"18446744073709551615"), Some(u64::MAX));
    }

    fn limits_with_max(max: u64) -> EffectiveLimits {
        let mut custom = limits();
        custom.max_request_bytes = max;
        custom
    }

    #[test]
    fn find_subslice_handles_empty_needle_and_equal_length() {
        assert_eq!(find_subslice(b"abc", b"abc"), Some(0));
        assert_eq!(find_subslice(b"abc", b"bc"), Some(1));
        assert_eq!(find_subslice(b"abc", b""), None);
        assert_eq!(find_subslice(b"abc", b"abcd"), None);
        assert_eq!(find_subslice(b"abc", b"x"), None);
    }

    #[test]
    fn split_crlf_rejects_bare_cr_or_lf() {
        assert!(split_crlf(b"a\rb\r\n").is_none());
        assert!(split_crlf(b"a\nb\r\n").is_none());
        assert!(split_crlf(b"a\rb").is_none());
        assert!(split_crlf(b"a\nb").is_none());
        assert_eq!(split_crlf(b"a\r\nb").unwrap(), vec![&b"a"[..], &b"b"[..]]);
    }

    #[test]
    fn parse_head_rejects_empty_request_components() {
        assert!(parse_head(b" / HTTP/1.1").is_none());
        assert!(parse_head(b"GET  HTTP/1.1").is_none());
        assert!(parse_head(b"GET / ").is_none());
        let fields = parse_head(b"GET / HTTP/1.1").unwrap();
        assert_eq!(fields.method, b"GET");
        assert_eq!(fields.target, b"/");
        assert_eq!(fields.version, b"HTTP/1.1");
    }

    #[test]
    fn analyze_framing_classifies_te_duplicates_and_invalid_length() {
        let header = |name: &[u8], value: &[u8]| RequestHeader {
            name: name.to_vec(),
            value: value.to_vec(),
        };
        let te = vec![header(b"Transfer-Encoding", b"chunked")];
        assert_eq!(analyze_framing(&te), Framing::ImmediateError);
        let duplicate = vec![
            header(b"Content-Length", b"0"),
            header(b"Content-Length", b"0"),
        ];
        assert_eq!(analyze_framing(&duplicate), Framing::ImmediateError);
        let invalid = vec![header(b"Content-Length", b"abc")];
        assert_eq!(analyze_framing(&invalid), Framing::ImmediateError);
        let single = vec![header(b"Content-Length", b"5")];
        assert_eq!(analyze_framing(&single), Framing::ContentLength(5));
        assert_eq!(analyze_framing(&[]), Framing::None);
    }

    #[test]
    fn parse_next_accepts_request_exactly_at_max_request_bytes() {
        let prefix = b"GET / HTTP/1.1\r\nHost: a\r\nX-Pad: ";
        let suffix = b"\r\n\r\n";
        let pad_len = 128 - prefix.len() - suffix.len();
        let mut raw = prefix.to_vec();
        raw.extend(std::iter::repeat_n(b'a', pad_len));
        raw.extend_from_slice(suffix);
        assert_eq!(raw.len(), 128);
        let ParseOutcome::Ready(parsed) = parse_next(&raw, &limits_with_max(128)) else {
            panic!("requete exactement a la borne refusee");
        };
        assert!(!parsed.degraded);
        assert_eq!(parsed.consumed, raw.len());

        let ParseOutcome::Ready(parsed_over) = parse_next(&raw, &limits_with_max(127)) else {
            panic!("depassement doit produire une requete degradee");
        };
        assert!(parsed_over.degraded);
        assert_eq!(parsed_over.request.raw.len(), 128);

        // Un octet de trop appartient a la requete suivante.
        let mut followed = raw.clone();
        followed.push(b'x');
        let ParseOutcome::Ready(parsed) = parse_next(&followed, &limits_with_max(128)) else {
            panic!("requete a la borne suivie d'octets refusee");
        };
        assert!(!parsed.degraded);
        assert_eq!(parsed.request.raw, raw);
        assert_eq!(parsed.consumed, 128);
    }

    #[test]
    fn unterminated_head_waits_at_bound_and_degrades_above() {
        let raw = [b'A'; 65];
        assert!(matches!(
            parse_next(&raw[..64], &limits_with_max(64)),
            ParseOutcome::NeedMore
        ));
        let ParseOutcome::Ready(parsed) = parse_next(&raw, &limits_with_max(64)) else {
            panic!("tete sans fin au-dela de la borne : attendu Ready");
        };
        assert!(parsed.degraded);
        assert_eq!(parsed.request.raw.len(), 65);
    }

    #[test]
    fn attack_followed_by_bytes_over_the_bound_is_still_an_attack() {
        let attacks: [&[u8]; 2] = [
            b"GET /cgi-bin/.%2e/%2e%2e/%2e%2e/etc/passwd HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /cgi-bin/.%2e/%2e%2e/%2e%2e/etc/passwd HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello",
        ];
        for attack in attacks {
            let mut raw = attack.to_vec();
            raw.extend_from_slice(&[b'A'; 20_000]);
            let parsed = parse(&raw).unwrap();
            assert!(!parsed.degraded);
            assert_eq!(parsed.consumed, attack.len());
            assert_eq!(parsed.request.raw, attack);
            let evaluation = evaluate(&raw);
            assert_eq!(evaluation.input_error(), None);
            assert_eq!(evaluation.response.status, 200);
        }
    }

    #[test]
    fn errors_keep_their_cause_when_followed_by_bytes_over_the_bound() {
        let cases: [(&[u8], InputErrorCode); 2] = [
            (b"GARBAGE\r\n\r\n", InputErrorCode::MalformedRequest),
            (
                b"POST /cgi-bin/ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n",
                InputErrorCode::UnsupportedTransferCoding,
            ),
        ];
        for (head, code) in cases {
            let mut raw = head.to_vec();
            raw.extend_from_slice(&[b'A'; 20_000]);
            assert_eq!(evaluate(&raw).input_error(), Some(code));
        }
        let mut raw = cases[1].0.to_vec();
        raw.extend_from_slice(&[b'A'; 20_000]);
        let parsed = parse(&raw).unwrap();
        assert_eq!(parsed.request.raw.len(), 16_384);
        assert_eq!(parsed.request.body.len(), 16_384 - cases[1].0.len());
        assert_eq!(parsed.consumed, raw.len());
    }

    #[test]
    fn parse_next_accepts_body_exactly_at_max_request_bytes() {
        let body = b"hello";
        let head = format!(
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut raw = head.into_bytes();
        raw.extend_from_slice(body);
        let max = raw.len() as u64;
        let ParseOutcome::Ready(parsed) = parse_next(&raw, &limits_with_max(max)) else {
            panic!("corps exactement a la borne refuse");
        };
        assert!(!parsed.degraded);
        assert_eq!(parsed.request.body, body);
        assert_eq!(parsed.consumed, raw.len());
    }

    #[test]
    fn parse_next_waits_for_oversized_declared_body_at_buffer_limit() {
        let head = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1000\r\n\r\n";
        let max = 64usize;
        assert!(head.len() <= max);
        let mut raw = head.to_vec();
        raw.extend(std::iter::repeat_n(b'a', max - head.len()));
        assert_eq!(raw.len(), max);
        assert!(matches!(
            parse_next(&raw, &limits_with_max(max as u64)),
            ParseOutcome::NeedMore
        ));
    }

    #[test]
    fn parse_next_overflowing_content_length_waits_at_buffer_limit() {
        let head = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 18446744073709551615\r\n\r\n";
        let max = head.len() + 8;
        assert!(head.len() <= max);
        let mut raw = head.to_vec();
        raw.extend(std::iter::repeat_n(b'a', max - head.len()));
        assert_eq!(raw.len(), max);
        assert!(matches!(
            parse_next(&raw, &limits_with_max(max as u64)),
            ParseOutcome::NeedMore
        ));
        assert!(matches!(
            parse_next(head, &limits_with_max(max as u64)),
            ParseOutcome::NeedMore
        ));
    }

    #[test]
    fn incomplete_outcome_preserves_boundary_buffer() {
        let raw = b"GET /";
        let outcome = incomplete_outcome(raw, &limits_with_max(raw.len() as u64)).unwrap();
        assert!(outcome.degraded);
        assert_eq!(outcome.request.raw, raw);
        assert_eq!(outcome.consumed, raw.len());
    }
}
