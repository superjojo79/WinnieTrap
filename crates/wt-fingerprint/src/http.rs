//! Rendu HTTP/1.x octet-exact d'un `wt_core::ResponsePlan` (ADR-0002 D4/D18).
//!
//! Ordre d'assemblage : ligne de statut, `Date` injectee, en-tetes du plan dans
//! leur ordre exact (casse et doublons preserves), `Content-Length` calcule sur
//! la longueur pleine du corps, `Connection` selon la politique injectee, CRLF
//! final, puis corps (omis en mode HEAD). Aucun en-tete de framework n'est
//! ajoute et `Transfer-Encoding: chunked` n'est jamais emis.

use wt_core::{Header, ResponsePlan};

use crate::error::RenderError;

/// Version HTTP/1.x serialisee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    /// `HTTP/1.0`.
    Http10,
    /// `HTTP/1.1`.
    Http11,
}

impl HttpVersion {
    /// Forme textuelle de la version.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http10 => "HTTP/1.0",
            Self::Http11 => "HTTP/1.1",
        }
    }
}

/// Politique de connexion injectee (aucune gestion de socket ici).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionPolicy {
    /// Fermeture apres la reponse (`Connection: close`).
    Close,
    /// Maintien de la connexion (`Connection: keep-alive`).
    KeepAlive,
}

impl ConnectionPolicy {
    /// Valeur de l'en-tete `Connection`.
    pub fn header_value(self) -> &'static str {
        match self {
            Self::Close => "close",
            Self::KeepAlive => "keep-alive",
        }
    }
}

/// Parametres injectes du rendu HTTP/1.x.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderOptions<'a> {
    /// Date IMF-fixdate deja formatee par l'appelant (jamais lue d'une horloge).
    pub date_imf_fixdate: &'a str,
    /// Version HTTP/1.x de la ligne de statut.
    pub version: HttpVersion,
    /// Politique de connexion emise dans `Connection`.
    pub connection: ConnectionPolicy,
    /// Mode HEAD : corps omis, `Content-Length` de la longueur pleine.
    pub head_only: bool,
}

/// Serialise un plan de reponse en octets HTTP/1.x.
///
/// Le champ `delay_ms` du plan est ignore : la temporisation appartient a
/// l'adaptateur de runtime. Les en-tetes du plan entrant en collision avec
/// `Date`, `Content-Length`, `Connection` ou `Transfer-Encoding` (comparaison
/// ASCII insensible a la casse) sont refuses, de meme que tout nom ou valeur
/// contenant CR, LF ou NUL.
pub fn render_response(
    plan: &ResponsePlan,
    options: &RenderOptions<'_>,
) -> Result<Vec<u8>, RenderError> {
    let reason = reason_phrase(plan.status).ok_or(RenderError::UnknownStatus(plan.status))?;
    validate_date(options.date_imf_fixdate)?;
    validate_headers(&plan.headers)?;

    let mut out = Vec::new();
    out.extend_from_slice(options.version.as_str().as_bytes());
    out.push(b' ');
    out.extend_from_slice(plan.status.to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(reason.as_bytes());
    out.extend_from_slice(b"\r\nDate: ");
    out.extend_from_slice(options.date_imf_fixdate.as_bytes());
    out.extend_from_slice(b"\r\n");
    for header in &plan.headers {
        out.extend_from_slice(header.name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(header.value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Content-Length: ");
    out.extend_from_slice(plan.body.len().to_string().as_bytes());
    out.extend_from_slice(b"\r\nConnection: ");
    out.extend_from_slice(options.connection.header_value().as_bytes());
    out.extend_from_slice(b"\r\n\r\n");
    if !options.head_only {
        out.extend_from_slice(&plan.body);
    }
    Ok(out)
}

/// Phrase de raison d'un statut HTTP connu.
///
/// La table couvre les statuts normalises courants (RFC 9110 et enregistrements
/// IANA usuels), dont tous les statuts de page d'erreur du schema 0.1. Un statut
/// absent (par exemple non assigne) retourne `None` et le rendu echoue.
pub fn reason_phrase(status: u16) -> Option<&'static str> {
    match status {
        100 => Some("Continue"),
        101 => Some("Switching Protocols"),
        102 => Some("Processing"),
        103 => Some("Early Hints"),
        200 => Some("OK"),
        201 => Some("Created"),
        202 => Some("Accepted"),
        203 => Some("Non-Authoritative Information"),
        204 => Some("No Content"),
        205 => Some("Reset Content"),
        206 => Some("Partial Content"),
        207 => Some("Multi-Status"),
        208 => Some("Already Reported"),
        226 => Some("IM Used"),
        300 => Some("Multiple Choices"),
        301 => Some("Moved Permanently"),
        302 => Some("Found"),
        303 => Some("See Other"),
        304 => Some("Not Modified"),
        305 => Some("Use Proxy"),
        307 => Some("Temporary Redirect"),
        308 => Some("Permanent Redirect"),
        400 => Some("Bad Request"),
        401 => Some("Unauthorized"),
        402 => Some("Payment Required"),
        403 => Some("Forbidden"),
        404 => Some("Not Found"),
        405 => Some("Method Not Allowed"),
        406 => Some("Not Acceptable"),
        407 => Some("Proxy Authentication Required"),
        408 => Some("Request Timeout"),
        409 => Some("Conflict"),
        410 => Some("Gone"),
        411 => Some("Length Required"),
        412 => Some("Precondition Failed"),
        413 => Some("Content Too Large"),
        414 => Some("URI Too Long"),
        415 => Some("Unsupported Media Type"),
        416 => Some("Range Not Satisfiable"),
        417 => Some("Expectation Failed"),
        418 => Some("I'm a teapot"),
        421 => Some("Misdirected Request"),
        422 => Some("Unprocessable Content"),
        423 => Some("Locked"),
        424 => Some("Failed Dependency"),
        425 => Some("Too Early"),
        426 => Some("Upgrade Required"),
        428 => Some("Precondition Required"),
        429 => Some("Too Many Requests"),
        431 => Some("Request Header Fields Too Large"),
        451 => Some("Unavailable For Legal Reasons"),
        500 => Some("Internal Server Error"),
        501 => Some("Not Implemented"),
        502 => Some("Bad Gateway"),
        503 => Some("Service Unavailable"),
        504 => Some("Gateway Timeout"),
        505 => Some("HTTP Version Not Supported"),
        506 => Some("Variant Also Negotiates"),
        507 => Some("Insufficient Storage"),
        508 => Some("Loop Detected"),
        510 => Some("Not Extended"),
        511 => Some("Network Authentication Required"),
        _ => None,
    }
}

fn validate_date(date: &str) -> Result<(), RenderError> {
    if date.is_empty() || contains_forbidden(date) {
        return Err(RenderError::InvalidDate);
    }
    Ok(())
}

fn validate_headers(headers: &[Header]) -> Result<(), RenderError> {
    for header in headers {
        if is_reserved_header_name(&header.name) {
            return Err(RenderError::ReservedHeader {
                name: header.name.clone(),
            });
        }
        if contains_forbidden(&header.name) {
            return Err(RenderError::InvalidHeaderName {
                name: header.name.clone(),
            });
        }
        if contains_forbidden(&header.value) {
            return Err(RenderError::InvalidHeaderValue {
                name: header.name.clone(),
            });
        }
    }
    Ok(())
}

fn is_reserved_header_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("Date")
        || name.eq_ignore_ascii_case("Content-Length")
        || name.eq_ignore_ascii_case("Connection")
        || name.eq_ignore_ascii_case("Transfer-Encoding")
}

fn contains_forbidden(value: &str) -> bool {
    value
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
}
