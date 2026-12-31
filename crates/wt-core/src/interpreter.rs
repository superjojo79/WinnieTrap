//! Interpreteur pur d'une requete HTTP normalisee (ADR-0001 D11-D18, D22-D27).
//!
//! Aucune I/O : l'appelant fournit la requete normalisee (methode, cible brute,
//! version, en-tetes ordonnes, corps borne, octets bruts), l'environnement de
//! rendu et une graine de delai. L'interpreteur produit une decision complete :
//! plan de reponse (statut, en-tetes ordonnes, corps rendu, delai), transition
//! d'etat, emissions d'evenements de regle, captures et trace de couverture.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Display};

use rand_chacha::ChaCha12Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};

use crate::capture::{BoundedCapture, project_bytes};
use crate::events::{EngineErrorCode, EventKind, InputErrorCode};
use crate::fingerprint::RenderEnv;
use crate::hash::base64_standard_decode;
use crate::model::{
    AttackTechnique, BindingEncode, CaptureEncoding, CaptureFrom, CaptureSelector, DelayMs,
    EventCategory, Header, Matcher, NumOp, Response, RulePackage, Severity, StaticBody, StringOp,
    StructuredRequest, TemplateBinding, View,
};
use crate::text::{html_escape, json_string_escape, percent_encode, trim_ows};
use crate::views::{apply_view, string_op_matches};
use crate::{
    MAX_CAPTURE_BUDGET_BYTES_CAP, MAX_CAPTURE_BYTES_CAP, MAX_DELAY_MS_CAP, MAX_EVENT_BYTES_CAP,
    MAX_MATCH_BYTES_CAP, MAX_MATCHER_DEPTH, MAX_MATCHER_NODES, MAX_RESPONSE_DEPTH, usz,
};

/// Statut HTTP 400 (requete malformee ou refusee).
pub const STATUS_BAD_REQUEST: u16 = 400;
/// Statut HTTP 501 (methode inconnue ou codage de transfert non supporte).
pub const STATUS_NOT_IMPLEMENTED: u16 = 501;
/// Statut HTTP 505 (version HTTP non supportee).
pub const STATUS_HTTP_VERSION_NOT_SUPPORTED: u16 = 505;
/// Statut HTTP 431 (champs d'en-tete trop grands ou trop nombreux).
pub const STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE: u16 = 431;
/// Statut HTTP 500 (fail-closed).
pub const STATUS_INTERNAL_SERVER_ERROR: u16 = 500;

/// Page d'erreur de repli lorsque le profil d'empreinte ne declare pas la page demandee.
pub const BUILTIN_ERROR_BODY: &str = "500 Internal Server Error\n";
/// Type de contenu de la page d'erreur de repli.
pub const BUILTIN_ERROR_CONTENT_TYPE: &str = "text/plain";

// ---------------------------------------------------------------------------
// Requete normalisee
// ---------------------------------------------------------------------------

/// En-tete recu, dans l'ordre d'arrivee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHeader {
    /// Nom brut.
    pub name: Vec<u8>,
    /// Valeur brute (non rognee ; le rognage OWS est applique a l'usage).
    pub value: Vec<u8>,
}

/// Requete HTTP normalisee, construite par l'appelant (moteur ou gate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Methode (jeton, sensible a la casse).
    pub method: Vec<u8>,
    /// Cible brute du request-target (avant tout decoupage).
    pub target: Vec<u8>,
    /// Version HTTP (`HTTP/1.0` ou `HTTP/1.1`).
    pub version: Vec<u8>,
    /// En-tetes dans l'ordre recu.
    pub headers: Vec<RequestHeader>,
    /// Corps.
    pub body: Vec<u8>,
    /// Octets bruts recus (borne `max_request_bytes`, source de `capture.raw`).
    pub raw: Vec<u8>,
}

impl Request {
    /// Construit une requete normalisee et reconstruit les octets bruts
    /// canoniques (`METHOD SP target SP version CRLF *(name ": " value CRLF) CRLF body`).
    pub fn structured(
        method: &str,
        target: &str,
        version: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Self {
        let headers_vec: Vec<RequestHeader> = headers
            .iter()
            .map(|(name, value)| RequestHeader {
                name: name.as_bytes().to_vec(),
                value: value.as_bytes().to_vec(),
            })
            .collect();
        let mut raw = Vec::new();
        raw.extend_from_slice(method.as_bytes());
        raw.push(b' ');
        raw.extend_from_slice(target.as_bytes());
        raw.push(b' ');
        raw.extend_from_slice(version.as_bytes());
        raw.extend_from_slice(b"\r\n");
        for header in &headers_vec {
            raw.extend_from_slice(&header.name);
            raw.extend_from_slice(b": ");
            raw.extend_from_slice(&header.value);
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(body);
        Self {
            method: method.as_bytes().to_vec(),
            target: target.as_bytes().to_vec(),
            version: version.as_bytes().to_vec(),
            headers: headers_vec,
            body: body.to_vec(),
            raw,
        }
    }

    /// Remplace les octets bruts par ceux effectivement recus sur la connexion.
    pub fn with_raw(mut self, raw: Vec<u8>) -> Self {
        self.raw = raw;
        self
    }

    /// Valeurs rognees (SP/HTAB) des en-tetes dont le nom correspond en ASCII
    /// insensible a la casse, dans l'ordre recu.
    pub fn header_values(&self, name_lower: &str) -> Vec<&[u8]> {
        self.headers
            .iter()
            .filter(|header| header.name.eq_ignore_ascii_case(name_lower.as_bytes()))
            .map(|header| trim_ows(&header.value))
            .collect()
    }
}

/// Erreur de construction d'une requete a partir d'un test embarque.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestBuildError {
    /// Corps `body_b64` en base64 standard invalide.
    InvalidBodyBase64,
}

impl Display for RequestBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestBuildError::InvalidBodyBase64 => f.write_str("corps base64 invalide"),
        }
    }
}

impl std::error::Error for RequestBuildError {}

/// Construit une requete normalisee a partir d'une requete structuree de test
/// embarque (corps `body_b64` decode en base64 standard).
pub fn request_from_structured(test: &StructuredRequest) -> Result<Request, RequestBuildError> {
    let body = match &test.body_b64 {
        Some(encoded) => {
            base64_standard_decode(encoded).map_err(|_| RequestBuildError::InvalidBodyBase64)?
        }
        None => Vec::new(),
    };
    let headers: Vec<(&str, &str)> = test
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    Ok(Request::structured(
        &test.method,
        &test.target,
        &test.http_version,
        &headers,
        &body,
    ))
}

/// Decoupe la cible brute en (cible, requete) au premier `?` (ADR-0001 D11).
pub fn split_target(target: &[u8]) -> (&[u8], &[u8]) {
    match target.iter().position(|&byte| byte == b'?') {
        Some(position) => {
            let (head, tail) = target.split_at_checked(position).unwrap_or((target, &[]));
            (head, tail.get(1..).unwrap_or(&[]))
        }
        None => (target, &[]),
    }
}

// ---------------------------------------------------------------------------
// Limites effectives
// ---------------------------------------------------------------------------

/// Limites effectives d'execution : limites de la regle plafonnees par les
/// bornes absolues du format (ADR-0001 D20, ADR-0005 D12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveLimits {
    /// Taille maximale de la requete brute.
    pub max_request_bytes: u64,
    /// Taille maximale de correspondance (plafonnee a 4096).
    pub max_match_bytes: usize,
    /// Nombre maximal d'en-tetes.
    pub max_header_count: u64,
    /// Taille maximale d'une valeur d'en-tete rognee.
    pub max_header_value_bytes: u64,
    /// Taille maximale du corps.
    pub max_body_bytes: u64,
    /// Taille maximale d'une projection de capture (plafonnee a 2048).
    pub max_capture_bytes: usize,
    /// Budget maximal de captures par evenement (plafonne a 8192).
    pub max_capture_budget_bytes: u64,
    /// Taille maximale d'une ligne d'evenement (plafonnee a 16384).
    pub max_event_bytes: u64,
    /// Taille maximale d'une reponse.
    pub max_response_bytes: u64,
    /// Delai maximal en millisecondes (plafonne a 10000).
    pub max_delay_ms: u64,
    /// Nombre maximal de requetes par session.
    pub max_requests_per_session: u64,
    /// Duree maximale de session en millisecondes.
    pub max_session_duration_ms: u64,
}

impl EffectiveLimits {
    /// Calcule les limites effectives d'une regle.
    pub fn from_rule(rule: &RulePackage) -> Self {
        let limits = &rule.safety.limits;
        Self {
            max_request_bytes: limits.max_request_bytes,
            max_match_bytes: usz(limits.max_match_bytes.min(MAX_MATCH_BYTES_CAP)),
            max_header_count: limits.max_header_count,
            max_header_value_bytes: limits.max_header_value_bytes,
            max_body_bytes: limits.max_body_bytes,
            max_capture_bytes: usz(limits.max_capture_bytes.min(MAX_CAPTURE_BYTES_CAP)),
            max_capture_budget_bytes: limits
                .max_capture_budget_bytes
                .min(MAX_CAPTURE_BUDGET_BYTES_CAP),
            max_event_bytes: limits.max_event_bytes.min(MAX_EVENT_BYTES_CAP),
            max_response_bytes: limits.max_response_bytes,
            max_delay_ms: limits.max_delay_ms.min(MAX_DELAY_MS_CAP),
            max_requests_per_session: limits.max_requests_per_session,
            max_session_duration_ms: limits.max_session_duration_ms,
        }
    }

    /// Projette les octets bruts de la requete en capture brute (premiere
    /// consommatrice du budget de captures).
    pub fn project_raw(&self, raw: &[u8]) -> BoundedCapture {
        let mut budget = self.max_capture_budget_bytes;
        project_bytes(
            raw,
            CaptureEncoding::Base64,
            self.max_capture_bytes as u64,
            &mut budget,
        )
    }
}

// ---------------------------------------------------------------------------
// Contexte, trace, decision
// ---------------------------------------------------------------------------

/// Contexte d'evaluation fourni par l'appelant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalContext<'a> {
    /// Environnement de rendu des pages d'erreur.
    pub env: &'a RenderEnv,
    /// Graine deterministe de 32 octets pour le tirage des delais.
    pub delay_seed: [u8; 32],
}

impl<'a> EvalContext<'a> {
    /// Construit un contexte d'evaluation.
    pub fn new(env: &'a RenderEnv, delay_seed: [u8; 32]) -> Self {
        Self { env, delay_seed }
    }
}

/// Trace de couverture d'une evaluation (elements effectivement exerces).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Trace {
    /// Matchers nommes evaluates a vrai.
    pub matchers_true: BTreeSet<String>,
    /// Transitions declenchees.
    pub transitions_fired: BTreeSet<String>,
    /// Reponses utilisees (identifiants de `behavior.responses`).
    pub responses_used: BTreeSet<String>,
    /// Entrees de table touchees : (reponse table, cle).
    pub table_entries_hit: BTreeSet<(String, String)>,
    /// Replis de table utilises (reponse table).
    pub table_defaults_used: BTreeSet<String>,
    /// Liaisons de gabarit utilisees : (reponse, placeholder).
    pub bindings_used: BTreeSet<(String, String)>,
    /// Pages d'erreur du profil emises (statut).
    pub error_pages: BTreeSet<u16>,
    /// Identifiants d'evenements de regle emis.
    pub events_emitted: BTreeSet<String>,
}

/// Plan de reponse complet, entetes par defaut inclus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponsePlan {
    /// Statut HTTP.
    pub status: u16,
    /// En-tetes ordonnes : en-tetes par defaut du profil puis en-tetes specifiques.
    pub headers: Vec<Header>,
    /// Corps final rendu.
    pub body: Vec<u8>,
    /// Delai effectif en millisecondes (0 si aucun `delay_ms` ou si `max_delay_ms` = 0).
    pub delay_ms: u64,
}

/// Emission d'un evenement de regle (type, categorie, severite, ATT&CK, champs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleEventEmission {
    /// Identifiant de telemetrie (`EV-xxx`).
    pub id: String,
    /// Type d'evenement.
    pub event_type: String,
    /// Categorie.
    pub category: EventCategory,
    /// Severite.
    pub severity: Severity,
    /// Techniques ATT&CK.
    pub attack: Vec<AttackTechnique>,
    /// Champs captures declares.
    pub fields: Vec<String>,
}

/// Capture d'un selecteur : texte et projection bornee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureReport {
    /// Identifiant du selecteur.
    pub id: String,
    /// Texte des octets stockes (utf8_lossy), utilise par les gabarits, les
    /// tables et les champs attendus des tests embarques.
    pub text: String,
    /// Projection bornee et encodee pour l'enveloppe d'evenement.
    pub capture: BoundedCapture,
}

/// Resultat de l'evaluation d'une requete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvaluationOutcome {
    /// Requete interpretee par la regle : zero ou plusieurs emissions de regle.
    Rule {
        /// Emissions d'evenements de regle (dans l'ordre de `emit`).
        events: Vec<RuleEventEmission>,
    },
    /// Requete refusee avant evaluation (court-circuit `input.error`).
    InputError {
        /// Code d'erreur d'entree.
        code: InputErrorCode,
    },
    /// Erreur interne (fail-closed `engine.error`).
    EngineError {
        /// Code d'erreur interne.
        code: EngineErrorCode,
    },
}

/// Decision complete de l'interpreteur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    /// Resultat (regle, erreur d'entree ou erreur interne).
    pub outcome: EvaluationOutcome,
    /// Plan de reponse.
    pub response: ResponsePlan,
    /// Capture brute de la requete (absente si aucun octet recu ou en erreur interne).
    pub raw_capture: Option<BoundedCapture>,
    /// Captures des selecteurs, dans l'ordre declare (vides hors evaluation de regle).
    pub captures: Vec<CaptureReport>,
    /// Trace de couverture.
    pub trace: Trace,
    /// Etat resultant de la session (inchange en repli ou en erreur).
    pub state_after: String,
}

impl Evaluation {
    /// Type d'evenement a emettre.
    pub fn kind(&self) -> EventKind {
        match &self.outcome {
            EvaluationOutcome::Rule { .. } => EventKind::RuleEvent,
            EvaluationOutcome::InputError { .. } => EventKind::InputError,
            EvaluationOutcome::EngineError { .. } => EventKind::EngineError,
        }
    }

    /// Emissions de regle (vide hors evaluation de regle).
    pub fn rule_events(&self) -> &[RuleEventEmission] {
        match &self.outcome {
            EvaluationOutcome::Rule { events } => events,
            EvaluationOutcome::InputError { .. } | EvaluationOutcome::EngineError { .. } => &[],
        }
    }

    /// Code d'erreur d'entree, si l'evaluation est un `input_error`.
    pub fn input_error(&self) -> Option<InputErrorCode> {
        match &self.outcome {
            EvaluationOutcome::InputError { code } => Some(*code),
            _ => None,
        }
    }

    /// Code d'erreur interne, si l'evaluation est un `engine_error`.
    pub fn engine_error(&self) -> Option<EngineErrorCode> {
        match &self.outcome {
            EvaluationOutcome::EngineError { code } => Some(*code),
            _ => None,
        }
    }

    /// Texte d'une capture par identifiant de selecteur (champs des tests embarques).
    pub fn field_value(&self, id: &str) -> Option<&str> {
        self.captures
            .iter()
            .find(|report| report.id == id)
            .map(|report| report.text.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    Input(InputErrorCode, u16),
    Engine(EngineErrorCode),
}

// ---------------------------------------------------------------------------
// Point d'entree
// ---------------------------------------------------------------------------

/// Evalue une requete normalisee contre une regle pour un etat de session donne.
///
/// Fonction pure et totale : aucune panique sur entree hostile, toute anomalie
/// interne se termine en reponse neutre 500 + `engine_error` (fail-closed).
pub fn evaluate(
    rule: &RulePackage,
    state: &str,
    request: &Request,
    context: &EvalContext<'_>,
) -> Evaluation {
    let limits = EffectiveLimits::from_rule(rule);
    if let Err(failure) = validate_request(&limits, request) {
        return error_evaluation(rule, state, failure, request, &limits, context);
    }
    if !rule.behavior.states.iter().any(|known| known == state) {
        return error_evaluation(
            rule,
            state,
            Failure::Engine(EngineErrorCode::InvariantViolation),
            request,
            &limits,
            context,
        );
    }
    let mut trace = Trace::default();
    let selection = match select_transition(rule, state, request, &limits, &mut trace) {
        Ok(selection) => selection,
        Err(failure) => return error_evaluation(rule, state, failure, request, &limits, context),
    };
    let captures = compute_captures(rule, request, &limits);
    let response = match render_named_response(
        rule,
        &selection.respond_id,
        &captures.reports,
        &limits,
        context.env,
        context.delay_seed,
        &mut trace,
    ) {
        Ok(plan) => plan,
        Err(code) => {
            return error_evaluation(
                rule,
                state,
                Failure::Engine(code),
                request,
                &limits,
                context,
            );
        }
    };
    let emissions = match resolve_events(rule, &selection.emit_ids, &mut trace) {
        Ok(emissions) => emissions,
        Err(failure) => return error_evaluation(rule, state, failure, request, &limits, context),
    };
    Evaluation {
        outcome: EvaluationOutcome::Rule { events: emissions },
        response,
        raw_capture: captures.raw,
        captures: captures.reports,
        trace,
        state_after: selection.next_state,
    }
}

/// Evalue une requete dans l'etat initial declare par la regle.
pub fn evaluate_initial(
    rule: &RulePackage,
    request: &Request,
    context: &EvalContext<'_>,
) -> Evaluation {
    evaluate(rule, rule.initial_state(), request, context)
}

// ---------------------------------------------------------------------------
// Validation de la requete (court-circuit input_error, D18)
// ---------------------------------------------------------------------------

fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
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

const SUPPORTED_METHODS: [&str; 16] = [
    "OPTIONS",
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "DELETE",
    "TRACE",
    "CONNECT",
    "PATCH",
    "PROPFIND",
    "PROPPATCH",
    "MKCOL",
    "COPY",
    "MOVE",
    "LOCK",
    "UNLOCK",
];

fn is_supported_method(method: &[u8]) -> bool {
    SUPPORTED_METHODS
        .iter()
        .any(|known| method == known.as_bytes())
}

fn validate_request(limits: &EffectiveLimits, request: &Request) -> Result<(), Failure> {
    if request.raw.len() as u64 > limits.max_request_bytes {
        return Err(Failure::Input(
            InputErrorCode::LimitExceeded,
            STATUS_BAD_REQUEST,
        ));
    }
    if request.method.is_empty() || !request.method.iter().all(|&byte| is_tchar(byte)) {
        return Err(Failure::Input(
            InputErrorCode::MalformedRequest,
            STATUS_BAD_REQUEST,
        ));
    }
    if !is_supported_method(&request.method) {
        return Err(Failure::Input(
            InputErrorCode::UnsupportedMethod,
            STATUS_NOT_IMPLEMENTED,
        ));
    }
    if request.version != b"HTTP/1.1" && request.version != b"HTTP/1.0" {
        return Err(Failure::Input(
            InputErrorCode::UnsupportedVersion,
            STATUS_HTTP_VERSION_NOT_SUPPORTED,
        ));
    }
    if request.target.is_empty()
        || request
            .target
            .iter()
            .any(|&byte| byte <= b' ' || byte == 0x7F)
    {
        return Err(Failure::Input(
            InputErrorCode::MalformedRequest,
            STATUS_BAD_REQUEST,
        ));
    }
    if request.target.len() > limits.max_match_bytes {
        return Err(Failure::Input(
            InputErrorCode::LimitExceeded,
            STATUS_BAD_REQUEST,
        ));
    }
    if request.headers.len() as u64 > limits.max_header_count {
        return Err(Failure::Input(
            InputErrorCode::LimitExceeded,
            STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE,
        ));
    }
    let mut content_length: Option<u64> = None;
    let mut has_transfer_encoding = false;
    for header in &request.headers {
        if header.name.is_empty() || !header.name.iter().all(|&byte| is_tchar(byte)) {
            return Err(Failure::Input(
                InputErrorCode::MalformedRequest,
                STATUS_BAD_REQUEST,
            ));
        }
        let trimmed = trim_ows(&header.value);
        if trimmed.len() as u64 > limits.max_header_value_bytes {
            return Err(Failure::Input(
                InputErrorCode::LimitExceeded,
                STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE,
            ));
        }
        if header.name.eq_ignore_ascii_case(b"content-length") {
            if content_length.is_some() {
                return Err(Failure::Input(
                    InputErrorCode::AmbiguousFraming,
                    STATUS_BAD_REQUEST,
                ));
            }
            let parsed = parse_decimal_u64(trimmed).ok_or(Failure::Input(
                InputErrorCode::MalformedRequest,
                STATUS_BAD_REQUEST,
            ))?;
            content_length = Some(parsed);
        } else if header.name.eq_ignore_ascii_case(b"transfer-encoding") {
            has_transfer_encoding = true;
        }
    }
    if has_transfer_encoding {
        return if content_length.is_some() {
            Err(Failure::Input(
                InputErrorCode::AmbiguousFraming,
                STATUS_BAD_REQUEST,
            ))
        } else {
            Err(Failure::Input(
                InputErrorCode::UnsupportedTransferCoding,
                STATUS_NOT_IMPLEMENTED,
            ))
        };
    }
    if let Some(declared) = content_length
        && declared != request.body.len() as u64
    {
        return Err(Failure::Input(
            InputErrorCode::MalformedRequest,
            STATUS_BAD_REQUEST,
        ));
    }
    if request.body.len() as u64 > limits.max_body_bytes {
        return Err(Failure::Input(
            InputErrorCode::LimitExceeded,
            STATUS_BAD_REQUEST,
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Evaluation des matchers
// ---------------------------------------------------------------------------

struct Selection {
    emit_ids: Vec<String>,
    respond_id: String,
    next_state: String,
}

fn select_transition(
    rule: &RulePackage,
    state: &str,
    request: &Request,
    limits: &EffectiveLimits,
    trace: &mut Trace,
) -> Result<Selection, Failure> {
    let (target_part, query_part) = split_target(&request.target);
    let mut nodes = 0usize;
    for transition in &rule.behavior.transitions {
        if transition.from != state {
            continue;
        }
        let matcher = rule
            .surface
            .matchers
            .get(&transition.when)
            .ok_or(Failure::Engine(EngineErrorCode::InvariantViolation))?;
        let mut evaluator = MatcherEval {
            request,
            target_part,
            query_part,
            max_match_bytes: limits.max_match_bytes,
            matched: &mut trace.matchers_true,
        };
        if evaluator.eval_named(&transition.when, matcher, &mut nodes)? {
            if !rule.behavior.states.contains(&transition.next) {
                return Err(Failure::Engine(EngineErrorCode::InvariantViolation));
            }
            trace.transitions_fired.insert(transition.id.clone());
            return Ok(Selection {
                emit_ids: transition.emit.clone(),
                respond_id: transition.respond.clone(),
                next_state: transition.next.clone(),
            });
        }
    }
    let fallback = &rule.behavior.fallback;
    Ok(Selection {
        emit_ids: fallback.emit.clone(),
        respond_id: fallback.respond.clone(),
        next_state: state.to_string(),
    })
}

struct MatcherEval<'a> {
    request: &'a Request,
    target_part: &'a [u8],
    query_part: &'a [u8],
    max_match_bytes: usize,
    matched: &'a mut BTreeSet<String>,
}

impl MatcherEval<'_> {
    fn eval_named(
        &mut self,
        name: &str,
        matcher: &Matcher,
        nodes: &mut usize,
    ) -> Result<bool, Failure> {
        let value = self.eval(matcher, 1, nodes)?;
        if value {
            self.matched.insert(name.to_string());
        }
        Ok(value)
    }

    fn eval(
        &mut self,
        matcher: &Matcher,
        depth: usize,
        nodes: &mut usize,
    ) -> Result<bool, Failure> {
        if depth > MAX_MATCHER_DEPTH {
            return Err(Failure::Engine(EngineErrorCode::InvariantViolation));
        }
        *nodes = nodes.saturating_add(1);
        if *nodes > MAX_MATCHER_NODES {
            return Err(Failure::Engine(EngineErrorCode::InvariantViolation));
        }
        match matcher {
            Matcher::All(children) => {
                for child in children {
                    if !self.eval(child, depth.saturating_add(1), nodes)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            Matcher::Any(children) => {
                for child in children {
                    if self.eval(child, depth.saturating_add(1), nodes)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Matcher::Not(inner) => Ok(!self.eval(inner, depth.saturating_add(1), nodes)?),
            Matcher::Method(operand) => Ok(operand
                .methods
                .iter()
                .any(|method| self.request.method == method.as_str().as_bytes())),
            Matcher::Target(operand) => Ok(component_matches(
                self.target_part,
                operand.view,
                operand.op,
                &operand.value,
            )),
            Matcher::Query(operand) => Ok(component_matches(
                self.query_part,
                operand.view,
                operand.op,
                &operand.value,
            )),
            Matcher::Body(operand) => {
                if self.request.body.len() > self.max_match_bytes {
                    return Err(Failure::Input(
                        InputErrorCode::LimitExceeded,
                        STATUS_BAD_REQUEST,
                    ));
                }
                Ok(component_matches(
                    &self.request.body,
                    operand.view,
                    operand.op,
                    &operand.value,
                ))
            }
            Matcher::Header(operand) => {
                let joined = join_header_values(&self.request.headers, &operand.name);
                Ok(string_op_matches(
                    operand.op,
                    &joined,
                    operand.value.as_bytes(),
                ))
            }
            Matcher::TargetLen(operand) => Ok(numeric_matches(
                operand.op,
                self.target_part.len() as u64,
                operand.value,
            )),
            Matcher::BodyLen(operand) => Ok(numeric_matches(
                operand.op,
                self.request.body.len() as u64,
                operand.value,
            )),
            Matcher::HeadersCount(operand) => Ok(numeric_matches(
                operand.op,
                self.request.headers.len() as u64,
                operand.value,
            )),
        }
    }
}

fn component_matches(component: &[u8], view: View, op: StringOp, value: &str) -> bool {
    let viewed = apply_view(component, view);
    string_op_matches(op, &viewed, value.as_bytes())
}

fn numeric_matches(op: NumOp, actual: u64, expected: u64) -> bool {
    match op {
        NumOp::Lte => actual <= expected,
        NumOp::Gte => actual >= expected,
        NumOp::Equals => actual == expected,
    }
}

/// Valeurs rognees des en-tetes nommes, jointes par un octet LF (ADR-0001 D12).
fn join_header_values(headers: &[RequestHeader], name: &str) -> Vec<u8> {
    let mut joined = Vec::new();
    let mut first = true;
    for header in headers {
        if header.name.eq_ignore_ascii_case(name.as_bytes()) {
            if !first {
                joined.push(b'\n');
            }
            joined.extend_from_slice(trim_ows(&header.value));
            first = false;
        }
    }
    joined
}

// ---------------------------------------------------------------------------
// Captures
// ---------------------------------------------------------------------------

struct Captures {
    reports: Vec<CaptureReport>,
    raw: Option<BoundedCapture>,
}

fn compute_captures(rule: &RulePackage, request: &Request, limits: &EffectiveLimits) -> Captures {
    let mut budget = limits.max_capture_budget_bytes;
    let raw = if request.raw.is_empty() {
        None
    } else {
        Some(project_bytes(
            &request.raw,
            CaptureEncoding::Base64,
            limits.max_capture_bytes as u64,
            &mut budget,
        ))
    };
    let (target_part, query_part) = split_target(&request.target);
    let mut reports = Vec::with_capacity(rule.capture.len());
    for selector in &rule.capture {
        let observed = capture_component(selector, request, target_part, query_part);
        let max_stored = selector.max_bytes.min(limits.max_capture_bytes as u64);
        let capture = project_bytes(&observed, selector.encoding, max_stored, &mut budget);
        let stored = observed.get(..usz(capture.stored_bytes)).unwrap_or(&[]);
        let text = String::from_utf8_lossy(stored).into_owned();
        reports.push(CaptureReport {
            id: selector.id.clone(),
            text,
            capture,
        });
    }
    Captures { reports, raw }
}

fn capture_component(
    selector: &CaptureSelector,
    request: &Request,
    target_part: &[u8],
    query_part: &[u8],
) -> Vec<u8> {
    match selector.from {
        CaptureFrom::Method => request.method.clone(),
        CaptureFrom::Header => {
            join_header_values(&request.headers, selector.name.as_deref().unwrap_or(""))
        }
        CaptureFrom::Target => apply_view(target_part, selector.view.unwrap_or(View::Raw)),
        CaptureFrom::Query => apply_view(query_part, selector.view.unwrap_or(View::Raw)),
        CaptureFrom::Body => apply_view(&request.body, selector.view.unwrap_or(View::Raw)),
    }
}

// ---------------------------------------------------------------------------
// Rendu des reponses
// ---------------------------------------------------------------------------

struct Rendered {
    status: u16,
    headers: Vec<Header>,
    body: Vec<u8>,
    delay: Option<DelayMs>,
}

fn resolve_events(
    rule: &RulePackage,
    emit_ids: &[String],
    trace: &mut Trace,
) -> Result<Vec<RuleEventEmission>, Failure> {
    let mut emissions = Vec::with_capacity(emit_ids.len());
    for id in emit_ids {
        let telemetry = rule
            .telemetry
            .events
            .iter()
            .find(|event| event.id == *id)
            .ok_or(Failure::Engine(EngineErrorCode::InvariantViolation))?;
        trace.events_emitted.insert(id.clone());
        emissions.push(RuleEventEmission {
            id: telemetry.id.clone(),
            event_type: telemetry.event_type.clone(),
            category: telemetry.category,
            severity: telemetry.severity,
            attack: telemetry.attack.clone(),
            fields: telemetry.fields.clone(),
        });
    }
    Ok(emissions)
}

fn render_named_response(
    rule: &RulePackage,
    response_id: &str,
    captures: &[CaptureReport],
    limits: &EffectiveLimits,
    env: &RenderEnv,
    seed: [u8; 32],
    trace: &mut Trace,
) -> Result<ResponsePlan, EngineErrorCode> {
    let response = rule
        .behavior
        .responses
        .get(response_id)
        .ok_or(EngineErrorCode::InvariantViolation)?;
    trace.responses_used.insert(response_id.to_string());
    let rendered = render_value(
        rule,
        Some(response_id),
        response,
        captures,
        limits,
        env,
        trace,
        0,
    )?;
    let delay_ms = compute_delay(rendered.delay.as_ref(), rule, limits, seed);
    let mut headers = rule.fingerprint.default_headers.clone();
    headers.extend(rendered.headers);
    Ok(ResponsePlan {
        status: rendered.status,
        headers,
        body: rendered.body,
        delay_ms,
    })
}

#[allow(clippy::too_many_arguments)]
fn render_value(
    rule: &RulePackage,
    response_id: Option<&str>,
    response: &Response,
    captures: &[CaptureReport],
    limits: &EffectiveLimits,
    env: &RenderEnv,
    trace: &mut Trace,
    depth: usize,
) -> Result<Rendered, EngineErrorCode> {
    match response {
        Response::Static {
            status,
            headers,
            body,
            delay_ms,
        } => {
            let bytes = decode_static_body(body)?;
            check_body_limit(bytes.len(), limits)?;
            Ok(Rendered {
                status: *status,
                headers: headers.clone(),
                body: bytes,
                delay: delay_ms.clone(),
            })
        }
        Response::Template {
            status,
            headers,
            body_template,
            bindings,
            delay_ms,
        } => {
            let body = render_template(body_template, bindings, captures, response_id, trace)?;
            check_body_limit(body.len(), limits)?;
            Ok(Rendered {
                status: *status,
                headers: headers.clone(),
                body: body.into_bytes(),
                delay: delay_ms.clone(),
            })
        }
        Response::Table {
            key_capture,
            match_kind: _,
            entries,
            default,
            delay_ms,
        } => {
            if depth >= MAX_RESPONSE_DEPTH {
                return Err(EngineErrorCode::InvariantViolation);
            }
            let key = captures
                .iter()
                .find(|report| report.id == *key_capture)
                .ok_or(EngineErrorCode::InvariantViolation)?;
            let next_depth = depth.saturating_add(1);
            let mut rendered = match entries.iter().find(|entry| entry.key == key.text) {
                Some(found) => {
                    if let Some(id) = response_id {
                        trace
                            .table_entries_hit
                            .insert((id.to_string(), found.key.clone()));
                    }
                    render_value(
                        rule,
                        None,
                        &found.response,
                        captures,
                        limits,
                        env,
                        trace,
                        next_depth,
                    )?
                }
                None => {
                    if let Some(id) = response_id {
                        trace.table_defaults_used.insert(id.to_string());
                    }
                    render_value(
                        rule, None, default, captures, limits, env, trace, next_depth,
                    )?
                }
            };
            if delay_ms.is_some() {
                rendered.delay = delay_ms.clone();
            }
            Ok(rendered)
        }
        Response::ErrorPage { status, delay_ms } => {
            let page = rule
                .fingerprint
                .error_pages
                .get(&status.to_string())
                .ok_or(EngineErrorCode::InvariantViolation)?;
            trace.error_pages.insert(*status);
            Ok(Rendered {
                status: *status,
                headers: vec![Header {
                    name: "Content-Type".to_string(),
                    value: page.content_type.clone(),
                }],
                body: env.render_error_template(&page.body_template).into_bytes(),
                delay: delay_ms.clone(),
            })
        }
    }
}

fn decode_static_body(body: &StaticBody) -> Result<Vec<u8>, EngineErrorCode> {
    match body {
        StaticBody::Inline(text) => Ok(text.as_bytes().to_vec()),
        StaticBody::Base64(encoded) => {
            base64_standard_decode(encoded).map_err(|_| EngineErrorCode::InvariantViolation)
        }
        StaticBody::Empty => Ok(Vec::new()),
    }
}

fn check_body_limit(len: usize, limits: &EffectiveLimits) -> Result<(), EngineErrorCode> {
    if len as u64 > limits.max_response_bytes {
        Err(EngineErrorCode::InvariantViolation)
    } else {
        Ok(())
    }
}

fn render_template(
    template: &str,
    bindings: &BTreeMap<String, TemplateBinding>,
    captures: &[CaptureReport],
    response_id: Option<&str>,
    trace: &mut Trace,
) -> Result<String, EngineErrorCode> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some((before, after_open)) = rest.split_once("{{") {
        out.push_str(before);
        match after_open.split_once("}}") {
            Some((name, after_close)) => {
                let binding = bindings
                    .get(name)
                    .ok_or(EngineErrorCode::InvariantViolation)?;
                let capture = captures
                    .iter()
                    .find(|report| report.id == binding.capture)
                    .ok_or(EngineErrorCode::InvariantViolation)?;
                if let Some(id) = response_id {
                    trace
                        .bindings_used
                        .insert((id.to_string(), name.to_string()));
                }
                out.push_str(&encode_binding(&capture.text, binding.encode));
                rest = after_close;
            }
            None => {
                out.push_str("{{");
                rest = after_open;
            }
        }
    }
    out.push_str(rest);
    Ok(out)
}

/// Applique l'encodage d'une liaison de gabarit.
pub fn encode_binding(text: &str, encode: BindingEncode) -> String {
    match encode {
        BindingEncode::Html => html_escape(text),
        BindingEncode::Text => text.to_string(),
        BindingEncode::JsonString => json_string_escape(text),
        BindingEncode::Percent => percent_encode(text.as_bytes()),
    }
}

fn compute_delay(
    delay: Option<&DelayMs>,
    rule: &RulePackage,
    limits: &EffectiveLimits,
    seed: [u8; 32],
) -> u64 {
    let Some(delay) = delay else {
        return 0;
    };
    let high = delay.max.min(limits.max_delay_ms);
    let low = delay.min.min(high);
    let drawn = draw_in_range(seed, low, high);
    match rule.engagement.as_ref() {
        Some(engagement) => drawn.min(engagement.tarpit.per_request_budget_ms),
        None => drawn,
    }
}

/// Tirage deterministe dans `[low, high]` a partir d'une graine (ChaCha12).
fn draw_in_range(seed: [u8; 32], low: u64, high: u64) -> u64 {
    let span = high.saturating_sub(low).saturating_add(1);
    if span <= 1 {
        return low;
    }
    let mut rng = ChaCha12Rng::from_seed(seed);
    let draw = rng.next_u64();
    let offset = draw.checked_rem(span).unwrap_or(0);
    low.saturating_add(offset).min(high)
}

// ---------------------------------------------------------------------------
// Erreurs : pages d'erreur et evaluation en erreur
// ---------------------------------------------------------------------------

fn error_evaluation(
    rule: &RulePackage,
    state: &str,
    failure: Failure,
    request: &Request,
    limits: &EffectiveLimits,
    context: &EvalContext<'_>,
) -> Evaluation {
    let (status, outcome) = match failure {
        Failure::Input(code, status) => (status, EvaluationOutcome::InputError { code }),
        Failure::Engine(code) => (
            STATUS_INTERNAL_SERVER_ERROR,
            EvaluationOutcome::EngineError { code },
        ),
    };
    let mut trace = Trace::default();
    let response = render_error_page(rule, status, context.env, &mut trace);
    let raw_capture = if request.raw.is_empty() {
        None
    } else {
        Some(limits.project_raw(&request.raw))
    };
    let raw_capture = match outcome {
        EvaluationOutcome::EngineError { .. } => None,
        EvaluationOutcome::Rule { .. } | EvaluationOutcome::InputError { .. } => raw_capture,
    };
    Evaluation {
        outcome,
        response,
        raw_capture,
        captures: Vec::new(),
        trace,
        state_after: state.to_string(),
    }
}

fn render_error_page(
    rule: &RulePackage,
    status: u16,
    env: &RenderEnv,
    trace: &mut Trace,
) -> ResponsePlan {
    if let Some(page) = rule.fingerprint.error_pages.get(&status.to_string()) {
        trace.error_pages.insert(status);
        return error_page_plan(rule, status, page, env);
    }
    if status != STATUS_INTERNAL_SERVER_ERROR
        && let Some(page) = rule.fingerprint.error_pages.get("500")
    {
        trace.error_pages.insert(STATUS_INTERNAL_SERVER_ERROR);
        return error_page_plan(rule, STATUS_INTERNAL_SERVER_ERROR, page, env);
    }
    ResponsePlan {
        status: STATUS_INTERNAL_SERVER_ERROR,
        headers: vec![Header {
            name: "Content-Type".to_string(),
            value: BUILTIN_ERROR_CONTENT_TYPE.to_string(),
        }],
        body: BUILTIN_ERROR_BODY.as_bytes().to_vec(),
        delay_ms: 0,
    }
}

fn error_page_plan(
    rule: &RulePackage,
    status: u16,
    page: &crate::model::ErrorPage,
    env: &RenderEnv,
) -> ResponsePlan {
    let mut headers = rule.fingerprint.default_headers.clone();
    headers.push(Header {
        name: "Content-Type".to_string(),
        value: page.content_type.clone(),
    });
    ResponsePlan {
        status,
        headers,
        body: env.render_error_template(&page.body_template).into_bytes(),
        delay_ms: 0,
    }
}
