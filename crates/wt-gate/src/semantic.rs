//! Controles semantiques D29 non exprimables en JSON Schema.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;

use serde::Deserialize;
use wt_core::{
    Behavior, CaptureFrom, CaptureSelector, DefaultResource, FidelityTarget, Fingerprint, Limits,
    MAX_CAPTURE_BUDGET_BYTES_CAP, MAX_CAPTURE_BYTES_CAP, MAX_DELAY_MS_CAP, MAX_EVENT_BYTES_CAP,
    MAX_MATCH_BYTES_CAP, MAX_MATCHER_DEPTH, MAX_MATCHER_NODES, MAX_RESPONSE_DEPTH, Matcher,
    Response, RulePackage, Safety, StaticBody, Telemetry, TestKind, TestRequest,
};
use wt_fingerprint::decode_static_body;

use crate::error::Diagnostic;
use crate::json_strict::parse_strict_file;

/// Statuts de pages d'erreur toujours exiges en 0.1 (D16).
pub const REQUIRED_ERROR_PAGES: [u16; 8] = [400, 403, 404, 405, 431, 500, 501, 505];
/// Sous-ensemble inconditionnellement exige (D16 M0) ; 405 et 501 sont
/// exiges si un chemin correspondant est active.
pub const BASE_ERROR_PAGES: [u16; 6] = [400, 403, 404, 431, 500, 505];
/// Marqueurs de honeypot interdits dans les textes de reponse et d'empreinte (D24).
pub const HONEYPOT_MARKERS: [&str; 9] = [
    "winnietrap",
    "honeypot",
    "decoy",
    "canary",
    "canaries",
    "canari",
    "wt-r-",
    "winnie",
    "leurre",
];

#[derive(Debug, Clone, Deserialize)]
pub struct EventRegistry {
    events: Vec<RegistryEvent>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
struct RegistryEvent {
    #[serde(rename = "type")]
    event_type: String,
    kind: String,
    category: String,
    severity: String,
    #[serde(default)]
    attack_techniques_allowed: bool,
}

/// Diagnostic d'un controle semantique.
fn diag(path: impl Into<String>, message: impl Into<String>) -> Diagnostic {
    Diagnostic::new("E_SEMANTIC", path, message)
}

/// Convertit un enum serde en nom snake_case stable via serde_json.
fn enum_name<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn fidelity_rank(target: FidelityTarget) -> u8 {
    match target {
        FidelityTarget::NotClaimed => 0,
        FidelityTarget::AutomatedSurface => 1,
        FidelityTarget::ManualInteraction => 2,
        FidelityTarget::CompleteExploit => 3,
    }
}

/// Indique si un niveau de fidelite depasse `not_claimed`.
pub fn fidelity_above_not_claimed(target: FidelityTarget) -> bool {
    fidelity_rank(target) > 0
}

fn check_limit_caps(limits: &Limits) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let mut check = |path: &str, value: u64, cap: u64| {
        if value > cap {
            out.push(diag(
                path,
                format!("borne {value} superieure au plafond absolu {cap}"),
            ));
        }
    };
    check(
        "safety.limits.max_match_bytes",
        limits.max_match_bytes,
        MAX_MATCH_BYTES_CAP,
    );
    check(
        "safety.limits.max_capture_bytes",
        limits.max_capture_bytes,
        MAX_CAPTURE_BYTES_CAP,
    );
    check(
        "safety.limits.max_capture_budget_bytes",
        limits.max_capture_budget_bytes,
        MAX_CAPTURE_BUDGET_BYTES_CAP,
    );
    check(
        "safety.limits.max_event_bytes",
        limits.max_event_bytes,
        MAX_EVENT_BYTES_CAP,
    );
    check(
        "safety.limits.max_delay_ms",
        limits.max_delay_ms,
        MAX_DELAY_MS_CAP,
    );
    if limits.max_request_bytes < limits.max_match_bytes {
        out.push(diag(
            "safety.limits.max_request_bytes",
            "max_request_bytes inferieur a max_match_bytes",
        ));
    }
    if limits.max_capture_bytes > limits.max_capture_budget_bytes {
        out.push(diag(
            "safety.limits.max_capture_budget_bytes",
            "budget de captures inferieur a la borne d'une capture",
        ));
    }
    if limits.max_capture_budget_bytes > limits.max_event_bytes {
        out.push(diag(
            "safety.limits.max_event_bytes",
            "budget de captures superieur a la borne d'evenement",
        ));
    }
    if limits.max_body_bytes > limits.max_request_bytes {
        out.push(diag(
            "safety.limits.max_body_bytes",
            "max_body_bytes superieur a max_request_bytes",
        ));
    }
    if limits.max_session_duration_ms == 0 || limits.max_requests_per_session == 0 {
        out.push(diag("safety.limits", "budgets de session nuls"));
    }
    out
}

fn check_ignored_headers(
    safety: &Safety,
    captures: &[CaptureSelector],
    matchers: &BTreeMap<String, Matcher>,
) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (index, name) in safety.ignored_headers.iter().enumerate() {
        let path = format!("safety.ignored_headers[{index}]");
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_uppercase()) {
            out.push(diag(
                &path,
                "en-tete ignore doit etre un jeton minuscule non vide",
            ));
        }
        if !seen.insert(name.clone()) {
            out.push(diag(&path, format!("en-tete ignore duplique: {name}")));
        }
        for capture in captures {
            if capture.from == CaptureFrom::Header
                && capture
                    .name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
            {
                out.push(diag(
                    format!("capture.{}", capture.id),
                    format!("capture d'en-tete ignore interdit: {name}"),
                ));
            }
        }
        for matcher_name in matchers.keys() {
            if let Some(matcher) = matchers.get(matcher_name) {
                collect_header_operands(matcher, &mut |header| {
                    if header.eq_ignore_ascii_case(name) {
                        out.push(diag(
                            format!("surface.matchers.{matcher_name}"),
                            format!("matcher sur en-tete ignore interdit: {name}"),
                        ));
                    }
                });
            }
        }
    }
    out
}

fn collect_header_operands<'a, F: FnMut(&'a str)>(matcher: &'a Matcher, visit: &mut F) {
    match matcher {
        Matcher::All(children) | Matcher::Any(children) => {
            for child in children {
                collect_header_operands(child, visit);
            }
        }
        Matcher::Not(inner) => collect_header_operands(inner, visit),
        Matcher::Header(operand) => visit(operand.name.as_str()),
        Matcher::Method(_)
        | Matcher::Target(_)
        | Matcher::TargetLen(_)
        | Matcher::Query(_)
        | Matcher::HeadersCount(_)
        | Matcher::Body(_)
        | Matcher::BodyLen(_) => {}
    }
}

fn matcher_stats(matcher: &Matcher) -> (usize, usize) {
    match matcher {
        Matcher::All(children) | Matcher::Any(children) => {
            let mut nodes = 1usize;
            let mut depth = 1usize;
            for child in children {
                let (child_nodes, child_depth) = matcher_stats(child);
                nodes = nodes.saturating_add(child_nodes);
                depth = depth.max(child_depth.saturating_add(1));
            }
            (nodes, depth)
        }
        Matcher::Not(inner) => {
            let (nodes, depth) = matcher_stats(inner);
            (nodes.saturating_add(1), depth.saturating_add(1))
        }
        _ => (1, 1),
    }
}

fn check_matchers(matchers: &BTreeMap<String, Matcher>) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for (name, matcher) in matchers {
        let (nodes, depth) = matcher_stats(matcher);
        if nodes > MAX_MATCHER_NODES {
            out.push(diag(
                format!("surface.matchers.{name}"),
                format!("matcher de {nodes} noeuds, maximum {MAX_MATCHER_NODES}"),
            ));
        }
        if depth > MAX_MATCHER_DEPTH {
            out.push(diag(
                format!("surface.matchers.{name}"),
                format!("matcher de profondeur {depth}, maximum {MAX_MATCHER_DEPTH}"),
            ));
        }
        collect_matcher_strings(matcher, &mut |text, path| {
            scan_markers(text, &format!("surface.matchers.{name}.{path}"), &mut out);
        });
    }
    out
}

fn collect_matcher_strings<'a, F: FnMut(&'a str, &'static str)>(
    matcher: &'a Matcher,
    visit: &mut F,
) {
    match matcher {
        Matcher::All(children) | Matcher::Any(children) => {
            for child in children {
                collect_matcher_strings(child, visit);
            }
        }
        Matcher::Not(inner) => collect_matcher_strings(inner, visit),
        Matcher::Target(op) | Matcher::Query(op) | Matcher::Body(op) => visit(&op.value, "value"),
        Matcher::Header(op) => visit(&op.value, "value"),
        Matcher::Method(_)
        | Matcher::TargetLen(_)
        | Matcher::HeadersCount(_)
        | Matcher::BodyLen(_) => {}
    }
}

fn scan_markers(text: &str, path: &str, out: &mut Vec<Diagnostic>) {
    let lowered = text.to_ascii_lowercase();
    for marker in HONEYPOT_MARKERS {
        if lowered.contains(marker) {
            out.push(Diagnostic::new(
                "E_HONEYPOT_MARKER",
                path,
                format!("marqueur de honeypot interdit dans un texte de reponse: {marker}"),
            ));
        }
    }
}

fn scan_body_markers(body: &StaticBody, path: &str, out: &mut Vec<Diagnostic>) {
    match body {
        StaticBody::Inline(text) => scan_markers(text, path, out),
        StaticBody::Base64(encoded) => {
            if let Ok(bytes) = decode_static_body(body) {
                let lossy = String::from_utf8_lossy(&bytes);
                scan_markers(&lossy, path, out);
            } else {
                out.push(diag(path, format!("corps base64 invalide: {encoded}")));
            }
        }
        StaticBody::Empty => {}
    }
}

struct ResponseContext<'a> {
    fingerprint: &'a Fingerprint,
    limits: &'a Limits,
    captures: BTreeMap<String, &'a CaptureSelector>,
    has_engagement: bool,
    max_response_bytes: u64,
}

fn check_delay(
    delay: Option<&wt_core::DelayMs>,
    path: &str,
    ctx: &ResponseContext<'_>,
    out: &mut Vec<Diagnostic>,
) {
    let Some(delay) = delay else {
        return;
    };
    if delay.min > delay.max {
        out.push(diag(
            format!("{path}.delay_ms"),
            format!(
                "delay_ms.min {} superieur a delay_ms.max {}",
                delay.min, delay.max
            ),
        ));
    }
    if delay.max > ctx.limits.max_delay_ms {
        out.push(diag(
            format!("{path}.delay_ms.max"),
            format!(
                "delai maximal {} superieur a safety.limits.max_delay_ms {}",
                delay.max, ctx.limits.max_delay_ms
            ),
        ));
    }
    if delay.max > 0 && !ctx.has_engagement {
        out.push(diag(
            format!("{path}.delay_ms"),
            "un dÃƒÆ’Ã‚Â©lai strictement positif exige un bloc engagement (D17)",
        ));
    }
}

fn placeholders(template: &str, path: &str, out: &mut Vec<Diagnostic>) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut index = 0usize;
    loop {
        let open = template
            .get(index..)
            .and_then(|rest| rest.find("{{").map(|offset| index.saturating_add(offset)));
        let Some(start) = open else {
            break;
        };
        let content_start = start.saturating_add(2);
        let close = template.get(content_start..).and_then(|rest| {
            rest.find("}}")
                .map(|offset| content_start.saturating_add(offset))
        });
        let Some(end) = close else {
            out.push(diag(path, "placeholder de gabarit non ferme '{{'"));
            break;
        };
        let Some(raw_name) = template.get(content_start..end) else {
            break;
        };
        let name = raw_name.trim();
        if name.is_empty() {
            out.push(diag(path, "placeholder de gabarit vide"));
        } else {
            names.insert(name.to_owned());
        }
        index = end.saturating_add(2);
    }
    names
}

#[cfg(test)]
fn response_keys(response: &Response) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    match response {
        Response::Static { headers, .. } | Response::Template { headers, .. } => {
            for header in headers {
                keys.insert(format!("{}:{}", header.name, header.value));
            }
        }
        Response::Table {
            entries, default, ..
        } => {
            for entry in entries {
                keys.insert(format!("entry:{}", entry.key));
                collect_response_strings(&entry.response, "entry", &mut |text, path| {
                    keys.insert(format!("{path}:{text}"));
                });
            }
            collect_response_strings(default, "default", &mut |text, path| {
                keys.insert(format!("{path}:{text}"));
            });
        }
        Response::ErrorPage { .. } => {}
    }
    keys
}

#[cfg(test)]
fn collect_response_strings<F: FnMut(&str, &str)>(
    response: &Response,
    prefix: &str,
    visit: &mut F,
) {
    match response {
        Response::Static { headers, body, .. } => {
            for header in headers {
                visit(&header.value, prefix);
            }
            match body {
                StaticBody::Inline(text) | StaticBody::Base64(text) => visit(text, prefix),
                StaticBody::Empty => {}
            }
        }
        Response::Template {
            headers,
            body_template,
            ..
        } => {
            for header in headers {
                visit(&header.value, prefix);
            }
            visit(body_template, prefix);
        }
        Response::Table {
            entries, default, ..
        } => {
            for entry in entries {
                visit(&entry.key, prefix);
                collect_response_strings(&entry.response, prefix, visit);
            }
            collect_response_strings(default, prefix, visit);
        }
        Response::ErrorPage { .. } => {}
    }
}

fn check_response(
    response: &Response,
    path: &str,
    ctx: &ResponseContext<'_>,
    depth: usize,
    out: &mut Vec<Diagnostic>,
) {
    if depth > MAX_RESPONSE_DEPTH {
        out.push(diag(
            path,
            format!("profondeur de table superieure a {MAX_RESPONSE_DEPTH}"),
        ));
        return;
    }
    check_delay(response.delay_ms(), path, ctx, out);
    match response {
        Response::Static { headers, body, .. } => {
            for header in headers {
                scan_markers(&header.value, &format!("{path}.headers"), out);
            }
            scan_body_markers(body, &format!("{path}.body"), out);
            match decode_static_body(body) {
                Ok(bytes) => {
                    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                    if size > ctx.max_response_bytes {
                        out.push(diag(
                            format!("{path}.body"),
                            format!(
                                "corps statique de {size} octets superieur a safety.limits.max_response_bytes {}",
                                ctx.max_response_bytes
                            ),
                        ));
                    }
                }
                Err(error) => out.push(diag(format!("{path}.body"), error.to_string())),
            }
        }
        Response::Template {
            headers,
            body_template,
            bindings,
            ..
        } => {
            for header in headers {
                scan_markers(&header.value, &format!("{path}.headers"), out);
            }
            scan_markers(body_template, &format!("{path}.body_template"), out);
            let used = placeholders(body_template, &format!("{path}.body_template"), out);
            for placeholder in &used {
                if !bindings.contains_key(placeholder) {
                    out.push(diag(
                        format!("{path}.body_template"),
                        format!("placeholder non declare dans bindings: {{{{{placeholder}}}}}"),
                    ));
                }
            }
            let mut worst = u64::try_from(body_template.len()).unwrap_or(u64::MAX);
            for (placeholder, binding) in bindings {
                if !used.contains(placeholder) {
                    out.push(diag(
                        format!("{path}.bindings.{placeholder}"),
                        "liaison de gabarit non utilisee dans body_template",
                    ));
                }
                match ctx.captures.get(&binding.capture) {
                    Some(selector) => {
                        worst = worst.saturating_add(selector.max_bytes);
                    }
                    None => out.push(diag(
                        format!("{path}.bindings.{placeholder}.capture"),
                        format!("capture inconnue: {}", binding.capture),
                    )),
                }
            }
            if worst > ctx.max_response_bytes {
                out.push(diag(
                    path,
                    format!(
                        "pire cas de gabarit {worst} octets superieur a max_response_bytes {}",
                        ctx.max_response_bytes
                    ),
                ));
            }
        }
        Response::Table {
            key_capture,
            entries,
            default,
            ..
        } => {
            if !ctx.captures.contains_key(key_capture) {
                out.push(diag(
                    format!("{path}.key_capture"),
                    format!("capture cle inconnue: {key_capture}"),
                ));
            }
            let mut keys = BTreeSet::new();
            for entry in entries {
                if !keys.insert(entry.key.clone()) {
                    out.push(diag(
                        format!("{path}.entries"),
                        format!("cle de table dupliquee: {}", entry.key),
                    ));
                }
                scan_markers(&entry.key, &format!("{path}.entries"), out);
                check_response(&entry.response, "entry", ctx, depth.saturating_add(1), out);
            }
            check_response(default, "default", ctx, depth.saturating_add(1), out);
        }
        Response::ErrorPage { status, .. } => {
            if !ctx
                .fingerprint
                .error_pages
                .contains_key(&status.to_string())
            {
                out.push(diag(
                    format!("{path}.status"),
                    format!("page d'erreur {status} absente de fingerprint.error_pages"),
                ));
            }
        }
    }
}

fn check_capture_selectors<'a>(
    captures: &'a [CaptureSelector],
    limits: &Limits,
) -> (Vec<Diagnostic>, BTreeMap<String, &'a CaptureSelector>, u64) {
    let mut out = Vec::new();
    let mut by_id = BTreeMap::new();
    let mut total = 0u64;
    for (index, selector) in captures.iter().enumerate() {
        let path = format!("capture[{index}]");
        if by_id.insert(selector.id.clone(), selector).is_some() {
            out.push(diag(
                format!("{path}.id"),
                format!("identifiant de capture duplique: {}", selector.id),
            ));
        }
        if selector.max_bytes == 0 || selector.max_bytes > limits.max_capture_bytes {
            out.push(diag(
                format!("{path}.max_bytes"),
                format!(
                    "max_bytes {} hors bornes 1..={}",
                    selector.max_bytes, limits.max_capture_bytes
                ),
            ));
        }
        total = total.saturating_add(selector.max_bytes);
        match selector.from {
            CaptureFrom::Header => {
                if selector.name.as_deref().is_none_or(str::is_empty) {
                    out.push(diag(format!("{path}.name"), "capture header sans nom"));
                }
                if selector.view.is_some() {
                    out.push(diag(
                        format!("{path}.view"),
                        "vue interdite pour une capture header",
                    ));
                }
            }
            CaptureFrom::Method => {
                if selector.view.is_some() || selector.name.is_some() {
                    out.push(diag(path.clone(), "capture method n'admet ni vue ni nom"));
                }
            }
            CaptureFrom::Target | CaptureFrom::Query | CaptureFrom::Body => {
                if selector.view.is_none() {
                    out.push(diag(
                        format!("{path}.view"),
                        "vue obligatoire pour cette capture",
                    ));
                }
                if selector.name.is_some() {
                    out.push(diag(
                        format!("{path}.name"),
                        "nom interdit pour cette capture",
                    ));
                }
            }
        }
    }
    if total > limits.max_capture_budget_bytes {
        out.push(diag(
            "capture",
            format!(
                "somme des max_bytes {total} superieure a max_capture_budget_bytes {}",
                limits.max_capture_budget_bytes
            ),
        ));
    }
    if total > limits.max_event_bytes {
        out.push(diag(
            "capture",
            format!(
                "pire cas de captures {total} superieur a max_event_bytes {}",
                limits.max_event_bytes
            ),
        ));
    }
    (out, by_id, total)
}

fn check_telemetry(
    telemetry: &Telemetry,
    captures: &BTreeMap<String, &CaptureSelector>,
    registry: Option<&EventRegistry>,
) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let mut ids = BTreeSet::new();
    let mut types = BTreeSet::new();
    for (index, event) in telemetry.events.iter().enumerate() {
        let path = format!("telemetry.events[{index}]");
        if !ids.insert(event.id.clone()) {
            out.push(diag(
                format!("{path}.id"),
                format!("identifiant duplique: {}", event.id),
            ));
        }
        if !types.insert(event.event_type.clone()) {
            out.push(diag(
                format!("{path}.type"),
                format!("type duplique: {}", event.event_type),
            ));
        }
        if let Some(registry) = registry {
            match registry
                .events
                .iter()
                .find(|entry| entry.event_type == event.event_type)
            {
                Some(entry) => {
                    if entry.kind != "rule_event" {
                        out.push(diag(
                            format!("{path}.type"),
                            format!(
                                "type hors rule_event: {} ({})",
                                event.event_type, entry.kind
                            ),
                        ));
                    }
                    let category = enum_name(&event.category);
                    let severity = enum_name(&event.severity);
                    if entry.category != category || entry.severity != severity {
                        out.push(
                            diag(
                                format!("{path}.type"),
                                format!(
                                    "triplet (type, category, severity) divergent du registre pour {}",
                                    event.event_type
                                ),
                            )
                            .with_values(Some(&format!("{category}/{severity}")), Some(&format!("{}/{}", entry.category, entry.severity))),
                        );
                    }
                    if !event.attack.is_empty() && !entry.attack_techniques_allowed {
                        out.push(diag(
                            format!("{path}.attack"),
                            "techniques ATT&CK interdites pour ce type",
                        ));
                    }
                }
                None => out.push(diag(
                    format!("{path}.type"),
                    format!("type d'evenement hors registre: {}", event.event_type),
                )),
            }
        }
        let mut fields = BTreeSet::new();
        for field in &event.fields {
            if !fields.insert(field) {
                out.push(diag(
                    format!("{path}.fields"),
                    format!("champ duplique: {field}"),
                ));
            }
            if !captures.contains_key(field) {
                out.push(diag(
                    format!("{path}.fields"),
                    format!("champ sans capture declaree: {field}"),
                ));
            }
        }
    }
    out
}

fn check_behavior(
    behavior: &Behavior,
    matchers: &BTreeMap<String, Matcher>,
    telemetry: &Telemetry,
    fingerprint: &Fingerprint,
    ctx: &ResponseContext<'_>,
) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let mut states = BTreeSet::new();
    for (index, state) in behavior.states.iter().enumerate() {
        if state.is_empty() {
            out.push(diag(format!("behavior.states[{index}]"), "etat vide"));
        }
        if !states.insert(state.clone()) {
            out.push(diag(
                format!("behavior.states[{index}]"),
                format!("etat duplique: {state}"),
            ));
        }
    }
    if !states.contains(&behavior.initial_state) {
        out.push(diag(
            "behavior.initial_state",
            format!("etat initial inconnu: {}", behavior.initial_state),
        ));
    }
    let event_ids: BTreeSet<&str> = telemetry
        .events
        .iter()
        .map(|event| event.id.as_str())
        .collect();
    let mut transition_ids = BTreeSet::new();
    let mut adjacency: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (index, transition) in behavior.transitions.iter().enumerate() {
        let path = format!("behavior.transitions[{index}]");
        if !transition_ids.insert(transition.id.clone()) {
            out.push(diag(
                format!("{path}.id"),
                format!("transition dupliquee: {}", transition.id),
            ));
        }
        if !states.contains(&transition.from) {
            out.push(diag(
                format!("{path}.from"),
                format!("etat source inconnu: {}", transition.from),
            ));
        }
        if !states.contains(&transition.next) {
            out.push(diag(
                format!("{path}.next"),
                format!("etat suivant inconnu: {}", transition.next),
            ));
        }
        if !matchers.contains_key(&transition.when) {
            out.push(diag(
                format!("{path}.when"),
                format!("matcher inconnu: {}", transition.when),
            ));
        }
        if !behavior.responses.contains_key(&transition.respond) {
            out.push(diag(
                format!("{path}.respond"),
                format!("reponse inconnue: {}", transition.respond),
            ));
        }
        for event_id in &transition.emit {
            if !event_ids.contains(event_id.as_str()) {
                out.push(diag(
                    format!("{path}.emit"),
                    format!("evenement inconnu: {event_id}"),
                ));
            }
        }
        adjacency
            .entry(transition.from.clone())
            .or_default()
            .push(transition.next.clone());
    }
    if !behavior.responses.contains_key(&behavior.fallback.respond) {
        out.push(diag(
            "behavior.fallback.respond",
            format!("reponse inconnue: {}", behavior.fallback.respond),
        ));
    }
    for event_id in &behavior.fallback.emit {
        if !event_ids.contains(event_id.as_str()) {
            out.push(diag(
                "behavior.fallback.emit",
                format!("evenement inconnu: {event_id}"),
            ));
        }
    }
    if states.contains(&behavior.initial_state) {
        let mut reachable = BTreeSet::new();
        let mut queue = VecDeque::new();
        reachable.insert(behavior.initial_state.clone());
        queue.push_back(behavior.initial_state.clone());
        while let Some(current) = queue.pop_front() {
            if let Some(nexts) = adjacency.get(&current) {
                for next in nexts {
                    if reachable.insert(next.clone()) {
                        queue.push_back(next.clone());
                    }
                }
            }
        }
        for state in &behavior.states {
            if !reachable.contains(state) {
                out.push(diag(
                    "behavior.states",
                    format!("etat non atteignable depuis l'etat initial: {state}"),
                ));
            }
        }
    }
    for (response_id, response) in &behavior.responses {
        check_response(
            response,
            &format!("behavior.responses.{response_id}"),
            ctx,
            1,
            &mut out,
        );
    }
    for status in [405u16, 501] {
        let response_uses = behavior.responses.values().any(
            |response| matches!(response, Response::ErrorPage { status: s, .. } if *s == status),
        );
        if response_uses && !fingerprint.error_pages.contains_key(&status.to_string()) {
            out.push(diag(
                "fingerprint.error_pages",
                format!("page d'erreur {status} requise par une reponse"),
            ));
        }
    }
    out
}

fn placeholder_names_in_template(template: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let after = rest.get(start.saturating_add(2)..).unwrap_or("");
        let Some(end) = after.find("}}") else {
            break;
        };
        let name = after.get(..end).unwrap_or("").trim();
        if !name.is_empty() && (name == "env.hostname" || name == "env.port") {
            names.push(name.to_owned());
        } else if !name.is_empty() {
            names.push(format!("!{name}"));
        }
        rest = after.get(end.saturating_add(2)..).unwrap_or("");
    }
    names
}

fn check_fingerprint(fingerprint: &Fingerprint, limits: &Limits) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    if fingerprint.server_header.trim().is_empty() {
        out.push(diag("fingerprint.server_header", "en-tete Server vide"));
    }
    scan_markers(
        &fingerprint.server_header,
        "fingerprint.server_header",
        &mut out,
    );
    for (index, header) in fingerprint.default_headers.iter().enumerate() {
        scan_markers(
            &header.value,
            &format!("fingerprint.default_headers[{index}]"),
            &mut out,
        );
    }
    let mut methods = BTreeSet::new();
    for method in &fingerprint.allowed_methods {
        if !methods.insert(format!("{method:?}")) {
            out.push(diag("fingerprint.allowed_methods", "methode dupliquee"));
        }
    }
    for status in BASE_ERROR_PAGES {
        if !fingerprint.error_pages.contains_key(&status.to_string()) {
            out.push(diag(
                "fingerprint.error_pages",
                format!("page d'erreur requise absente: {status}"),
            ));
        }
    }
    for (key, page) in &fingerprint.error_pages {
        let path = format!("fingerprint.error_pages.{key}");
        let Ok(status) = key.parse::<u16>() else {
            out.push(diag(&path, format!("cle de statut non numerique: {key}")));
            continue;
        };
        if !REQUIRED_ERROR_PAGES.contains(&status) {
            out.push(diag(
                &path,
                format!("statut de page d'erreur hors matrice: {status}"),
            ));
        }
        if page.content_type.trim().is_empty() {
            out.push(diag(format!("{path}.content_type"), "content-type vide"));
        }
        if page.body_template.is_empty() {
            out.push(diag(
                format!("{path}.body_template"),
                "gabarit de page vide",
            ));
        }
        scan_markers(
            &page.body_template,
            &format!("{path}.body_template"),
            &mut out,
        );
        for name in placeholder_names_in_template(&page.body_template) {
            if name.starts_with('!') {
                out.push(diag(
                    format!("{path}.body_template"),
                    format!("substitution interdite dans une page d'erreur: {name}"),
                ));
            }
        }
        let size = u64::try_from(page.body_template.len()).unwrap_or(u64::MAX);
        if size > limits.max_response_bytes {
            out.push(diag(
                path,
                format!("page d'erreur de {size} octets superieure a max_response_bytes"),
            ));
        }
    }
    if fingerprint.version_strings.is_empty() {
        out.push(diag(
            "fingerprint.version_strings",
            "liste de versions vide",
        ));
    }
    let mut versions = BTreeSet::new();
    for (index, version) in fingerprint.version_strings.iter().enumerate() {
        let path = format!("fingerprint.version_strings[{index}]");
        if version.is_empty() {
            out.push(diag(&path, "chaine de version vide"));
            continue;
        }
        if !versions.insert(version.clone()) {
            out.push(diag(
                &path,
                format!("chaine de version dupliquee: {version}"),
            ));
        }
        scan_markers(version, &path, &mut out);
        let in_server = fingerprint.server_header.contains(version);
        let in_headers = fingerprint
            .default_headers
            .iter()
            .any(|header| header.value.contains(version));
        let in_pages = fingerprint
            .error_pages
            .values()
            .any(|page| page.body_template.contains(version));
        if !(in_server || in_headers || in_pages) {
            out.push(diag(
                &path,
                format!("chaine de version absente de server_header, des en-tetes et des pages d'erreur: {version}"),
            ));
        }
    }
    if let Some(resources) = &fingerprint.default_resources {
        let mut paths = BTreeSet::new();
        for (index, resource) in resources.iter().enumerate() {
            let path = format!("fingerprint.default_resources[{index}]");
            check_resource(resource, &path, limits, &mut out);
            if !paths.insert(resource.path.clone()) {
                out.push(diag(
                    format!("{path}.path"),
                    format!("chemin duplique: {}", resource.path),
                ));
            }
        }
    }
    out
}

fn check_resource(
    resource: &DefaultResource,
    path: &str,
    limits: &Limits,
    out: &mut Vec<Diagnostic>,
) {
    if !resource.path.starts_with('/') || resource.path == "/" {
        out.push(diag(format!("{path}.path"), "chemin de ressource invalide"));
    }
    if resource.content_type.trim().is_empty() {
        out.push(diag(format!("{path}.content_type"), "content-type vide"));
    }
    scan_markers(&resource.path, &format!("{path}.path"), out);
    scan_markers(&resource.content_type, &format!("{path}.content_type"), out);
    scan_body_markers(&resource.body, &format!("{path}.body"), out);
    match decode_static_body(&resource.body) {
        Ok(bytes) => {
            let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            if size > limits.max_response_bytes {
                out.push(diag(
                    path,
                    format!("ressource de {size} octets superieure a max_response_bytes"),
                ));
            }
        }
        Err(error) => out.push(diag(format!("{path}.body"), error.to_string())),
    }
}

fn check_rule_id(package: &RulePackage) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    if let Some(digits) = package.manifest.id.strip_prefix("WT-R-")
        && let Ok(number) = digits.parse::<u16>()
        && (9000..=9999).contains(&number)
    {
        out.push(Diagnostic::new(
            "E_RESERVED_ID",
            "manifest.id",
            format!(
                "plage WT-R-9000..9999 reservee aux fixtures: {}",
                package.manifest.id
            ),
        ));
    }
    if package.manifest.provenance.skill.is_some()
        != package.manifest.provenance.skill_version.is_some()
    {
        out.push(diag(
            "manifest.provenance",
            "skill et skill_version doivent etre presents ensemble",
        ));
    }
    out
}

/// Charge le registre d'evenements du depot : celui de `wt.event/0.2`, exige
/// en exposition reelle, apres avoir verifie qu'il reprend a l'identique chaque
/// type du registre 0.1 encore emis par le banc d'essai.
pub fn load_event_registry(repo_root: &Path) -> Result<EventRegistry, Diagnostic> {
    let bench = load_registry_version(repo_root, "0.1")?;
    let registry = load_registry_version(repo_root, "0.2")?;
    match bench
        .events
        .iter()
        .find(|event| !registry.events.contains(event))
    {
        Some(event) => Err(Diagnostic::new(
            "E_REGISTRY",
            "schema/event/0.2/registry.json",
            format!("type 0.1 absent ou divergent en 0.2: {}", event.event_type),
        )),
        None => Ok(registry),
    }
}

fn load_registry_version(repo_root: &Path, version: &str) -> Result<EventRegistry, Diagnostic> {
    let name = format!("schema/event/{version}/registry.json");
    let value = parse_strict_file(&repo_root.join(&name), &name)?;
    serde_json::from_value(value).map_err(|error| {
        Diagnostic::new(
            "E_REGISTRY",
            &name,
            format!("registre d'evenements illisible: {error}"),
        )
    })
}

fn check_tests_semantics(package: &RulePackage, out: &mut Vec<Diagnostic>) {
    let mut ids = BTreeSet::new();
    let mut covers_matchers = BTreeSet::new();
    for (index, test) in package.tests.iter().enumerate() {
        let path = format!("tests[{index}]");
        if !ids.insert(test.id.clone()) {
            out.push(diag(
                format!("{path}.id"),
                format!("identifiant de test duplique: {}", test.id),
            ));
        }
        let kind_prefix = match test.kind {
            TestKind::HappyPath => "HP-",
            TestKind::ErrorPath => "EP-",
            TestKind::Boundaries => "BD-",
            TestKind::Fingerprint => "FP-",
        };
        if !test.id.starts_with(kind_prefix) {
            out.push(diag(
                format!("{path}.id"),
                format!("prefixe de test incoherent avec kind: {}", test.id),
            ));
        }
        if let Some(sha) = &test.fixture_sha256
            && (sha.len() != 64
                || !sha
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        {
            out.push(diag(
                format!("{path}.fixture_sha256"),
                "fixture_sha256 doit etre 64 caracteres hexadecimaux minuscules",
            ));
        }
        match &test.request {
            TestRequest::Structured(request) => {
                if let Err(error) = wt_core::request_from_structured(request) {
                    out.push(diag(format!("{path}.request"), error.to_string()));
                }
            }
            TestRequest::Raw(raw) => {
                if wt_core::base64_standard_decode(&raw.raw_b64).is_err() {
                    out.push(diag(format!("{path}.request.raw_b64"), "base64 invalide"));
                }
            }
        }
        for matcher in &test.covers.matchers {
            covers_matchers.insert(matcher.clone());
            if !package.surface.matchers.contains_key(matcher) {
                out.push(diag(
                    format!("{path}.covers.matchers"),
                    format!("matcher inconnu dans covers: {matcher}"),
                ));
            }
        }
        for transition in &test.covers.transitions {
            if !package
                .behavior
                .transitions
                .iter()
                .any(|t| &t.id == transition)
            {
                out.push(diag(
                    format!("{path}.covers.transitions"),
                    format!("transition inconnue dans covers: {transition}"),
                ));
            }
        }
        for response in &test.covers.responses {
            if !package.behavior.responses.contains_key(response) {
                out.push(diag(
                    format!("{path}.covers.responses"),
                    format!("reponse inconnue dans covers: {response}"),
                ));
            }
        }
        let mut expected_types = BTreeSet::new();
        for event in &test.expect.events {
            if !expected_types.insert(event.event_type.clone()) {
                out.push(diag(
                    format!("{path}.expect.events"),
                    format!("type d'evenement attendu duplique: {}", event.event_type),
                ));
            }
            if !package
                .telemetry
                .events
                .iter()
                .any(|e| e.event_type == event.event_type)
            {
                out.push(diag(
                    format!("{path}.expect.events"),
                    format!(
                        "type attendu hors telemetrie de la regle: {}",
                        event.event_type
                    ),
                ));
            }
        }
    }
}

/// Controles semantiques complets du paquet de regle.
pub fn semantic_checks(package: &RulePackage, repo_root: &Path) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    out.extend(check_rule_id(package));
    let limits = &package.safety.limits;
    out.extend(check_limit_caps(limits));
    let (mut capture_out, captures, _total) = check_capture_selectors(&package.capture, limits);
    out.append(&mut capture_out);
    out.extend(check_ignored_headers(
        &package.safety,
        &package.capture,
        &package.surface.matchers,
    ));
    out.extend(check_matchers(&package.surface.matchers));
    out.extend(check_fingerprint(&package.fingerprint, limits));
    if let Some(engagement) = &package.engagement {
        if engagement.tarpit.per_request_budget_ms > engagement.tarpit.per_session_budget_ms {
            out.push(diag(
                "engagement.tarpit",
                "budget par requete superieur au budget par session",
            ));
        }
        if engagement.tarpit.per_request_budget_ms > 5000
            || engagement.tarpit.per_session_budget_ms > 60_000
        {
            out.push(diag("engagement.tarpit", "budget hors plafond"));
        }
        if let Some(canaries) = &engagement.canaries {
            let mut refs = BTreeSet::new();
            for canary in canaries {
                if !refs.insert(canary.canary_ref.clone()) {
                    out.push(diag(
                        "engagement.canaries",
                        format!("canari duplique: {}", canary.canary_ref),
                    ));
                }
            }
        }
    }
    let registry = load_event_registry(repo_root);
    if let Err(diagnostic) = &registry {
        out.push(diagnostic.clone());
    }
    out.extend(check_telemetry(
        &package.telemetry,
        &captures,
        registry.as_ref().ok(),
    ));
    let response_ctx = ResponseContext {
        fingerprint: &package.fingerprint,
        limits,
        captures,
        has_engagement: package.engagement.is_some(),
        max_response_bytes: limits.max_response_bytes,
    };
    out.extend(check_behavior(
        &package.behavior,
        &package.surface.matchers,
        &package.telemetry,
        &package.fingerprint,
        &response_ctx,
    ));
    check_tests_semantics(package, &mut out);
    out
}

/// Controle de disposition D1/D4 : `rule.json`, `README.md`, `fixtures/` et
/// aucun fichier inattendu.
pub fn check_layout(rule_dir: &Path, package: &RulePackage) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let entries = match fs::read_dir(rule_dir) {
        Ok(entries) => entries,
        Err(error) => {
            out.push(Diagnostic::new(
                "E_LAYOUT",
                ".",
                format!(
                    "repertoire de regle illisible {}: {error}",
                    rule_dir.display()
                ),
            ));
            return out;
        }
    };
    let mut has_rule = false;
    let mut has_readme = false;
    for entry in entries {
        let Ok(entry) = entry else {
            out.push(Diagnostic::new(
                "E_LAYOUT",
                ".",
                "entree de repertoire illisible",
            ));
            continue;
        };
        let name = entry.file_name();
        let name_str = name.to_string_lossy().to_string();
        let file_type = entry.file_type();
        let is_dir = file_type.as_ref().map(|t| t.is_dir()).unwrap_or(false);
        match name_str.as_str() {
            "rule.json" if !is_dir => {
                has_rule = true;
            }
            "README.md" if !is_dir => {
                has_readme = true;
                match fs::metadata(entry.path()) {
                    Ok(meta) if meta.len() > 0 => {}
                    _ => out.push(Diagnostic::new(
                        "E_LAYOUT",
                        "README.md",
                        "README.md vide ou illisible",
                    )),
                }
            }
            "fixtures" if is_dir => match check_fixtures_dir(&entry.path(), package) {
                Ok(mut diagnostics) => out.append(&mut diagnostics),
                Err(diagnostic) => out.push(diagnostic),
            },
            _ => out.push(Diagnostic::new(
                "E_LAYOUT",
                &name_str,
                format!("fichier ou repertoire inattendu dans le paquet de regle: {name_str}"),
            )),
        }
    }
    if !has_rule {
        out.push(Diagnostic::new("E_LAYOUT", "rule.json", "rule.json absent"));
    }
    if !has_readme {
        out.push(Diagnostic::new("E_LAYOUT", "README.md", "README.md absent"));
    }
    out
}

fn check_fixtures_dir(
    fixtures_dir: &Path,
    package: &RulePackage,
) -> Result<Vec<Diagnostic>, Diagnostic> {
    let mut out = Vec::new();
    let declared: BTreeSet<&str> = package
        .tests
        .iter()
        .filter(|test| test.fixture_sha256.is_some())
        .map(|test| test.id.as_str())
        .collect();
    let entries = fs::read_dir(fixtures_dir).map_err(|error| {
        Diagnostic::new(
            "E_LAYOUT",
            "fixtures",
            format!("repertoire fixtures illisible: {error}"),
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            Diagnostic::new(
                "E_LAYOUT",
                "fixtures",
                format!("entree fixtures illisible: {error}"),
            )
        })?;
        let name = entry.file_name().to_string_lossy().to_string();
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if is_dir {
            out.push(Diagnostic::new(
                "E_LAYOUT",
                format!("fixtures/{name}"),
                "sous-repertoire interdit dans fixtures/",
            ));
            continue;
        }
        let Some(stem) = name.strip_suffix(".txt") else {
            out.push(Diagnostic::new(
                "E_LAYOUT",
                format!("fixtures/{name}"),
                "seules les fixtures <ID>.txt sont admises",
            ));
            continue;
        };
        if !declared.contains(stem) {
            out.push(Diagnostic::new(
                "E_LAYOUT",
                format!("fixtures/{name}"),
                "fixture non referencee par fixture_sha256",
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "semantic_tests_basic.rs"]
mod semantic_tests_basic;
#[cfg(test)]
#[path = "semantic_tests_behavior.rs"]
mod semantic_tests_behavior;
#[cfg(test)]
#[path = "semantic_tests_response.rs"]
mod semantic_tests_response;
