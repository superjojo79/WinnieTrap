//! Rejeu de corpus d'attaques independants contre l'interpreteur pur.
//!
//! Le corpus est une donnee figee : chaque requete brute est decodee en
//! memoire, verifiee par SHA-256, puis evaluee sans reseau ni execution du
//! corps. Les verdicts attendus viennent du manifeste, jamais de la regle.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use wt_core::{
    EvalContext, EvaluationOutcome, EventCategory, RenderEnv, Request, RequestHeader, RulePackage,
    base64_standard_decode, evaluate_initial, sha256_hex,
};
use wt_fingerprint::default_resource_plan;

use crate::error::Diagnostic;
use crate::execute::FIXED_DELAY_SEED;
use crate::json_strict::parse_strict_file;

/// Format de manifeste accepte par le rejeu.
pub const CORPUS_FORMAT: &str = "winnietrap-corpus/0.1";
/// Nombre maximal d'entrees dans un corpus.
pub const MAX_CORPUS_ENTRIES: usize = 256;
/// Taille maximale des octets HTTP decodes d'une entree (64 Kio).
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Taille maximale d'un fichier base64 (borne avant decodage).
const MAX_BASE64_FILE_BYTES: u64 = 128 * 1024;

#[derive(Debug, Clone, Deserialize)]
struct CorpusManifest {
    format: String,
    cve: String,
    version: String,
    frozen: bool,
    independence: Independence,
    sources: Vec<CorpusSource>,
    entries: Vec<CorpusEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct Independence {
    rule_or_detection_code_read_before_freeze: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct CorpusSource {
    id: String,
    url: String,
    consulted_at: String,
    license: String,
}

#[derive(Debug, Clone, Deserialize)]
struct CorpusEntry {
    id: String,
    verdict: String,
    required_detection: bool,
    request_file: String,
    request_sha256: String,
    request_target: String,
    source_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Verdict {
    Attack,
    Benign,
}

impl Verdict {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "attack" => Some(Self::Attack),
            "benign" => Some(Self::Benign),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CorpusEntryResult {
    /// Identifiant stable de l'entree.
    pub id: String,
    /// Verdict attendu du manifeste.
    pub verdict: String,
    /// Cible HTTP documentee.
    pub target: String,
    /// Detection exigee par le manifeste.
    pub required_detection: bool,
    /// Statut de la reponse emulee.
    pub status: u16,
    /// Issue de l'evaluation (`rule`, `input_error`, `engine_error`).
    pub outcome: String,
    /// Types d'evenements de regle observes, tries et dedupliques.
    pub event_types: Vec<String>,
    /// Types d'evenements dont la categorie est `attack`.
    pub attack_event_types: Vec<String>,
    /// Au moins un evenement d'attaque observe.
    pub detected: bool,
    /// Resultat brut (`detected`, `missed`, `false_positive`, `true_negative`, `input_error`, `engine_error`).
    pub result: String,
    /// Manque explicitement accepte par l'appelant, uniquement apres evaluation par la regle.
    pub waived: bool,
    /// Conforme, ou manque couvert par une derogation.
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MissedVariant {
    /// Identifiant de l'entree.
    pub id: String,
    /// Cible HTTP.
    pub target: String,
    /// Manque couvert par une derogation explicite.
    pub waived: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FalsePositiveEntry {
    /// Identifiant de l'entree.
    pub id: String,
    /// Cible HTTP.
    pub target: String,
    /// Evenements d'attaque observes.
    pub attack_event_types: Vec<String>,
}

/// Rapport JSON de la commande `wt corpus replay`.
#[derive(Debug, Clone, Serialize)]
pub struct CorpusReplayReport {
    /// Commande logique.
    pub command: String,
    /// Rejeu conforme ou couvert par les derogations explicites.
    pub ok: bool,
    /// Chemin du corpus.
    pub corpus_path: String,
    /// Chemin de la regle.
    pub rule_path: String,
    /// CVE du corpus, si le manifeste a pu etre lu.
    pub cve: Option<String>,
    /// Version du corpus.
    pub corpus_version: Option<String>,
    /// Identifiant de la regle.
    pub rule_id: Option<String>,
    /// Version de la regle.
    pub rule_version: Option<String>,
    /// Nombre total d'entrees declarees dans le manifeste.
    pub entries_total: usize,
    /// Nombre d'entrees effectivement rejouees.
    pub entries_replayed: usize,
    /// Nombre d'entrees dont le chargement a echoue.
    pub entries_invalid: usize,
    /// Nombre d'evaluations terminees par une erreur d'entree ou interne.
    pub evaluation_errors: usize,
    /// Nombre d'attaques declarees dans le manifeste.
    pub attacks: usize,
    /// Attaques ayant produit au moins un evenement d'attaque.
    pub attacks_detected: usize,
    /// Attaques sans evenement d'attaque.
    pub attacks_missed: usize,
    /// Taux de detection en points de base (10000 = 100 %).
    pub detection_rate_basis_points: u64,
    /// Taux de detection lisible.
    pub detection_rate: String,
    /// Nombre de temoins non-attaque.
    pub benign: usize,
    /// Temoins ayant produit un evenement d'attaque.
    pub false_positives: usize,
    /// Taux de faux positifs en points de base.
    pub false_positive_rate_basis_points: u64,
    /// Taux de faux positifs lisible.
    pub false_positive_rate: String,
    /// Manques acceptes explicitement.
    pub allowed_misses: Vec<String>,
    /// Manques non couverts par une derogation.
    pub unwaived_missed: usize,
    /// Toutes les variantes manquees, derogations comprises.
    pub missed_variants: Vec<MissedVariant>,
    /// Tous les faux positifs.
    pub false_positive_entries: Vec<FalsePositiveEntry>,
    /// Resultat par entree, dans l'ordre du manifeste.
    pub entries: Vec<CorpusEntryResult>,
    /// Resume lisible en une ligne.
    pub summary: String,
    /// Diagnostics de structure ou de coherence.
    pub diagnostics: Vec<Diagnostic>,
}

fn display_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn percentage(numerator: usize, denominator: usize) -> (u64, String) {
    if denominator == 0 {
        return (0, "0.00%".to_owned());
    }
    let numerator = u64::try_from(numerator).unwrap_or(u64::MAX);
    let denominator = u64::try_from(denominator).unwrap_or(u64::MAX);
    let scaled = numerator.saturating_mul(10_000);
    let rounded = scaled.saturating_add(denominator / 2);
    let basis_points = rounded.checked_div(denominator).unwrap_or(0);
    (
        basis_points,
        format!("{}.{:02}%", basis_points / 100, basis_points % 100),
    )
}

fn failure_report(
    corpus_path: &Path,
    rule_path: &Path,
    allowed_misses: &BTreeSet<String>,
    diagnostic: Diagnostic,
) -> CorpusReplayReport {
    let (detection_rate_basis_points, detection_rate) = percentage(0, 0);
    let (false_positive_rate_basis_points, false_positive_rate) = percentage(0, 0);
    CorpusReplayReport {
        command: "corpus replay".to_owned(),
        ok: false,
        corpus_path: display_path(corpus_path),
        rule_path: display_path(rule_path),
        cve: None,
        corpus_version: None,
        rule_id: None,
        rule_version: None,
        entries_total: 0,
        entries_replayed: 0,
        entries_invalid: 0,
        evaluation_errors: 0,
        attacks: 0,
        attacks_detected: 0,
        attacks_missed: 0,
        detection_rate_basis_points,
        detection_rate,
        benign: 0,
        false_positives: 0,
        false_positive_rate_basis_points,
        false_positive_rate,
        allowed_misses: allowed_misses.iter().cloned().collect(),
        unwaived_missed: 0,
        missed_variants: Vec::new(),
        false_positive_entries: Vec::new(),
        entries: Vec::new(),
        summary: "Rejeu impossible : manifeste ou regle illisible.".to_owned(),
        diagnostics: vec![diagnostic],
    }
}

fn safe_request_path(corpus_dir: &Path, request_file: &str) -> Result<PathBuf, Diagnostic> {
    if request_file.contains('\\')
        || !request_file.starts_with("requests/")
        || !request_file.ends_with(".b64")
        || request_file
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == ".." || !part.is_ascii())
        || Path::new(request_file).is_absolute()
    {
        return Err(Diagnostic::new(
            "E_CORPUS_PATH",
            request_file,
            "request_file doit rester un chemin relatif ASCII sous requests/ avec extension .b64",
        ));
    }
    Ok(corpus_dir.join(request_file))
}

fn resolve_request_path(
    corpus_dir: &Path,
    request_file: &str,
    entry_id: &str,
) -> Result<PathBuf, Diagnostic> {
    let lexical = safe_request_path(corpus_dir, request_file)?;
    let corpus_root = fs::canonicalize(corpus_dir).map_err(|error| {
        Diagnostic::new(
            "E_IO",
            entry_id,
            format!(
                "repertoire de corpus inaccessible {}: {error}",
                corpus_dir.display()
            ),
        )
    })?;
    let requests_root = fs::canonicalize(corpus_root.join("requests")).map_err(|error| {
        Diagnostic::new(
            "E_IO",
            entry_id,
            format!("repertoire requests/ inaccessible: {error}"),
        )
    })?;
    if requests_root == corpus_root || !requests_root.starts_with(&corpus_root) {
        return Err(Diagnostic::new(
            "E_CORPUS_PATH",
            entry_id,
            "le repertoire requests/ resolu sort du corpus",
        ));
    }
    let canonical = fs::canonicalize(&lexical).map_err(|error| {
        Diagnostic::new(
            "E_IO",
            entry_id,
            format!(
                "fichier de requete inaccessible {}: {error}",
                lexical.display()
            ),
        )
    })?;
    if canonical == requests_root || !canonical.starts_with(&requests_root) {
        return Err(Diagnostic::new(
            "E_CORPUS_PATH",
            entry_id,
            format!(
                "chemin de requete resolu hors de requests/: {}",
                canonical.display()
            ),
        ));
    }
    Ok(canonical)
}

fn read_request_bytes(
    corpus_dir: &Path,
    request_file: &str,
    entry_id: &str,
) -> Result<Vec<u8>, Diagnostic> {
    let path = resolve_request_path(corpus_dir, request_file, entry_id)?;
    let metadata = fs::metadata(&path).map_err(|error| {
        Diagnostic::new(
            "E_IO",
            entry_id,
            format!("fichier de requete inaccessible: {error}"),
        )
    })?;
    if !metadata.is_file() {
        return Err(Diagnostic::new(
            "E_IO",
            entry_id,
            format!("chemin de requete non regulier: {}", path.display()),
        ));
    }
    let mut file = File::open(&path).map_err(|error| {
        Diagnostic::new(
            "E_IO",
            entry_id,
            format!("ouverture base64 impossible {}: {error}", path.display()),
        )
    })?;
    let mut raw = Vec::new();
    file.by_ref()
        .take(MAX_BASE64_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|error| {
            Diagnostic::new(
                "E_IO",
                entry_id,
                format!("lecture base64 impossible {}: {error}", path.display()),
            )
        })?;
    if raw.len() as u64 > MAX_BASE64_FILE_BYTES {
        return Err(Diagnostic::new(
            "E_CORPUS_SIZE",
            entry_id,
            format!(
                "fichier base64 de {} octets superieur a la borne {MAX_BASE64_FILE_BYTES}",
                raw.len()
            ),
        ));
    }
    let encoded = String::from_utf8(raw).map_err(|error| {
        Diagnostic::new(
            "E_IO",
            entry_id,
            format!("lecture base64 impossible: {error}"),
        )
    })?;
    let decoded = base64_standard_decode(encoded.trim()).map_err(|error| {
        Diagnostic::new(
            "E_CORPUS_BASE64",
            entry_id,
            format!("base64 invalide: {error}"),
        )
    })?;
    if decoded.len() > MAX_REQUEST_BYTES {
        return Err(Diagnostic::new(
            "E_CORPUS_SIZE",
            entry_id,
            format!(
                "requete decodee de {} octets superieure a la borne {MAX_REQUEST_BYTES}",
                decoded.len()
            ),
        ));
    }
    Ok(decoded)
}

fn request_line_is_complete(method: &[u8], target: &[u8], version: &[u8]) -> bool {
    !method.is_empty() && !target.is_empty() && !version.is_empty()
}

fn parse_wire_request(raw: &[u8], entry_id: &str) -> Result<Request, Diagnostic> {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut parsed = httparse::Request::new(&mut headers);
    let consumed = match parsed.parse(raw) {
        Ok(httparse::Status::Complete(consumed)) => consumed,
        Ok(httparse::Status::Partial) => {
            return Err(Diagnostic::new(
                "E_CORPUS_REQUEST",
                entry_id,
                "requete HTTP incomplete",
            ));
        }
        Err(error) => {
            return Err(Diagnostic::new(
                "E_CORPUS_REQUEST",
                entry_id,
                format!("requete HTTP invalide: {error}"),
            ));
        }
    };
    let method = parsed.method.unwrap_or("").as_bytes().to_vec();
    let target = parsed.path.unwrap_or("").as_bytes().to_vec();
    let version = match parsed.version {
        Some(minor) => format!("HTTP/1.{minor}").into_bytes(),
        None => Vec::new(),
    };
    if !request_line_is_complete(&method, &target, &version) {
        return Err(Diagnostic::new(
            "E_CORPUS_REQUEST",
            entry_id,
            "ligne de requete incomplete",
        ));
    }
    let request_headers: Vec<RequestHeader> = parsed
        .headers
        .iter()
        .map(|header| RequestHeader {
            name: header.name.as_bytes().to_vec(),
            value: header.value.to_vec(),
        })
        .collect();
    let body = raw.get(consumed..).unwrap_or_default().to_vec();

    let mut content_length: Option<usize> = None;
    for header in &request_headers {
        if header.name.eq_ignore_ascii_case(b"content-length") {
            if content_length.is_some() {
                return Err(Diagnostic::new(
                    "E_CORPUS_REQUEST",
                    entry_id,
                    "Content-Length duplique",
                ));
            }
            let text = std::str::from_utf8(&header.value)
                .ok()
                .map(str::trim)
                .unwrap_or("");
            let value = text.parse::<usize>().map_err(|_| {
                Diagnostic::new("E_CORPUS_REQUEST", entry_id, "Content-Length invalide")
            })?;
            content_length = Some(value);
        }
    }
    let transfer_encoding = request_headers
        .iter()
        .any(|header| header.name.eq_ignore_ascii_case(b"transfer-encoding"));
    if !transfer_encoding {
        if let Some(expected) = content_length {
            if body.len() != expected {
                return Err(Diagnostic::new(
                    "E_CORPUS_REQUEST",
                    entry_id,
                    format!(
                        "cadrage incoherent: Content-Length={expected}, corps={}",
                        body.len()
                    ),
                ));
            }
        } else if !body.is_empty() {
            return Err(Diagnostic::new(
                "E_CORPUS_REQUEST",
                entry_id,
                "corps present sans Content-Length ni Transfer-Encoding",
            ));
        }
    }

    Ok(Request {
        method,
        target,
        version,
        headers: request_headers,
        body,
        raw: raw.to_vec(),
    })
}

fn validate_manifest(manifest: &CorpusManifest, corpus_dir: &Path) -> Result<(), Vec<Diagnostic>> {
    let mut diagnostics = Vec::new();
    if manifest.format != CORPUS_FORMAT {
        diagnostics.push(Diagnostic::new(
            "E_CORPUS_FORMAT",
            "format",
            format!("format attendu {CORPUS_FORMAT}, obtenu {}", manifest.format),
        ));
    }
    if manifest.cve.trim().is_empty() || manifest.version.trim().is_empty() {
        diagnostics.push(Diagnostic::new(
            "E_CORPUS_MANIFEST",
            "cve/version",
            "CVE et version du corpus requis",
        ));
    }
    if !manifest.frozen {
        diagnostics.push(Diagnostic::new(
            "E_CORPUS_NOT_FROZEN",
            "frozen",
            "le corpus doit etre fige avant rejeu",
        ));
    }
    if manifest
        .independence
        .rule_or_detection_code_read_before_freeze
    {
        diagnostics.push(Diagnostic::new(
            "E_CORPUS_INDEPENDENCE",
            "independence.rule_or_detection_code_read_before_freeze",
            "le corpus ne doit pas avoir ete constitue apres lecture de la regle",
        ));
    }
    if manifest.entries.is_empty() || manifest.entries.len() > MAX_CORPUS_ENTRIES {
        diagnostics.push(Diagnostic::new(
            "E_CORPUS_SIZE",
            "entries",
            format!(
                "nombre d'entrees {} hors bornes 1..={MAX_CORPUS_ENTRIES}",
                manifest.entries.len()
            ),
        ));
    }

    let mut source_ids = BTreeSet::new();
    for source in &manifest.sources {
        if source.id.trim().is_empty()
            || !source.url.starts_with("https://")
            || source.consulted_at.trim().is_empty()
            || source.license.trim().is_empty()
        {
            diagnostics.push(Diagnostic::new(
                "E_CORPUS_SOURCE",
                &source.id,
                "source incomplete : identifiant, URL HTTPS, date et licence requis",
            ));
        }
        if !source_ids.insert(source.id.clone()) {
            diagnostics.push(Diagnostic::new(
                "E_CORPUS_SOURCE",
                &source.id,
                "identifiant de source duplique",
            ));
        }
    }

    let mut entry_ids = BTreeSet::new();
    let mut request_files = BTreeSet::new();
    let mut attacks = 0usize;
    let mut benign = 0usize;
    for entry in &manifest.entries {
        let path = format!("entries[{}]", entry.id);
        if entry.id.trim().is_empty() {
            diagnostics.push(Diagnostic::new(
                "E_CORPUS_ENTRY",
                &path,
                "identifiant d'entree vide",
            ));
        }
        if !entry_ids.insert(entry.id.clone()) {
            diagnostics.push(Diagnostic::new(
                "E_CORPUS_ENTRY",
                &path,
                "identifiant d'entree duplique",
            ));
        }
        if !source_ids.contains(&entry.source_id) {
            diagnostics.push(Diagnostic::new(
                "E_CORPUS_SOURCE",
                &path,
                format!("source inconnue: {}", entry.source_id),
            ));
        }
        match Verdict::parse(&entry.verdict) {
            Some(Verdict::Attack) => {
                attacks = attacks.saturating_add(1);
                if !entry.required_detection {
                    diagnostics.push(Diagnostic::new(
                        "E_CORPUS_ENTRY",
                        &path,
                        "une entree attack exige required_detection=true",
                    ));
                }
            }
            Some(Verdict::Benign) => {
                benign = benign.saturating_add(1);
                if entry.required_detection {
                    diagnostics.push(Diagnostic::new(
                        "E_CORPUS_ENTRY",
                        &path,
                        "une entree benign exige required_detection=false",
                    ));
                }
            }
            None => diagnostics.push(Diagnostic::new(
                "E_CORPUS_VERDICT",
                &path,
                format!("verdict attendu attack ou benign, obtenu {}", entry.verdict),
            )),
        }
        if entry.request_target.is_empty() || !entry.request_target.starts_with('/') {
            diagnostics.push(Diagnostic::new(
                "E_CORPUS_ENTRY",
                &path,
                "request_target doit etre une cible origin-form absolue",
            ));
        }
        if entry.request_sha256.len() != 64
            || !entry
                .request_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            diagnostics.push(Diagnostic::new(
                "E_CORPUS_HASH",
                &path,
                "request_sha256 doit etre un SHA-256 hexadecimal minuscule",
            ));
        }
        if let Err(diagnostic) = safe_request_path(corpus_dir, &entry.request_file) {
            diagnostics.push(diagnostic);
        } else if !request_files.insert(entry.request_file.clone()) {
            diagnostics.push(Diagnostic::new(
                "E_CORPUS_ENTRY",
                &path,
                "fichier de requete reference plusieurs fois",
            ));
        }
    }
    if attacks == 0 {
        diagnostics.push(Diagnostic::new(
            "E_CORPUS_ENTRY",
            "entries",
            "aucune attaque dans le corpus",
        ));
    }
    if benign == 0 {
        diagnostics.push(Diagnostic::new(
            "E_CORPUS_ENTRY",
            "entries",
            "aucune non-attaque dans le corpus",
        ));
    }
    if diagnostics.is_empty() {
        Ok(())
    } else {
        Err(diagnostics)
    }
}

fn load_rule(rule_path: &Path) -> Result<RulePackage, Diagnostic> {
    let rule_file = if rule_path.is_dir() {
        rule_path.join("rule.json")
    } else {
        rule_path.to_path_buf()
    };
    let label = display_path(&rule_file);
    let value = parse_strict_file(&rule_file, &label)?;
    serde_json::from_value(value).map_err(|error| {
        Diagnostic::new("E_CORPUS_RULE", label, format!("regle illisible: {error}"))
    })
}

fn outcome_name(outcome: &EvaluationOutcome) -> &'static str {
    match outcome {
        EvaluationOutcome::Rule { .. } => "rule",
        EvaluationOutcome::InputError { .. } => "input_error",
        EvaluationOutcome::EngineError { .. } => "engine_error",
    }
}

fn entry_result(
    entry: &CorpusEntry,
    verdict: Verdict,
    request: &Request,
    rule: &RulePackage,
    ctx: &EvalContext<'_>,
    waived: bool,
) -> CorpusEntryResult {
    let evaluation = evaluate_initial(rule, request, ctx);
    let mut event_types: Vec<String> = evaluation
        .rule_events()
        .iter()
        .map(|event| event.event_type.clone())
        .collect();
    event_types.sort();
    event_types.dedup();
    let mut attack_event_types: Vec<String> = evaluation
        .rule_events()
        .iter()
        .filter(|event| event.category == EventCategory::Attack)
        .map(|event| event.event_type.clone())
        .collect();
    attack_event_types.sort();
    attack_event_types.dedup();
    let detected = !attack_event_types.is_empty();
    let outcome = outcome_name(&evaluation.outcome).to_owned();
    let rule_outcome = outcome == "rule";
    let waived = waived && rule_outcome && matches!(verdict, Verdict::Attack) && !detected;
    let (result, ok): (String, bool) = if !rule_outcome {
        (outcome.clone(), false)
    } else {
        let (result, ok) = match (verdict, detected, waived) {
            (Verdict::Attack, true, _) => ("detected", true),
            (Verdict::Attack, false, true) => ("missed", true),
            (Verdict::Attack, false, false) => ("missed", false),
            (Verdict::Benign, true, _) => ("false_positive", false),
            (Verdict::Benign, false, _) => ("true_negative", true),
        };
        (result.to_owned(), ok)
    };
    let mut status = evaluation.response.status;
    if rule_outcome
        && let Ok(Some(plan)) = default_resource_plan(rule, &request.method, &request.target)
    {
        status = plan.status;
    }
    CorpusEntryResult {
        id: entry.id.clone(),
        verdict: entry.verdict.clone(),
        target: entry.request_target.clone(),
        required_detection: entry.required_detection,
        status,
        outcome,
        event_types,
        attack_event_types,
        detected,
        result,
        waived,
        ok,
    }
}

/// Rejoue un corpus fige contre une regle, sans reseau ni execution des corps.
pub fn run_corpus_replay(
    corpus_dir: &Path,
    rule_path: &Path,
    allowed_misses: &BTreeSet<String>,
) -> CorpusReplayReport {
    let manifest_path = corpus_dir.join("manifest.json");
    let manifest_label = display_path(&manifest_path);
    let manifest_value = match parse_strict_file(&manifest_path, &manifest_label) {
        Ok(value) => value,
        Err(diagnostic) => {
            return failure_report(corpus_dir, rule_path, allowed_misses, diagnostic);
        }
    };
    let manifest: CorpusManifest = match serde_json::from_value(manifest_value) {
        Ok(manifest) => manifest,
        Err(error) => {
            return failure_report(
                corpus_dir,
                rule_path,
                allowed_misses,
                Diagnostic::new(
                    "E_CORPUS_MANIFEST",
                    manifest_label,
                    format!("manifeste illisible: {error}"),
                ),
            );
        }
    };
    if let Err(diagnostics) = validate_manifest(&manifest, corpus_dir) {
        let mut report = failure_report(
            corpus_dir,
            rule_path,
            allowed_misses,
            diagnostics.first().cloned().unwrap_or_else(|| {
                Diagnostic::new("E_CORPUS_MANIFEST", manifest_label, "manifeste invalide")
            }),
        );
        report.cve = Some(manifest.cve);
        report.corpus_version = Some(manifest.version);
        report.diagnostics = diagnostics;
        report.summary = "Rejeu impossible : manifeste de corpus invalide.".to_owned();
        return report;
    }
    let rule = match load_rule(rule_path) {
        Ok(rule) => rule,
        Err(diagnostic) => {
            let mut report = failure_report(corpus_dir, rule_path, allowed_misses, diagnostic);
            report.cve = Some(manifest.cve);
            report.corpus_version = Some(manifest.version);
            return report;
        }
    };

    let mut diagnostics = Vec::new();
    let entry_by_id: BTreeMap<&str, &CorpusEntry> = manifest
        .entries
        .iter()
        .map(|entry| (entry.id.as_str(), entry))
        .collect();
    for id in allowed_misses {
        match entry_by_id.get(id.as_str()) {
            None => diagnostics.push(Diagnostic::new(
                "E_CORPUS_ALLOW_UNKNOWN",
                id,
                "derogation pour une entree absente du corpus",
            )),
            Some(entry) if entry.verdict != "attack" => {
                diagnostics.push(Diagnostic::new(
                    "E_CORPUS_ALLOW_NOT_ATTACK",
                    id,
                    "une derogation de manque ne vise qu'une attaque",
                ));
            }
            Some(_) => {}
        }
    }
    let declares_cve = rule
        .manifest
        .cves
        .as_ref()
        .is_some_and(|cves| cves.iter().any(|cve| cve == &manifest.cve));
    if !declares_cve {
        diagnostics.push(Diagnostic::new(
            "E_CORPUS_RULE_CVE",
            &manifest.cve,
            format!("la regle {} ne declare pas cette CVE", rule.manifest.id),
        ));
    }

    let env = RenderEnv::new("corpus.invalid", 80);
    let ctx = EvalContext {
        env: &env,
        delay_seed: FIXED_DELAY_SEED,
    };
    let mut results = Vec::new();
    let mut load_errors = 0usize;
    for entry in &manifest.entries {
        let Some(verdict) = Verdict::parse(&entry.verdict) else {
            continue;
        };
        let request = read_request_bytes(corpus_dir, &entry.request_file, &entry.id)
            .and_then(|raw| {
                let actual = sha256_hex(&raw);
                if actual != entry.request_sha256 {
                    return Err(Diagnostic::new(
                        "E_CORPUS_HASH",
                        &entry.id,
                        format!(
                            "SHA-256 different: attendu {}, obtenu {actual}",
                            entry.request_sha256
                        ),
                    ));
                }
                parse_wire_request(&raw, &entry.id)
            })
            .and_then(|request| {
                if request.target != entry.request_target.as_bytes() {
                    return Err(Diagnostic::new(
                        "E_CORPUS_TARGET",
                        &entry.id,
                        format!(
                            "cible differente: manifeste {}, requete {}",
                            entry.request_target,
                            String::from_utf8_lossy(&request.target)
                        ),
                    ));
                }
                Ok(request)
            });
        match request {
            Ok(request) => {
                let result = entry_result(
                    entry,
                    verdict,
                    &request,
                    &rule,
                    &ctx,
                    allowed_misses.contains(&entry.id),
                );
                match result.outcome.as_str() {
                    "engine_error" => diagnostics.push(Diagnostic::new(
                        "E_CORPUS_ENGINE_ERROR",
                        &entry.id,
                        "erreur interne du moteur pendant l'evaluation",
                    )),
                    "input_error" => diagnostics.push(Diagnostic::new(
                        "E_CORPUS_INPUT_ERROR",
                        &entry.id,
                        "requete refusee en input_error par l'interpreteur",
                    )),
                    _ => {}
                }
                results.push(result);
            }
            Err(diagnostic) => {
                load_errors = load_errors.saturating_add(1);
                diagnostics.push(diagnostic);
            }
        }
    }

    let entries_total = manifest.entries.len();
    let entries_replayed = results.len();
    let entries_invalid = load_errors;
    let attacks = manifest
        .entries
        .iter()
        .filter(|entry| entry.verdict == "attack")
        .count();
    let benign = manifest
        .entries
        .iter()
        .filter(|entry| entry.verdict == "benign")
        .count();
    let attacks_detected = results
        .iter()
        .filter(|entry| entry.verdict == "attack" && entry.detected)
        .count();
    let attacks_missed = attacks.saturating_sub(attacks_detected);
    let result_by_id: BTreeMap<&str, &CorpusEntryResult> = results
        .iter()
        .map(|result| (result.id.as_str(), result))
        .collect();
    let missed_variants: Vec<MissedVariant> = manifest
        .entries
        .iter()
        .filter(|entry| entry.verdict == "attack")
        .filter_map(|entry| {
            let result = result_by_id.get(entry.id.as_str()).copied();
            if result.is_some_and(|result| result.detected) {
                None
            } else {
                Some(MissedVariant {
                    id: entry.id.clone(),
                    target: entry.request_target.clone(),
                    waived: result.is_some_and(|result| result.waived),
                })
            }
        })
        .collect();
    let waived_misses = missed_variants.iter().filter(|entry| entry.waived).count();
    let unwaived_missed = missed_variants.iter().filter(|entry| !entry.waived).count();
    let evaluation_errors = results
        .iter()
        .filter(|entry| entry.outcome != "rule")
        .count();
    let false_positive_entries: Vec<FalsePositiveEntry> = results
        .iter()
        .filter(|entry| entry.verdict == "benign" && entry.detected)
        .map(|entry| FalsePositiveEntry {
            id: entry.id.clone(),
            target: entry.target.clone(),
            attack_event_types: entry.attack_event_types.clone(),
        })
        .collect();
    let false_positives = false_positive_entries.len();
    let (detection_rate_basis_points, detection_rate) = percentage(attacks_detected, attacks);
    let (false_positive_rate_basis_points, false_positive_rate) =
        percentage(false_positives, benign);
    let ok = diagnostics.is_empty() && unwaived_missed == 0 && false_positives == 0;
    let summary = format!(
        "{attacks} attaques : {attacks_detected} detectees, {attacks_missed} manquees ({detection_rate}) ; {benign} non-attaques : {false_positives} faux positifs ({false_positive_rate}) ; {unwaived_missed} manque(s) non couvert(s), {waived_misses} derogation(s) ; {entries_replayed}/{entries_total} entrees rejouees, {entries_invalid} invalide(s), {evaluation_errors} erreur(s) d'evaluation"
    );
    CorpusReplayReport {
        command: "corpus replay".to_owned(),
        ok,
        corpus_path: display_path(corpus_dir),
        rule_path: display_path(rule_path),
        cve: Some(manifest.cve),
        corpus_version: Some(manifest.version),
        rule_id: Some(rule.manifest.id),
        rule_version: Some(rule.manifest.version),
        entries_total,
        entries_replayed,
        entries_invalid,
        evaluation_errors,
        attacks,
        attacks_detected,
        attacks_missed,
        detection_rate_basis_points,
        detection_rate,
        benign,
        false_positives,
        false_positive_rate_basis_points,
        false_positive_rate,
        allowed_misses: allowed_misses.iter().cloned().collect(),
        unwaived_missed,
        missed_variants,
        false_positive_entries,
        entries: results,
        summary,
        diagnostics,
    }
}

#[cfg(test)]
mod tests;
