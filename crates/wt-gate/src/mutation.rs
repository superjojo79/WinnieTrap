//! Commande `wt gate mutation` : lecture du rapport cargo-mutants, exclusion
//! des equivalents documentes et application du seuil de 95 % par paquet et
//! globalement (ADR-0002 A-27).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use wt_core::sha256_hex;

use crate::error::Diagnostic;
use crate::json_strict::parse_strict_bytes;

/// Seuil de mutation exprime en pourcentage entier.
pub const MUTATION_THRESHOLD_PERCENT: u64 = 95;

/// Entree de baseline des mutants equivalents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineEntry {
    /// Identifiant complet du mutant cargo-mutants.
    pub id: String,
    /// Justification documentee.
    pub justification: String,
    /// Relecteur ayant valide l'equivalence.
    pub reviewer: String,
}

/// Compteurs bruts par paquet ou globaux.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct MutationCounts {
    /// Mutants totaux observes.
    pub total_mutants: u64,
    /// Mutants tues.
    pub caught: u64,
    /// Mutants survivants.
    pub missed: u64,
    /// Timeouts (comptes non tues, donc dans le denominateur).
    pub timeout: u64,
    /// Mutants non viables (comptes a part).
    pub unviable: u64,
    /// Equivalents documentes exclus.
    pub equivalents: u64,
    /// Denominateur viable non equivalent.
    pub viable_non_equivalent: u64,
    /// Score en points de base (10000 = 100,00 %).
    pub score_basis_points: u64,
    /// Score formate.
    pub score: String,
    /// Seuil atteint.
    pub threshold_met: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MutantOutcome {
    Caught,
    Missed,
    Timeout,
    Unviable,
    Success,
    Failure,
}

impl MutantOutcome {
    pub(crate) fn parse_label(label: &str) -> Option<Self> {
        match label {
            "CaughtMutant" | "Caught" | "caught" => Some(Self::Caught),
            "MissedMutant" | "Missed" | "missed" => Some(Self::Missed),
            "Timeout" | "timeout" => Some(Self::Timeout),
            "Unviable" | "unviable" => Some(Self::Unviable),
            "Success" | "success" => Some(Self::Success),
            "Failure" | "failure" => Some(Self::Failure),
            _ => None,
        }
    }
}

pub(crate) struct RawOutcome {
    pub(crate) scenario: String,
    pub(crate) package: String,
    pub(crate) mutant_id: Option<String>,
    pub(crate) summary: String,
}

/// Rapport de `wt gate mutation`.
#[derive(Debug, Clone, Serialize)]
pub struct MutationReport {
    /// Commande.
    pub command: String,
    /// Succes global.
    pub ok: bool,
    /// Chemin du rapport d'outcomes.
    pub outcomes: String,
    /// Chemin de la baseline.
    pub baseline: String,
    /// SHA-256 du fichier d'outcomes.
    pub outcomes_sha256: Option<String>,
    /// SHA-256 de la baseline.
    pub baseline_sha256: Option<String>,
    /// Seuil applique.
    pub threshold_percent: u64,
    /// Compteurs globaux.
    pub global: MutationCounts,
    /// Compteurs par paquet.
    pub per_crate: BTreeMap<String, MutationCounts>,
    /// Identifiants des mutants survivants.
    pub survivors: Vec<String>,
    /// Identifiants des mutants en timeout.
    pub timeouts: Vec<String>,
    /// Equivalents documentes effectivement observes.
    pub matched_baseline: Vec<String>,
    /// Entrees de baseline sans mutant correspondant.
    pub unmatched_baseline: Vec<String>,
    /// Diagnostics.
    pub diagnostics: Vec<Diagnostic>,
}

fn empty_report(outcomes: &str, baseline: &str, diagnostics: Vec<Diagnostic>) -> MutationReport {
    MutationReport {
        command: "gate mutation".to_owned(),
        ok: false,
        outcomes: outcomes.to_owned(),
        baseline: baseline.to_owned(),
        outcomes_sha256: None,
        baseline_sha256: None,
        threshold_percent: MUTATION_THRESHOLD_PERCENT,
        global: finalize_counts(&MutationCounts::default()),
        per_crate: BTreeMap::new(),
        survivors: Vec::new(),
        timeouts: Vec::new(),
        matched_baseline: Vec::new(),
        unmatched_baseline: Vec::new(),
        diagnostics,
    }
}

fn finalize_counts(counts: &MutationCounts) -> MutationCounts {
    let viable = counts
        .caught
        .saturating_add(counts.missed)
        .saturating_add(counts.timeout);
    let score_basis_points = if viable == 0 {
        0
    } else {
        counts
            .caught
            .saturating_mul(10_000)
            .checked_div(viable)
            .unwrap_or(0)
    };
    let integer_part = score_basis_points.checked_div(100).unwrap_or(0);
    let fractional_part = score_basis_points.checked_rem(100).unwrap_or(0);
    let score = format!("{integer_part}.{fractional_part:02}%");
    let left = counts.caught.saturating_mul(100);
    let right = MUTATION_THRESHOLD_PERCENT.saturating_mul(viable);
    let threshold_met = viable > 0 && left >= right;
    let mut updated = counts.clone();
    updated.viable_non_equivalent = viable;
    updated.score_basis_points = score_basis_points;
    updated.score = score;
    updated.threshold_met = threshold_met;
    updated
}

fn parse_summary(value: &Value) -> Result<String, Diagnostic> {
    match value {
        Value::String(label) => Ok(label.clone()),
        Value::Object(map) if map.len() == 1 => map
            .keys()
            .next()
            .cloned()
            .ok_or_else(|| Diagnostic::new("E_MUTATION_OUTCOMES", "outcomes", "resume vide")),
        _ => Err(Diagnostic::new(
            "E_MUTATION_OUTCOMES",
            "outcomes",
            "format de resume d'outcome non reconnu",
        )),
    }
}

fn infer_package_from_path(path: &str) -> Option<String> {
    let mut parts = path.split('/');
    let first = parts.next().unwrap_or("");
    if first == "crates" {
        return parts
            .next()
            .filter(|name| !name.is_empty())
            .map(str::to_owned);
    }
    None
}

fn infer_package_from_id(id: &str) -> String {
    let path = id.split(':').next().unwrap_or("");
    infer_package_from_path(path).unwrap_or_else(|| "inconnu".to_owned())
}

pub(crate) fn parse_outcomes(value: &Value) -> Result<Vec<RawOutcome>, Diagnostic> {
    let items = value
        .get("outcomes")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            Diagnostic::new(
                "E_MUTATION_OUTCOMES",
                "outcomes",
                "tableau `outcomes` absent du rapport cargo-mutants",
            )
        })?;
    let mut parsed = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let path = format!("outcomes[{index}]");
        let scenario_value = item.get("scenario").ok_or_else(|| {
            Diagnostic::new("E_MUTATION_OUTCOMES", &path, "champ scenario absent")
        })?;
        let summary_value = item
            .get("summary")
            .or_else(|| item.get("outcome"))
            .ok_or_else(|| Diagnostic::new("E_MUTATION_OUTCOMES", &path, "champ summary absent"))?;
        let summary = parse_summary(summary_value).map_err(|mut diagnostic| {
            diagnostic.path = path.clone();
            diagnostic
        })?;
        match scenario_value {
            Value::String(label) if label == "Baseline" => {
                parsed.push(RawOutcome {
                    scenario: "Baseline".to_owned(),
                    package: "baseline".to_owned(),
                    mutant_id: None,
                    summary,
                });
            }
            Value::Object(map) => {
                if map.contains_key("Baseline") {
                    parsed.push(RawOutcome {
                        scenario: "Baseline".to_owned(),
                        package: "baseline".to_owned(),
                        mutant_id: None,
                        summary,
                    });
                } else if let Some(mutant) = map.get("Mutant") {
                    let name = mutant
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let package = mutant
                        .get("package")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .or_else(|| {
                            mutant
                                .get("file")
                                .or_else(|| mutant.get("source_file"))
                                .and_then(Value::as_str)
                                .and_then(infer_package_from_path)
                        });
                    let mut fallback_id = None;
                    if name.is_none() {
                        let file = mutant
                            .get("file")
                            .or_else(|| mutant.get("source_file"))
                            .and_then(Value::as_str)
                            .unwrap_or("inconnu");
                        let line = mutant.get("line").and_then(Value::as_u64).unwrap_or(0);
                        let column = mutant.get("column").and_then(Value::as_u64).unwrap_or(0);
                        let replacement = mutant
                            .get("replacement")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        fallback_id = Some(format!(
                            "{file}:{line}:{column}: replace with {replacement}"
                        ));
                    }
                    let mutant_id = name.or(fallback_id);
                    let package = package
                        .filter(|value| !value.is_empty())
                        .unwrap_or_else(|| {
                            mutant_id
                                .as_deref()
                                .map(infer_package_from_id)
                                .unwrap_or_else(|| "inconnu".to_owned())
                        });
                    parsed.push(RawOutcome {
                        scenario: "Mutant".to_owned(),
                        package,
                        mutant_id,
                        summary,
                    });
                } else {
                    return Err(Diagnostic::new(
                        "E_MUTATION_OUTCOMES",
                        &path,
                        "scenario inconnu (attendu Baseline ou Mutant)",
                    ));
                }
            }
            _ => {
                return Err(Diagnostic::new(
                    "E_MUTATION_OUTCOMES",
                    &path,
                    "scenario de type inattendu",
                ));
            }
        }
    }
    Ok(parsed)
}

pub(crate) fn parse_baseline(
    value: &Value,
    diagnostics: &mut Vec<Diagnostic>,
) -> (BTreeSet<String>, bool) {
    let Some(items) = value.as_array() else {
        diagnostics.push(Diagnostic::new(
            "E_MUTATION_BASELINE",
            "baseline",
            "la baseline doit etre un tableau JSON",
        ));
        return (BTreeSet::new(), false);
    };
    let mut ids = BTreeSet::new();
    let mut valid = true;
    for (index, item) in items.iter().enumerate() {
        let path = format!("baseline[{index}]");
        match serde_json::from_value::<BaselineEntry>(item.clone()) {
            Ok(entry) => {
                if entry.id.trim().is_empty()
                    || entry.justification.trim().is_empty()
                    || entry.reviewer.trim().is_empty()
                {
                    diagnostics.push(Diagnostic::new(
                        "E_MUTATION_BASELINE",
                        &path,
                        "identifiant, justification et relecteur doivent etre non vides",
                    ));
                    valid = false;
                } else if !ids.insert(entry.id.clone()) {
                    diagnostics.push(Diagnostic::new(
                        "E_MUTATION_BASELINE",
                        &path,
                        format!("entree de baseline dupliquee: {}", entry.id),
                    ));
                    valid = false;
                }
            }
            Err(error) => {
                diagnostics.push(Diagnostic::new(
                    "E_MUTATION_BASELINE",
                    &path,
                    format!("entree de baseline invalide: {error}"),
                ));
                valid = false;
            }
        }
    }
    (ids, valid)
}

pub(crate) fn read_and_parse(
    path: &Path,
    label: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<(Value, String)> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            diagnostics.push(Diagnostic::new(
                "E_IO",
                label,
                format!("lecture impossible {}: {error}", path.display()),
            ));
            return None;
        }
    };
    let digest = sha256_hex(&bytes);
    match parse_strict_bytes(&bytes, label) {
        Ok(value) => Some((value, digest)),
        Err(diagnostic) => {
            diagnostics.push(diagnostic);
            None
        }
    }
}

fn bump_total(counts: &mut MutationCounts) {
    counts.total_mutants = counts.total_mutants.saturating_add(1);
}

/// Execute la commande `wt gate mutation`.
pub fn run_gate_mutation(outcomes_path: &Path, baseline_path: &Path) -> MutationReport {
    let outcomes_label = outcomes_path.to_string_lossy().replace('\\', "/");
    let baseline_label = baseline_path.to_string_lossy().replace('\\', "/");
    let mut diagnostics = Vec::new();
    let outcomes_parsed = read_and_parse(outcomes_path, &outcomes_label, &mut diagnostics);
    let baseline_parsed = read_and_parse(baseline_path, &baseline_label, &mut diagnostics);
    let mut report = empty_report(&outcomes_label, &baseline_label, Vec::new());
    if let Some((_, digest)) = &outcomes_parsed {
        report.outcomes_sha256 = Some(digest.clone());
    }
    if let Some((_, digest)) = &baseline_parsed {
        report.baseline_sha256 = Some(digest.clone());
    }
    let (baseline_ids, baseline_valid) = match &baseline_parsed {
        Some((value, _)) => parse_baseline(value, &mut diagnostics),
        None => (BTreeSet::new(), false),
    };
    let raw_outcomes = match &outcomes_parsed {
        Some((value, _)) => match parse_outcomes(value) {
            Ok(parsed) => parsed,
            Err(diagnostic) => {
                diagnostics.push(diagnostic);
                report.diagnostics = diagnostics;
                return report;
            }
        },
        None => Vec::new(),
    };

    let mut global_counts = MutationCounts::default();
    let mut per_crate: BTreeMap<String, MutationCounts> = BTreeMap::new();
    let mut survivors = Vec::new();
    let mut timeouts = Vec::new();
    let mut matched_baseline = BTreeSet::new();
    let mut outcomes_valid = true;

    for raw in &raw_outcomes {
        let Some(outcome) = MutantOutcome::parse_label(&raw.summary) else {
            diagnostics.push(Diagnostic::new(
                "E_MUTATION_OUTCOMES",
                "outcomes",
                format!("outcome inconnu: {}", raw.summary),
            ));
            outcomes_valid = false;
            continue;
        };
        if raw.scenario == "Baseline" {
            if outcome != MutantOutcome::Success {
                diagnostics.push(Diagnostic::new(
                    "E_MUTATION_BASELINE",
                    "baseline",
                    format!("le baseline cargo-mutants a echoue: {}", raw.summary),
                ));
                outcomes_valid = false;
            }
            continue;
        }
        let Some(mutant_id) = &raw.mutant_id else {
            diagnostics.push(Diagnostic::new(
                "E_MUTATION_OUTCOMES",
                "outcomes",
                "mutant sans identifiant exploitable",
            ));
            outcomes_valid = false;
            continue;
        };
        bump_total(&mut global_counts);
        let crate_counts = per_crate.entry(raw.package.clone()).or_default();
        bump_total(crate_counts);
        if baseline_ids.contains(mutant_id) {
            matched_baseline.insert(mutant_id.clone());
            global_counts.equivalents = global_counts.equivalents.saturating_add(1);
            crate_counts.equivalents = crate_counts.equivalents.saturating_add(1);
            continue;
        }
        match outcome {
            MutantOutcome::Caught => {
                global_counts.caught = global_counts.caught.saturating_add(1);
                crate_counts.caught = crate_counts.caught.saturating_add(1);
            }
            MutantOutcome::Missed => {
                global_counts.missed = global_counts.missed.saturating_add(1);
                crate_counts.missed = crate_counts.missed.saturating_add(1);
                survivors.push(mutant_id.clone());
            }
            MutantOutcome::Timeout => {
                global_counts.timeout = global_counts.timeout.saturating_add(1);
                crate_counts.timeout = crate_counts.timeout.saturating_add(1);
                timeouts.push(mutant_id.clone());
            }
            MutantOutcome::Unviable => {
                global_counts.unviable = global_counts.unviable.saturating_add(1);
                crate_counts.unviable = crate_counts.unviable.saturating_add(1);
            }
            MutantOutcome::Success | MutantOutcome::Failure => {
                diagnostics.push(Diagnostic::new(
                    "E_MUTATION_OUTCOMES",
                    "outcomes",
                    format!(
                        "outcome non exploitable pour un mutant ({}) : {mutant_id}",
                        raw.summary
                    ),
                ));
                outcomes_valid = false;
            }
        }
    }

    let unmatched_baseline: Vec<String> = baseline_ids
        .iter()
        .filter(|id| !matched_baseline.contains(*id))
        .cloned()
        .collect();
    for orphan in &unmatched_baseline {
        diagnostics.push(Diagnostic::new(
            "E_MUTATION_BASELINE_ORPHELIN",
            "baseline",
            format!("entree de baseline sans mutant correspondant: {orphan}"),
        ));
    }

    report.matched_baseline = matched_baseline.into_iter().collect();
    report.unmatched_baseline = unmatched_baseline;
    report.survivors = survivors;
    report.timeouts = timeouts;
    report.global = finalize_counts(&global_counts);
    report.per_crate = per_crate
        .iter()
        .map(|(name, counts)| (name.clone(), finalize_counts(counts)))
        .collect();
    if report.global.viable_non_equivalent == 0 {
        diagnostics.push(Diagnostic::new(
            "E_MUTATION_EMPTY",
            "outcomes",
            "aucun mutant viable non equivalent a evaluer",
        ));
    }
    if !report.global.threshold_met {
        diagnostics.push(Diagnostic::new(
            "E_MUTATION_THRESHOLD",
            "global",
            format!(
                "seuil de mutation non atteint: {} (seuil {} %)",
                report.global.score, MUTATION_THRESHOLD_PERCENT
            ),
        ));
    }
    for (name, counts) in &report.per_crate {
        if !counts.threshold_met {
            diagnostics.push(Diagnostic::new(
                "E_MUTATION_THRESHOLD",
                name,
                format!(
                    "seuil de mutation non atteint pour {name}: {} (seuil {} %)",
                    counts.score, MUTATION_THRESHOLD_PERCENT
                ),
            ));
        }
    }
    report.ok = outcomes_valid
        && baseline_valid
        && diagnostics.is_empty()
        && report.global.threshold_met
        && report.per_crate.values().all(|counts| counts.threshold_met);
    report.diagnostics = diagnostics;
    report
}
