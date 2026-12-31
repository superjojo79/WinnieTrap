//! Commande `wt gate mutation-diff` : verdict de mutation d'une PR limitee aux
//! mutants du diff (ADR-0010). Un pourcentage n'a pas de sens sur quelques
//! mutants : la regle est « aucun survivant non justifie », et chaque mutant
//! attendu doit avoir ete evalue. Le seuil de 95 % reste porte par
//! `wt gate mutation` sur le rapport complet.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;
use serde_json::Value;

use crate::error::Diagnostic;
use crate::mutation::{MutantOutcome, parse_baseline, parse_outcomes, read_and_parse};

/// Rapport de `wt gate mutation-diff`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct MutationDiffReport {
    /// Commande.
    pub command: String,
    /// Succes global.
    pub ok: bool,
    /// Nombre de mutants du workspace complet.
    pub all_mutants: usize,
    /// Nombre de mutants du diff, donc a evaluer.
    pub expected_mutants: usize,
    /// Mutants du diff tues.
    pub caught: usize,
    /// Mutants du diff non viables.
    pub unviable: usize,
    /// Mutants du diff couverts par la baseline des equivalents.
    pub equivalents: Vec<String>,
    /// Survivants non justifies (bloquants).
    pub survivors: Vec<String>,
    /// Timeouts : jamais comptes tues, publies ici, decomptes au passage complet.
    pub timeouts: Vec<String>,
    /// Mutants du diff sans resultat (bloquants).
    pub not_evaluated: Vec<String>,
    /// Entrees de baseline absentes du workspace (bloquantes).
    pub unmatched_baseline: Vec<String>,
    /// Diagnostics.
    pub diagnostics: Vec<Diagnostic>,
}

fn read_value(path: &Path, diagnostics: &mut Vec<Diagnostic>) -> Option<Value> {
    let label = path.to_string_lossy().replace('\\', "/");
    read_and_parse(path, &label, diagnostics).map(|(value, _)| value)
}

/// Lit une liste `cargo mutants --list --json` et en extrait les identifiants.
fn read_list(path: &Path, diagnostics: &mut Vec<Diagnostic>) -> BTreeSet<String> {
    let Some(value) = read_value(path, diagnostics) else {
        return BTreeSet::new();
    };
    let names = value.as_array().and_then(|items| {
        items
            .iter()
            .map(|item| item.get("name").and_then(Value::as_str).map(str::to_owned))
            .collect::<Option<BTreeSet<String>>>()
    });
    names.unwrap_or_else(|| {
        diagnostics.push(Diagnostic::new(
            "E_MUTATION_LIST",
            path.to_string_lossy(),
            "liste de mutants invalide (attendu: tableau d'objets avec `name`)",
        ));
        BTreeSet::new()
    })
}

fn read_results(path: &Path, diagnostics: &mut Vec<Diagnostic>) -> BTreeMap<String, MutantOutcome> {
    let mut results = BTreeMap::new();
    let Some(value) = read_value(path, diagnostics) else {
        return results;
    };
    let raw_outcomes = match parse_outcomes(&value) {
        Ok(parsed) => parsed,
        Err(diagnostic) => {
            diagnostics.push(diagnostic);
            return results;
        }
    };
    for raw in raw_outcomes {
        match (raw.mutant_id, MutantOutcome::parse_label(&raw.summary)) {
            (Some(id), Some(outcome)) => {
                results.insert(id, outcome);
            }
            // Seul le scenario Baseline n'a pas d'identifiant.
            (None, Some(MutantOutcome::Success)) => {}
            _ => diagnostics.push(Diagnostic::new(
                "E_MUTATION_OUTCOMES",
                "outcomes",
                format!("{} en echec ou illisible: {}", raw.scenario, raw.summary),
            )),
        }
    }
    results
}

/// Execute la commande `wt gate mutation-diff`.
///
/// `outcomes_path` n'est lu que si le diff contient au moins un mutant :
/// cargo-mutants n'ecrit aucun rapport quand il n'a rien a evaluer.
pub fn run_gate_mutation_diff(
    all_path: &Path,
    expected_path: &Path,
    outcomes_path: &Path,
    baseline_path: &Path,
) -> MutationDiffReport {
    let mut diagnostics = Vec::new();
    let all = read_list(all_path, &mut diagnostics);
    let expected = read_list(expected_path, &mut diagnostics);
    let baseline = read_value(baseline_path, &mut diagnostics)
        .map(|value| parse_baseline(&value, &mut diagnostics).0)
        .unwrap_or_default();
    let results = if expected.is_empty() {
        BTreeMap::new()
    } else {
        read_results(outcomes_path, &mut diagnostics)
    };

    let mut report = MutationDiffReport {
        command: "gate mutation-diff".to_owned(),
        all_mutants: all.len(),
        expected_mutants: expected.len(),
        unmatched_baseline: baseline.difference(&all).cloned().collect(),
        ..MutationDiffReport::default()
    };
    if all.is_empty() {
        diagnostics.push(Diagnostic::new(
            "E_MUTATION_EMPTY",
            "all",
            "la liste complete des mutants est vide",
        ));
    }
    for id in &expected {
        let outcome = results.get(id);
        if outcome.is_some() && baseline.contains(id) {
            report.equivalents.push(id.clone());
            continue;
        }
        match outcome {
            Some(MutantOutcome::Caught) => report.caught = report.caught.saturating_add(1),
            Some(MutantOutcome::Unviable) => report.unviable = report.unviable.saturating_add(1),
            Some(MutantOutcome::Missed) => report.survivors.push(id.clone()),
            Some(MutantOutcome::Timeout) => report.timeouts.push(id.clone()),
            Some(MutantOutcome::Success | MutantOutcome::Failure) | None => {
                report.not_evaluated.push(id.clone());
            }
        }
    }
    for (code, message, ids) in [
        (
            "E_MUTATION_SURVIVOR",
            "survivant non justifie",
            &report.survivors,
        ),
        (
            "E_MUTATION_NOT_EVALUATED",
            "mutant du diff sans resultat",
            &report.not_evaluated,
        ),
        (
            "E_MUTATION_BASELINE_ORPHELIN",
            "entree de baseline sans mutant correspondant",
            &report.unmatched_baseline,
        ),
    ] {
        for id in ids {
            diagnostics.push(Diagnostic::new(code, id, message));
        }
    }
    report.ok = diagnostics.is_empty();
    report.diagnostics = diagnostics;
    report
}
