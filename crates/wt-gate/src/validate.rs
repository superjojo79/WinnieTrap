//! Commande `wt validate` : schema, semantique, disposition, fixtures,
//! profils de leurre, descripteur de backend optionnel et execution des tests.

use std::fs;
use std::path::{Path, PathBuf};

use jsonschema::Validator;
use serde::Serialize;
use wt_core::{RenderEnv, RulePackage};

use crate::error::Diagnostic;
use crate::execute::{ExecutionReport, execute_tests};
use crate::fixtures::{FixtureCheck, verify_fixture};
use crate::json_strict::parse_strict_file;
use crate::profile::{
    DescriptorCheck, ProfileCheck, check_profile, discover_profiles, environment_from_profiles,
    load_descriptor,
};
use crate::schema::{build_validator, load_validator, validate_value};
use crate::semantic::{check_layout, semantic_checks};

/// Resultat de `wt validate`.
#[derive(Debug, Clone, Serialize)]
pub struct ValidateReport {
    /// Nom de la commande.
    pub command: String,
    /// Succes global.
    pub ok: bool,
    /// Chemin analyse.
    pub input: String,
    /// Schema utilise.
    pub schema: String,
    /// Analyse complete d'un paquet de regle.
    pub full_package: bool,
    /// Identifiant de regle.
    pub rule_id: Option<String>,
    /// Version de regle.
    pub rule_version: Option<String>,
    /// Validation de schema.
    pub schema_valid: bool,
    /// Validation semantique.
    pub semantic_valid: bool,
    /// Validation de disposition.
    pub layout_valid: bool,
    /// Fixtures declarees.
    pub fixtures_declared: usize,
    /// Fixtures verifiees.
    pub fixtures_verified: usize,
    /// Details de verification des fixtures.
    pub fixtures: Vec<FixtureCheck>,
    /// Profils de leurre verifies.
    pub profiles: Vec<ProfileCheck>,
    /// Descripteur de backend optionnel.
    pub descriptor: Option<DescriptorCheck>,
    /// Execution des tests embarques.
    pub execution: Option<ExecutionReport>,
    /// Diagnostics agreges.
    pub diagnostics: Vec<Diagnostic>,
}

/// Decouvre la racine du depot depuis un chemin de depart.
pub fn find_repo_root(start: &Path) -> PathBuf {
    let canonical_start = fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    let mut current = canonical_start;
    loop {
        if current
            .join("schema")
            .join("rule")
            .join("0.1")
            .join("rule.schema.json")
            .is_file()
            && current.join("decoys").is_dir()
        {
            return current;
        }
        let Some(parent) = current.parent() else {
            break;
        };
        current = parent.to_path_buf();
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn display_relative(repo_root: &Path, path: &Path) -> String {
    match path.strip_prefix(repo_root) {
        Ok(relative) => relative.to_string_lossy().replace('\\', "/"),
        Err(_) => path.to_string_lossy().replace('\\', "/"),
    }
}

fn empty_report(input: &str, schema_label: String, full_package: bool) -> ValidateReport {
    ValidateReport {
        command: "validate".to_owned(),
        ok: false,
        input: input.to_owned(),
        schema: schema_label,
        full_package,
        rule_id: None,
        rule_version: None,
        schema_valid: false,
        semantic_valid: false,
        layout_valid: false,
        fixtures_declared: 0,
        fixtures_verified: 0,
        fixtures: Vec::new(),
        profiles: Vec::new(),
        descriptor: None,
        execution: None,
        diagnostics: Vec::new(),
    }
}

fn build_profile_validator(
    repo_root: &Path,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Validator> {
    let path = repo_root
        .join("schema")
        .join("decoy")
        .join("0.1")
        .join("profile.schema.json");
    match load_validator(&path, "schema/decoy/0.1/profile.schema.json") {
        Ok(validator) => Some(validator),
        Err(diagnostic) => {
            diagnostics.push(diagnostic);
            None
        }
    }
}

fn build_backend_validator(
    repo_root: &Path,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Validator> {
    let path = repo_root
        .join("schema")
        .join("backend")
        .join("0.1")
        .join("descriptor.schema.json");
    match load_validator(&path, "schema/backend/0.1/descriptor.schema.json") {
        Ok(validator) => Some(validator),
        Err(diagnostic) => {
            diagnostics.push(diagnostic);
            None
        }
    }
}

/// Execute la commande `wt validate`.
pub fn run_validate(
    input: &Path,
    schema_override: Option<&Path>,
    descriptor_path: Option<&Path>,
    cwd: &Path,
) -> ValidateReport {
    let repo_root = find_repo_root(cwd);
    let schema_dir = fs::canonicalize(repo_root.join("schema")).ok();
    let canonical_input = fs::canonicalize(input).ok();
    let under_schema = match (&canonical_input, &schema_dir) {
        (Some(canonical), Some(dir)) => canonical.starts_with(dir),
        _ => false,
    };
    let is_directory = input.is_dir();
    let is_rule_json = input
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == "rule.json");
    let full_package = (is_directory || is_rule_json) && !under_schema;
    let schema_label = match schema_override {
        Some(path) => path.to_string_lossy().replace('\\', "/"),
        None => "schema/rule/0.1/rule.schema.json".to_owned(),
    };
    let mut report = empty_report(
        &input.to_string_lossy().replace('\\', "/"),
        schema_label.clone(),
        full_package,
    );

    let schema_path = match schema_override {
        Some(path) => path.to_path_buf(),
        None => repo_root
            .join("schema")
            .join("rule")
            .join("0.1")
            .join("rule.schema.json"),
    };
    let schema_value = match parse_strict_file(&schema_path, &schema_label) {
        Ok(value) => value,
        Err(diagnostic) => {
            report.diagnostics.push(diagnostic);
            return report;
        }
    };
    let validator = match build_validator(&schema_value, &schema_label) {
        Ok(validator) => validator,
        Err(diagnostic) => {
            report.diagnostics.push(diagnostic);
            return report;
        }
    };

    let rule_file = if is_directory {
        input.join("rule.json")
    } else {
        input.to_path_buf()
    };
    let rule_label = display_relative(&repo_root, &rule_file);
    let rule_dir = rule_file
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let rule_value = match parse_strict_file(&rule_file, &rule_label) {
        Ok(value) => value,
        Err(diagnostic) => {
            report.diagnostics.push(diagnostic);
            return report;
        }
    };
    let schema_errors = validate_value(&validator, &rule_value);
    report.schema_valid = schema_errors.is_empty();
    report.diagnostics.extend(schema_errors);
    if !report.schema_valid {
        return report;
    }
    let package = match serde_json::from_value::<RulePackage>(rule_value) {
        Ok(package) => package,
        Err(error) => {
            report.diagnostics.push(Diagnostic::new(
                "E_DESERIALIZE",
                &rule_label,
                format!("modele de regle illisible apres schema valide: {error}"),
            ));
            return report;
        }
    };
    report.rule_id = Some(package.manifest.id.clone());
    report.rule_version = Some(package.manifest.version.clone());
    if !full_package {
        report.ok = true;
        return report;
    }

    let semantic_diags = semantic_checks(&package, &repo_root);
    report.semantic_valid = semantic_diags.is_empty();
    report.diagnostics.extend(semantic_diags);

    let layout_diags = check_layout(&rule_dir, &package);
    report.layout_valid = layout_diags.is_empty();
    report.diagnostics.extend(layout_diags);

    for test in &package.tests {
        if let Some(declared) = &test.fixture_sha256 {
            report.fixtures_declared = report.fixtures_declared.saturating_add(1);
            let check = verify_fixture(&rule_dir, test, declared);
            if check.ok && check.bytes_verified {
                report.fixtures_verified = report.fixtures_verified.saturating_add(1);
            } else {
                report.diagnostics.extend(check.diagnostics.clone());
            }
            report.fixtures.push(check);
        }
    }

    let descriptor_check = descriptor_path.map(|path| {
        let label = display_relative(&repo_root, path);
        match build_backend_validator(&repo_root, &mut report.diagnostics) {
            Some(validator) => load_descriptor(path, &label, &validator),
            None => DescriptorCheck {
                path: label,
                schema_valid: false,
                backend_id: None,
                backend_type: None,
                ok: false,
                diagnostics: vec![Diagnostic::new(
                    "E_SCHEMA",
                    "schema/backend/0.1/descriptor.schema.json",
                    "schema de descripteur indisponible",
                )],
                data: None,
            },
        }
    });
    if let Some(check) = &descriptor_check
        && !check.ok
    {
        report.diagnostics.extend(check.diagnostics.clone());
    }
    let descriptor_data = descriptor_check
        .as_ref()
        .and_then(|check| check.data.as_ref());

    let profile_validator = build_profile_validator(&repo_root, &mut report.diagnostics);
    if let Some(validator) = &profile_validator {
        for profile_path in discover_profiles(&repo_root, &package.manifest.id) {
            let check = check_profile(
                &repo_root,
                &profile_path,
                &package,
                validator,
                descriptor_data,
            );
            if !check.ok {
                report.diagnostics.extend(check.diagnostics.clone());
            }
            report.profiles.push(check);
        }
    }
    report.descriptor = descriptor_check;

    let (hostname, port) = environment_from_profiles(&report.profiles);
    let env = RenderEnv::new(hostname, port);
    let execution = execute_tests(&package, &env);
    for result in &execution.results {
        if !result.ok {
            report.diagnostics.extend(result.diagnostics.clone());
        }
    }
    for missing in &execution.coverage.missing {
        report
            .diagnostics
            .push(Diagnostic::new("E_COVERAGE", "tests", missing.clone()));
    }
    report.diagnostics.extend(execution.diagnostics.clone());
    let checks = [
        report.diagnostics.is_empty(),
        report.schema_valid,
        report.semantic_valid,
        report.layout_valid,
        report.fixtures_verified == report.fixtures_declared,
        report.profiles.iter().all(|profile| profile.ok),
        report
            .descriptor
            .as_ref()
            .is_none_or(|descriptor| descriptor.ok),
        execution.failed == 0,
        execution.coverage.complete,
    ];
    report.ok = checks.into_iter().all(|passed| passed);
    report.execution = Some(execution);
    report
}

#[cfg(test)]
mod tests {
    use super::display_relative;
    use std::path::Path;

    #[test]
    fn display_relative_strips_root_and_keeps_outside_path() {
        assert_eq!(
            display_relative(Path::new("repo"), Path::new("repo/rules/rule.json")),
            "rules/rule.json"
        );
        assert_eq!(
            display_relative(Path::new("repo"), Path::new("other/file.json")),
            "other/file.json"
        );
    }
}
