//! Point d'entree du binaire `wt`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde::Serialize;

use wt_gate::corpus::run_corpus_replay;
use wt_gate::deps::run_gate_deps;
use wt_gate::error::Diagnostic;
use wt_gate::mutation::run_gate_mutation;
use wt_gate::mutation_diff::run_gate_mutation_diff;
use wt_gate::validate::{find_repo_root, run_validate};

#[derive(Parser)]
#[command(
    name = "wt",
    version,
    about = "Gate WinnieTrap : validation, mutation et dependances"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Valide une regle (schema, semantique, profils, fixtures, tests).
    Validate(ValidateArgs),
    /// Rejoue un corpus d'attaques independant.
    Corpus(CorpusArgs),
    /// Commandes de gate.
    Gate(GateArgs),
}

#[derive(clap::Args)]
struct ValidateArgs {
    /// Schema de regle a utiliser a la place du schema par defaut.
    #[arg(long)]
    schema: Option<PathBuf>,
    /// Descripteur de backend optionnel a confronter au profil.
    #[arg(long)]
    descriptor: Option<PathBuf>,
    /// Repertoire de regle contenant rule.json ou fichier de regle JSON.
    #[arg(value_name = "CHEMIN")]
    path: PathBuf,
}

#[derive(clap::Args)]
struct CorpusArgs {
    #[command(subcommand)]
    command: CorpusCommands,
}

#[derive(Subcommand)]
enum CorpusCommands {
    /// Rejoue les requetes inertes d'un repertoire de corpus.
    Replay(CorpusReplayArgs),
}

#[derive(clap::Args)]
struct CorpusReplayArgs {
    /// Variante manquee acceptee explicitement (repeter pour chaque identifiant).
    #[arg(long = "allow-missed", value_name = "ID")]
    allow_missed: Vec<String>,
    /// Regle a evaluer (repertoire contenant rule.json ou fichier de regle).
    #[arg(long, value_name = "REGLE")]
    rule: PathBuf,
    /// Repertoire du corpus contenant manifest.json.
    #[arg(value_name = "CORPUS")]
    corpus: PathBuf,
}

#[derive(clap::Args)]
struct GateArgs {
    #[command(subcommand)]
    command: GateCommands,
}

#[derive(Subcommand)]
enum GateCommands {
    /// Analyse un rapport cargo-mutants au regard de la baseline.
    Mutation(MutationArgs),
    /// Controle les seuls mutants du diff d'une PR (ADR-0010).
    MutationDiff(MutationDiffArgs),
    /// Controle le graphe actif des dependances et les frontieres de crates.
    Deps,
}

#[derive(clap::Args)]
struct MutationArgs {
    /// Baseline des mutants equivalents.
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Rapport outcomes.json de cargo-mutants.
    #[arg(value_name = "OUTCOMES")]
    outcomes: PathBuf,
}

#[derive(clap::Args)]
struct MutationDiffArgs {
    /// Baseline des mutants equivalents.
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Liste JSON de tous les mutants du workspace.
    #[arg(long)]
    all: PathBuf,
    /// Liste JSON des mutants du diff.
    #[arg(long)]
    expected: PathBuf,
    /// Rapport outcomes.json, requis des que la liste du diff n'est pas vide.
    #[arg(value_name = "OUTCOMES")]
    outcomes: PathBuf,
}

fn format_diagnostic(diagnostic: &Diagnostic) -> String {
    let mut line = format!(
        "{} [{}] {}",
        diagnostic.code, diagnostic.path, diagnostic.message
    );
    if let Some(required) = &diagnostic.required {
        line.push_str(&format!(" (requis: {required})"));
    }
    if let Some(announced) = &diagnostic.announced {
        line.push_str(&format!(" (annonce: {announced})"));
    }
    line
}

fn emit_report<T: Serialize>(report: &T, ok: bool, diagnostics: &[Diagnostic]) -> ExitCode {
    for diagnostic in diagnostics {
        eprintln!("{}", format_diagnostic(diagnostic));
    }
    match serde_json::to_string_pretty(report) {
        Ok(json) => {
            println!("{json}");
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(error) => {
            eprintln!("E_REPORT [stdout] serialisation du rapport impossible: {error}");
            ExitCode::from(1)
        }
    }
}

fn resolve_baseline(cwd: &Path, supplied: Option<&PathBuf>) -> PathBuf {
    match supplied {
        Some(path) => {
            if path.is_absolute() {
                path.clone()
            } else {
                cwd.join(path)
            }
        }
        None => find_repo_root(cwd)
            .join("gate")
            .join("mutation-baseline.json"),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    match cli.command {
        Commands::Validate(args) => {
            let report = run_validate(
                &args.path,
                args.schema.as_deref(),
                args.descriptor.as_deref(),
                &cwd,
            );
            let ok = report.ok;
            let diagnostics = report.diagnostics.clone();
            emit_report(&report, ok, &diagnostics)
        }
        Commands::Corpus(args) => match args.command {
            CorpusCommands::Replay(args) => {
                let allowed: std::collections::BTreeSet<String> =
                    args.allow_missed.into_iter().collect();
                let report = run_corpus_replay(&args.corpus, &args.rule, &allowed);
                let ok = report.ok;
                let diagnostics = report.diagnostics.clone();
                emit_report(&report, ok, &diagnostics)
            }
        },
        Commands::Gate(args) => match args.command {
            GateCommands::Mutation(args) => {
                let baseline = resolve_baseline(&cwd, args.baseline.as_ref());
                let report = run_gate_mutation(&args.outcomes, &baseline);
                let ok = report.ok;
                let diagnostics = report.diagnostics.clone();
                emit_report(&report, ok, &diagnostics)
            }
            GateCommands::MutationDiff(args) => {
                let baseline = resolve_baseline(&cwd, args.baseline.as_ref());
                let report =
                    run_gate_mutation_diff(&args.all, &args.expected, &args.outcomes, &baseline);
                emit_report(&report, report.ok, &report.diagnostics)
            }
            GateCommands::Deps => {
                let report = run_gate_deps(&cwd);
                let ok = report.ok;
                let diagnostics = report.diagnostics.clone();
                emit_report(&report, ok, &diagnostics)
            }
        },
    }
}
