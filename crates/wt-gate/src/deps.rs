//! Commande `wt gate deps` : controle du graphe actif resolu par
//! `cargo metadata` (features activees), des crates interdits, des
//! fonctionnalites `hyper` autorisees (ADR-0002 D19 : client et http1
//! uniquement) et des frontieres de dependances entre crates du workspace.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::process::Command;

use serde::Serialize;
use serde_json::Value;

use crate::error::Diagnostic;
use crate::json_strict::parse_strict_bytes;

const FORBIDDEN_CRATES: [&str; 62] = [
    "openssl",
    "openssl-sys",
    "native-tls",
    "ring",
    "reqwest",
    "ureq",
    "rustls",
    "tokio-rustls",
    "aws-lc-rs",
    "aws-lc-sys",
    "serde_yaml",
    "serde_yaml_ng",
    "serde_yml",
    "serde_norway",
    "yaml-rust",
    "yaml-rust2",
    "unsafe-libyaml",
    "libyaml-sys",
    "saphyr",
    "saphyr-parser",
    "libyml",
    "yaml-peg",
    "log",
    "tracing",
    "tracing-core",
    "tracing-subscriber",
    "tracing-attributes",
    "tracing-log",
    "tracing-futures",
    "tracing-appender",
    "env_logger",
    "pretty_env_logger",
    "log4rs",
    "simplelog",
    "fern",
    "slog",
    "chrono",
    "chrono-tz",
    "time",
    "time-core",
    "time-macros",
    "jiff",
    "axum",
    "actix-web",
    "actix-http",
    "actix-server",
    "warp",
    "rocket",
    "tiny_http",
    "tide",
    "salvo",
    "poem",
    "rouille",
    "gotham",
    "nickel",
    "iron",
    "hyper-util",
    "h2",
    "http-body-util",
    "openssl-probe",
    "rustls-pemfile",
    "rustls-webpki",
];

const HYPER_ALLOWED_FEATURES: [&str; 2] = ["client", "http1"];

const TLS_FORBIDDEN: [&str; 10] = [
    "openssl",
    "openssl-sys",
    "native-tls",
    "ring",
    "rustls",
    "tokio-rustls",
    "aws-lc-rs",
    "aws-lc-sys",
    "openssl-probe",
    "rustls-webpki",
];

fn forbidden_crate(name: &str) -> bool {
    FORBIDDEN_CRATES.contains(&name)
        || name.starts_with("tracing-")
        || name.starts_with("jiff-")
        || name.starts_with("rustls-")
        || name.starts_with("actix-")
        || name.starts_with("openssl-")
}

fn tls_forbidden_crate(name: &str) -> bool {
    TLS_FORBIDDEN.contains(&name) || name.starts_with("rustls-") || name.starts_with("openssl-")
}

fn hyper_features_allowed(features: &BTreeSet<String>) -> bool {
    features.len() == HYPER_ALLOWED_FEATURES.len()
        && HYPER_ALLOWED_FEATURES
            .iter()
            .all(|feature| features.contains(*feature))
}

fn check_hyper_features(
    packages: &BTreeMap<String, PackageInfo>,
    nodes: &BTreeMap<String, ResolveNode>,
    active: &BTreeSet<String>,
    forbidden_active: &mut Vec<String>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for id in active {
        let Some(package) = packages.get(id) else {
            continue;
        };
        if package.name != "hyper" {
            continue;
        }
        let empty = BTreeSet::new();
        let features = nodes.get(id).map_or(&empty, |node| &node.features);
        if hyper_features_allowed(features) {
            continue;
        }
        let extra: Vec<&str> = features
            .iter()
            .map(String::as_str)
            .filter(|feature| !HYPER_ALLOWED_FEATURES.contains(feature))
            .collect();
        let missing: Vec<&str> = HYPER_ALLOWED_FEATURES
            .iter()
            .copied()
            .filter(|feature| !features.contains(*feature))
            .collect();
        let actual: Vec<&str> = features.iter().map(String::as_str).collect();
        forbidden_active.push(format!("{} {}", package.name, package.version));
        diagnostics.push(Diagnostic::new(
            "E_DEP_FORBIDDEN",
            &package.name,
            format!(
                "fonctionnalites hyper invalides: actives [{}], interdites [{}], manquantes [{}] ; seules client et http1 sont admises",
                actual.join(", "),
                extra.join(", "),
                missing.join(", ")
            ),
        ));
    }
}

#[derive(Debug, Clone)]
struct DepDecl {
    key: String,
    optional: bool,
    kind: String,
}

#[derive(Debug, Clone)]
struct PackageInfo {
    name: String,
    version: String,
    dependencies: Vec<DepDecl>,
    features: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone)]
struct Edge {
    pkg: String,
    name: String,
    kinds: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct ResolveNode {
    features: BTreeSet<String>,
    edges: Vec<Edge>,
}

/// Compteur et liste des paquets actifs.
#[derive(Debug, Clone, Serialize)]
pub struct ActiveSummary {
    /// Nom.
    pub name: String,
    /// Version.
    pub version: String,
}

/// Rapport de `wt gate deps`.
#[derive(Debug, Clone, Serialize)]
pub struct DepsReport {
    /// Commande.
    pub command: String,
    /// Succes.
    pub ok: bool,
    /// Membres du workspace.
    pub workspace_members: Vec<String>,
    /// Paquets actifs du graphe resolu.
    pub active_packages: Vec<ActiveSummary>,
    /// Paquets presents dans le metadata/lock mais hors graphe actif.
    pub out_of_graph_packages: Vec<ActiveSummary>,
    /// Crates interdits actifs.
    pub forbidden_active: Vec<String>,
    /// Violations de frontieres entre crates du workspace.
    pub boundary_violations: Vec<Diagnostic>,
    /// TLS absent du graphe actif.
    pub tls_absent: bool,
    /// Diagnostics.
    pub diagnostics: Vec<Diagnostic>,
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_packages(metadata: &Value) -> BTreeMap<String, PackageInfo> {
    let mut packages = BTreeMap::new();
    let Some(items) = metadata.get("packages").and_then(Value::as_array) else {
        return packages;
    };
    for item in items {
        let Some(id) = item.get("id").and_then(Value::as_str) else {
            continue;
        };
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let version = item
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let mut dependencies = Vec::new();
        for dep in item
            .get("dependencies")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let actual = dep.get("name").and_then(Value::as_str).unwrap_or("");
            let rename = dep.get("rename").and_then(Value::as_str);
            let key = rename.unwrap_or(actual).to_owned();
            if key.is_empty() {
                continue;
            }
            let optional = dep
                .get("optional")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let kind = dep
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("normal")
                .to_owned();
            dependencies.push(DepDecl {
                key,
                optional,
                kind,
            });
        }
        let mut features = BTreeMap::new();
        if let Some(map) = item.get("features").and_then(Value::as_object) {
            for (feature, tokens) in map {
                let list = tokens
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                features.insert(feature.clone(), list);
            }
        }
        packages.insert(
            id.to_owned(),
            PackageInfo {
                name,
                version,
                dependencies,
                features,
            },
        );
    }
    packages
}

fn parse_nodes(metadata: &Value) -> BTreeMap<String, ResolveNode> {
    let mut nodes = BTreeMap::new();
    let Some(items) = metadata
        .get("resolve")
        .and_then(|resolve| resolve.get("nodes"))
        .and_then(Value::as_array)
    else {
        return nodes;
    };
    for item in items {
        let Some(id) = item.get("id").and_then(Value::as_str) else {
            continue;
        };
        let features: BTreeSet<String> = string_list(item.get("features")).into_iter().collect();
        let mut edges = Vec::new();
        for dep in item
            .get("deps")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(pkg) = dep.get("pkg").and_then(Value::as_str) else {
                continue;
            };
            let name = dep
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let mut kinds = BTreeSet::new();
            for dep_kind in dep
                .get("dep_kinds")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let kind = dep_kind
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("normal")
                    .to_owned();
                kinds.insert(kind);
            }
            if kinds.is_empty() {
                kinds.insert("normal".to_owned());
            }
            edges.push(Edge {
                pkg: pkg.to_owned(),
                name,
                kinds,
            });
        }
        nodes.insert(id.to_owned(), ResolveNode { features, edges });
    }
    nodes
}

fn normalize_key(name: &str) -> String {
    name.replace('-', "_")
}

fn expand_feature(
    feature: &str,
    package: &PackageInfo,
    enabled_deps: &mut BTreeSet<String>,
    visited: &mut BTreeSet<String>,
) {
    if !visited.insert(feature.to_owned()) {
        return;
    }
    let Some(tokens) = package.features.get(feature) else {
        if package
            .dependencies
            .iter()
            .any(|dep| dep.optional && normalize_key(&dep.key) == normalize_key(feature))
        {
            enabled_deps.insert(normalize_key(feature));
        }
        return;
    };
    for token in tokens {
        if let Some(dep) = token.strip_prefix("dep:") {
            enabled_deps.insert(normalize_key(dep));
        } else if let Some((left, _right)) = token.split_once('/') {
            if !left.ends_with('?') {
                enabled_deps.insert(normalize_key(left));
            }
        } else if package.features.contains_key(token) {
            expand_feature(token, package, enabled_deps, visited);
        } else if package
            .dependencies
            .iter()
            .any(|dep| dep.optional && normalize_key(&dep.key) == normalize_key(token))
        {
            enabled_deps.insert(normalize_key(token));
        }
    }
}

fn enabled_deps(package: &PackageInfo, active_features: &BTreeSet<String>) -> BTreeSet<String> {
    let mut enabled = BTreeSet::new();
    let mut visited = BTreeSet::new();
    for feature in active_features {
        expand_feature(feature, package, &mut enabled, &mut visited);
    }
    enabled
}

fn edge_active(
    package: &PackageInfo,
    edge: &Edge,
    enabled: &BTreeSet<String>,
    workspace_member: bool,
) -> bool {
    let non_dev = edge.kinds.iter().any(|kind| kind != "dev");
    if !non_dev && !workspace_member {
        return false;
    }
    let matching: Vec<&DepDecl> = package
        .dependencies
        .iter()
        .filter(|dep| normalize_key(&dep.key) == normalize_key(&edge.name))
        .collect();
    if matching.is_empty() {
        return false;
    }
    let active_kind = matching.iter().any(|dep| {
        let kind_ok =
            edge.kinds.contains(&dep.kind) || (!edge.kinds.contains("dev") && dep.kind == "normal");
        if !kind_ok {
            return false;
        }
        !dep.optional
    });
    active_kind || enabled.contains(&normalize_key(&edge.name))
}

fn active_graph(
    packages: &BTreeMap<String, PackageInfo>,
    nodes: &BTreeMap<String, ResolveNode>,
    members: &[String],
) -> BTreeSet<String> {
    let member_set: BTreeSet<String> = members.iter().cloned().collect();
    let mut active = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for member in members {
        if active.insert(member.clone()) {
            queue.push_back(member.clone());
        }
    }
    while let Some(id) = queue.pop_front() {
        let Some(package) = packages.get(&id) else {
            continue;
        };
        let Some(node) = nodes.get(&id) else {
            continue;
        };
        let enabled = enabled_deps(package, &node.features);
        let workspace_member = member_set.contains(&id);
        for edge in &node.edges {
            if !packages.contains_key(&edge.pkg) {
                continue;
            }
            if edge_active(package, edge, &enabled, workspace_member)
                && active.insert(edge.pkg.clone())
            {
                queue.push_back(edge.pkg.clone());
            }
        }
    }
    active
}

fn allowed_direct(crate_name: &str) -> Option<(&'static [&'static str], &'static [&'static str])> {
    const WT_CORE: &[&str] = &[
        "serde",
        "serde_json",
        "sha2",
        "base64",
        "uuid",
        "rand_chacha",
        "jsonschema",
        "mutants",
    ];
    const WT_FINGERPRINT: &[&str] = &["wt-core", "serde", "serde_json", "mutants"];
    const WT_ENGINE: &[&str] = &[
        "wt-core",
        "wt-fingerprint",
        "serde",
        "serde_json",
        "sha2",
        "base64",
        "uuid",
        "rand_chacha",
        "jsonschema",
        "httparse",
        "tokio",
        "hyper",
        "getrandom",
        "mutants",
    ];
    const WT_GATE: &[&str] = &[
        "wt-core",
        "wt-fingerprint",
        "serde",
        "serde_json",
        "clap",
        "jsonschema",
        "httparse",
        "mutants",
    ];
    const WT_TELEMETRY: &[&str] = &["wt-core", "serde_json", "httparse", "tokio", "mutants"];
    const NO_DEV: &[&str] = &[];
    match crate_name {
        "wt-core" => Some((WT_CORE, NO_DEV)),
        "wt-fingerprint" => Some((WT_FINGERPRINT, NO_DEV)),
        "wt-gate" => Some((WT_GATE, &["mutants"])),
        "wt-engine" => Some((WT_ENGINE, NO_DEV)),
        "wt-telemetry" => Some((WT_TELEMETRY, NO_DEV)),
        _ => None,
    }
}

fn summary(package: &PackageInfo) -> ActiveSummary {
    ActiveSummary {
        name: package.name.clone(),
        version: package.version.clone(),
    }
}

fn sorted_summaries<'a>(
    ids: impl Iterator<Item = &'a String>,
    packages: &'a BTreeMap<String, PackageInfo>,
) -> Vec<ActiveSummary> {
    let mut list: Vec<ActiveSummary> = ids.filter_map(|id| packages.get(id).map(summary)).collect();
    list.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.version.cmp(&right.version))
    });
    list
}

fn check_boundaries(
    packages: &BTreeMap<String, PackageInfo>,
    nodes: &BTreeMap<String, ResolveNode>,
    members: &[String],
    active: &BTreeSet<String>,
    violations: &mut Vec<Diagnostic>,
) {
    for member_id in members {
        let Some(package) = packages.get(member_id) else {
            continue;
        };
        let Some((allowed_normal, allowed_dev)) = allowed_direct(&package.name) else {
            continue;
        };
        for dep in &package.dependencies {
            if dep.key == "wt-engine" {
                violations.push(Diagnostic::new(
                    "E_DEP_BOUNDARY",
                    &package.name,
                    format!(
                        "frontiere de crate violee: {} depend de wt-engine (interdit)",
                        package.name
                    ),
                ));
                continue;
            }
            let allowed = if dep.kind == "dev" {
                allowed_dev.contains(&dep.key.as_str())
            } else {
                allowed_normal.contains(&dep.key.as_str())
            };
            if !allowed {
                violations.push(Diagnostic::new(
                    "E_DEP_BOUNDARY",
                    &package.name,
                    format!(
                        "frontiere de crate violee: {} declare {} ({})",
                        package.name, dep.key, dep.kind
                    ),
                ));
            }
        }
        if let Some(node) = nodes.get(member_id) {
            for edge in &node.edges {
                if !active.contains(&edge.pkg) {
                    continue;
                }
                let Some(target) = packages.get(&edge.pkg) else {
                    continue;
                };
                if edge.kinds.iter().any(|kind| kind == "dev") {
                    if !allowed_dev.contains(&target.name.as_str()) {
                        violations.push(Diagnostic::new(
                            "E_DEP_BOUNDARY",
                            &package.name,
                            format!(
                                "frontiere de crate violee (dev): {} -> {}",
                                package.name, target.name
                            ),
                        ));
                    }
                    continue;
                }
                if !allowed_normal.contains(&target.name.as_str()) {
                    violations.push(Diagnostic::new(
                        "E_DEP_BOUNDARY",
                        &package.name,
                        format!(
                            "frontiere de crate violee (actif): {} -> {}",
                            package.name, target.name
                        ),
                    ));
                }
            }
        }
    }
}

fn deps_report_ok(
    diagnostics: &[Diagnostic],
    forbidden_active: &[String],
    boundary_violations: &[Diagnostic],
) -> bool {
    diagnostics.is_empty() && forbidden_active.is_empty() && boundary_violations.is_empty()
}

fn failed_report(diagnostics: Vec<Diagnostic>) -> DepsReport {
    DepsReport {
        command: "gate deps".to_owned(),
        ok: false,
        workspace_members: Vec::new(),
        active_packages: Vec::new(),
        out_of_graph_packages: Vec::new(),
        forbidden_active: Vec::new(),
        boundary_violations: Vec::new(),
        tls_absent: false,
        diagnostics,
    }
}

/// Execute la commande `wt gate deps` dans le repertoire du depot.
fn host_target(cwd: &Path) -> Result<String, Diagnostic> {
    let output = Command::new("rustc")
        .current_dir(cwd)
        .args(["-vV"])
        .output()
        .map_err(|error| {
            Diagnostic::new(
                "E_HOST_TARGET",
                "rustc -vV",
                format!("execution impossible: {error}"),
            )
        })?;
    if !output.status.success() {
        return Err(Diagnostic::new(
            "E_HOST_TARGET",
            "rustc -vV",
            "rustc -vV a echoue".to_owned(),
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(str::trim)
        .filter(|target| !target.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            Diagnostic::new(
                "E_HOST_TARGET",
                "rustc -vV",
                "cible hote absente de la sortie de rustc".to_owned(),
            )
        })
}

/// Execute la commande `wt gate deps` dans le repertoire du depot.
pub fn run_gate_deps(cwd: &Path) -> DepsReport {
    let target = match host_target(cwd) {
        Ok(target) => target,
        Err(diagnostic) => return failed_report(vec![diagnostic]),
    };
    let output = match Command::new("cargo")
        .current_dir(cwd)
        .args([
            "metadata",
            "--locked",
            "--format-version",
            "1",
            "--offline",
            "--filter-platform",
            &target,
        ])
        .output()
    {
        Ok(output) => output,
        Err(error) => {
            return failed_report(vec![Diagnostic::new(
                "E_CARGO_METADATA",
                "cargo metadata",
                format!("execution impossible: {error}"),
            )]);
        }
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return failed_report(vec![Diagnostic::new(
            "E_CARGO_METADATA",
            "cargo metadata",
            format!("cargo metadata a echoue: {}", stderr.trim()),
        )]);
    }
    let metadata = match parse_strict_bytes(&output.stdout, "cargo metadata") {
        Ok(value) => value,
        Err(diagnostic) => return failed_report(vec![diagnostic]),
    };
    let packages = parse_packages(&metadata);
    let nodes = parse_nodes(&metadata);
    let members = string_list(metadata.get("workspace_members"));
    let active = active_graph(&packages, &nodes, &members);
    let mut diagnostics = Vec::new();
    let mut forbidden_active = Vec::new();
    let mut tls_found = false;
    for id in &active {
        let Some(package) = packages.get(id) else {
            continue;
        };
        if forbidden_crate(&package.name) {
            forbidden_active.push(format!("{} {}", package.name, package.version));
            diagnostics.push(Diagnostic::new(
                "E_DEP_FORBIDDEN",
                &package.name,
                format!(
                    "crate interdit actif dans le graphe resolu: {} {}",
                    package.name, package.version
                ),
            ));
        }
        if tls_forbidden_crate(&package.name) {
            tls_found = true;
        }
    }
    check_hyper_features(
        &packages,
        &nodes,
        &active,
        &mut forbidden_active,
        &mut diagnostics,
    );
    forbidden_active.sort();
    let mut boundary_violations = Vec::new();
    check_boundaries(
        &packages,
        &nodes,
        &members,
        &active,
        &mut boundary_violations,
    );
    diagnostics.extend(boundary_violations.clone());
    let active_packages = sorted_summaries(active.iter(), &packages);
    let out_of_graph_packages = sorted_summaries(
        packages.keys().filter(|id| !active.contains(*id)),
        &packages,
    );
    let workspace_members: Vec<String> = members
        .iter()
        .filter_map(|id| packages.get(id))
        .map(|package| format!("{} {}", package.name, package.version))
        .collect();
    let ok = deps_report_ok(&diagnostics, &forbidden_active, &boundary_violations);
    DepsReport {
        command: "gate deps".to_owned(),
        ok,
        workspace_members,
        active_packages,
        out_of_graph_packages,
        forbidden_active,
        boundary_violations,
        tls_absent: !tls_found,
        diagnostics,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dep(key: &str, optional: bool, kind: &str) -> DepDecl {
        DepDecl {
            key: key.to_owned(),
            optional,
            kind: kind.to_owned(),
        }
    }

    fn package(
        name: &str,
        version: &str,
        dependencies: Vec<DepDecl>,
        features: &[(&str, &[&str])],
    ) -> PackageInfo {
        let mut map = BTreeMap::new();
        for (feature, tokens) in features {
            map.insert(
                (*feature).to_owned(),
                tokens.iter().map(|token| (*token).to_owned()).collect(),
            );
        }
        PackageInfo {
            name: name.to_owned(),
            version: version.to_owned(),
            dependencies,
            features: map,
        }
    }

    fn edge(pkg: &str, name: &str, kinds: &[&str]) -> Edge {
        Edge {
            pkg: pkg.to_owned(),
            name: name.to_owned(),
            kinds: kinds.iter().map(|kind| (*kind).to_owned()).collect(),
        }
    }

    fn node(features: &[&str], edges: Vec<Edge>) -> ResolveNode {
        ResolveNode {
            features: features
                .iter()
                .map(|feature| (*feature).to_owned())
                .collect(),
            edges,
        }
    }

    #[test]
    fn forbidden_and_tls_lists_cover_exact_and_prefixed_names() {
        assert!(forbidden_crate("openssl"));
        assert!(forbidden_crate("reqwest"));
        assert!(forbidden_crate("log"));
        assert!(forbidden_crate("chrono"));
        assert!(forbidden_crate("axum"));
        assert!(forbidden_crate("serde_yaml"));
        assert!(forbidden_crate("tracing-subscriber"));
        assert!(forbidden_crate("jiff-core"));
        assert!(forbidden_crate("rustls-native-certs"));
        assert!(forbidden_crate("actix-rt"));
        assert!(forbidden_crate("openssl-probe"));
        assert!(!forbidden_crate("serde"));
        assert!(!forbidden_crate("jsonschema"));
        assert!(!forbidden_crate("my-tracing-wrapper"));
        assert!(!forbidden_crate("hyper"));
        assert!(!forbidden_crate("http-body"));
        assert!(forbidden_crate("hyper-util"));
        assert!(forbidden_crate("http-body-util"));
        assert!(forbidden_crate("h2"));

        assert!(tls_forbidden_crate("native-tls"));
        assert!(tls_forbidden_crate("ring"));
        assert!(tls_forbidden_crate("aws-lc-rs"));
        assert!(tls_forbidden_crate("rustls-pemfile"));
        assert!(tls_forbidden_crate("openssl-sys"));
        assert!(!tls_forbidden_crate("reqwest"));
        assert!(!tls_forbidden_crate("tracing-foo"));
    }

    #[test]
    fn key_normalization_and_string_list_helpers() {
        assert_eq!(normalize_key("fluent-uri"), "fluent_uri");
        assert_eq!(normalize_key("serde_json"), "serde_json");
        assert_eq!(string_list(None), Vec::<String>::new());
        assert_eq!(string_list(Some(&json!("x"))), Vec::<String>::new());
        assert_eq!(
            string_list(Some(&json!(["a", 1, "b", null]))),
            vec!["a".to_owned(), "b".to_owned()]
        );
    }

    #[test]
    fn parse_packages_handles_renames_defaults_and_invalid_entries() {
        let metadata = json!({
            "packages": [
                {
                    "id": "p1",
                    "name": "alpha",
                    "version": "1.2.3",
                    "dependencies": [
                        {"name": "serde", "optional": false},
                        {"name": "real", "rename": "alias", "optional": true, "kind": "dev"},
                        {"name": "", "optional": false},
                        {"name": "builddep", "kind": "build"}
                    ],
                    "features": {
                        "default": ["dep:serde"],
                        "bad": {"x": 1},
                        "mixed": ["a", 1]
                    }
                },
                {"name": "sans-id"},
                {"id": "p2"}
            ]
        });
        let packages = parse_packages(&metadata);
        assert_eq!(packages.len(), 2);
        let alpha = packages.get("p1").unwrap();
        assert_eq!(alpha.name, "alpha");
        assert_eq!(alpha.version, "1.2.3");
        assert_eq!(alpha.dependencies.len(), 3);
        assert_eq!(alpha.dependencies[0].key, "serde");
        assert_eq!(alpha.dependencies[0].kind, "normal");
        assert!(!alpha.dependencies[0].optional);
        assert_eq!(alpha.dependencies[1].key, "alias");
        assert!(alpha.dependencies[1].optional);
        assert_eq!(alpha.dependencies[1].kind, "dev");
        assert_eq!(alpha.dependencies[2].key, "builddep");
        assert_eq!(alpha.dependencies[2].kind, "build");
        assert_eq!(
            alpha.features.get("default").unwrap(),
            &vec!["dep:serde".to_owned()]
        );
        assert!(alpha.features.get("bad").unwrap().is_empty());
        assert_eq!(alpha.features.get("mixed").unwrap(), &vec!["a".to_owned()]);
        let minimal = packages.get("p2").unwrap();
        assert!(minimal.name.is_empty());
        assert!(minimal.version.is_empty());
        assert!(minimal.dependencies.is_empty());
        assert!(minimal.features.is_empty());
        assert!(parse_packages(&json!({})).is_empty());
    }

    #[test]
    fn parse_nodes_handles_dep_kinds_defaults_and_invalid_entries() {
        let metadata = json!({
            "resolve": {
                "nodes": [
                    {
                        "id": "n1",
                        "features": ["a", 2, "b"],
                        "deps": [
                            {"pkg": "pkg-a", "name": "pkg_a", "dep_kinds": [{"kind": "dev"}, {"kind": null}]},
                            {"pkg": "pkg-b", "name": "pkg_b", "dep_kinds": []},
                            {"name": "sans-pkg"},
                            {"pkg": "pkg-c", "name": "pkg_c", "dep_kinds": [{"kind": "build"}]}
                        ]
                    },
                    {"features": ["x"]},
                    {"id": "n2"}
                ]
            }
        });
        let nodes = parse_nodes(&metadata);
        assert_eq!(nodes.len(), 2);
        let n1 = nodes.get("n1").unwrap();
        assert_eq!(
            n1.features.iter().cloned().collect::<Vec<_>>(),
            vec!["a".to_owned(), "b".to_owned()]
        );
        assert_eq!(n1.edges.len(), 3);
        assert_eq!(n1.edges[0].pkg, "pkg-a");
        assert_eq!(n1.edges[0].name, "pkg_a");
        assert!(n1.edges[0].kinds.contains("dev"));
        assert!(n1.edges[0].kinds.contains("normal"));
        assert_eq!(
            n1.edges[1].kinds.iter().cloned().collect::<Vec<_>>(),
            vec!["normal".to_owned()]
        );
        assert!(n1.edges[2].kinds.contains("build"));
        assert!(nodes.get("n2").unwrap().edges.is_empty());
        assert!(parse_nodes(&json!({})).is_empty());
    }

    #[test]
    fn feature_expansion_handles_dep_prefix_weak_and_cycles() {
        let pkg = package(
            "demo",
            "1.0.0",
            vec![
                dep("serde", false, "normal"),
                dep("opt-dep", true, "normal"),
                dep("opt-direct", true, "normal"),
                dep("opt-hyphen", true, "normal"),
                dep("foo-bar", false, "normal"),
            ],
            &[
                (
                    "default",
                    &["dep:opt-dep", "feat-a", "opt-direct", "missing-token"],
                ),
                ("feat-a", &["feat-b", "foo-bar/feat", "weak?/not-enabled"]),
                ("feat-b", &["serde"]),
                ("cycle-a", &["cycle-b"]),
                ("cycle-b", &["cycle-a"]),
                ("implicit", &["opt-hyphen"]),
                ("empty", &[]),
            ],
        );
        let active: BTreeSet<String> = ["default", "cycle-a", "implicit"]
            .iter()
            .map(|feature| (*feature).to_owned())
            .collect();
        let enabled = enabled_deps(&pkg, &active);
        assert!(enabled.contains("opt_dep"));
        assert!(enabled.contains("opt_direct"));
        assert!(enabled.contains("foo_bar"));
        assert!(enabled.contains("opt_hyphen"));
        assert!(!enabled.contains("serde"));
        assert!(!enabled.contains("weak"));
        assert!(!enabled.contains("opt_hyphen_without_feature"));

        let direct_optional: BTreeSet<String> = ["opt-dep", "unknown", "serde"]
            .iter()
            .map(|feature| (*feature).to_owned())
            .collect();
        let enabled = enabled_deps(&pkg, &direct_optional);
        assert_eq!(
            enabled.into_iter().collect::<Vec<_>>(),
            vec!["opt_dep".to_owned()]
        );

        let no_tokens: BTreeSet<String> = ["empty"]
            .iter()
            .map(|feature| (*feature).to_owned())
            .collect();
        assert!(enabled_deps(&pkg, &no_tokens).is_empty());
    }

    #[test]
    fn edge_activation_respects_kinds_optionality_and_normalization() {
        let pkg = package(
            "demo",
            "1.0.0",
            vec![
                dep("plain", false, "normal"),
                dep("fluent-uri", false, "normal"),
                dep("opt", true, "normal"),
                dep("devdep", false, "dev"),
                dep("builddep", false, "build"),
                dep("optdev", true, "dev"),
                dep("both", false, "normal"),
                dep("both", false, "dev"),
            ],
            &[],
        );
        let enabled_opt: BTreeSet<String> = ["opt"].iter().map(|name| (*name).to_owned()).collect();
        let enabled_empty = BTreeSet::new();
        assert!(edge_active(
            &pkg,
            &edge("x", "fluent_uri", &["normal"]),
            &enabled_empty,
            false
        ));
        assert!(edge_active(
            &pkg,
            &edge("x", "plain", &["normal"]),
            &enabled_empty,
            false
        ));
        assert!(!edge_active(
            &pkg,
            &edge("x", "devdep", &["dev"]),
            &enabled_empty,
            false
        ));
        assert!(edge_active(
            &pkg,
            &edge("x", "devdep", &["dev"]),
            &enabled_empty,
            true
        ));
        assert!(edge_active(
            &pkg,
            &edge("x", "both", &["dev"]),
            &enabled_empty,
            true
        ));
        assert!(!edge_active(
            &pkg,
            &edge("x", "both", &["dev"]),
            &enabled_empty,
            false
        ));
        assert!(!edge_active(
            &pkg,
            &edge("x", "opt", &["normal"]),
            &enabled_empty,
            false
        ));
        assert!(edge_active(
            &pkg,
            &edge("x", "opt", &["normal"]),
            &enabled_opt,
            false
        ));
        assert!(!edge_active(
            &pkg,
            &edge("x", "optdev", &["dev"]),
            &enabled_empty,
            false
        ));
        assert!(!edge_active(
            &pkg,
            &edge("x", "unknown", &["normal"]),
            &enabled_empty,
            false
        ));
        assert!(edge_active(
            &pkg,
            &edge("x", "builddep", &["build"]),
            &enabled_empty,
            false
        ));
        assert!(edge_active(
            &pkg,
            &edge("x", "plain", &["build"]),
            &enabled_empty,
            false
        ));
    }

    #[test]
    fn active_graph_bfs_filters_optional_dev_and_missing_packages() {
        let mut packages = BTreeMap::new();
        packages.insert(
            "m".to_owned(),
            package(
                "m",
                "0.1.0",
                vec![
                    dep("a", false, "normal"),
                    dep("b", true, "normal"),
                    dep("c", true, "normal"),
                    dep("d", false, "dev"),
                    dep("g", false, "normal"),
                    dep("self-cycle", false, "normal"),
                ],
                &[("avec_c", &["c/feat"])],
            ),
        );
        packages.insert(
            "a".to_owned(),
            package(
                "a",
                "0.1.0",
                vec![dep("t", false, "normal"), dep("m", false, "normal")],
                &[],
            ),
        );
        packages.insert("b".to_owned(), package("b", "0.1.0", Vec::new(), &[]));
        packages.insert("c".to_owned(), package("c", "0.1.0", Vec::new(), &[]));
        packages.insert(
            "d".to_owned(),
            package("d", "0.1.0", vec![dep("e", false, "dev")], &[]),
        );
        packages.insert("e".to_owned(), package("e", "0.1.0", Vec::new(), &[]));
        packages.insert("g".to_owned(), package("g", "0.1.0", Vec::new(), &[]));
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "m".to_owned(),
            node(
                &["avec_c"],
                vec![
                    edge("a", "a", &["normal"]),
                    edge("b", "b", &["normal"]),
                    edge("c", "c", &["normal"]),
                    edge("d", "d", &["dev"]),
                    edge("g", "g", &["normal"]),
                    edge("h", "h", &["normal"]),
                ],
            ),
        );
        nodes.insert(
            "a".to_owned(),
            node(
                &[],
                vec![edge("t", "t", &["normal"]), edge("m", "m", &["normal"])],
            ),
        );
        nodes.insert("b".to_owned(), node(&[], Vec::new()));
        nodes.insert("c".to_owned(), node(&[], Vec::new()));
        nodes.insert("d".to_owned(), node(&[], vec![edge("e", "e", &["dev"])]));
        let members = vec!["m".to_owned()];
        let active = active_graph(&packages, &nodes, &members);
        let names: Vec<_> = active.iter().cloned().collect();
        assert_eq!(
            names,
            vec![
                "a".to_owned(),
                "c".to_owned(),
                "d".to_owned(),
                "g".to_owned(),
                "m".to_owned()
            ]
        );
        assert!(active_graph(&packages, &nodes, &[]).is_empty());
        let ghost = active_graph(&packages, &nodes, &["ghost".to_owned()]);
        assert!(ghost.contains("ghost"));
    }

    #[test]
    fn allowed_direct_lists_match_crate_boundaries() {
        let (core_normal, core_dev) = allowed_direct("wt-core").unwrap();
        assert!(core_normal.contains(&"serde"));
        assert!(core_normal.contains(&"mutants"));
        assert!(core_dev.is_empty());
        let (fingerprint_normal, fingerprint_dev) = allowed_direct("wt-fingerprint").unwrap();
        assert!(fingerprint_normal.contains(&"wt-core"));
        assert!(fingerprint_dev.is_empty());
        let (telemetry_normal, telemetry_dev) = allowed_direct("wt-telemetry").unwrap();
        assert!(telemetry_normal.contains(&"wt-core"));
        assert!(!telemetry_normal.contains(&"wt-engine"));
        assert!(telemetry_dev.is_empty());
        let (gate_normal, gate_dev) = allowed_direct("wt-gate").unwrap();
        assert!(gate_normal.contains(&"wt-fingerprint"));
        assert!(gate_normal.contains(&"jsonschema"));
        assert!(gate_normal.contains(&"httparse"));
        assert_eq!(gate_dev, &["mutants"]);
        let (engine_normal, engine_dev) = allowed_direct("wt-engine").unwrap();
        for allowed in [
            "wt-core",
            "wt-fingerprint",
            "serde",
            "serde_json",
            "sha2",
            "base64",
            "uuid",
            "rand_chacha",
            "jsonschema",
            "httparse",
            "tokio",
            "hyper",
            "getrandom",
            "mutants",
        ] {
            assert!(engine_normal.contains(&allowed), "absent: {allowed}");
        }
        assert!(!engine_normal.contains(&"axum"));
        assert!(engine_dev.is_empty());
    }

    fn hyper_check(features: Option<&[&str]>) -> (Vec<String>, Vec<Diagnostic>) {
        let mut packages = BTreeMap::new();
        packages.insert(
            "hyper-1".to_owned(),
            package("hyper", "1.13.1", Vec::new(), &[]),
        );
        packages.insert(
            "serde-1".to_owned(),
            package("serde", "1.0.0", Vec::new(), &[]),
        );
        packages.insert(
            "http-body-1".to_owned(),
            package("http-body", "1.1.0", Vec::new(), &[]),
        );
        let mut nodes = BTreeMap::new();
        if let Some(features) = features {
            nodes.insert("hyper-1".to_owned(), node(features, Vec::new()));
        }
        nodes.insert("serde-1".to_owned(), node(&["derive"], Vec::new()));
        nodes.insert("http-body-1".to_owned(), node(&[], Vec::new()));
        let active: BTreeSet<String> = ["hyper-1", "serde-1", "http-body-1"]
            .iter()
            .map(|id| (*id).to_owned())
            .collect();
        let mut forbidden = Vec::new();
        let mut diagnostics = Vec::new();
        check_hyper_features(&packages, &nodes, &active, &mut forbidden, &mut diagnostics);
        (forbidden, diagnostics)
    }

    #[test]
    fn hyper_feature_policy_accepts_exact_and_reports_extra_missing_or_absent_node() {
        let (forbidden, diagnostics) = hyper_check(Some(&["client", "http1"]));
        assert!(forbidden.is_empty());
        assert!(diagnostics.is_empty());

        let (forbidden, diagnostics) = hyper_check(Some(&["client", "http1", "server", "full"]));
        assert_eq!(forbidden, vec!["hyper 1.13.1".to_owned()]);
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, "E_DEP_FORBIDDEN");
        assert_eq!(diagnostics[0].path, "hyper");
        assert!(
            diagnostics[0]
                .message
                .contains("actives [client, full, http1, server]")
        );
        assert!(diagnostics[0].message.contains("interdites [full, server]"));
        assert!(diagnostics[0].message.contains("manquantes []"));
        assert!(
            diagnostics[0]
                .message
                .contains("seules client et http1 sont admises")
        );

        let (forbidden, diagnostics) = hyper_check(Some(&["client"]));
        assert_eq!(forbidden, vec!["hyper 1.13.1".to_owned()]);
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, "E_DEP_FORBIDDEN");
        assert!(diagnostics[0].message.contains("interdites []"));
        assert!(diagnostics[0].message.contains("manquantes [http1]"));

        let (forbidden, diagnostics) = hyper_check(Some(&[]));
        assert_eq!(forbidden, vec!["hyper 1.13.1".to_owned()]);
        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics[0].message.contains("actives []"));
        assert!(
            diagnostics[0]
                .message
                .contains("manquantes [client, http1]")
        );

        let (forbidden, diagnostics) = hyper_check(None);
        assert_eq!(forbidden, vec!["hyper 1.13.1".to_owned()]);
        assert_eq!(diagnostics.len(), 1);
        assert!(
            diagnostics[0]
                .message
                .contains("manquantes [client, http1]")
        );
    }

    #[test]
    fn sorted_summaries_sort_by_name_then_version_and_skip_missing() {
        let mut packages = BTreeMap::new();
        packages.insert("1".to_owned(), package("b", "0.2.0", Vec::new(), &[]));
        packages.insert("2".to_owned(), package("a", "0.1.0", Vec::new(), &[]));
        packages.insert("3".to_owned(), package("b", "0.1.0", Vec::new(), &[]));
        let ids = [
            "1".to_owned(),
            "2".to_owned(),
            "3".to_owned(),
            "absent".to_owned(),
        ];
        let sorted = sorted_summaries(ids.iter(), &packages);
        let pairs: Vec<_> = sorted
            .iter()
            .map(|summary| (summary.name.as_str(), summary.version.as_str()))
            .collect();
        assert_eq!(pairs, [("a", "0.1.0"), ("b", "0.1.0"), ("b", "0.2.0")]);
        let single = summary(packages.get("2").unwrap());
        assert_eq!(single.name, "a");
    }

    #[test]
    fn check_boundaries_reports_declared_and_active_violations() {
        let mut packages = BTreeMap::new();
        packages.insert(
            "wt-core".to_owned(),
            package(
                "wt-core",
                "0.1.0",
                vec![
                    dep("serde", false, "normal"),
                    dep("reqwest", false, "normal"),
                    dep("criterion", false, "dev"),
                    dep("wt-engine", false, "normal"),
                ],
                &[],
            ),
        );
        packages.insert(
            "wt-fingerprint".to_owned(),
            package(
                "wt-fingerprint",
                "0.1.0",
                vec![
                    dep("wt-core", false, "normal"),
                    dep("chrono", false, "normal"),
                    dep("tempfile", false, "dev"),
                ],
                &[],
            ),
        );
        packages.insert(
            "wt-gate".to_owned(),
            package(
                "wt-gate",
                "0.1.0",
                vec![
                    dep("wt-core", false, "normal"),
                    dep("mutants", true, "normal"),
                    dep("mutants", false, "dev"),
                    dep("reqwest", false, "normal"),
                    dep("criterion", false, "dev"),
                    dep("wt-engine", false, "normal"),
                ],
                &[],
            ),
        );
        for name in [
            "serde",
            "reqwest",
            "inactive",
            "devbad",
            "mutants",
            "wt-engine",
            "chrono",
        ] {
            packages.insert(name.to_owned(), package(name, "0.1.0", Vec::new(), &[]));
        }
        packages.insert(
            "wt-engine".to_owned(),
            package(
                "wt-engine",
                "0.1.0",
                vec![dep("axum", false, "normal")],
                &[],
            ),
        );
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "wt-core".to_owned(),
            node(&[], vec![edge("serde", "serde", &["normal"])]),
        );
        nodes.insert(
            "wt-fingerprint".to_owned(),
            node(
                &[],
                vec![
                    edge("wt-core", "wt-core", &["normal"]),
                    edge("chrono", "chrono", &["normal"]),
                ],
            ),
        );
        nodes.insert(
            "wt-gate".to_owned(),
            node(
                &[],
                vec![
                    edge("serde", "serde", &["normal"]),
                    edge("reqwest", "reqwest", &["normal"]),
                    edge("inactive", "inactive", &["normal"]),
                    edge("devbad", "devbad", &["dev"]),
                    edge("mutants", "mutants", &["dev"]),
                    edge("ghost", "ghost", &["normal"]),
                ],
            ),
        );
        nodes.insert(
            "wt-engine".to_owned(),
            node(&[], vec![edge("axum", "axum", &["normal"])]),
        );
        let members = vec![
            "wt-core".to_owned(),
            "wt-fingerprint".to_owned(),
            "wt-gate".to_owned(),
            "wt-engine".to_owned(),
            "absent-member".to_owned(),
        ];
        let active: BTreeSet<String> = [
            "wt-core",
            "wt-fingerprint",
            "wt-gate",
            "wt-engine",
            "serde",
            "reqwest",
            "devbad",
            "mutants",
            "ghost",
            "chrono",
        ]
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
        let mut violations = Vec::new();
        check_boundaries(&packages, &nodes, &members, &active, &mut violations);
        assert_eq!(violations.len(), 12);
        assert!(
            violations
                .iter()
                .all(|diagnostic| diagnostic.code == "E_DEP_BOUNDARY")
        );
        let core_count = violations.iter().filter(|d| d.path == "wt-core").count();
        let fingerprint_count = violations
            .iter()
            .filter(|d| d.path == "wt-fingerprint")
            .count();
        let gate_count = violations.iter().filter(|d| d.path == "wt-gate").count();
        let engine_count = violations.iter().filter(|d| d.path == "wt-engine").count();
        assert_eq!(core_count, 3);
        assert_eq!(fingerprint_count, 3);
        assert_eq!(gate_count, 5);
        assert_eq!(engine_count, 1);
        assert!(
            violations
                .iter()
                .any(|d| d.path == "wt-engine" && d.message.contains("axum"))
        );
        assert!(violations.iter().any(|d| d.message.contains("wt-engine")));
        assert!(violations.iter().any(|d| d.message.contains("(dev)")));
        assert!(violations.iter().any(|d| d.message.contains("(actif)")));
    }

    #[test]
    fn run_gate_deps_reports_real_active_graph_and_failure_outside_repo() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .unwrap();
        let report = run_gate_deps(root);
        assert!(report.ok, "{:?}", report.diagnostics);
        assert_eq!(report.command, "gate deps");
        assert!(report.tls_absent);
        assert!(report.forbidden_active.is_empty());
        assert!(report.boundary_violations.is_empty());
        assert!(report.diagnostics.is_empty());
        assert_eq!(report.workspace_members.len(), 5);
        assert!(
            report
                .workspace_members
                .iter()
                .any(|member| member.starts_with("wt-gate "))
        );
        assert!(
            report
                .workspace_members
                .iter()
                .any(|member| member.starts_with("wt-engine "))
        );
        let active_names: BTreeSet<&str> = report
            .active_packages
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        assert!(active_names.contains("jsonschema"));
        assert!(active_names.contains("borrow-or-share"));
        assert!(active_names.contains("httparse"));
        assert!(active_names.contains("clap"));
        assert!(active_names.contains("tokio"));
        assert!(active_names.contains("hyper"));
        assert!(active_names.contains("http-body"));
        assert!(!active_names.contains("reqwest"));
        assert!(!active_names.contains("jiff"));
        assert!(!active_names.contains("log"));
        let out_names: BTreeSet<&str> = report
            .out_of_graph_packages
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        assert!(out_names.contains("jiff"));
        assert!(out_names.contains("log"));
        assert!(out_names.contains("diesel"));
        assert!(report.active_packages.len() > 50);

        let temp = std::env::temp_dir().join(format!(
            "wt-gate-deps-failure-{}-{}",
            std::process::id(),
            "cwd"
        ));
        let _ = std::fs::create_dir_all(&temp);
        let failure = run_gate_deps(&temp);
        let _ = std::fs::remove_dir_all(&temp);
        assert!(!failure.ok);
        assert_eq!(failure.command, "gate deps");
        assert!(!failure.tls_absent);
        assert_eq!(failure.diagnostics.len(), 1);
        assert_eq!(failure.diagnostics[0].code, "E_CARGO_METADATA");
    }
}

#[cfg(test)]
mod extra_tests {
    use super::*;
    use crate::error::Diagnostic;
    use serde_json::json;

    fn dep(key: &str, optional: bool, kind: &str) -> DepDecl {
        DepDecl {
            key: key.to_owned(),
            optional,
            kind: kind.to_owned(),
        }
    }

    fn package(name: &str, dependencies: Vec<DepDecl>) -> PackageInfo {
        PackageInfo {
            name: name.to_owned(),
            version: "0.1.0".to_owned(),
            dependencies,
            features: BTreeMap::new(),
        }
    }

    fn edge(pkg: &str, name: &str, kinds: &[&str]) -> Edge {
        Edge {
            pkg: pkg.to_owned(),
            name: name.to_owned(),
            kinds: kinds.iter().map(|kind| (*kind).to_owned()).collect(),
        }
    }

    #[test]
    fn report_ok_requires_all_three_components_to_be_empty() {
        let none: Vec<Diagnostic> = Vec::new();
        let no_forbidden: Vec<String> = Vec::new();
        let diag = vec![Diagnostic::new("E_X", "x", "m")];
        let forbidden = vec!["reqwest".to_owned()];
        assert!(deps_report_ok(&none, &no_forbidden, &none));
        assert!(!deps_report_ok(&diag, &no_forbidden, &none));
        assert!(!deps_report_ok(&none, &forbidden, &none));
        assert!(!deps_report_ok(&none, &no_forbidden, &diag));
        assert!(!deps_report_ok(&diag, &forbidden, &none));
        assert!(!deps_report_ok(&diag, &no_forbidden, &diag));
        assert!(!deps_report_ok(&none, &forbidden, &diag));
        assert!(!deps_report_ok(&diag, &forbidden, &diag));
    }

    #[test]
    fn check_boundaries_accepts_allowed_normal_and_dev_edges() {
        let mut packages = BTreeMap::new();
        packages.insert(
            "wt-gate".to_owned(),
            package(
                "wt-gate",
                vec![
                    dep("serde", false, "normal"),
                    dep("serde_json", false, "normal"),
                    dep("clap", false, "normal"),
                    dep("jsonschema", false, "normal"),
                    dep("httparse", false, "normal"),
                    dep("wt-core", false, "normal"),
                    dep("wt-fingerprint", false, "normal"),
                    dep("mutants", true, "normal"),
                    dep("mutants", false, "dev"),
                ],
            ),
        );
        packages.insert("serde".to_owned(), package("serde", vec![]));
        packages.insert("serde_json".to_owned(), package("serde_json", vec![]));
        packages.insert("clap".to_owned(), package("clap", vec![]));
        packages.insert("jsonschema".to_owned(), package("jsonschema", vec![]));
        packages.insert("httparse".to_owned(), package("httparse", vec![]));
        packages.insert("wt-core".to_owned(), package("wt-core", vec![]));
        packages.insert(
            "wt-fingerprint".to_owned(),
            package("wt-fingerprint", vec![]),
        );
        packages.insert("mutants".to_owned(), package("mutants", vec![]));
        let members = vec!["wt-gate".to_owned()];
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "wt-gate".to_owned(),
            ResolveNode {
                features: BTreeSet::new(),
                edges: vec![
                    edge("serde", "serde", &["normal"]),
                    edge("clap", "clap", &["normal"]),
                    edge("mutants", "mutants", &["dev"]),
                ],
            },
        );
        let active: BTreeSet<String> = [
            "wt-gate",
            "serde",
            "serde_json",
            "clap",
            "jsonschema",
            "httparse",
            "wt-core",
            "wt-fingerprint",
            "mutants",
        ]
        .iter()
        .map(|id| (*id).to_owned())
        .collect();
        let mut violations = Vec::new();
        check_boundaries(&packages, &nodes, &members, &active, &mut violations);
        assert!(violations.is_empty());
    }

    #[test]
    fn check_boundaries_rejects_disallowed_dev_and_normal_active_edges() {
        let mut packages = BTreeMap::new();
        packages.insert(
            "wt-core".to_owned(),
            package(
                "wt-core",
                vec![
                    dep("criterion", false, "dev"),
                    dep("reqwest", false, "normal"),
                ],
            ),
        );
        packages.insert("criterion".to_owned(), package("criterion", vec![]));
        packages.insert("reqwest".to_owned(), package("reqwest", vec![]));
        let members = vec!["wt-core".to_owned()];
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "wt-core".to_owned(),
            ResolveNode {
                features: BTreeSet::new(),
                edges: vec![
                    edge("criterion", "criterion", &["dev"]),
                    edge("reqwest", "reqwest", &["normal"]),
                ],
            },
        );
        let active: BTreeSet<String> = ["wt-core", "criterion", "reqwest"]
            .iter()
            .map(|id| (*id).to_owned())
            .collect();
        let mut violations = Vec::new();
        check_boundaries(&packages, &nodes, &members, &active, &mut violations);
        assert_eq!(violations.len(), 4);
        assert!(violations.iter().all(|d| d.code == "E_DEP_BOUNDARY"));
        assert!(
            violations
                .iter()
                .any(|d| d.message.contains("(dev): wt-core -> criterion"))
        );
        assert!(
            violations
                .iter()
                .any(|d| d.message.contains("(actif): wt-core -> reqwest"))
        );
    }

    #[test]
    fn parse_and_graph_helpers_cover_malformed_shapes() {
        let metadata = json!({
            "packages": [
                {"id": "p1", "name": "a", "version": "1", "dependencies": [{"name": "b", "optional": false}], "features": {}},
                {"id": "p2", "name": "b", "version": "2", "dependencies": [], "features": {}}
            ],
            "resolve": {
                "nodes": [
                    {"id": "p1", "features": [], "deps": [{"pkg": "p2", "name": "b"}]},
                    {"id": "p2", "features": [], "deps": []}
                ]
            },
            "workspace_members": ["p1", 2, "missing"]
        });
        let packages = parse_packages(&metadata);
        let nodes = parse_nodes(&metadata);
        let members = string_list(metadata.get("workspace_members"));
        assert_eq!(members, vec!["p1".to_owned(), "missing".to_owned()]);
        let active = active_graph(&packages, &nodes, &members);
        assert_eq!(active.len(), 3);
        assert!(active.contains("p1"));
        assert!(active.contains("p2"));
        assert!(active.contains("missing"));
    }
}
