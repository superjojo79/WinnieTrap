//! Modele de donnees du paquet de regle `wt.rule/0.1` (ADR-0001,
//! `schema/rule/0.1/rule.schema.json`).
//!
//! Tous les types refusent les champs inconnus (`deny_unknown_fields`). Les
//! controles semantiques (references croisees, bornes des tableaux, motifs)
//! appartiennent au gate ; le modele represente fidelement le contrat.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, IgnoredAny, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Identifiant du schema de regle.
pub const RULE_SCHEMA_ID: &str = "wt.rule/0.1";

// ---------------------------------------------------------------------------
// Racine
// ---------------------------------------------------------------------------

/// Paquet de regle complet.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulePackage {
    /// Constante `wt.rule/0.1`.
    pub rule_schema: String,
    /// Manifeste : identite, provenance, sources, fidelite.
    pub manifest: Manifest,
    /// Surface exposee : protocole et matchers.
    pub surface: Surface,
    /// Comportement : FSM, reponses, transitions, repli.
    pub behavior: Behavior,
    /// Empreinte du produit et de la version emules.
    pub fingerprint: Fingerprint,
    /// Selecteurs de capture declares.
    pub capture: Vec<CaptureSelector>,
    /// Types d'evenements de regle.
    pub telemetry: Telemetry,
    /// Profil d'engagement (valide sans effet runtime en M0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engagement: Option<Engagement>,
    /// Limites et en-tetes ignores.
    pub safety: Safety,
    /// Tests embarques.
    pub tests: Vec<RuleTest>,
}

impl RulePackage {
    /// Identifiant stable de la regle (`WT-R-xxxx`).
    pub fn rule_id(&self) -> &str {
        &self.manifest.id
    }

    /// Version semver de la regle.
    pub fn rule_version(&self) -> &str {
        &self.manifest.version
    }

    /// Etat initial de la FSM.
    pub fn initial_state(&self) -> &str {
        &self.behavior.initial_state
    }

    /// Recherche un evenement de telemetrie par identifiant (`EV-xxx`).
    pub fn telemetry_event(&self, id: &str) -> Option<&TelemetryEvent> {
        self.telemetry.events.iter().find(|event| event.id == id)
    }

    /// Recherche une reponse par identifiant (`R-...`).
    pub fn response(&self, id: &str) -> Option<&Response> {
        self.behavior.responses.get(id)
    }

    /// Recherche un selecteur de capture par identifiant.
    pub fn capture_selector(&self, id: &str) -> Option<&CaptureSelector> {
        self.capture.iter().find(|selector| selector.id == id)
    }
}

// ---------------------------------------------------------------------------
// Manifeste
// ---------------------------------------------------------------------------

/// Manifeste de la regle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Identifiant stable (`WT-R-[0-9]{4}`).
    pub id: String,
    /// Version semver.
    pub version: String,
    /// Titre lisible.
    pub title: String,
    /// CVE couvertes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cves: Option<Vec<String>>,
    /// Produit et version emules.
    pub product: Product,
    /// Severite de la regle.
    pub severity: Severity,
    /// Score CVSS 3.1 optionnel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<Cvss>,
    /// Provenance (humain ou agent).
    pub provenance: Provenance,
    /// Licence (`MIT OR Apache-2.0`).
    pub license: String,
    /// Sources citees.
    pub sources: Vec<RuleSource>,
    /// Fidelite revendiquee et ecarts connus.
    pub fidelity: Fidelity,
    /// Exigences complementaires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirements: Option<Vec<String>>,
}

/// Produit et version emules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Product {
    /// Editeur.
    pub vendor: String,
    /// Nom du produit.
    pub name: String,
    /// Composant precis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
    /// Version emulee.
    pub emulated_version: String,
    /// Versions vulnerables.
    pub versions_vulnerable: Vec<String>,
    /// Versions corrigees.
    pub versions_fixed: Vec<String>,
}

/// Score CVSS 3.1.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cvss {
    /// Version du vecteur (`3.1`).
    pub version: String,
    /// Vecteur CVSS.
    pub vector: String,
    /// Score numerique.
    pub score: f64,
}

/// Auteur de la regle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorKind {
    /// Auteur humain.
    Human,
    /// Auteur agent.
    Agent,
}

/// Provenance de la regle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    /// Type d'auteur.
    pub author_kind: AuthorKind,
    /// Nom de l'auteur.
    pub author: String,
    /// Skill generateur, s'il y en a un ; toujours avec `skill_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill: Option<String>,
    /// Version du skill ; toujours avec `skill`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill_version: Option<String>,
    /// Modele generateur (obligatoire pour un agent, impose par le schema).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Date de generation.
    pub generated_at: String,
}

/// Nature d'une source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// NVD.
    Nvd,
    /// CNA.
    Cna,
    /// Avis editeur.
    Vendor,
    /// Avis de securite.
    Advisory,
    /// Correctif.
    Patch,
    /// Preuve de concept publique.
    Poc,
    /// Autre.
    Other,
}

/// Source citee par le manifeste.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSource {
    /// URL HTTPS.
    pub url: String,
    /// Date de consultation.
    pub retrieved_at: String,
    /// Nature de la source.
    pub kind: SourceKind,
}

/// Niveau de fidelite revendique par la regle (la revendication verifiee
/// appartient au rapport de calibration, ADR-0004).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FidelityTarget {
    /// Aucune fidelite revendiquee.
    NotClaimed,
    /// Surface automatisee.
    AutomatedSurface,
    /// Interaction manuelle.
    ManualInteraction,
    /// Exploit complet.
    CompleteExploit,
}

/// Fidelite revendiquee et ecarts connus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fidelity {
    /// Cible de fidelite.
    pub target: FidelityTarget,
    /// Ecarts connus documentes.
    pub known_gaps: Vec<String>,
}

/// Severite (manifeste, telemetrie, evenements).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Information.
    Info,
    /// Faible.
    Low,
    /// Moyenne.
    Medium,
    /// Elevee.
    High,
    /// Critique.
    Critical,
}

/// Categorie d'evenement (telemetrie, enveloppe).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    /// Attaque.
    Attack,
    /// Sonde.
    Probe,
    /// Erreur.
    Error,
    /// Information.
    Info,
}

// ---------------------------------------------------------------------------
// Surface et matchers
// ---------------------------------------------------------------------------

/// Protocole de surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceProtocol {
    /// HTTP.
    Http,
}

/// Transport de surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceTransport {
    /// Clair (pas de TLS en M0).
    Cleartext,
}

/// Surface exposee : protocole, transport et matchers nommes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Surface {
    /// Protocole (`http`).
    pub protocol: SurfaceProtocol,
    /// Transport (`cleartext`).
    pub transport: SurfaceTransport,
    /// Matchers nommes, tries par nom.
    pub matchers: BTreeMap<String, Matcher>,
}

/// Methode HTTP reconnue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HttpMethod {
    /// GET.
    Get,
    /// HEAD.
    Head,
    /// POST.
    Post,
    /// PUT.
    Put,
    /// DELETE.
    Delete,
    /// CONNECT.
    Connect,
    /// OPTIONS.
    Options,
    /// TRACE.
    Trace,
    /// PATCH.
    Patch,
}

impl HttpMethod {
    /// Forme textuelle de la methode.
    pub fn as_str(self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Head => "HEAD",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Delete => "DELETE",
            HttpMethod::Connect => "CONNECT",
            HttpMethod::Options => "OPTIONS",
            HttpMethod::Trace => "TRACE",
            HttpMethod::Patch => "PATCH",
        }
    }
}

/// Vue de correspondance (ADR-0001 D11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum View {
    /// Octets bruts.
    Raw,
    /// Decodage pourcent une passe.
    PctDecodedOnce,
    /// Decodage pourcent une passe puis retrait des segments point.
    PctDecodedNormalized,
}

/// Operateur de comparaison de chaine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StringOp {
    /// Egalite exacte.
    Equals,
    /// Prefixe.
    Prefix,
    /// Suffixe.
    Suffix,
    /// Contient (sensible a la casse).
    Contains,
    /// Ne contient pas.
    NotContains,
    /// Contient (ASCII insensible a la casse).
    Icontains,
}

/// Operateur de comparaison numerique.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NumOp {
    /// Inferieur ou egal.
    Lte,
    /// Superieur ou egal.
    Gte,
    /// Egal.
    Equals,
}

/// Predicat de correspondance (objet JSON a cle unique).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Matcher {
    /// Conjonction (1..16 enfants).
    All(Vec<Matcher>),
    /// Disjonction (1..16 enfants).
    Any(Vec<Matcher>),
    /// Negation.
    Not(Box<Matcher>),
    /// Methode HTTP dans une liste.
    Method(MethodOperand),
    /// Operande sur la cible brute (partie avant le premier `?`).
    Target(StringOperand),
    /// Longueur de la cible brute.
    TargetLen(NumericOperand),
    /// Operande sur la requete (partie apres le premier `?`).
    Query(StringOperand),
    /// Operande sur un en-tete (valeurs rognees, jointes par LF).
    Header(HeaderOperand),
    /// Nombre d'en-tetes recus.
    HeadersCount(NumericOperand),
    /// Operande sur le corps.
    Body(StringOperand),
    /// Longueur du corps.
    BodyLen(NumericOperand),
}

/// Operande `method` : liste de methodes acceptees.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MethodOperand {
    /// Methodes acceptees (`in`).
    #[serde(rename = "in")]
    pub methods: Vec<HttpMethod>,
}

/// Operande de chaine : vue, operateur, valeur.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StringOperand {
    /// Vue appliquee au composant.
    pub view: View,
    /// Operateur de comparaison.
    pub op: StringOp,
    /// Valeur comparee.
    pub value: String,
}

/// Operande numerique : operateur, valeur entiere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NumericOperand {
    /// Operateur de comparaison.
    pub op: NumOp,
    /// Valeur comparee.
    pub value: u64,
}

/// Operande d'en-tete : nom, operateur, valeur.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderOperand {
    /// Nom d'en-tete en minuscules.
    pub name: String,
    /// Operateur de comparaison.
    pub op: StringOp,
    /// Valeur comparee.
    pub value: String,
}

// ---------------------------------------------------------------------------
// Comportement : FSM, reponses, transitions
// ---------------------------------------------------------------------------

/// Comportement emule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Behavior {
    /// Etats de la FSM (1..16).
    pub states: Vec<String>,
    /// Etat initial.
    pub initial_state: String,
    /// Reponses nommees (`R-...`).
    pub responses: BTreeMap<String, Response>,
    /// Transitions ordonnees (1..32), evaluees dans l'ordre.
    pub transitions: Vec<Transition>,
    /// Repli lorsqu'aucune transition ne correspond.
    pub fallback: Fallback,
}

/// Transition de la FSM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    /// Identifiant (`T-xxx`).
    pub id: String,
    /// Etat source.
    pub from: String,
    /// Nom du matcher conditionnel.
    pub when: String,
    /// Identifiants d'evenements emis (`EV-xxx`).
    pub emit: Vec<String>,
    /// Identifiant de reponse (`R-...`).
    pub respond: String,
    /// Etat suivant.
    pub next: String,
}

/// Repli lorsqu'aucune transition ne correspond.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fallback {
    /// Identifiants d'evenements emis.
    pub emit: Vec<String>,
    /// Identifiant de reponse.
    pub respond: String,
}

/// En-tete HTTP nomme/valeur.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    /// Nom de l'en-tete.
    pub name: String,
    /// Valeur de l'en-tete.
    pub value: String,
}

/// Modificateur de delai d'une reponse (`delay_ms`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelayMs {
    /// Borne basse en millisecondes.
    pub min: u64,
    /// Borne haute en millisecondes.
    pub max: u64,
}

/// Corps d'une reponse statique.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StaticBody {
    /// Texte en ligne (UTF-8).
    Inline(String),
    /// Octets en base64 standard avec remplissage.
    Base64(String),
    /// Corps vide.
    Empty,
}

impl StaticBody {
    /// Texte en ligne, si le corps est de forme `inline`.
    pub fn as_inline(&self) -> Option<&str> {
        match self {
            StaticBody::Inline(text) => Some(text),
            StaticBody::Base64(_) | StaticBody::Empty => None,
        }
    }
}

impl Serialize for StaticBody {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(1))?;
        match self {
            StaticBody::Inline(text) => map.serialize_entry("inline", text)?,
            StaticBody::Base64(encoded) => map.serialize_entry("base64", encoded)?,
            StaticBody::Empty => map.serialize_entry("empty", &true)?,
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for StaticBody {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BodyVisitor;

        impl<'de> Visitor<'de> for BodyVisitor {
            type Value = StaticBody;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("un objet {inline | base64 | empty}")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let key: String = map
                    .next_key()?
                    .ok_or_else(|| de::Error::custom("corps statique vide"))?;
                let body = match key.as_str() {
                    "inline" => StaticBody::Inline(map.next_value()?),
                    "base64" => StaticBody::Base64(map.next_value()?),
                    "empty" => {
                        let _: IgnoredAny = map.next_value()?;
                        StaticBody::Empty
                    }
                    other => {
                        return Err(de::Error::unknown_field(
                            other,
                            &["inline", "base64", "empty"],
                        ));
                    }
                };
                if map.next_key::<IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("cle surnumeraire dans le corps statique"));
                }
                Ok(body)
            }
        }

        deserializer.deserialize_map(BodyVisitor)
    }
}

/// Encodage d'une liaison de gabarit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingEncode {
    /// Echappement HTML.
    Html,
    /// Texte brut.
    Text,
    /// Contenu de chaine JSON (sans guillemets).
    JsonString,
    /// Encodage pourcent RFC 3986.
    Percent,
}

/// Liaison d'un placeholder de gabarit vers une capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateBinding {
    /// Identifiant du selecteur de capture.
    pub capture: String,
    /// Encodage applique a la valeur.
    pub encode: BindingEncode,
}

/// Operateur de correspondance d'une table (`match: "exact"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TableMatch {
    /// Egalite exacte de la cle.
    Exact,
}

/// Entree d'une reponse table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableEntry {
    /// Cle attendue.
    pub key: String,
    /// Reponse associee (statique ou gabarit).
    pub response: Response,
}

/// Reponse emulee (union etiquetee par `type`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    /// Reponse statique.
    Static {
        /// Statut HTTP (200..599).
        status: u16,
        /// En-tetes specifiques (ajoutes apres les en-tetes par defaut).
        headers: Vec<Header>,
        /// Corps.
        body: StaticBody,
        /// Delai optionnel.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delay_ms: Option<DelayMs>,
    },
    /// Reponse gabarit.
    Template {
        /// Statut HTTP.
        status: u16,
        /// En-tetes specifiques.
        headers: Vec<Header>,
        /// Gabarit de corps (`{{nom}}`).
        body_template: String,
        /// Liaisons des placeholders vers les captures.
        bindings: BTreeMap<String, TemplateBinding>,
        /// Delai optionnel.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delay_ms: Option<DelayMs>,
    },
    /// Reponse table indexee par une capture.
    Table {
        /// Capture cle.
        key_capture: String,
        /// Mode de correspondance (`exact`).
        #[serde(rename = "match")]
        match_kind: TableMatch,
        /// Entrees ordonnees (premiere correspondance gagnante).
        entries: Vec<TableEntry>,
        /// Reponse par defaut.
        default: Box<Response>,
        /// Delai optionnel.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delay_ms: Option<DelayMs>,
    },
    /// Page d'erreur du profil d'empreinte.
    ErrorPage {
        /// Statut de la page (400, 403, 404, 405, 431, 500, 501, 505).
        status: u16,
        /// Delai optionnel.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delay_ms: Option<DelayMs>,
    },
}

impl Response {
    /// Delai declare par cette reponse, s'il existe.
    pub fn delay_ms(&self) -> Option<&DelayMs> {
        match self {
            Response::Static { delay_ms, .. }
            | Response::Template { delay_ms, .. }
            | Response::Table { delay_ms, .. }
            | Response::ErrorPage { delay_ms, .. } => delay_ms.as_ref(),
        }
    }
}

// ---------------------------------------------------------------------------
// Empreinte
// ---------------------------------------------------------------------------

/// Page d'erreur du profil d'empreinte (`{{env.hostname}}`, `{{env.port}}` seuls autorises).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorPage {
    /// Type de contenu.
    pub content_type: String,
    /// Gabarit de corps.
    pub body_template: String,
}

/// Ressource par defaut servie par l'empreinte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultResource {
    /// Chemin (`/...`).
    pub path: String,
    /// Type de contenu.
    pub content_type: String,
    /// Corps de la ressource.
    pub body: StaticBody,
}

/// Empreinte du produit et de la version emules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fingerprint {
    /// En-tete `Server`.
    pub server_header: String,
    /// En-tetes par defaut ajoutes a toute reponse.
    pub default_headers: Vec<Header>,
    /// Methodes autorisees.
    pub allowed_methods: Vec<HttpMethod>,
    /// Pages d'erreur par statut (`"400"`, `"403"`, ...).
    pub error_pages: BTreeMap<String, ErrorPage>,
    /// Chaines de version.
    pub version_strings: Vec<String>,
    /// Ressources par defaut.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_resources: Option<Vec<DefaultResource>>,
}

// ---------------------------------------------------------------------------
// Capture
// ---------------------------------------------------------------------------

/// Source d'un selecteur de capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureFrom {
    /// En-tete nomme (valeurs rognees, jointes par LF).
    Header,
    /// Methode HTTP.
    Method,
    /// Cible brute (avant `?`).
    Target,
    /// Requete (apres `?`).
    Query,
    /// Corps.
    Body,
}

/// Encodage de capture cote regle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureEncoding {
    /// Texte UTF-8 avec remplacement des sequences invalides.
    Utf8Lossy,
    /// Base64url sans remplissage dans l'enveloppe (`base64` dans le schema de regle).
    #[serde(alias = "base64url")]
    Base64,
}

impl CaptureEncoding {
    /// Nom d'encodage de l'enveloppe d'evenement (ADR-0005 D11).
    pub fn event_name(self) -> &'static str {
        match self {
            CaptureEncoding::Utf8Lossy => "utf8_lossy",
            CaptureEncoding::Base64 => "base64url",
        }
    }
}

/// Selecteur de capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureSelector {
    /// Identifiant du selecteur.
    pub id: String,
    /// Source.
    pub from: CaptureFrom,
    /// Vue appliquee aux sources `target`, `query`, `body` (obligatoire pour elles).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<View>,
    /// Nom d'en-tete (sources `header` uniquement).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Encodage de la valeur stockee.
    pub encoding: CaptureEncoding,
    /// Borne de stockage de cette projection (1..2048).
    pub max_bytes: u64,
}

// ---------------------------------------------------------------------------
// Telemetrie
// ---------------------------------------------------------------------------

/// Technique MITRE ATT&CK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttackTechnique {
    /// Framework (`mitre_attack`).
    pub framework: String,
    /// Identifiant de technique (`Txxxx` ou `Txxxx.yyy`).
    pub technique: String,
}

/// Type d'evenement de regle declare.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryEvent {
    /// Identifiant (`EV-xxx`).
    pub id: String,
    /// Type d'evenement (`wt.<domaine>.<action>`).
    #[serde(rename = "type")]
    pub event_type: String,
    /// Categorie.
    pub category: EventCategory,
    /// Severite.
    pub severity: Severity,
    /// Techniques ATT&CK.
    #[serde(default)]
    pub attack: Vec<AttackTechnique>,
    /// Champs captures exposes dans l'evenement.
    pub fields: Vec<String>,
}

/// Telemetrie de la regle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Telemetry {
    /// Types d'evenements.
    pub events: Vec<TelemetryEvent>,
}

// ---------------------------------------------------------------------------
// Engagement
// ---------------------------------------------------------------------------

/// Budgets du tarpit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tarpit {
    /// Budget par requete (0..5000 ms).
    pub per_request_budget_ms: u64,
    /// Budget par session (0..60000 ms).
    pub per_session_budget_ms: u64,
}

/// Canari embarque.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Canary {
    /// Reference du canari (`WT-C-xxxx`).
    pub canary_ref: String,
}

/// Profil d'engagement (valide par le gate, sans effet runtime en M0 hors
/// plafond de delai par requete).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Engagement {
    /// Budgets du tarpit.
    pub tarpit: Tarpit,
    /// Canaris embarques.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canaries: Option<Vec<Canary>>,
}

// ---------------------------------------------------------------------------
// Surete
// ---------------------------------------------------------------------------

/// Limites explicites de la regle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Taille maximale de la requete brute.
    pub max_request_bytes: u64,
    /// Taille maximale des composants soumis a correspondance.
    pub max_match_bytes: u64,
    /// Nombre maximal d'en-tetes.
    pub max_header_count: u64,
    /// Taille maximale d'une valeur d'en-tete.
    pub max_header_value_bytes: u64,
    /// Taille maximale du corps.
    pub max_body_bytes: u64,
    /// Taille maximale d'une projection de capture.
    pub max_capture_bytes: u64,
    /// Budget maximal de captures par evenement.
    pub max_capture_budget_bytes: u64,
    /// Taille maximale d'une ligne d'evenement.
    pub max_event_bytes: u64,
    /// Taille maximale d'une reponse.
    pub max_response_bytes: u64,
    /// Delai maximal (ms).
    pub max_delay_ms: u64,
    /// Nombre maximal de requetes par session.
    pub max_requests_per_session: u64,
    /// Duree maximale d'une session (ms).
    pub max_session_duration_ms: u64,
}

/// Surete de la regle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Safety {
    /// Limites.
    pub limits: Limits,
    /// En-tetes ignores par la correspondance et la capture.
    #[serde(default)]
    pub ignored_headers: Vec<String>,
}

// ---------------------------------------------------------------------------
// Tests embarques
// ---------------------------------------------------------------------------

/// Nature d'un test embarque.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestKind {
    /// HappyPath.
    HappyPath,
    /// ErrorPath.
    ErrorPath,
    /// Boundaries.
    Boundaries,
    /// Empreinte.
    Fingerprint,
}

/// Paire nom/valeur d'en-tete (tableau JSON de deux chaines).
pub type HeaderPair = (String, String);

/// Requete structuree d'un test embarque.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StructuredRequest {
    /// Methode.
    pub method: String,
    /// Cible brute.
    pub target: String,
    /// Version HTTP (`HTTP/1.1`).
    pub http_version: String,
    /// En-tetes ordonnes.
    pub headers: Vec<HeaderPair>,
    /// Corps en base64 standard avec remplissage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_b64: Option<String>,
}

/// Requete brute d'un test embarque (cas malformes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRequest {
    /// Octets bruts en base64 standard avec remplissage.
    pub raw_b64: String,
}

/// Requete d'un test embarque : structuree ou brute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TestRequest {
    /// Requete structuree.
    Structured(StructuredRequest),
    /// Requete brute.
    Raw(RawRequest),
}

/// Reponse attendue d'un test embarque.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedResponse {
    /// Statut attendu.
    pub status: u16,
    /// En-tetes devant etre presents (nom/valeur).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers_contain: Option<Vec<HeaderPair>>,
    /// Liste exacte d'en-tetes attendue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers_exact: Option<Vec<HeaderPair>>,
    /// Sous-chaines attendues dans le corps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_contains: Option<Vec<String>>,
    /// Corps exact attendu.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_equals: Option<String>,
    /// SHA-256 attendu du corps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_sha256: Option<String>,
}

/// Evenement attendu d'un test embarque.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedEvent {
    /// Type d'evenement.
    #[serde(rename = "type")]
    pub event_type: String,
    /// Nombre attendu d'occurrences.
    pub count: u64,
    /// Champs attendus (valeurs textuelles).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<BTreeMap<String, String>>,
}

/// Attentes d'un test embarque.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestExpect {
    /// Reponse attendue.
    pub response: ExpectedResponse,
    /// Evenements attendus.
    pub events: Vec<ExpectedEvent>,
}

/// Couverture declaree d'un test embarque.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestCovers {
    /// Matchers couverts.
    pub matchers: Vec<String>,
    /// Transitions couvertes.
    pub transitions: Vec<String>,
    /// Reponses couvertes.
    pub responses: Vec<String>,
}

/// Test embarque dans le paquet de regle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleTest {
    /// Identifiant (`HP-xxx`, `EP-xxx`, `BD-xxx`, `FP-xxx`).
    pub id: String,
    /// Nature.
    pub kind: TestKind,
    /// Description.
    pub description: String,
    /// Requete.
    pub request: TestRequest,
    /// Attentes.
    pub expect: TestExpect,
    /// Couverture.
    pub covers: TestCovers,
    /// Empreinte SHA-256 des fixtures du test (chaine hexadecimale minuscule de 64 caracteres, validee par le schema et le gate).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_sha256: Option<String>,
}
