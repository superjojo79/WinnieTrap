//! Reception d'un flux d'evenements : integrite, chaine, deduplication et
//! coherence de session (ADR-0005 D14 et D17, ADR-0012 D9). Partage par le
//! sink de test et le recepteur ; le stockage reste a l'appelant.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::contract::{EventContract, ValidatedEvent};
use crate::events::{EventEnvelope, INITIAL_PREV_HASH_HEX, envelope_hash};
use crate::events_v2::{EVENT_SCHEMA_VERSION_V2, verify_v2};
use crate::hash::hex_lower;

/// Version du contrat d'accuse.
pub const SINK_ACK_SCHEMA: &str = "wt.sink.ack/0.1";

/// Accuse de reception unique emis par le sink apres ecriture durable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkAck {
    /// Version du contrat d'accuse.
    pub schema_version: String,
    /// Flux accuse.
    pub stream_id: String,
    /// Derniere sequence durablement acceptee.
    pub through_seq: u64,
    /// Nombre d'evenements nouvellement acceptes dans ce lot.
    pub accepted: u64,
}

impl SinkAck {
    /// Construit un accuse conforme `wt.sink.ack/0.1`.
    pub fn new(stream_id: String, through_seq: u64, accepted: u64) -> Self {
        Self {
            schema_version: SINK_ACK_SCHEMA.to_owned(),
            stream_id,
            through_seq,
            accepted,
        }
    }

    /// Serialisation JSON compacte.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            format!(
                "{{\"schema_version\":\"{SINK_ACK_SCHEMA}\",\"stream_id\":\"\",\"through_seq\":0,\"accepted\":0}}"
            )
        })
    }
}

/// Regles connues : couples (identifiant, version).
pub type KnownRules = BTreeSet<(String, String)>;

/// Refus d'un corps de lot avant examen des evenements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchError {
    /// Corps malforme ; code sans donnee attaquant.
    Invalid(&'static str),
    /// Trop d'evenements.
    TooMany,
}

/// Decoupe un corps NDJSON termine par un saut de ligne, borne a `max_events`.
pub fn split_batch(body: &[u8], max_events: usize) -> Result<Vec<&str>, BatchError> {
    let invalid = BatchError::Invalid;
    let text = std::str::from_utf8(body).map_err(|_| invalid("utf8 invalide"))?;
    let Some(without_trailer) = text.strip_suffix('\n') else {
        return Err(invalid("lot sans saut de ligne final"));
    };
    if without_trailer.is_empty() {
        return Err(invalid("lot vide"));
    }
    let mut lines = Vec::new();
    for raw in without_trailer.split('\n') {
        if raw.is_empty() {
            return Err(invalid("ligne vide dans le lot"));
        }
        if raw.contains('\r') {
            return Err(invalid("retour chariot interdit"));
        }
        if lines.len() >= max_events {
            return Err(BatchError::TooMany);
        }
        lines.push(raw);
    }
    Ok(lines)
}

/// Controle complet d'une ligne seule : schema, registre, regle connue,
/// empreinte d'enveloppe ou engagements. `rules` vaut `None` a la relecture :
/// une regle mise a jour ne doit pas invalider l'historique.
pub fn check_event(
    contract: &EventContract,
    rules: Option<&KnownRules>,
    line: &str,
) -> Result<ValidatedEvent, &'static str> {
    let validated = contract
        .validate_line(line)
        .map_err(|_| "schema ou registre invalide")?;
    let envelope = &validated.envelope;
    if let (Some(rules), Some(rule)) = (rules, envelope.rule.as_ref()) {
        let key = (rule.id.clone(), rule.version.clone());
        if !rules.contains(&key) {
            return Err("regle inconnue");
        }
    }
    if envelope.schema_version == EVENT_SCHEMA_VERSION_V2 {
        verify_v2(&validated.value)?;
    } else {
        let typed: EventEnvelope = serde_json::from_value(validated.value.clone())
            .map_err(|_| "version d'enveloppe non supportee")?;
        let digest = envelope_hash(&typed).map_err(|_| "canonicalisation impossible")?;
        if hex_lower(&digest) != typed.integrity.hash {
            return Err("hash d'enveloppe incoherent");
        }
    }
    Ok(validated)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredEvent {
    event_id: String,
    hash: String,
}

#[derive(Debug, Default)]
struct StreamState {
    through_seq: u64,
    events: BTreeMap<u64, StoredEvent>,
    version: Option<String>,
    sessions: BTreeMap<String, SessionTrack>,
}

/// Faits d'une session `wt.event/0.2` que ses evenements suivants respectent.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionTrack {
    ip: Option<Value>,
    port: Option<Value>,
    accepted_at: Option<Value>,
    request_index: u64,
    occurred_at: Option<Value>,
}

impl StreamState {
    /// Refuse un flux qui melange les versions, ou une session dont la source
    /// ou l'acceptation change, ou dont le rang de requete recule. Plusieurs
    /// evenements d'une meme requete partagent son rang et son instant.
    fn admit(&mut self, base: Option<&Self>, event: &ValidatedEvent) -> Result<(), &'static str> {
        let version = &event.envelope.schema_version;
        if self.version.get_or_insert_with(|| version.clone()) != version {
            return Err("versions d'enveloppe melangees dans un flux");
        }
        let Some(id) = event.value.get("session_id").and_then(Value::as_str) else {
            return Ok(());
        };
        let track = SessionTrack {
            ip: event.value.pointer("/source/ip").cloned(),
            port: event.value.pointer("/source/port").cloned(),
            accepted_at: event
                .value
                .pointer("/transport_evidence/accepted_at")
                .cloned(),
            request_index: event
                .value
                .pointer("/transport_evidence/request_index")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            occurred_at: event.value.get("occurred_at").cloned(),
        };
        let previous = self
            .sessions
            .get(id)
            .or_else(|| base.and_then(|base| base.sessions.get(id)));
        if let Some(previous) = previous
            && (previous.ip != track.ip
                || previous.port != track.port
                || previous.accepted_at != track.accepted_at
                || track.request_index < previous.request_index
                // Les evenements d'une meme requete partagent son instant.
                || (track.request_index == previous.request_index
                    && track.occurred_at != previous.occurred_at))
        {
            return Err("session incoherente");
        }
        self.sessions.insert(id.to_owned(), track);
        Ok(())
    }

    /// Ce qu'un lot ajoute a un flux : reprend sa position, sans copier son
    /// historique.
    fn delta(base: Option<&Self>) -> Self {
        Self {
            through_seq: base.map_or(0, |base| base.through_seq),
            version: base.and_then(|base| base.version.clone()),
            ..Self::default()
        }
    }

    fn event<'a>(&'a self, base: Option<&'a Self>, sequence: u64) -> Option<&'a StoredEvent> {
        self.events
            .get(&sequence)
            .or_else(|| base.and_then(|base| base.events.get(&sequence)))
    }

    fn merge(&mut self, delta: Self) {
        self.through_seq = delta.through_seq;
        self.version = delta.version;
        self.events.extend(delta.events);
        self.sessions.extend(delta.sessions);
    }

    /// Ajoute au delta l'evenement suivant du flux. Rend `false` si
    /// l'evenement est deja acquis a l'identique.
    fn append(
        &mut self,
        base: Option<&Self>,
        event: &ValidatedEvent,
    ) -> Result<bool, &'static str> {
        let envelope = &event.envelope;
        let sequence = envelope.integrity.sequence;
        if sequence <= self.through_seq {
            let Some(stored) = self.event(base, sequence) else {
                return Err("sequence acquittee absente");
            };
            if stored.event_id != envelope.event_id || stored.hash != envelope.integrity.hash {
                return Err("evenement deja acquitte divergent");
            }
        } else if sequence != self.through_seq.saturating_add(1) {
            return Err("sequence non consecutive");
        }
        let Some(expected_prev) = self.expected_prev(base, sequence) else {
            return Err("predecesseur absent");
        };
        if envelope.integrity.prev_hash != expected_prev {
            return Err("prev_hash incoherent");
        }
        if sequence <= self.through_seq {
            return Ok(false);
        }
        self.admit(base, event)?;
        self.events.insert(
            sequence,
            StoredEvent {
                event_id: envelope.event_id.clone(),
                hash: envelope.integrity.hash.clone(),
            },
        );
        self.through_seq = sequence;
        Ok(true)
    }

    fn expected_prev(&self, base: Option<&Self>, sequence: u64) -> Option<String> {
        if sequence <= 1 {
            Some(INITIAL_PREV_HASH_HEX.to_owned())
        } else {
            self.event(base, sequence.saturating_sub(1))
                .map(|event| event.hash.clone())
        }
    }
}

/// Evenement nouveau d'un lot accepte, a ecrire dans l'ordre.
#[derive(Debug, Clone)]
pub struct NewLine {
    /// Ligne NDJSON recue, sans saut de ligne.
    pub line: String,
    /// Date d'occurrence declaree.
    pub occurred_at: String,
}

/// Lot verifie, pas encore acquis : `Chains::commit` apres ecriture durable.
#[derive(Debug)]
pub struct Plan {
    /// Flux du lot.
    pub stream_id: String,
    /// Derniere sequence du flux une fois le lot acquis.
    pub through_seq: u64,
    /// Evenements jamais vus.
    pub new_lines: Vec<NewLine>,
    state: StreamState,
    ids: Vec<String>,
}

impl Plan {
    /// Nombre d'evenements nouveaux.
    pub fn new_events(&self) -> u64 {
        u64::try_from(self.new_lines.len()).unwrap_or(u64::MAX)
    }
}

/// Etat des chaines recues.
#[derive(Debug, Default)]
pub struct Chains {
    streams: BTreeMap<String, StreamState>,
    seen_event_ids: BTreeSet<String>,
    accepted_events: u64,
}

impl Chains {
    /// Evenements acquis.
    pub fn accepted_events(&self) -> u64 {
        self.accepted_events
    }

    /// Flux connus.
    pub fn streams_count(&self) -> usize {
        self.streams.len()
    }

    /// Verifie un lot d'un seul flux sans rien modifier : tout ou rien. Un
    /// evenement deja acquis est accepte s'il est identique.
    pub fn plan(
        &self,
        contract: &EventContract,
        rules: &KnownRules,
        lines: &[&str],
    ) -> Result<Plan, &'static str> {
        self.examine(contract, Some(rules), lines)
    }

    fn examine(
        &self,
        contract: &EventContract,
        rules: Option<&KnownRules>,
        lines: &[&str],
    ) -> Result<Plan, &'static str> {
        let mut plan: Option<Plan> = None;
        let mut batch_ids = BTreeSet::new();
        for line in lines {
            let event = check_event(contract, rules, line)?;
            let stream_id = &event.envelope.integrity.stream_id;
            let plan = plan.get_or_insert_with(|| {
                let state = StreamState::delta(self.streams.get(stream_id));
                Plan {
                    stream_id: stream_id.clone(),
                    through_seq: state.through_seq,
                    new_lines: Vec::new(),
                    state,
                    ids: Vec::new(),
                }
            });
            if &plan.stream_id != stream_id {
                return Err("lot multi-flux");
            }
            let base = self.streams.get(stream_id);
            if !plan.state.append(base, &event)? {
                continue;
            }
            let event_id = &event.envelope.event_id;
            if self.seen_event_ids.contains(event_id) || !batch_ids.insert(event_id.clone()) {
                return Err("event_id duplique");
            }
            plan.through_seq = plan.state.through_seq;
            plan.ids.push(event_id.clone());
            plan.new_lines.push(NewLine {
                line: (*line).to_owned(),
                occurred_at: event
                    .value
                    .get("occurred_at")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            });
        }
        plan.ok_or("lot vide")
    }

    /// Acquiert un lot verifie, une fois ecrit.
    pub fn commit(&mut self, plan: Plan) {
        self.accepted_events = self.accepted_events.saturating_add(plan.new_events());
        self.seen_event_ids.extend(plan.ids);
        self.streams
            .entry(plan.stream_id)
            .or_default()
            .merge(plan.state);
    }

    /// Rejoue une ligne deja stockee, dans l'ordre de son flux. Une ligne
    /// repetee est une corruption.
    pub fn replay(&mut self, contract: &EventContract, line: &str) -> Result<(), &'static str> {
        let plan = self.examine(contract, None, &[line])?;
        if plan.new_lines.is_empty() {
            return Err("sequence non consecutive");
        }
        self.commit(plan);
        Ok(())
    }
}
