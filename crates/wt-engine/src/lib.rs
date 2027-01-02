//! Moteur d'execution WinnieTrap (ADR-0002 D11, ADR-0005 D14-D19, ADR-0004).
//!
//! Le crate fournit deux binaires :
//! - `winnietrap-decoy` : leurre HTTP en clair, evaluation `wt-core`, spool
//!   durable par thread d'E/S dedie et client sink HTTP/1.1 sur socket Unix ;
//! - `wt-test-sink` : sink de test local (ingestion HTTP/1.1 sur socket Unix,
//!   validation schema/registre/chaine, fichier NDJSON durable et interface de
//!   sante en lecture seule).
//!
//! Contraintes structurelles : aucun `unsafe`, aucun `unwrap`/`expect` en
//! production, aucun acces fichier du spool depuis les taches tokio, aucune
//! dependance hors ADR-0002 D22/D23.

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::float_cmp,
        clippy::too_many_lines,
        clippy::cast_possible_truncation,
        clippy::cast_lossless,
        clippy::cast_sign_loss,
        clippy::uninlined_format_args,
        clippy::manual_let_else,
        clippy::match_same_arms,
        clippy::items_after_statements,
        clippy::needless_range_loop,
        clippy::redundant_clone,
        clippy::similar_names,
        clippy::too_many_arguments,
        clippy::doc_markdown,
        clippy::missing_panics_doc,
        clippy::unused_async
    )
)]

pub mod admission;
pub mod backend;
pub mod clock;
pub mod config;
pub mod decoy;
pub mod engine;
pub mod entropy;
pub mod error;
pub mod http_wire;
pub mod schema;
pub mod sink;
pub mod sink_client;
pub mod sink_store;
pub mod spool;
pub mod tfo;

pub use error::{EngineError, Result};
