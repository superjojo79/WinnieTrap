//! Passerelle de validation (`wt`) : schema, semantique, profils, execution
//! des tests embarques, gate de mutation et controle de dependances.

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
        clippy::field_reassign_with_default,
        clippy::similar_names,
        clippy::too_many_arguments,
        clippy::doc_markdown,
        clippy::missing_panics_doc
    )
)]

#[cfg(test)]
mod tests;

pub mod corpus;
pub mod deps;
pub mod error;
pub mod execute;
pub mod fixtures;
pub mod json_strict;
pub mod mutation;
pub mod mutation_diff;
pub mod profile;
pub mod schema;
pub mod semantic;
pub mod validate;

pub use error::{Diagnostic, GateError};
