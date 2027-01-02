//! Recepteur d'evenements (ADR-0012). Premiere etape : reception et stockage,
//! sans TLS, sur une socket Unix de test. Ni authentification, ni scellement,
//! ni effacement : ne recoit que des donnees synthetiques.

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]

pub mod config;
#[cfg(unix)]
pub mod server;
pub mod store;

#[cfg(test)]
mod tests;
