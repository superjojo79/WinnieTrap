//! Binaire `wt-receiver` (ADR-0012).

use std::process::ExitCode;

#[cfg(unix)]
fn run(arguments: &[String]) -> Result<(), String> {
    use std::sync::Arc;

    use tokio::sync::Mutex;
    use wt_telemetry::{config, server, store::Store};

    let config = config::parse(arguments)?;
    let store = Store::open(
        config.store,
        config::load_contract(&config.schema)?,
        config::load_rules(&config.rules)?,
    )?;
    eprintln!(
        "avertissement : sans authentification ni scellement, donnees synthetiques seulement ; {} evenements relus",
        store.accepted_events()
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(async {
        let listener = server::bind(&config.socket).map_err(|error| error.to_string())?;
        server::serve(listener, Arc::new(Mutex::new(store)))
            .await
            .map_err(|error| error.to_string())
    })
}

#[cfg(not(unix))]
fn run(_arguments: &[String]) -> Result<(), String> {
    Err("wt-receiver requiert un systeme Unix".to_owned())
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match run(&arguments) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("erreur : {message}\n{}", wt_telemetry::config::USAGE);
            ExitCode::FAILURE
        }
    }
}
