//! Binaire `wt-receiver` (ADR-0012).

use std::process::ExitCode;

fn run(arguments: &[String]) -> Result<(), String> {
    let config = wt_telemetry::config::parse(arguments)?;
    #[cfg(unix)]
    let result = wt_telemetry::server::run(config);
    #[cfg(not(unix))]
    let result = {
        drop(config);
        Err("wt-receiver requiert un systeme Unix".to_owned())
    };
    result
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
