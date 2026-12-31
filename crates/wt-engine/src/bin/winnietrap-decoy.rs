//! Binaire `winnietrap-decoy` : leurre HTTP en clair, evaluation de regle,
//! spool durable et client sink (ADR-0005 D7-D19).

use std::process::ExitCode;

use wt_engine::config::DecoyConfig;
use wt_engine::decoy::run_decoy;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = match DecoyConfig::from_args(&args) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("winnietrap-decoy: {error}");
            return ExitCode::from(2);
        }
    };
    if let Err(error) = wt_engine::entropy::read_os_seed() {
        eprintln!("winnietrap-decoy: {error}");
        return ExitCode::from(2);
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(config.worker_threads)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("winnietrap-decoy: runtime tokio indisponible: {error}");
            return ExitCode::from(1);
        }
    };
    match runtime.block_on(run_decoy(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("winnietrap-decoy: {error}");
            ExitCode::from(1)
        }
    }
}
