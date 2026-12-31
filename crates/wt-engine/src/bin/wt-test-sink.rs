//! Binaire `wt-test-sink` : sink de test local M0 (ingestion Unix socket,
//! NDJSON durable, interface de sante TCP en lecture seule).

use std::process::ExitCode;

use wt_engine::config::SinkConfig;
use wt_engine::sink::run_sink;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = match SinkConfig::from_args(&args) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("wt-test-sink: {error}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("wt-test-sink: runtime tokio indisponible: {error}");
            return ExitCode::from(1);
        }
    };
    match runtime.block_on(run_sink(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("wt-test-sink: {error}");
            ExitCode::from(1)
        }
    }
}
