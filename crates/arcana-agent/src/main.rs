use std::process::ExitCode;
use std::sync::Arc;

use arcana_agent::baseline::FROZEN;
use arcana_agent::config::{self, Loaded};
use arcana_agent::delivery::Agent;
use arcana_agent::observe::Log;
use arcana_agent::queue::API_BASE;
use arcana_core::edge_config::EdgeConfig;
use tokio::signal::unix::{signal, SignalKind};

const USAGE: &str = "usage:
  arcana-agent run --config <agent.toml>
  arcana-agent validate [--config <agent.toml>] [--edge-config <edge.toml>]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["run", "--config", path] => run(path),
        ["validate", "--config", agent] => validate(Some(agent), None),
        ["validate", "--edge-config", edge] => validate(None, Some(edge)),
        ["validate", "--config", agent, "--edge-config", edge] => validate(Some(agent), Some(edge)),
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))
}

fn load(path: &str) -> Result<config::Config, String> {
    let env = |name: &str| std::env::var(name).ok();
    let Loaded { config, warnings } = config::load(&read(path)?, &env, FROZEN)?;
    for warning in warnings {
        eprintln!("warning: {warning}");
    }
    Ok(config)
}

fn validate(agent: Option<&str>, edge: Option<&str>) -> Result<(), String> {
    if let Some(path) = edge {
        EdgeConfig::parse(&read(path)?)?;
        println!("edge configuration is valid");
    }
    if let Some(path) = agent {
        load(path)?;
        println!("agent configuration is valid");
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn run(path: &str) -> Result<(), String> {
    let config = load(path)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    if roots.is_empty() {
        return Err("the OS trust store holds no usable certificates".into());
    }
    let log = Log::new(Box::new(|line| println!("{line}")))?;
    let agent = Arc::new(Agent::new(config, API_BASE, roots, log)?);

    let listen = |kind| signal(kind).map_err(|_| "cannot install signal handlers".to_string());
    let (mut terminate, mut interrupt) = (
        listen(SignalKind::terminate())?,
        listen(SignalKind::interrupt())?,
    );
    let signaled = agent.clone();
    tokio::spawn(async move {
        for shutting_down in [false, true] {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
            if shutting_down {
                std::process::exit(1);
            }
            signaled.shut_down();
        }
    });
    agent.run().await;
    // Returning would wait for any DNS lookup still blocked beyond the drain deadline.
    std::process::exit(0);
}
