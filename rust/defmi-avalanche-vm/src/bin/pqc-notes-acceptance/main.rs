//! Acceptance of post-quantum notes on a live five-validator PQC-on network.
//!
//! Every transaction is first applied to a local copy of the state, then submitted to one
//! validator and awaited on all five: their receipts and state roots must equal the local
//! ones. A transaction that must be refused is refused by the local copy first, then
//! awaited on all five as an explicit rejection that leaves every root where it was.

use std::{collections::BTreeMap, env, fs, path::Path, process::ExitCode};

use defmi::governance::public_development_keys_for_policy;
use defmi_avalanche_vm::genesis::{CommitteeConfig, GenesisConfig, MemberConfig};
use serde::Deserialize;
use zkfmi_crypto::{
    mode::{DeploymentCryptoPolicy, PqcMode},
    suite::Version,
};

mod harness;
mod live;
mod scenario;

const USAGE: &str = "usage:
  pqc-notes-acceptance genesis-config --deployment-id ID --out FILE
  pqc-notes-acceptance run --config FILE --out FILE";

/// The committee of every run: three of the seven public development keys.
const THRESHOLD: u16 = 3;
const EPOCH: u64 = 1;

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Config {
    chain_id: String,
    node_uris: Vec<String>,
    deployment_id: String,
    acceptance_timeout_seconds: u64,
    rejection_timeout_seconds: u64,
    poll_interval_millis: u64,
    outage: Outage,
}

/// One validator that is stopped while a proof is uploaded and then started again.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Outage {
    /// Position of that validator in `node_uris`.
    validator: usize,
    /// Commands, each a program and its arguments, that stop it.
    stop: Vec<Vec<String>>,
    /// Commands that start it again.
    start: Vec<Vec<String>>,
}

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let result = match arguments.split_first() {
        Some((command, rest)) if command == "genesis-config" => {
            flags(rest, ["--deployment-id", "--out"])
                .and_then(|[deployment_id, out]| genesis_config(deployment_id, Path::new(out)))
        }
        Some((command, rest)) if command == "run" => flags(rest, ["--config", "--out"])
            .and_then(|[config, out]| run(Path::new(config), Path::new(out))),
        _ => Err(USAGE.to_string()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("pqc-notes-acceptance: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The policy of a fresh PQC-on deployment.
fn policy(deployment_id: &str) -> DeploymentCryptoPolicy {
    DeploymentCryptoPolicy {
        version: Version::V1,
        deployment_id: deployment_id.to_string(),
        mode: PqcMode::On,
    }
}

/// The values of exactly the two named flags, in the order they are named.
fn flags<'a>(arguments: &'a [String], names: [&str; 2]) -> Result<[&'a str; 2], String> {
    let given: BTreeMap<&str, &str> = arguments
        .chunks(2)
        .filter_map(|pair| Some((pair.first()?.as_str(), pair.get(1)?.as_str())))
        .collect();
    match (given.get(names[0]), given.get(names[1])) {
        (Some(first), Some(second)) if arguments.len() == 4 => Ok([first, second]),
        _ => Err(USAGE.to_string()),
    }
}

/// Writes the genesis configuration of a fresh PQC-on deployment governed by the public
/// development keys, which are hybrid under that policy.
fn genesis_config(deployment_id: &str, out: &Path) -> Result<(), String> {
    let policy = policy(deployment_id);
    let members = public_development_keys_for_policy(&policy)?
        .into_iter()
        .map(|(node_id, signer)| MemberConfig {
            node_id,
            key: signer.verifying_key(),
        })
        .collect();
    let config = GenesisConfig {
        timestamp: 0,
        committee: CommitteeConfig {
            epoch: EPOCH,
            threshold: THRESHOLD,
            members,
        },
        deployment_crypto_policy: Some(policy),
    };
    let encoded = serde_json::to_vec_pretty(&config).map_err(|error| error.to_string())?;
    config.into_genesis()?;
    fs::write(out, encoded).map_err(|error| format!("{}: {error}", out.display()))
}

fn run(config: &Path, out: &Path) -> Result<(), String> {
    let raw = fs::read(config).map_err(|error| format!("{}: {error}", config.display()))?;
    let config: Config = serde_json::from_slice(&raw).map_err(|error| error.to_string())?;
    let (evidence, outcome) = scenario::run(&config);
    let encoded = serde_json::to_vec_pretty(&evidence).map_err(|error| error.to_string())?;
    fs::write(out, encoded).map_err(|error| format!("{}: {error}", out.display()))?;
    outcome
}
