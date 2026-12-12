//! Regenerate the explicitly PUBLIC local-development PQC-on governance trust anchor (QOMMGEN3).
//!
//! NEVER use this tool for production networks: it derives committee keys from
//! well-known public development seeds and requires `--allow-insecure-dev-keys`.
use zkfmi_crypto::{
    mode::{DeploymentCryptoPolicy, PqcMode},
    suite::Version,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut deployment_id = "zkfmi-pqc-dev".to_owned();
    let mut mode = PqcMode::On;
    let mut allow_insecure_dev_keys = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--deployment-id" if i + 1 < args.len() => {
                deployment_id = args[i + 1].clone();
                i += 2;
            }
            "--mode" if i + 1 < args.len() => {
                mode = match args[i + 1].as_str() {
                    "on" => PqcMode::On,
                    "off" => PqcMode::Off,
                    other => {
                        return Err(
                            format!("invalid mode '{other}'; expected 'on' or 'off'").into()
                        )
                    }
                };
                i += 2;
            }
            "--allow-insecure-dev-keys" => {
                allow_insecure_dev_keys = true;
                i += 1;
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }
    if !allow_insecure_dev_keys {
        return Err(
            "refusing to emit deterministic public-seed dev committee keys without --allow-insecure-dev-keys"
                .into(),
        );
    }
    let policy = DeploymentCryptoPolicy {
        version: Version::V1,
        deployment_id,
        mode,
    };
    policy.validate()?;
    let keys = defmi::governance::public_development_keys_for_policy(&policy)?;
    let config = serde_json::json!({
        "timestamp": 0,
        "deployment_crypto_policy": policy,
        "committee": {
            "epoch": 1, "threshold": 3,
            "members": keys.iter().map(|(node, key)| serde_json::json!({
                "nodeID": node, "key": key.verifying_key(),
            })).collect::<Vec<_>>(),
        },
    });
    println!("{}", serde_json::to_string_pretty(&config)?);
    Ok(())
}
