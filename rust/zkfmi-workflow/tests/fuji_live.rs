//! Opt-in live acceptance: unmodified AvalancheGo + standard VM + real Fuji USDC.
//! All business data and custody here are test-only. No mocked RPC or token.
use defmi::{
    avalanche::{AvalancheRpcClient, PublicEvmRpcClient},
    governance::GovernanceSigner,
};
use defmi_avalanche_vm::genesis::GenesisConfig;
use rand_core::RngCore;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    process::Command,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zkfmi_crypto::{
    backend::{Ed25519Signer, MlDsa65Signer},
    hybrid::signature::HybridSigner,
    key::{KeyId, KeyPurpose, KeyRecord, ParticipantId},
    mode::{DeploymentCryptoPolicy, PqcMode},
    suite::Version,
    traits::Signer,
};
use zkpi_defmi_sdk::{
    avalanche_assets::{AvalancheAssets, FUJI_RPC, FUJI_USDC},
    workflow::*,
};
fn save(path: impl AsRef<std::path::Path>, v: &impl serde::Serialize) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(&serde_json::to_vec_pretty(v).unwrap()).unwrap();
    f.sync_all().unwrap();
}
fn key(id: &str, purpose: KeyPurpose, now: u64) -> (HybridSigner, KeyRecord, String) {
    let mut seeds = zeroize::Zeroizing::new([0u8; 64]);
    rand_core::OsRng.fill_bytes(&mut *seeds);
    let signer = HybridSigner::new(
        Ed25519Signer::from_seed(&seeds[..32].try_into().unwrap()),
        MlDsa65Signer::from_seed(&seeds[32..].try_into().unwrap()),
    );
    let record = KeyRecord {
        participant_id: ParticipantId::new(id).unwrap(),
        key_id: KeyId::new(format!("fuji-{id}")).unwrap(),
        key_version: 1,
        suite: signer.suite(),
        purpose,
        public_key: signer.public_key(),
        not_before: now - 60,
        not_after: now + 86400,
        revoked_at: None,
        rotation_proof: None,
        dekyx_binding: None,
    };
    (signer, record, hex::encode(&*seeds))
}
#[test]
#[ignore = "requires explicit Fuji test wallet funding; broadcasts exactly 0.25 test USDC"]
fn standard_vm_fuji_payment_and_recovery() {
    assert_eq!(std::env::var("ZKFMI_LIVE_FUJI").unwrap(), "1");
    let dir = PathBuf::from(std::env::var("ZKFMI_LIVE_DIR").unwrap());
    fs::create_dir(&dir).unwrap();
    let bin = std::env::var("ZKFMI_WORKFLOW_BIN").unwrap();
    let vm = std::env::var("ZKFMI_VM_BIN").unwrap();
    let supervisor = std::env::var("ZKFMI_NETWORK_BIN").unwrap();
    let wallet = std::env::var("ZKFMI_FUJI_WALLET").unwrap();
    let cli = |args: &[&str]| -> Value {
        let o = Command::new(&bin)
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "CLI {}: {}",
            args[0],
            String::from_utf8_lossy(&o.stderr)
        );
        if o.stdout.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&o.stdout).unwrap()
        }
    };

    let payer = "0xed437a06bf5d86e3d437eb61e2a5fd2dee9dc766";
    let recipient = cli(&["wallet-create", "43113", "recipient.key.json"])["address"]
        .as_str()
        .unwrap()
        .to_owned();
    let assets = AvalancheAssets::new(FUJI_RPC).unwrap();
    eprintln!("Reading actual Fuji balances and asset identity");
    let before = assets.wallet_status(payer).unwrap();
    save(dir.join("payer-before.json"), &before);
    assert_eq!(before["chain_id"], 43113);
    assert!(
        before["usdc_base_units"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            >= 250000
    );
    let discovered = assets.discover(FUJI_USDC).unwrap();
    save(dir.join("asset.json"), &discovered);
    let asset = serde_json::from_value(discovered["asset"].clone()).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let policy = DeploymentCryptoPolicy {
        version: Version::V1,
        deployment_id: format!("fuji-acceptance-{now}"),
        mode: PqcMode::On,
    };
    let mut signers = BTreeMap::new();
    let mut members = vec![];
    for i in 0..3 {
        let id = format!("governor-{i}");
        let (s, k, _) = key(&id, KeyPurpose::Governance, now);
        members.push(json!({"nodeID":id,"key":k}));
        signers.insert(id, GovernanceSigner::new(s, k).unwrap());
    }
    let genesis_value = json!({"timestamp":now,"committee":{"epoch":1,"threshold":2,"members":members},"deployment_crypto_policy":policy});
    save(dir.join("genesis.json"), &genesis_value);
    let genesis: GenesisConfig = serde_json::from_value(genesis_value).unwrap();
    let genesis = genesis.into_genesis().unwrap();
    let mut actors = BTreeMap::new();
    for (id, entity, roles) in [
        ("a", "company-a", vec!["accounting", "treasury"]),
        ("b", "company-b", vec!["accounting", "treasury"]),
        ("adapter", "fuji-adapter", vec!["bank_adapter"]),
    ] {
        let (_, record, seed) = key(entity, KeyPurpose::Attestation, now);
        save(
            dir.join(format!("{id}.key.json")),
            &json!({"mode":"on","seeds":seed}),
        );
        actors.insert(
            id.to_owned(),
            Actor {
                entity: entity.into(),
                key: record,
                roles: roles.into_iter().map(str::to_owned).collect(),
            },
        );
    }
    let program = compile(
        include_str!("../../../examples/group-netting/workflow.json")
            .replace("jpy", "usd")
            .replace("bank-file", "avalanche-usdc")
            .as_bytes(),
    )
    .unwrap();
    let deployment = Deployment {
        domain: "fuji-netting".into(),
        crypto_policy: policy,
        program,
        entity_quorum: actors.values().map(|a| (a.entity.clone(), 1)).collect(),
        actors,
        token_rails: BTreeMap::from([(
            "avalanche-usdc".into(),
            TokenRail {
                asset,
                ledger_unit: "usd".into(),
                ledger_decimals: 2,
                entity_accounts: BTreeMap::from([
                    ("company-a".into(), payer.into()),
                    ("company-b".into(), recipient.clone()),
                ]),
            },
        )]),
    };
    save(dir.join("deployment.json"), &deployment);
    cli(&["check", "deployment.json"]);
    eprintln!("Starting standard VM five-validator network");
    let netlog = fs::File::create(dir.join("network.log")).unwrap();
    let mut network = Command::new(supervisor)
        .args([
            "--runner",
            "/usr/local/bin/avalanche-network-runner",
            "--avalanchego",
            "/usr/local/bin/avalanchego",
            "--vm",
            &vm,
            "--genesis-config",
            dir.join("genesis.json").to_str().unwrap(),
            "--state-root",
            dir.join("network").to_str().unwrap(),
            "--runner-port",
            "19978",
            "--runner-gateway-port",
            "19979",
            "--proxy-host",
            "127.0.0.1",
            "--proxy-port",
            "19980",
        ])
        .stdout(netlog.try_clone().unwrap())
        .stderr(netlog)
        .spawn()
        .unwrap();
    let endpoint = "http://127.0.0.1:19980/rpc";
    let rpc = AvalancheRpcClient::new(endpoint, Duration::from_secs(5), true).unwrap();
    let start = Instant::now();
    let info = loop {
        if let Ok(v) = rpc.call("defmivm.network", json!({})) {
            break v;
        }
        assert!(
            start.elapsed() < Duration::from_secs(300),
            "network not ready; inspect network.log"
        );
        assert!(
            network.try_wait().unwrap().is_none(),
            "network exited; inspect network.log"
        );
        std::thread::sleep(Duration::from_secs(1));
    };
    save(dir.join("network-info.json"), &info);
    eprintln!("Standard VM RPC ready; submitting governance-approved workflow");
    let authorizer = genesis
        .authorizer(info["chainID"].as_str().unwrap())
        .unwrap()
        .at(now);
    let before_root = rpc.call("defmivm.stateRoot", json!({})).unwrap();
    let root = hex::decode(before_root["stateRoot"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let statement =
        hex::decode(hash("zkfmi:workflow:configuration:v1", &("", &deployment)).unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    let approval = authorizer.approve(statement, root, &signers).unwrap();
    let params = json!({"application":"zkfmi.workflow.v1","configuration":deployment,"previousDeploymentDigest":"","expectedBeforeRoot":hex::encode(root),"approval":{"statement":hex::encode(approval.statement),"signerEpoch":approval.signer_epoch,"suite":approval.suite,"committeeDigest":hex::encode(approval.committee_digest),"domain":approval.domain,"beforeRoot":hex::encode(approval.before_root),"approvals":approval.approvals.iter().map(|a|json!({"nodeID":a.node_id,"signature":hex::encode(&a.signature)})).collect::<Vec<_>>()}});
    save(dir.join("configuration.json"), &params);
    save(
        dir.join("configuration-receipt.json"),
        &cli(&["configure", endpoint, "configuration.json"]),
    );
    let execute = |id: &str, case: &str, transition: &str, command: Value, who: &[&str]| {
        let op = format!("{id}.operation.json");
        let req = format!("{id}.request.json");
        save(
            dir.join(&op),
            &json!({"request_id":id,"case_id":case,"transition":transition,"inputs":{},"command":command}),
        );
        cli(&["prepare", endpoint, "deployment.json", &op, &req]);
        let mut previous = req;
        for actor in who {
            let next = format!("{id}.{actor}.signed.json");
            cli(&[
                "sign",
                "deployment.json",
                &previous,
                actor,
                &format!("{actor}.key.json"),
                &next,
            ]);
            previous = next;
        }
        eprintln!("Submitting workflow operation {id}");
        let result = cli(&["submit", endpoint, "deployment.json", &previous]);
        save(dir.join(format!("{id}.receipt.json")), &result);
        result
    };
    execute(
        "record-a",
        "claim-a",
        "record",
        json!({"kind":"record","obligation_id":"claim-a","debtor":"company-a","creditor":"company-b","unit":"usd","amount":75,"document_digest":hash("fuji-test-invoice",&"claim-a").unwrap()}),
        &["a", "b"],
    );
    execute(
        "record-b",
        "claim-b",
        "record",
        json!({"kind":"record","obligation_id":"claim-b","debtor":"company-b","creditor":"company-a","unit":"usd","amount":50,"document_digest":hash("fuji-test-invoice",&"claim-b").unwrap()}),
        &["a", "b"],
    );
    execute(
        "net",
        "cycle",
        "net",
        json!({"kind":"net","obligation_ids":["claim-a","claim-b"]}),
        &["a", "b"],
    );
    execute(
        "dispatch",
        "cycle",
        "dispatch",
        json!({"kind":"dispatch_tokens","valid_until":now+3600}),
        &["a"],
    );
    let batch = cli(&["query", endpoint, "fuji-netting", "batch", "cycle"]);
    save(dir.join("batch-dispatched.json"), &batch);
    let payment = batch["value"]["payments"][0]["id"].as_str().unwrap();
    assert_eq!(
        batch["value"]["payments"][0]["transfer"]["amount"],
        "250000"
    );
    cli(&[
        "payment-instruction",
        endpoint,
        "fuji-netting",
        "cycle",
        payment,
        "instruction.json",
    ]);
    save(
        dir.join("fees.json"),
        &json!({"gas_limit":150000,"max_fee_per_gas":100000000000u64,"max_priority_fee_per_gas":2000000000u64}),
    );
    let signed = cli(&[
        "sign-transfer",
        FUJI_RPC,
        "instruction.json",
        &wallet,
        "fees.json",
        "outbox.json",
    ]);
    save(dir.join("signed-identity.json"), &signed);
    let unbound = Command::new(&bin)
        .current_dir(&dir)
        .args([
            "broadcast-transfer",
            endpoint,
            "deployment.json",
            "cycle",
            payment,
            FUJI_RPC,
            "outbox.json",
        ])
        .output()
        .unwrap();
    assert!(!unbound.status.success());
    assert!(String::from_utf8_lossy(&unbound.stderr).contains("payer-bound"));
    save(
        dir.join("unbound-rejected.json"),
        &json!({"stderr":String::from_utf8_lossy(&unbound.stderr),"canonical_after":cli(&["query",endpoint,"fuji-netting","batch","cycle"])}),
    );
    assert_eq!(
        cli(&["query", endpoint, "fuji-netting", "batch", "cycle"]),
        batch
    );
    cli(&[
        "bind-transfer",
        endpoint,
        "deployment.json",
        "cycle",
        payment,
        "outbox.json",
        "bind",
        "bind-token",
        "bind.request.json",
    ]);
    cli(&[
        "sign",
        "deployment.json",
        "bind.request.json",
        "a",
        "a.key.json",
        "bind.signed.json",
    ]);
    save(
        dir.join("bind.receipt.json"),
        &cli(&["submit", endpoint, "deployment.json", "bind.signed.json"]),
    );
    eprintln!("Broadcasting payer-bound 0.25 test USDC transaction");
    save(
        dir.join("broadcast.json"),
        &cli(&[
            "broadcast-transfer",
            endpoint,
            "deployment.json",
            "cycle",
            payment,
            FUJI_RPC,
            "outbox.json",
        ]),
    );

    finish(&dir, &bin, endpoint);
    network.kill().unwrap();
    network.wait().unwrap();
}

/// Resume the exact persisted instruction and transaction; never creates or sends a transfer.
#[test]
#[ignore = "requires the existing standard VM network and a persisted Fuji transaction"]
fn resume_standard_vm_fuji_payment_and_recovery() {
    assert_eq!(std::env::var("ZKFMI_LIVE_FUJI").unwrap(), "1");
    let dir = PathBuf::from(std::env::var("ZKFMI_LIVE_DIR").unwrap());
    finish(
        &dir,
        &std::env::var("ZKFMI_WORKFLOW_BIN").unwrap(),
        "http://127.0.0.1:19980/rpc",
    );
}
fn finish(dir: &std::path::Path, bin: &str, endpoint: &str) {
    let read =
        |p: &str| -> Value { serde_json::from_slice(&fs::read(dir.join(p)).unwrap()).unwrap() };
    let cli = |args: &[&str]| -> Value {
        let o = Command::new(bin)
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "CLI {}: {}",
            args[0],
            String::from_utf8_lossy(&o.stderr)
        );
        if o.stdout.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&o.stdout).unwrap()
        }
    };
    let save_once = |name: &str, v: &Value| {
        if !dir.join(name).exists() {
            save(dir.join(name), v);
        }
    };
    let signed = read("signed-identity.json");
    let tx = signed["transaction_hash"].as_str().unwrap();
    let instruction = read("instruction.json");
    let payer = instruction["from"].as_str().unwrap();
    let recipient = instruction["to"].as_str().unwrap();
    let batch = cli(&["query", endpoint, "fuji-netting", "batch", "cycle"]);
    let payment = batch["value"]["payments"][0]["id"].as_str().unwrap();
    assert_eq!(batch["value"]["payments"][0]["transaction_hash"], tx);
    let assets = AvalancheAssets::new(FUJI_RPC).unwrap();
    let evm = PublicEvmRpcClient::new(FUJI_RPC, Duration::from_secs(15)).unwrap();
    let start = Instant::now();
    let receipt = loop {
        let r = evm.call("eth_getTransactionReceipt", json!([tx])).unwrap();
        if !r.is_null() {
            break r;
        }
        assert!(start.elapsed() < Duration::from_secs(120));
        std::thread::sleep(Duration::from_secs(1));
    };
    save_once("external-receipt.json", &receipt);
    let log = receipt["logs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| {
            l["address"]
                .as_str()
                .unwrap()
                .eq_ignore_ascii_case(FUJI_USDC)
                && l["topics"][0]
                    == "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
        })
        .unwrap();
    let index = u64::from_str_radix(
        log["logIndex"].as_str().unwrap().trim_start_matches("0x"),
        16,
    )
    .unwrap()
    .to_string();
    if !dir.join("result.request.json").exists() {
        eprintln!("Waiting for actual Fuji finality before preparing reconciliation");
        let start = Instant::now();
        loop {
            let output = Command::new(bin)
                .current_dir(dir)
                .args([
                    "reconcile-transfer",
                    endpoint,
                    "deployment.json",
                    "cycle",
                    payment,
                    FUJI_RPC,
                    tx,
                    &index,
                    "result",
                    "result",
                    "result.request.json",
                ])
                .output()
                .unwrap();
            if output.status.success() {
                break;
            }
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(
                error.contains("transaction is not finalized")
                    && start.elapsed() < Duration::from_secs(300),
                "reconcile-transfer: {error}"
            );
            std::thread::sleep(Duration::from_secs(5));
        }
    }
    if !dir.join("result.signed.json").exists() {
        cli(&[
            "sign",
            "deployment.json",
            "result.request.json",
            "adapter",
            "adapter.key.json",
            "result.signed.json",
        ]);
    }
    save_once(
        "result.receipt.json",
        &cli(&["submit", endpoint, "deployment.json", "result.signed.json"]),
    );
    if !dir.join("close.b.signed.json").exists() {
        save_once(
            "close.operation.json",
            &json!({"request_id":"close","case_id":"cycle","transition":"close","inputs":{},"command":{"kind":"close"}}),
        );
        if !dir.join("close.request.json").exists() {
            cli(&[
                "prepare",
                endpoint,
                "deployment.json",
                "close.operation.json",
                "close.request.json",
            ]);
        }
        if !dir.join("close.a.signed.json").exists() {
            cli(&[
                "sign",
                "deployment.json",
                "close.request.json",
                "a",
                "a.key.json",
                "close.a.signed.json",
            ]);
        }
        cli(&[
            "sign",
            "deployment.json",
            "close.a.signed.json",
            "b",
            "b.key.json",
            "close.b.signed.json",
        ]);
    }
    let completed = cli(&["submit", endpoint, "deployment.json", "close.b.signed.json"]);
    save_once("close.receipt.json", &completed);
    let final_batch = cli(&["query", endpoint, "fuji-netting", "batch", "cycle"]);
    assert_eq!(final_batch["value"]["closed"], true);
    save_once("batch-closed.json", &final_batch);
    let before = read("payer-before.json");
    let payer_after = assets.wallet_status(payer).unwrap();
    let recipient_after = assets.wallet_status(recipient).unwrap();
    assert_eq!(
        before["usdc_base_units"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            - payer_after["usdc_base_units"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap(),
        250000
    );
    assert_eq!(recipient_after["usdc_base_units"], "250000");
    save_once("payer-after.json", &payer_after);
    save_once("recipient-after.json", &recipient_after);
    let repeat = cli(&["submit", endpoint, "deployment.json", "result.signed.json"]);
    save_once("result-idempotent.json", &repeat);
    eprintln!("Payment closed; checking replay and validator restart");
    if !dir.join("restart.json").exists() {
        let restart = Command::new("/usr/local/bin/avalanche-network-runner")
            .args([
                "control",
                "restart-node",
                "node3",
                "--endpoint=localhost:19978",
                "--request-timeout=3m",
            ])
            .output()
            .unwrap();
        save_once(
            "restart.json",
            &json!({"success":restart.status.success(),"stdout":String::from_utf8_lossy(&restart.stdout),"stderr":String::from_utf8_lossy(&restart.stderr)}),
        );
        assert!(restart.status.success());
    } else {
        assert_eq!(read("restart.json")["success"], true);
    }
    let health = Command::new("/usr/local/bin/avalanche-network-runner")
        .args([
            "control",
            "wait-for-healthy",
            "--endpoint=localhost:19978",
            "--request-timeout=3m",
        ])
        .output()
        .unwrap();
    assert!(health.status.success());
    let uris = Command::new("/usr/local/bin/avalanche-network-runner")
        .args(["control", "uris", "--endpoint=localhost:19978"])
        .output()
        .unwrap();
    save_once(
        "validator-uris.json",
        &json!({"stdout":String::from_utf8_lossy(&uris.stdout),"stderr":String::from_utf8_lossy(&uris.stderr)}),
    );
    let info = read("network-info.json");
    let uri_text = format!(
        "{}{}",
        String::from_utf8_lossy(&uris.stdout),
        String::from_utf8_lossy(&uris.stderr)
    );
    let uri_list = uri_text
        .split("URIs: [")
        .nth(1)
        .unwrap()
        .split(']')
        .next()
        .unwrap();
    let mut nodes = vec![];
    for uri in uri_list.split_whitespace() {
        let node_rpc = AvalancheRpcClient::new(
            &format!("{uri}/ext/bc/{}", info["chainID"].as_str().unwrap()),
            Duration::from_secs(15),
            true,
        )
        .unwrap();
        let started = Instant::now();
        let mut pending = Vec::new();
        let value = loop {
            match node_rpc.call(
                "defmivm.application",
                json!({"domain":"fuji-netting","query":"batch","id":"cycle"}),
            ) {
                Ok(value) if value == final_batch => break value,
                Ok(value) => pending.push(json!({"observed":value})),
                Err(error) => pending.push(json!({"error":error})),
            }
            assert!(
                started.elapsed() < Duration::from_secs(120),
                "application did not recover on {uri}: {pending:?}"
            );
            std::thread::sleep(Duration::from_secs(1));
        };
        assert_eq!(value, final_batch);
        nodes.push(json!({"uri":uri,"observed":value,"pending_observations":pending}));
    }
    assert_eq!(nodes.len(), 5);
    save_once("all-validators-after-restart.json", &json!(nodes));
    save_once(
        "after-restart.json",
        &cli(&["query", endpoint, "fuji-netting", "batch", "cycle"]),
    );
    assert_eq!(read("after-restart.json"), final_batch);
    save_once(
        "outcome.json",
        &json!({"environment":"five AvalancheGo validators, standard VM, public Fuji C-Chain","input":"test claims USD 0.75 and reverse USD 0.50; not operating-company ERP data","net_usdc_base_units":250000,"external_transaction":tx,"closed":completed,"payer":payer_after,"recipient":recipient_after,"limitations":["Validator-visible workflow; no private invoice proof acceptance","External receipt uses configured RPC and adapter trust, not cross-chain consensus proof","No BENJI or atomic DvP exercised"]}),
    );
}
