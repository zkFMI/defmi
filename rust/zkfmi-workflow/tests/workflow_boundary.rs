use defmi_avalanche_vm::{
    application::ApplicationRuntime, state::State, transaction::TransactionEnvelope,
    workflow::WorkflowRuntime,
};
use std::collections::{BTreeMap, BTreeSet};
use zkfmi_crypto::{
    hybrid::signature::HybridSigner,
    key::{KeyId, KeyPurpose, KeyRecord, ParticipantId},
    mode::{DeploymentCryptoPolicy, PqcMode},
    suite::Version,
    traits::Signer,
};
use zkfmi_workflow::*;

#[test]
fn token_dispatch_binds_base_units_accounts_lifetime_and_exact_receipt() {
    use zkpi_defmi_sdk::avalanche_assets::{
        base_units, AssetIdentity, FailedTransferObservation, TransferObservation, CHAIN_ID, USDC,
    };
    let (mut d, keys) = fixture();
    d.program = compile(
        serde_json::to_string(&d.program)
            .unwrap()
            .replace("bank-file", "avalanche-usdc")
            .replace("jpy", "usd")
            .as_bytes(),
    )
    .unwrap();
    let asset = AssetIdentity {
        chain_id: CHAIN_ID,
        contract: USDC.into(),
        decimals: 6,
        symbol: "USDC".into(),
        runtime_code_hash: format!("0x{}", "11".repeat(32)),
        proxy_implementations: BTreeMap::new(),
        dependency_code_hashes: BTreeMap::new(),
        issuer_source: "https://developers.circle.com/stablecoins/usdc-contract-addresses".into(),
    };
    d.token_rails.insert(
        "avalanche-usdc".into(),
        TokenRail {
            asset,
            ledger_unit: "usd".into(),
            ledger_decimals: 2,
            entity_accounts: BTreeMap::from([
                ("company-a".into(), format!("0x{}", "01".repeat(20))),
                ("company-b".into(), format!("0x{}", "02".repeat(20))),
            ]),
        },
    );
    let mut ledger = Ledger::new(&d).unwrap();
    let mut command = record("invoice", "company-a", "company-b", 12345);
    if let Command::Record { unit, .. } = &mut command {
        *unit = "usd".into();
    }
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                0,
                "record",
                "invoice",
                "record",
                command,
                &[0, 1],
            ),
            10,
        )
        .unwrap();
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                1,
                "net",
                "cycle",
                "net",
                Command::Net {
                    obligation_ids: BTreeSet::from(["invoice".into()]),
                },
                &[0, 1],
            ),
            10,
        )
        .unwrap();
    assert!(ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                2,
                "unbounded",
                "cycle",
                "dispatch",
                Command::Dispatch,
                &[0]
            ),
            10
        )
        .is_err());
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                2,
                "dispatch",
                "cycle",
                "dispatch",
                Command::DispatchTokens { valid_until: 20 },
                &[0],
            ),
            10,
        )
        .unwrap();
    let payment = &ledger.batches["cycle"].payments[0];
    let instruction = payment.transfer.as_ref().unwrap().clone();
    assert_eq!(instruction.amount, "123450000");
    assert_eq!(instruction.valid_after, 10);
    assert_eq!(
        base_units(1_000_000, 2, 18).unwrap(),
        "10000000000000000000000"
    );
    assert!(base_units(1, 18, 6).is_err());
    let observation=TransferObservation {chain_id:CHAIN_ID,instruction_digest:instruction.digest().unwrap(),transaction_hash:format!("0x{}","03".repeat(32)),block_hash:format!("0x{}","04".repeat(32)),block_number:100,block_timestamp:11,log_index:2,receipt_digest:"05".repeat(32),trust_model:"accepted C-Chain receipt checked through the configured RPC; not a cross-chain consensus proof".into()};
    let payment_id = payment.id.clone();
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                3,
                "bind",
                "cycle",
                "bind-token",
                Command::BindTokenTransaction {
                    payment_id: payment_id.clone(),
                    transaction_hash: observation.transaction_hash.clone(),
                },
                &[0],
            ),
            10,
        )
        .unwrap();
    let before = ledger.clone();
    let mut wrong = observation.clone();
    wrong.block_timestamp = 20;
    assert!(ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                4,
                "expired",
                "cycle",
                "result",
                Command::TokenResult {
                    payment_id: payment_id.clone(),
                    observation: wrong
                },
                &[3]
            ),
            21
        )
        .is_err());
    assert_eq!(before, ledger);
    let mut old_json = serde_json::to_value(&before).unwrap();
    old_json["batches"]["cycle"]["payments"][0]
        .as_object_mut()
        .unwrap()
        .remove("attempts");
    let mut old_ledger: Ledger = serde_json::from_value(old_json.clone()).unwrap();
    old_ledger.validate(&d).unwrap();
    assert_eq!(serde_json::to_value(&old_ledger).unwrap(), old_json);
    old_ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                4,
                "legacy-success",
                "cycle",
                "result",
                Command::TokenResult {
                    payment_id: payment_id.clone(),
                    observation: observation.clone(),
                },
                &[3],
            ),
            12,
        )
        .unwrap();
    old_ledger.validate(&d).unwrap();
    // An unknown outcome cannot be replaced, even when the instruction has expired.
    assert!(ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                4,
                "unknown-retry",
                "cycle",
                "bind-token",
                Command::BindTokenTransaction {
                    payment_id: payment_id.clone(),
                    transaction_hash: format!("0x{}", "06".repeat(32))
                },
                &[0]
            ),
            22
        )
        .is_err());
    assert!(ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                4,
                "unknown-renew",
                "cycle",
                "bind-token",
                Command::RenewTokenInstruction {
                    payment_id: payment_id.clone(),
                    valid_until: 40
                },
                &[0]
            ),
            22
        )
        .is_err());
    let failure=FailedTransferObservation{chain_id:CHAIN_ID,instruction_digest:instruction.digest().unwrap(),transaction_hash:observation.transaction_hash.clone(),block_hash:format!("0x{}","07".repeat(32)),block_number:101,block_timestamp:21,receipt_digest:"08".repeat(32),trust_model:"failed C-Chain receipt checked through the configured RPC; not a cross-chain consensus proof".into()};
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                4,
                "failed",
                "cycle",
                "result",
                Command::TokenFailure {
                    payment_id: payment_id.clone(),
                    observation: failure,
                },
                &[3],
            ),
            22,
        )
        .unwrap();
    assert!(ledger.apply(&d,&signed(&d,&keys,5,"double-failure","cycle","result",
        Command::TokenFailure{payment_id:payment_id.clone(),observation:FailedTransferObservation{chain_id:CHAIN_ID,instruction_digest:instruction.digest().unwrap(),transaction_hash:observation.transaction_hash.clone(),block_hash:format!("0x{}","07".repeat(32)),block_number:101,block_timestamp:21,receipt_digest:"08".repeat(32),trust_model:"failed C-Chain receipt checked through the configured RPC; not a cross-chain consensus proof".into()}},&[3]),22).is_err());
    assert!(ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                5,
                "old-success",
                "cycle",
                "result",
                Command::TokenResult {
                    payment_id: payment_id.clone(),
                    observation: observation.clone()
                },
                &[3]
            ),
            22
        )
        .is_err());
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                5,
                "renew",
                "cycle",
                "bind-token",
                Command::RenewTokenInstruction {
                    payment_id: payment_id.clone(),
                    valid_until: 40,
                },
                &[0],
            ),
            22,
        )
        .unwrap();
    let renewed = ledger.batches["cycle"].payments[0]
        .transfer
        .as_ref()
        .unwrap()
        .clone();
    let mut observation = observation;
    observation.instruction_digest = renewed.digest().unwrap();
    observation.transaction_hash = format!("0x{}", "06".repeat(32));
    observation.block_timestamp = 23;
    observation.block_number = 102;
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                6,
                "retry-bind",
                "cycle",
                "bind-token",
                Command::BindTokenTransaction {
                    payment_id: payment_id.clone(),
                    transaction_hash: observation.transaction_hash.clone(),
                },
                &[0],
            ),
            22,
        )
        .unwrap();
    let mut wrong_chain = observation.clone();
    wrong_chain.chain_id = 43113;
    assert!(ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                7,
                "wrong-chain",
                "cycle",
                "result",
                Command::TokenResult {
                    payment_id: payment_id.clone(),
                    observation: wrong_chain
                },
                &[3]
            ),
            23
        )
        .is_err());
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                7,
                "observed",
                "cycle",
                "result",
                Command::TokenResult {
                    payment_id,
                    observation,
                },
                &[3],
            ),
            23,
        )
        .unwrap();
    assert!(ledger.batches["cycle"].payments[0].results[0].succeeded);
    assert_eq!(ledger.batches["cycle"].payments[0].attempts.len(), 2);
    assert!(ledger.batches["cycle"].payments[0].attempts[0]
        .failure
        .is_some());
    let mut altered = ledger.clone();
    altered.batches.get_mut("cycle").unwrap().payments[0].results[0]
        .token_observation
        .as_mut()
        .unwrap()
        .chain_id = 43113;
    assert!(altered.validate(&d).is_err());
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                8,
                "close-retried",
                "cycle",
                "close",
                Command::Close,
                &[0],
            ),
            24,
        )
        .unwrap();
    let snapshot_digest = hash(
        "zkfmi:workflow:archive:v1",
        &ledger.archive_payload("cycle").unwrap(),
    )
    .unwrap();
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                9,
                "archive-retried",
                "cycle",
                "archive",
                Command::Archive { snapshot_digest },
                &[0, 1],
            ),
            24,
        )
        .unwrap();
    assert_eq!(ledger.archived_batches["cycle"].token_transfers.len(), 2);
    ledger.validate(&d).unwrap();
}

#[test]
fn dispute_and_cancellation_prevent_netting_and_cannot_rewrite_assigned_claims() {
    let (d, keys) = fixture();
    let mut ledger = Ledger::new(&d).unwrap();
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                0,
                "record",
                "invoice",
                "record",
                record("invoice", "company-a", "company-b", 100),
                &[0, 1],
            ),
            1,
        )
        .unwrap();
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                1,
                "dispute",
                "invoice",
                "control",
                Command::Control {
                    obligation_id: "invoice".into(),
                    status: ObligationStatus::Disputed,
                    reason_digest: hash("reason", &"invoice disputed").unwrap(),
                },
                &[0, 1],
            ),
            1,
        )
        .unwrap();
    let before = ledger.clone();
    assert!(ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                2,
                "net",
                "cycle",
                "net",
                Command::Net {
                    obligation_ids: BTreeSet::from(["invoice".into()])
                },
                &[0, 1]
            ),
            1
        )
        .is_err());
    assert_eq!(before, ledger);
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                2,
                "cancel",
                "invoice",
                "control",
                Command::Control {
                    obligation_id: "invoice".into(),
                    status: ObligationStatus::Cancelled,
                    reason_digest: hash("reason", &"mutual cancellation").unwrap(),
                },
                &[0, 1],
            ),
            1,
        )
        .unwrap();
    assert!(ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                3,
                "reopen",
                "invoice",
                "control",
                Command::Control {
                    obligation_id: "invoice".into(),
                    status: ObligationStatus::Active,
                    reason_digest: hash("reason", &"reopen").unwrap()
                },
                &[0, 1]
            ),
            1
        )
        .is_err());
}

#[test]
fn migration_preserves_supply_and_rejects_unit_change_and_balance_truncation() {
    use zkpi_defmi_sdk::workflow::ResourceMigration;
    let (mut d, _) = fixture();
    d.program.resources.insert(
        "available".into(),
        serde_json::from_value(
            serde_json::json!({"unit":"usd","scope":"shared","initial":100,"maximum":1000}),
        )
        .unwrap(),
    );
    let mut ledger = Ledger::new(&d).unwrap();
    let mut new = d.clone();
    new.program.version += 1;
    let resource = new.program.resources.remove("available").unwrap();
    new.program.resources.insert("liquidity".into(), resource);
    let migration = ResourceMigration {
        resources: BTreeMap::from([("available".into(), "liquidity".into())]),
        phases: d
            .program
            .phases
            .iter()
            .map(|p| (p.clone(), p.clone()))
            .collect(),
    };
    let before = ledger.clone();
    let mut wrong = new.clone();
    wrong.program.resources.get_mut("liquidity").unwrap().unit = "jpy".into();
    assert!(ledger.migrate(&d, &wrong, &migration).is_err());
    assert_eq!(before, ledger);
    ledger.migrate(&d, &new, &migration).unwrap();
    assert_eq!(ledger.shared, BTreeMap::from([("liquidity".into(), 100)]));
}

fn fixture() -> (Deployment, Vec<HybridSigner>) {
    let program = compile(include_bytes!(
        "../../../examples/group-netting/workflow.json"
    ))
    .unwrap();
    let keys: Vec<_> = (1..=4).map(|_| HybridSigner::generate().unwrap()).collect();
    let actors = [
        ("a", "company-a", vec!["accounting", "treasury"]),
        ("b", "company-b", vec!["accounting", "treasury"]),
        ("c", "company-c", vec!["accounting", "treasury"]),
        ("bank", "bank-adapter", vec!["bank_adapter"]),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (id, entity, roles))| {
        (
            id.into(),
            Actor {
                entity: entity.into(),
                key: KeyRecord {
                    participant_id: ParticipantId::new(entity).unwrap(),
                    key_id: KeyId::new(id).unwrap(),
                    suite: keys[i].suite(),
                    key_version: 1,
                    purpose: KeyPurpose::Attestation,
                    public_key: keys[i].public_key(),
                    not_before: 0,
                    not_after: 1000,
                    revoked_at: None,
                    rotation_proof: None,
                    dekyx_binding: None,
                },
                roles: roles.into_iter().map(String::from).collect(),
            },
        )
    })
    .collect::<BTreeMap<_, _>>();
    let d = Deployment {
        domain: "boundary-test".into(),
        crypto_policy: DeploymentCryptoPolicy {
            version: Version::V1,
            deployment_id: "boundary-test".into(),
            mode: PqcMode::On,
        },
        token_rails: BTreeMap::new(),
        program,
        entity_quorum: actors.values().map(|a| (a.entity.clone(), 1)).collect(),
        actors,
    };
    (d, keys)
}
#[allow(clippy::too_many_arguments)]
fn signed(
    d: &Deployment,
    keys: &[HybridSigner],
    revision: u64,
    id: &str,
    case: &str,
    transition: &str,
    command: Command,
    actors: &[usize],
) -> SignedRequest {
    let mut request = SignedRequest {
        request: Request {
            deployment_digest: d.digest().unwrap(),
            request_id: id.into(),
            case_id: case.into(),
            expected_revision: revision,
            transition: transition.into(),
            inputs: BTreeMap::new(),
            command: Some(command),
        },
        signatures: BTreeMap::new(),
    };
    for i in actors {
        request
            .approve(d, ["a", "b", "c", "bank"][*i].into(), &keys[*i])
            .unwrap();
    }
    request
}
fn record(id: &str, debtor: &str, creditor: &str, amount: u64) -> Command {
    Command::Record {
        obligation_id: id.into(),
        debtor: debtor.into(),
        creditor: creditor.into(),
        unit: "jpy".into(),
        amount,
        document_digest: hash("invoice", &id).unwrap(),
    }
}
fn apply(
    state: &mut State,
    runtime: &WorkflowRuntime,
    request: &SignedRequest,
) -> Result<(), String> {
    let (authorizer, _) = committee();
    let tx = TransactionEnvelope::new("defmivm.issueApplication", request.rpc_params()?)
        .unwrap()
        .encode()
        .unwrap();
    state
        .apply_with_application(&tx, &authorizer, 1, runtime)
        .map(|_| ())
}

#[test]
fn standard_vm_rejects_tampering_missing_consent_and_reuse_without_changing_state() {
    let (d, keys) = fixture();
    let runtime = WorkflowRuntime;
    let mut state = configured(&d);
    let request = signed(
        &d,
        &keys,
        0,
        "record-ab",
        "invoice-ab",
        "record",
        record("invoice-ab", "company-a", "company-b", 100),
        &[0, 1],
    );
    let before = state.encode().unwrap();
    let mut missing = request.clone();
    missing.signatures.remove("b");
    assert!(apply(&mut state, &runtime, &missing)
        .unwrap_err()
        .contains("consent"));
    let mut changed = request.clone();
    changed.request.case_id = "changed".into();
    assert!(apply(&mut state, &runtime, &changed)
        .unwrap_err()
        .contains("approval"));
    assert_eq!(before, state.encode().unwrap());
    apply(&mut state, &runtime, &request).unwrap();
    let mut duplicate = signed(
        &d,
        &keys,
        1,
        "duplicate",
        "duplicate",
        "record",
        record("duplicate", "company-a", "company-b", 100),
        &[0, 1],
    );
    if let Some(Command::Record {
        document_digest, ..
    }) = &mut duplicate.request.command
    {
        *document_digest = hash("invoice", &"invoice-ab").unwrap();
    }
    duplicate.signatures.clear();
    duplicate.approve(&d, "a".into(), &keys[0]).unwrap();
    duplicate.approve(&d, "b".into(), &keys[1]).unwrap();
    let before = state.encode().unwrap();
    assert!(apply(&mut state, &runtime, &duplicate)
        .unwrap_err()
        .contains("duplicate debtor"));
    assert_eq!(before, state.encode().unwrap());
    let net = signed(
        &d,
        &keys,
        1,
        "net",
        "cycle",
        "net",
        Command::Net {
            obligation_ids: BTreeSet::from(["invoice-ab".into()]),
        },
        &[0, 1],
    );
    apply(&mut state, &runtime, &net).unwrap();
    let reuse = signed(
        &d,
        &keys,
        2,
        "reuse",
        "another",
        "net",
        Command::Net {
            obligation_ids: BTreeSet::from(["invoice-ab".into()]),
        },
        &[0, 1],
    );
    let before = state.encode().unwrap();
    assert!(apply(&mut state, &runtime, &reuse)
        .unwrap_err()
        .contains("already assigned"));
    assert_eq!(before, state.encode().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    std::fs::write(&path, &before).unwrap();
    let restored = State::decode(&std::fs::read(&path).unwrap()).unwrap();
    runtime.validate_state(&restored).unwrap();
    assert_eq!(
        runtime.load(&restored, &d.domain).unwrap().ledger.batches["cycle"].positions["company-a"],
        -100
    );
}

#[test]
fn results_must_match_and_success_cannot_be_rewritten() {
    let (d, keys) = fixture();
    let mut ledger = Ledger::new(&d).unwrap();
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                0,
                "record",
                "invoice",
                "record",
                record("invoice", "company-a", "company-b", 100),
                &[0, 1],
            ),
            1,
        )
        .unwrap();
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                1,
                "net",
                "cycle",
                "net",
                Command::Net {
                    obligation_ids: BTreeSet::from(["invoice".into()]),
                },
                &[0, 1],
            ),
            1,
        )
        .unwrap();
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                2,
                "dispatch",
                "cycle",
                "dispatch",
                Command::Dispatch,
                &[0],
            ),
            1,
        )
        .unwrap();
    let payment = ledger.batches["cycle"].payments[0].clone();
    let result = |amount, succeeded| Command::PaymentResult {
        payment_id: payment.id.clone(),
        debtor: payment.debtor.clone(),
        creditor: payment.creditor.clone(),
        unit: payment.unit.clone(),
        amount,
        channel: "bank-file".into(),
        external_reference: "bank-record".into(),
        evidence_digest: hash("bank", &(amount, succeeded)).unwrap(),
        succeeded,
    };
    let before = ledger.clone();
    assert!(ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                3,
                "wrong",
                "cycle",
                "result",
                result(101, true),
                &[3]
            ),
            1,
        )
        .unwrap_err()
        .contains("differ"));
    assert_eq!(ledger, before);
    assert!(ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                3,
                "premature",
                "cycle",
                "close",
                Command::Close,
                &[0]
            ),
            1,
        )
        .is_err());
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                3,
                "failure",
                "cycle",
                "result",
                result(100, false),
                &[3],
            ),
            1,
        )
        .unwrap();
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                4,
                "success",
                "cycle",
                "result",
                result(100, true),
                &[3],
            ),
            1,
        )
        .unwrap();
    assert_eq!(ledger.batches["cycle"].payments[0].results.len(), 2);
    assert!(ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                5,
                "rewrite",
                "cycle",
                "result",
                result(100, false),
                &[3]
            ),
            1,
        )
        .is_err());
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                5,
                "close",
                "cycle",
                "close",
                Command::Close,
                &[0],
            ),
            1,
        )
        .unwrap();
    assert!(ledger.batches["cycle"].closed);
    let snapshot = ledger.archive_payload("cycle").unwrap();
    let snapshot_digest = hash("zkfmi:workflow:archive:v1", &snapshot).unwrap();
    ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                6,
                "archive",
                "cycle",
                "archive",
                Command::Archive {
                    snapshot_digest: snapshot_digest.clone(),
                },
                &[0, 1],
            ),
            1,
        )
        .unwrap();
    assert!(ledger.obligations.is_empty());
    assert!(ledger.cases.is_empty());
    assert_eq!(
        ledger.archived_batches["cycle"].snapshot_digest,
        snapshot_digest
    );
    let before = ledger.clone();
    assert!(ledger
        .apply(
            &d,
            &signed(
                &d,
                &keys,
                7,
                "reuse-source-case",
                "invoice",
                "record",
                record("new-invoice", "company-a", "company-b", 100),
                &[0, 1]
            ),
            1
        )
        .is_err());
    assert_eq!(before, ledger);
}

#[test]
fn definition_rejects_duplicate_keys_hidden_backend_and_currency_mismatch() {
    let (d, _) = fixture();
    let source = serde_json::to_string(&d.program).unwrap();
    assert!(compile(source.replacen('{', "{\"version\":0,", 1).as_bytes()).is_err());
    assert!(compile(source.replace("validator_visible", "private").as_bytes()).is_err());
    let a = Obligation {
        case_id: "invoice".into(),
        status: ObligationStatus::Active,
        status_history: Vec::new(),
        debtor: "a".into(),
        creditor: "b".into(),
        unit: "jpy".into(),
        amount: 1,
        document_digest: "00".repeat(32),
        batch: None,
    };
    let mut b = a.clone();
    b.unit = "usd".into();
    assert!(net(
        "cycle",
        &BTreeSet::from(["a".into(), "b".into()]),
        "jpy",
        &BTreeMap::from([("a".into(), a), ("b".into(), b)])
    )
    .is_err());
}

fn committee() -> (
    defmi::facility::QuorumAuthorizer,
    BTreeMap<String, defmi::governance::GovernanceSigner>,
) {
    static KEYS: std::sync::OnceLock<BTreeMap<String, defmi::governance::GovernanceSigner>> =
        std::sync::OnceLock::new();
    let keys = KEYS
        .get_or_init(|| {
            (0..3)
                .map(|i| {
                    let id = format!("node-{i}");
                    let key = defmi::governance::GovernanceSigner::generate(&id, 0, 1000).unwrap();
                    (id, key)
                })
                .collect()
        })
        .clone();
    let policy = DeploymentCryptoPolicy {
        version: Version::V1,
        deployment_id: "boundary-test".into(),
        mode: PqcMode::On,
    };
    let authorizer = defmi::facility::QuorumAuthorizer::new_for_deployment(
        keys.iter()
            .map(|(id, k)| (id.clone(), k.verifying_key()))
            .collect(),
        2,
        1,
        "boundary-test",
        policy,
    )
    .unwrap();
    (authorizer, keys)
}
fn configuration_params(state: &State, d: &Deployment, previous: &str) -> serde_json::Value {
    let (authorizer, keys) = committee();
    let statement = hex::decode(hash("zkfmi:workflow:configuration:v1", &(previous, d)).unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let approval = authorizer.approve(statement, state.root(), &keys).unwrap();
    serde_json::json!({"application":"zkfmi.workflow.v1","configuration":d,"previousDeploymentDigest":previous,"expectedBeforeRoot":hex::encode(state.root()),"approval":{
        "statement":hex::encode(approval.statement),"signerEpoch":approval.signer_epoch,"suite":approval.suite,"committeeDigest":hex::encode(approval.committee_digest),"domain":approval.domain,"beforeRoot":hex::encode(approval.before_root),
        "approvals":approval.approvals.iter().map(|a|serde_json::json!({"nodeID":a.node_id,"signature":hex::encode(&a.signature)})).collect::<Vec<_>>()}})
}
fn configured(d: &Deployment) -> State {
    let mut state = State {
        deployment_crypto_policy: Some(d.crypto_policy.clone()),
        ..Default::default()
    };
    let tx = TransactionEnvelope::new(
        "defmivm.issueApplication",
        configuration_params(&state, d, ""),
    )
    .unwrap()
    .encode()
    .unwrap();
    state
        .apply_with_application(&tx, &committee().0, 1, &WorkflowRuntime)
        .unwrap();
    state
}

#[test]
fn native_configuration_requires_governance_and_preserves_existing_records() {
    let (d, keys) = fixture();
    let mut state = configured(&d);
    let mut updated = d.clone();
    updated.program.version += 1;
    let mut params = configuration_params(&state, &updated, &d.digest().unwrap());
    params["approval"]["approvals"] = serde_json::json!([]);
    let tx = TransactionEnvelope::new("defmivm.issueApplication", params)
        .unwrap()
        .encode()
        .unwrap();
    let before = state.encode().unwrap();
    assert!(state
        .apply_with_application(&tx, &committee().0, 1, &WorkflowRuntime)
        .is_err());
    assert_eq!(before, state.encode().unwrap());
    let request = signed(
        &d,
        &keys,
        0,
        "record",
        "invoice",
        "record",
        record("invoice", "company-a", "company-b", 100),
        &[0, 1],
    );
    apply(&mut state, &WorkflowRuntime, &request).unwrap();
    let tx = TransactionEnvelope::new(
        "defmivm.issueApplication",
        configuration_params(&state, &updated, &d.digest().unwrap()),
    )
    .unwrap()
    .encode()
    .unwrap();
    state
        .apply_with_application(&tx, &committee().0, 1, &WorkflowRuntime)
        .unwrap();
    let stored = WorkflowRuntime.load(&state, &d.domain).unwrap();
    assert_eq!(stored.ledger.obligations["invoice"].amount, 100);
    assert_eq!(stored.ledger.revision, 1);
    let mut expired = updated.clone();
    expired.actors.get_mut("a").unwrap().key.revoked_at = Some(1);
    let mut ledger = Ledger::new(&expired).unwrap();
    assert!(ledger
        .apply(
            &expired,
            &signed(
                &expired,
                &keys,
                0,
                "revoked",
                "invoice",
                "record",
                record("invoice", "company-a", "company-b", 100),
                &[0, 1]
            ),
            1
        )
        .is_err());
}
