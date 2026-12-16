
use super::*;

const DEPLOYMENT: &str = "reservation-budget-test";
const INITIAL_COMMITMENT_BYTE: &str = "11";

#[test]
fn query_roster_is_explicit_immutable_policy_input_not_a_legacy_field() {
    let legacy = DeploymentPolicy::native_v1(DEPLOYMENT);
    let legacy_json = serde_json::to_value(&legacy).unwrap();
    assert!(legacy_json.get("trustedQueryRosterSha512").is_none());
    assert_eq!(
        serde_json::from_value::<DeploymentPolicy>(legacy_json).unwrap(),
        legacy
    );

    let pin = "ab".repeat(64);
    let policy = DeploymentPolicy::native_query_agreement(DEPLOYMENT, &pin).unwrap();
    assert_eq!(
        policy.trusted_query_roster_sha512.as_deref(),
        Some(pin.as_str())
    );
    assert_ne!(legacy.statement().unwrap(), policy.statement().unwrap());
    let other = DeploymentPolicy::native_query_agreement(DEPLOYMENT, "cd".repeat(64)).unwrap();
    assert_ne!(policy.statement().unwrap(), other.statement().unwrap());

    let mut mismatched = policy.clone();
    mismatched.proof_protocol = PROOF_PROTOCOL.into();
    assert!(mismatched.validate().is_err());
    let mut missing = policy;
    missing.trusted_query_roster_sha512 = None;
    assert!(missing.validate().is_err());
    assert!(DeploymentPolicy::native_query_agreement(DEPLOYMENT, "short").is_err());
    assert!(DeploymentPolicy::native_query_agreement(DEPLOYMENT, "AB".repeat(64)).is_err());
}

#[test]
fn fresh_pqc_on_accepts_only_its_pinned_query_agreement_policy() {
    use zkfmi_crypto::suite::Version;

    let mut state = State {
        deployment_crypto_policy: Some(DeploymentCryptoPolicy {
            version: Version::V1,
            deployment_id: DEPLOYMENT.into(),
            mode: PqcMode::On,
        }),
        ..State::default()
    };
    let legacy = DeploymentPolicy::native_v1(DEPLOYMENT);
    assert!(ensure_policy_matches_fresh_deployment(&state, &legacy)
        .unwrap_err()
        .contains("requires a pinned query-agreement-v2 roster"));

    let pin = "ab".repeat(64);
    let query = DeploymentPolicy::native_query_agreement(DEPLOYMENT, &pin).unwrap();
    ensure_policy_matches_fresh_deployment(&state, &query)
        .expect("matching query-agreement-v2 policy");

    let wrong_deployment =
        DeploymentPolicy::native_query_agreement("another-deployment", &pin).unwrap();
    assert_eq!(
        ensure_policy_matches_fresh_deployment(&state, &wrong_deployment).unwrap_err(),
        "research policy deployment differs from fresh genesis"
    );

    state.deployment_crypto_policy.as_mut().unwrap().mode = PqcMode::Off;
    ensure_policy_matches_fresh_deployment(&state, &legacy)
        .expect("PQC-off preserves the established research policy surface");
}

fn genesis(book_id: &str) -> ResearchBookGenesis {
    ResearchBookGenesis::new(
        DEPLOYMENT,
        book_id,
        [
            AccountAssetHandle::new("asset-seller-account", "traded-asset"),
            AccountAssetHandle::new("asset-buyer-account", "traded-asset"),
            AccountAssetHandle::new("cash-buyer-account", "cash-asset"),
            AccountAssetHandle::new("cash-seller-account", "cash-asset"),
        ],
        INITIAL_COMMITMENT_BYTE.repeat(64),
    )
}

fn manifest(book_id: &str, operation_id: &str, proof_len: usize) -> ProofManifest {
    ProofManifest {
        deployment_mode: DEPLOYMENT_MODE.into(),
        statement: SettlementStatement {
            deployment_id: DEPLOYMENT.into(),
            book_id: book_id.into(),
            operation_id: operation_id.into(),
            sequence: 1,
            before_commitment: INITIAL_COMMITMENT_BYTE.repeat(64),
            after_commitment: "22".repeat(64),
            no_fill: false,
        },
        proof_len: proof_len as u64,
        proof_sha512: "33".repeat(64),
        chunk_bytes: PROOF_CHUNK_BYTES as u32,
        chunk_count: proof_len.div_ceil(PROOF_CHUNK_BYTES) as u32,
    }
}

fn state_with_two_books() -> ResearchCoCodeState {
    let mut state = ResearchCoCodeState::default();
    state
        .insert_policy(DeploymentPolicy::native_v1(DEPLOYMENT))
        .expect("policy");
    state.insert_book(genesis("book-a")).expect("book A");
    state.insert_book(genesis("book-b")).expect("book B");
    state
}

#[test]
fn active_uploads_share_one_metadata_reserved_proof_budget() {
    let first_len = MAX_PROOF_BYTES / 2 + 1;
    let second_len = MAX_PROOF_BYTES - first_len + 1;
    let first = manifest("book-a", "operation-a", first_len);
    let second = manifest("book-b", "operation-b", second_len);
    let mut state = state_with_two_books();

    state.begin(first).expect("first reservation");
    state.validate().expect("within reservation budget");
    let before_rejected_begin = state.clone();
    assert!(state
        .begin(second.clone())
        .expect_err("combined reservations exceed the budget")
        .contains("global 256 MiB budget"));
    assert_eq!(state, before_rejected_begin);

    state.uploads.insert(
        second.statement.operation_id.clone(),
        ProofUploadRecord {
            manifest: second,
            chunks: Vec::new(),
        },
    );
    assert!(state
        .validate()
        .expect_err("deserialized over-budget metadata must be rejected")
        .contains("global 256 MiB budget"));
}

#[test]
fn book_requires_paired_and_distinct_dvp_asset_rails() {
    let mut mismatched_traded = genesis("mismatched-traded");
    mismatched_traded.handles[1].asset_handle = "other-traded-asset".into();
    assert!(mismatched_traded.validate().is_err());

    let mut mismatched_cash = genesis("mismatched-cash");
    mismatched_cash.handles[3].asset_handle = "other-cash-asset".into();
    assert!(mismatched_cash.validate().is_err());

    let mut shared_rail = genesis("shared-rail");
    for handle in &mut shared_rail.handles {
        handle.asset_handle = "same-asset".into();
    }
    assert!(shared_rail.validate().is_err());
}
