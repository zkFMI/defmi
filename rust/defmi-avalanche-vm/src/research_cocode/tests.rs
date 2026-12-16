use super::*;

#[cfg(test)]
impl ResearchCoCodeState {
    pub(crate) fn persistence_fixture(proof: &[u8]) -> Self {
        const DEPLOYMENT: &str = "persistence-fixture-deployment";
        const BOOK: &str = "persistence-fixture-book";
        const OPERATION: &str = "persistence-fixture-operation";
        let initial_commitment = "11".repeat(64);
        let mut state = Self::default();
        state
            .insert_policy(DeploymentPolicy::native_v1(DEPLOYMENT))
            .expect("fixture policy");
        state
            .insert_book(ResearchBookGenesis::new(
                DEPLOYMENT,
                BOOK,
                [
                    AccountAssetHandle::new("asset-seller-account", "traded-asset"),
                    AccountAssetHandle::new("asset-buyer-account", "traded-asset"),
                    AccountAssetHandle::new("cash-buyer-account", "cash-asset"),
                    AccountAssetHandle::new("cash-seller-account", "cash-asset"),
                ],
                initial_commitment.clone(),
            ))
            .expect("fixture book");
        let manifest = ProofManifest::from_proof(
            SettlementStatement {
                deployment_id: DEPLOYMENT.into(),
                book_id: BOOK.into(),
                operation_id: OPERATION.into(),
                sequence: 1,
                before_commitment: initial_commitment,
                after_commitment: "22".repeat(64),
                no_fill: false,
            },
            proof,
        )
        .expect("fixture manifest");
        state.begin(manifest.clone()).expect("fixture begin");
        for index in 0..manifest.chunk_count {
            state
                .append(
                    ProofChunkUpload::from_proof(&manifest, proof, index)
                        .expect("fixture proof chunk"),
                )
                .expect("fixture append");
        }
        state.validate().expect("fixture state");
        state
    }
}

pub(crate) fn register_policy(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(params, &["policy", "approval", "expectedBeforeRoot"])?;
    let policy: DeploymentPolicy = field(params, "policy")?;
    ensure_policy_matches_fresh_deployment(state, &policy)?;
    let statement = policy.statement()?;
    authorize(state, params, statement, authorizer)?;
    state.research_cocode.insert_policy(policy)?;
    Ok(statement)
}

fn ensure_policy_matches_fresh_deployment(
    state: &State,
    policy: &DeploymentPolicy,
) -> Result<(), String> {
    let Some(deployment_crypto_policy) = &state.deployment_crypto_policy else {
        return Ok(());
    };
    if policy.deployment_id != deployment_crypto_policy.deployment_id {
        return Err("research policy deployment differs from fresh genesis".into());
    }
    if deployment_crypto_policy.mode == PqcMode::On {
        let pin = policy
            .trusted_query_roster_sha512
            .as_deref()
            .ok_or_else(|| {
                "PQC-on research policy requires a pinned query-agreement-v2 roster".to_string()
            })?;
        if policy
            != &DeploymentPolicy::native_query_agreement(
                deployment_crypto_policy.deployment_id.clone(),
                pin,
            )?
        {
            return Err("PQC-on research policy rejects the legacy proof protocol".into());
        }
    }
    Ok(())
}

pub(crate) fn register_book(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(params, &["book", "approval", "expectedBeforeRoot"])?;
    let book: ResearchBookGenesis = field(params, "book")?;
    let statement = book.statement()?;
    authorize(state, params, statement, authorizer)?;
    state.research_cocode.insert_book(book)?;
    Ok(statement)
}

pub(crate) fn begin_proof(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(params, &["manifest", "approval", "expectedBeforeRoot"])?;
    let manifest: ProofManifest = field(params, "manifest")?;
    let statement = manifest.statement_digest()?;
    authorize(state, params, statement, authorizer)?;
    state.research_cocode.begin(manifest)?;
    Ok(statement)
}

pub(crate) fn append_proof_chunk(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(params, &["chunk", "approval", "expectedBeforeRoot"])?;
    let chunk: ProofChunkUpload = field(params, "chunk")?;
    let statement = chunk.statement()?;
    authorize(state, params, statement, authorizer)?;
    state.research_cocode.append(chunk)?;
    Ok(statement)
}

pub(crate) fn commit_settlement(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(params, &["commit", "approval", "expectedBeforeRoot"])?;
    let request: CommitRequest = field(params, "commit")?;
    let statement = request.statement_digest()?;
    authorize(state, params, statement, authorizer)?;
    state.research_cocode.verify_and_commit(&request)?;
    Ok(statement)
}

pub fn encode_policy_transaction(
    policy: &DeploymentPolicy,
    approval: &QuorumApproval,
    before_root: [u8; 32],
) -> Result<Vec<u8>, String> {
    policy.validate()?;
    authorized_transaction(
        "defmivm.issueResearchCoCodePolicy",
        "policy",
        policy,
        approval,
        before_root,
    )
}

pub fn encode_book_transaction(
    book: &ResearchBookGenesis,
    approval: &QuorumApproval,
    before_root: [u8; 32],
) -> Result<Vec<u8>, String> {
    book.validate()?;
    authorized_transaction(
        "defmivm.issueResearchCoCodeBook",
        "book",
        book,
        approval,
        before_root,
    )
}

pub fn encode_begin_transaction(
    manifest: &ProofManifest,
    approval: &QuorumApproval,
    before_root: [u8; 32],
) -> Result<Vec<u8>, String> {
    manifest.validate()?;
    authorized_transaction(
        "defmivm.issueResearchCoCodeProofBegin",
        "manifest",
        manifest,
        approval,
        before_root,
    )
}

pub fn encode_chunk_transaction(
    chunk: &ProofChunkUpload,
    approval: &QuorumApproval,
    before_root: [u8; 32],
) -> Result<Vec<u8>, String> {
    chunk.statement()?;
    authorized_transaction(
        "defmivm.issueResearchCoCodeProofChunk",
        "chunk",
        chunk,
        approval,
        before_root,
    )
}

pub fn encode_commit_transaction(
    commit: &CommitRequest,
    approval: &QuorumApproval,
    before_root: [u8; 32],
) -> Result<Vec<u8>, String> {
    commit.validate()?;
    authorized_transaction(
        "defmivm.issueResearchCoCodeCommit",
        "commit",
        commit,
        approval,
        before_root,
    )
}

fn authorized_transaction<T: Serialize>(
    method: &str,
    field_name: &str,
    body: &T,
    approval: &QuorumApproval,
    before_root: [u8; 32],
) -> Result<Vec<u8>, String> {
    let mut params = Map::new();
    params.insert(
        field_name.into(),
        serde_json::to_value(body).map_err(|error| error.to_string())?,
    );
    params.insert("approval".into(), approval_json(approval));
    params.insert(
        "expectedBeforeRoot".into(),
        Value::String(hex::encode(before_root)),
    );
    let transaction = TransactionEnvelope::new(method, Value::Object(params))?.encode()?;
    if transaction.len() > MAX_TRANSACTION_BYTES {
        return Err(format!(
            "research transaction has {} bytes; maximum is {MAX_TRANSACTION_BYTES}",
            transaction.len()
        ));
    }
    Ok(transaction)
}

/// Existing DeFMI governance wire shape, exposed for adversarial acceptance
/// transactions that deliberately bypass the safe typed constructors.
pub fn approval_json(approval: &QuorumApproval) -> Value {
    json!({
        "statement": hex::encode(approval.statement),
        "signerEpoch": approval.signer_epoch,
        "suite": approval.suite,
        "committeeDigest": hex::encode(approval.committee_digest),
        "domain": approval.domain,
        "beforeRoot": hex::encode(approval.before_root),
        "approvals": approval.approvals.iter().map(|signed| json!({
            "nodeID": signed.node_id,
            "signature": hex::encode(&signed.signature),
        })).collect::<Vec<_>>(),
    })
}

fn validate_receipt(receipt: &SettlementReceipt) -> Result<(), String> {
    SettlementStatement {
        deployment_id: receipt.deployment_id.clone(),
        book_id: receipt.book_id.clone(),
        operation_id: receipt.operation_id.clone(),
        sequence: receipt.sequence,
        before_commitment: receipt.before_commitment.clone(),
        after_commitment: receipt.after_commitment.clone(),
        no_fill: receipt.no_fill,
    }
    .validate()?;
    validate_hex_128(&receipt.proof_sha512, "receipt proof digest")
}

fn field<T: DeserializeOwned>(params: &Map<String, Value>, name: &str) -> Result<T, String> {
    serde_json::from_value(
        params
            .get(name)
            .cloned()
            .ok_or_else(|| format!("missing transaction field {name}"))?,
    )
    .map_err(|error| format!("invalid transaction field {name}: {error}"))
}

fn validate_id(value: &str, name: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 128 || !value.is_ascii() {
        return Err(format!(
            "{name} must be nonempty ASCII with at most 128 bytes"
        ));
    }
    Ok(())
}

fn validate_hex_128(value: &str, name: &str) -> Result<(), String> {
    if value.len() != 128
        || value
            .bytes()
            .any(|byte| !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte))
    {
        return Err(format!("{name} must be canonical lowercase 64-byte hex"));
    }
    Ok(())
}

fn sha512_hex(bytes: &[u8]) -> String {
    hex::encode(Sha512::digest(bytes))
}

fn book_key(deployment_id: &str, book_id: &str) -> String {
    let mut hash = Sha512::new();
    hash.update(BOOK_KEY_DOMAIN);
    hash.update((deployment_id.len() as u64).to_be_bytes());
    hash.update(deployment_id.as_bytes());
    hash.update((book_id.len() as u64).to_be_bytes());
    hash.update(book_id.as_bytes());
    hex::encode(hash.finalize())
}

fn action_digest<T: Serialize>(domain: &[u8], value: &T) -> Result<[u8; 32], String> {
    let encoded = serde_json::to_vec(value).map_err(|error| error.to_string())?;
    Ok(Sha256::new()
        .chain_update(domain)
        .chain_update((encoded.len() as u64).to_be_bytes())
        .chain_update(encoded)
        .finalize()
        .into())
}

#[cfg(test)]
mod tests {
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
}
