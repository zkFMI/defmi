use super::*;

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

pub(super) fn ensure_policy_matches_fresh_deployment(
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

pub(super) fn authorized_transaction<T: Serialize>(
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

pub(super) fn validate_receipt(receipt: &SettlementReceipt) -> Result<(), String> {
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

pub(super) fn field<T: DeserializeOwned>(
    params: &Map<String, Value>,
    name: &str,
) -> Result<T, String> {
    serde_json::from_value(
        params
            .get(name)
            .cloned()
            .ok_or_else(|| format!("missing transaction field {name}"))?,
    )
    .map_err(|error| format!("invalid transaction field {name}: {error}"))
}

pub(super) fn validate_id(value: &str, name: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 128 || !value.is_ascii() {
        return Err(format!(
            "{name} must be nonempty ASCII with at most 128 bytes"
        ));
    }
    Ok(())
}

pub(super) fn validate_hex_128(value: &str, name: &str) -> Result<(), String> {
    if value.len() != 128
        || value
            .bytes()
            .any(|byte| !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte))
    {
        return Err(format!("{name} must be canonical lowercase 64-byte hex"));
    }
    Ok(())
}

pub(super) fn sha512_hex(bytes: &[u8]) -> String {
    hex::encode(Sha512::digest(bytes))
}

pub(super) fn book_key(deployment_id: &str, book_id: &str) -> String {
    let mut hash = Sha512::new();
    hash.update(BOOK_KEY_DOMAIN);
    hash.update((deployment_id.len() as u64).to_be_bytes());
    hash.update(deployment_id.as_bytes());
    hash.update((book_id.len() as u64).to_be_bytes());
    hash.update(book_id.as_bytes());
    hex::encode(hash.finalize())
}

pub(super) fn action_digest<T: Serialize>(domain: &[u8], value: &T) -> Result<[u8; 32], String> {
    let encoded = serde_json::to_vec(value).map_err(|error| error.to_string())?;
    Ok(Sha256::new()
        .chain_update(domain)
        .chain_update((encoded.len() as u64).to_be_bytes())
        .chain_update(encoded)
        .finalize()
        .into())
}
