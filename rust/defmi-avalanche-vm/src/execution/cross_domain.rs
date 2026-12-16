use super::*;

pub(super) fn cross_domain_from_dto(
    dto: CrossDomainDto,
    name: &str,
) -> Result<CrossDomain, String> {
    Ok(CrossDomain {
        network_id: dto.network_id,
        chain_id: hex_array(&dto.chain_id, &format!("{name}.chainID"))?,
        defmi_id: hex_array(&dto.defmi_id, &format!("{name}.defmiID"))?,
    })
}

pub(super) fn cross_domain_prepare_from_dto(
    dto: CrossDomainPrepareDto,
) -> Result<CrossDomainPrepareLeg, String> {
    let prepare = CrossDomainPrepareLeg {
        local_domain: cross_domain_from_dto(dto.local_domain, "prepare.localDomain")?,
        remote_domain: cross_domain_from_dto(dto.remote_domain, "prepare.remoteDomain")?,
        local_leg_id: hex_array(&dto.local_leg_id, "prepare.localLegID")?,
        expected_remote_prepare_binding: hex_array(
            &dto.expected_remote_prepare_binding,
            "prepare.expectedRemotePrepareBinding",
        )?,
        expected_remote_claim_binding: hex_array(
            &dto.expected_remote_claim_binding,
            "prepare.expectedRemoteClaimBinding",
        )?,
        owner_commitment: hex_array(&dto.owner_commitment, "prepare.ownerCommitment")?,
        escrow_commitment: hex_array(&dto.escrow_commitment, "prepare.escrowCommitment")?,
        destination_commitment: hex_array(
            &dto.destination_commitment,
            "prepare.destinationCommitment",
        )?,
        asset_commitment: hex_array(&dto.asset_commitment, "prepare.assetCommitment")?,
        amount_commitment: hex_array(&dto.amount_commitment, "prepare.amountCommitment")?,
        local_instruction_digest: hex_array(
            &dto.local_instruction_digest,
            "prepare.localInstructionDigest",
        )?,
        local_relation_proof_digest: hex_array(
            &dto.local_relation_proof_digest,
            "prepare.localRelationProofDigest",
        )?,
        reserve_transfer_digest: hex_array(
            &dto.reserve_transfer_digest,
            "prepare.reserveTransferDigest",
        )?,
        claim_transfer_digest: hex_array(
            &dto.claim_transfer_digest,
            "prepare.claimTransferDigest",
        )?,
        refund_transfer_digest: hex_array(
            &dto.refund_transfer_digest,
            "prepare.refundTransferDigest",
        )?,
        arm_deadline: dto.arm_deadline,
        claim_deadline: dto.claim_deadline,
        refund_after: dto.refund_after,
        release_condition: hex_array(&dto.release_condition, "prepare.releaseCondition")?,
    };
    prepare.validate().map_err(|error| error.to_string())?;
    Ok(prepare)
}

pub(super) fn cross_domain_committee_from_dto(
    dto: CrossDomainCommitteeDto,
) -> Result<CrossDomainCommittee, String> {
    if dto.members.len() > 128 {
        return Err("cross-domain committee contains too many members".into());
    }
    let mut member_ids = BTreeSet::new();
    let mut members = Vec::new();
    for member in dto.members {
        let member_id = hex_array(&member.member_id, "committee.members.memberID")?;
        let record = CrossDomainCommitteeMember {
            member_id,
            key: member.key,
            weight: member.weight,
        };
        if !member_ids.insert(member_id) {
            return Err("cross-domain committee repeats a member".into());
        }
        members.push(record);
    }
    members.sort_by_key(|member| member.member_id);
    let committee = CrossDomainCommittee {
        domain: cross_domain_from_dto(dto.domain, "committee.domain")?,
        epoch: dto.epoch,
        quorum_weight: dto.quorum_weight,
        members,
    };
    committee.validate().map_err(|error| error.to_string())?;
    Ok(committee)
}

pub(super) fn cross_domain_receipt_from_dto(
    dto: CrossDomainReceiptDto,
) -> Result<FinalityReceipt, String> {
    if dto.signatures.len() > 128 {
        return Err("cross-domain receipt contains too many signatures".into());
    }
    Ok(FinalityReceipt {
        suite: dto.suite,
        committee_digest: hex_array(&dto.committee_digest, "receipt.committeeDigest")?,
        source_domain: cross_domain_from_dto(dto.source_domain, "receipt.sourceDomain")?,
        destination_domain: cross_domain_from_dto(
            dto.destination_domain,
            "receipt.destinationDomain",
        )?,
        destination_leg_id: hex_array(&dto.destination_leg_id, "receipt.destinationLegID")?,
        event_binding: hex_array(&dto.event_binding, "receipt.eventBinding")?,
        event: match dto.event.as_str() {
            "prepared" => ReceiptEvent::Prepared,
            "claimed" => ReceiptEvent::Claimed,
            "armed" => ReceiptEvent::Armed,
            "refunded" => ReceiptEvent::Refunded,
            _ => return Err("cross-domain receipt event is not supported".into()),
        },
        source_state_root: hex_array(&dto.source_state_root, "receipt.sourceStateRoot")?,
        source_block_id: hex_array(&dto.source_block_id, "receipt.sourceBlockID")?,
        source_height: dto.source_height,
        finalised_at: dto.finalised_at,
        validator_epoch: dto.validator_epoch,
        signatures: dto
            .signatures
            .into_iter()
            .map(|signed| {
                Ok(ReceiptSignature {
                    member_id: hex_array(&signed.member_id, "receipt.signatures.memberID")?,
                    signature: hex::decode(&signed.signature)
                        .map_err(|_| "receipt signature is not hex".to_string())?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?,
    })
}

pub(super) fn settlement_order_from_dto(
    dto: SettlementDto,
    name: &str,
) -> Result<SettlementOrder, String> {
    let order = SettlementOrder {
        operation_id: hex_array(&dto.operation_id, &format!("{name}.operationID"))?,
        nullifier: hex_array(&dto.nullifier, &format!("{name}.nullifier"))?,
        deadline: dto.deadline,
        payment_instruction_digest: hex_array(
            &dto.payment_instruction_digest,
            &format!("{name}.paymentInstructionDigest"),
        )?,
        proof_digest: hex_array(&dto.proof_digest, &format!("{name}.proofDigest"))?,
        market_statement_digest: hex_array(
            &dto.market_statement_digest,
            &format!("{name}.marketStatementDigest"),
        )?,
        legs: dto
            .legs
            .into_iter()
            .map(|leg| {
                Ok(StateLeg {
                    handle: hex_array(&leg.handle, &format!("{name}.legs.handle"))?,
                    asset_id: hex_array(&leg.asset_id, &format!("{name}.legs.assetID"))?,
                    before_commitment: hex_array(
                        &leg.before_commitment,
                        &format!("{name}.legs.beforeCommitment"),
                    )?,
                    after_commitment: hex_array(
                        &leg.after_commitment,
                        &format!("{name}.legs.afterCommitment"),
                    )?,
                    before_sequence: leg.before_sequence,
                })
            })
            .collect::<Result<Vec<_>, String>>()?,
    };
    order.body()?;
    Ok(order)
}

pub(super) fn register_cross_domain_domain(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(params, &["domain", "approval", "expectedBeforeRoot"])?;
    if state.cross_domain_local_domain.is_some() {
        return Err("cross-domain local domain is immutable once configured".into());
    }
    let dto: CrossDomainDto = field(params, "domain")?;
    let domain = cross_domain_from_dto(dto, "domain")?;
    if domain.chain_id == ZERO || domain.defmi_id == ZERO {
        return Err("cross-domain local domain contains a zero identifier".into());
    }
    let encoded = serde_json::to_vec(&domain).map_err(|error| error.to_string())?;
    let statement = cross_domain_configuration_statement(b"local-domain", &encoded);
    authorize(state, params, statement, authorizer)?;
    state.cross_domain_local_domain = Some(domain);
    Ok(statement)
}

pub(super) fn register_cross_domain_committee(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(params, &["committee", "approval", "expectedBeforeRoot"])?;
    let dto: CrossDomainCommitteeDto = field(params, "committee")?;
    let committee = cross_domain_committee_from_dto(dto)?;
    let local = state
        .cross_domain_local_domain
        .as_ref()
        .ok_or_else(|| "cross-domain local domain is not configured".to_string())?;
    if &committee.domain == local {
        return Err("remote committee cannot be registered as the local domain".into());
    }
    let encoded = serde_json::to_vec(&committee).map_err(|error| error.to_string())?;
    let statement = cross_domain_configuration_statement(b"remote-committee", &encoded);
    authorize(state, params, statement, authorizer)?;
    let key = cross_domain_committee_key(&committee.domain.id(), committee.epoch);
    if state.cross_domain_committees.contains_key(&key) {
        return Err("cross-domain committee epoch is already registered".into());
    }
    state.cross_domain_committees.insert(key, committee);
    Ok(statement)
}

pub(super) fn ensure_cross_domain_order(
    prepare: &CrossDomainPrepareLeg,
    order: &SettlementOrder,
    action: &[u8],
) -> Result<[u8; 32], String> {
    let (expected_statement, expected_handles, expected_deadline) = match action {
        b"prepare" => (
            prepare.reserve_transfer_digest,
            [prepare.owner_commitment, prepare.escrow_commitment],
            prepare.arm_deadline,
        ),
        b"claim" => (
            prepare.claim_transfer_digest,
            [prepare.escrow_commitment, prepare.destination_commitment],
            prepare.claim_deadline,
        ),
        b"refund" => (
            prepare.refund_transfer_digest,
            [prepare.escrow_commitment, prepare.owner_commitment],
            prepare.refund_after,
        ),
        _ => return Err("unknown cross-domain transfer action".into()),
    };
    let statement = order.statement()?;
    if statement != expected_statement
        || order.payment_instruction_digest != prepare.local_instruction_digest
        || order.proof_digest != prepare.local_relation_proof_digest
        || order.legs.len() != 2
    {
        return Err("cross-domain transfer differs from its private zkPI projection".into());
    }
    if action == b"refund" {
        if order.deadline < expected_deadline {
            return Err("cross-domain refund order expires before refund becomes available".into());
        }
    } else if action == b"claim" {
        if order.deadline < expected_deadline {
            return Err("cross-domain claim order expires before its release target".into());
        }
    } else if order.deadline != expected_deadline {
        return Err("cross-domain transfer deadline differs from its prepared deadline".into());
    }
    let asset_id = order.legs[0].asset_id;
    if order.legs[1].asset_id != asset_id
        || asset_id_commitment(&asset_id) != prepare.asset_commitment
    {
        return Err("cross-domain transfer is on the wrong asset rail".into());
    }
    let actual_handles = order
        .legs
        .iter()
        .map(|leg| handle_commitment(&leg.handle))
        .collect::<BTreeSet<_>>();
    if actual_handles != expected_handles.into_iter().collect() {
        return Err("cross-domain transfer uses the wrong source, escrow, or destination".into());
    }
    Ok(statement)
}

pub(super) fn validate_local_settlement(
    state: &State,
    order: &SettlementOrder,
    timestamp: u64,
) -> Result<(), String> {
    if timestamp > order.deadline {
        return Err("cross-domain settlement order has expired".into());
    }
    if state.operations.contains_key(&id_key(&order.operation_id)) {
        return Err("cross-domain settlement operation was already used".into());
    }
    if state.nullifiers.contains_key(&id_key(&order.nullifier)) {
        return Err("cross-domain settlement nullifier was already used".into());
    }
    for leg in &order.legs {
        let account = state
            .accounts
            .get(&id_key(&leg.handle))
            .ok_or_else(|| "cross-domain settlement names an unknown account".to_string())?;
        if account.asset_id != leg.asset_id
            || account.commitment != leg.before_commitment
            || account.sequence != leg.before_sequence
        {
            return Err("cross-domain settlement was proved against stale account state".into());
        }
        if !state
            .assets
            .get(&id_key(&leg.asset_id))
            .is_some_and(|asset| asset.active)
        {
            return Err("cross-domain settlement uses an inactive or unknown asset".into());
        }
        account
            .sequence
            .checked_add(1)
            .ok_or_else(|| "account sequence overflow".to_string())?;
    }
    Ok(())
}

pub(super) fn apply_local_settlement(
    state: &mut State,
    order: &SettlementOrder,
    statement: [u8; 32],
) {
    state.nullifiers.insert(
        id_key(&order.nullifier),
        NullifierRecord {
            deadline: order.deadline,
            statement,
        },
    );
    for leg in &order.legs {
        let account = state
            .accounts
            .get_mut(&id_key(&leg.handle))
            .expect("cross-domain account was validated");
        account.commitment = leg.after_commitment;
        account.sequence += 1;
    }
    state
        .operations
        .insert(id_key(&order.operation_id), statement);
}

pub(super) fn prepare_cross_domain(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &["prepare", "reserveOrder", "approval", "expectedBeforeRoot"],
    )?;
    let prepare = cross_domain_prepare_from_dto(field(params, "prepare")?)?;
    if state.cross_domain_local_domain.as_ref() != Some(&prepare.local_domain) {
        return Err("cross-domain prepare names the wrong local DeFMI".into());
    }
    if !state
        .cross_domain_committees
        .values()
        .any(|committee| committee.domain == prepare.remote_domain)
    {
        return Err("cross-domain prepare has no registered remote finality committee".into());
    }
    let order = settlement_order_from_dto(field(params, "reserveOrder")?, "reserveOrder")?;
    let transfer_statement = ensure_cross_domain_order(&prepare, &order, b"prepare")?;
    validate_local_settlement(state, &order, timestamp)?;
    let statement = cross_domain_statement(
        b"prepare",
        &prepare.local_leg_id,
        &prepare.digest(),
        &transfer_statement,
    );
    authorize(state, params, statement, authorizer)?;
    state
        .cross_domain
        .prepare(prepare, timestamp)
        .map_err(|error| error.to_string())?;
    apply_local_settlement(state, &order, transfer_statement);
    Ok(statement)
}

pub(super) fn remote_committee<'a>(
    state: &'a State,
    receipt: &FinalityReceipt,
) -> Result<&'a CrossDomainCommittee, String> {
    state
        .cross_domain_committees
        .get(&cross_domain_committee_key(
            &receipt.source_domain.id(),
            receipt.validator_epoch,
        ))
        .ok_or_else(|| "cross-domain receipt uses an unregistered committee epoch".to_string())
}

pub(super) fn enable_cross_domain_recovery(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(params, &["approval", "expectedBeforeRoot"])?;
    let domain = state
        .cross_domain_local_domain
        .as_ref()
        .ok_or("cross-domain ledger is not configured")?;
    if state.cross_domain.peer_finality_required {
        return Err("cross-domain peer finality is already active".into());
    }
    let statement = cross_domain_configuration_statement(b"require-peer-finality:v1", &domain.id());
    authorize(state, params, statement, authorizer)?;
    state.cross_domain.peer_finality_required = true;
    Ok(statement)
}

pub(super) fn apply_cross_domain_receipt(
    state: &mut State,
    method: &str,
    params: &Map<String, Value>,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["localLegID", "remoteReceipt"])?;
    let local_leg_id = hex_array(
        params
            .get("localLegID")
            .and_then(Value::as_str)
            .ok_or_else(|| "localLegID must be hex".to_string())?,
        "localLegID",
    )?;
    let receipt = cross_domain_receipt_from_dto(field(params, "remoteReceipt")?)?;
    let committee = remote_committee(state, &receipt)?.clone();
    if state.cross_domain.peer_finality_required
        && state.cross_domain_committees.values().any(|candidate| {
            candidate.domain == receipt.source_domain && candidate.epoch > committee.epoch
        })
    {
        return Err("receipt requires re-attestation by the current source committee".into());
    }
    let book = &mut state.cross_domain;
    match method {
        "defmivm.issueCrossDomainArm" => book.arm(local_leg_id, &receipt, &committee, timestamp),
        "defmivm.issueCrossDomainObserveClaim" => {
            book.observe_remote_claim(local_leg_id, &receipt, &committee, timestamp)
        }
        "defmivm.issueCrossDomainObservePeer" => {
            book.observe_peer_finality(local_leg_id, &receipt, &committee, timestamp)
        }
        _ => return Err("unknown cross-domain receipt method".into()),
    }
    .map_err(|error| error.to_string())
}

pub(super) fn claim_cross_domain(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &[
            "localLegID",
            "releaseWitness",
            "claimOrder",
            "approval",
            "expectedBeforeRoot",
        ],
    )?;
    let local_leg_id = hex_array(
        params
            .get("localLegID")
            .and_then(Value::as_str)
            .ok_or_else(|| "localLegID must be hex".to_string())?,
        "localLegID",
    )?;
    let witness = hex::decode(
        params
            .get("releaseWitness")
            .and_then(Value::as_str)
            .ok_or_else(|| "releaseWitness must be hex".to_string())?,
    )
    .map_err(|_| "releaseWitness is not hex".to_string())?;
    let prepare = state
        .cross_domain
        .legs
        .get(&local_leg_id)
        .ok_or_else(|| "unknown cross-domain leg".to_string())?
        .prepare
        .clone();
    let order = settlement_order_from_dto(field(params, "claimOrder")?, "claimOrder")?;
    let transfer_statement = ensure_cross_domain_order(&prepare, &order, b"claim")?;
    validate_local_settlement(state, &order, timestamp)?;
    let statement = cross_domain_statement(
        b"claim",
        &local_leg_id,
        &transfer_statement,
        &prepare.local_instruction_digest,
    );
    authorize(state, params, statement, authorizer)?;
    state
        .cross_domain
        .claim(local_leg_id, &witness, timestamp)
        .map_err(|error| error.to_string())?;
    apply_local_settlement(state, &order, transfer_statement);
    Ok(statement)
}

pub(super) fn refund_cross_domain(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &[
            "localLegID",
            "refundOrder",
            "approval",
            "expectedBeforeRoot",
        ],
    )?;
    let local_leg_id = hex_array(
        params
            .get("localLegID")
            .and_then(Value::as_str)
            .ok_or_else(|| "localLegID must be hex".to_string())?,
        "localLegID",
    )?;
    let prepare = state
        .cross_domain
        .legs
        .get(&local_leg_id)
        .ok_or_else(|| "unknown cross-domain leg".to_string())?
        .prepare
        .clone();
    let order = settlement_order_from_dto(field(params, "refundOrder")?, "refundOrder")?;
    let transfer_statement = ensure_cross_domain_order(&prepare, &order, b"refund")?;
    validate_local_settlement(state, &order, timestamp)?;
    let statement = cross_domain_statement(
        b"refund",
        &local_leg_id,
        &transfer_statement,
        &prepare.local_instruction_digest,
    );
    authorize(state, params, statement, authorizer)?;
    state
        .cross_domain
        .refund(local_leg_id, timestamp)
        .map_err(|error| error.to_string())?;
    apply_local_settlement(state, &order, transfer_statement);
    Ok(statement)
}
