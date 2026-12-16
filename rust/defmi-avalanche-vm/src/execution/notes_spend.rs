use super::*;

pub(super) fn register_standing_note_pool(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["registration", "approval", "expectedBeforeRoot"])?;
    let dto: StandingNotePoolRegistrationDto = field(params, "registration")?;
    let registration = StandingNotePoolRegistration {
        operation_id: hex_array(&dto.operation_id, "registration.operationID")?,
        pool_id: hex_array(&dto.pool_id, "registration.poolID")?,
        venue_id: hex_array(&dto.venue_id, "registration.venueID")?,
        defmi_id: hex_array(&dto.defmi_id, "registration.defmiID")?,
        entity_commitment: hex_array(&dto.entity_commitment, "registration.entityCommitment")?,
        policy_digest: hex_array(&dto.policy_digest, "registration.policyDigest")?,
        mandate_digest: hex_array(&dto.mandate_digest, "registration.mandateDigest")?,
        asset_id: hex_array(&dto.asset_id, "registration.assetID")?,
        direction: dto.direction,
        maximum_amount_commitment: hex_array(
            &dto.maximum_amount_commitment,
            "registration.maximumAmountCommitment",
        )?,
        pool_note_id: hex_array(&dto.pool_note_id, "registration.poolNoteID")?,
        delegation_digest: hex_array(&dto.delegation_digest, "registration.delegationDigest")?,
        committee_epoch: dto.committee_epoch,
        valid_until: dto.valid_until,
        spend: note_spend_from_dto(dto.spend, "registration.spend")?,
    };
    registration.body()?;
    let statement = registration.statement()?;
    authorize(state, params, statement, authorizer)?;
    if timestamp == 0 || timestamp > registration.valid_until {
        return Err("standing note pool registration is expired".into());
    }
    let operation_key = id_key(&registration.operation_id);
    let pool_key = id_key(&registration.pool_id);
    if state.operations.contains_key(&operation_key)
        || state.standing_note_pools.contains_key(&pool_key)
    {
        return Err("standing note pool operation or identity was already used".into());
    }
    let verifier = state
        .settlement_verifiers
        .get(&id_key(&settlement_verifier_key(
            registration.venue_id,
            registration.committee_epoch,
        )))
        .ok_or_else(|| "standing note pool has no registered proof committee".to_string())?;
    if verifier.defmi_id != registration.defmi_id
        || timestamp < verifier.valid_from
        || timestamp > verifier.valid_until
        || registration.valid_until > verifier.valid_until
    {
        return Err("standing note pool is outside its proof committee epoch".into());
    }
    check_note_spend(state, &registration.spend, None, true)?;
    apply_note_spend(
        state,
        &registration.spend,
        registration.valid_until,
        statement,
    )?;
    state.standing_note_pools.insert(
        pool_key,
        StandingNotePoolRecord {
            venue_id: registration.venue_id,
            defmi_id: registration.defmi_id,
            entity_commitment: registration.entity_commitment,
            policy_digest: registration.policy_digest,
            mandate_digest: registration.mandate_digest,
            asset_id: registration.asset_id,
            direction: registration.direction,
            maximum_amount_commitment: registration.maximum_amount_commitment,
            current_pool_note_id: registration.pool_note_id,
            delegation_digest: registration.delegation_digest,
            committee_epoch: registration.committee_epoch,
            valid_until: registration.valid_until,
            sequence: 0,
            status: "active".into(),
            statement,
        },
    );
    state.operations.insert(operation_key, statement);
    Ok(statement)
}

pub(super) fn standing_note_pool_allocation_from_params(
    params: &Map<String, Value>,
) -> Result<
    (
        CreditFacilityTransition,
        ReservationAuthorization,
        StandingNotePoolAllocation,
    ),
    String,
> {
    let transition = credit_transition_from_dto(field(params, "transition")?, "transition")?;
    let authorization =
        reservation_authorization_from_dto(field(params, "authorization")?, "authorization")?;
    let dto: StandingNotePoolAllocationDto = field(params, "allocation")?;
    let committee_signature = hex::decode(&dto.committee_signature)
        .map_err(|_| "allocation.committeeSignature is not hexadecimal".to_string())?;
    if committee_signature.is_empty() || committee_signature.len() > 512 {
        return Err("allocation committee signature is outside its bound".into());
    }
    let allocation = StandingNotePoolAllocation {
        pool_id: hex_array(&dto.pool_id, "allocation.poolID")?,
        delegation_digest: hex_array(&dto.delegation_digest, "allocation.delegationDigest")?,
        committee_epoch: dto.committee_epoch,
        expected_pool_sequence: dto.expected_pool_sequence,
        previous_pool_note_id: hex_array(
            &dto.previous_pool_note_id,
            "allocation.previousPoolNoteID",
        )?,
        previous_amount_commitment: hex_array(
            &dto.previous_amount_commitment,
            "allocation.previousAmountCommitment",
        )?,
        escrow_note: note_output_from_dto(dto.escrow_note, "allocation.escrowNote")?,
        remainder_note: note_output_from_dto(dto.remainder_note, "allocation.remainderNote")?,
        proof_job_id: hex_array(&dto.proof_job_id, "allocation.proofJobID")?,
        quote_proof_digest: hex_array(&dto.quote_proof_digest, "allocation.quoteProofDigest")?,
        dvp_proof_digest: hex_array(&dto.dvp_proof_digest, "allocation.dvpProofDigest")?,
        remainder_range_proof_digest: hex_array(
            &dto.remainder_range_proof_digest,
            "allocation.remainderRangeProofDigest",
        )?,
        committee_signature,
        pq_authorization: dto.pq_authorization,
    };
    Ok((transition, authorization, allocation))
}

pub(super) fn allocate_standing_note_pool(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &[
            "transition",
            "authorization",
            "allocation",
            "approval",
            "expectedBeforeRoot",
        ],
    )?;
    let (transition, authorization, allocation) =
        standing_note_pool_allocation_from_params(params)?;
    allocation.body(&transition, &authorization)?;
    if allocation.statement(&transition, &authorization)? != authorization.escrow_digest {
        return Err("standing allocation differs from the signed reservation".into());
    }
    authorization.body(&transition)?;
    let statement = authorization.statement(&transition)?;
    authorize(state, params, statement, authorizer)?;

    let operation_key = id_key(&transition.operation_id);
    let hold_key = id_key(&transition.hold_id);
    if state.operations.contains_key(&operation_key)
        || state.reservation_bindings.contains_key(&hold_key)
        || state.note_reservations.contains_key(&hold_key)
        || state.credit_holds.contains_key(&hold_key)
        || state
            .reservation_bindings
            .values()
            .any(|binding| binding.reserve_nullifier == authorization.reserve_nullifier)
    {
        return Err("standing allocation operation, hold, or nullifier was already used".into());
    }

    let pool_key = id_key(&allocation.pool_id);
    let mut pool = state
        .standing_note_pools
        .get(&pool_key)
        .cloned()
        .ok_or_else(|| "standing allocation names an unknown parent pool".to_string())?;
    if pool.status != "active"
        || pool.delegation_digest != allocation.delegation_digest
        || pool.committee_epoch != allocation.committee_epoch
        || pool.sequence != allocation.expected_pool_sequence
        || pool.current_pool_note_id != allocation.previous_pool_note_id
        || pool.entity_commitment != authorization.entity_commitment
        || pool.policy_digest != authorization.authorization_digest
        || pool.mandate_digest != authorization.mandate_digest
        || pool.asset_id != authorization.asset_id
        || pool.direction != authorization.direction
        || timestamp > pool.valid_until
        || transition.expires_at > pool.valid_until
    {
        return Err("standing allocation is stale or outside its Maker mandate".into());
    }
    let previous = state
        .notes
        .get(&id_key(&pool.current_pool_note_id))
        .ok_or_else(|| "standing allocation parent note is absent".to_string())?;
    if previous.asset_id != pool.asset_id
        || previous.lock_id != allocation.pool_id
        || previous.value_commitment != allocation.previous_amount_commitment
    {
        return Err("standing allocation parent note differs from consensus state".into());
    }
    let verifier = state
        .settlement_verifiers
        .get(&id_key(&settlement_verifier_key(
            pool.venue_id,
            pool.committee_epoch,
        )))
        .ok_or_else(|| "standing allocation has no proof committee".to_string())?;
    if verifier.defmi_id != pool.defmi_id
        || timestamp < verifier.valid_from
        || timestamp > verifier.valid_until
    {
        return Err("standing allocation proof committee is outside its epoch".into());
    }
    let public = frost::keys::PublicKeyPackage::deserialize(&verifier.frost_public_package)
        .map_err(|_| "standing allocation FROST package is invalid".to_string())?;
    allocation.verify_committee_signature(
        &transition,
        &authorization,
        &public,
        &verifier.pq_committee,
        timestamp,
    )?;

    let facility_key = id_key(&transition.facility_id);
    let mut facility = state
        .credit_facilities
        .get(&facility_key)
        .cloned()
        .ok_or_else(|| "standing allocation names an unknown facility".to_string())?;
    if facility.beneficiary_commitment != authorization.entity_commitment
        || facility.rail_asset_id != authorization.asset_id
        || facility.sequence != transition.before_sequence
        || facility.available_commitment != transition.before_available_commitment
        || facility.held_commitment != transition.before_held_commitment
        || facility.outstanding_commitment != transition.before_outstanding_commitment
        || transition.kind != CreditTransitionKind::Hold
        || facility.status != "active"
        || timestamp < facility.valid_from
        || timestamp > facility.valid_until
        || transition.expires_at < timestamp
        || transition.expires_at > facility.valid_until
        || transition.before_outstanding_commitment != transition.after_outstanding_commitment
    {
        return Err("standing allocation cannot create a valid facility hold".into());
    }
    let point = |encoded: [u8; 32], name: &str| {
        CompressedRistretto(encoded)
            .decompress()
            .ok_or_else(|| format!("standing allocation {name} is not a canonical commitment"))
    };
    let before_available = point(
        transition.before_available_commitment,
        "before-available balance",
    )?;
    let after_available = point(
        transition.after_available_commitment,
        "after-available balance",
    )?;
    let before_held = point(transition.before_held_commitment, "before-held balance")?;
    let after_held = point(transition.after_held_commitment, "after-held balance")?;
    let amount = point(transition.amount_commitment, "hold amount")?;
    if before_available != after_available + amount || after_held != before_held + amount {
        return Err("standing allocation does not conserve its credit facility".into());
    }

    insert_note(state, &allocation.escrow_note)?;
    insert_note(state, &allocation.remainder_note)?;
    facility.available_commitment = transition.after_available_commitment;
    facility.held_commitment = transition.after_held_commitment;
    facility.outstanding_commitment = transition.after_outstanding_commitment;
    facility.sequence = facility
        .sequence
        .checked_add(1)
        .ok_or_else(|| "credit facility sequence overflow".to_string())?;
    state.credit_facilities.insert(facility_key, facility);
    state.credit_holds.insert(
        hold_key.clone(),
        CreditHoldRecord {
            facility_id: transition.facility_id,
            query_commitment: transition.query_commitment,
            amount_commitment: transition.amount_commitment,
            expires_at: transition.expires_at,
            status: "active".into(),
            settlement_digest: ZERO,
            created_sequence: transition.before_sequence + 1,
            updated_sequence: transition.before_sequence + 1,
        },
    );
    state.reservation_bindings.insert(
        hold_key.clone(),
        ReservationBindingRecord {
            role: authorization.role.as_str().into(),
            entity_commitment: authorization.entity_commitment,
            asset_id: authorization.asset_id,
            direction: authorization.direction,
            authorization_digest: authorization.authorization_digest,
            mandate_digest: authorization.mandate_digest,
            typed_reserve_digest: authorization.typed_reserve_digest,
            reserve_nullifier: authorization.reserve_nullifier,
            asset_link_proof_digest: authorization.asset_link_proof_digest,
            limit_price_commitment: authorization.limit_price_commitment,
            rfq_nullifier: authorization.rfq_nullifier,
            policy_version: authorization.policy_version,
            admission_ticket_id: authorization.admission_ticket_id,
            admission_slot: authorization.admission_slot,
            admission_receipt_digest: authorization.admission_receipt_digest,
            admission_epoch: authorization.admission_epoch,
            admission_sequence: authorization.admission_sequence,
            admission_batch_id: authorization.admission_batch_id,
            receipt_digest: statement,
        },
    );
    state.note_reservations.insert(
        hold_key,
        NoteReservationRecord {
            escrow_note_id: allocation.escrow_note.note_id,
            asset_id: allocation.escrow_note.asset_id,
            amount_commitment: transition.amount_commitment,
            proof_digest: allocation.dvp_proof_digest,
            delegation_digest: allocation.delegation_digest,
            status: "active".into(),
            settlement_digest: ZERO,
        },
    );
    pool.current_pool_note_id = allocation.remainder_note.note_id;
    pool.sequence = pool
        .sequence
        .checked_add(1)
        .ok_or_else(|| "standing note pool sequence overflow".to_string())?;
    state.standing_note_pools.insert(pool_key, pool);
    state
        .operations
        .insert(operation_key, transition.statement()?);
    Ok(statement)
}

/// Verify an allocation against the current canonical root and return the
/// exact intermediate state that an atomic settlement must bind, without
/// committing any mutation.
pub(crate) fn preview_standing_note_pool_allocation(
    state: &State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<Value, String> {
    let authorizer = &authorizer.at(timestamp);
    require_keys(
        params,
        &[
            "transition",
            "authorization",
            "allocation",
            "approval",
            "expectedBeforeRoot",
        ],
    )?;
    let (transition, _authorization, allocation) =
        standing_note_pool_allocation_from_params(params)?;
    let before_root = state.root();
    let mut candidate = state.clone();
    let statement = allocate_standing_note_pool(&mut candidate, params, authorizer, timestamp)?;
    let after_root = candidate.root();
    let pool = candidate
        .standing_note_pools
        .get(&id_key(&allocation.pool_id))
        .ok_or_else(|| "preview lost the standing note pool".to_string())?;
    let hold_key = id_key(&transition.hold_id);
    let reservation = candidate
        .note_reservations
        .get(&hold_key)
        .ok_or_else(|| "preview lost the Maker note reservation".to_string())?;
    let binding = candidate
        .reservation_bindings
        .get(&hold_key)
        .ok_or_else(|| "preview lost the Maker reservation binding".to_string())?;
    let hold = candidate
        .credit_holds
        .get(&hold_key)
        .ok_or_else(|| "preview lost the Maker credit hold".to_string())?;
    let facility = candidate
        .credit_facilities
        .get(&id_key(&transition.facility_id))
        .ok_or_else(|| "preview lost the Maker credit facility".to_string())?;
    Ok(serde_json::json!({
        "beforeStateRoot": hex::encode(before_root),
        "afterStateRoot": hex::encode(after_root),
        "statement": hex::encode(statement),
        "pool": {
            "poolID": hex::encode(allocation.pool_id),
            "currentPoolNoteID": hex::encode(pool.current_pool_note_id),
            "sequence": pool.sequence,
        },
        "reservation": {
            "holdID": hex::encode(transition.hold_id),
            "escrowNoteID": hex::encode(reservation.escrow_note_id),
            "assetID": hex::encode(reservation.asset_id),
            "amountCommitment": hex::encode(reservation.amount_commitment),
            "proofDigest": hex::encode(reservation.proof_digest),
            "delegationDigest": hex::encode(reservation.delegation_digest),
            "reserveReceiptDigest": hex::encode(binding.receipt_digest),
            "status": reservation.status,
        },
        "hold": {
            "holdID": hex::encode(transition.hold_id),
            "facilityID": hex::encode(hold.facility_id),
            "queryCommitment": hex::encode(hold.query_commitment),
            "amountCommitment": hex::encode(hold.amount_commitment),
            "expiresAt": hold.expires_at,
            "status": hold.status,
        },
        "facility": {
            "facilityID": hex::encode(transition.facility_id),
            "guarantorID": hex::encode(facility.guarantor_id),
            "beneficiaryCommitment": hex::encode(facility.beneficiary_commitment),
            "railAssetID": hex::encode(facility.rail_asset_id),
            "capCommitment": hex::encode(facility.cap_commitment),
            "availableCommitment": hex::encode(facility.available_commitment),
            "heldCommitment": hex::encode(facility.held_commitment),
            "outstandingCommitment": hex::encode(facility.outstanding_commitment),
            "overlimitCommitment": hex::encode(facility.overlimit_commitment),
            "collateralCommitment": hex::encode(facility.collateral_commitment),
            "riskPolicyDigest": hex::encode(facility.risk_policy_digest),
            "validFrom": facility.valid_from,
            "validUntil": facility.valid_until,
            "status": facility.status,
            "sequence": facility.sequence,
        },
    }))
}

pub(super) fn materialize_note_claim(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &["materialization", "approval", "expectedBeforeRoot"],
    )?;
    let dto: NoteClaimMaterializationDto = field(params, "materialization")?;
    let materialization = NoteClaimMaterialization {
        operation_id: hex_array(&dto.operation_id, "materialization.operationID")?,
        claim_id: hex_array(&dto.claim_id, "materialization.claimID")?,
        output: note_output_from_dto(dto.output, "materialization.output")?,
        ownership_proof_digest: hex_array(
            &dto.ownership_proof_digest,
            "materialization.ownershipProofDigest",
        )?,
    };
    materialization.body()?;
    let statement = materialization.statement()?;
    authorize(state, params, statement, authorizer)?;
    if state
        .operations
        .contains_key(&id_key(&materialization.operation_id))
    {
        return Err("operation identifier was already used".into());
    }
    let claim_key = id_key(&materialization.claim_id);
    let mut claim = state
        .note_claims
        .get(&claim_key)
        .cloned()
        .ok_or_else(|| "note claim is unknown".to_string())?;
    if state
        .application_reservations
        .contains_key(&id_key(&claim.source_hold_id))
    {
        return Err(
            "native application claims require the full recipient redemption signature".into(),
        );
    }
    if claim.status != "active"
        || claim.materialization != ZERO
        || claim.asset_id != materialization.output.asset_id
        || claim.value_commitment != materialization.output.value_commitment
    {
        return Err("claim materialization changes a final entitlement".into());
    }
    insert_note(state, &materialization.output)?;
    claim.status = "materialized".into();
    claim.materialization = statement;
    state.note_claims.insert(claim_key, claim);
    state
        .operations
        .insert(id_key(&materialization.operation_id), statement);
    Ok(statement)
}

pub(super) fn redeem_note_claim(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    now: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["redemption"])?;
    let redemption: defmi::claim_redemption::NoteClaimRedemption = field(params, "redemption")?;
    if redemption.before_root != state.root()
        || state
            .operations
            .contains_key(&id_key(&redemption.operation_id))
    {
        return Err("claim redemption has a stale parent or reused operation".into());
    }
    let key = id_key(&redemption.claim_id);
    let mut record = state
        .note_claims
        .get(&key)
        .cloned()
        .ok_or("note claim is unknown")?;
    if record.status != "active" || record.materialization != ZERO {
        return Err("claim was already redeemed".into());
    }
    let kind = match record.kind.as_str() {
        "delivery" => NoteClaimKind::Delivery,
        "refund" => NoteClaimKind::Refund,
        _ => return Err("claim kind is invalid".into()),
    };
    let claim = NoteClaim {
        claim_id: redemption.claim_id,
        asset_id: record.asset_id,
        value_commitment: record.value_commitment,
        recipient_commitment: record.recipient_commitment,
        authorization: record.authorization,
        source_hold_id: record.source_hold_id,
        kind,
        opening_envelope: record.opening_envelope.domain()?,
    };
    redemption.verify(&claim, authorizer.domain(), now)?;
    let statement = redemption.signing_message()?;
    let confidential = state.confidential.claim_assets.contains_key(&key);
    insert_note_with_confidentiality(state, &redemption.output, confidential)?;
    record.status = "materialized".into();
    record.materialization = statement;
    state.note_claims.insert(key, record);
    state
        .operations
        .insert(id_key(&redemption.operation_id), statement);
    Ok(statement)
}

pub(super) fn check_note_spend(
    state: &State,
    spend: &NoteSpend,
    required_note: Option<[u8; 32]>,
    require_unlocked_ring: bool,
) -> Result<(), String> {
    spend.validate()?;
    if !state
        .assets
        .get(&id_key(&spend.asset_id))
        .is_some_and(|asset| asset.active)
    {
        return Err("note spend uses an inactive or unknown asset".into());
    }
    if state
        .note_serials
        .contains_key(&id_key(&spend.serial_point))
    {
        return Err("note serial was already settled".into());
    }
    let mut required_found = required_note.is_none();
    for note_id in &spend.ring {
        let note = state
            .notes
            .get(&id_key(note_id))
            .ok_or_else(|| "note anonymity set names an unknown note".to_string())?;
        if note.asset_id != spend.asset_id {
            return Err("note anonymity set crosses asset rails".into());
        }
        if require_unlocked_ring && note.lock_id != ZERO {
            return Err("ordinary note spend includes a reservation-locked note".into());
        }
        if required_note == Some(*note_id) && note.lock_id == spend.input_lock_id {
            required_found = true;
        }
    }
    if !required_found {
        return Err("anonymity set omits the required escrow note".into());
    }
    if spend
        .outputs
        .iter()
        .any(|output| state.notes.contains_key(&id_key(&output.note_id)))
    {
        return Err("note spend reuses an existing output".into());
    }
    Ok(())
}

pub(super) fn apply_note_spend(
    state: &mut State,
    spend: &NoteSpend,
    deadline: u64,
    statement: [u8; 32],
) -> Result<(), String> {
    apply_note_spend_serial(state, spend, deadline, statement)?;
    for output in &spend.outputs {
        insert_note(state, output)?;
    }
    Ok(())
}

pub(super) fn apply_note_spend_serial(
    state: &mut State,
    spend: &NoteSpend,
    deadline: u64,
    statement: [u8; 32],
) -> Result<(), String> {
    let serial_key = id_key(&spend.serial_point);
    if state.note_serials.contains_key(&serial_key) {
        return Err("note serial was already settled".into());
    }
    state.note_serials.insert(
        serial_key,
        NoteSerialRecord {
            deadline,
            asset_id: spend.asset_id,
            ring_root: spend.ring_root,
            statement,
        },
    );
    Ok(())
}

pub(super) fn settle_notes(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["order", "approval", "expectedBeforeRoot"])?;
    let order = note_order_from_dto(field(params, "order")?)?;
    let statement = order.statement()?;
    authorize(state, params, statement, authorizer)?;
    if timestamp > order.deadline {
        return Err("note settlement has expired".into());
    }
    if state.operations.contains_key(&id_key(&order.operation_id)) {
        return Err("operation identifier was already used".into());
    }
    if state.nullifiers.contains_key(&id_key(&order.nullifier)) {
        return Err("payment nullifier was already settled".into());
    }
    for spend in &order.spends {
        if spend.input_lock_id != ZERO {
            return Err("ordinary note settlement cannot consume a reservation lock".into());
        }
        check_note_spend(state, spend, None, true)?;
        if spend.outputs.iter().any(|output| output.lock_id != ZERO) {
            return Err("ordinary note settlement cannot create a reservation lock".into());
        }
    }
    if order
        .consolidated_output
        .as_ref()
        .is_some_and(|output| state.notes.contains_key(&id_key(&output.note_id)))
    {
        return Err("note consolidation reuses an existing output".into());
    }
    state.nullifiers.insert(
        id_key(&order.nullifier),
        NullifierRecord {
            deadline: order.deadline,
            statement,
        },
    );
    state
        .operations
        .insert(id_key(&order.operation_id), statement);
    if let Some(output) = &order.consolidated_output {
        for spend in &order.spends {
            apply_note_spend_serial(state, spend, order.deadline, statement)?;
        }
        insert_note(state, output)?;
    } else {
        for spend in &order.spends {
            apply_note_spend(state, spend, order.deadline, statement)?;
        }
    }
    Ok(statement)
}
