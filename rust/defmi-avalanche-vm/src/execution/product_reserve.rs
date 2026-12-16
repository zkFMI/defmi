use super::*;

pub(super) fn reserve_product(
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
            "escrow",
            "approval",
            "expectedBeforeRoot",
        ],
    )?;
    let transition = credit_transition_from_dto(field(params, "transition")?, "transition")?;
    transition.body()?;
    let authorization =
        reservation_authorization_from_dto(field(params, "authorization")?, "authorization")?;
    authorization.body(&transition)?;
    if authorization.role == ReservationRole::Taker
        && authorization.authorization_digest != authorization.mandate_digest
    {
        return Err("Taker reservation is not bound to its signed execution mandate".into());
    }
    let dto: ReservationEscrowDto = field(params, "escrow")?;
    let escrow = ReservationEscrow {
        source_handle: hex_array(&dto.source_handle, "escrow.sourceHandle")?,
        escrow_handle: hex_array(&dto.escrow_handle, "escrow.escrowHandle")?,
        asset_id: hex_array(&dto.asset_id, "escrow.assetID")?,
        amount_commitment: hex_array(&dto.amount_commitment, "escrow.amountCommitment")?,
        source_before_commitment: hex_array(
            &dto.source_before_commitment,
            "escrow.sourceBeforeCommitment",
        )?,
        source_after_commitment: hex_array(
            &dto.source_after_commitment,
            "escrow.sourceAfterCommitment",
        )?,
        source_before_sequence: dto.source_before_sequence,
        proof_digest: hex_array(&dto.proof_digest, "escrow.proofDigest")?,
    };
    escrow.body()?;
    if escrow.source_handle == escrow.escrow_handle
        || escrow.asset_id != authorization.asset_id
        || escrow.amount_commitment != transition.amount_commitment
        || escrow.statement()? != authorization.escrow_digest
    {
        return Err("reservation escrow differs from its signed authorization".into());
    }
    let statement = authorization.statement(&transition)?;
    authorize(state, params, statement, authorizer)?;
    if state
        .operations
        .contains_key(&id_key(&transition.operation_id))
        || state
            .reservation_bindings
            .contains_key(&id_key(&transition.hold_id))
        || state
            .reservation_escrows
            .contains_key(&id_key(&transition.hold_id))
    {
        return Err("reservation operation or hold identifier was already used".into());
    }
    if state
        .reservation_bindings
        .values()
        .any(|binding| binding.reserve_nullifier == authorization.reserve_nullifier)
    {
        return Err("reserve nullifier was already used".into());
    }
    if authorization.role == ReservationRole::Taker
        && state.reservation_bindings.values().any(|binding| {
            binding.role == "taker"
                && (binding.rfq_nullifier == authorization.rfq_nullifier
                    || binding.admission_ticket_id == authorization.admission_ticket_id
                    || binding.admission_receipt_digest == authorization.admission_receipt_digest
                    || (binding.admission_batch_id == authorization.admission_batch_id
                        && binding.admission_sequence == authorization.admission_sequence))
        })
    {
        return Err("Taker RFQ or admission lane was already reserved".into());
    }
    let facility_key = id_key(&transition.facility_id);
    let mut facility = state
        .credit_facilities
        .get(&facility_key)
        .cloned()
        .ok_or_else(|| "bound reserve names an unknown facility".to_string())?;
    if facility.beneficiary_commitment != authorization.entity_commitment
        || facility.rail_asset_id != authorization.asset_id
    {
        return Err("reserve entity or asset does not match its facility".into());
    }
    if facility.sequence != transition.before_sequence
        || facility.available_commitment != transition.before_available_commitment
        || facility.held_commitment != transition.before_held_commitment
        || facility.outstanding_commitment != transition.before_outstanding_commitment
    {
        return Err("reservation was proved against stale facility state".into());
    }
    if transition.kind != CreditTransitionKind::Hold
        || facility.status != "active"
        || timestamp < facility.valid_from
        || timestamp > facility.valid_until
        || transition.expires_at < timestamp
        || transition.expires_at > facility.valid_until
        || transition.before_outstanding_commitment != transition.after_outstanding_commitment
    {
        return Err("reservation cannot create a valid active facility hold".into());
    }
    let hold_key = id_key(&transition.hold_id);
    if state.credit_holds.contains_key(&hold_key) {
        return Err("credit hold identifier is already registered".into());
    }
    let source = state
        .accounts
        .get(&id_key(&escrow.source_handle))
        .cloned()
        .ok_or_else(|| "reservation escrow names an unknown source account".to_string())?;
    if source.asset_id != escrow.asset_id
        || source.commitment != escrow.source_before_commitment
        || source.sequence != escrow.source_before_sequence
    {
        return Err("reservation escrow was proved against stale source-account state".into());
    }

    let mut admission_update = None;
    if authorization.role == ReservationRole::Taker {
        let batch_key = id_key(&authorization.admission_batch_id);
        let batch = state
            .admission_batches
            .get(&batch_key)
            .cloned()
            .ok_or_else(|| "Taker reserve has no registered admission batch".to_string())?;
        if timestamp > batch.expires_at
            || authorization.admission_epoch != batch.epoch
            || authorization.admission_slot != batch.slot
        {
            return Err("Taker admission is expired or differs from its batch".into());
        }
        let expected = CertifiedAdmissionLane {
            slot: authorization.admission_slot,
            sequence: authorization.admission_sequence,
            principal_digest: ZERO,
            ticket_id: authorization.admission_ticket_id,
            claim_digest: authorization.mandate_digest,
            cluster_digest: batch.batch_digest,
            order_digest: batch.order_digest,
        }
        .digest(batch.venue_id, batch.epoch)?;
        let (next_sequence, last_sequence) =
            admission_batch_sequence_window(state, &authorization.admission_batch_id, &batch)?;
        if expected != authorization.admission_receipt_digest
            || authorization.admission_sequence != next_sequence
            || authorization.admission_sequence > last_sequence
        {
            return Err("Taker mandate is not the next certified admission claim".into());
        }
        let entry_key = admission_entry_key(
            &authorization.admission_batch_id,
            authorization.admission_sequence,
        );
        let entry = state
            .admission_entries
            .get(&entry_key)
            .ok_or_else(|| "admission plan omits the Taker lane".to_string())?;
        if entry.admission_digest != authorization.admission_receipt_digest
            || entry.consumed_by != ZERO
        {
            return Err("Taker admission lane differs or was already consumed".into());
        }
        admission_update = Some((batch_key, batch, entry_key));
    }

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
    let source = state
        .accounts
        .get_mut(&id_key(&escrow.source_handle))
        .expect("source account was validated");
    source.commitment = escrow.source_after_commitment;
    source.sequence = source
        .sequence
        .checked_add(1)
        .ok_or_else(|| "source account sequence overflow".to_string())?;
    state.reservation_escrows.insert(
        hold_key,
        ReservationEscrowRecord {
            source_handle: escrow.source_handle,
            escrow_handle: escrow.escrow_handle,
            asset_id: escrow.asset_id,
            amount_commitment: escrow.amount_commitment,
            source_before_commitment: escrow.source_before_commitment,
            source_after_commitment: escrow.source_after_commitment,
            source_before_sequence: escrow.source_before_sequence,
            proof_digest: escrow.proof_digest,
            status: "active".into(),
            settlement_digest: ZERO,
        },
    );
    if let Some((batch_key, mut batch, entry_key)) = admission_update {
        state
            .admission_entries
            .get_mut(&entry_key)
            .expect("admission entry was validated")
            .consumed_by = transition.operation_id;
        batch.consumed = batch
            .consumed
            .checked_add(1)
            .ok_or_else(|| "admission cursor overflowed".to_string())?;
        state.admission_batches.insert(batch_key, batch);
    }
    state
        .operations
        .insert(id_key(&transition.operation_id), transition.statement()?);
    Ok(statement)
}

pub(super) fn reserve_note_product(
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
            "escrow",
            "approval",
            "expectedBeforeRoot",
        ],
    )?;
    let transition = credit_transition_from_dto(field(params, "transition")?, "transition")?;
    transition.body()?;
    let authorization =
        reservation_authorization_from_dto(field(params, "authorization")?, "authorization")?;
    authorization.body(&transition)?;
    if authorization.role == ReservationRole::Taker
        && authorization.authorization_digest != authorization.mandate_digest
    {
        return Err("Taker reservation is not bound to its signed execution mandate".into());
    }
    let dto: NoteReservationEscrowDto = field(params, "escrow")?;
    let escrow = NoteReservationEscrow {
        spend: note_spend_from_dto(dto.spend, "escrow.spend")?,
        escrow_note_id: hex_array(&dto.escrow_note_id, "escrow.escrowNoteID")?,
        delegation_digest: hex_array(&dto.delegation_digest, "escrow.delegationDigest")?,
    };
    escrow.body(&transition, &authorization)?;
    if escrow.statement(&transition, &authorization)? != authorization.escrow_digest {
        return Err("anonymous escrow differs from the signed reservation".into());
    }
    let statement = authorization.statement(&transition)?;
    authorize(state, params, statement, authorizer)?;
    let hold_key = id_key(&transition.hold_id);
    if state
        .operations
        .contains_key(&id_key(&transition.operation_id))
        || state.reservation_bindings.contains_key(&hold_key)
        || state.note_reservations.contains_key(&hold_key)
        || state.credit_holds.contains_key(&hold_key)
    {
        return Err("anonymous reservation operation or hold was already used".into());
    }
    if state
        .reservation_bindings
        .values()
        .any(|binding| binding.reserve_nullifier == authorization.reserve_nullifier)
    {
        return Err("reserve nullifier was already used".into());
    }
    if authorization.role == ReservationRole::Taker
        && state.reservation_bindings.values().any(|binding| {
            binding.role == "taker"
                && (binding.rfq_nullifier == authorization.rfq_nullifier
                    || binding.admission_ticket_id == authorization.admission_ticket_id
                    || binding.admission_receipt_digest == authorization.admission_receipt_digest
                    || (binding.admission_batch_id == authorization.admission_batch_id
                        && binding.admission_sequence == authorization.admission_sequence))
        })
    {
        return Err("Taker RFQ or admission lane was already reserved".into());
    }
    let facility_key = id_key(&transition.facility_id);
    let mut facility = state
        .credit_facilities
        .get(&facility_key)
        .cloned()
        .ok_or_else(|| "anonymous reserve names an unknown facility".to_string())?;
    if facility.beneficiary_commitment != authorization.entity_commitment
        || facility.rail_asset_id != authorization.asset_id
    {
        return Err("anonymous reserve entity or asset does not match its facility".into());
    }
    if facility.sequence != transition.before_sequence
        || facility.available_commitment != transition.before_available_commitment
        || facility.held_commitment != transition.before_held_commitment
        || facility.outstanding_commitment != transition.before_outstanding_commitment
    {
        return Err("anonymous reservation was proved against stale facility state".into());
    }
    if transition.kind != CreditTransitionKind::Hold
        || facility.status != "active"
        || timestamp < facility.valid_from
        || timestamp > facility.valid_until
        || transition.expires_at < timestamp
        || transition.expires_at > facility.valid_until
        || transition.before_outstanding_commitment != transition.after_outstanding_commitment
    {
        return Err("anonymous reservation cannot create a valid active facility hold".into());
    }
    check_note_spend(state, &escrow.spend, None, true)?;

    let mut admission_update = None;
    if authorization.role == ReservationRole::Taker {
        let batch_key = id_key(&authorization.admission_batch_id);
        let batch = state
            .admission_batches
            .get(&batch_key)
            .cloned()
            .ok_or_else(|| "Taker reserve has no registered admission batch".to_string())?;
        if timestamp > batch.expires_at
            || authorization.admission_epoch != batch.epoch
            || authorization.admission_slot != batch.slot
        {
            return Err("Taker admission is expired or differs from its batch".into());
        }
        let expected = CertifiedAdmissionLane {
            slot: authorization.admission_slot,
            sequence: authorization.admission_sequence,
            principal_digest: ZERO,
            ticket_id: authorization.admission_ticket_id,
            claim_digest: authorization.mandate_digest,
            cluster_digest: batch.batch_digest,
            order_digest: batch.order_digest,
        }
        .digest(batch.venue_id, batch.epoch)?;
        let (next_sequence, last_sequence) =
            admission_batch_sequence_window(state, &authorization.admission_batch_id, &batch)?;
        if expected != authorization.admission_receipt_digest
            || authorization.admission_sequence != next_sequence
            || authorization.admission_sequence > last_sequence
        {
            return Err("Taker mandate is not the next certified admission claim".into());
        }
        let entry_key = admission_entry_key(
            &authorization.admission_batch_id,
            authorization.admission_sequence,
        );
        let entry = state
            .admission_entries
            .get(&entry_key)
            .ok_or_else(|| "admission plan omits the Taker lane".to_string())?;
        if entry.admission_digest != authorization.admission_receipt_digest
            || entry.consumed_by != ZERO
        {
            return Err("Taker admission lane differs or was already consumed".into());
        }
        admission_update = Some((batch_key, batch, entry_key));
    }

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
    apply_note_spend(state, &escrow.spend, transition.expires_at, statement)?;
    state.note_reservations.insert(
        hold_key,
        NoteReservationRecord {
            escrow_note_id: escrow.escrow_note_id,
            asset_id: escrow.spend.asset_id,
            amount_commitment: transition.amount_commitment,
            proof_digest: escrow.spend.proof_digest,
            delegation_digest: escrow.delegation_digest,
            status: "active".into(),
            settlement_digest: ZERO,
        },
    );
    if let Some((batch_key, mut batch, entry_key)) = admission_update {
        state
            .admission_entries
            .get_mut(&entry_key)
            .expect("admission entry was validated")
            .consumed_by = transition.operation_id;
        batch.consumed = batch
            .consumed
            .checked_add(1)
            .ok_or_else(|| "admission cursor overflowed".to_string())?;
        state.admission_batches.insert(batch_key, batch);
    }
    state
        .operations
        .insert(id_key(&transition.operation_id), transition.statement()?);
    Ok(statement)
}
