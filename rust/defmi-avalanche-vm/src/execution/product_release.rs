use super::*;

pub(super) fn release_product(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["order", "approval", "expectedBeforeRoot"])?;
    let dto: ProductReleaseDto = field(params, "order")?;
    let refund_leg = StateLeg {
        handle: hex_array(&dto.refund_leg.handle, "order.refundLeg.handle")?,
        asset_id: hex_array(&dto.refund_leg.asset_id, "order.refundLeg.assetID")?,
        before_commitment: hex_array(
            &dto.refund_leg.before_commitment,
            "order.refundLeg.beforeCommitment",
        )?,
        after_commitment: hex_array(
            &dto.refund_leg.after_commitment,
            "order.refundLeg.afterCommitment",
        )?,
        before_sequence: dto.refund_leg.before_sequence,
    };
    let order = ProductReleaseOrder {
        transition: credit_transition_from_dto(dto.transition, "order.transition")?,
        role: match dto.role.as_str() {
            "maker" => ReservationRole::Maker,
            "taker" => ReservationRole::Taker,
            _ => return Err("order.role is not supported".into()),
        },
        reserve_receipt_digest: hex_array(
            &dto.reserve_receipt_digest,
            "order.reserveReceiptDigest",
        )?,
        typed_instruction_digest: hex_array(
            &dto.typed_instruction_digest,
            "order.typedInstructionDigest",
        )?,
        release_nullifier: hex_array(&dto.release_nullifier, "order.releaseNullifier")?,
        release_deadline: dto.release_deadline,
        asset_id: hex_array(&dto.asset_id, "order.assetID")?,
        asset_link_proof_digest: hex_array(
            &dto.asset_link_proof_digest,
            "order.assetLinkProofDigest",
        )?,
        refund_leg,
    };
    order.body()?;
    let statement = order.statement()?;
    authorize(state, params, statement, authorizer)?;
    if timestamp <= order.transition.expires_at || timestamp > order.release_deadline {
        return Err("product reservation is not yet releasable or release has expired".into());
    }
    if state
        .nullifiers
        .contains_key(&id_key(&order.release_nullifier))
    {
        return Err("release nullifier was already used".into());
    }
    if state
        .operations
        .contains_key(&id_key(&order.transition.operation_id))
    {
        return Err("release operation identifier was already used".into());
    }
    let hold_key = id_key(&order.transition.hold_id);
    let binding = state
        .reservation_bindings
        .get(&hold_key)
        .ok_or_else(|| "product release names an unknown reservation".to_string())?;
    if binding.role != order.role.as_str()
        || binding.asset_id != order.asset_id
        || binding.receipt_digest != order.reserve_receipt_digest
        || binding.authorization_digest != order.transition.query_commitment
    {
        return Err("release differs from the stored reservation".into());
    }
    match order.role {
        ReservationRole::Maker if binding.policy_version == 0 || binding.rfq_nullifier != ZERO => {
            return Err("Maker release is not policy-scoped".into());
        }
        ReservationRole::Taker
            if binding.policy_version != 0
                || binding.rfq_nullifier == ZERO
                || binding.mandate_digest != order.transition.query_commitment =>
        {
            return Err("Taker release is not RFQ-scoped".into());
        }
        _ => {}
    }
    let transition = &order.transition;
    if transition.kind != CreditTransitionKind::Release
        || transition.settlement_digest != ZERO
        || transition.before_outstanding_commitment != transition.after_outstanding_commitment
    {
        return Err("product release is not a pure expired-hold refund".into());
    }
    let facility_key = id_key(&transition.facility_id);
    let mut facility = state
        .credit_facilities
        .get(&facility_key)
        .cloned()
        .ok_or_else(|| "product release names an unknown facility".to_string())?;
    if facility.sequence != transition.before_sequence
        || facility.available_commitment != transition.before_available_commitment
        || facility.held_commitment != transition.before_held_commitment
        || facility.outstanding_commitment != transition.before_outstanding_commitment
        || facility.beneficiary_commitment != binding.entity_commitment
        || facility.rail_asset_id != order.asset_id
    {
        return Err("product release was proved against stale facility state".into());
    }
    let mut hold = state
        .credit_holds
        .get(&hold_key)
        .cloned()
        .ok_or_else(|| "product release names an unknown hold".to_string())?;
    if hold.facility_id != transition.facility_id
        || hold.query_commitment != transition.query_commitment
        || hold.amount_commitment != transition.amount_commitment
        || hold.expires_at != transition.expires_at
        || hold.status != "active"
    {
        return Err("product release was proved against stale hold state".into());
    }
    let mut escrow = state
        .reservation_escrows
        .get(&hold_key)
        .cloned()
        .ok_or_else(|| "product release names an unknown asset escrow".to_string())?;
    if escrow.status != "active"
        || escrow.source_handle != order.refund_leg.handle
        || escrow.asset_id != order.asset_id
        || escrow.amount_commitment != transition.amount_commitment
    {
        return Err("product release has no matching active asset escrow".into());
    }
    let account = state
        .accounts
        .get(&id_key(&order.refund_leg.handle))
        .ok_or_else(|| "product release refund account is unknown".to_string())?;
    if account.asset_id != order.asset_id
        || account.commitment != order.refund_leg.before_commitment
        || account.sequence != order.refund_leg.before_sequence
    {
        return Err("product release was proved against stale refund-account state".into());
    }

    facility.available_commitment = transition.after_available_commitment;
    facility.held_commitment = transition.after_held_commitment;
    facility.outstanding_commitment = transition.after_outstanding_commitment;
    facility.sequence = facility
        .sequence
        .checked_add(1)
        .ok_or_else(|| "credit facility sequence overflow".to_string())?;
    state.credit_facilities.insert(facility_key, facility);
    hold.status = "released".into();
    hold.settlement_digest = ZERO;
    hold.updated_sequence = transition.before_sequence + 1;
    state.credit_holds.insert(hold_key.clone(), hold);
    escrow.status = "released".into();
    escrow.settlement_digest = statement;
    state.reservation_escrows.insert(hold_key, escrow);
    state.nullifiers.insert(
        id_key(&order.release_nullifier),
        NullifierRecord {
            deadline: order.release_deadline,
            statement,
        },
    );
    let account = state
        .accounts
        .get_mut(&id_key(&order.refund_leg.handle))
        .expect("refund account was validated");
    account.commitment = order.refund_leg.after_commitment;
    account.sequence = account
        .sequence
        .checked_add(1)
        .ok_or_else(|| "refund account sequence overflow".to_string())?;
    state
        .operations
        .insert(id_key(&transition.operation_id), statement);
    release_linked_participant_reservation(
        state,
        order.reserve_receipt_digest,
        transition.amount_commitment,
        order.asset_id,
        order.role,
        statement,
        timestamp,
    )?;
    Ok(statement)
}

pub(super) fn product_note_release_from_dto(
    dto: ProductNoteReleaseDto,
    field_name: &str,
) -> Result<ProductNoteReleaseOrder, String> {
    let order = ProductNoteReleaseOrder {
        transition: credit_transition_from_dto(
            dto.transition,
            &format!("{field_name}.transition"),
        )?,
        role: match dto.role.as_str() {
            "maker" => ReservationRole::Maker,
            "taker" => ReservationRole::Taker,
            _ => return Err(format!("{field_name}.role is not supported")),
        },
        reserve_receipt_digest: hex_array(
            &dto.reserve_receipt_digest,
            &format!("{field_name}.reserveReceiptDigest"),
        )?,
        typed_instruction_digest: hex_array(
            &dto.typed_instruction_digest,
            &format!("{field_name}.typedInstructionDigest"),
        )?,
        release_nullifier: hex_array(
            &dto.release_nullifier,
            &format!("{field_name}.releaseNullifier"),
        )?,
        release_deadline: dto.release_deadline,
        asset_id: hex_array(&dto.asset_id, &format!("{field_name}.assetID"))?,
        asset_link_proof_digest: hex_array(
            &dto.asset_link_proof_digest,
            &format!("{field_name}.assetLinkProofDigest"),
        )?,
        escrow_note_id: hex_array(&dto.escrow_note_id, &format!("{field_name}.escrowNoteID"))?,
        spend: note_spend_from_dto(dto.spend, &format!("{field_name}.spend"))?,
    };
    order.body()?;
    Ok(order)
}

pub(super) fn apply_note_product_release(
    state: &mut State,
    order: ProductNoteReleaseOrder,
    statement: [u8; 32],
    timestamp: u64,
    certified_no_fill: bool,
) -> Result<[u8; 32], String> {
    if timestamp > order.release_deadline
        || (!certified_no_fill && timestamp <= order.transition.expires_at)
        || (certified_no_fill && timestamp > order.transition.expires_at)
    {
        return Err(if certified_no_fill {
            "certified no-fill release is late or has expired".into()
        } else {
            "anonymous reservation is not yet releasable or release has expired".into()
        });
    }
    if state
        .nullifiers
        .contains_key(&id_key(&order.release_nullifier))
    {
        return Err("release nullifier was already used".into());
    }
    if state
        .operations
        .contains_key(&id_key(&order.transition.operation_id))
    {
        return Err("release operation identifier was already used".into());
    }
    let hold_key = id_key(&order.transition.hold_id);
    let binding = state
        .reservation_bindings
        .get(&hold_key)
        .ok_or_else(|| "anonymous release names an unknown reservation".to_string())?;
    if binding.role != order.role.as_str()
        || binding.asset_id != order.asset_id
        || binding.receipt_digest != order.reserve_receipt_digest
        || binding.authorization_digest != order.transition.query_commitment
    {
        return Err("anonymous release differs from the stored reservation".into());
    }
    match order.role {
        ReservationRole::Maker if binding.policy_version == 0 || binding.rfq_nullifier != ZERO => {
            return Err("Maker release is not policy-scoped".into());
        }
        ReservationRole::Taker
            if binding.policy_version != 0
                || binding.rfq_nullifier == ZERO
                || binding.mandate_digest != order.transition.query_commitment =>
        {
            return Err("Taker release is not RFQ-scoped".into());
        }
        _ => {}
    }
    let transition = &order.transition;
    if transition.kind != CreditTransitionKind::Release
        || transition.settlement_digest != ZERO
        || transition.consumed_commitment != ZERO
        || transition.refund_commitment != ZERO
        || transition.after_held_commitment != ZERO
        || transition.before_outstanding_commitment != transition.after_outstanding_commitment
    {
        return Err("anonymous release is not a pure hold refund".into());
    }
    let before_available = settlement_point(
        transition.before_available_commitment,
        "release before-available balance",
    )?;
    let after_available = settlement_point(
        transition.after_available_commitment,
        "release after-available balance",
    )?;
    let before_held = settlement_point(
        transition.before_held_commitment,
        "release before-held balance",
    )?;
    let after_held = settlement_point(
        transition.after_held_commitment,
        "release after-held balance",
    )?;
    let amount = settlement_point(transition.amount_commitment, "release amount")?;
    if after_available != before_available + amount || before_held != after_held + amount {
        return Err("anonymous release does not conserve the facility balance".into());
    }
    let facility_key = id_key(&transition.facility_id);
    let mut facility = state
        .credit_facilities
        .get(&facility_key)
        .cloned()
        .ok_or_else(|| "anonymous release names an unknown facility".to_string())?;
    if facility.sequence != transition.before_sequence
        || facility.available_commitment != transition.before_available_commitment
        || facility.held_commitment != transition.before_held_commitment
        || facility.outstanding_commitment != transition.before_outstanding_commitment
        || facility.beneficiary_commitment != binding.entity_commitment
        || facility.rail_asset_id != order.asset_id
    {
        return Err("anonymous release was proved against stale facility state".into());
    }
    let mut hold = state
        .credit_holds
        .get(&hold_key)
        .cloned()
        .ok_or_else(|| "anonymous release names an unknown hold".to_string())?;
    if hold.facility_id != transition.facility_id
        || hold.query_commitment != transition.query_commitment
        || hold.amount_commitment != transition.amount_commitment
        || hold.expires_at != transition.expires_at
        || hold.status != "active"
    {
        return Err("anonymous release was proved against stale hold state".into());
    }
    let mut escrow = state
        .note_reservations
        .get(&hold_key)
        .cloned()
        .ok_or_else(|| "anonymous release has no escrow note".to_string())?;
    if escrow.status != "active"
        || escrow.escrow_note_id != order.escrow_note_id
        || escrow.asset_id != order.asset_id
        || escrow.amount_commitment != transition.amount_commitment
    {
        return Err("anonymous release has no matching active escrow note".into());
    }
    check_note_spend(state, &order.spend, Some(order.escrow_note_id), false)?;

    facility.available_commitment = transition.after_available_commitment;
    facility.held_commitment = transition.after_held_commitment;
    facility.outstanding_commitment = transition.after_outstanding_commitment;
    facility.sequence = facility
        .sequence
        .checked_add(1)
        .ok_or_else(|| "credit facility sequence overflow".to_string())?;
    state.credit_facilities.insert(facility_key, facility);
    hold.status = "released".into();
    hold.settlement_digest = ZERO;
    hold.updated_sequence = transition.before_sequence + 1;
    state.credit_holds.insert(hold_key.clone(), hold);
    escrow.status = "released".into();
    escrow.settlement_digest = statement;
    state.note_reservations.insert(hold_key, escrow);
    state.nullifiers.insert(
        id_key(&order.release_nullifier),
        NullifierRecord {
            deadline: order.release_deadline,
            statement,
        },
    );
    apply_note_spend(state, &order.spend, order.release_deadline, statement)?;
    state
        .operations
        .insert(id_key(&transition.operation_id), statement);
    release_linked_participant_reservation(
        state,
        order.reserve_receipt_digest,
        transition.amount_commitment,
        order.asset_id,
        order.role,
        statement,
        timestamp,
    )?;
    Ok(statement)
}

pub(super) fn release_note_product(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["order", "approval", "expectedBeforeRoot"])?;
    let dto: ProductNoteReleaseDto = field(params, "order")?;
    let order = product_note_release_from_dto(dto, "order")?;
    let statement = order.statement()?;
    authorize(state, params, statement, authorizer)?;
    apply_note_product_release(state, order, statement, timestamp, false)
}

pub(super) fn release_note_product_no_fill(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &["order", "evidence", "approval", "expectedBeforeRoot"],
    )?;
    let dto: ProductNoteNoFillReleaseDto = field(params, "order")?;
    let release = product_note_release_from_dto(dto.release, "order.release")?;
    let order = ProductNoteNoFillReleaseOrder {
        release,
        venue_id: hex_array(&dto.venue_id, "order.venueID")?,
        defmi_id: hex_array(&dto.defmi_id, "order.defmiID")?,
        admission_epoch: dto.admission_epoch,
        admission_sequence: dto.admission_sequence,
        no_fill_evidence_digest: hex_array(
            &dto.no_fill_evidence_digest,
            "order.noFillEvidenceDigest",
        )?,
    };
    order.body()?;
    let evidence_dto: MpcNoFillEvidenceDto = field(params, "evidence")?;
    let evidence = MpcNoFillEvidence {
        signed_taker_mandate: BASE64
            .decode(evidence_dto.signed_taker_mandate)
            .map_err(|_| "evidence.signedTakerMandate is not base64".to_string())?,
        public_result_attestations: BASE64
            .decode(evidence_dto.public_result_attestations)
            .map_err(|_| "evidence.publicResultAttestations is not base64".to_string())?,
        fill_mask: evidence_dto.fill_mask,
    };
    evidence.validate_encoding()?;
    if evidence.digest()? != order.no_fill_evidence_digest {
        return Err("no-fill release carries another evidence bundle".into());
    }
    let statement = order.statement()?;
    authorize(state, params, statement, authorizer)?;

    let transition = &order.release.transition;
    let hold_key = id_key(&transition.hold_id);
    let binding = state
        .reservation_bindings
        .get(&hold_key)
        .ok_or_else(|| "no-fill release names an unknown Taker reservation".to_string())?;
    if binding.role != ReservationRole::Taker.as_str()
        || binding.policy_version != 0
        || binding.admission_epoch != order.admission_epoch
        || binding.admission_sequence != order.admission_sequence
    {
        return Err("no-fill release differs from the admitted Taker reservation".into());
    }
    let mandate = evidence.mandate()?;
    mandate.verify_signature_at(timestamp)?;
    let mandate_digest = mandate.digest()?;
    let expected_direction = match mandate.direction {
        zkpi_committee::mandate::Direction::TakerBuys => 1,
        zkpi_committee::mandate::Direction::TakerSells => 2,
    };
    if mandate_digest != binding.mandate_digest
        || mandate_digest != binding.authorization_digest
        || mandate.reserve_id != transition.hold_id
        || mandate.rfq_nullifier != binding.rfq_nullifier
        || mandate.asset_id == ZERO
        || mandate.reserve_asset_id != order.release.asset_id
        || mandate.reserve_asset_id != binding.asset_id
        || mandate.maximum_amount_commitment != transition.amount_commitment
        || mandate.limit_price_commitment != binding.limit_price_commitment
        || mandate.entity_commitment != binding.entity_commitment
        || mandate.admission_ticket_id != binding.admission_ticket_id
        || mandate.admission_slot != binding.admission_slot
        || mandate.venue_id != order.venue_id
        || mandate.defmi_id != order.defmi_id
        || expected_direction != binding.direction
        || !mandate.auto_settle
    {
        return Err("no-fill evidence is not the pre-signed reserved RFQ".into());
    }
    if state
        .rfq_nullifiers
        .contains_key(&id_key(&mandate.rfq_nullifier))
    {
        return Err("RFQ nullifier was already settled or released".into());
    }
    let admission_batch = state
        .admission_batches
        .get(&id_key(&binding.admission_batch_id))
        .ok_or_else(|| "no-fill result has no registered admission batch".to_string())?;
    if admission_batch.venue_id != order.venue_id
        || admission_batch.epoch != order.admission_epoch
        || admission_batch.slot != binding.admission_slot
        || timestamp > admission_batch.expires_at
    {
        return Err("no-fill result differs from or outlived its admission batch".into());
    }
    let committee = state
        .admission_committees
        .get(&admission_committee_key(
            &admission_batch.venue_id,
            admission_batch.epoch,
        ))
        .ok_or_else(|| "no-fill result has no governance-pinned resident committee".to_string())?;
    if timestamp < committee.valid_from || timestamp > committee.valid_until {
        return Err("resident committee was not valid at no-fill release time".into());
    }
    let trusted_keys = committee
        .node_keys
        .iter()
        .map(|value| {
            zkpi_committee::application_crypto::VerifyingKey::from_bytes(value)
                .map_err(|_| "stored resident result key is invalid".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let attestations = evidence.attestations()?;
    let result =
        verify_public_result_lane(&attestations, &trusted_keys, admission_batch.order_digest)?;
    if result.slot != admission_batch.slot
        || result.sequence != order.admission_sequence
        || result.cluster_digest != admission_batch.batch_digest
        || result
            .masked_fill
            .checked_sub(i128::from(evidence.fill_mask))
            != Some(0)
    {
        return Err("resident committee did not certify zero fills for this RFQ lane".into());
    }

    let rfq_nullifier = mandate.rfq_nullifier;
    apply_note_product_release(state, order.release, statement, timestamp, true)?;
    state
        .rfq_nullifiers
        .insert(id_key(&rfq_nullifier), statement);
    Ok(statement)
}

pub(super) fn participant_mandate_role(role: ReservationRole) -> defmi::participant::MandateRole {
    match role {
        ReservationRole::Maker => defmi::participant::MandateRole::Maker,
        ReservationRole::Taker => defmi::participant::MandateRole::Taker,
    }
}

pub(super) fn release_linked_participant_reservation(
    state: &mut State,
    reserve_receipt_digest: [u8; 32],
    amount_commitment: [u8; 32],
    asset_id: [u8; 32],
    role: ReservationRole,
    release_proof_digest: [u8; 32],
    timestamp: u64,
) -> Result<(), String> {
    state
        .participant_registry
        .release_linked_reservation(
            defmi::participant::AutomaticReservationEvidence {
                underlying_reservation_digest: reserve_receipt_digest,
                amount_commitment,
                asset_id,
                role: participant_mandate_role(role),
                settlement_digest: ZERO,
                transition_proof_digest: release_proof_digest,
            },
            timestamp,
        )
        .map(|_| ())
        .map_err(|error| error.to_string())
}

pub(super) fn consume_linked_participant_reservations(
    state: &mut State,
    reservations: &[ReservationConsumption],
    settlement_digest: [u8; 32],
    dvp_proof_digest: [u8; 32],
    timestamp: u64,
) -> Result<(), String> {
    for consumption in reservations {
        let binding = state
            .reservation_bindings
            .get(&id_key(&consumption.transition.hold_id))
            .ok_or_else(|| "settled reservation binding disappeared".to_string())?;
        let evidence = defmi::participant::AutomaticReservationEvidence {
            underlying_reservation_digest: consumption.reserve_receipt_digest,
            amount_commitment: consumption.transition.amount_commitment,
            asset_id: binding.asset_id,
            role: participant_mandate_role(consumption.role),
            settlement_digest,
            transition_proof_digest: dvp_proof_digest,
        };
        state
            .participant_registry
            .consume_linked_reservation(evidence, timestamp)
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}
