use super::*;

pub(super) struct PreparedNoteProductReservation {
    pub(super) transition: CreditFacilityTransition,
    pub(super) transition_statement: [u8; 32],
    pub(super) facility_key: String,
    pub(super) facility: CreditFacilityRecord,
    pub(super) hold_key: String,
    pub(super) hold: CreditHoldRecord,
    pub(super) escrow: NoteReservationRecord,
}

pub(super) fn apply_note_product_settlement(
    state: &mut State,
    order: ProductNoteSettlementOrder,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    order.body()?;
    let statement = order.statement()?;
    if timestamp > order.settlement.deadline {
        return Err("anonymous product settlement has expired".into());
    }
    if state
        .operations
        .contains_key(&id_key(&order.settlement.operation_id))
    {
        return Err("settlement operation identifier was already used".into());
    }
    if state
        .nullifiers
        .contains_key(&id_key(&order.settlement.nullifier))
    {
        return Err("payment nullifier was already settled".into());
    }
    if state
        .rfq_nullifiers
        .contains_key(&id_key(&order.rfq_nullifier))
    {
        return Err("RFQ nullifier was already settled".into());
    }
    let payment_asset_id = order
        .settlement
        .spends
        .iter()
        .find(|spend| spend.asset_id != order.traded_asset_id)
        .map(|spend| spend.asset_id)
        .ok_or_else(|| "anonymous product settlement has no payment rail".to_string())?;
    let payment_asset = state
        .assets
        .get(&id_key(&payment_asset_id))
        .ok_or_else(|| "anonymous product payment asset is unknown".to_string())?;
    if !payment_asset.active || payment_asset.kind != "cash" {
        return Err("anonymous payment side is not an active cash rail".into());
    }
    if !state
        .assets
        .get(&id_key(&order.traded_asset_id))
        .is_some_and(|asset| asset.active)
    {
        return Err("anonymous traded asset is inactive or unknown".into());
    }

    let base_statement = order.settlement.statement()?;
    let mut direction = 0u8;
    let mut transition_operations = BTreeSet::new();
    let mut prepared = Vec::with_capacity(order.reservations.len());
    for consumption in &order.reservations {
        let transition = &consumption.transition;
        if consumption.reserve_receipt_digest == ZERO
            || !transition_operations.insert(transition.operation_id)
            || transition.operation_id == order.settlement.operation_id
            || state
                .operations
                .contains_key(&id_key(&transition.operation_id))
        {
            return Err("anonymous settlement repeats a used reservation operation".into());
        }
        let hold_key = id_key(&transition.hold_id);
        let binding = state
            .reservation_bindings
            .get(&hold_key)
            .ok_or_else(|| "anonymous settlement names an unknown reservation".to_string())?;
        if direction == 0 {
            direction = binding.direction;
        } else if direction != binding.direction {
            return Err("Maker and Taker reservations use different directions".into());
        }
        let mut expected_entity = order.taker_entity_commitment;
        let mut expected_authorization = order.taker_authorization_digest;
        let mut expected_mandate = order.taker_mandate_digest;
        let mut expected_asset = if direction == 1 {
            payment_asset_id
        } else {
            order.traded_asset_id
        };
        if consumption.role == ReservationRole::Maker {
            expected_entity = order.maker_entity_commitment;
            expected_authorization = order.maker_policy_digest;
            expected_mandate = order.maker_mandate_digest;
            expected_asset = if direction == 1 {
                order.traded_asset_id
            } else {
                payment_asset_id
            };
        }
        if binding.role != consumption.role.as_str()
            || binding.entity_commitment != expected_entity
            || binding.asset_id != expected_asset
            || binding.authorization_digest != expected_authorization
            || binding.mandate_digest != expected_mandate
            || binding.receipt_digest != consumption.reserve_receipt_digest
        {
            return Err("anonymous reservation differs from product settlement".into());
        }
        match consumption.role {
            ReservationRole::Maker
                if binding.policy_version == 0 || binding.rfq_nullifier != ZERO =>
            {
                return Err("Maker reservation is not policy-scoped".into());
            }
            ReservationRole::Taker
                if binding.rfq_nullifier != order.rfq_nullifier
                    || binding.admission_receipt_digest != order.admission_receipt_digest
                    || binding.admission_epoch != order.admission_epoch
                    || binding.admission_sequence != order.admission_sequence =>
            {
                return Err("Taker reservation is not for the admitted RFQ".into());
            }
            _ => {}
        }
        let expected_consumed = if (direction == 1 && consumption.role == ReservationRole::Maker)
            || (direction == 2 && consumption.role == ReservationRole::Taker)
        {
            order.quantity_commitment
        } else {
            order.cash_commitment
        };
        if transition.consumed_commitment != expected_consumed {
            return Err("guarantee consumption differs from proved anonymous DvP amount".into());
        }
        if transition.kind != CreditTransitionKind::Consume
            || transition.settlement_digest != base_statement
            || timestamp > transition.expires_at
        {
            return Err("anonymous reservation is not consumable by this DvP".into());
        }
        let facility_key = id_key(&transition.facility_id);
        let facility = state
            .credit_facilities
            .get(&facility_key)
            .cloned()
            .ok_or_else(|| "anonymous reservation facility is unknown".to_string())?;
        if facility.sequence != transition.before_sequence
            || facility.available_commitment != transition.before_available_commitment
            || facility.held_commitment != transition.before_held_commitment
            || facility.outstanding_commitment != transition.before_outstanding_commitment
            || facility.beneficiary_commitment != expected_entity
            || facility.rail_asset_id != expected_asset
        {
            return Err("anonymous consumption was proved against stale facility state".into());
        }
        let hold = state
            .credit_holds
            .get(&hold_key)
            .cloned()
            .ok_or_else(|| "anonymous reservation credit hold is unknown".to_string())?;
        if hold.facility_id != transition.facility_id
            || hold.query_commitment != transition.query_commitment
            || hold.amount_commitment != transition.amount_commitment
            || hold.expires_at != transition.expires_at
            || hold.status != "active"
        {
            return Err("anonymous consumption was proved against stale hold state".into());
        }
        let escrow = state
            .note_reservations
            .get(&hold_key)
            .cloned()
            .ok_or_else(|| "anonymous reservation escrow note is unknown".to_string())?;
        if escrow.status != "active"
            || escrow.asset_id != expected_asset
            || escrow.amount_commitment != transition.amount_commitment
        {
            return Err("reservation has no matching active escrow note".into());
        }
        let matching = order
            .settlement
            .spends
            .iter()
            .find(|spend| spend.hold_id == transition.hold_id)
            .ok_or_else(|| "reservation escrow note is omitted from DvP".to_string())?;
        if matching.asset_id != expected_asset
            || matching.escrow_note_id != escrow.escrow_note_id
            || matching.delegation_digest != escrow.delegation_digest
            || matching.proof_digest != order.dvp_proof_digest
        {
            return Err("reservation escrow note differs from the DvP".into());
        }
        let escrow_note = state
            .notes
            .get(&id_key(&escrow.escrow_note_id))
            .ok_or_else(|| "live reservation covenant note is missing".to_string())?;
        if escrow_note.asset_id != expected_asset
            || escrow_note.lock_id != transition.hold_id
            || escrow_note.value_commitment != transition.amount_commitment
        {
            return Err("live covenant note differs from its reservation".into());
        }
        let delivery = matching
            .claims
            .iter()
            .find(|claim| claim.kind == NoteClaimKind::Delivery)
            .map(|claim| claim.value_commitment);
        let refund = matching
            .claims
            .iter()
            .find(|claim| claim.kind == NoteClaimKind::Refund)
            .map(|claim| claim.value_commitment);
        if delivery != Some(transition.consumed_commitment)
            || refund != Some(transition.refund_commitment)
        {
            return Err("claim commitments differ from proved consumption and refund".into());
        }
        let serial = escrow_claim_serial(matching.escrow_note_id, matching.hold_id);
        if state.note_serials.contains_key(&id_key(&serial)) {
            return Err("reservation escrow note was already settled".into());
        }
        if matching
            .claims
            .iter()
            .any(|claim| state.note_claims.contains_key(&id_key(&claim.claim_id)))
        {
            return Err("anonymous settlement reuses a note claim".into());
        }
        prepared.push(PreparedNoteProductReservation {
            transition: transition.clone(),
            transition_statement: transition.statement()?,
            facility_key,
            facility,
            hold_key,
            hold,
            escrow,
        });
    }
    if !matches!(direction, 1 | 2) {
        return Err("anonymous product settlement has an unsupported direction".into());
    }

    for item in prepared {
        let mut facility = item.facility;
        facility.available_commitment = item.transition.after_available_commitment;
        facility.held_commitment = item.transition.after_held_commitment;
        facility.outstanding_commitment = item.transition.after_outstanding_commitment;
        facility.sequence = facility
            .sequence
            .checked_add(1)
            .ok_or_else(|| "credit facility sequence overflow".to_string())?;
        state.credit_facilities.insert(item.facility_key, facility);
        let mut hold = item.hold;
        hold.status = "consumed".into();
        hold.settlement_digest = item.transition.settlement_digest;
        hold.updated_sequence = item.transition.before_sequence + 1;
        state.credit_holds.insert(item.hold_key.clone(), hold);
        let mut escrow = item.escrow;
        escrow.status = "consumed".into();
        escrow.settlement_digest = statement;
        state.note_reservations.insert(item.hold_key, escrow);
        state.operations.insert(
            id_key(&item.transition.operation_id),
            item.transition_statement,
        );
    }
    state.nullifiers.insert(
        id_key(&order.settlement.nullifier),
        NullifierRecord {
            deadline: order.settlement.deadline,
            statement,
        },
    );
    state
        .rfq_nullifiers
        .insert(id_key(&order.rfq_nullifier), statement);
    state
        .operations
        .insert(id_key(&order.settlement.operation_id), statement);
    for spend in &order.settlement.spends {
        let serial = escrow_claim_serial(spend.escrow_note_id, spend.hold_id);
        state.note_serials.insert(
            id_key(&serial),
            NoteSerialRecord {
                deadline: order.settlement.deadline,
                asset_id: spend.asset_id,
                ring_root: spend.escrow_note_id,
                statement,
            },
        );
        for claim in &spend.claims {
            if state.note_claims.values().any(|record| {
                record.authorization.key_fingerprint == claim.authorization.key_fingerprint
            }) {
                return Err("note claim authorization key was already committed".into());
            }
            state.note_claims.insert(
                id_key(&claim.claim_id),
                NoteClaimRecord {
                    asset_id: claim.asset_id,
                    value_commitment: claim.value_commitment,
                    recipient_commitment: claim.recipient_commitment,
                    authorization: claim.authorization,
                    source_hold_id: claim.source_hold_id,
                    kind: claim.kind.as_str().into(),
                    opening_envelope: OpeningEnvelopeRecord::from_domain(&claim.opening_envelope)?,
                    status: "active".into(),
                    settlement_digest: statement,
                    materialization: ZERO,
                },
            );
        }
    }
    consume_linked_participant_reservations(
        state,
        &order.reservations,
        statement,
        order.dvp_proof_digest,
        timestamp,
    )?;
    Ok(statement)
}

pub(super) fn settle_note_product(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &["order", "evidence", "approval", "expectedBeforeRoot"],
    )?;
    let order = product_note_order_from_dto(field(params, "order")?, "order")?;
    let evidence = product_settlement_evidence_from_dto(field(params, "evidence")?, "evidence")?;
    let statement = order.statement()?;
    authorize(state, params, statement, authorizer)?;
    verify_product_settlement_evidence(state, &evidence, &order, timestamp)?;
    apply_note_product_settlement(state, order, timestamp)
}

/// Atomically split the winning Maker's standing covenant and consume both
/// Maker and Taker reservations in one consensus transaction.  All mutations
/// happen on a candidate clone so a malformed proof, stale sequence, or
/// concurrent root change leaves the canonical state byte-for-byte untouched.
pub(super) fn settle_standing_pool_product(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &[
            "allocationTransition",
            "allocationAuthorization",
            "allocation",
            "allocationApproval",
            "order",
            "evidence",
            "approval",
            "expectedBeforeRoot",
        ],
    )?;
    let allocation_params = Map::from_iter([
        (
            "transition".to_string(),
            params["allocationTransition"].clone(),
        ),
        (
            "authorization".to_string(),
            params["allocationAuthorization"].clone(),
        ),
        ("allocation".to_string(), params["allocation"].clone()),
        ("approval".to_string(), params["allocationApproval"].clone()),
        (
            "expectedBeforeRoot".to_string(),
            params["expectedBeforeRoot"].clone(),
        ),
    ]);
    let (allocation_transition, allocation_authorization, allocation) =
        standing_note_pool_allocation_from_params(&allocation_params)?;
    let order = product_note_order_from_dto(field(params, "order")?, "order")?;
    let evidence = product_settlement_evidence_from_dto(field(params, "evidence")?, "evidence")?;
    let statement = standing_pool_product_settlement_statement(
        &allocation_transition,
        &allocation_authorization,
        &allocation,
        &order,
        evidence.digest()?,
    )?;
    authorize(state, params, statement, authorizer)?;

    let mut candidate = state.clone();
    allocate_standing_note_pool(&mut candidate, &allocation_params, authorizer, timestamp)?;
    verify_product_settlement_evidence(&candidate, &evidence, &order, timestamp)?;
    apply_note_product_settlement(&mut candidate, order, timestamp)?;
    *state = candidate;
    Ok(statement)
}

pub(super) fn settlement_verifier_for<'a>(
    state: &'a State,
    order: &ProductNoteSettlementOrder,
    timestamp: u64,
) -> Result<&'a SettlementVerifierRecord, String> {
    let verifier = state
        .settlement_verifiers
        .get(&id_key(&settlement_verifier_key(
            order.venue_id,
            order.admission_epoch,
        )))
        .ok_or_else(|| "settlement has no governance-pinned verifier epoch".to_string())?;
    if verifier.defmi_id != order.defmi_id
        || timestamp < verifier.valid_from
        || timestamp > verifier.valid_until
    {
        return Err("settlement verifier is not valid for this DeFMI and time".into());
    }
    Ok(verifier)
}

pub(super) fn verify_typed_evidence(
    state: &State,
    raw: &[u8],
    order: &ProductNoteSettlementOrder,
    timestamp: u64,
) -> Result<typed::TypedInstruction, String> {
    let verifier = settlement_verifier_for(state, order, timestamp)?;
    let instruction = typed_wire::decode(raw)
        .map_err(|error| format!("typed zkPI evidence is invalid: {error:?}"))?;
    let wire_digest: [u8; 32] = Sha256::digest(raw).into();
    if wire_digest != order.typed_instruction_digest
        || wire_digest != order.settlement.payment_instruction_digest
    {
        return Err("typed zkPI bytes do not match the settlement digest".into());
    }
    let public = frost::keys::PublicKeyPackage::deserialize(&verifier.frost_public_package)
        .map_err(|_| "governance-pinned FROST package is invalid".to_string())?;
    let bounds = Bounds {
        amount_bits: usize::from(verifier.amount_bits),
        price_bits: usize::from(verifier.price_bits),
        max_horizon: verifier.max_horizon,
    };
    Venue::new(Pedersen::new(b"qomm:defmi:v1"), &bounds, public)
        .require_threshold_ranges()
        .require_pq_committee(verifier.pq_committee.clone())
        .map_err(str::to_string)?
        .verify_typed(&instruction, timestamp)
        .map_err(|error| format!("MPC hybrid typed zkPI verification failed: {error}"))?;
    let context = &instruction.context;
    let maker = order
        .reservations
        .iter()
        .find(|reservation| reservation.role == ReservationRole::Maker)
        .ok_or_else(|| "settlement has no Maker reservation".to_string())?;
    let taker = order
        .reservations
        .iter()
        .find(|reservation| reservation.role == ReservationRole::Taker)
        .ok_or_else(|| "settlement has no Taker reservation".to_string())?;
    if context.venue_id != order.venue_id
        || context.defmi_id != order.defmi_id
        || context.rfq_nullifier != order.rfq_nullifier
        || context.taker_mandate_digest != order.taker_mandate_digest
        || context.taker_mandate_digest != order.taker_authorization_digest
        || context.maker_policy_digest != order.maker_policy_digest
        || context.maker_mandate_digest != order.maker_mandate_digest
        || context.quote_proof_digest != order.quote_proof_digest
        || context.market_statement_digest != order.settlement.market_statement_digest
        || context.before_state_root != state.root()
        || context.maker_reservation_id != maker.transition.hold_id
        || context.taker_reservation_id != taker.transition.hold_id
        || context.maker_reservation_sequence != maker.transition.before_sequence
        || context.taker_reservation_sequence != taker.transition.before_sequence
        || context.maker_reserve_receipt_digest != maker.reserve_receipt_digest
        || context.taker_reserve_receipt_digest != taker.reserve_receipt_digest
        || instruction.payment.amount_commitment.compress().to_bytes() != order.quantity_commitment
        || instruction.payment.nullifier() != order.settlement.nullifier
        || instruction.payment.deadline != order.settlement.deadline
        || !instruction.payment.ranges.is_threshold()
        || instruction.payment.quote_proof_digest() != Some(order.quote_proof_digest)
    {
        return Err("typed zkPI context differs from the canonical settlement".into());
    }
    Ok(instruction)
}

pub(super) fn verify_quote_evidence(
    state: &State,
    raw: &[u8],
    order: &ProductNoteSettlementOrder,
    timestamp: u64,
) -> Result<zkpi_committee::quote_authorization::QuoteAuthorization, String> {
    let verifier = settlement_verifier_for(state, order, timestamp)?;
    let evidence = zkpi_committee::quote_authorization::decode_quote_authorization(raw)?;
    let digest = evidence.verify()?;
    evidence.require_finalized(&state.optimistic)?;
    if evidence.eligibility_bits() != usize::from(verifier.quote_eligibility_bits)
        || evidence.span_bits() != usize::from(verifier.quote_span_bits)
        || evidence.public().registry_digest != verifier.quote_registry_digest
    {
        return Err("complete quote proof differs from the governance-pinned circuit".into());
    }
    if digest != order.quote_proof_digest {
        return Err("complete quote proof does not match the settlement digest".into());
    }
    let winning_policy = evidence
        .public()
        .registry
        .get(evidence.winner_index())
        .ok_or_else(|| "complete quote proof has no winning policy".to_string())?;
    if registered_policy_digest(evidence.winner_index(), winning_policy)
        != order.maker_policy_digest
    {
        return Err("complete quote proof winner differs from the signed Maker policy".into());
    }
    if evidence.public().market_digest != order.settlement.market_statement_digest {
        return Err("complete quote proof names another market statement".into());
    }
    if evidence.public().slot != order.admission_sequence {
        return Err("complete quote proof names another admission sequence".into());
    }
    let quote_time = u64::try_from(evidence.public().now)
        .map_err(|_| "complete quote proof has a negative market time".to_string())?;
    if quote_time > timestamp || timestamp - quote_time > verifier.max_horizon {
        return Err("complete quote proof is future-dated or stale".into());
    }
    Ok(evidence)
}

pub(super) fn settlement_point(encoded: [u8; 32], name: &str) -> Result<RistrettoPoint, String> {
    CompressedRistretto(encoded)
        .decompress()
        .ok_or_else(|| format!("{name} is not a canonical Ristretto commitment"))
}

/// Re-run every public cryptographic check on each validator.  The k-of-n MPC
/// committee is trusted only for secret witness handling and liveness; its
/// approval cannot substitute for price-limit, DvP, asset, quote, or typed-zkPI
/// verification by the replicated DeFMI state machine.
pub(super) fn verify_product_settlement_evidence(
    state: &State,
    evidence: &ProductSettlementEvidence,
    order: &ProductNoteSettlementOrder,
    timestamp: u64,
) -> Result<(), String> {
    evidence.validate_encoding()?;
    let instruction = verify_typed_evidence(state, &evidence.typed_instruction, order, timestamp)?;
    let quote = verify_quote_evidence(state, &evidence.quote_verification, order, timestamp)?;
    let verifier = settlement_verifier_for(state, order, timestamp)?;
    let maker = order
        .reservations
        .iter()
        .find(|reservation| reservation.role == ReservationRole::Maker)
        .ok_or_else(|| "settlement has no Maker reservation".to_string())?;
    let taker = order
        .reservations
        .iter()
        .find(|reservation| reservation.role == ReservationRole::Taker)
        .ok_or_else(|| "settlement has no Taker reservation".to_string())?;
    let maker_binding = state
        .reservation_bindings
        .get(&id_key(&maker.transition.hold_id))
        .ok_or_else(|| "Maker reservation has no canonical product binding".to_string())?;
    let taker_binding = state
        .reservation_bindings
        .get(&id_key(&taker.transition.hold_id))
        .ok_or_else(|| "Taker reservation has no canonical product binding".to_string())?;
    if maker_binding.role != ReservationRole::Maker.as_str()
        || taker_binding.role != ReservationRole::Taker.as_str()
        || maker_binding.direction != taker_binding.direction
    {
        return Err("Maker and Taker reservation directions are inconsistent".into());
    }
    let direction = maker_binding.direction;
    let context_direction = match instruction.context.direction {
        typed::TradeDirection::TakerBuys => 1,
        typed::TradeDirection::TakerSells => 2,
    };
    let quote_direction = match instruction.context.direction {
        typed::TradeDirection::TakerBuys => 0,
        typed::TradeDirection::TakerSells => 1,
    };
    if direction != context_direction
        || quote.public().direction != quote_direction
        || quote.public().qty_commitment != instruction.payment.amount_commitment
    {
        return Err("reserved request, Quote proof and typed zkPI are inconsistent".into());
    }

    let admission_batch = state
        .admission_batches
        .get(&id_key(&taker_binding.admission_batch_id))
        .ok_or_else(|| "settlement execution has no registered admission batch".to_string())?;
    let committee = state
        .admission_committees
        .get(&admission_committee_key(
            &admission_batch.venue_id,
            admission_batch.epoch,
        ))
        .ok_or_else(|| {
            "settlement execution has no governance-pinned resident committee".to_string()
        })?;
    let trusted_keys = committee
        .node_keys
        .iter()
        .map(|value| {
            zkpi_committee::application_crypto::VerifyingKey::from_bytes(value)
                .map_err(|_| "stored resident execution key is invalid".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let execution_attestations =
        decode_execution_attestations(&evidence.mpc_execution_attestations)?;
    let execution = verify_execution_lane(
        &execution_attestations,
        &trusted_keys,
        admission_batch.order_digest,
    )?;
    let lane = order
        .admission_sequence
        .checked_sub(1)
        .ok_or_else(|| "settlement admission sequence cannot identify an MPC lane".to_string())?;
    if execution.slot != admission_batch.slot
        || execution.lane != lane
        || execution.cluster_digest != admission_batch.batch_digest
        || admission_batch.venue_id != order.venue_id
        || admission_batch.epoch != order.admission_epoch
    {
        return Err("signed MPC execution receipts differ from the admitted lane".into());
    }
    let job_id = live_proof_job_id(
        u32::try_from(execution.slot)
            .map_err(|_| "settlement MPC slot is outside u32".to_string())?,
        usize::try_from(execution.lane)
            .map_err(|_| "settlement MPC lane is outside usize".to_string())?,
        execution.digest,
    )?;
    if let zkpi_committee::quote_authorization::QuoteAuthorization::Optimistic(q) = &quote {
        if q.proposal.context.job != job_id || q.policy.application != order.venue_id {
            return Err("optimistic quote names another executed job or venue".into());
        }
    }
    if quote.context() != complete_quote_context(job_id, order.taker_mandate_digest) {
        return Err(
            "complete quote proof is not bound to the signed MPC execution receipts".into(),
        );
    }

    let key = Pedersen::new(b"qomm:defmi:v1");
    let limit_commitment = settlement_point(
        taker_binding.limit_price_commitment,
        "reserved Taker price limit",
    )?;
    let price_direction = match direction {
        1 => PriceLimitDirection::MaximumBuyPrice,
        2 => PriceLimitDirection::MinimumSellPrice,
        _ => return Err("settlement reservation direction is unsupported".into()),
    };
    let price_limit = threshold_price_limit(
        &key,
        &instruction.payment.price_commitment,
        &limit_commitment,
        price_direction,
        usize::from(verifier.price_bits),
        &order.taker_mandate_digest,
        decode_threshold_range(&evidence.price_limit_proof)?,
    )?;
    if price_limit.digest(
        &instruction.payment.price_commitment,
        &limit_commitment,
        &order.taker_mandate_digest,
    ) != order.price_limit_proof_digest
    {
        return Err("price-limit proof differs from the settled digest".into());
    }

    let (securities, cash) = match direction {
        1 => (maker, taker),
        2 => (taker, maker),
        _ => unreachable!("direction was validated"),
    };
    let securities_reserve = settlement_point(
        securities.transition.amount_commitment,
        "securities reservation",
    )?;
    let cash_reserve = settlement_point(cash.transition.amount_commitment, "cash reservation")?;
    let cash_commitment = settlement_point(order.cash_commitment, "settlement cash amount")?;
    let package = build_threshold_package_from_proofs(
        &key,
        instruction.payment.clone(),
        Sides::of(&instruction.payment),
        securities_reserve,
        cash_reserve,
        cash_commitment,
        decode_dvp_proofs(&evidence.dvp_proofs)?,
        usize::from(verifier.amount_bits),
    )?;
    if package.digest() != order.dvp_proof_digest
        || package.instruction.amount_commitment.compress().to_bytes() != order.quantity_commitment
        || package.cash_commitment.compress().to_bytes() != order.cash_commitment
        || package.securities_remainder.compress().to_bytes()
            != securities.transition.refund_commitment
        || package.cash_remainder.compress().to_bytes() != cash.transition.refund_commitment
    {
        return Err("DvP proof differs from the canonical reservation consumption".into());
    }

    if !asset_link::verify(
        &key,
        &order.traded_asset_id,
        &instruction.payment.asset_commitment,
        &evidence.asset_link,
    ) || evidence.asset_link.digest(
        &order.traded_asset_id,
        &instruction.payment.asset_commitment,
    ) != order.asset_link_proof_digest
    {
        return Err("zkPI asset is not the traded DeFMI asset".into());
    }
    Ok(())
}

pub(super) fn note_product_batch_from_dto(
    dto: ProductSettlementBatchDto,
) -> Result<ProductNoteSettlementBatch, String> {
    if dto.members.len() > 4096 {
        return Err("anonymous batch contains too many settlement members".into());
    }
    Ok(ProductNoteSettlementBatch {
        batch_id: hex_array(&dto.batch_id, "batch.batchID")?,
        venue_id: hex_array(&dto.venue_id, "batch.venueID")?,
        defmi_id: hex_array(&dto.defmi_id, "batch.defmiID")?,
        admission_epoch: dto.admission_epoch,
        members: dto
            .members
            .into_iter()
            .map(|member| {
                Ok(ProductSettlementBatchMember {
                    admission_sequence: member.admission_sequence,
                    settlement_statement: hex_array(
                        &member.settlement_statement,
                        "batch.members.settlementStatement",
                    )?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?,
    })
}

pub(super) fn settle_note_product_batch(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &[
            "batch",
            "orders",
            "evidence",
            "approval",
            "expectedBeforeRoot",
        ],
    )?;
    let batch = note_product_batch_from_dto(field(params, "batch")?)?;
    let order_dtos: Vec<ProductNoteSettlementDto> = field(params, "orders")?;
    if order_dtos.len() > 4096 {
        return Err("anonymous batch contains too many settlement orders".into());
    }
    let orders = order_dtos
        .into_iter()
        .enumerate()
        .map(|(index, dto)| product_note_order_from_dto(dto, &format!("orders[{index}]")))
        .collect::<Result<Vec<_>, String>>()?;
    let evidence_dtos: Vec<ProductSettlementEvidenceDto> = field(params, "evidence")?;
    if evidence_dtos.len() != orders.len() {
        return Err("anonymous batch must carry one complete proof bundle per order".into());
    }
    let evidence = evidence_dtos
        .into_iter()
        .enumerate()
        .map(|(index, dto)| {
            product_settlement_evidence_from_dto(dto, &format!("evidence[{index}]"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    batch.validate_orders(&orders)?;
    let statement = batch.statement()?;
    authorize(state, params, statement, authorizer)?;
    for (proofs, order) in evidence.iter().zip(&orders) {
        verify_product_settlement_evidence(state, proofs, order, timestamp)?;
    }
    if state.operations.contains_key(&id_key(&batch.batch_id)) {
        return Err("anonymous settlement batch identifier was already used".into());
    }
    for order in orders {
        apply_note_product_settlement(state, order, timestamp)?;
    }
    state.operations.insert(id_key(&batch.batch_id), statement);
    Ok(statement)
}
