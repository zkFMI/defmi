use super::*;

pub(super) fn register_guarantor(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(params, &["guarantor", "approval", "expectedBeforeRoot"])?;
    let dto: GuarantorDto = field(params, "guarantor")?;
    let definition = GuarantorDefinition {
        guarantor_id: hex_array(&dto.guarantor_id, "guarantor.guarantorID")?,
        kind: match dto.kind.as_str() {
            "central_bank" => GuarantorKind::CentralBank,
            "ccp" => GuarantorKind::CentralCounterparty,
            "bank" => GuarantorKind::Bank,
            "credit_provider" => GuarantorKind::CreditProvider,
            "self" => GuarantorKind::SelfGuaranteed,
            _ => return Err("guarantor.kind is not supported".into()),
        },
        name: dto.name,
        public_key: hex_array(&dto.public_key, "guarantor.publicKey")?,
        pq_public_key: hex::decode(&dto.pq_public_key)
            .map_err(|_| "guarantor.pqPublicKey must be hexadecimal".to_string())?,
        risk_policy_digest: hex_array(&dto.risk_policy_digest, "guarantor.riskPolicyDigest")?,
    };
    definition.body()?;
    let statement = definition.statement()?;
    authorize(state, params, statement, authorizer)?;
    let key = id_key(&definition.guarantor_id);
    if state.guarantors.contains_key(&key) {
        return Err("guarantor identifier is already registered".into());
    }
    if state.guarantors.values().any(|record| {
        record.public_key == definition.public_key
            || record.pq_public_key == definition.pq_public_key
    }) {
        return Err("guarantor key component is already registered".into());
    }
    state.guarantors.insert(
        key,
        GuarantorRecord {
            kind: definition.kind.as_str().into(),
            name: definition.name,
            public_key: definition.public_key,
            pq_public_key: definition.pq_public_key,
            risk_policy_digest: definition.risk_policy_digest,
            active: true,
        },
    );
    Ok(statement)
}

pub(super) fn grant_credit(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["grant", "approval", "expectedBeforeRoot"])?;
    let dto: CreditGrantDto = field(params, "grant")?;
    let grant = CreditFacilityGrant {
        operation_id: hex_array(&dto.operation_id, "grant.operationID")?,
        facility_id: hex_array(&dto.facility_id, "grant.facilityID")?,
        guarantor_id: hex_array(&dto.guarantor_id, "grant.guarantorID")?,
        beneficiary_commitment: hex_array(
            &dto.beneficiary_commitment,
            "grant.beneficiaryCommitment",
        )?,
        rail_asset_id: hex_array(&dto.rail_asset_id, "grant.railAssetID")?,
        cap_commitment: hex_array(&dto.cap_commitment, "grant.capCommitment")?,
        available_commitment: hex_array(&dto.available_commitment, "grant.availableCommitment")?,
        held_commitment: hex_array(&dto.held_commitment, "grant.heldCommitment")?,
        outstanding_commitment: hex_array(
            &dto.outstanding_commitment,
            "grant.outstandingCommitment",
        )?,
        collateral_commitment: hex_array(&dto.collateral_commitment, "grant.collateralCommitment")?,
        risk_policy_digest: hex_array(&dto.risk_policy_digest, "grant.riskPolicyDigest")?,
        relation_proof_digest: hex_array(&dto.relation_proof_digest, "grant.relationProofDigest")?,
        valid_from: dto.valid_from,
        valid_until: dto.valid_until,
        nonce: hex_array(&dto.nonce, "grant.nonce")?,
        guarantor_signature: hex::decode(&dto.guarantor_signature)
            .map_err(|_| "grant.guarantorSignature must be hexadecimal".to_string())?,
    };
    grant.unsigned_body()?;
    let statement = grant.statement()?;
    authorize(state, params, statement, authorizer)?;
    if timestamp > grant.valid_until {
        return Err("credit facility is already expired".into());
    }
    if state.operations.contains_key(&id_key(&grant.operation_id)) {
        return Err("operation identifier was already used".into());
    }
    let guarantor = state
        .guarantors
        .get(&id_key(&grant.guarantor_id))
        .ok_or_else(|| "credit facility names an unknown guarantor".to_string())?;
    if !guarantor.active || guarantor.risk_policy_digest != grant.risk_policy_digest {
        return Err("credit facility uses an inactive guarantor or unregistered policy".into());
    }
    defmi::facility::verify_guarantor_signature(
        &guarantor.public_key,
        &guarantor.pq_public_key,
        &grant.guarantor_message()?,
        &grant.guarantor_signature,
    )?;
    if !state
        .assets
        .get(&id_key(&grant.rail_asset_id))
        .is_some_and(|asset| asset.active)
        && !state
            .confidential
            .identities
            .contains_key(&id_key(&grant.rail_asset_id))
    {
        return Err("credit facility uses an inactive or unknown asset".into());
    }
    let key = id_key(&grant.facility_id);
    if state.credit_facilities.contains_key(&key)
        || state.credit_facilities.values().any(|existing| {
            existing.guarantor_id == grant.guarantor_id
                && existing.beneficiary_commitment == grant.beneficiary_commitment
                && existing.rail_asset_id == grant.rail_asset_id
        })
    {
        return Err("credit facility identifier or guarantor scope is already registered".into());
    }
    state.credit_facilities.insert(
        key,
        CreditFacilityRecord {
            guarantor_id: grant.guarantor_id,
            beneficiary_commitment: grant.beneficiary_commitment,
            rail_asset_id: grant.rail_asset_id,
            cap_commitment: grant.cap_commitment,
            available_commitment: grant.available_commitment,
            held_commitment: grant.held_commitment,
            outstanding_commitment: grant.outstanding_commitment,
            overlimit_commitment: ZERO,
            collateral_commitment: grant.collateral_commitment,
            risk_policy_digest: grant.risk_policy_digest,
            valid_from: grant.valid_from,
            valid_until: grant.valid_until,
            status: "active".into(),
            sequence: 0,
        },
    );
    state
        .operations
        .insert(id_key(&grant.operation_id), statement);
    Ok(statement)
}

pub(super) fn transition_credit(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["transition", "approval", "expectedBeforeRoot"])?;
    let dto: CreditTransitionDto = field(params, "transition")?;
    let transition = CreditFacilityTransition {
        operation_id: hex_array(&dto.operation_id, "transition.operationID")?,
        facility_id: hex_array(&dto.facility_id, "transition.facilityID")?,
        hold_id: hex_array(&dto.hold_id, "transition.holdID")?,
        kind: match dto.kind.as_str() {
            "hold" => CreditTransitionKind::Hold,
            "release" => CreditTransitionKind::Release,
            "consume" => CreditTransitionKind::Consume,
            _ => return Err("transition.kind is not supported".into()),
        },
        query_commitment: hex_array(&dto.query_commitment, "transition.queryCommitment")?,
        amount_commitment: hex_array(&dto.amount_commitment, "transition.amountCommitment")?,
        consumed_commitment: hex_array(&dto.consumed_commitment, "transition.consumedCommitment")?,
        refund_commitment: hex_array(&dto.refund_commitment, "transition.refundCommitment")?,
        before_available_commitment: hex_array(
            &dto.before_available_commitment,
            "transition.beforeAvailableCommitment",
        )?,
        after_available_commitment: hex_array(
            &dto.after_available_commitment,
            "transition.afterAvailableCommitment",
        )?,
        before_held_commitment: hex_array(
            &dto.before_held_commitment,
            "transition.beforeHeldCommitment",
        )?,
        after_held_commitment: hex_array(
            &dto.after_held_commitment,
            "transition.afterHeldCommitment",
        )?,
        before_outstanding_commitment: hex_array(
            &dto.before_outstanding_commitment,
            "transition.beforeOutstandingCommitment",
        )?,
        after_outstanding_commitment: hex_array(
            &dto.after_outstanding_commitment,
            "transition.afterOutstandingCommitment",
        )?,
        before_sequence: dto.before_sequence,
        expires_at: dto.expires_at,
        settlement_digest: hex_array(&dto.settlement_digest, "transition.settlementDigest")?,
        relation_proof_digest: hex_array(
            &dto.relation_proof_digest,
            "transition.relationProofDigest",
        )?,
    };
    transition.body()?;
    let statement = transition.statement()?;
    authorize(state, params, statement, authorizer)?;
    if state
        .operations
        .contains_key(&id_key(&transition.operation_id))
    {
        return Err("operation identifier was already used".into());
    }
    let facility_key = id_key(&transition.facility_id);
    let mut facility = state
        .credit_facilities
        .get(&facility_key)
        .cloned()
        .ok_or_else(|| "credit transition names an unknown facility".to_string())?;
    if facility.sequence != transition.before_sequence
        || facility.available_commitment != transition.before_available_commitment
        || facility.held_commitment != transition.before_held_commitment
        || facility.outstanding_commitment != transition.before_outstanding_commitment
    {
        return Err("credit transition was proved against stale facility state".into());
    }
    let hold_key = id_key(&transition.hold_id);
    let hold = match transition.kind {
        CreditTransitionKind::Hold => {
            if facility.status != "active"
                || timestamp < facility.valid_from
                || timestamp > facility.valid_until
            {
                return Err("credit facility is not active".into());
            }
            if transition.expires_at < timestamp || transition.expires_at > facility.valid_until {
                return Err("credit hold expiry is outside the facility interval".into());
            }
            if transition.before_outstanding_commitment != transition.after_outstanding_commitment {
                return Err("a new hold cannot change settled debt".into());
            }
            if state.credit_holds.contains_key(&hold_key) {
                return Err("credit hold identifier is already registered".into());
            }
            CreditHoldRecord {
                facility_id: transition.facility_id,
                query_commitment: transition.query_commitment,
                amount_commitment: transition.amount_commitment,
                expires_at: transition.expires_at,
                status: "active".into(),
                settlement_digest: ZERO,
                created_sequence: transition.before_sequence + 1,
                updated_sequence: transition.before_sequence + 1,
            }
        }
        CreditTransitionKind::Release | CreditTransitionKind::Consume => {
            let mut hold = state
                .credit_holds
                .get(&hold_key)
                .cloned()
                .ok_or_else(|| "credit transition names an unknown hold".to_string())?;
            if hold.facility_id != transition.facility_id
                || hold.query_commitment != transition.query_commitment
                || hold.amount_commitment != transition.amount_commitment
                || hold.expires_at != transition.expires_at
                || hold.status != "active"
            {
                return Err("credit transition was proved against stale hold state".into());
            }
            if transition.kind == CreditTransitionKind::Release {
                if timestamp <= transition.expires_at {
                    return Err("credit hold cannot be released before signed expiry".into());
                }
                if transition.before_outstanding_commitment
                    != transition.after_outstanding_commitment
                {
                    return Err("hold release cannot change settled debt".into());
                }
                hold.status = "released".into();
            } else {
                if timestamp > transition.expires_at {
                    return Err("expired credit hold cannot be consumed".into());
                }
                hold.status = "consumed".into();
            }
            hold.settlement_digest = transition.settlement_digest;
            hold.updated_sequence = transition.before_sequence + 1;
            hold
        }
    };
    facility.available_commitment = transition.after_available_commitment;
    facility.held_commitment = transition.after_held_commitment;
    facility.outstanding_commitment = transition.after_outstanding_commitment;
    facility.sequence = facility
        .sequence
        .checked_add(1)
        .ok_or_else(|| "credit facility sequence overflow".to_string())?;
    state.credit_facilities.insert(facility_key, facility);
    state.credit_holds.insert(hold_key, hold);
    state
        .operations
        .insert(id_key(&transition.operation_id), statement);
    Ok(statement)
}

pub(super) fn control_credit(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["control", "approval", "expectedBeforeRoot"])?;
    let dto: CreditControlDto = field(params, "control")?;
    let control = CreditFacilityControl {
        operation_id: hex_array(&dto.operation_id, "control.operationID")?,
        facility_id: hex_array(&dto.facility_id, "control.facilityID")?,
        action: match dto.action.as_str() {
            "activate" => CreditControlAction::Activate,
            "freeze" => CreditControlAction::Freeze,
            "close" => CreditControlAction::Close,
            "default" => CreditControlAction::Default,
            _ => return Err("control.action is not supported".into()),
        },
        before_sequence: dto.before_sequence,
        effective_at: dto.effective_at,
        reason_digest: hex_array(&dto.reason_digest, "control.reasonDigest")?,
        guarantor_signature: hex::decode(&dto.guarantor_signature)
            .map_err(|_| "control.guarantorSignature must be hexadecimal".to_string())?,
    };
    control.unsigned_body()?;
    let statement = control.statement()?;
    authorize(state, params, statement, authorizer)?;
    if !defmi::signed_time_has_arrived(control.effective_at, timestamp) {
        return Err("credit control is not yet effective".into());
    }
    if state
        .operations
        .contains_key(&id_key(&control.operation_id))
    {
        return Err("operation identifier was already used".into());
    }
    let facility_key = id_key(&control.facility_id);
    let mut facility = state
        .credit_facilities
        .get(&facility_key)
        .cloned()
        .ok_or_else(|| "credit control names an unknown facility".to_string())?;
    if facility.sequence != control.before_sequence {
        return Err("credit control was signed against stale facility state".into());
    }
    let guarantor = state
        .guarantors
        .get(&id_key(&facility.guarantor_id))
        .ok_or_else(|| "credit facility guarantor is missing".to_string())?;
    if !guarantor.active {
        return Err("inactive guarantor cannot control a facility".into());
    }
    defmi::facility::verify_guarantor_signature(
        &guarantor.public_key,
        &guarantor.pq_public_key,
        &control.guarantor_message()?,
        &control.guarantor_signature,
    )?;
    match control.action {
        CreditControlAction::Activate if facility.status != "frozen" => {
            return Err("only a frozen facility can be reactivated".into());
        }
        CreditControlAction::Activate if facility.overlimit_commitment != ZERO => {
            return Err("over-limit facility must be rehabilitated before activation".into());
        }
        CreditControlAction::Freeze if facility.status != "active" => {
            return Err("only an active facility can be frozen".into());
        }
        CreditControlAction::Close
            if facility.held_commitment != ZERO
                || facility.outstanding_commitment != ZERO
                || facility.overlimit_commitment != ZERO =>
        {
            return Err(
                "facility with holds, debt, or an over-limit balance cannot be closed".into(),
            );
        }
        CreditControlAction::Default if facility.status == "closed" => {
            return Err("closed facility cannot enter default".into());
        }
        _ => {}
    }
    facility.status = control.action.status().as_str().into();
    facility.sequence = facility
        .sequence
        .checked_add(1)
        .ok_or_else(|| "credit facility sequence overflow".to_string())?;
    state.credit_facilities.insert(facility_key, facility);
    state
        .operations
        .insert(id_key(&control.operation_id), statement);
    Ok(statement)
}

pub(super) fn amend_credit(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["amendment", "approval", "expectedBeforeRoot"])?;
    let dto: CreditAmendmentDto = field(params, "amendment")?;
    let amendment = CreditFacilityAmendment {
        operation_id: hex_array(&dto.operation_id, "amendment.operationID")?,
        facility_id: hex_array(&dto.facility_id, "amendment.facilityID")?,
        mode: match dto.mode.as_str() {
            "within_limit" => CreditAmendmentMode::WithinLimit,
            "over_limit" => CreditAmendmentMode::OverLimit,
            _ => return Err("amendment.mode is not supported".into()),
        },
        before_cap_commitment: hex_array(
            &dto.before_cap_commitment,
            "amendment.beforeCapCommitment",
        )?,
        after_cap_commitment: hex_array(&dto.after_cap_commitment, "amendment.afterCapCommitment")?,
        before_available_commitment: hex_array(
            &dto.before_available_commitment,
            "amendment.beforeAvailableCommitment",
        )?,
        after_available_commitment: hex_array(
            &dto.after_available_commitment,
            "amendment.afterAvailableCommitment",
        )?,
        before_held_commitment: hex_array(
            &dto.before_held_commitment,
            "amendment.beforeHeldCommitment",
        )?,
        before_outstanding_commitment: hex_array(
            &dto.before_outstanding_commitment,
            "amendment.beforeOutstandingCommitment",
        )?,
        before_overlimit_commitment: hex_array(
            &dto.before_overlimit_commitment,
            "amendment.beforeOverlimitCommitment",
        )?,
        after_overlimit_commitment: hex_array(
            &dto.after_overlimit_commitment,
            "amendment.afterOverlimitCommitment",
        )?,
        before_collateral_commitment: hex_array(
            &dto.before_collateral_commitment,
            "amendment.beforeCollateralCommitment",
        )?,
        after_collateral_commitment: hex_array(
            &dto.after_collateral_commitment,
            "amendment.afterCollateralCommitment",
        )?,
        before_risk_policy_digest: hex_array(
            &dto.before_risk_policy_digest,
            "amendment.beforeRiskPolicyDigest",
        )?,
        after_risk_policy_digest: hex_array(
            &dto.after_risk_policy_digest,
            "amendment.afterRiskPolicyDigest",
        )?,
        before_valid_until: dto.before_valid_until,
        after_valid_until: dto.after_valid_until,
        before_sequence: dto.before_sequence,
        effective_at: dto.effective_at,
        reason_digest: hex_array(&dto.reason_digest, "amendment.reasonDigest")?,
        relation_proof_digest: hex_array(
            &dto.relation_proof_digest,
            "amendment.relationProofDigest",
        )?,
        guarantor_signature: hex::decode(&dto.guarantor_signature)
            .map_err(|_| "amendment.guarantorSignature must be hexadecimal".to_string())?,
    };
    amendment.unsigned_body()?;
    let statement = amendment.statement()?;
    authorize(state, params, statement, authorizer)?;
    if !defmi::signed_time_has_arrived(amendment.effective_at, timestamp)
        || amendment.after_valid_until < timestamp
    {
        return Err("credit amendment is not effective or has expired".into());
    }
    if state
        .operations
        .contains_key(&id_key(&amendment.operation_id))
    {
        return Err("operation identifier was already used".into());
    }
    let facility_key = id_key(&amendment.facility_id);
    let mut facility = state
        .credit_facilities
        .get(&facility_key)
        .cloned()
        .ok_or_else(|| "credit amendment names an unknown facility".to_string())?;
    if facility.status == "closed" || facility.status == "defaulted" {
        return Err("closed or defaulted facility cannot be amended".into());
    }
    if facility.sequence != amendment.before_sequence
        || facility.cap_commitment != amendment.before_cap_commitment
        || facility.available_commitment != amendment.before_available_commitment
        || facility.held_commitment != amendment.before_held_commitment
        || facility.outstanding_commitment != amendment.before_outstanding_commitment
        || facility.overlimit_commitment != amendment.before_overlimit_commitment
        || facility.collateral_commitment != amendment.before_collateral_commitment
        || facility.risk_policy_digest != amendment.before_risk_policy_digest
        || facility.valid_until != amendment.before_valid_until
    {
        return Err("credit amendment was proved against stale facility state".into());
    }
    if amendment.after_valid_until < facility.valid_from {
        return Err("credit amendment ends before the facility starts".into());
    }
    let guarantor = state
        .guarantors
        .get(&id_key(&facility.guarantor_id))
        .ok_or_else(|| "credit facility guarantor is missing".to_string())?;
    if !guarantor.active {
        return Err("inactive guarantor cannot amend a facility".into());
    }
    if guarantor.risk_policy_digest != amendment.after_risk_policy_digest {
        return Err("credit amendment uses an unregistered guarantor risk policy".into());
    }
    defmi::facility::verify_guarantor_signature(
        &guarantor.public_key,
        &guarantor.pq_public_key,
        &amendment.guarantor_message()?,
        &amendment.guarantor_signature,
    )?;
    facility.cap_commitment = amendment.after_cap_commitment;
    facility.available_commitment = amendment.after_available_commitment;
    facility.overlimit_commitment = amendment.after_overlimit_commitment;
    facility.collateral_commitment = amendment.after_collateral_commitment;
    facility.risk_policy_digest = amendment.after_risk_policy_digest;
    facility.valid_until = amendment.after_valid_until;
    if amendment.mode == CreditAmendmentMode::OverLimit {
        facility.status = "frozen".into();
    }
    facility.sequence = facility
        .sequence
        .checked_add(1)
        .ok_or_else(|| "credit facility sequence overflow".to_string())?;
    state.credit_facilities.insert(facility_key, facility);
    state
        .operations
        .insert(id_key(&amendment.operation_id), statement);
    Ok(statement)
}

pub(super) fn settle(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["order", "approval", "expectedBeforeRoot"])?;
    let dto: SettlementDto = field(params, "order")?;
    let order = SettlementOrder {
        operation_id: hex_array(&dto.operation_id, "order.operationID")?,
        nullifier: hex_array(&dto.nullifier, "order.nullifier")?,
        deadline: dto.deadline,
        payment_instruction_digest: hex_array(
            &dto.payment_instruction_digest,
            "order.paymentInstructionDigest",
        )?,
        proof_digest: hex_array(&dto.proof_digest, "order.proofDigest")?,
        market_statement_digest: hex_array(
            &dto.market_statement_digest,
            "order.marketStatementDigest",
        )?,
        legs: dto
            .legs
            .into_iter()
            .map(|leg| {
                Ok(StateLeg {
                    handle: hex_array(&leg.handle, "order.legs.handle")?,
                    asset_id: hex_array(&leg.asset_id, "order.legs.assetID")?,
                    before_commitment: hex_array(
                        &leg.before_commitment,
                        "order.legs.beforeCommitment",
                    )?,
                    after_commitment: hex_array(
                        &leg.after_commitment,
                        "order.legs.afterCommitment",
                    )?,
                    before_sequence: leg.before_sequence,
                })
            })
            .collect::<Result<Vec<_>, String>>()?,
    };
    order.body()?;
    let statement = order.statement()?;
    authorize(state, params, statement, authorizer)?;
    apply_settlement_order(state, &order, timestamp, statement)
}

pub(super) fn apply_settlement_order(
    state: &mut State,
    order: &SettlementOrder,
    timestamp: u64,
    statement: [u8; 32],
) -> Result<[u8; 32], String> {
    if timestamp > order.deadline {
        return Err("payment instruction has expired".into());
    }
    if state.operations.contains_key(&id_key(&order.operation_id)) {
        return Err("operation identifier was already used".into());
    }
    if state.nullifiers.contains_key(&id_key(&order.nullifier)) {
        return Err("payment nullifier was already settled".into());
    }
    for leg in &order.legs {
        let account = state
            .accounts
            .get(&id_key(&leg.handle))
            .ok_or_else(|| "settlement names an unknown account".to_string())?;
        if account.asset_id != leg.asset_id {
            return Err("settlement leg is on the wrong asset rail".into());
        }
        if account.commitment != leg.before_commitment || account.sequence != leg.before_sequence {
            return Err("settlement was proved against stale account state".into());
        }
        if !state
            .assets
            .get(&id_key(&leg.asset_id))
            .is_some_and(|asset| asset.active)
        {
            return Err("settlement uses an inactive or unknown asset".into());
        }
    }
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
            .expect("account was validated");
        account.commitment = leg.after_commitment;
        account.sequence = account
            .sequence
            .checked_add(1)
            .ok_or_else(|| "account sequence overflow".to_string())?;
    }
    state
        .operations
        .insert(id_key(&order.operation_id), statement);
    Ok(statement)
}
