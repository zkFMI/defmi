use super::*;

pub(super) fn register_admission_committee(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["plan", "approval", "expectedBeforeRoot"])?;
    let dto: AdmissionCommitteeDto = field(params, "plan")?;
    if dto.node_keys.len() > zkpi_committee::order::COMMITTEE_NODES {
        return Err("admission committee contains too many node keys".into());
    }
    let plan = AdmissionCommitteePlan {
        operation_id: hex_array(&dto.operation_id, "plan.operationID")?,
        venue_id: hex_array(&dto.venue_id, "plan.venueID")?,
        epoch: dto.epoch,
        node_keys: dto
            .node_keys
            .iter()
            .map(|key| hex_array(key, "plan.nodeKeys"))
            .collect::<Result<Vec<_>, _>>()?,
        valid_from: dto.valid_from,
        valid_until: dto.valid_until,
    };
    plan.body()?;
    let statement = plan.statement()?;
    authorize(state, params, statement, authorizer)?;
    if timestamp < plan.valid_from || timestamp > plan.valid_until {
        return Err("admission committee is not currently valid".into());
    }
    let key = admission_committee_key(&plan.venue_id, plan.epoch);
    if let Some(existing) = state.admission_committees.get(&key) {
        let exact_retry = existing.venue_id == plan.venue_id
            && existing.epoch == plan.epoch
            && existing.node_keys == plan.node_keys
            && existing.valid_from == plan.valid_from
            && existing.valid_until == plan.valid_until
            && existing.statement == statement
            && state.operations.get(&id_key(&plan.operation_id)) == Some(&statement);
        return if exact_retry {
            Ok(statement)
        } else {
            Err("admission committee venue and epoch were reused".into())
        };
    }
    if state.operations.contains_key(&id_key(&plan.operation_id)) {
        return Err("operation identifier was already used".into());
    }
    state.admission_committees.insert(
        key,
        AdmissionCommitteeRecord {
            venue_id: plan.venue_id,
            epoch: plan.epoch,
            node_keys: plan.node_keys,
            valid_from: plan.valid_from,
            valid_until: plan.valid_until,
            statement,
        },
    );
    state
        .operations
        .insert(id_key(&plan.operation_id), statement);
    Ok(statement)
}

pub(super) fn register_settlement_verifier(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["config", "approval", "expectedBeforeRoot"])?;
    let dto: SettlementVerifierDto = field(params, "config")?;
    let config = SettlementVerifierConfig {
        venue_id: hex_array(&dto.venue_id, "config.venueID")?,
        defmi_id: hex_array(&dto.defmi_id, "config.defmiID")?,
        epoch: dto.epoch,
        quote_registry_digest: hex_array(&dto.quote_registry_digest, "config.quoteRegistryDigest")?,
        quote_eligibility_bits: dto.quote_eligibility_bits,
        quote_span_bits: dto.quote_span_bits,
        amount_bits: dto.amount_bits,
        price_bits: dto.price_bits,
        max_horizon: dto.max_horizon,
        frost_public_package: BASE64
            .decode(dto.frost_public_package)
            .map_err(|_| "config.frostPublicPackage is not valid base64".to_string())?,
        pq_committee: dto.pq_committee,
        valid_from: dto.valid_from,
        valid_until: dto.valid_until,
    };
    let statement = config.statement()?;
    authorize(state, params, statement, authorizer)?;
    if timestamp < config.valid_from || timestamp > config.valid_until {
        return Err("settlement verifier is not currently valid".into());
    }
    let key = id_key(&config.key());
    if state.settlement_verifiers.contains_key(&key) {
        return Err("settlement verifier venue and epoch were reused".into());
    }
    state.settlement_verifiers.insert(
        key,
        SettlementVerifierRecord {
            venue_id: config.venue_id,
            defmi_id: config.defmi_id,
            epoch: config.epoch,
            quote_registry_digest: config.quote_registry_digest,
            quote_eligibility_bits: config.quote_eligibility_bits,
            quote_span_bits: config.quote_span_bits,
            amount_bits: config.amount_bits,
            price_bits: config.price_bits,
            max_horizon: config.max_horizon,
            frost_public_package: config.frost_public_package,
            pq_committee: config.pq_committee,
            valid_from: config.valid_from,
            valid_until: config.valid_until,
            statement,
        },
    );
    Ok(statement)
}

pub(super) fn register_admission_batch(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &["plan", "admissionLanes", "approval", "expectedBeforeRoot"],
    )?;
    let dto: AdmissionBatchDto = field(params, "plan")?;
    if dto.admission_digests.len() > 4096 {
        return Err("admission batch contains too many lanes".into());
    }
    let plan = AdmissionBatchPlan {
        operation_id: hex_array(&dto.operation_id, "plan.operationID")?,
        batch_id: hex_array(&dto.batch_id, "plan.batchID")?,
        venue_id: hex_array(&dto.venue_id, "plan.venueID")?,
        epoch: dto.epoch,
        slot: dto.slot,
        batch_digest: hex_array(&dto.batch_digest, "plan.batchDigest")?,
        order_digest: hex_array(&dto.order_digest, "plan.orderDigest")?,
        first_sequence: dto.first_sequence.unwrap_or(1),
        admission_digests: dto
            .admission_digests
            .iter()
            .map(|digest| hex_array(digest, "plan.admissionDigests"))
            .collect::<Result<Vec<_>, _>>()?,
        expires_at: dto.expires_at,
    };
    plan.body()?;
    let statement = plan.statement()?;
    authorize(state, params, statement, authorizer)?;
    if timestamp > plan.expires_at {
        return Err("admission batch has expired".into());
    }
    let batch_key = id_key(&plan.batch_id);
    let exact_retry = if let Some(existing) = state.admission_batches.get(&batch_key) {
        let entries_match = plan
            .admission_digests
            .iter()
            .enumerate()
            .all(|(index, digest)| {
                let sequence = plan.first_sequence + index as u64;
                state
                    .admission_entries
                    .get(&admission_entry_key(&plan.batch_id, sequence))
                    .is_some_and(|entry| entry.admission_digest == *digest)
            });
        let exact_retry = existing.venue_id == plan.venue_id
            && existing.epoch == plan.epoch
            && existing.slot == plan.slot
            && existing.batch_digest == plan.batch_digest
            && existing.order_digest == plan.order_digest
            && existing.population == plan.admission_digests.len() as u64
            && existing.expires_at == plan.expires_at
            && existing.statement == statement
            && entries_match
            && state.operations.get(&id_key(&plan.operation_id)) == Some(&statement);
        if !exact_retry {
            return Err("admission batch identifier or scope was reused".into());
        }
        true
    } else {
        false
    };
    if !exact_retry && state.operations.contains_key(&id_key(&plan.operation_id)) {
        return Err("operation identifier was already used".into());
    }
    if !exact_retry {
        let last_sequence = state
            .admission_entries
            .values()
            .filter(|entry| {
                state
                    .admission_batches
                    .get(&id_key(&entry.batch_id))
                    .is_some_and(|batch| {
                        batch.venue_id == plan.venue_id && batch.epoch == plan.epoch
                    })
            })
            .map(|entry| entry.sequence)
            .max()
            .unwrap_or(0);
        let next_sequence = last_sequence
            .checked_add(1)
            .ok_or_else(|| "admission sequence overflowed".to_string())?;
        if plan.first_sequence != next_sequence {
            return Err("admission batch is not the next venue sequence".into());
        }
    }
    if !exact_retry
        && state.admission_batches.values().any(|batch| {
            batch.venue_id == plan.venue_id
                && batch.epoch == plan.epoch
                && batch.slot == plan.slot
                && batch.batch_digest == plan.batch_digest
        })
    {
        return Err("admission batch identifier or scope was reused".into());
    }
    let committee = state
        .admission_committees
        .get(&admission_committee_key(&plan.venue_id, plan.epoch))
        .ok_or_else(|| "admission batch has no governance-pinned resident committee".to_string())?;
    if timestamp < committee.valid_from || timestamp > committee.valid_until {
        return Err("admission committee is not currently valid".into());
    }
    let trusted_keys = committee
        .node_keys
        .iter()
        .map(|key| {
            zkpi_committee::application_crypto::VerifyingKey::from_bytes(key)
                .map_err(|_| "stored admission committee key is invalid".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let lane_dtos: Vec<Vec<AdmissionAttestationDto>> = field(params, "admissionLanes")?;
    if lane_dtos.len() != plan.admission_digests.len() {
        return Err("admission batch differs from its certified population".into());
    }
    let mut certified = lane_dtos
        .into_iter()
        .map(|lane| {
            if lane.len() != zkpi_committee::order::COMMITTEE_NODES {
                return Err("admission lane needs exactly seven attestations".to_string());
            }
            let attestations = lane
                .into_iter()
                .map(|dto| {
                    Ok(NodeAdmissionAttestation {
                        node: dto.node,
                        slot: dto.slot,
                        sequence: dto.sequence,
                        principal_digest: hex_array(
                            &dto.principal_digest,
                            "admissionLanes.principalDigest",
                        )?,
                        ticket_id: hex_array(&dto.ticket_id, "admissionLanes.ticketID")?,
                        claim_digest: hex_array(&dto.claim_digest, "admissionLanes.claimDigest")?,
                        batch_digest: hex_array(&dto.batch_digest, "admissionLanes.batchDigest")?,
                        order_digest: hex_array(&dto.order_digest, "admissionLanes.orderDigest")?,
                        signature: zkpi_committee::application_crypto::Signature::try_from(
                            hex::decode(&dto.signature)
                                .map_err(|_| "admission signature is not hexadecimal")?
                                .as_slice(),
                        )
                        .map_err(|_| "admission requires a complete hybrid signature")?,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            verify_admission_lane(&attestations, &trusted_keys)
        })
        .collect::<Result<Vec<_>, _>>()?;
    certified.sort_by_key(|lane| lane.sequence);
    if certified.iter().enumerate().any(|(index, lane)| {
        lane.sequence != plan.first_sequence + index as u64
            || lane.slot != plan.slot
            || lane.cluster_digest != plan.batch_digest
            || lane.order_digest != plan.order_digest
            || lane.digest(plan.venue_id, plan.epoch).ok()
                != plan.admission_digests.get(index).copied()
    }) {
        return Err("admission batch differs from its seven-node certified population".into());
    }
    if exact_retry {
        return Ok(statement);
    }
    state.admission_batches.insert(
        batch_key,
        AdmissionBatchRecord {
            venue_id: plan.venue_id,
            epoch: plan.epoch,
            slot: plan.slot,
            batch_digest: plan.batch_digest,
            order_digest: plan.order_digest,
            population: plan.admission_digests.len() as u64,
            consumed: 0,
            expires_at: plan.expires_at,
            statement,
        },
    );
    for (index, admission_digest) in plan.admission_digests.into_iter().enumerate() {
        let sequence = plan.first_sequence + index as u64;
        state.admission_entries.insert(
            admission_entry_key(&plan.batch_id, sequence),
            AdmissionEntryRecord {
                batch_id: plan.batch_id,
                sequence,
                admission_digest,
                consumed_by: ZERO,
            },
        );
    }
    state
        .operations
        .insert(id_key(&plan.operation_id), statement);
    Ok(statement)
}

pub(super) fn advance_admission(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["advance", "approval", "expectedBeforeRoot"])?;
    let dto: AdmissionAdvanceDto = field(params, "advance")?;
    let advance = AdmissionSlotAdvance {
        operation_id: hex_array(&dto.operation_id, "advance.operationID")?,
        batch_id: hex_array(&dto.batch_id, "advance.batchID")?,
        sequence: dto.sequence,
        admission_digest: hex_array(&dto.admission_digest, "advance.admissionDigest")?,
    };
    advance.body()?;
    let statement = advance.statement()?;
    authorize(state, params, statement, authorizer)?;
    if state
        .operations
        .contains_key(&id_key(&advance.operation_id))
    {
        return Err("operation identifier was already used".into());
    }
    let batch_key = id_key(&advance.batch_id);
    let mut batch = state
        .admission_batches
        .get(&batch_key)
        .cloned()
        .ok_or_else(|| "admission advance names an unknown batch".to_string())?;
    if timestamp > batch.expires_at {
        return Err("admission batch has expired".into());
    }
    let (next_sequence, last_sequence) =
        admission_batch_sequence_window(state, &advance.batch_id, &batch)?;
    if advance.sequence != next_sequence || advance.sequence > last_sequence {
        return Err("admission lane is not the next fixed-population sequence".into());
    }
    let entry = state
        .admission_entries
        .get_mut(&admission_entry_key(&advance.batch_id, advance.sequence))
        .ok_or_else(|| "admission plan omits its next sequence".to_string())?;
    if entry.admission_digest != advance.admission_digest || entry.consumed_by != ZERO {
        return Err("admission lane differs from the plan or was already consumed".into());
    }
    entry.consumed_by = advance.operation_id;
    batch.consumed = batch
        .consumed
        .checked_add(1)
        .ok_or_else(|| "admission cursor overflowed".to_string())?;
    state.admission_batches.insert(batch_key, batch);
    state
        .operations
        .insert(id_key(&advance.operation_id), statement);
    Ok(statement)
}

pub(super) fn admission_batch_sequence_window(
    state: &State,
    batch_id: &[u8; 32],
    batch: &AdmissionBatchRecord,
) -> Result<(u64, u64), String> {
    let mut sequences = state
        .admission_entries
        .values()
        .filter(|entry| entry.batch_id == *batch_id)
        .map(|entry| entry.sequence)
        .collect::<Vec<_>>();
    sequences.sort_unstable();
    if sequences.len() != batch.population as usize || sequences.is_empty() {
        return Err("admission batch population and entries disagree".into());
    }
    let first = sequences[0];
    if sequences
        .iter()
        .enumerate()
        .any(|(index, sequence)| *sequence != first + index as u64)
    {
        return Err("admission batch entries are not a contiguous sequence".into());
    }
    let last = *sequences.last().expect("non-empty admission sequence");
    let next = first
        .checked_add(batch.consumed)
        .ok_or_else(|| "admission sequence overflowed".to_string())?;
    Ok((next, last))
}

pub(super) fn credit_transition_from_dto(
    dto: CreditTransitionDto,
    field_name: &str,
) -> Result<CreditFacilityTransition, String> {
    Ok(CreditFacilityTransition {
        operation_id: hex_array(&dto.operation_id, &format!("{field_name}.operationID"))?,
        facility_id: hex_array(&dto.facility_id, &format!("{field_name}.facilityID"))?,
        hold_id: hex_array(&dto.hold_id, &format!("{field_name}.holdID"))?,
        kind: match dto.kind.as_str() {
            "hold" => CreditTransitionKind::Hold,
            "release" => CreditTransitionKind::Release,
            "consume" => CreditTransitionKind::Consume,
            _ => return Err(format!("{field_name}.kind is not supported")),
        },
        query_commitment: hex_array(
            &dto.query_commitment,
            &format!("{field_name}.queryCommitment"),
        )?,
        amount_commitment: hex_array(
            &dto.amount_commitment,
            &format!("{field_name}.amountCommitment"),
        )?,
        consumed_commitment: hex_array(
            &dto.consumed_commitment,
            &format!("{field_name}.consumedCommitment"),
        )?,
        refund_commitment: hex_array(
            &dto.refund_commitment,
            &format!("{field_name}.refundCommitment"),
        )?,
        before_available_commitment: hex_array(
            &dto.before_available_commitment,
            &format!("{field_name}.beforeAvailableCommitment"),
        )?,
        after_available_commitment: hex_array(
            &dto.after_available_commitment,
            &format!("{field_name}.afterAvailableCommitment"),
        )?,
        before_held_commitment: hex_array(
            &dto.before_held_commitment,
            &format!("{field_name}.beforeHeldCommitment"),
        )?,
        after_held_commitment: hex_array(
            &dto.after_held_commitment,
            &format!("{field_name}.afterHeldCommitment"),
        )?,
        before_outstanding_commitment: hex_array(
            &dto.before_outstanding_commitment,
            &format!("{field_name}.beforeOutstandingCommitment"),
        )?,
        after_outstanding_commitment: hex_array(
            &dto.after_outstanding_commitment,
            &format!("{field_name}.afterOutstandingCommitment"),
        )?,
        before_sequence: dto.before_sequence,
        expires_at: dto.expires_at,
        settlement_digest: hex_array(
            &dto.settlement_digest,
            &format!("{field_name}.settlementDigest"),
        )?,
        relation_proof_digest: hex_array(
            &dto.relation_proof_digest,
            &format!("{field_name}.relationProofDigest"),
        )?,
    })
}

pub(super) fn settlement_from_dto(
    dto: SettlementDto,
    field_name: &str,
) -> Result<SettlementOrder, String> {
    Ok(SettlementOrder {
        operation_id: hex_array(&dto.operation_id, &format!("{field_name}.operationID"))?,
        nullifier: hex_array(&dto.nullifier, &format!("{field_name}.nullifier"))?,
        deadline: dto.deadline,
        payment_instruction_digest: hex_array(
            &dto.payment_instruction_digest,
            &format!("{field_name}.paymentInstructionDigest"),
        )?,
        proof_digest: hex_array(&dto.proof_digest, &format!("{field_name}.proofDigest"))?,
        market_statement_digest: hex_array(
            &dto.market_statement_digest,
            &format!("{field_name}.marketStatementDigest"),
        )?,
        legs: dto
            .legs
            .into_iter()
            .map(|leg| {
                Ok(StateLeg {
                    handle: hex_array(&leg.handle, &format!("{field_name}.legs.handle"))?,
                    asset_id: hex_array(&leg.asset_id, &format!("{field_name}.legs.assetID"))?,
                    before_commitment: hex_array(
                        &leg.before_commitment,
                        &format!("{field_name}.legs.beforeCommitment"),
                    )?,
                    after_commitment: hex_array(
                        &leg.after_commitment,
                        &format!("{field_name}.legs.afterCommitment"),
                    )?,
                    before_sequence: leg.before_sequence,
                })
            })
            .collect::<Result<Vec<_>, String>>()?,
    })
}

pub(super) fn reservation_authorization_from_dto(
    dto: ReservationAuthorizationDto,
    field_name: &str,
) -> Result<ReservationAuthorization, String> {
    Ok(ReservationAuthorization {
        role: match dto.role.as_str() {
            "maker" => ReservationRole::Maker,
            "taker" => ReservationRole::Taker,
            _ => return Err(format!("{field_name}.role is not supported")),
        },
        entity_commitment: hex_array(
            &dto.entity_commitment,
            &format!("{field_name}.entityCommitment"),
        )?,
        asset_id: hex_array(&dto.asset_id, &format!("{field_name}.assetID"))?,
        direction: dto.direction,
        authorization_digest: hex_array(
            &dto.authorization_digest,
            &format!("{field_name}.authorizationDigest"),
        )?,
        mandate_digest: hex_array(&dto.mandate_digest, &format!("{field_name}.mandateDigest"))?,
        typed_reserve_digest: hex_array(
            &dto.typed_reserve_digest,
            &format!("{field_name}.typedReserveDigest"),
        )?,
        reserve_nullifier: hex_array(
            &dto.reserve_nullifier,
            &format!("{field_name}.reserveNullifier"),
        )?,
        asset_link_proof_digest: hex_array(
            &dto.asset_link_proof_digest,
            &format!("{field_name}.assetLinkProofDigest"),
        )?,
        limit_price_commitment: hex_array(
            &dto.limit_price_commitment,
            &format!("{field_name}.limitPriceCommitment"),
        )?,
        escrow_digest: hex_array(&dto.escrow_digest, &format!("{field_name}.escrowDigest"))?,
        rfq_nullifier: hex_array(&dto.rfq_nullifier, &format!("{field_name}.rfqNullifier"))?,
        policy_version: dto.policy_version,
        admission_ticket_id: hex_array(
            &dto.admission_ticket_id,
            &format!("{field_name}.admissionTicketID"),
        )?,
        admission_slot: dto.admission_slot,
        admission_receipt_digest: hex_array(
            &dto.admission_receipt_digest,
            &format!("{field_name}.admissionReceiptDigest"),
        )?,
        admission_epoch: dto.admission_epoch,
        admission_sequence: dto.admission_sequence,
        admission_batch_id: hex_array(
            &dto.admission_batch_id,
            &format!("{field_name}.admissionBatchID"),
        )?,
    })
}
