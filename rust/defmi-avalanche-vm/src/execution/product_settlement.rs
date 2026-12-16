use super::*;

pub(super) struct PreparedProductReservation {
    pub(super) transition: CreditFacilityTransition,
    pub(super) transition_statement: [u8; 32],
    pub(super) facility_key: String,
    pub(super) facility: CreditFacilityRecord,
    pub(super) hold_key: String,
    pub(super) hold: CreditHoldRecord,
    pub(super) escrow: ReservationEscrowRecord,
}

pub(super) fn settle_product(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["order", "approval", "expectedBeforeRoot"])?;
    let dto: ProductSettlementDto = field(params, "order")?;
    let order = product_order_from_dto(dto, "order")?;
    let statement = order.statement()?;
    authorize(state, params, statement, authorizer)?;
    apply_product_settlement(state, order, timestamp)
}

pub(super) fn product_order_from_dto(
    dto: ProductSettlementDto,
    field_name: &str,
) -> Result<ProductSettlementOrder, String> {
    if dto.reservations.len() > 2 {
        return Err(format!("{field_name} contains too many reservations"));
    }
    let settlement = settlement_from_dto(dto.settlement, &format!("{field_name}.settlement"))?;
    let reservations = dto
        .reservations
        .into_iter()
        .map(|reservation| {
            Ok(ReservationConsumption {
                role: match reservation.role.as_str() {
                    "maker" => ReservationRole::Maker,
                    "taker" => ReservationRole::Taker,
                    _ => return Err(format!("{field_name}.reservations.role is not supported")),
                },
                reserve_receipt_digest: hex_array(
                    &reservation.reserve_receipt_digest,
                    &format!("{field_name}.reservations.reserveReceiptDigest"),
                )?,
                transition: credit_transition_from_dto(
                    reservation.transition,
                    &format!("{field_name}.reservations.transition"),
                )?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let order = ProductSettlementOrder {
        settlement,
        venue_id: hex_array(&dto.venue_id, &format!("{field_name}.venueID"))?,
        defmi_id: hex_array(&dto.defmi_id, &format!("{field_name}.defmiID"))?,
        maker_entity_commitment: hex_array(
            &dto.maker_entity_commitment,
            &format!("{field_name}.makerEntityCommitment"),
        )?,
        taker_entity_commitment: hex_array(
            &dto.taker_entity_commitment,
            &format!("{field_name}.takerEntityCommitment"),
        )?,
        rfq_nullifier: hex_array(&dto.rfq_nullifier, &format!("{field_name}.rfqNullifier"))?,
        taker_authorization_digest: hex_array(
            &dto.taker_authorization_digest,
            &format!("{field_name}.takerAuthorizationDigest"),
        )?,
        maker_policy_digest: hex_array(
            &dto.maker_policy_digest,
            &format!("{field_name}.makerPolicyDigest"),
        )?,
        maker_mandate_digest: hex_array(
            &dto.maker_mandate_digest,
            &format!("{field_name}.makerMandateDigest"),
        )?,
        taker_mandate_digest: hex_array(
            &dto.taker_mandate_digest,
            &format!("{field_name}.takerMandateDigest"),
        )?,
        typed_instruction_digest: hex_array(
            &dto.typed_instruction_digest,
            &format!("{field_name}.typedInstructionDigest"),
        )?,
        quote_proof_digest: hex_array(
            &dto.quote_proof_digest,
            &format!("{field_name}.quoteProofDigest"),
        )?,
        price_limit_proof_digest: hex_array(
            &dto.price_limit_proof_digest,
            &format!("{field_name}.priceLimitProofDigest"),
        )?,
        dvp_proof_digest: hex_array(
            &dto.dvp_proof_digest,
            &format!("{field_name}.dvpProofDigest"),
        )?,
        quantity_commitment: hex_array(
            &dto.quantity_commitment,
            &format!("{field_name}.quantityCommitment"),
        )?,
        cash_commitment: hex_array(
            &dto.cash_commitment,
            &format!("{field_name}.cashCommitment"),
        )?,
        traded_asset_id: hex_array(&dto.traded_asset_id, &format!("{field_name}.tradedAssetID"))?,
        asset_link_proof_digest: hex_array(
            &dto.asset_link_proof_digest,
            &format!("{field_name}.assetLinkProofDigest"),
        )?,
        admission_receipt_digest: hex_array(
            &dto.admission_receipt_digest,
            &format!("{field_name}.admissionReceiptDigest"),
        )?,
        admission_epoch: dto.admission_epoch,
        admission_sequence: dto.admission_sequence,
        reservations,
    };
    order.body()?;
    Ok(order)
}

pub(super) fn apply_product_settlement(
    state: &mut State,
    order: ProductSettlementOrder,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    let statement = order.statement()?;
    if timestamp > order.settlement.deadline {
        return Err("product settlement has expired".into());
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
        .legs
        .iter()
        .find(|leg| leg.asset_id != order.traded_asset_id)
        .map(|leg| leg.asset_id)
        .ok_or_else(|| "product settlement has no payment rail".to_string())?;
    let payment_asset = state
        .assets
        .get(&id_key(&payment_asset_id))
        .ok_or_else(|| "product settlement payment asset is unknown".to_string())?;
    if !payment_asset.active || payment_asset.kind != "cash" {
        return Err("product settlement payment side is not an active cash rail".into());
    }
    let base_statement = order.settlement.statement()?;
    let mut direction = 0u8;
    let mut transition_operations = BTreeSet::new();
    let mut prepared = Vec::with_capacity(order.reservations.len());
    for consumption in &order.reservations {
        if consumption.reserve_receipt_digest == ZERO
            || !transition_operations.insert(consumption.transition.operation_id)
            || consumption.transition.operation_id == order.settlement.operation_id
            || state
                .operations
                .contains_key(&id_key(&consumption.transition.operation_id))
        {
            return Err("product settlement repeats a used reservation operation".into());
        }
        let hold_key = id_key(&consumption.transition.hold_id);
        let binding = state
            .reservation_bindings
            .get(&hold_key)
            .ok_or_else(|| "product settlement names an unknown reservation".to_string())?;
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
            return Err("reservation binding differs from product settlement".into());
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
        if consumption.transition.consumed_commitment != expected_consumed {
            return Err("guarantee consumption differs from proved DvP amount".into());
        }
        let transition = &consumption.transition;
        if transition.kind != CreditTransitionKind::Consume
            || transition.settlement_digest != base_statement
            || timestamp > transition.expires_at
        {
            return Err("reservation is not consumable by this DvP".into());
        }
        let facility_key = id_key(&transition.facility_id);
        let facility = state
            .credit_facilities
            .get(&facility_key)
            .cloned()
            .ok_or_else(|| "reservation facility is unknown".to_string())?;
        if facility.sequence != transition.before_sequence
            || facility.available_commitment != transition.before_available_commitment
            || facility.held_commitment != transition.before_held_commitment
            || facility.outstanding_commitment != transition.before_outstanding_commitment
            || facility.beneficiary_commitment != expected_entity
            || facility.rail_asset_id != expected_asset
        {
            return Err("reservation consumption was proved against stale facility state".into());
        }
        let hold = state
            .credit_holds
            .get(&hold_key)
            .cloned()
            .ok_or_else(|| "reservation credit hold is unknown".to_string())?;
        if hold.facility_id != transition.facility_id
            || hold.query_commitment != transition.query_commitment
            || hold.amount_commitment != transition.amount_commitment
            || hold.expires_at != transition.expires_at
            || hold.status != "active"
        {
            return Err("reservation consumption was proved against stale hold state".into());
        }
        let escrow = state
            .reservation_escrows
            .get(&hold_key)
            .cloned()
            .ok_or_else(|| "reservation asset escrow is unknown".to_string())?;
        if escrow.status != "active"
            || escrow.asset_id != expected_asset
            || escrow.amount_commitment != transition.amount_commitment
            || !order
                .settlement
                .legs
                .iter()
                .any(|leg| leg.handle == escrow.source_handle && leg.asset_id == escrow.asset_id)
        {
            return Err("consumed reservation has no matching refund account".into());
        }
        prepared.push(PreparedProductReservation {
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
        return Err("product settlement has an unsupported direction".into());
    }
    for leg in &order.settlement.legs {
        let account = state
            .accounts
            .get(&id_key(&leg.handle))
            .ok_or_else(|| "product settlement names an unknown account".to_string())?;
        if account.asset_id != leg.asset_id {
            return Err("product settlement leg is on the wrong asset rail".into());
        }
        if account.commitment != leg.before_commitment || account.sequence != leg.before_sequence {
            return Err("product settlement was proved against stale account state".into());
        }
        if !state
            .assets
            .get(&id_key(&leg.asset_id))
            .is_some_and(|asset| asset.active)
        {
            return Err("product settlement uses an inactive or unknown asset".into());
        }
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
        state.reservation_escrows.insert(item.hold_key, escrow);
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
    for leg in &order.settlement.legs {
        let account = state
            .accounts
            .get_mut(&id_key(&leg.handle))
            .expect("settlement account was validated");
        account.commitment = leg.after_commitment;
        account.sequence = account
            .sequence
            .checked_add(1)
            .ok_or_else(|| "account sequence overflow".to_string())?;
    }
    state
        .operations
        .insert(id_key(&order.settlement.operation_id), statement);
    consume_linked_participant_reservations(
        state,
        &order.reservations,
        statement,
        order.dvp_proof_digest,
        timestamp,
    )?;
    Ok(statement)
}

pub(super) fn product_batch_from_dto(
    dto: ProductSettlementBatchDto,
) -> Result<ProductSettlementBatch, String> {
    if dto.members.len() > 4096 {
        return Err("batch contains too many settlement members".into());
    }
    Ok(ProductSettlementBatch {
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

pub(super) fn settle_product_batch(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &["batch", "orders", "approval", "expectedBeforeRoot"],
    )?;
    let batch = product_batch_from_dto(field(params, "batch")?)?;
    let order_dtos: Vec<ProductSettlementDto> = field(params, "orders")?;
    if order_dtos.len() > 4096 {
        return Err("batch contains too many settlement orders".into());
    }
    let orders = order_dtos
        .into_iter()
        .enumerate()
        .map(|(index, dto)| product_order_from_dto(dto, &format!("orders[{index}]")))
        .collect::<Result<Vec<_>, String>>()?;
    batch.validate_orders(&orders)?;
    let statement = batch.statement()?;
    authorize(state, params, statement, authorizer)?;
    if state.operations.contains_key(&id_key(&batch.batch_id)) {
        return Err("product settlement batch identifier was already used".into());
    }

    // validate_orders proves that each order touches disjoint operations,
    // nullifiers, facilities, holds and accounts. Consequently sequential
    // application below is equivalent to applying every member against the
    // common pre-state, while State::apply still makes the whole batch
    // crash-atomic if any later member fails.
    for order in orders {
        apply_product_settlement(state, order, timestamp)?;
    }
    state.operations.insert(id_key(&batch.batch_id), statement);
    Ok(statement)
}

pub(super) fn product_note_order_from_dto(
    dto: ProductNoteSettlementDto,
    field_name: &str,
) -> Result<ProductNoteSettlementOrder, String> {
    if dto.reservations.len() > 2 {
        return Err(format!("{field_name} contains too many reservations"));
    }
    let reservations = dto
        .reservations
        .into_iter()
        .map(|reservation| {
            Ok(ReservationConsumption {
                role: match reservation.role.as_str() {
                    "maker" => ReservationRole::Maker,
                    "taker" => ReservationRole::Taker,
                    _ => return Err(format!("{field_name}.reservations.role is not supported")),
                },
                reserve_receipt_digest: hex_array(
                    &reservation.reserve_receipt_digest,
                    &format!("{field_name}.reservations.reserveReceiptDigest"),
                )?,
                transition: credit_transition_from_dto(
                    reservation.transition,
                    &format!("{field_name}.reservations.transition"),
                )?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let order = ProductNoteSettlementOrder {
        settlement: delegated_note_settlement_from_dto(
            dto.settlement,
            &format!("{field_name}.settlement"),
        )?,
        venue_id: hex_array(&dto.venue_id, &format!("{field_name}.venueID"))?,
        defmi_id: hex_array(&dto.defmi_id, &format!("{field_name}.defmiID"))?,
        maker_entity_commitment: hex_array(
            &dto.maker_entity_commitment,
            &format!("{field_name}.makerEntityCommitment"),
        )?,
        taker_entity_commitment: hex_array(
            &dto.taker_entity_commitment,
            &format!("{field_name}.takerEntityCommitment"),
        )?,
        rfq_nullifier: hex_array(&dto.rfq_nullifier, &format!("{field_name}.rfqNullifier"))?,
        taker_authorization_digest: hex_array(
            &dto.taker_authorization_digest,
            &format!("{field_name}.takerAuthorizationDigest"),
        )?,
        maker_policy_digest: hex_array(
            &dto.maker_policy_digest,
            &format!("{field_name}.makerPolicyDigest"),
        )?,
        maker_mandate_digest: hex_array(
            &dto.maker_mandate_digest,
            &format!("{field_name}.makerMandateDigest"),
        )?,
        taker_mandate_digest: hex_array(
            &dto.taker_mandate_digest,
            &format!("{field_name}.takerMandateDigest"),
        )?,
        typed_instruction_digest: hex_array(
            &dto.typed_instruction_digest,
            &format!("{field_name}.typedInstructionDigest"),
        )?,
        quote_proof_digest: hex_array(
            &dto.quote_proof_digest,
            &format!("{field_name}.quoteProofDigest"),
        )?,
        price_limit_proof_digest: hex_array(
            &dto.price_limit_proof_digest,
            &format!("{field_name}.priceLimitProofDigest"),
        )?,
        dvp_proof_digest: hex_array(
            &dto.dvp_proof_digest,
            &format!("{field_name}.dvpProofDigest"),
        )?,
        quantity_commitment: hex_array(
            &dto.quantity_commitment,
            &format!("{field_name}.quantityCommitment"),
        )?,
        cash_commitment: hex_array(
            &dto.cash_commitment,
            &format!("{field_name}.cashCommitment"),
        )?,
        traded_asset_id: hex_array(&dto.traded_asset_id, &format!("{field_name}.tradedAssetID"))?,
        asset_link_proof_digest: hex_array(
            &dto.asset_link_proof_digest,
            &format!("{field_name}.assetLinkProofDigest"),
        )?,
        admission_receipt_digest: hex_array(
            &dto.admission_receipt_digest,
            &format!("{field_name}.admissionReceiptDigest"),
        )?,
        admission_epoch: dto.admission_epoch,
        admission_sequence: dto.admission_sequence,
        reservations,
    };
    order.body()?;
    Ok(order)
}

pub(super) fn product_settlement_evidence_from_dto(
    dto: ProductSettlementEvidenceDto,
    field_name: &str,
) -> Result<ProductSettlementEvidence, String> {
    let decode = |encoded: &str, name: &str| {
        BASE64
            .decode(encoded)
            .map_err(|_| format!("{field_name}.{name} is not valid base64"))
    };
    let point = CompressedRistretto(hex_array(
        &dto.asset_link.announcement,
        &format!("{field_name}.assetLink.announcement"),
    )?)
    .decompress()
    .ok_or_else(|| format!("{field_name}.assetLink.announcement is not canonical"))?;
    let response = Option::<Scalar>::from(Scalar::from_canonical_bytes(hex_array(
        &dto.asset_link.response,
        &format!("{field_name}.assetLink.response"),
    )?))
    .ok_or_else(|| format!("{field_name}.assetLink.response is not canonical"))?;
    let evidence = ProductSettlementEvidence {
        typed_instruction: decode(&dto.typed_instruction, "typedInstruction")?,
        quote_verification: decode(&dto.quote_verification, "quoteVerification")?,
        price_limit_proof: decode(&dto.price_limit_proof, "priceLimitProof")?,
        dvp_proofs: decode(&dto.dvp_proofs, "dvpProofs")?,
        mpc_execution_attestations: decode(
            &dto.mpc_execution_attestations,
            "mpcExecutionAttestations",
        )?,
        asset_link: AssetLinkProof {
            announcement: point,
            response,
        },
    };
    evidence.validate_encoding()?;
    Ok(evidence)
}
