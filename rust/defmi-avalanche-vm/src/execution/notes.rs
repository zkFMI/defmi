use super::*;

pub(super) fn csd_issuer_from_dto(dto: CsdIssuerDto) -> Result<CsdIssuerDefinition, String> {
    Ok(CsdIssuerDefinition {
        issuer_id: hex_array(&dto.issuer_id, "issuer.issuerID")?,
        code: dto.code,
        jurisdiction: dto.jurisdiction,
        operator_entity_commitment: hex_array(
            &dto.operator_entity_commitment,
            "issuer.operatorEntityCommitment",
        )?,
        public_key: hex_array(&dto.public_key, "issuer.publicKey")?,
        pq_public_key: hex_array::<1952>(&dto.pq_public_key, "issuer.pqPublicKey")?.to_vec(),
        permitted_asset_ids: dto
            .permitted_asset_ids
            .iter()
            .map(|asset_id| hex_array(asset_id, "issuer.permittedAssetIDs"))
            .collect::<Result<Vec<_>, _>>()?,
        policy_digest: hex_array(&dto.policy_digest, "issuer.policyDigest")?,
        valid_from: dto.valid_from,
        valid_until: dto.valid_until,
    })
}

pub(super) fn csd_control_from_dto(dto: CsdIssuerControlDto) -> Result<CsdIssuerControl, String> {
    Ok(CsdIssuerControl {
        operation_id: hex_array(&dto.operation_id, "control.operationID")?,
        issuer_id: hex_array(&dto.issuer_id, "control.issuerID")?,
        kind: match dto.kind.as_str() {
            "activate" => CsdIssuerControlKind::Activate,
            "suspend" => CsdIssuerControlKind::Suspend,
            "revoke" => CsdIssuerControlKind::Revoke,
            _ => return Err("control.kind is not supported".into()),
        },
        before_sequence: dto.before_sequence,
        reason_digest: hex_array(&dto.reason_digest, "control.reasonDigest")?,
    })
}

pub(super) fn note_output_from_dto(
    dto: NoteOutputDto,
    field_name: &str,
) -> Result<NoteOutput, String> {
    let output = NoteOutput {
        note_id: hex_array(&dto.note_id, &format!("{field_name}.noteID"))?,
        asset_id: hex_array(&dto.asset_id, &format!("{field_name}.assetID"))?,
        one_time: hex_array(&dto.one_time, &format!("{field_name}.oneTime"))?,
        value_commitment: hex_array(
            &dto.value_commitment,
            &format!("{field_name}.valueCommitment"),
        )?,
        ephemeral: hex_array(&dto.ephemeral, &format!("{field_name}.ephemeral"))?,
        encrypted_opening: dto.encrypted_opening,
        lock_id: hex_array(&dto.lock_id, &format!("{field_name}.lockID"))?,
    };
    output.validate()?;
    Ok(output)
}

pub(super) fn note_spend_from_dto(
    dto: NoteSpendDto,
    field_name: &str,
) -> Result<NoteSpend, String> {
    let spend = NoteSpend {
        asset_id: hex_array(&dto.asset_id, &format!("{field_name}.assetID"))?,
        ring: dto
            .ring
            .iter()
            .map(|note_id| hex_array(note_id, &format!("{field_name}.ring")))
            .collect::<Result<Vec<_>, _>>()?,
        ring_root: hex_array(&dto.ring_root, &format!("{field_name}.ringRoot"))?,
        serial_point: hex_array(&dto.serial_point, &format!("{field_name}.serialPoint"))?,
        input_lock_id: hex_array(&dto.input_lock_id, &format!("{field_name}.inputLockID"))?,
        proof_digest: hex_array(&dto.proof_digest, &format!("{field_name}.proofDigest"))?,
        outputs: dto
            .outputs
            .into_iter()
            .enumerate()
            .map(|(index, output)| {
                note_output_from_dto(output, &format!("{field_name}.outputs[{index}]"))
            })
            .collect::<Result<Vec<_>, _>>()?,
    };
    spend.validate()?;
    Ok(spend)
}

pub(super) fn note_order_from_dto(dto: NoteSettlementDto) -> Result<NoteSettlementOrder, String> {
    let order = NoteSettlementOrder {
        operation_id: hex_array(&dto.operation_id, "order.operationID")?,
        nullifier: hex_array(&dto.nullifier, "order.nullifier")?,
        deadline: dto.deadline,
        payment_instruction_digest: hex_array(
            &dto.payment_instruction_digest,
            "order.paymentInstructionDigest",
        )?,
        market_statement_digest: hex_array(
            &dto.market_statement_digest,
            "order.marketStatementDigest",
        )?,
        dvp_proof_digest: hex_array(&dto.dvp_proof_digest, "order.dvpProofDigest")?,
        spends: dto
            .spends
            .into_iter()
            .enumerate()
            .map(|(index, spend)| note_spend_from_dto(spend, &format!("order.spends[{index}]")))
            .collect::<Result<Vec<_>, _>>()?,
        consolidated_output: dto
            .consolidated_output
            .map(|output| note_output_from_dto(output, "order.consolidatedOutput"))
            .transpose()?,
    };
    order.body()?;
    Ok(order)
}

pub(super) fn opening_envelope_from_dto(
    dto: OpeningEnvelopeDto,
    field_name: &str,
) -> Result<OpeningEnvelope, String> {
    let point = |encoded: &str, name: &str| {
        CompressedRistretto(hex_array(encoded, name)?)
            .decompress()
            .ok_or_else(|| format!("{name} is not a canonical Ristretto point"))
    };
    let scalar = |encoded: &str, name: &str| {
        Option::<Scalar>::from(Scalar::from_canonical_bytes(hex_array(encoded, name)?))
            .ok_or_else(|| format!("{name} is not a canonical scalar"))
    };
    OpeningEnvelope::new(
        hex_array(&dto.context, &format!("{field_name}.context"))?,
        dto.threshold,
        point(&dto.recipient_view, &format!("{field_name}.recipientView"))?,
        dto.shares
            .into_iter()
            .enumerate()
            .map(|(index, share)| {
                let share_name = format!("{field_name}.shares[{index}]");
                Ok(EncryptedOpeningShare {
                    party: share.party,
                    recipient_public: share.recipient_public,
                    sealed: share.sealed,
                    blinding_adjustment: scalar(
                        &share.blinding_adjustment,
                        &format!("{share_name}.blindingAdjustment"),
                    )?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?,
    )
}

pub(super) fn note_claim_from_dto(
    dto: NoteClaimDto,
    field_name: &str,
) -> Result<NoteClaim, String> {
    let claim = NoteClaim {
        claim_id: hex_array(&dto.claim_id, &format!("{field_name}.claimID"))?,
        asset_id: hex_array(&dto.asset_id, &format!("{field_name}.assetID"))?,
        value_commitment: hex_array(
            &dto.value_commitment,
            &format!("{field_name}.valueCommitment"),
        )?,
        recipient_commitment: hex_array(
            &dto.recipient_commitment,
            &format!("{field_name}.recipientCommitment"),
        )?,
        authorization: dto.authorization,
        source_hold_id: hex_array(&dto.source_hold_id, &format!("{field_name}.sourceHoldID"))?,
        kind: match dto.kind.as_str() {
            "delivery" => NoteClaimKind::Delivery,
            "refund" => NoteClaimKind::Refund,
            _ => return Err(format!("{field_name}.kind is not supported")),
        },
        opening_envelope: opening_envelope_from_dto(
            dto.opening_envelope,
            &format!("{field_name}.openingEnvelope"),
        )?,
    };
    claim.validate()?;
    Ok(claim)
}

pub(super) fn delegated_note_settlement_from_dto(
    dto: DelegatedNoteSettlementDto,
    field_name: &str,
) -> Result<DelegatedNoteSettlementOrder, String> {
    let order = DelegatedNoteSettlementOrder {
        operation_id: hex_array(&dto.operation_id, &format!("{field_name}.operationID"))?,
        nullifier: hex_array(&dto.nullifier, &format!("{field_name}.nullifier"))?,
        deadline: dto.deadline,
        payment_instruction_digest: hex_array(
            &dto.payment_instruction_digest,
            &format!("{field_name}.paymentInstructionDigest"),
        )?,
        market_statement_digest: hex_array(
            &dto.market_statement_digest,
            &format!("{field_name}.marketStatementDigest"),
        )?,
        dvp_proof_digest: hex_array(
            &dto.dvp_proof_digest,
            &format!("{field_name}.dvpProofDigest"),
        )?,
        spends: dto
            .spends
            .into_iter()
            .enumerate()
            .map(|(spend_index, spend)| {
                let spend_name = format!("{field_name}.spends[{spend_index}]");
                Ok(EscrowClaimSpend {
                    asset_id: hex_array(&spend.asset_id, &format!("{spend_name}.assetID"))?,
                    hold_id: hex_array(&spend.hold_id, &format!("{spend_name}.holdID"))?,
                    escrow_note_id: hex_array(
                        &spend.escrow_note_id,
                        &format!("{spend_name}.escrowNoteID"),
                    )?,
                    delegation_digest: hex_array(
                        &spend.delegation_digest,
                        &format!("{spend_name}.delegationDigest"),
                    )?,
                    proof_digest: hex_array(
                        &spend.proof_digest,
                        &format!("{spend_name}.proofDigest"),
                    )?,
                    claims: spend
                        .claims
                        .into_iter()
                        .enumerate()
                        .map(|(claim_index, claim)| {
                            note_claim_from_dto(
                                claim,
                                &format!("{spend_name}.claims[{claim_index}]"),
                            )
                        })
                        .collect::<Result<Vec<_>, String>>()?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?,
    };
    order.body()?;
    Ok(order)
}

pub(super) fn register_csd_issuer(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["issuer", "approval", "expectedBeforeRoot"])?;
    let issuer = csd_issuer_from_dto(field(params, "issuer")?)?;
    issuer.body()?;
    let statement = issuer.statement()?;
    authorize(state, params, statement, authorizer)?;
    if timestamp == 0 || issuer.valid_until < timestamp {
        return Err("CSD issuer validity already ended".into());
    }
    if issuer.permitted_asset_ids.iter().any(|asset_id| {
        !state
            .assets
            .get(&id_key(asset_id))
            .is_some_and(|asset| asset.active)
    }) {
        return Err("CSD issuer permits an inactive or unknown asset".into());
    }
    let key = id_key(&issuer.issuer_id);
    if state.csd_issuers.contains_key(&key) {
        return Err("CSD issuer identifier was already registered".into());
    }
    state.csd_issuers.insert(
        key,
        CsdIssuerRecord {
            code: issuer.code,
            jurisdiction: issuer.jurisdiction,
            operator_entity_commitment: issuer.operator_entity_commitment,
            public_key: issuer.public_key,
            pq_public_key: issuer.pq_public_key,
            permitted_asset_ids: issuer.permitted_asset_ids,
            policy_digest: issuer.policy_digest,
            valid_from: issuer.valid_from,
            valid_until: issuer.valid_until,
            status: "active".into(),
            sequence: 0,
        },
    );
    Ok(statement)
}

pub(super) fn control_csd_issuer(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(params, &["control", "approval", "expectedBeforeRoot"])?;
    let control = csd_control_from_dto(field(params, "control")?)?;
    control.body()?;
    let statement = control.statement()?;
    authorize(state, params, statement, authorizer)?;
    if state
        .operations
        .contains_key(&id_key(&control.operation_id))
    {
        return Err("operation identifier was already used".into());
    }
    let key = id_key(&control.issuer_id);
    let record = state
        .csd_issuers
        .get_mut(&key)
        .ok_or_else(|| "CSD issuer is unknown".to_string())?;
    if record.sequence != control.before_sequence || record.status == "revoked" {
        return Err("CSD issuer control used stale or terminal state".into());
    }
    match control.kind {
        CsdIssuerControlKind::Activate if record.status == "suspended" => {
            record.status = "active".into();
        }
        CsdIssuerControlKind::Suspend if record.status == "active" => {
            record.status = "suspended".into();
        }
        CsdIssuerControlKind::Revoke => record.status = "revoked".into(),
        CsdIssuerControlKind::Activate => {
            return Err("only a suspended CSD issuer can be activated".into());
        }
        CsdIssuerControlKind::Suspend => {
            return Err("only an active CSD issuer can be suspended".into());
        }
    }
    record.sequence = record
        .sequence
        .checked_add(1)
        .ok_or_else(|| "CSD issuer sequence overflow".to_string())?;
    state
        .operations
        .insert(id_key(&control.operation_id), statement);
    Ok(statement)
}

pub(super) fn insert_note(state: &mut State, output: &NoteOutput) -> Result<(), String> {
    insert_note_with_confidentiality(state, output, false)
}

pub(super) fn insert_note_with_confidentiality(
    state: &mut State,
    output: &NoteOutput,
    confidential: bool,
) -> Result<(), String> {
    output.validate()?;
    if confidential {
        if !state
            .confidential
            .identities
            .contains_key(&id_key(&output.asset_id))
            || !matches!(&output.encrypted_opening, zkpi_committee::standing_pool::NoteOpening::Recipient(e)
                if e.ciphertext.len() == 108)
        {
            return Err(
                "confidential note requires a registered identity and encrypted asset metadata"
                    .into(),
            );
        }
    } else if !state
        .assets
        .get(&id_key(&output.asset_id))
        .is_some_and(|asset| asset.active)
    {
        return Err("note output belongs to an inactive or unknown asset".into());
    }
    let key = id_key(&output.note_id);
    if state.notes.contains_key(&key) {
        return Err("note output identifier was already used".into());
    }
    if confidential {
        state.confidential.notes.insert(key.clone());
    }
    state.notes.insert(
        key,
        NoteRecord {
            asset_id: output.asset_id,
            one_time: output.one_time,
            value_commitment: output.value_commitment,
            ephemeral: output.ephemeral,
            encrypted_opening: output.encrypted_opening.clone(),
            lock_id: output.lock_id,
        },
    );
    Ok(())
}

pub(super) fn issue_note(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["issuance", "approval", "expectedBeforeRoot"])?;
    let dto: NoteIssuanceDto = field(params, "issuance")?;
    let issuance = note_issuance_from_dto(dto)?;
    issuance.body()?;
    let statement = issuance.statement()?;
    authorize(state, params, statement, authorizer)?;
    if timestamp == 0 {
        return Err("note issuance has no consensus timestamp".into());
    }
    if state
        .operations
        .contains_key(&id_key(&issuance.operation_id))
        || state
            .note_issuances
            .contains_key(&id_key(&issuance.issuance_nonce))
        || state.notes.contains_key(&id_key(&issuance.output.note_id))
    {
        return Err("note issuance reuses an operation, nonce, or note".into());
    }
    let issuer = state
        .csd_issuers
        .get(&id_key(&issuance.issuer_id))
        .ok_or_else(|| "note issuance names an unknown CSD issuer".to_string())?;
    if issuer.status != "active" {
        return Err("CSD issuer is not active".into());
    }
    issuance.verify_issuer(&issuer.definition(issuance.issuer_id), timestamp)?;
    insert_note(state, &issuance.output)?;
    state
        .note_issuances
        .insert(id_key(&issuance.issuance_nonce), statement);
    state
        .operations
        .insert(id_key(&issuance.operation_id), statement);
    Ok(statement)
}

pub(super) fn note_issuance_from_dto(dto: NoteIssuanceDto) -> Result<NoteIssuance, String> {
    Ok(NoteIssuance {
        operation_id: hex_array(&dto.operation_id, "issuance.operationID")?,
        issuance_nonce: hex_array(&dto.issuance_nonce, "issuance.issuanceNonce")?,
        issuer_id: hex_array(&dto.issuer_id, "issuance.issuerID")?,
        issued_at: dto.issued_at,
        output: note_output_from_dto(dto.output, "issuance.output")?,
        proof_digest: hex_array(&dto.proof_digest, "issuance.proofDigest")?,
        issuer_pq_signature: hex_array::<3309>(
            &dto.issuer_pq_signature,
            "issuance.issuerPqSignature",
        )?
        .to_vec(),
        issuer_signature: Signature::from_bytes(&hex_array::<64>(
            &dto.issuer_signature,
            "issuance.issuerSignature",
        )?),
    })
}
