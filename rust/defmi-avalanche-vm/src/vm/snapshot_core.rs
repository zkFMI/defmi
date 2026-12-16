use super::*;

pub(super) fn canonical_state_snapshot(
    state: &State,
    method: &str,
    params: &Value,
    accepted_height: u64,
    accepted_at: u64,
    accepted_block_id: Id,
) -> Result<Value, RpcFailure> {
    let state_root = hex::encode(state.root());
    match method {
        "defmivm.account" => {
            let (handle, key) = snapshot_id(params, "handle")?;
            let account = state
                .accounts
                .get(&key)
                .ok_or_else(|| RpcFailure::Application("account was not found".into()))?;
            Ok(
                json!({"stateRoot":state_root,"acceptedHeight":accepted_height,"handle":hex::encode(handle),"assetID":hex::encode(account.asset_id),"commitment":hex::encode(account.commitment),"sequence":account.sequence}),
            )
        }
        "defmivm.asset" => {
            let (asset_id, key) = snapshot_id(params, "assetID")?;
            let record = state
                .assets
                .get(&key)
                .ok_or_else(|| RpcFailure::Application("asset was not found".into()))?;
            Ok(json!({
                "stateRoot": state_root,
                "assetID": hex::encode(asset_id),
                "code": record.code,
                "kind": record.kind,
                "decimals": record.decimals,
                "termsDigest": hex::encode(record.terms_digest),
                "active": record.active,
            }))
        }
        "defmivm.guarantor" => {
            let (guarantor_id, key) = snapshot_id(params, "guarantorID")?;
            let record = state
                .guarantors
                .get(&key)
                .ok_or_else(|| RpcFailure::Application("guarantor was not found".into()))?;
            Ok(json!({
                "stateRoot": state_root,
                "guarantorID": hex::encode(guarantor_id),
                "kind": record.kind,
                "name": record.name,
                "publicKey": hex::encode(record.public_key),
                "pqPublicKey": hex::encode(&record.pq_public_key),
                "riskPolicyDigest": hex::encode(record.risk_policy_digest),
                "active": record.active,
            }))
        }
        "defmivm.creditFacility" => {
            let (facility_id, key) = snapshot_id(params, "facilityID")?;
            let record = state
                .credit_facilities
                .get(&key)
                .ok_or_else(|| RpcFailure::Application("credit facility was not found".into()))?;
            Ok(json!({
                "stateRoot": state_root,
                "facilityID": hex::encode(facility_id),
                "guarantorID": hex::encode(record.guarantor_id),
                "beneficiaryCommitment": hex::encode(record.beneficiary_commitment),
                "railAssetID": hex::encode(record.rail_asset_id),
                "capCommitment": hex::encode(record.cap_commitment),
                "availableCommitment": hex::encode(record.available_commitment),
                "heldCommitment": hex::encode(record.held_commitment),
                "outstandingCommitment": hex::encode(record.outstanding_commitment),
                "overlimitCommitment": hex::encode(record.overlimit_commitment),
                "collateralCommitment": hex::encode(record.collateral_commitment),
                "riskPolicyDigest": hex::encode(record.risk_policy_digest),
                "validFrom": record.valid_from,
                "validUntil": record.valid_until,
                "status": record.status,
                "sequence": record.sequence,
            }))
        }
        "defmivm.settlementVerifier" => {
            let venue_id = snapshot_hex32(params, "venueID")?;
            let epoch = snapshot_u64(params, "epoch")?;
            let key = id_key(&settlement_verifier_key(venue_id, epoch));
            let record = state.settlement_verifiers.get(&key).ok_or_else(|| {
                RpcFailure::Application("settlement verifier was not found".into())
            })?;
            Ok(json!({
                "stateRoot": state_root,
                "venueID": hex::encode(record.venue_id),
                "defmiID": hex::encode(record.defmi_id),
                "epoch": record.epoch,
                "quoteRegistryDigest": hex::encode(record.quote_registry_digest),
                "quoteEligibilityBits": record.quote_eligibility_bits,
                "quoteSpanBits": record.quote_span_bits,
                "amountBits": record.amount_bits,
                "priceBits": record.price_bits,
                "maxHorizon": record.max_horizon,
                "frostPublicPackage": BASE64.encode(&record.frost_public_package),
                "pqCommittee": record.pq_committee,
                "validFrom": record.valid_from,
                "validUntil": record.valid_until,
                "statement": hex::encode(record.statement),
            }))
        }
        "defmivm.admissionCursor" => {
            let venue_id = snapshot_hex32(params, "venueID")?;
            let epoch = snapshot_u64(params, "epoch")?;
            if epoch == 0 {
                return Err(RpcFailure::InvalidParams(
                    "admission cursor epoch must be greater than zero".into(),
                ));
            }
            let last_sequence = state
                .admission_entries
                .values()
                .filter(|entry| {
                    state
                        .admission_batches
                        .get(&id_key(&entry.batch_id))
                        .is_some_and(|batch| batch.venue_id == venue_id && batch.epoch == epoch)
                })
                .map(|entry| entry.sequence)
                .max()
                .unwrap_or(0);
            let next_sequence = last_sequence
                .checked_add(1)
                .ok_or_else(|| RpcFailure::Application("admission sequence is exhausted".into()))?;
            Ok(json!({
                "stateRoot": state_root,
                "venueID": hex::encode(venue_id),
                "epoch": epoch,
                "lastSequence": last_sequence,
                "nextSequence": next_sequence,
            }))
        }
        "defmivm.cSDIssuer" | "defmivm.csdIssuer" => {
            let (issuer_id, key) = snapshot_id(params, "issuerID")?;
            let record = state
                .csd_issuers
                .get(&key)
                .ok_or_else(|| RpcFailure::Application("CSD issuer was not found".into()))?;
            Ok(json!({
                "stateRoot": state_root,
                "issuerID": hex::encode(issuer_id),
                "pqPublicKey": hex::encode(&record.pq_public_key),
                "code": record.code,
                "jurisdiction": record.jurisdiction,
                "operatorEntityCommitment": hex::encode(record.operator_entity_commitment),
                "publicKey": hex::encode(record.public_key),
                "permittedAssetIDs": record
                    .permitted_asset_ids
                    .iter()
                    .map(hex::encode)
                    .collect::<Vec<_>>(),
                "policyDigest": hex::encode(record.policy_digest),
                "validFrom": record.valid_from,
                "validUntil": record.valid_until,
                "status": record.status,
                "sequence": record.sequence,
            }))
        }
        "defmivm.creditHold" => {
            let (hold_id, key) = snapshot_id(params, "holdID")?;
            let record = state
                .credit_holds
                .get(&key)
                .ok_or_else(|| RpcFailure::Application("credit hold was not found".into()))?;
            Ok(json!({
                "stateRoot": state_root,
                "acceptedHeight": accepted_height,
                "holdID": hex::encode(hold_id),
                "facilityID": hex::encode(record.facility_id),
                "queryCommitment": hex::encode(record.query_commitment),
                "amountCommitment": hex::encode(record.amount_commitment),
                "expiresAt": record.expires_at,
                "status": record.status,
                "settlementDigest": hex::encode(record.settlement_digest),
                "createdSequence": record.created_sequence,
                "updatedSequence": record.updated_sequence,
            }))
        }
        "defmivm.confidentialAssetIdentity" => {
            let (_, key) = snapshot_id(params, "assetCommitment")?;
            let identity = state.confidential.identities.get(&key).ok_or_else(|| {
                RpcFailure::Application("confidential asset identity was not found".into())
            })?;
            Ok(json!({"stateRoot":state_root,"acceptedHeight":accepted_height,"identity":identity}))
        }
        "defmivm.listConfidentialNotes" => {
            confidential_note_page_snapshot(state, params, &state_root)
        }
        "defmivm.confidentialNoteClaim" => {
            let (claim_id, key) = snapshot_id(params, "claimID")?;
            let record = state.note_claims.get(&key).ok_or_else(|| {
                RpcFailure::Application("confidential claim was not found".into())
            })?;
            let identity = state
                .confidential
                .identities
                .get(&id_key(&record.asset_id))
                .ok_or_else(|| RpcFailure::Application("claim is not asset-confidential".into()))?;
            let asset_opening = state.confidential.claim_assets.get(&key).ok_or_else(|| {
                RpcFailure::Application("confidential claim asset opening was not found".into())
            })?;
            Ok(
                json!({"stateRoot":state_root,"acceptedHeight":accepted_height,
                "claim":note_claim_snapshot(&state_root, claim_id, record),
                "identity":identity,"assetOpening":asset_opening}),
            )
        }
        "defmivm.note" => {
            let (note_id, key) = snapshot_id(params, "noteID")?;
            let record = state
                .notes
                .get(&key)
                .ok_or_else(|| RpcFailure::Application("note was not found".into()))?;
            Ok(note_snapshot(&state_root, note_id, record))
        }
        "defmivm.noteSerial" => {
            let (serial_point, key) = snapshot_id(params, "serialPoint")?;
            Ok(json!({
                "stateRoot": state_root,
                "serialPoint": hex::encode(serial_point),
                "spent": state.note_serials.contains_key(&key),
            }))
        }
        "defmivm.listNotes" => note_page_snapshot(state, params, &state_root),
        "defmivm.optimisticExecution" => {
            let (network, _) = snapshot_id(params, "network")?;
            let (application, _) = snapshot_id(params, "application")?;
            let (job, _) = snapshot_id(params, "job")?;
            let execution = state
                .optimistic
                .registered_execution(network, application, job)
                .map_err(RpcFailure::Application)?;
            Ok(
                json!({"stateRoot":state_root, "acceptedHeight":accepted_height, "execution":execution}),
            )
        }
        "defmivm.optimisticClaim" => {
            let (id, _) = snapshot_id(params, "claimID")?;
            let claim = state
                .optimistic
                .claim(&id)
                .ok_or_else(|| RpcFailure::Application("optimistic claim was not found".into()))?;
            Ok(json!({"stateRoot": state_root, "acceptedHeight": accepted_height, "claim": claim}))
        }
        "defmivm.optimisticPolicy" => {
            let (id, _) = snapshot_id(params, "policyID")?;
            let policy = state
                .optimistic
                .policy(&id)
                .ok_or_else(|| RpcFailure::Application("optimistic policy was not found".into()))?;
            Ok(
                json!({"stateRoot": state_root, "acceptedHeight": accepted_height, "policy": policy}),
            )
        }
        "defmivm.optimisticBond" => {
            let (asset, _) = snapshot_id(params, "assetID")?;
            let (owner, _) = snapshot_id(params, "ownerID")?;
            Ok(
                json!({"stateRoot": state_root, "acceptedHeight": accepted_height, "bond": state.optimistic.bond(asset, owner)}),
            )
        }
        "defmivm.applicationReserveScope" => {
            let (_, key) = snapshot_id(params, "scopeID")?;
            let scope = state.application_reserve_scopes.get(&key).ok_or_else(|| {
                RpcFailure::Application("application reserve scope was not found".into())
            })?;
            Ok(json!({"stateRoot": state_root, "acceptedHeight": accepted_height, "scope": scope}))
        }
        "defmivm.applicationNoteReservation" => {
            let (_, key) = snapshot_id(params, "holdID")?;
            let record = state.application_reservations.get(&key).ok_or_else(|| {
                RpcFailure::Application("application note reservation was not found".into())
            })?;
            Ok(json!({
                "stateRoot": state_root, "acceptedHeight": accepted_height,
                "binding": record.binding,
                "sequence": record.sequence,
                "remainingCommitment": hex::encode(record.remaining()),
                "headReceipt": hex::encode(record.head_receipt()),
                "remainingOpening": record.remaining_opening,
                "escrowNoteID": hex::encode(record.escrow_note_id),
                "proofDigest": hex::encode(record.proof_digest),
                "reserveReceiptDigest": hex::encode(record.receipt_digest),
                "status": record.status, "settlementDigest": hex::encode(record.settlement_digest),
            }))
        }
        "defmivm.noteReservation" => {
            let (hold_id, key) = snapshot_id(params, "holdID")?;
            let record = state
                .note_reservations
                .get(&key)
                .ok_or_else(|| RpcFailure::Application("note reservation was not found".into()))?;
            let binding = state.reservation_bindings.get(&key).ok_or_else(|| {
                RpcFailure::Application("note reservation binding was not found".into())
            })?;
            Ok(json!({
                "stateRoot": state_root,
                "acceptedHeight": accepted_height,
                "holdID": hex::encode(hold_id),
                "escrowNoteID": hex::encode(record.escrow_note_id),
                "assetID": hex::encode(record.asset_id),
                "amountCommitment": hex::encode(record.amount_commitment),
                "proofDigest": hex::encode(record.proof_digest),
                "delegationDigest": hex::encode(record.delegation_digest),
                "reserveReceiptDigest": hex::encode(binding.receipt_digest),
                "status": record.status,
                "settlementDigest": hex::encode(record.settlement_digest),
            }))
        }
        "defmivm.standingNotePool" => {
            let (pool_id, key) = snapshot_id(params, "poolID")?;
            let record = state.standing_note_pools.get(&key).ok_or_else(|| {
                RpcFailure::Application("standing note pool was not found".into())
            })?;
            Ok(json!({
                "stateRoot": state_root,
                "poolID": hex::encode(pool_id),
                "venueID": hex::encode(record.venue_id),
                "defmiID": hex::encode(record.defmi_id),
                "entityCommitment": hex::encode(record.entity_commitment),
                "policyDigest": hex::encode(record.policy_digest),
                "mandateDigest": hex::encode(record.mandate_digest),
                "assetID": hex::encode(record.asset_id),
                "direction": record.direction,
                "maximumAmountCommitment": hex::encode(record.maximum_amount_commitment),
                "currentPoolNoteID": hex::encode(record.current_pool_note_id),
                "delegationDigest": hex::encode(record.delegation_digest),
                "committeeEpoch": record.committee_epoch,
                "validUntil": record.valid_until,
                "sequence": record.sequence,
                "status": record.status,
                "statement": hex::encode(record.statement),
            }))
        }
        "defmivm.noteClaim" => {
            let (claim_id, key) = snapshot_id(params, "claimID")?;
            let record = state
                .note_claims
                .get(&key)
                .ok_or_else(|| RpcFailure::Application("note claim was not found".into()))?;
            Ok(note_claim_snapshot(&state_root, claim_id, record))
        }
        "defmivm.listNoteClaims" => note_claim_page_snapshot(state, params, &state_root),
        _ => super::snapshot_domains::canonical_domain_snapshot(
            method,
            params,
            state,
            &state_root,
            accepted_height,
            accepted_at,
            accepted_block_id,
        ),
    }
}

pub(super) fn snapshot_id(params: &Value, name: &str) -> Result<([u8; 32], String), RpcFailure> {
    let raw = params
        .as_object()
        .and_then(|object| object.get(name))
        .and_then(Value::as_str)
        .ok_or_else(|| RpcFailure::InvalidParams(format!("{name} must be a hexadecimal string")))?;
    let value: [u8; 32] = hex::decode(raw)
        .map_err(|_| RpcFailure::InvalidParams(format!("{name} is not hexadecimal")))?
        .try_into()
        .map_err(|_| RpcFailure::InvalidParams(format!("{name} must contain 32 bytes")))?;
    Ok((value, hex::encode(value)))
}

pub(super) fn snapshot_hex32(params: &Value, name: &str) -> Result<[u8; 32], RpcFailure> {
    snapshot_id(params, name).map(|(value, _)| value)
}

pub(super) fn snapshot_u64(params: &Value, name: &str) -> Result<u64, RpcFailure> {
    params
        .as_object()
        .and_then(|object| object.get(name))
        .and_then(Value::as_u64)
        .ok_or_else(|| RpcFailure::InvalidParams(format!("{name} must be an unsigned integer")))
}

pub(super) fn note_snapshot(
    state_root: &str,
    note_id: [u8; 32],
    record: &crate::state::NoteRecord,
) -> Value {
    json!({
        "stateRoot": state_root,
        "noteID": hex::encode(note_id),
        "assetID": hex::encode(record.asset_id),
        "oneTime": hex::encode(record.one_time),
        "valueCommitment": hex::encode(record.value_commitment),
        "ephemeral": hex::encode(record.ephemeral),
        "encryptedOpening": record.encrypted_opening,
        "lockID": hex::encode(record.lock_id),
    })
}

/// A wallet must not reveal its selected asset merely to obtain ring members.
/// Return all confidential notes in canonical order, without an asset filter.
pub(super) fn confidential_note_page_snapshot(
    state: &State,
    params: &Value,
    state_root: &str,
) -> Result<Value, RpcFailure> {
    let object = params
        .as_object()
        .ok_or_else(|| RpcFailure::InvalidParams("params must be an object".into()))?;
    if object.keys().any(|key| key != "after" && key != "limit") {
        return Err(RpcFailure::InvalidParams(
            "confidential note queries accept only after and limit".into(),
        ));
    }
    let after = match object.get("after") {
        None => None,
        Some(Value::String(value)) if value.is_empty() => None,
        Some(_) => Some(snapshot_id(params, "after")?.1),
    };
    let limit = match object.get("limit") {
        None => 64,
        Some(value) => value
            .as_u64()
            .filter(|value| (1..=256).contains(value))
            .ok_or_else(|| {
                RpcFailure::InvalidParams("limit must be an integer between 1 and 256".into())
            })? as usize,
    };
    let mut page = Vec::with_capacity(limit);
    let mut last = None;
    for name in &state.confidential.notes {
        if after.as_ref().is_some_and(|cursor| name <= cursor) {
            continue;
        }
        let record = state.notes.get(name).ok_or_else(|| {
            RpcFailure::Application("confidential note index references missing note".into())
        })?;
        let note_id: [u8; 32] = hex::decode(name)
            .map_err(|_| RpcFailure::Application("stored note ID is not hexadecimal".into()))?
            .try_into()
            .map_err(|_| RpcFailure::Application("stored note ID is not 32 bytes".into()))?;
        let identity = state
            .confidential
            .identities
            .get(&id_key(&record.asset_id))
            .ok_or_else(|| {
                RpcFailure::Application(
                    "confidential note references missing asset identity".into(),
                )
            })?;
        page.push(json!({"note":note_snapshot(state_root, note_id, record),"identity":identity}));
        last = Some(name.clone());
        if page.len() == limit {
            break;
        }
    }
    Ok(json!({"stateRoot":state_root,"notes":page,
        "next":last.filter(|_| page.len()==limit).unwrap_or_default()}))
}

pub(super) fn note_page_snapshot(
    state: &State,
    params: &Value,
    state_root: &str,
) -> Result<Value, RpcFailure> {
    let (asset_id, _) = snapshot_id(params, "assetID")?;
    let object = params
        .as_object()
        .ok_or_else(|| RpcFailure::InvalidParams("params must be an object".into()))?;
    let after = match object.get("after").and_then(Value::as_str) {
        None | Some("") => None,
        Some(_) => Some(snapshot_id(params, "after")?.0),
    };
    let limit = match object.get("limit") {
        None => 64_usize,
        Some(value) => value
            .as_u64()
            .and_then(|value| usize::try_from(value).ok())
            .filter(|value| (1..=256).contains(value))
            .ok_or_else(|| {
                RpcFailure::InvalidParams("limit must be an integer between 1 and 256".into())
            })?,
    };
    let mut page = Vec::with_capacity(limit);
    let mut last = None;
    for (key, record) in &state.notes {
        if record.asset_id != asset_id {
            continue;
        }
        let note_id: [u8; 32] = hex::decode(key)
            .expect("validated canonical note key")
            .try_into()
            .expect("validated 32-byte note key");
        if after.is_some_and(|cursor| note_id <= cursor) {
            continue;
        }
        page.push(note_snapshot(state_root, note_id, record));
        last = Some(note_id);
        if page.len() == limit {
            break;
        }
    }
    Ok(json!({
        "stateRoot": state_root,
        "notes": page,
        "next": last.filter(|_| page.len() == limit).map(hex::encode).unwrap_or_default(),
    }))
}

pub(super) fn note_claim_snapshot(
    state_root: &str,
    claim_id: [u8; 32],
    record: &crate::state::NoteClaimRecord,
) -> Value {
    json!({
        "stateRoot": state_root,
        "claimID": hex::encode(claim_id),
        "assetID": hex::encode(record.asset_id),
        "valueCommitment": hex::encode(record.value_commitment),
        "recipientCommitment": hex::encode(record.recipient_commitment),
        "authorization": record.authorization,
        "sourceHoldID": hex::encode(record.source_hold_id),
        "kind": record.kind,
        "status": record.status,
        "settlementDigest": hex::encode(record.settlement_digest),
        "materialization": hex::encode(record.materialization),
        "openingEnvelope": {
            "context": hex::encode(record.opening_envelope.context),
            "threshold": record.opening_envelope.threshold,
            "recipientView": hex::encode(record.opening_envelope.recipient_view),
            "shares": record.opening_envelope.shares.iter().map(|share| json!({
                "party": share.party,
                "recipientPublic": share.recipient_public,
                    "sealed": share.sealed,
                    "blindingAdjustment": hex::encode(share.blinding_adjustment),
            })).collect::<Vec<_>>(),
        },
    })
}

pub(super) fn note_claim_page_snapshot(
    state: &State,
    params: &Value,
    state_root: &str,
) -> Result<Value, RpcFailure> {
    let object = params
        .as_object()
        .ok_or_else(|| RpcFailure::InvalidParams("params must be an object".into()))?;
    let source_hold_id = object
        .get("sourceHoldID")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(|_| snapshot_id(params, "sourceHoldID").map(|value| value.0))
        .transpose()?;
    let recipient_view = object
        .get("recipientView")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(|_| snapshot_id(params, "recipientView").map(|value| value.0))
        .transpose()?;
    if source_hold_id.is_some() == recipient_view.is_some() {
        return Err(RpcFailure::InvalidParams(
            "exactly one of sourceHoldID or recipientView is required".into(),
        ));
    }
    let after = match object.get("after").and_then(Value::as_str) {
        None | Some("") => None,
        Some(_) => Some(snapshot_id(params, "after")?.0),
    };
    let limit = match object.get("limit") {
        None => 64_usize,
        Some(value) => value
            .as_u64()
            .and_then(|value| usize::try_from(value).ok())
            .filter(|value| (1..=256).contains(value))
            .ok_or_else(|| {
                RpcFailure::InvalidParams("limit must be an integer between 1 and 256".into())
            })?,
    };
    let mut page = Vec::with_capacity(limit);
    let mut last = None;
    for (key, record) in &state.note_claims {
        if source_hold_id.is_some_and(|source| record.source_hold_id != source)
            || recipient_view
                .is_some_and(|recipient| record.opening_envelope.recipient_view != recipient)
        {
            continue;
        }
        let claim_id: [u8; 32] = hex::decode(key)
            .expect("validated canonical note-claim key")
            .try_into()
            .expect("validated 32-byte note-claim key");
        if after.is_some_and(|cursor| claim_id <= cursor) {
            continue;
        }
        page.push(note_claim_snapshot(state_root, claim_id, record));
        last = Some(claim_id);
        if page.len() == limit {
            break;
        }
    }
    Ok(json!({
        "stateRoot": state_root,
        "claims": page,
        "next": last.filter(|_| page.len() == limit).map(hex::encode).unwrap_or_default(),
    }))
}
