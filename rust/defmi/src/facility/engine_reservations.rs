use super::*;

impl DefmiFacility {
    /// Create the reserve that makes a signed Maker policy or Taker RFQ
    /// executable without asking that party again after seeing the quote.
    pub(crate) fn reserve_for_authorization(
        &self,
        request: ReservationExecution<'_>,
    ) -> Result<CreditFacilitySnapshot, String> {
        let ReservationExecution {
            transition,
            relation_proof,
            authorization,
            escrow,
            typed_instruction,
            typed_venue,
            asset_link,
            ordered_admission,
            approval,
            now,
        } = request;
        transition.body()?;
        relation_proof.verify(transition)?;
        if escrow.asset_id != authorization.asset_id
            || escrow.amount_commitment != transition.amount_commitment
            || escrow.statement()? != authorization.escrow_digest
            || escrow.source_handle == escrow.escrow_handle
        {
            return Err("reservation escrow differs from its signed authorization".into());
        }
        typed_venue
            .verify_typed(typed_instruction, now)
            .map_err(|error| format!("reserve zkPI failed: {error}"))?;
        let context = &typed_instruction.context;
        let expected_scope = match authorization.role {
            ReservationRole::Maker => zkpi::typed::AuthorizationScope::Maker,
            ReservationRole::Taker => zkpi::typed::AuthorizationScope::Taker,
        };
        match (authorization.role, ordered_admission) {
            (ReservationRole::Maker, None) => {}
            (ReservationRole::Taker, Some(admission))
                if admission.certified_digest()? == authorization.admission_receipt_digest
                    && admission.venue_id == context.venue_id
                    && admission.ticket_id == authorization.admission_ticket_id
                    && admission.slot == authorization.admission_slot
                    && admission.epoch == authorization.admission_epoch
                    && admission.sequence == authorization.admission_sequence
                    && admission.rfq_nullifier == authorization.rfq_nullifier
                    && admission.taker_entity_commitment == authorization.entity_commitment
                    && admission.taker_mandate_digest == authorization.mandate_digest
                    && admission.expires_at == transition.expires_at => {}
            (ReservationRole::Maker, Some(_)) => {
                return Err("Maker policy reserve must not carry an RFQ admission receipt".into())
            }
            (ReservationRole::Taker, _) => {
                return Err("Taker reserve lacks its exact ordered admission receipt".into())
            }
        }
        let (reservation_id, reservation_sequence) = match authorization.role {
            ReservationRole::Maker => (
                context.maker_reservation_id,
                context.maker_reservation_sequence,
            ),
            ReservationRole::Taker => (
                context.taker_reservation_id,
                context.taker_reservation_sequence,
            ),
        };
        if context.operation != zkpi::typed::OperationKind::Reserve
            || context.scope != expected_scope
            || context.direction as u8 != authorization.direction
            || context.reserve_handle != reserve_handle_for(&transition.facility_id)
            || reservation_id != transition.hold_id
            || reservation_sequence != transition.before_sequence
            || typed_instruction
                .payment
                .amount_commitment
                .compress()
                .to_bytes()
                != transition.amount_commitment
            || typed_instruction.payment.deadline != transition.expires_at
        {
            return Err("reserve zkPI does not describe this facility hold".into());
        }
        match authorization.role {
            ReservationRole::Maker
                if context.maker_policy_digest != authorization.authorization_digest
                    || context.maker_mandate_digest != authorization.mandate_digest =>
            {
                return Err("Maker reserve zkPI is bound to another policy mandate".into());
            }
            ReservationRole::Taker
                if authorization.authorization_digest != authorization.mandate_digest
                    || context.taker_mandate_digest != authorization.mandate_digest =>
            {
                return Err("Taker reserve zkPI is bound to another execution mandate".into());
            }
            _ => {}
        }
        let typed_bytes = zkpi::typed_wire::encode(typed_instruction);
        let typed_digest: [u8; 32] = Sha256::digest(&typed_bytes).into();
        if typed_digest != authorization.typed_reserve_digest
            || typed_instruction.payment.nullifier() != authorization.reserve_nullifier
            || !crate::asset_link::verify(
                &typed_venue.key,
                &authorization.asset_id,
                &typed_instruction.payment.asset_commitment,
                asset_link,
            )
            || asset_link.digest(
                &authorization.asset_id,
                &typed_instruction.payment.asset_commitment,
            ) != authorization.asset_link_proof_digest
        {
            return Err("reserve zkPI digest, nullifier, or hidden asset link is invalid".into());
        }
        let statement = authorization.statement(transition)?;
        let database = self.database.lock().expect("DeFMI database lock");
        database.execute("BEGIN IMMEDIATE")?;
        let result = (|| {
            if Self::credit_operation(&database, &transition.operation_id, &statement)? {
                let binding = database.query(&format!(
                    "SELECT hex(receipt_digest) FROM reservation_bindings WHERE hold_id={}",
                    blob(&transition.hold_id)
                ))?;
                if binding
                    .first()
                    .and_then(|row| row.first())
                    .and_then(Option::as_deref)
                    .is_none_or(|stored| {
                        parse_hex32(stored, "reserve receipt").ok() != Some(statement)
                    })
                {
                    return Err("idempotent bound reserve has another receipt".into());
                }
                if database
                    .query(&format!(
                        "SELECT 1 FROM reservation_escrows WHERE hold_id={} AND status='active'",
                        blob(&transition.hold_id)
                    ))?
                    .is_empty()
                {
                    return Err("idempotent bound reserve has no active asset escrow".into());
                }
                return Self::load_credit_facility(&database, &transition.facility_id)?
                    .ok_or_else(|| "idempotent bound reserve has no facility state".to_string());
            }
            let before_root = Self::calculate_root(&database)?;
            if context.before_state_root != before_root {
                return Err("reserve zkPI was authorized against a stale DeFMI state root".into());
            }
            self.require_quorum(&statement, &before_root, approval)?;
            let facility = Self::load_credit_facility(&database, &transition.facility_id)?
                .ok_or_else(|| "bound reserve names an unknown facility".to_string())?;
            if facility.beneficiary_commitment != authorization.entity_commitment
                || facility.rail_asset_id != authorization.asset_id
            {
                return Err("reserve entity or asset does not match its facility".into());
            }
            if authorization.role == ReservationRole::Taker
                && !database
                    .query(&format!(
                        "SELECT 1 FROM reservation_bindings WHERE role='taker' AND rfq_nullifier={}",
                        blob(&authorization.rfq_nullifier)
                    ))?
                    .is_empty()
            {
                return Err("one-use RFQ already has a Taker reservation".into());
            }
            if authorization.role == ReservationRole::Taker {
                for (column, value, message) in [
                    (
                        "admission_ticket_id",
                        blob(&authorization.admission_ticket_id),
                        "admission ticket was already used by another RFQ",
                    ),
                    (
                        "admission_receipt_digest",
                        blob(&authorization.admission_receipt_digest),
                        "admission receipt was already used by another RFQ",
                    ),
                ] {
                    if !database
                        .query(&format!(
                            "SELECT 1 FROM reservation_bindings WHERE role='taker' AND {column}={value}"
                        ))?
                        .is_empty()
                    {
                        return Err(message.into());
                    }
                }
            }
            let source = database.query(&format!(
                "SELECT hex(asset_id),hex(commitment),sequence FROM accounts WHERE handle={}",
                blob(&escrow.source_handle)
            ))?;
            let source = source
                .first()
                .ok_or_else(|| "reservation escrow names an unknown source account".to_string())?;
            if parse_hex32(
                source[0].as_deref().unwrap_or_default(),
                "escrow source asset",
            )? != escrow.asset_id
                || parse_hex32(
                    source[1].as_deref().unwrap_or_default(),
                    "escrow source commitment",
                )? != escrow.source_before_commitment
                || source[2]
                    .as_deref()
                    .unwrap_or("0")
                    .parse::<u64>()
                    .map_err(|error| error.to_string())?
                    != escrow.source_before_sequence
            {
                return Err(
                    "reservation escrow was proved against stale source-account state".into(),
                );
            }
            let admission_batch_id = match ordered_admission {
                Some(admission) => Self::consume_ordered_admission(
                    &database,
                    admission,
                    &transition.operation_id,
                    now,
                )?,
                None => ZERO,
            };
            if admission_batch_id != authorization.admission_batch_id {
                return Err("Taker reservation names another admission batch".into());
            }
            let snapshot = Self::apply_credit_transition(
                &database,
                transition,
                &statement,
                "bound_hold",
                now,
            )?;
            database.execute(&format!(
                "INSERT INTO reservation_bindings(\
                    hold_id,role,entity_commitment,asset_id,direction,authorization_digest,\
                    mandate_digest,typed_reserve_digest,reserve_nullifier,asset_link_proof_digest,\
                    limit_price_commitment,rfq_nullifier,policy_version,admission_ticket_id,admission_slot,\
                    admission_receipt_digest,admission_epoch,admission_sequence,\
                    admission_batch_id,receipt_digest) \
                 VALUES({},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{})",
                blob(&transition.hold_id),
                quoted(authorization.role.as_str()),
                blob(&authorization.entity_commitment),
                blob(&authorization.asset_id),
                authorization.direction,
                blob(&authorization.authorization_digest),
                blob(&authorization.mandate_digest),
                blob(&authorization.typed_reserve_digest),
                blob(&authorization.reserve_nullifier),
                blob(&authorization.asset_link_proof_digest),
                blob(&authorization.limit_price_commitment),
                blob(&authorization.rfq_nullifier),
                authorization.policy_version,
                blob(&authorization.admission_ticket_id),
                authorization.admission_slot,
                blob(&authorization.admission_receipt_digest),
                authorization.admission_epoch,
                authorization.admission_sequence,
                blob(&admission_batch_id),
                blob(&statement),
            ))?;
            database.execute(&format!(
                "UPDATE accounts SET commitment={},sequence=sequence+1 WHERE handle={};\
                 INSERT INTO reservation_escrows(\
                    hold_id,source_handle,escrow_handle,asset_id,amount_commitment,\
                    source_before_commitment,source_after_commitment,source_before_sequence,\
                    proof_digest,status,settlement_digest) \
                 VALUES({},{},{},{},{},{},{},{},{},'active',{})",
                blob(&escrow.source_after_commitment),
                blob(&escrow.source_handle),
                blob(&transition.hold_id),
                blob(&escrow.source_handle),
                blob(&escrow.escrow_handle),
                blob(&escrow.asset_id),
                blob(&escrow.amount_commitment),
                blob(&escrow.source_before_commitment),
                blob(&escrow.source_after_commitment),
                escrow.source_before_sequence,
                blob(&escrow.proof_digest),
                blob(&ZERO),
            ))?;
            Ok(snapshot)
        })();
        match result {
            Ok(snapshot) => {
                database.execute("COMMIT")?;
                Ok(snapshot)
            }
            Err(error) => {
                let _ = database.execute("ROLLBACK");
                Err(error)
            }
        }
    }

    /// Release an expired product reservation and restore the exact committed
    /// maximum to its original source account.  A plain credit `Release`
    /// transition is insufficient because the asset was removed from the
    /// account when the product hold was admitted.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn release_product_reservation(
        &self,
        order: &ProductReleaseOrder,
        relation_proof: &CreditFacilityRelationProof,
        typed_instruction: &zkpi::typed::TypedInstruction,
        typed_venue: &zkpi::Venue,
        asset_link: &crate::asset_link::AssetLinkProof,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<SettlementReceipt, String> {
        self.release_product_reservation_inner(
            order,
            relation_proof,
            typed_instruction,
            typed_venue,
            asset_link,
            approval,
            now,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn preflight_product_release(
        &self,
        order: &ProductReleaseOrder,
        relation_proof: &CreditFacilityRelationProof,
        typed_instruction: &zkpi::typed::TypedInstruction,
        typed_venue: &zkpi::Venue,
        asset_link: &crate::asset_link::AssetLinkProof,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(), String> {
        self.release_product_reservation_inner(
            order,
            relation_proof,
            typed_instruction,
            typed_venue,
            asset_link,
            approval,
            now,
            false,
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn release_product_reservation_inner(
        &self,
        order: &ProductReleaseOrder,
        relation_proof: &CreditFacilityRelationProof,
        typed_instruction: &zkpi::typed::TypedInstruction,
        typed_venue: &zkpi::Venue,
        asset_link: &crate::asset_link::AssetLinkProof,
        approval: &QuorumApproval,
        now: u64,
        commit: bool,
    ) -> Result<SettlementReceipt, String> {
        let request = order.body()?;
        relation_proof.verify(&order.transition)?;
        typed_venue
            .verify_typed(typed_instruction, now)
            .map_err(|error| format!("release zkPI failed: {error}"))?;
        let context = &typed_instruction.context;
        let expected_scope = match order.role {
            ReservationRole::Maker => zkpi::typed::AuthorizationScope::Maker,
            ReservationRole::Taker => zkpi::typed::AuthorizationScope::Taker,
        };
        let (reservation_id, reservation_sequence, reserve_receipt) = match order.role {
            ReservationRole::Maker => (
                context.maker_reservation_id,
                context.maker_reservation_sequence,
                context.maker_reserve_receipt_digest,
            ),
            ReservationRole::Taker => (
                context.taker_reservation_id,
                context.taker_reservation_sequence,
                context.taker_reserve_receipt_digest,
            ),
        };
        if context.operation != zkpi::typed::OperationKind::Release
            || context.scope != expected_scope
            || context.reserve_handle != reserve_handle_for(&order.transition.facility_id)
            || reservation_id != order.transition.hold_id
            || reservation_sequence != order.transition.before_sequence
            || reserve_receipt != order.reserve_receipt_digest
            || typed_instruction
                .payment
                .amount_commitment
                .compress()
                .to_bytes()
                != order.transition.amount_commitment
            || typed_instruction.payment.nullifier() != order.release_nullifier
            || typed_instruction.payment.deadline != order.release_deadline
        {
            return Err("release zkPI does not describe this reservation state".into());
        }
        let typed_digest: [u8; 32] =
            Sha256::digest(zkpi::typed_wire::encode(typed_instruction)).into();
        if typed_digest != order.typed_instruction_digest
            || !crate::asset_link::verify(
                &typed_venue.key,
                &order.asset_id,
                &typed_instruction.payment.asset_commitment,
                asset_link,
            )
            || asset_link.digest(&order.asset_id, &typed_instruction.payment.asset_commitment)
                != order.asset_link_proof_digest
        {
            return Err("release zkPI digest or hidden asset link is invalid".into());
        }
        let rail = match self.asset_kind(&order.asset_id)? {
            AssetKind::Cash => crate::settlement::CASH_RAIL,
            AssetKind::Security
            | AssetKind::Fund
            | AssetKind::Commodity
            | AssetKind::Carbon
            | AssetKind::Other => crate::settlement::SECURITIES_RAIL,
        };
        let expected_refund: [u8; 32] =
            crate::settlement::account_of(&typed_instruction.payment.payee_handle, rail)
                .try_into()
                .map_err(|_| "derived release account handle is not 32 bytes".to_string())?;
        if order.refund_leg.handle != expected_refund {
            return Err("release refunds an account other than the reservation owner".into());
        }
        let before_point = CompressedRistretto(order.refund_leg.before_commitment)
            .decompress()
            .ok_or_else(|| "release before commitment is not canonical".to_string())?;
        let amount_point = CompressedRistretto(order.transition.amount_commitment)
            .decompress()
            .ok_or_else(|| "release amount commitment is not canonical".to_string())?;
        if (before_point + amount_point).compress().to_bytes() != order.refund_leg.after_commitment
        {
            return Err("release account does not receive the complete asset escrow".into());
        }

        let request_bytes = canonical(&request)?.len() as u64;
        let statement = order.statement()?;
        let started = Instant::now();
        let database = self.database.lock().expect("DeFMI database lock");
        database.execute("BEGIN IMMEDIATE")?;
        let result = (|| {
            let existing = database.query(&format!(
                "SELECT hex(statement),hex(receipt_json) FROM receipts WHERE operation_id={}",
                blob(&order.transition.operation_id)
            ))?;
            if let Some(row) = existing.first() {
                let stored = parse_hex32(row[0].as_deref().unwrap_or_default(), "statement")?;
                if stored != statement {
                    return Err("operation identifier was reused for another release".into());
                }
                let raw = hex::decode(row[1].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?;
                return Ok((Self::receipt_from_json(&raw)?, true));
            }
            let before_root = Self::calculate_root(&database)?;
            if context.before_state_root != before_root {
                return Err("release zkPI was authorized against a stale DeFMI state root".into());
            }
            self.require_quorum(&statement, &before_root, approval)?;
            if now <= order.transition.expires_at || now > order.release_deadline {
                return Err(
                    "reservation is not expired or its release authorization expired".into(),
                );
            }
            if !database
                .query(&format!(
                    "SELECT 1 FROM nullifiers WHERE nullifier={}",
                    blob(&order.release_nullifier)
                ))?
                .is_empty()
            {
                return Err("release nullifier was already used".into());
            }
            let binding_rows = database.query(&format!(
                "SELECT role,hex(asset_id),hex(authorization_digest),hex(mandate_digest),\
                        hex(rfq_nullifier),hex(receipt_digest) \
                 FROM reservation_bindings WHERE hold_id={}",
                blob(&order.transition.hold_id)
            ))?;
            let binding = binding_rows
                .first()
                .ok_or_else(|| "release reservation was not product-bound".to_string())?;
            let authorization_digest = parse_hex32(
                binding[2].as_deref().unwrap_or_default(),
                "reservation authorization",
            )?;
            let mandate_digest = parse_hex32(
                binding[3].as_deref().unwrap_or_default(),
                "reservation mandate",
            )?;
            let rfq_nullifier = parse_hex32(
                binding[4].as_deref().unwrap_or_default(),
                "reservation RFQ nullifier",
            )?;
            if binding[0].as_deref() != Some(order.role.as_str())
                || parse_hex32(
                    binding[1].as_deref().unwrap_or_default(),
                    "reservation asset",
                )? != order.asset_id
                || parse_hex32(
                    binding[5].as_deref().unwrap_or_default(),
                    "reservation receipt",
                )? != order.reserve_receipt_digest
            {
                return Err("release differs from the stored reservation binding".into());
            }
            match order.role {
                ReservationRole::Maker
                    if context.maker_policy_digest != authorization_digest
                        || context.maker_mandate_digest != mandate_digest
                        || context.taker_mandate_digest != ZERO
                        || context.rfq_nullifier != ZERO =>
                {
                    return Err("Maker release names another policy or RFQ".into());
                }
                ReservationRole::Taker
                    if context.taker_mandate_digest != mandate_digest
                        || context.maker_policy_digest != ZERO
                        || context.maker_mandate_digest != ZERO
                        || context.rfq_nullifier != rfq_nullifier =>
                {
                    return Err("Taker release names another RFQ mandate".into());
                }
                _ => {}
            }
            let escrow_rows = database.query(&format!(
                "SELECT hex(source_handle),hex(asset_id),hex(amount_commitment),status \
                 FROM reservation_escrows WHERE hold_id={}",
                blob(&order.transition.hold_id)
            ))?;
            let escrow = escrow_rows
                .first()
                .ok_or_else(|| "release reservation has no asset escrow".to_string())?;
            if escrow[3].as_deref() != Some("active")
                || parse_hex32(escrow[0].as_deref().unwrap_or_default(), "escrow source")?
                    != order.refund_leg.handle
                || parse_hex32(escrow[1].as_deref().unwrap_or_default(), "escrow asset")?
                    != order.asset_id
                || parse_hex32(escrow[2].as_deref().unwrap_or_default(), "escrow amount")?
                    != order.transition.amount_commitment
            {
                return Err("release has no matching active asset escrow".into());
            }
            let account_rows = database.query(&format!(
                "SELECT hex(asset_id),hex(commitment),sequence FROM accounts WHERE handle={}",
                blob(&order.refund_leg.handle)
            ))?;
            let account = account_rows
                .first()
                .ok_or_else(|| "release refund account is unknown".to_string())?;
            if parse_hex32(account[0].as_deref().unwrap_or_default(), "refund asset")?
                != order.asset_id
                || parse_hex32(account[1].as_deref().unwrap_or_default(), "refund before")?
                    != order.refund_leg.before_commitment
                || account[2]
                    .as_deref()
                    .unwrap_or("0")
                    .parse::<u64>()
                    .map_err(|error| error.to_string())?
                    != order.refund_leg.before_sequence
            {
                return Err("release was built against a stale refund account".into());
            }
            let database_before = Self::database_size(&database)?;
            Self::apply_credit_transition(
                &database,
                &order.transition,
                &statement,
                "product_release",
                now,
            )?;
            database.execute(&format!(
                "UPDATE reservation_escrows SET status='released',settlement_digest={} \
                     WHERE hold_id={} AND status='active';\
                 INSERT INTO nullifiers(nullifier,deadline,statement) VALUES({},{},{});\
                 UPDATE accounts SET commitment={},sequence=sequence+1 WHERE handle={} AND sequence={}",
                blob(&statement),
                blob(&order.transition.hold_id),
                blob(&order.release_nullifier),
                order.release_deadline,
                blob(&statement),
                blob(&order.refund_leg.after_commitment),
                blob(&order.refund_leg.handle),
                order.refund_leg.before_sequence,
            ))?;
            let changed = database
                .query("SELECT changes()")?
                .first()
                .and_then(|row| row.first())
                .and_then(Option::as_deref)
                .unwrap_or("0")
                .parse::<u64>()
                .map_err(|error| error.to_string())?;
            if changed != 1 {
                return Err("release account compare-and-swap lost a concurrent update".into());
            }
            let after_root = Self::calculate_root(&database)?;
            let database_after = Self::database_size(&database)?;
            let previous = database
                .query("SELECT hex(value) FROM metadata WHERE key='last_receipt'")?
                .first()
                .and_then(|row| row.first())
                .and_then(Option::as_deref)
                .ok_or_else(|| "last receipt metadata is missing".to_string())?
                .to_string();
            let previous_receipt = parse_hex32(&previous, "previous_receipt")?;
            let mut receipt = SettlementReceipt {
                operation_id: order.transition.operation_id,
                nullifier: order.release_nullifier,
                statement,
                before_root,
                after_root,
                previous_receipt,
                committed_at_ns: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
                    .min(u128::from(u64::MAX)) as u64,
                elapsed_ns: started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64,
                request_bytes,
                response_bytes: 0,
                database_bytes_before: database_before,
                database_bytes_after: database_after,
                signature: vec![0; 3373],
            };
            receipt.response_bytes = Self::receipt_json(&receipt)?.len() as u64;
            receipt.signature = self
                .receipt_key
                .sign(KeyPurpose::AuditCheckpoint, &receipt.unsigned()?)
                .map_err(|error| error.to_string())?;
            let raw = Self::receipt_json(&receipt)?;
            let receipt_digest = receipt.digest()?;
            database.execute(&format!(
                "INSERT INTO receipts(operation_id,nullifier,statement,receipt_json,receipt_digest) \
                     VALUES({},{},{},{},{});\
                 UPDATE metadata SET value={} WHERE key='state_root';\
                 UPDATE metadata SET value={} WHERE key='last_receipt'",
                blob(&order.transition.operation_id),
                blob(&order.release_nullifier),
                blob(&statement),
                blob(&raw),
                blob(&receipt_digest),
                blob(&after_root),
                blob(&receipt_digest),
            ))?;
            Ok((receipt, false))
        })();
        match result {
            Ok((receipt, replay)) => {
                database.execute(if replay || !commit {
                    "ROLLBACK"
                } else {
                    "COMMIT"
                })?;
                Ok(receipt)
            }
            Err(error) => {
                let _ = database.execute("ROLLBACK");
                Err(error)
            }
        }
    }
}
