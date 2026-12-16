use super::*;

impl DefmiFacility {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn settle_product_inner<R: RngCore + CryptoRng>(
        &self,
        order: &ProductSettlementOrder,
        relation_proofs: &[CreditFacilityRelationProof],
        typed_instruction: &zkpi::typed::TypedInstruction,
        _typed_venue: &zkpi::Venue,
        asset_link: &crate::asset_link::AssetLinkProof,
        dvp_package: ProductDvpEvidence<'_>,
        approval: Option<&QuorumApproval>,
        batch_preflight_root: Option<[u8; 32]>,
        now: u64,
        rng: &mut R,
        commit: bool,
    ) -> Result<SettlementReceipt, String> {
        let request = order.body()?;
        let enrolled = self
            .settlement_verifier(&order.venue_id, order.admission_epoch)?
            .ok_or("product settlement lacks its registered verifier")?;
        if enrolled.defmi_id != order.defmi_id {
            return Err("registered verifier belongs to another DeFMI".into());
        }
        let typed_venue = enrolled.venue(now)?;
        let typed_venue = if matches!(&dvp_package, ProductDvpEvidence::Threshold(_)) {
            typed_venue.require_threshold_ranges()
        } else {
            typed_venue
        };
        if relation_proofs.is_empty() && matches!(&dvp_package, ProductDvpEvidence::Threshold(_)) {
            for reservation in &order.reservations {
                verify_threshold_dvp_relation(
                    &reservation.transition,
                    reservation.role,
                    order.dvp_proof_digest,
                )?;
            }
        } else {
            if relation_proofs.len() != order.reservations.len() {
                return Err("each reservation consumption needs one relation proof".into());
            }
            for (reservation, proof) in order.reservations.iter().zip(relation_proofs) {
                proof.verify(&reservation.transition)?;
            }
        }
        typed_venue
            .verify_typed(typed_instruction, now)
            .map_err(|error| format!("typed zkPI failed: {error}"))?;
        if !crate::asset_link::verify(
            &typed_venue.key,
            &order.traded_asset_id,
            &typed_instruction.payment.asset_commitment,
            asset_link,
        ) || asset_link.digest(
            &order.traded_asset_id,
            &typed_instruction.payment.asset_commitment,
        ) != order.asset_link_proof_digest
        {
            return Err("zkPI asset is not the traded DeFMI asset".into());
        }
        let typed_bytes = zkpi::typed_wire::encode(typed_instruction);
        let typed_digest: [u8; 32] = Sha256::digest(&typed_bytes).into();
        if typed_digest != order.typed_instruction_digest
            || typed_instruction.payment.nullifier() != order.settlement.nullifier
            || typed_instruction.payment.deadline != order.settlement.deadline
        {
            return Err("typed zkPI bytes, nullifier, or deadline do not match settlement".into());
        }
        if zkpi::wire::encode(dvp_package.instruction())
            != zkpi::wire::encode(&typed_instruction.payment)
        {
            return Err("DvP package is not for the typed zkPI instruction".into());
        }
        if dvp_package.digest() != order.dvp_proof_digest {
            return Err("DvP proof bytes differ from the committee-approved digest".into());
        }
        if order.quantity_commitment != dvp_package.securities_amount().compress().to_bytes()
            || order.cash_commitment != dvp_package.cash_amount().compress().to_bytes()
        {
            return Err("product amount commitments differ from the proved DvP package".into());
        }
        // The durable facility exposes the asset identifier on each rail.  A
        // separately blinded asset tag would need another tag-to-registry
        // proof; accepting one without that proof would detach the DvP from
        // the asset IDs in the canonical ledger.
        if dvp_package.has_hidden_asset_tag() {
            return Err(
                "durable DeFMI requires untagged DvP legs for its explicit asset rails".into(),
            );
        }
        let context = &typed_instruction.context;
        if !matches!(
            context.operation,
            zkpi::typed::OperationKind::Consume | zkpi::typed::OperationKind::Settle
        ) || context.scope != zkpi::typed::AuthorizationScope::Joint
            || context.venue_id != order.venue_id
            || context.defmi_id != order.defmi_id
            || context.rfq_nullifier != order.rfq_nullifier
            || context.maker_policy_digest != order.maker_policy_digest
            || context.maker_mandate_digest != order.maker_mandate_digest
            || context.taker_mandate_digest != order.taker_mandate_digest
            || context.quote_proof_digest != order.quote_proof_digest
            || context.market_statement_digest != order.settlement.market_statement_digest
        {
            return Err("typed zkPI execution context differs from the product settlement".into());
        }
        let maker = order
            .reservations
            .iter()
            .find(|reservation| reservation.role == ReservationRole::Maker)
            .ok_or_else(|| "Maker reservation is missing".to_string())?;
        let taker = order
            .reservations
            .iter()
            .find(|reservation| reservation.role == ReservationRole::Taker)
            .ok_or_else(|| "Taker reservation is missing".to_string())?;
        if context.maker_reservation_id != maker.transition.hold_id
            || context.maker_reservation_sequence != maker.transition.before_sequence
            || context.maker_reserve_receipt_digest != maker.reserve_receipt_digest
            || context.taker_reservation_id != taker.transition.hold_id
            || context.taker_reservation_sequence != taker.transition.before_sequence
            || context.taker_reserve_receipt_digest != taker.reserve_receipt_digest
        {
            return Err("typed zkPI names another Maker or Taker reservation state".into());
        }

        let package_handle = |raw: &[u8], name: &str| -> Result<[u8; 32], String> {
            raw.try_into()
                .map_err(|_| format!("{name} must be a 32-byte anonymous account handle"))
        };
        let securities_from_handle =
            package_handle(dvp_package.securities_from(), "securities escrow")?;
        let securities_to_handle = package_handle(dvp_package.securities_to(), "securities payee")?;
        let cash_from_handle = package_handle(dvp_package.cash_from(), "cash escrow")?;
        let cash_to_handle = package_handle(dvp_package.cash_to(), "cash payee")?;
        let party_sides = crate::settlement::Sides::of(dvp_package.instruction());
        if dvp_package.securities_to() != party_sides.securities_to
            || dvp_package.cash_to() != party_sides.cash_to
            || securities_from_handle == securities_to_handle
            || cash_from_handle == cash_to_handle
        {
            return Err(
                "DvP destinations or escrow source handles differ from the signed zkPI".into(),
            );
        }
        let payment_asset_id = order
            .settlement
            .legs
            .iter()
            .find(|leg| leg.asset_id != order.traded_asset_id)
            .map(|leg| leg.asset_id)
            .ok_or_else(|| "product settlement has no payment rail".to_string())?;

        let (maker_consumed, taker_consumed) = match context.direction {
            zkpi::typed::TradeDirection::TakerBuys => {
                (dvp_package.securities_amount(), dvp_package.cash_amount())
            }
            zkpi::typed::TradeDirection::TakerSells => {
                (dvp_package.cash_amount(), dvp_package.securities_amount())
            }
        };
        if maker.transition.consumed_commitment != maker_consumed.compress().to_bytes()
            || taker.transition.consumed_commitment != taker_consumed.compress().to_bytes()
        {
            return Err("guarantee reservations are not consumed by the proved DvP amounts".into());
        }

        let request_bytes = canonical(&request)?.len() as u64;
        let statement = order.statement()?;
        let started = Instant::now();
        let database = self.database.lock().expect("DeFMI database lock");
        database.execute("BEGIN IMMEDIATE")?;
        let result = (|| {
            let existing = database.query(&format!(
                "SELECT hex(statement),hex(receipt_json) FROM receipts WHERE operation_id={}",
                blob(&order.settlement.operation_id)
            ))?;
            if let Some(row) = existing.first() {
                let stored = parse_hex32(row[0].as_deref().unwrap_or_default(), "statement")?;
                if stored != statement {
                    return Err("operation identifier was reused for another settlement".into());
                }
                let raw = hex::decode(row[1].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?;
                return Ok((Self::receipt_from_json(&raw)?, true));
            }
            let before_root = Self::calculate_root(&database)?;
            if let Some(batch_root) = batch_preflight_root {
                if context.before_state_root != batch_root || before_root != batch_root {
                    return Err(
                        "typed zkPI batch was authorized against a stale DeFMI state root".into(),
                    );
                }
            } else {
                if context.before_state_root != before_root {
                    return Err("typed zkPI was authorized against a stale DeFMI state root".into());
                }
                self.require_quorum(
                    &statement,
                    &before_root,
                    approval.ok_or_else(|| {
                        "individual product settlement lacks quorum approval".to_string()
                    })?,
                )?;
            }
            if now > order.settlement.deadline {
                return Err("payment instruction has expired".into());
            }
            if !database
                .query(&format!(
                    "SELECT 1 FROM nullifiers WHERE nullifier={}",
                    blob(&order.settlement.nullifier)
                ))?
                .is_empty()
            {
                return Err("payment nullifier was already settled".into());
            }
            if !database
                .query(&format!(
                    "SELECT 1 FROM rfq_nullifiers WHERE rfq_nullifier={}",
                    blob(&order.rfq_nullifier)
                ))?
                .is_empty()
            {
                return Err("RFQ nullifier was already settled".into());
            }

            let direction = context.direction as u8;
            let mut reserved_escrows = Vec::<(ReservationRole, ReservationEscrow)>::new();
            for reservation in &order.reservations {
                let rows = database.query(&format!(
                    "SELECT role,hex(entity_commitment),hex(asset_id),direction,\
                            hex(authorization_digest),hex(mandate_digest),\
                            hex(typed_reserve_digest),hex(reserve_nullifier),\
                            hex(asset_link_proof_digest),hex(limit_price_commitment),\
                            hex(rfq_nullifier),policy_version,\
                            hex(admission_ticket_id),admission_slot,\
                            hex(admission_receipt_digest),admission_epoch,admission_sequence,\
                            hex(receipt_digest) \
                     FROM reservation_bindings WHERE hold_id={}",
                    blob(&reservation.transition.hold_id)
                ))?;
                let binding = rows
                    .first()
                    .ok_or_else(|| "settlement reservation was not product-bound".to_string())?;
                let expected_entity = if reservation.role == ReservationRole::Maker {
                    order.maker_entity_commitment
                } else {
                    order.taker_entity_commitment
                };
                let expected_authorization = if reservation.role == ReservationRole::Maker {
                    order.maker_policy_digest
                } else {
                    order.taker_authorization_digest
                };
                let expected_mandate = if reservation.role == ReservationRole::Maker {
                    order.maker_mandate_digest
                } else {
                    order.taker_mandate_digest
                };
                let asset_id = parse_hex32(
                    binding[2].as_deref().unwrap_or_default(),
                    "reservation asset_id",
                )?;
                if binding[0].as_deref() != Some(reservation.role.as_str())
                    || parse_hex32(
                        binding[1].as_deref().unwrap_or_default(),
                        "reservation entity",
                    )? != expected_entity
                    || binding[3]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u8>()
                        .map_err(|error| error.to_string())?
                        != direction
                    || parse_hex32(
                        binding[4].as_deref().unwrap_or_default(),
                        "reservation authorization",
                    )? != expected_authorization
                    || parse_hex32(
                        binding[5].as_deref().unwrap_or_default(),
                        "reservation mandate",
                    )? != expected_mandate
                    || parse_hex32(
                        binding[17].as_deref().unwrap_or_default(),
                        "reservation receipt",
                    )? != reservation.reserve_receipt_digest
                {
                    return Err(
                        "reservation binding differs from the signed product context".into(),
                    );
                }
                if reservation.role == ReservationRole::Maker {
                    if binding[11]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?
                        == 0
                        || (direction == 1 && asset_id != order.traded_asset_id)
                        || (direction == 2 && asset_id != payment_asset_id)
                    {
                        return Err("Maker reserve does not back the selected policy asset".into());
                    }
                } else {
                    if parse_hex32(
                        binding[9].as_deref().unwrap_or_default(),
                        "reservation limit price",
                    )? == ZERO
                        || parse_hex32(
                            binding[10].as_deref().unwrap_or_default(),
                            "reservation RFQ nullifier",
                        )? != order.rfq_nullifier
                    {
                        return Err("Taker reserve names another RFQ nullifier".into());
                    }
                    if parse_hex32(
                        binding[14].as_deref().unwrap_or_default(),
                        "ordered admission receipt",
                    )? != order.admission_receipt_digest
                    {
                        return Err("Taker reserve names another admission receipt".into());
                    }
                    if binding[15]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?
                        != order.admission_epoch
                        || binding[16]
                            .as_deref()
                            .unwrap_or("0")
                            .parse::<u64>()
                            .map_err(|error| error.to_string())?
                            != order.admission_sequence
                    {
                        return Err(
                            "Taker reserve names another certified admission position".into()
                        );
                    }
                    if (direction == 2 && asset_id != order.traded_asset_id)
                        || (direction == 1 && asset_id != payment_asset_id)
                    {
                        return Err("Taker reserve is on the wrong RFQ asset rail".into());
                    }
                }
                let escrow_rows = database.query(&format!(
                    "SELECT hex(source_handle),hex(escrow_handle),hex(asset_id),\
                            hex(amount_commitment),hex(source_before_commitment),\
                            hex(source_after_commitment),source_before_sequence,\
                            hex(proof_digest),status \
                     FROM reservation_escrows WHERE hold_id={}",
                    blob(&reservation.transition.hold_id)
                ))?;
                let escrow_row = escrow_rows
                    .first()
                    .ok_or_else(|| "settlement reservation has no asset escrow".to_string())?;
                if escrow_row[8].as_deref() != Some("active") {
                    return Err("settlement reservation asset escrow is not active".into());
                }
                let escrow = ReservationEscrow {
                    source_handle: parse_hex32(
                        escrow_row[0].as_deref().unwrap_or_default(),
                        "escrow source handle",
                    )?,
                    escrow_handle: parse_hex32(
                        escrow_row[1].as_deref().unwrap_or_default(),
                        "escrow handle",
                    )?,
                    asset_id: parse_hex32(
                        escrow_row[2].as_deref().unwrap_or_default(),
                        "escrow asset",
                    )?,
                    amount_commitment: parse_hex32(
                        escrow_row[3].as_deref().unwrap_or_default(),
                        "escrow amount",
                    )?,
                    source_before_commitment: parse_hex32(
                        escrow_row[4].as_deref().unwrap_or_default(),
                        "escrow source before",
                    )?,
                    source_after_commitment: parse_hex32(
                        escrow_row[5].as_deref().unwrap_or_default(),
                        "escrow source after",
                    )?,
                    source_before_sequence: escrow_row[6]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?,
                    proof_digest: parse_hex32(
                        escrow_row[7].as_deref().unwrap_or_default(),
                        "escrow proof digest",
                    )?,
                };
                if escrow.asset_id != asset_id
                    || escrow.amount_commitment != reservation.transition.amount_commitment
                {
                    return Err("asset escrow differs from the consumed guarantee hold".into());
                }
                reserved_escrows.push((reservation.role, escrow));
            }

            if database
                .query(&format!(
                    "SELECT kind FROM assets WHERE asset_id={}",
                    blob(&payment_asset_id)
                ))?
                .first()
                .and_then(|row| row.first())
                .and_then(Option::as_deref)
                != Some(AssetKind::Cash.as_str())
            {
                return Err("the payment side of product DvP is not a registered cash rail".into());
            }

            let database_before = Self::database_size(&database)?;
            for leg in &order.settlement.legs {
                let rows = database.query(&format!(
                    "SELECT hex(asset_id),hex(commitment),sequence FROM accounts WHERE handle={}",
                    blob(&leg.handle)
                ))?;
                let Some(row) = rows.first() else {
                    return Err("settlement names an unknown account".into());
                };
                if parse_hex32(row[0].as_deref().unwrap_or_default(), "asset_id")? != leg.asset_id {
                    return Err("settlement leg is on the wrong asset rail".into());
                }
                if parse_hex32(row[1].as_deref().unwrap_or_default(), "commitment")?
                    != leg.before_commitment
                    || row[2]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?
                        != leg.before_sequence
                {
                    return Err("settlement was proved against stale account state".into());
                }
                if database
                    .query(&format!(
                        "SELECT active FROM assets WHERE asset_id={}",
                        blob(&leg.asset_id)
                    ))?
                    .first()
                    .and_then(|row| row.first())
                    .and_then(Option::as_deref)
                    != Some("1")
                {
                    return Err("settlement uses an inactive asset".into());
                }
            }

            let point = |raw: &[u8; 32], name: &str| -> Result<RistrettoPoint, String> {
                CompressedRistretto(*raw)
                    .decompress()
                    .ok_or_else(|| format!("{name} is not a canonical Ristretto commitment"))
            };
            let leg_for = |handle: &[u8; 32]| -> Result<&StateLeg, String> {
                order
                    .settlement
                    .legs
                    .iter()
                    .find(|leg| &leg.handle == handle)
                    .ok_or_else(|| {
                        "reservation source or DvP destination is absent from settlement"
                            .to_string()
                    })
            };
            let securities_escrow = reserved_escrows
                .iter()
                .find(|(_, escrow)| escrow.asset_id == order.traded_asset_id)
                .ok_or_else(|| "product has no traded-asset reservation escrow".to_string())?;
            let cash_escrow = reserved_escrows
                .iter()
                .find(|(_, escrow)| escrow.asset_id == payment_asset_id)
                .ok_or_else(|| "product has no payment-asset reservation escrow".to_string())?;
            if securities_escrow.1.escrow_handle != securities_from_handle
                || cash_escrow.1.escrow_handle != cash_from_handle
            {
                return Err("DvP spends an account other than the pre-trade asset escrow".into());
            }
            let securities_source = leg_for(&securities_escrow.1.source_handle)?;
            let securities_to = leg_for(&securities_to_handle)?;
            let cash_source = leg_for(&cash_escrow.1.source_handle)?;
            let cash_to = leg_for(&cash_to_handle)?;
            if securities_source.asset_id != order.traded_asset_id
                || securities_to.asset_id != order.traded_asset_id
                || cash_source.asset_id != payment_asset_id
                || cash_to.asset_id != payment_asset_id
            {
                return Err("settlement refund or destination is on the wrong asset rail".into());
            }
            let securities_source_before = point(
                &securities_source.before_commitment,
                "securities reserve owner before commitment",
            )?;
            let securities_to_before = point(
                &securities_to.before_commitment,
                "securities payee before commitment",
            )?;
            let cash_source_before = point(
                &cash_source.before_commitment,
                "cash reserve owner before commitment",
            )?;
            let cash_to_before = point(&cash_to.before_commitment, "cash payee before commitment")?;
            let securities_transfer = dvp_package.securities_amount();
            let cash_transfer = dvp_package.cash_amount();
            let securities_remainder = dvp_package.securities_remainder();
            let cash_remainder = dvp_package.cash_remainder();
            if securities_source.after_commitment
                != (securities_source_before + securities_remainder)
                    .compress()
                    .to_bytes()
                || securities_to.after_commitment
                    != (securities_to_before + securities_transfer)
                        .compress()
                        .to_bytes()
                || cash_source.after_commitment
                    != (cash_source_before + cash_remainder).compress().to_bytes()
                || cash_to.after_commitment
                    != (cash_to_before + cash_transfer).compress().to_bytes()
            {
                return Err(
                    "settlement does not pay from escrow and return its unused maximum".into(),
                );
            }
            let securities_amount = point(
                &securities_escrow.1.amount_commitment,
                "securities escrow amount",
            )?;
            let cash_amount = point(&cash_escrow.1.amount_commitment, "cash escrow amount")?;
            match &dvp_package {
                ProductDvpEvidence::Legacy(package) => {
                    let mut securities_ledger = crate::ledger::Ledger::new(
                        typed_venue.key.clone(),
                        typed_venue.amount_ranges.bits,
                    );
                    securities_ledger.open(package.securities_from.as_slice(), securities_amount);
                    securities_ledger.open(package.securities_to.as_slice(), securities_to_before);
                    let mut cash_ledger = crate::ledger::Ledger::new(
                        typed_venue.key.clone(),
                        typed_venue.amount_ranges.bits,
                    );
                    cash_ledger.open(package.cash_from.as_slice(), cash_amount);
                    cash_ledger.open(package.cash_to.as_slice(), cash_to_before);
                    let reserved_sides = crate::settlement::Sides {
                        securities_from: package.securities_from.clone(),
                        securities_to: party_sides.securities_to.clone(),
                        cash_from: package.cash_from.clone(),
                        cash_to: party_sides.cash_to.clone(),
                    };
                    crate::settlement::verify_package_legs_for_sides(
                        &typed_venue.key,
                        &securities_ledger,
                        &cash_ledger,
                        package,
                        &reserved_sides,
                        rng,
                    )
                    .map_err(|error| format!("reserved DvP proof failed: {error}"))?;
                }
                ProductDvpEvidence::Threshold(package) => {
                    if package.securities_remainder_range.bits != package.cash_remainder_range.bits
                    {
                        return Err(
                            "threshold DvP remainder proofs use different range widths".into()
                        );
                    }
                    crate::settlement::verify_threshold_package(
                        &typed_venue.key,
                        package,
                        &securities_amount,
                        &cash_amount,
                        package.securities_remainder_range.bits,
                    )
                    .map_err(|error| format!("reserved threshold DvP proof failed: {error}"))?;
                }
            }
            let reservation_for =
                |role: ReservationRole| -> Result<&ReservationConsumption, String> {
                    order
                        .reservations
                        .iter()
                        .find(|reservation| reservation.role == role)
                        .ok_or_else(|| "reservation role is missing".to_string())
                };
            if reservation_for(securities_escrow.0)?
                .transition
                .refund_commitment
                != securities_remainder.compress().to_bytes()
                || reservation_for(cash_escrow.0)?.transition.refund_commitment
                    != cash_remainder.compress().to_bytes()
            {
                return Err("guarantee refund differs from unused asset escrow".into());
            }

            for reservation in &order.reservations {
                Self::apply_credit_transition(
                    &database,
                    &reservation.transition,
                    &reservation.transition.statement()?,
                    "product_consume",
                    now,
                )?;
                database.execute(&format!(
                    "UPDATE reservation_escrows SET status='consumed',settlement_digest={} \
                     WHERE hold_id={} AND status='active'",
                    blob(&statement),
                    blob(&reservation.transition.hold_id),
                ))?;
            }
            database.execute(&format!(
                "INSERT INTO nullifiers(nullifier,deadline,statement) VALUES({},{},{})",
                blob(&order.settlement.nullifier),
                order.settlement.deadline,
                blob(&statement)
            ))?;
            database.execute(&format!(
                "INSERT INTO rfq_nullifiers(rfq_nullifier,settlement_statement) VALUES({},{})",
                blob(&order.rfq_nullifier),
                blob(&statement)
            ))?;
            for leg in &order.settlement.legs {
                database.execute(&format!(
                    "UPDATE accounts SET commitment={},sequence=sequence+1 WHERE handle={}",
                    blob(&leg.after_commitment),
                    blob(&leg.handle)
                ))?;
            }
            Self::register_operation(&database, &order.settlement.operation_id, &statement)?;
            let after_root = Self::calculate_root(&database)?;
            let database_after = Self::database_size(&database)?;
            let previous_rows =
                database.query("SELECT hex(value) FROM metadata WHERE key='last_receipt'")?;
            let previous = previous_rows
                .first()
                .and_then(|row| row.first())
                .and_then(Option::as_deref)
                .ok_or_else(|| "last receipt metadata is missing".to_string())?;
            let previous_receipt = parse_hex32(previous, "previous_receipt")?;
            let mut receipt = SettlementReceipt {
                operation_id: order.settlement.operation_id,
                nullifier: order.settlement.nullifier,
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
                "INSERT INTO receipts(operation_id,nullifier,statement,receipt_json,receipt_digest) VALUES({},{},{},{},{})",
                blob(&order.settlement.operation_id),
                blob(&order.settlement.nullifier),
                blob(&statement),
                blob(&raw),
                blob(&receipt_digest)
            ))?;
            database.execute(&format!(
                "UPDATE metadata SET value={} WHERE key='state_root';\
                 UPDATE metadata SET value={} WHERE key='last_receipt'",
                blob(&after_root),
                blob(&receipt_digest)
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

    pub fn settle(
        &self,
        order: &SettlementOrder,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<SettlementReceipt, String> {
        let request = order.body()?;
        let request_bytes = canonical(&request)?.len() as u64;
        let statement = order.statement()?;
        let started = Instant::now();
        let database = self.database.lock().expect("DeFMI database lock");
        database.execute("BEGIN IMMEDIATE")?;
        let result = (|| {
            let existing = database.query(&format!(
                "SELECT hex(statement),hex(receipt_json) FROM receipts WHERE operation_id={}",
                blob(&order.operation_id)
            ))?;
            if let Some(row) = existing.first() {
                let stored = parse_hex32(row[0].as_deref().unwrap_or_default(), "statement")?;
                if stored != statement {
                    return Err("operation identifier was reused for another settlement".into());
                }
                let raw = hex::decode(row[1].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?;
                return Ok((Self::receipt_from_json(&raw)?, true));
            }
            let before_root = Self::calculate_root(&database)?;
            self.require_quorum(&statement, &before_root, approval)?;
            if now > order.deadline {
                return Err("payment instruction has expired".into());
            }
            if !database
                .query(&format!(
                    "SELECT 1 FROM nullifiers WHERE nullifier={}",
                    blob(&order.nullifier)
                ))?
                .is_empty()
            {
                return Err("payment nullifier was already settled".into());
            }
            let database_before = Self::database_size(&database)?;
            for leg in &order.legs {
                let rows = database.query(&format!(
                    "SELECT hex(asset_id),hex(commitment),sequence FROM accounts WHERE handle={}",
                    blob(&leg.handle)
                ))?;
                let Some(row) = rows.first() else {
                    return Err("settlement names an unknown account".into());
                };
                if parse_hex32(row[0].as_deref().unwrap_or_default(), "asset_id")? != leg.asset_id {
                    return Err("settlement leg is on the wrong asset rail".into());
                }
                if parse_hex32(row[1].as_deref().unwrap_or_default(), "commitment")?
                    != leg.before_commitment
                    || row[2]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?
                        != leg.before_sequence
                {
                    return Err("settlement was proved against stale account state".into());
                }
                if database
                    .query(&format!(
                        "SELECT active FROM assets WHERE asset_id={}",
                        blob(&leg.asset_id)
                    ))?
                    .first()
                    .and_then(|row| row.first())
                    .and_then(Option::as_deref)
                    != Some("1")
                {
                    return Err("settlement uses an inactive asset".into());
                }
            }
            database.execute(&format!(
                "INSERT INTO nullifiers(nullifier,deadline,statement) VALUES({},{},{})",
                blob(&order.nullifier),
                order.deadline,
                blob(&statement)
            ))?;
            for leg in &order.legs {
                database.execute(&format!(
                    "UPDATE accounts SET commitment={},sequence=sequence+1 WHERE handle={}",
                    blob(&leg.after_commitment),
                    blob(&leg.handle)
                ))?;
            }
            Self::register_operation(&database, &order.operation_id, &statement)?;
            let after_root = Self::calculate_root(&database)?;
            let database_after = Self::database_size(&database)?;
            let previous_rows =
                database.query("SELECT hex(value) FROM metadata WHERE key='last_receipt'")?;
            let previous = previous_rows
                .first()
                .and_then(|row| row.first())
                .and_then(Option::as_deref)
                .ok_or_else(|| "last receipt metadata is missing".to_string())?;
            let previous_receipt = parse_hex32(previous, "previous_receipt")?;
            let mut receipt = SettlementReceipt {
                operation_id: order.operation_id,
                nullifier: order.nullifier,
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
                "INSERT INTO receipts(operation_id,nullifier,statement,receipt_json,receipt_digest) VALUES({},{},{},{},{})",
                blob(&order.operation_id), blob(&order.nullifier), blob(&statement), blob(&raw), blob(&receipt_digest)
            ))?;
            database.execute(&format!(
                "UPDATE metadata SET value={} WHERE key='state_root';\
                 UPDATE metadata SET value={} WHERE key='last_receipt'",
                blob(&after_root),
                blob(&receipt_digest)
            ))?;
            Ok((receipt, false))
        })();
        match result {
            Ok((receipt, replay)) => {
                database.execute(if replay { "ROLLBACK" } else { "COMMIT" })?;
                Ok(receipt)
            }
            Err(error) => {
                let _ = database.execute("ROLLBACK");
                Err(error)
            }
        }
    }

    pub fn account(&self, handle: &[u8; 32]) -> Result<Option<AccountState>, String> {
        let database = self.database.lock().expect("DeFMI database lock");
        let rows = database.query(&format!(
            "SELECT hex(asset_id),hex(commitment),sequence FROM accounts WHERE handle={}",
            blob(handle)
        ))?;
        rows.first()
            .map(|row| {
                Ok((
                    parse_hex32(row[0].as_deref().unwrap_or_default(), "asset_id")?,
                    parse_hex32(row[1].as_deref().unwrap_or_default(), "commitment")?,
                    row[2]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?,
                ))
            })
            .transpose()
    }

    pub fn asset_count(&self) -> Result<u64, String> {
        let rows = self
            .database
            .lock()
            .expect("DeFMI database lock")
            .query("SELECT count(*) FROM assets")?;
        rows.first()
            .and_then(|row| row.first())
            .and_then(Option::as_deref)
            .unwrap_or("0")
            .parse::<u64>()
            .map_err(|error| error.to_string())
    }

    pub(crate) fn asset_kind(&self, asset_id: &[u8; 32]) -> Result<AssetKind, String> {
        let rows = self
            .database
            .lock()
            .expect("DeFMI database lock")
            .query(&format!(
                "SELECT kind,active FROM assets WHERE asset_id={}",
                blob(asset_id)
            ))?;
        let row = rows
            .first()
            .ok_or_else(|| "reservation uses an unknown asset".to_string())?;
        if row.get(1).and_then(Option::as_deref) != Some("1") {
            return Err("reservation uses an inactive asset".into());
        }
        match row.first().and_then(Option::as_deref) {
            Some("cash") => Ok(AssetKind::Cash),
            Some("security") => Ok(AssetKind::Security),
            Some("fund") => Ok(AssetKind::Fund),
            Some("commodity") => Ok(AssetKind::Commodity),
            Some("carbon") => Ok(AssetKind::Carbon),
            Some("other") => Ok(AssetKind::Other),
            _ => Err("stored asset kind is invalid".into()),
        }
    }

    pub fn state_root(&self) -> Result<[u8; 32], String> {
        Self::calculate_root(&self.database.lock().expect("DeFMI database lock"))
    }

    pub fn verify_receipt_chain(&self) -> Result<bool, String> {
        let database = self.database.lock().expect("DeFMI database lock");
        let mut previous = ZERO;
        for row in database
            .query("SELECT hex(receipt_json),hex(receipt_digest) FROM receipts ORDER BY rowid")?
        {
            let raw = hex::decode(row[0].as_deref().unwrap_or_default())
                .map_err(|error| error.to_string())?;
            let receipt = Self::receipt_from_json(&raw)?;
            let recorded = parse_hex32(row[1].as_deref().unwrap_or_default(), "receipt_digest")?;
            if receipt.previous_receipt != previous
                || !receipt.verify(&self.receipt_public_key)
                || receipt.digest()? != recorded
            {
                return Ok(false);
            }
            previous = recorded;
        }
        let stored_rows =
            database.query("SELECT hex(value) FROM metadata WHERE key='last_receipt'")?;
        let stored = stored_rows
            .first()
            .and_then(|row| row.first())
            .and_then(Option::as_deref)
            .ok_or_else(|| "last receipt metadata is missing".to_string())?;
        Ok(previous == parse_hex32(stored, "last_receipt")?)
    }

    pub fn backup(&self, target: impl AsRef<Path>) -> Result<PathBuf, String> {
        let target = target.as_ref();
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        let database = self.database.lock().expect("DeFMI database lock");
        database.execute("PRAGMA wal_checkpoint(FULL)")?;
        database.execute(&format!(
            "VACUUM main INTO {}",
            quoted(&target.to_string_lossy())
        ))?;
        Ok(target.to_path_buf())
    }

    pub fn checkpoint(&self) -> Result<(), String> {
        self.database
            .lock()
            .expect("DeFMI database lock")
            .execute("PRAGMA wal_checkpoint(TRUNCATE)")
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}
