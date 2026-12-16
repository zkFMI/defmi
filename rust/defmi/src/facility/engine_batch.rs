use super::*;

impl DefmiFacility {
    /// Irrevocably consume both pre-trade reservations and apply the four DvP
    /// account legs in one SQLite transaction.  No Maker or Taker signature is
    /// accepted here: their authority is already in the two mandate digests
    /// covered by the typed zkPI quorum signature.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn preflight_product<R: RngCore + CryptoRng>(
        &self,
        order: &ProductSettlementOrder,
        relation_proofs: &[CreditFacilityRelationProof],
        typed_instruction: &zkpi::typed::TypedInstruction,
        typed_venue: &zkpi::Venue,
        asset_link: &crate::asset_link::AssetLinkProof,
        dvp_package: &crate::settlement::DvpPackage,
        approval: &QuorumApproval,
        now: u64,
        rng: &mut R,
    ) -> Result<(), String> {
        self.settle_product_inner(
            order,
            relation_proofs,
            typed_instruction,
            typed_venue,
            asset_link,
            ProductDvpEvidence::Legacy(dvp_package),
            Some(approval),
            None,
            now,
            rng,
            false,
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn settle_product<R: RngCore + CryptoRng>(
        &self,
        order: &ProductSettlementOrder,
        relation_proofs: &[CreditFacilityRelationProof],
        typed_instruction: &zkpi::typed::TypedInstruction,
        typed_venue: &zkpi::Venue,
        asset_link: &crate::asset_link::AssetLinkProof,
        dvp_package: &crate::settlement::DvpPackage,
        approval: &QuorumApproval,
        now: u64,
        rng: &mut R,
    ) -> Result<SettlementReceipt, String> {
        self.settle_product_inner(
            order,
            relation_proofs,
            typed_instruction,
            typed_venue,
            asset_link,
            ProductDvpEvidence::Legacy(dvp_package),
            Some(approval),
            None,
            now,
            rng,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn preflight_product_threshold<R: RngCore + CryptoRng>(
        &self,
        order: &ProductSettlementOrder,
        relation_proofs: &[CreditFacilityRelationProof],
        typed_instruction: &zkpi::typed::TypedInstruction,
        typed_venue: &zkpi::Venue,
        asset_link: &crate::asset_link::AssetLinkProof,
        dvp_package: &crate::settlement::ThresholdDvpPackage,
        approval: &QuorumApproval,
        now: u64,
        rng: &mut R,
    ) -> Result<(), String> {
        self.settle_product_inner(
            order,
            relation_proofs,
            typed_instruction,
            typed_venue,
            asset_link,
            ProductDvpEvidence::Threshold(dvp_package),
            Some(approval),
            None,
            now,
            rng,
            false,
        )?;
        Ok(())
    }

    /// Verify one threshold-DvP member against the common pre-state of an
    /// already quorum-approved batch. This always rolls its SQL work back; the
    /// only committing path is [`Self::settle_product_threshold_batch`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn preflight_product_threshold_for_batch<R: RngCore + CryptoRng>(
        &self,
        order: &ProductSettlementOrder,
        relation_proofs: &[CreditFacilityRelationProof],
        typed_instruction: &zkpi::typed::TypedInstruction,
        typed_venue: &zkpi::Venue,
        asset_link: &crate::asset_link::AssetLinkProof,
        dvp_package: &crate::settlement::ThresholdDvpPackage,
        batch_root: [u8; 32],
        now: u64,
        rng: &mut R,
    ) -> Result<(), String> {
        self.settle_product_inner(
            order,
            relation_proofs,
            typed_instruction,
            typed_venue,
            asset_link,
            ProductDvpEvidence::Threshold(dvp_package),
            None,
            Some(batch_root),
            now,
            rng,
            false,
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn settle_product_threshold<R: RngCore + CryptoRng>(
        &self,
        order: &ProductSettlementOrder,
        relation_proofs: &[CreditFacilityRelationProof],
        typed_instruction: &zkpi::typed::TypedInstruction,
        typed_venue: &zkpi::Venue,
        asset_link: &crate::asset_link::AssetLinkProof,
        dvp_package: &crate::settlement::ThresholdDvpPackage,
        approval: &QuorumApproval,
        now: u64,
        rng: &mut R,
    ) -> Result<SettlementReceipt, String> {
        self.settle_product_inner(
            order,
            relation_proofs,
            typed_instruction,
            typed_venue,
            asset_link,
            ProductDvpEvidence::Threshold(dvp_package),
            Some(approval),
            None,
            now,
            rng,
            true,
        )
    }

    /// Commit an admission-ordered set of already preflighted threshold-DvP
    /// settlements in one SQLite transaction. Every mutable reservation,
    /// facility, account and nullifier must be disjoint across members. This
    /// fail-closed rule prevents one Maker maximum or one legal-entity line
    /// from being spent twice while preserving a single common proof pre-state.
    pub(crate) fn settle_product_threshold_batch(
        &self,
        batch: &ProductSettlementBatch,
        orders: &[ProductSettlementOrder],
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<Vec<SettlementReceipt>, String> {
        batch.validate_orders(orders)?;
        let batch_statement = batch.statement()?;
        let mut operation_ids = BTreeSet::from([batch.batch_id]);
        let mut payment_nullifiers = BTreeSet::new();
        let mut rfq_nullifiers = BTreeSet::new();
        let mut holds = BTreeSet::new();
        let mut facilities = BTreeSet::new();
        let mut account_handles = BTreeSet::new();
        for order in orders {
            order.body()?;
            if !operation_ids.insert(order.settlement.operation_id)
                || !payment_nullifiers.insert(order.settlement.nullifier)
                || !rfq_nullifiers.insert(order.rfq_nullifier)
                || order.reservations.iter().any(|reservation| {
                    !operation_ids.insert(reservation.transition.operation_id)
                        || !holds.insert(reservation.transition.hold_id)
                        || !facilities.insert(reservation.transition.facility_id)
                })
                || order
                    .settlement
                    .legs
                    .iter()
                    .any(|leg| !account_handles.insert(leg.handle))
            {
                return Err(
                    "atomic product batch reuses an operation, nullifier, facility, hold, or account"
                        .into(),
                );
            }
        }

        let database = self.database.lock().expect("DeFMI database lock");
        database.execute("BEGIN IMMEDIATE")?;
        let result = (|| {
            let stored_batch = database.query(&format!(
                "SELECT hex(statement) FROM product_settlement_batches WHERE batch_id={}",
                blob(&batch.batch_id)
            ))?;
            if let Some(row) = stored_batch.first() {
                if parse_hex32(
                    row[0].as_deref().unwrap_or_default(),
                    "stored product batch statement",
                )? != batch_statement
                {
                    return Err("product batch identifier was reused for different members".into());
                }
                let mut receipts = Vec::with_capacity(orders.len());
                for order in orders {
                    let rows = database.query(&format!(
                        "SELECT hex(statement),hex(receipt_json) FROM receipts WHERE operation_id={}",
                        blob(&order.settlement.operation_id)
                    ))?;
                    let row = rows.first().ok_or_else(|| {
                        "committed product batch is missing an item receipt".to_string()
                    })?;
                    if parse_hex32(
                        row[0].as_deref().unwrap_or_default(),
                        "stored settlement statement",
                    )? != order.statement()?
                    {
                        return Err("stored batch receipt belongs to another settlement".into());
                    }
                    let raw = hex::decode(row[1].as_deref().unwrap_or_default())
                        .map_err(|error| error.to_string())?;
                    receipts.push(Self::receipt_from_json(&raw)?);
                }
                return Ok((receipts, true));
            }

            for order in orders {
                if !database
                    .query(&format!(
                        "SELECT 1 FROM receipts WHERE operation_id={} OR nullifier={}",
                        blob(&order.settlement.operation_id),
                        blob(&order.settlement.nullifier)
                    ))?
                    .is_empty()
                {
                    return Err(
                        "atomic product batch contains an independently committed member".into(),
                    );
                }
            }

            let batch_before_root = Self::calculate_root(&database)?;
            self.require_quorum(&batch_statement, &batch_before_root, approval)?;
            let mut receipts = Vec::with_capacity(orders.len());
            let mut receipt_digests = Vec::with_capacity(orders.len());

            for order in orders {
                if now > order.settlement.deadline {
                    return Err("payment instruction has expired".into());
                }
                let statement = order.statement()?;
                if !database
                    .query(&format!(
                        "SELECT 1 FROM nullifiers WHERE nullifier={}",
                        blob(&order.settlement.nullifier)
                    ))?
                    .is_empty()
                    || !database
                        .query(&format!(
                            "SELECT 1 FROM rfq_nullifiers WHERE rfq_nullifier={}",
                            blob(&order.rfq_nullifier)
                        ))?
                        .is_empty()
                {
                    return Err("atomic product batch contains an already settled RFQ".into());
                }

                for reservation in &order.reservations {
                    let rows = database.query(&format!(
                        "SELECT status FROM reservation_escrows WHERE hold_id={}",
                        blob(&reservation.transition.hold_id)
                    ))?;
                    if rows
                        .first()
                        .and_then(|row| row.first())
                        .and_then(Option::as_deref)
                        != Some("active")
                    {
                        return Err("atomic product batch names an inactive asset escrow".into());
                    }
                }
                for leg in &order.settlement.legs {
                    let rows = database.query(&format!(
                        "SELECT hex(asset_id),hex(commitment),sequence FROM accounts WHERE handle={}",
                        blob(&leg.handle)
                    ))?;
                    let row = rows
                        .first()
                        .ok_or_else(|| "settlement names an unknown account".to_string())?;
                    if parse_hex32(row[0].as_deref().unwrap_or_default(), "account asset")?
                        != leg.asset_id
                        || parse_hex32(row[1].as_deref().unwrap_or_default(), "account commitment")?
                            != leg.before_commitment
                        || row[2]
                            .as_deref()
                            .unwrap_or("0")
                            .parse::<u64>()
                            .map_err(|error| error.to_string())?
                            != leg.before_sequence
                    {
                        return Err(
                            "atomic product batch member was proved against stale account state"
                                .into(),
                        );
                    }
                }

                let item_before_root = Self::calculate_root(&database)?;
                let database_before = Self::database_size(&database)?;
                let started = Instant::now();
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
                        "UPDATE accounts SET commitment={},sequence=sequence+1 WHERE handle={} \
                         AND commitment={} AND sequence={}",
                        blob(&leg.after_commitment),
                        blob(&leg.handle),
                        blob(&leg.before_commitment),
                        leg.before_sequence,
                    ))?;
                    let rows = database.query(&format!(
                        "SELECT hex(commitment),sequence FROM accounts WHERE handle={}",
                        blob(&leg.handle)
                    ))?;
                    let row = rows
                        .first()
                        .ok_or_else(|| "updated settlement account disappeared".to_string())?;
                    if parse_hex32(
                        row[0].as_deref().unwrap_or_default(),
                        "updated account commitment",
                    )? != leg.after_commitment
                        || row[1]
                            .as_deref()
                            .unwrap_or("0")
                            .parse::<u64>()
                            .map_err(|error| error.to_string())?
                            != leg.before_sequence + 1
                    {
                        return Err("atomic settlement account compare-and-swap failed".into());
                    }
                }

                Self::register_operation(&database, &order.settlement.operation_id, &statement)?;
                let item_after_root = Self::calculate_root(&database)?;
                let database_after = Self::database_size(&database)?;
                let previous_rows =
                    database.query("SELECT hex(value) FROM metadata WHERE key='last_receipt'")?;
                let previous_receipt = parse_hex32(
                    previous_rows
                        .first()
                        .and_then(|row| row.first())
                        .and_then(Option::as_deref)
                        .ok_or_else(|| "last receipt metadata is missing".to_string())?,
                    "previous_receipt",
                )?;
                let request_bytes = canonical(&order.body()?)?.len() as u64;
                let mut receipt = SettlementReceipt {
                    operation_id: order.settlement.operation_id,
                    nullifier: order.settlement.nullifier,
                    statement,
                    before_root: item_before_root,
                    after_root: item_after_root,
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
                     VALUES({},{},{},{},{})",
                    blob(&order.settlement.operation_id),
                    blob(&order.settlement.nullifier),
                    blob(&statement),
                    blob(&raw),
                    blob(&receipt_digest)
                ))?;
                database.execute(&format!(
                    "UPDATE metadata SET value={} WHERE key='state_root';\
                     UPDATE metadata SET value={} WHERE key='last_receipt'",
                    blob(&item_after_root),
                    blob(&receipt_digest)
                ))?;
                receipt_digests.push(receipt_digest);
                receipts.push(receipt);
            }

            Self::register_operation(&database, &batch.batch_id, &batch_statement)?;
            let batch_after_root = Self::calculate_root(&database)?;
            database.execute(&format!(
                "INSERT INTO product_settlement_batches(\
                    batch_id,statement,before_root,after_root,item_count,first_sequence,last_sequence,\
                    first_receipt_digest,last_receipt_digest) VALUES({},{},{},{},{},{},{},{},{})",
                blob(&batch.batch_id),
                blob(&batch_statement),
                blob(&batch_before_root),
                blob(&batch_after_root),
                orders.len(),
                batch.members.first().expect("non-empty batch").admission_sequence,
                batch.members.last().expect("non-empty batch").admission_sequence,
                blob(receipt_digests.first().expect("non-empty batch")),
                blob(receipt_digests.last().expect("non-empty batch")),
            ))?;
            Ok((receipts, false))
        })();
        match result {
            Ok((receipts, replay)) => {
                database.execute(if replay { "ROLLBACK" } else { "COMMIT" })?;
                Ok(receipts)
            }
            Err(error) => {
                let _ = database.execute("ROLLBACK");
                Err(error)
            }
        }
    }
}
