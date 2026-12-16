use super::*;

impl DefmiFacility {
    pub(super) fn register_operation(
        database: &Database,
        operation_id: &[u8; 32],
        statement: &[u8; 32],
    ) -> Result<(), String> {
        let existing = database.query(&format!(
            "SELECT hex(statement) FROM operations WHERE operation_id={}",
            blob(operation_id)
        ))?;
        if let Some(row) = existing.first() {
            return if parse_hex32(
                row.first().and_then(Option::as_deref).unwrap_or_default(),
                "operation statement",
            )? == *statement
            {
                Ok(())
            } else {
                Err("operation identifier was reused".into())
            };
        }
        database.execute(&format!(
            "INSERT INTO operations(operation_id,statement) VALUES({},{})",
            blob(operation_id),
            blob(statement),
        ))
    }

    pub(super) fn require_quorum(
        &self,
        statement: &[u8; 32],
        before_root: &[u8; 32],
        approval: &QuorumApproval,
    ) -> Result<(), String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "governance clock is before Unix epoch")?
            .as_secs();
        if self
            .authorizer
            .at(now)
            .verify(statement, before_root, approval)
        {
            Ok(())
        } else {
            Err("the transition lacks the configured k-of-n approval".into())
        }
    }

    pub(super) fn load_admission_batch(
        database: &Database,
        batch_id: &[u8; 32],
    ) -> Result<Option<AdmissionBatchSnapshot>, String> {
        let rows = database.query(&format!(
            "SELECT hex(batch_id),hex(venue_id),epoch,slot,hex(batch_digest),\
                    (SELECT MIN(sequence) FROM admission_batch_entries \
                     WHERE admission_batch_entries.batch_id=admission_batches.batch_id),\
                    population,consumed,expires_at FROM admission_batches WHERE batch_id={}",
            blob(batch_id)
        ))?;
        rows.first()
            .map(|row| {
                Ok(AdmissionBatchSnapshot {
                    batch_id: parse_hex32(
                        row[0].as_deref().unwrap_or_default(),
                        "admission batch id",
                    )?,
                    venue_id: parse_hex32(
                        row[1].as_deref().unwrap_or_default(),
                        "admission venue id",
                    )?,
                    epoch: row[2]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?,
                    slot: row[3]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?,
                    batch_digest: parse_hex32(
                        row[4].as_deref().unwrap_or_default(),
                        "admission batch digest",
                    )?,
                    first_sequence: row[5]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?,
                    population: row[6]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?,
                    consumed: row[7]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?,
                    expires_at: row[8]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?,
                })
            })
            .transpose()
    }

    pub(super) fn load_admission_committee(
        database: &Database,
        venue_id: &[u8; 32],
        epoch: u64,
    ) -> Result<Option<AdmissionCommitteePlan>, String> {
        let rows = database.query(&format!(
            "SELECT hex(operation_id),hex(node_keys),valid_from,valid_until \
             FROM admission_committees WHERE venue_id={} AND epoch={epoch}",
            blob(venue_id),
        ))?;
        rows.first()
            .map(|row| {
                let raw = hex::decode(row[1].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?;
                if raw.len() != 32 * zkpi_committee::order::COMMITTEE_NODES {
                    return Err("stored admission committee key set has the wrong size".into());
                }
                Ok(AdmissionCommitteePlan {
                    operation_id: parse_hex32(
                        row[0].as_deref().unwrap_or_default(),
                        "admission committee operation",
                    )?,
                    venue_id: *venue_id,
                    epoch,
                    node_keys: raw
                        .chunks_exact(32)
                        .map(|key| key.try_into().expect("exact 32-byte committee key"))
                        .collect(),
                    valid_from: row[2]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?,
                    valid_until: row[3]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?,
                })
            })
            .transpose()
    }

    pub(super) fn load_settlement_verifier(
        database: &Database,
        venue_id: &[u8; 32],
        epoch: u64,
    ) -> Result<Option<crate::settlement_verifier::SettlementVerifierConfig>, String> {
        let rows = database.query(&format!(
            "SELECT hex(defmi_id),hex(quote_registry_digest),quote_eligibility_bits,\
                    quote_span_bits,amount_bits,price_bits,max_horizon,\
                    hex(frost_public_package),valid_from,valid_until,hex(pq_committee) \
             FROM settlement_verifiers WHERE venue_id={} AND epoch={epoch}",
            blob(venue_id),
        ))?;
        rows.first()
            .map(|row| {
                let parse_u16 = |index: usize, name: &str| -> Result<u16, String> {
                    row[index]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u16>()
                        .map_err(|_| format!("stored settlement verifier {name} is invalid"))
                };
                let parse_u64 = |index: usize, name: &str| -> Result<u64, String> {
                    row[index]
                        .as_deref()
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|_| format!("stored settlement verifier {name} is invalid"))
                };
                let config = crate::settlement_verifier::SettlementVerifierConfig {
                    venue_id: *venue_id,
                    defmi_id: parse_hex32(
                        row[0].as_deref().unwrap_or_default(),
                        "settlement verifier DeFMI id",
                    )?,
                    epoch,
                    quote_registry_digest: parse_hex32(
                        row[1].as_deref().unwrap_or_default(),
                        "settlement verifier registry digest",
                    )?,
                    quote_eligibility_bits: parse_u16(2, "eligibility width")?,
                    quote_span_bits: parse_u16(3, "span width")?,
                    amount_bits: parse_u16(4, "amount width")?,
                    price_bits: parse_u16(5, "price width")?,
                    max_horizon: parse_u64(6, "horizon")?,
                    frost_public_package: hex::decode(row[7].as_deref().unwrap_or_default())
                        .map_err(|error| error.to_string())?,
                    pq_committee: serde_json::from_slice(
                        &hex::decode(row[10].as_deref().unwrap_or_default())
                            .map_err(|error| error.to_string())?,
                    )
                    .map_err(|error| format!("stored PQ committee is invalid: {error}"))?,
                    valid_from: parse_u64(8, "valid-from time")?,
                    valid_until: parse_u64(9, "valid-until time")?,
                };
                config.validate()?;
                Ok(config)
            })
            .transpose()
    }

    /// Pin the eligible-Maker registry, circuit widths and FROST public key
    /// before an RFQ epoch opens. Settlement-supplied verifier material is
    /// never trusted; both the native facility and the Avalanche VM commit the
    /// same record into the cross-runtime state root.
    pub fn register_settlement_verifier(
        &self,
        config: &crate::settlement_verifier::SettlementVerifierConfig,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(), String> {
        config.validate()?;
        if now < config.valid_from || now > config.valid_until {
            return Err("settlement verifier is not currently valid".into());
        }
        let statement = config.statement()?;
        let database = self.database.lock().expect("DeFMI database lock");
        database.execute("BEGIN IMMEDIATE")?;
        let result = (|| {
            if let Some(existing) =
                Self::load_settlement_verifier(&database, &config.venue_id, config.epoch)?
            {
                return if existing == *config {
                    Ok(())
                } else {
                    Err("settlement verifier venue and epoch were reused".into())
                };
            }
            let before_root = Self::calculate_root(&database)?;
            self.require_quorum(&statement, &before_root, approval)?;
            database.execute(&format!(
                "INSERT INTO settlement_verifiers(\
                    verifier_id,venue_id,defmi_id,epoch,quote_registry_digest,\
                    quote_eligibility_bits,quote_span_bits,amount_bits,price_bits,max_horizon,\
                    frost_public_package,valid_from,valid_until,statement,pq_committee) \
                 VALUES({},{},{},{},{},{},{},{},{},{},{},{},{},{},{})",
                blob(&config.key()),
                blob(&config.venue_id),
                blob(&config.defmi_id),
                config.epoch,
                blob(&config.quote_registry_digest),
                config.quote_eligibility_bits,
                config.quote_span_bits,
                config.amount_bits,
                config.price_bits,
                config.max_horizon,
                blob(&config.frost_public_package),
                config.valid_from,
                config.valid_until,
                blob(&statement),
                blob(&serde_json::to_vec(&config.pq_committee).map_err(|error| error.to_string())?),
            ))
        })();
        match result {
            Ok(()) => {
                database.execute("COMMIT")?;
                Ok(())
            }
            Err(error) => {
                let _ = database.execute("ROLLBACK");
                Err(error)
            }
        }
    }

    pub fn settlement_verifier(
        &self,
        venue_id: &[u8; 32],
        epoch: u64,
    ) -> Result<Option<crate::settlement_verifier::SettlementVerifierConfig>, String> {
        Self::load_settlement_verifier(
            &self.database.lock().expect("DeFMI database lock"),
            venue_id,
            epoch,
        )
    }

    /// Pin the seven resident-node admission receipt keys through the normal
    /// DeFMI k-of-n governance path. Handoff-carried key bytes are never
    /// accepted unless they match this durable venue/epoch record.
    pub fn register_admission_committee(
        &self,
        plan: &AdmissionCommitteePlan,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(), String> {
        plan.body()?;
        if now < plan.valid_from || now > plan.valid_until {
            return Err("admission committee is not currently valid".into());
        }
        let statement = plan.statement()?;
        let database = self.database.lock().expect("DeFMI database lock");
        database.execute("BEGIN IMMEDIATE")?;
        let result = (|| {
            if let Some(existing) =
                Self::load_admission_committee(&database, &plan.venue_id, plan.epoch)?
            {
                return if existing == *plan {
                    Ok(())
                } else {
                    Err("admission committee venue and epoch were reused".into())
                };
            }
            let before_root = Self::calculate_root(&database)?;
            self.require_quorum(&statement, &before_root, approval)?;
            let node_keys = plan.node_keys.concat();
            database.execute(&format!(
                "INSERT INTO admission_committees(\
                    venue_id,epoch,operation_id,node_keys,valid_from,valid_until,statement) \
                 VALUES({},{},{},{},{},{},{})",
                blob(&plan.venue_id),
                plan.epoch,
                blob(&plan.operation_id),
                blob(&node_keys),
                plan.valid_from,
                plan.valid_until,
                blob(&statement),
            ))
        })();
        match result {
            Ok(()) => {
                database.execute("COMMIT")?;
                Ok(())
            }
            Err(error) => {
                let _ = database.execute("ROLLBACK");
                Err(error)
            }
        }
    }

    /// Register the complete fixed-population order before any lane can touch
    /// a legal-entity cap or Maker reservation. The opaque digest vector has a
    /// constant population, so covers and real RFQs occupy identical slots.
    pub fn register_admission_batch(
        &self,
        plan: &AdmissionBatchPlan,
        admission_lanes: &[Vec<zkpi_committee::order::NodeAdmissionAttestation>],
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<AdmissionBatchSnapshot, String> {
        plan.body()?;
        if now > plan.expires_at {
            return Err("admission batch has expired".into());
        }
        let statement = plan.statement()?;
        let database = self.database.lock().expect("DeFMI database lock");
        database.execute("BEGIN IMMEDIATE")?;
        let result = (|| {
            let committee = Self::load_admission_committee(&database, &plan.venue_id, plan.epoch)?
                .ok_or_else(|| {
                    "admission batch has no governance-pinned resident committee".to_string()
                })?;
            if now < committee.valid_from || now > committee.valid_until {
                return Err("admission committee is not currently valid".into());
            }
            let keys = committee.verifying_keys()?;
            let mut certified = admission_lanes
                .iter()
                .map(|lane| zkpi_committee::order::verify_admission_lane(lane, &keys))
                .collect::<Result<Vec<_>, _>>()?;
            certified.sort_by_key(|lane| lane.sequence);
            if certified.len() != plan.admission_digests.len()
                || certified.iter().enumerate().any(|(index, lane)| {
                    lane.sequence != plan.first_sequence + index as u64
                        || lane.slot != plan.slot
                        || lane.cluster_digest != plan.batch_digest
                        || lane.order_digest != plan.order_digest
                        || lane.digest(plan.venue_id, plan.epoch).ok()
                            != plan.admission_digests.get(index).copied()
                })
            {
                return Err(
                    "admission batch differs from its seven-node certified population".into(),
                );
            }
            if let Some(existing) = Self::load_admission_batch(&database, &plan.batch_id)? {
                let stored = database.query(&format!(
                    "SELECT hex(operation_id),hex(statement) FROM admission_batches WHERE batch_id={}",
                    blob(&plan.batch_id)
                ))?;
                let row = stored.first().ok_or_else(|| {
                    "idempotent admission batch disappeared during lookup".to_string()
                })?;
                if parse_hex32(
                    row[0].as_deref().unwrap_or_default(),
                    "admission operation id",
                )? != plan.operation_id
                    || parse_hex32(row[1].as_deref().unwrap_or_default(), "admission statement")?
                        != statement
                {
                    return Err("admission batch id was reused with different contents".into());
                }
                return Ok(existing);
            }
            let prior = database.query(&format!(
                "SELECT COALESCE(MAX(e.sequence),0) FROM admission_batch_entries e \
                 JOIN admission_batches b ON b.batch_id=e.batch_id \
                 WHERE b.venue_id={} AND b.epoch={}",
                blob(&plan.venue_id),
                plan.epoch,
            ))?;
            let next_sequence = prior
                .first()
                .and_then(|row| row[0].as_deref())
                .unwrap_or("0")
                .parse::<u64>()
                .map_err(|error| error.to_string())?
                .checked_add(1)
                .ok_or_else(|| "admission sequence overflowed".to_string())?;
            if plan.first_sequence != next_sequence {
                return Err("admission batch is not the next venue sequence".into());
            }
            let before_root = Self::calculate_root(&database)?;
            self.require_quorum(&statement, &before_root, approval)?;
            database.execute(&format!(
                "INSERT INTO admission_batches(\
                    batch_id,operation_id,venue_id,epoch,slot,batch_digest,order_digest,\
                    population,consumed,expires_at,statement) \
                 VALUES({},{},{},{},{},{},{},{},0,{},{})",
                blob(&plan.batch_id),
                blob(&plan.operation_id),
                blob(&plan.venue_id),
                plan.epoch,
                plan.slot,
                blob(&plan.batch_digest),
                blob(&plan.order_digest),
                plan.admission_digests.len(),
                plan.expires_at,
                blob(&statement),
            ))?;
            for (index, admission) in plan.admission_digests.iter().enumerate() {
                let sequence = plan.first_sequence + index as u64;
                database.execute(&format!(
                    "INSERT INTO admission_batch_entries(\
                        batch_id,sequence,admission_digest,consumed_by) VALUES({},{},{},{})",
                    blob(&plan.batch_id),
                    sequence,
                    blob(admission),
                    blob(&ZERO),
                ))?;
            }
            Self::load_admission_batch(&database, &plan.batch_id)?
                .ok_or_else(|| "registered admission batch was not persisted".to_string())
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

    /// Advance one opaque lane that has no product reservation. The same
    /// strict cursor is used by real reservations, so skipping or reordering a
    /// lane requires the configured quorum to sign the exact skip statement.
    pub fn advance_admission_slot(
        &self,
        advance: &AdmissionSlotAdvance,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<AdmissionBatchSnapshot, String> {
        advance.body()?;
        let statement = advance.statement()?;
        let database = self.database.lock().expect("DeFMI database lock");
        database.execute("BEGIN IMMEDIATE")?;
        let result = (|| {
            let prior = database.query(&format!(
                "SELECT hex(statement) FROM admission_operations WHERE operation_id={}",
                blob(&advance.operation_id)
            ))?;
            if let Some(row) = prior.first() {
                if parse_hex32(
                    row[0].as_deref().unwrap_or_default(),
                    "admission advance statement",
                )? != statement
                {
                    return Err("admission advance operation id was reused".into());
                }
                return Self::load_admission_batch(&database, &advance.batch_id)?
                    .ok_or_else(|| "idempotent admission advance lost its batch".to_string());
            }
            let batch = Self::load_admission_batch(&database, &advance.batch_id)?
                .ok_or_else(|| "admission advance names an unknown batch".to_string())?;
            if now > batch.expires_at {
                return Err("admission batch has expired".into());
            }
            let expected_sequence = batch
                .first_sequence
                .checked_add(batch.consumed)
                .ok_or_else(|| "admission sequence overflowed".to_string())?;
            let last_sequence = batch
                .first_sequence
                .checked_add(batch.population - 1)
                .ok_or_else(|| "admission sequence overflowed".to_string())?;
            if advance.sequence != expected_sequence || advance.sequence > last_sequence {
                return Err("admission lane is not the next fixed-population sequence".into());
            }
            let expected = database.query(&format!(
                "SELECT hex(admission_digest),hex(consumed_by) FROM admission_batch_entries \
                 WHERE batch_id={} AND sequence={}",
                blob(&advance.batch_id),
                advance.sequence,
            ))?;
            let row = expected
                .first()
                .ok_or_else(|| "admission plan omits its next sequence".to_string())?;
            if parse_hex32(
                row[0].as_deref().unwrap_or_default(),
                "planned admission digest",
            )? != advance.admission_digest
                || parse_hex32(row[1].as_deref().unwrap_or_default(), "admission consumer")? != ZERO
            {
                return Err("admission advance does not match the unconsumed planned lane".into());
            }
            let before_root = Self::calculate_root(&database)?;
            self.require_quorum(&statement, &before_root, approval)?;
            database.execute(&format!(
                "UPDATE admission_batch_entries SET consumed_by={} \
                 WHERE batch_id={} AND sequence={} AND consumed_by={};\
                 UPDATE admission_batches SET consumed={} WHERE batch_id={};\
                 INSERT INTO admission_operations(operation_id,batch_id,sequence,statement) \
                 VALUES({},{},{},{})",
                blob(&advance.operation_id),
                blob(&advance.batch_id),
                advance.sequence,
                blob(&ZERO),
                batch.consumed + 1,
                blob(&advance.batch_id),
                blob(&advance.operation_id),
                blob(&advance.batch_id),
                advance.sequence,
                blob(&statement),
            ))?;
            Self::load_admission_batch(&database, &advance.batch_id)?
                .ok_or_else(|| "advanced admission batch disappeared".to_string())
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

    pub(super) fn consume_ordered_admission(
        database: &Database,
        admission: &zkpi_committee::order::OrderedAdmission,
        operation_id: &[u8; 32],
        now: u64,
    ) -> Result<[u8; 32], String> {
        let rows = database.query(&format!(
            "SELECT hex(batch_id),\
                    (SELECT MIN(sequence) FROM admission_batch_entries \
                     WHERE admission_batch_entries.batch_id=admission_batches.batch_id),\
                    population,consumed,expires_at,hex(order_digest) FROM admission_batches \
             WHERE venue_id={} AND epoch={} AND slot={} AND batch_digest={}",
            blob(&admission.venue_id),
            admission.epoch,
            admission.slot,
            blob(&admission.batch_digest),
        ))?;
        let row = rows.first().ok_or_else(|| {
            "Taker reserve has no registered fixed-population admission batch".to_string()
        })?;
        let batch_id = parse_hex32(row[0].as_deref().unwrap_or_default(), "admission batch id")?;
        let first_sequence = row[1]
            .as_deref()
            .unwrap_or("0")
            .parse::<u64>()
            .map_err(|error| error.to_string())?;
        let population = row[2]
            .as_deref()
            .unwrap_or("0")
            .parse::<u64>()
            .map_err(|error| error.to_string())?;
        let consumed = row[3]
            .as_deref()
            .unwrap_or("0")
            .parse::<u64>()
            .map_err(|error| error.to_string())?;
        let expires_at = row[4]
            .as_deref()
            .unwrap_or("0")
            .parse::<u64>()
            .map_err(|error| error.to_string())?;
        let order_digest = parse_hex32(
            row[5].as_deref().unwrap_or_default(),
            "admission order digest",
        )?;
        let expected_sequence = first_sequence
            .checked_add(consumed)
            .ok_or_else(|| "admission sequence overflowed".to_string())?;
        let last_sequence = first_sequence
            .checked_add(population - 1)
            .ok_or_else(|| "admission sequence overflowed".to_string())?;
        if now > expires_at
            || admission.sequence != expected_sequence
            || admission.sequence > last_sequence
            || admission.order_digest != order_digest
        {
            return Err("Taker RFQ is expired or not next in the fixed-population order".into());
        }
        let admission_digest = admission.certified_digest()?;
        let expected = database.query(&format!(
            "SELECT hex(admission_digest),hex(consumed_by) FROM admission_batch_entries \
             WHERE batch_id={} AND sequence={}",
            blob(&batch_id),
            admission.sequence,
        ))?;
        let entry = expected
            .first()
            .ok_or_else(|| "registered admission batch omits the Taker sequence".to_string())?;
        if parse_hex32(
            entry[0].as_deref().unwrap_or_default(),
            "planned Taker admission digest",
        )? != admission_digest
            || parse_hex32(
                entry[1].as_deref().unwrap_or_default(),
                "planned Taker admission consumer",
            )? != ZERO
        {
            return Err("Taker RFQ does not match the next unconsumed admission lane".into());
        }
        database.execute(&format!(
            "UPDATE admission_batch_entries SET consumed_by={} \
             WHERE batch_id={} AND sequence={} AND consumed_by={};\
             UPDATE admission_batches SET consumed={} WHERE batch_id={}",
            blob(operation_id),
            blob(&batch_id),
            admission.sequence,
            blob(&ZERO),
            consumed + 1,
            blob(&batch_id),
        ))?;
        Ok(batch_id)
    }
}
