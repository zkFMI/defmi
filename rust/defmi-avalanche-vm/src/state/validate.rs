use super::*;

impl State {
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|error| error.to_string())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let mut deserializer = serde_json::Deserializer::from_slice(bytes);
        let state = Self::deserialize(&mut deserializer).map_err(|error| error.to_string())?;
        deserializer.end().map_err(|error| error.to_string())?;
        state.validate()?;
        if state.encode()? != bytes {
            return Err("consensus state is not in canonical encoding".into());
        }
        Ok(state)
    }

    pub fn validate(&self) -> Result<(), String> {
        self.optimistic
            .validate(&zkpi_committee::optimistic::ApplicationAuthentication)?;
        if let Some(policy) = &self.deployment_crypto_policy {
            policy.validate().map_err(|error| error.to_string())?;
            if policy.mode == zkfmi_crypto::mode::PqcMode::On && !self.confidential.is_empty() {
                return Err("classical confidential assets cannot enter PQC-on state".into());
            }
        }
        for (id, identity) in &self.confidential.identities {
            if *id != id_key(&identity.commitment)
                || self.assets.contains_key(id)
                || identity
                    .registry
                    .assets
                    .iter()
                    .any(|asset| !self.assets.contains_key(&id_key(asset)))
            {
                return Err(
                    "confidential identity has a wrong key, collision or unknown cohort".into(),
                );
            }
            identity.validate()?;
        }
        for id in &self.confidential.notes {
            let note = self
                .notes
                .get(id)
                .ok_or("confidential note index names an absent note")?;
            if !self
                .confidential
                .identities
                .contains_key(&id_key(&note.asset_id))
            {
                return Err("confidential note has no registered asset commitment".into());
            }
        }
        for (hold, value) in &self.confidential.reservation_values {
            let record = self
                .application_reservations
                .get(hold)
                .ok_or("confidential reserve is absent")?;
            let note_key = id_key(&record.escrow_note_id);
            if !self.confidential.notes.contains(&note_key)
                || self
                    .notes
                    .get(&note_key)
                    .is_none_or(|n| &n.value_commitment != value)
            {
                return Err("confidential reserve lost its canonical tagged escrow".into());
            }
        }
        for (hold, refund) in &self.confidential.refunds {
            let record = self
                .application_reservations
                .get(hold)
                .ok_or("confidential refund reserve is absent")?;
            let identity = self
                .confidential
                .identities
                .get(&id_key(&record.binding.asset_id))
                .ok_or("confidential refund asset identity is absent")?;
            if record.status != "active"
                || record.sequence == 0
                || record.remaining_opening.is_none()
                || !self.confidential.reservation_values.contains_key(hold)
                || refund.context == ZERO
            {
                return Err("confidential retained refund has an invalid head".into());
            }
            refund
                .conversion
                .verify(&record.remaining(), &identity.tag, &refund.context)?;
        }
        for (id, envelope) in &self.confidential.claim_assets {
            let claim = self
                .note_claims
                .get(id)
                .ok_or("confidential asset envelope has no claim")?;
            if !self
                .confidential
                .identities
                .contains_key(&id_key(&claim.asset_id))
            {
                return Err("confidential claim has no asset identity".into());
            }
            envelope
                .validate(zkfmi_crypto::sealed::SealingPurpose::NoteOpening, 64)
                .map_err(|e| e.to_string())?;
        }
        #[cfg(feature = "research-cocode")]
        {
            self.research_cocode.validate()?;
            if let Some(policy) = &self.deployment_crypto_policy {
                self.research_cocode
                    .validate_for_deployment_crypto(policy)?;
            }
        }
        #[cfg(feature = "research-pqc-notes")]
        self.research_pqc_notes
            .validate(self.deployment_crypto_policy.as_ref())?;
        if self
            .application_states
            .iter()
            .any(|(name, bytes)| name.is_empty() || bytes.is_empty())
        {
            return Err(
                "application state must have a namespace and nonempty canonical bytes".into(),
            );
        }
        if self.transition_count != self.applied_transactions.len() as u64 {
            return Err("state transition count does not match the transaction index".into());
        }
        self.cross_domain
            .validate()
            .map_err(|error| format!("invalid cross-domain state: {error}"))?;
        self.boj_liquidity
            .validate()
            .map_err(|error| format!("invalid BOJ liquidity state: {error}"))?;
        self.participant_registry
            .validate()
            .map_err(|error| format!("invalid participant registry state: {error}"))?;
        if !self.cross_domain.is_empty() && self.cross_domain_local_domain.is_none() {
            return Err("cross-domain state has no configured local domain".into());
        }
        if let Some(local_domain) = &self.cross_domain_local_domain {
            if self
                .cross_domain
                .legs
                .values()
                .any(|record| &record.prepare.local_domain != local_domain)
            {
                return Err(
                    "cross-domain leg does not belong to the configured local domain".into(),
                );
            }
        }
        for (key, committee) in &self.cross_domain_committees {
            committee
                .validate()
                .map_err(|error| format!("invalid cross-domain committee: {error}"))?;
            if key != &cross_domain_committee_key(&committee.domain.id(), committee.epoch) {
                return Err("cross-domain committee is stored under the wrong key".into());
            }
        }
        for record in self.guarantors.values() {
            let key = ed25519_dalek::VerifyingKey::from_bytes(&record.public_key)
                .map_err(|_| "invalid guarantor classical key".to_string())?;
            if key.is_weak()
                || record.pq_public_key.len() != zkfmi_crypto::suite::ML_DSA_65_PK_BYTES
            {
                return Err("guarantor state requires mandatory ML-DSA-65 enrollment; legacy snapshots require explicit migration".into());
            }
        }
        for (name, map) in [
            ("asset", self.assets.keys().collect::<Vec<_>>()),
            ("CSD issuer", self.csd_issuers.keys().collect::<Vec<_>>()),
            ("account", self.accounts.keys().collect::<Vec<_>>()),
            ("note", self.notes.keys().collect::<Vec<_>>()),
            (
                "application reserve scope",
                self.application_reserve_scopes.keys().collect::<Vec<_>>(),
            ),
            (
                "application reservation",
                self.application_reservations.keys().collect::<Vec<_>>(),
            ),
            (
                "note reservation",
                self.note_reservations.keys().collect::<Vec<_>>(),
            ),
            (
                "standing note pool",
                self.standing_note_pools.keys().collect::<Vec<_>>(),
            ),
            ("note claim", self.note_claims.keys().collect::<Vec<_>>()),
            ("guarantor", self.guarantors.keys().collect::<Vec<_>>()),
            (
                "credit facility",
                self.credit_facilities.keys().collect::<Vec<_>>(),
            ),
            ("credit hold", self.credit_holds.keys().collect::<Vec<_>>()),
            (
                "reservation binding",
                self.reservation_bindings.keys().collect::<Vec<_>>(),
            ),
            (
                "reservation escrow",
                self.reservation_escrows.keys().collect::<Vec<_>>(),
            ),
            ("nullifier", self.nullifiers.keys().collect::<Vec<_>>()),
            ("note serial", self.note_serials.keys().collect::<Vec<_>>()),
            (
                "note issuance",
                self.note_issuances.keys().collect::<Vec<_>>(),
            ),
            (
                "RFQ nullifier",
                self.rfq_nullifiers.keys().collect::<Vec<_>>(),
            ),
            ("operation", self.operations.keys().collect::<Vec<_>>()),
        ] {
            if map.iter().any(|key| !is_hex_id(key)) {
                return Err(format!("state contains a malformed {name} identifier"));
            }
        }
        for (issuer_id, record) in &self.csd_issuers {
            let issuer_id: [u8; 32] = hex::decode(issuer_id)
                .expect("validated CSD issuer identifier")
                .try_into()
                .expect("32-byte CSD issuer identifier");
            record.definition(issuer_id).body()?;
            if !matches!(record.status.as_str(), "active" | "suspended" | "revoked")
                || record
                    .permitted_asset_ids
                    .iter()
                    .any(|asset_id| !self.assets.contains_key(&id_key(asset_id)))
            {
                return Err("state contains a malformed CSD issuer".into());
            }
        }
        for (note_id, record) in &self.notes {
            let note_id: [u8; 32] = hex::decode(note_id)
                .expect("validated note identifier")
                .try_into()
                .expect("32-byte note identifier");
            record.output(note_id).validate()?;
            if !self.confidential.notes.contains(&id_key(&note_id))
                && !self
                    .assets
                    .get(&id_key(&record.asset_id))
                    .is_some_and(|asset| asset.active)
            {
                return Err("state note belongs to an inactive or unknown asset".into());
            }
        }
        for (key, scope) in &self.application_reserve_scopes {
            if key != &id_key(&scope.key()?) {
                return Err("application scope is stored under another key".into());
            }
        }
        let mut application_requests = BTreeSet::new();
        for (key, record) in &self.application_reservations {
            record.binding.validate()?;
            if self.confidential.reservation_values.contains_key(key)
                && ((record.sequence > 0 && record.status == "active")
                    != self.confidential.refunds.contains_key(key))
            {
                return Err("confidential reservation lost its retained refund".into());
            }
            let binding = &record.binding;
            let hold = self
                .credit_holds
                .get(key)
                .ok_or_else(|| "application reserve has no credit hold".to_string())?;
            let note = self
                .notes
                .get(&id_key(&record.escrow_note_id))
                .ok_or_else(|| "application reserve has no covenant note".to_string())?;
            let facility = self
                .credit_facilities
                .get(&id_key(&binding.facility_id))
                .ok_or_else(|| "application reserve has no facility".to_string())?;
            if key != &id_key(&binding.hold_id)
                || self
                    .application_reserve_scopes
                    .get(&id_key(&binding.scope.key()?))
                    != Some(&binding.scope)
                || self.reservation_bindings.contains_key(key)
                || self.note_reservations.contains_key(key)
                || hold.facility_id != binding.facility_id
                || hold.query_commitment != binding.request_commitment
                || hold.amount_commitment != record.remaining()
                || hold.expires_at != binding.valid_until
                || hold.status != record.status
                || hold.settlement_digest != record.settlement_digest
                || note.asset_id != binding.asset_id
                || note.value_commitment
                    != self
                        .confidential
                        .reservation_values
                        .get(key)
                        .copied()
                        .unwrap_or(binding.amount_commitment)
                || (self
                    .confidential
                    .notes
                    .contains(&id_key(&record.escrow_note_id))
                    != self.confidential.reservation_values.contains_key(key))
                || note.lock_id != binding.hold_id
                || facility.beneficiary_commitment != binding.entity_commitment
                || facility.rail_asset_id != binding.asset_id
                || record.proof_digest == ZERO
                || record.receipt_digest == ZERO
                || !matches!(record.status.as_str(), "active" | "consumed" | "released")
                || (record.status == "active" && record.settlement_digest != ZERO)
                || (record.status == "released" && record.settlement_digest != ZERO)
                || (record.status == "consumed"
                    && record.settlement_digest != record.head_receipt())
                || !application_requests.insert((binding.scope.key()?, binding.request_commitment))
            {
                return Err("state contains a malformed application reservation".into());
            }
            defmi::application_settlement::point(record.remaining())?;
            let custody = self
                .note_serials
                .get(&id_key(&defmi::note_chain::escrow_claim_serial(
                    record.escrow_note_id,
                    binding.hold_id,
                )));
            if record.sequence == 0 {
                if record.remaining_commitment.is_some()
                    || record.last_receipt.is_some()
                    || record.remaining_opening.is_some()
                    || record.status != "active"
                    || custody.is_some()
                {
                    return Err("initial application reserve contains a later head".into());
                }
            } else {
                if record.remaining_commitment.is_none()
                    || record.last_receipt.is_none_or(|value| value == ZERO)
                    || custody.is_none_or(|serial| {
                        serial.asset_id != binding.asset_id
                            || serial.ring_root != record.escrow_note_id
                    })
                    || !self
                        .operations
                        .values()
                        .any(|statement| *statement == record.head_receipt())
                    || (record.status == "active") != record.remaining_opening.is_some()
                {
                    return Err("advanced application reserve lost its custody or head".into());
                }
                if let Some(opening) = &record.remaining_opening {
                    opening.domain()?;
                    if self
                        .nullifiers
                        .get(&id_key(&opening.claim_context))
                        .is_none_or(|nullifier| nullifier.statement != record.head_receipt())
                    {
                        return Err(
                            "application remainder lost its authorized claim context".into()
                        );
                    }
                }
            }
        }
        for (hold_id, record) in &self.note_reservations {
            let expected_lock_id: [u8; 32] = hex::decode(hold_id)
                .expect("validated hold identifier")
                .try_into()
                .expect("32-byte hold identifier");
            let note = self
                .notes
                .get(&id_key(&record.escrow_note_id))
                .ok_or_else(|| "note reservation has no escrow note".to_string())?;
            if !self.credit_holds.contains_key(hold_id)
                || !self.reservation_bindings.contains_key(hold_id)
                || note.asset_id != record.asset_id
                || note.value_commitment != record.amount_commitment
                || note.lock_id != expected_lock_id
                || record.proof_digest == ZERO
                || record.delegation_digest == ZERO
                || !matches!(record.status.as_str(), "active" | "consumed" | "released")
            {
                return Err("state contains a malformed note reservation".into());
            }
        }
        for (pool_id, record) in &self.standing_note_pools {
            let pool_id: [u8; 32] = hex::decode(pool_id)
                .expect("validated standing note pool identifier")
                .try_into()
                .expect("32-byte standing note pool identifier");
            let note = self
                .notes
                .get(&id_key(&record.current_pool_note_id))
                .ok_or_else(|| "standing note pool has no current covenant note".to_string())?;
            if pool_id
                != standing_note_pool_id(
                    record.entity_commitment,
                    record.policy_digest,
                    record.mandate_digest,
                    record.asset_id,
                    record.direction,
                )?
                || record.delegation_digest
                    != standing_note_pool_delegation_digest(
                        pool_id,
                        record.venue_id,
                        record.defmi_id,
                        record.committee_epoch,
                        record.valid_until,
                    )?
                || [
                    record.venue_id,
                    record.defmi_id,
                    record.maximum_amount_commitment,
                    record.statement,
                ]
                .contains(&ZERO)
                || !matches!(record.direction, 1 | 2)
                || record.committee_epoch == 0
                || record.valid_until == 0
                || record.status != "active"
                || note.asset_id != record.asset_id
                || note.lock_id != pool_id
            {
                return Err("state contains a malformed standing note pool".into());
            }
        }
        let mut claim_key_fingerprints = BTreeSet::new();
        for (claim_id, record) in &self.note_claims {
            if self
                .confidential
                .identities
                .contains_key(&id_key(&record.asset_id))
                != self.confidential.claim_assets.contains_key(claim_id)
            {
                return Err("confidential claim lost its encrypted asset opening".into());
            }
            let claim_id: [u8; 32] = hex::decode(claim_id)
                .expect("validated note claim identifier")
                .try_into()
                .expect("32-byte note claim identifier");
            record.claim(claim_id)?.validate()?;
            if !self
                .credit_holds
                .contains_key(&id_key(&record.source_hold_id))
                || record.settlement_digest == ZERO
                || !matches!(record.status.as_str(), "active" | "materialized")
                || (record.status == "active" && record.materialization != ZERO)
                || (record.status == "materialized" && record.materialization == ZERO)
                || !claim_key_fingerprints.insert(record.authorization.key_fingerprint)
            {
                return Err("state contains a malformed note claim".into());
            }
        }
        if self.note_serials.values().any(|record| {
            record.deadline == 0
                || record.asset_id == ZERO
                || record.ring_root == ZERO
                || record.statement == ZERO
        }) || self
            .note_issuances
            .values()
            .any(|statement| *statement == ZERO)
        {
            return Err("state contains a malformed note serial or issuance".into());
        }
        let mut reserve_nullifiers = BTreeSet::new();
        let mut taker_rfq_nullifiers = BTreeSet::new();
        let mut admission_tickets = BTreeSet::new();
        let mut admission_receipts = BTreeSet::new();
        let mut admission_sequences = BTreeSet::new();
        for (hold_id, binding) in &self.reservation_bindings {
            let hold = self
                .credit_holds
                .get(hold_id)
                .ok_or_else(|| "reservation binding has no credit hold".to_string())?;
            if binding.entity_commitment == ZERO
                || binding.asset_id == ZERO
                || !matches!(binding.direction, 1 | 2)
                || binding.authorization_digest == ZERO
                || binding.mandate_digest == ZERO
                || binding.typed_reserve_digest == ZERO
                || binding.reserve_nullifier == ZERO
                || binding.asset_link_proof_digest == ZERO
                || binding.receipt_digest == ZERO
                || hold.query_commitment != binding.authorization_digest
                || !reserve_nullifiers.insert(binding.reserve_nullifier)
            {
                return Err("state contains a malformed or repeated reservation binding".into());
            }
            match binding.role.as_str() {
                "maker"
                    if binding.policy_version != 0
                        && binding.limit_price_commitment == ZERO
                        && binding.rfq_nullifier == ZERO
                        && binding.admission_ticket_id == ZERO
                        && binding.admission_slot == 0
                        && binding.admission_receipt_digest == ZERO
                        && binding.admission_epoch == 0
                        && binding.admission_sequence == 0
                        && binding.admission_batch_id == ZERO => {}
                "taker"
                    if binding.policy_version == 0
                        && binding.limit_price_commitment != ZERO
                        && CompressedRistretto(binding.limit_price_commitment)
                            .decompress()
                            .is_some()
                        && binding.rfq_nullifier != ZERO
                        && binding.admission_ticket_id != ZERO
                        && binding.admission_receipt_digest != ZERO
                        && binding.admission_epoch != 0
                        && binding.admission_sequence != 0
                        && binding.admission_batch_id != ZERO
                        && taker_rfq_nullifiers.insert(binding.rfq_nullifier)
                        && admission_tickets.insert(binding.admission_ticket_id)
                        && admission_receipts.insert(binding.admission_receipt_digest)
                        && admission_sequences
                            .insert((binding.admission_batch_id, binding.admission_sequence)) => {}
                _ => return Err("reservation role and scope disagree".into()),
            }
        }
        for (hold_id, escrow) in &self.reservation_escrows {
            if !self.reservation_bindings.contains_key(hold_id)
                || escrow.source_handle == ZERO
                || escrow.escrow_handle == ZERO
                || escrow.source_handle == escrow.escrow_handle
                || escrow.asset_id == ZERO
                || escrow.amount_commitment == ZERO
                || escrow.proof_digest == ZERO
                || !matches!(escrow.status.as_str(), "active" | "consumed" | "released")
            {
                return Err("state contains a malformed reservation escrow".into());
            }
        }
        for (key, committee) in &self.admission_committees {
            if *key != admission_committee_key(&committee.venue_id, committee.epoch)
                || committee.venue_id == ZERO
                || committee.epoch == 0
                || committee.valid_from == 0
                || committee.valid_until < committee.valid_from
                || committee.statement == ZERO
                || committee.node_keys.len() != zkpi_committee::order::COMMITTEE_NODES
                || committee.node_keys.contains(&ZERO)
                || committee.node_keys.iter().collect::<BTreeSet<_>>().len()
                    != committee.node_keys.len()
                || committee.node_keys.iter().any(|node| {
                    zkpi_committee::application_crypto::VerifyingKey::from_bytes(node).is_err()
                })
            {
                return Err("state contains a malformed admission committee".into());
            }
        }
        let mut scopes = BTreeSet::new();
        for (batch_id, batch) in &self.admission_batches {
            if !is_hex_id(batch_id)
                || batch.venue_id == ZERO
                || batch.epoch == 0
                || batch.batch_digest == ZERO
                || batch.order_digest == ZERO
                || batch.population == 0
                || batch.population > 4096
                || batch.consumed > batch.population
                || batch.expires_at == 0
                || batch.statement == ZERO
                || !scopes.insert((batch.venue_id, batch.epoch, batch.slot, batch.batch_digest))
            {
                return Err("state contains a malformed or duplicate admission batch".into());
            }
            let batch_id_bytes: [u8; 32] = hex::decode(batch_id)
                .expect("validated batch identifier")
                .try_into()
                .expect("32-byte batch identifier");
            let mut entries = self
                .admission_entries
                .values()
                .filter(|entry| entry.batch_id == batch_id_bytes)
                .collect::<Vec<_>>();
            entries.sort_by_key(|entry| entry.sequence);
            if entries.len() != batch.population as usize {
                return Err("admission batch omits a planned lane".into());
            }
            let first_sequence = entries
                .first()
                .map(|entry| entry.sequence)
                .ok_or_else(|| "admission batch has no planned lanes".to_string())?;
            for (index, entry) in entries.into_iter().enumerate() {
                let sequence = first_sequence + index as u64;
                if entry.batch_id != batch_id_bytes
                    || entry.sequence != sequence
                    || entry.admission_digest == ZERO
                    || (index < batch.consumed as usize && entry.consumed_by == ZERO)
                    || (index >= batch.consumed as usize && entry.consumed_by != ZERO)
                {
                    return Err("admission batch cursor and entries disagree".into());
                }
            }
        }
        if self.admission_entries.iter().any(|(key, entry)| {
            *key != admission_entry_key(&entry.batch_id, entry.sequence)
                || self
                    .admission_batches
                    .get(&id_key(&entry.batch_id))
                    .is_none_or(|_| entry.sequence == 0)
        }) {
            return Err("state contains an orphaned admission entry".into());
        }
        for (key, record) in &self.settlement_verifiers {
            let config = defmi::settlement_verifier::SettlementVerifierConfig {
                venue_id: record.venue_id,
                defmi_id: record.defmi_id,
                epoch: record.epoch,
                quote_registry_digest: record.quote_registry_digest,
                quote_eligibility_bits: record.quote_eligibility_bits,
                quote_span_bits: record.quote_span_bits,
                amount_bits: record.amount_bits,
                price_bits: record.price_bits,
                max_horizon: record.max_horizon,
                frost_public_package: record.frost_public_package.clone(),
                pq_committee: record.pq_committee.clone(),
                valid_from: record.valid_from,
                valid_until: record.valid_until,
            };
            if *key != id_key(&config.key()) || config.statement()? != record.statement {
                return Err("state contains a malformed settlement verifier".into());
            }
        }
        Ok(())
    }
}
