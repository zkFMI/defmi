use super::*;

impl State {
    pub fn apply(
        &mut self,
        bytes: &[u8],
        authorizer: &QuorumAuthorizer,
        timestamp: u64,
    ) -> Result<TransitionReceipt, String> {
        self.apply_with_application(
            bytes,
            authorizer,
            timestamp,
            &crate::application::NoApplications,
        )
    }

    pub fn apply_with_application(
        &mut self,
        bytes: &[u8],
        authorizer: &QuorumAuthorizer,
        timestamp: u64,
        application: &dyn crate::application::ApplicationRuntime,
    ) -> Result<TransitionReceipt, String> {
        self.apply_with_application_at_height(bytes, authorizer, timestamp, 0, application)
    }

    pub fn apply_with_application_at_height(
        &mut self,
        bytes: &[u8],
        authorizer: &QuorumAuthorizer,
        timestamp: u64,
        block_height: u64,
        application: &dyn crate::application::ApplicationRuntime,
    ) -> Result<TransitionReceipt, String> {
        if self.deployment_crypto_policy.as_ref() != authorizer.deployment_crypto_policy() {
            return Err("state deployment crypto policy differs from governance authority".into());
        }
        crate::application::validate_host_state(application, self)?;
        let transaction = TransactionEnvelope::decode(bytes)?;
        let transaction_id = transaction.id()?;
        if self.applied_transactions.contains(&transaction_id.0) {
            return Err(format!("transaction {transaction_id} was already applied"));
        }
        let before_root = self.root();
        let mut next = self.clone();
        let statement = execution::execute(
            &mut next,
            &transaction,
            authorizer,
            timestamp,
            block_height,
            transaction_id.0,
            before_root,
            application,
        )?;
        next.applied_transactions.insert(transaction_id.0);
        next.transition_count = next
            .transition_count
            .checked_add(1)
            .ok_or_else(|| "state transition counter overflow".to_string())?;
        next.validate()?;
        crate::application::validate_host_state(application, &next)?;
        application.validate_transition(self, &next)?;
        let after_root = next.root();
        *self = next;
        Ok(TransitionReceipt {
            transaction_id,
            statement,
            before_root,
            after_root,
        })
    }

    pub fn root(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(STATE_DOMAIN);
        // The dispute lifecycle and escrow are consensus state. Preserve the
        // established root for networks that have never enabled this mode.
        if !self.optimistic.is_empty() {
            hash.update(b"optimistic-execution:v1");
            let encoded = serde_json::to_vec(&self.optimistic)
                .expect("validated optimistic state serializes");
            hash.update((encoded.len() as u64).to_be_bytes());
            hash.update(encoded);
        }
        if !self.confidential.is_empty() {
            hash.update(b"confidential-assets:v1");
            let encoded = serde_json::to_vec(&self.confidential)
                .expect("validated confidential state serializes");
            hash.update((encoded.len() as u64).to_be_bytes());
            hash.update(encoded);
        }
        if let Some(policy) = &self.deployment_crypto_policy {
            hash.update(b"deployment-crypto-policy:v1");
            let policy = policy
                .encode()
                .expect("validated deployment crypto policy encodes");
            hash.update((policy.len() as u64).to_be_bytes());
            hash.update(policy);
        }
        // Keep the established empty-genesis root. Nonempty note state commits
        // the new scheme; missing/legacy scheme markers fail deserialization.
        if !self.notes.is_empty() || !self.note_serials.is_empty() {
            hash.update(b"native-note-protocol:triptych-v2");
        }
        if !self.application_reserve_scopes.is_empty() {
            hash.update(b"application-reserve-scopes:v1");
            let encoded = serde_json::to_vec(&self.application_reserve_scopes)
                .expect("validated scopes serialize");
            hash.update((encoded.len() as u64).to_be_bytes());
            hash.update(encoded);
        }
        if !self.application_reservations.is_empty() {
            hash.update(b"application-reservations:v1");
            let encoded = serde_json::to_vec(&self.application_reservations)
                .expect("validated reservations serialize");
            hash.update((encoded.len() as u64).to_be_bytes());
            hash.update(encoded);
        }
        if !self.application_states.is_empty() {
            hash.update(b"application-state:v1");
            let encoded =
                serde_json::to_vec(&self.application_states).expect("application state serializes");
            hash.update((encoded.len() as u64).to_be_bytes());
            hash.update(encoded);
        }
        #[cfg(feature = "research-cocode")]
        if !self.research_cocode.is_empty() {
            hash.update(b"research-cocode:v1");
            hash.update(self.research_cocode.root_digest());
        }
        #[cfg(feature = "research-pqc-notes")]
        if !self.research_pqc_notes.is_empty() {
            hash.update(b"research-pqc-notes:v1");
            hash.update(self.research_pqc_notes.root_digest());
        }
        for (asset_id, record) in &self.assets {
            hash.update(
                serde_json::to_vec(&json!([
                    asset_id,
                    record.code,
                    record.kind,
                    record.decimals,
                    hex::encode(record.terms_digest),
                    u8::from(record.active),
                ]))
                .expect("state asset row is serializable"),
            );
        }
        for (issuer_id, record) in &self.csd_issuers {
            hash.update(
                serde_json::to_vec(&json!([
                    issuer_id,
                    record.code,
                    record.jurisdiction,
                    hex::encode(record.operator_entity_commitment),
                    hex::encode(record.public_key),
                    hex::encode(&record.pq_public_key),
                    record
                        .permitted_asset_ids
                        .iter()
                        .map(hex::encode)
                        .collect::<Vec<_>>(),
                    hex::encode(record.policy_digest),
                    record.valid_from,
                    record.valid_until,
                    record.status,
                    record.sequence,
                ]))
                .expect("state CSD issuer row is serializable"),
            );
        }
        for (handle, record) in &self.accounts {
            hash.update(hex::decode(handle).expect("validated account identifier"));
            hash.update(record.asset_id);
            hash.update(record.commitment);
            hash.update(record.sequence.to_be_bytes());
        }
        for (note_id, record) in &self.notes {
            hash.update(b"DEFMI:NOTE:SEALED-PAYLOAD:v3");
            hash.update(record.encrypted_opening.binding_bytes());
            hash.update(hex::decode(note_id).expect("validated note identifier"));
            for field in [
                record.asset_id,
                record.one_time,
                record.value_commitment,
                record.ephemeral,
                record.lock_id,
            ] {
                hash.update(field);
            }
        }
        for (hold_id, record) in &self.note_reservations {
            hash.update(hex::decode(hold_id).expect("validated note reservation identifier"));
            for field in [
                record.escrow_note_id,
                record.asset_id,
                record.amount_commitment,
                record.proof_digest,
                record.delegation_digest,
                record.settlement_digest,
            ] {
                hash.update(field);
            }
            hash.update((record.status.len() as u16).to_be_bytes());
            hash.update(record.status.as_bytes());
        }
        for (pool_id, record) in &self.standing_note_pools {
            hash.update(hex::decode(pool_id).expect("validated standing note pool identifier"));
            for field in [
                record.venue_id,
                record.defmi_id,
                record.entity_commitment,
                record.policy_digest,
                record.mandate_digest,
                record.asset_id,
                record.maximum_amount_commitment,
                record.current_pool_note_id,
                record.delegation_digest,
                record.statement,
            ] {
                hash.update(field);
            }
            hash.update([record.direction]);
            hash.update(record.committee_epoch.to_be_bytes());
            hash.update(record.valid_until.to_be_bytes());
            hash.update(record.sequence.to_be_bytes());
            hash.update((record.status.len() as u16).to_be_bytes());
            hash.update(record.status.as_bytes());
        }
        for (claim_id, record) in &self.note_claims {
            hash.update(hex::decode(claim_id).expect("validated note claim identifier"));
            for field in [
                record.asset_id,
                record.value_commitment,
                record.recipient_commitment,
                record.authorization.key_record_commitment,
                record.authorization.key_fingerprint,
                record.source_hold_id,
                record.settlement_digest,
                record.materialization,
            ] {
                hash.update(field);
            }
            hash.update(record.kind.as_bytes());
            hash.update(record.status.as_bytes());
        }
        for (guarantor_id, record) in &self.guarantors {
            hash.update(
                serde_json::to_vec(&json!([
                    guarantor_id,
                    record.kind,
                    record.name,
                    hex::encode(record.public_key),
                    hex::encode(record.risk_policy_digest),
                    hex::encode(&record.pq_public_key),
                    u8::from(record.active),
                ]))
                .expect("state guarantor row is serializable"),
            );
        }
        for (facility_id, record) in &self.credit_facilities {
            hash.update(hex::decode(facility_id).expect("validated facility identifier"));
            for field in [
                record.guarantor_id,
                record.beneficiary_commitment,
                record.rail_asset_id,
                record.cap_commitment,
                record.available_commitment,
                record.held_commitment,
                record.outstanding_commitment,
                record.overlimit_commitment,
                record.collateral_commitment,
                record.risk_policy_digest,
            ] {
                hash.update(field);
            }
            hash.update(record.valid_from.to_be_bytes());
            hash.update(record.valid_until.to_be_bytes());
            hash.update((record.status.len() as u16).to_be_bytes());
            hash.update(record.status.as_bytes());
            hash.update(record.sequence.to_be_bytes());
        }
        for (hold_id, record) in &self.credit_holds {
            hash.update(hex::decode(hold_id).expect("validated hold identifier"));
            hash.update(record.facility_id);
            hash.update(record.query_commitment);
            hash.update(record.amount_commitment);
            hash.update(record.expires_at.to_be_bytes());
            hash.update((record.status.len() as u16).to_be_bytes());
            hash.update(record.status.as_bytes());
            hash.update(record.settlement_digest);
            hash.update(record.created_sequence.to_be_bytes());
            hash.update(record.updated_sequence.to_be_bytes());
        }
        for (hold_id, record) in &self.reservation_bindings {
            hash.update(hex::decode(hold_id).expect("validated reservation identifier"));
            hash.update((record.role.len() as u16).to_be_bytes());
            hash.update(record.role.as_bytes());
            hash.update(record.entity_commitment);
            hash.update(record.asset_id);
            hash.update(u64::from(record.direction).to_be_bytes());
            for field in [
                record.authorization_digest,
                record.mandate_digest,
                record.typed_reserve_digest,
                record.reserve_nullifier,
                record.asset_link_proof_digest,
                record.limit_price_commitment,
                record.rfq_nullifier,
            ] {
                hash.update(field);
            }
            hash.update(record.policy_version.to_be_bytes());
            hash.update(record.admission_ticket_id);
            hash.update(record.admission_slot.to_be_bytes());
            hash.update(record.admission_receipt_digest);
            hash.update(record.admission_epoch.to_be_bytes());
            hash.update(record.admission_sequence.to_be_bytes());
            hash.update(record.admission_batch_id);
            hash.update(record.receipt_digest);
        }
        for (hold_id, record) in &self.reservation_escrows {
            hash.update(hex::decode(hold_id).expect("validated reservation escrow identifier"));
            for field in [
                record.source_handle,
                record.escrow_handle,
                record.asset_id,
                record.amount_commitment,
                record.source_before_commitment,
                record.source_after_commitment,
            ] {
                hash.update(field);
            }
            hash.update(record.source_before_sequence.to_be_bytes());
            hash.update(record.proof_digest);
            hash.update((record.status.len() as u16).to_be_bytes());
            hash.update(record.status.as_bytes());
            hash.update(record.settlement_digest);
        }
        for (nullifier, record) in &self.nullifiers {
            hash.update(hex::decode(nullifier).expect("validated nullifier identifier"));
            hash.update(record.deadline.to_be_bytes());
            hash.update(record.statement);
        }
        for (serial, record) in &self.note_serials {
            hash.update(hex::decode(serial).expect("validated note serial"));
            hash.update(record.deadline.to_be_bytes());
            hash.update(record.asset_id);
            hash.update(record.ring_root);
            hash.update(record.statement);
        }
        for (nonce, statement) in &self.note_issuances {
            hash.update(hex::decode(nonce).expect("validated note issuance nonce"));
            hash.update(statement);
        }
        for (rfq_nullifier, statement) in &self.rfq_nullifiers {
            hash.update(hex::decode(rfq_nullifier).expect("validated RFQ nullifier"));
            hash.update(statement);
        }
        for record in self.admission_committees.values() {
            hash.update(record.venue_id);
            hash.update(record.epoch.to_be_bytes());
            for node_key in &record.node_keys {
                hash.update(node_key);
            }
            hash.update(record.valid_from.to_be_bytes());
            hash.update(record.valid_until.to_be_bytes());
            hash.update(record.statement);
        }
        for (batch_id, record) in &self.admission_batches {
            hash.update(hex::decode(batch_id).expect("validated admission batch identifier"));
            hash.update(record.venue_id);
            hash.update(record.batch_digest);
            hash.update(record.order_digest);
            hash.update(record.epoch.to_be_bytes());
            hash.update(record.slot.to_be_bytes());
            hash.update(record.population.to_be_bytes());
            hash.update(record.consumed.to_be_bytes());
            hash.update(record.expires_at.to_be_bytes());
            hash.update(record.statement);
        }
        for record in self.admission_entries.values() {
            hash.update(record.batch_id);
            hash.update(record.sequence.to_be_bytes());
            hash.update(record.admission_digest);
            hash.update(record.consumed_by);
        }
        for record in self.settlement_verifiers.values() {
            hash.update(record.venue_id);
            hash.update(record.defmi_id);
            hash.update(record.epoch.to_be_bytes());
            hash.update(record.quote_registry_digest);
            hash.update(record.quote_eligibility_bits.to_be_bytes());
            hash.update(record.quote_span_bits.to_be_bytes());
            hash.update(record.amount_bits.to_be_bytes());
            hash.update(record.price_bits.to_be_bytes());
            hash.update(record.max_horizon.to_be_bytes());
            hash.update((record.frost_public_package.len() as u64).to_be_bytes());
            hash.update(&record.frost_public_package);
            hash.update(
                record
                    .pq_committee
                    .digest()
                    .expect("validated PQ committee"),
            );
            hash.update(record.valid_from.to_be_bytes());
            hash.update(record.valid_until.to_be_bytes());
            hash.update(record.statement);
        }
        for (operation, statement) in &self.operations {
            hash.update(hex::decode(operation).expect("validated operation identifier"));
            hash.update(statement);
        }
        if !self.cross_domain.is_empty() {
            hash.update(b"cross-domain-book:v1");
            let encoded = serde_json::to_vec(&self.cross_domain)
                .expect("validated cross-domain state is serializable");
            hash.update((encoded.len() as u64).to_be_bytes());
            hash.update(encoded);
        }
        if let Some(domain) = &self.cross_domain_local_domain {
            hash.update(b"cross-domain-local:v1");
            let encoded = serde_json::to_vec(domain)
                .expect("validated cross-domain local domain is serializable");
            hash.update((encoded.len() as u64).to_be_bytes());
            hash.update(encoded);
        }
        for (key, committee) in &self.cross_domain_committees {
            hash.update(b"cross-domain-committee:v2");
            hash.update((key.len() as u64).to_be_bytes());
            hash.update(key.as_bytes());
            let encoded = serde_json::to_vec(committee)
                .expect("validated cross-domain committee is serializable");
            hash.update((encoded.len() as u64).to_be_bytes());
            hash.update(encoded);
        }
        if !self.boj_liquidity.is_empty() {
            hash.update(b"boj-liquidity-book:v1");
            let encoded = serde_json::to_vec(&self.boj_liquidity)
                .expect("validated BOJ liquidity state is serializable");
            hash.update((encoded.len() as u64).to_be_bytes());
            hash.update(encoded);
        }
        if !self.participant_registry.is_empty() {
            hash.update(b"participant-registry:v1");
            let encoded = serde_json::to_vec(&self.participant_registry)
                .expect("validated participant registry state is serializable");
            hash.update((encoded.len() as u64).to_be_bytes());
            hash.update(encoded);
        }
        hash.finalize().into()
    }
}
