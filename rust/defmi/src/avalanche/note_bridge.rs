use super::*;

/// Avalanche-authoritative bridge for the account-free note rail.
///
/// Unlike the legacy account projection, the canonical note set lives on the
/// L1 itself. Governance-authorized calls check their k-of-n approval locally.
/// Application fills/releases carry their own canonical-parent-bound authority,
/// which every VM verifies. Both paths submit the exact authorized bytes and
/// check the accepted transition receipt, including when retrying after a crash.
pub struct AvalancheNoteBridge<'a, C: AvalancheClient> {
    pub authorizer: &'a QuorumAuthorizer,
    pub client: &'a C,
}

impl<'a, C: AvalancheClient> AvalancheNoteBridge<'a, C> {
    pub const fn new(authorizer: &'a QuorumAuthorizer, client: &'a C) -> Self {
        Self { authorizer, client }
    }

    pub fn credit_facility(
        &self,
        facility_id: [u8; 32],
    ) -> Result<CanonicalCreditFacility, String> {
        let snapshot = self.client.credit_facility_snapshot(facility_id)?;
        if snapshot.facility.facility_id != facility_id {
            return Err("Avalanche returned a different credit facility".into());
        }
        Ok(snapshot)
    }

    pub fn csd_issuer(&self, issuer_id: [u8; 32]) -> Result<CanonicalCsdIssuer, String> {
        let snapshot = self.client.csd_issuer_snapshot(issuer_id)?;
        if snapshot.definition.issuer_id != issuer_id {
            return Err("Avalanche returned a different CSD issuer".into());
        }
        Ok(snapshot)
    }

    pub fn credit_hold(&self, hold_id: [u8; 32]) -> Result<CanonicalCreditHold, String> {
        let snapshot = self.client.credit_hold_snapshot(hold_id)?;
        if snapshot.hold_id != hold_id {
            return Err("Avalanche returned a different credit hold".into());
        }
        Ok(snapshot)
    }

    pub fn note(&self, note_id: [u8; 32]) -> Result<CanonicalNote, String> {
        let snapshot = self.client.note_snapshot(note_id)?;
        if snapshot.output.note_id != note_id {
            return Err("Avalanche returned a different confidential note".into());
        }
        Ok(snapshot)
    }

    pub fn note_serial(&self, serial_point: [u8; 32]) -> Result<CanonicalNoteSerial, String> {
        let snapshot = self.client.note_serial_snapshot(serial_point)?;
        if snapshot.serial_point != serial_point {
            return Err("Avalanche returned a different confidential-note serial".into());
        }
        Ok(snapshot)
    }

    pub fn note_reservation(&self, hold_id: [u8; 32]) -> Result<CanonicalNoteReservation, String> {
        let snapshot = self.client.note_reservation_snapshot(hold_id)?;
        if snapshot.hold_id != hold_id {
            return Err("Avalanche returned a different anonymous reservation".into());
        }
        Ok(snapshot)
    }

    pub fn standing_note_pool(
        &self,
        pool_id: [u8; 32],
    ) -> Result<CanonicalStandingNotePool, String> {
        let snapshot = self.client.standing_note_pool_snapshot(pool_id)?;
        if snapshot.pool_id != pool_id || self.client.state_root()? != snapshot.state_root {
            return Err("canonical standing note pool is stale or names another pool".into());
        }
        Ok(snapshot)
    }

    pub fn note_claim(&self, claim_id: [u8; 32]) -> Result<CanonicalNoteClaim, String> {
        let snapshot = self.client.note_claim_snapshot(claim_id)?;
        if snapshot.claim_id != claim_id {
            return Err("Avalanche returned a different confidential note claim".into());
        }
        Ok(snapshot)
    }

    /// Read a complete, bounded anonymity pool from one immutable L1 root.
    /// If any RFQ or settlement is accepted between pages, the operation fails
    /// closed and the wallet restarts from the new root; it never constructs a
    /// proof over a mixture of two canonical states.
    pub fn note_pool(
        &self,
        asset_id: [u8; 32],
        maximum: usize,
    ) -> Result<([u8; 32], Vec<NoteOutput>), String> {
        if asset_id == [0; 32] || maximum == 0 || maximum > 16_384 {
            return Err("canonical note pool request is outside product bounds".into());
        }
        let mut root = None;
        let mut after = None;
        let mut notes = Vec::new();
        loop {
            let remaining = maximum.saturating_sub(notes.len());
            if remaining == 0 {
                return Err("canonical note pool exceeded the configured bound".into());
            }
            let page = self
                .client
                .note_page(asset_id, after, remaining.min(256) as u32)?;
            match root {
                None => root = Some(page.state_root),
                Some(expected) if expected != page.state_root => {
                    return Err("canonical note pool changed while it was being read".into())
                }
                Some(_) => {}
            }
            if page.notes.iter().any(|note| note.asset_id != asset_id) {
                return Err("canonical note page crossed asset rails".into());
            }
            notes.extend(page.notes);
            let Some(next) = page.next else {
                break;
            };
            if after == Some(next) {
                return Err("canonical note pagination cursor did not advance".into());
            }
            after = Some(next);
        }
        let root =
            root.ok_or_else(|| "canonical note endpoint returned no state root".to_string())?;
        if self.client.state_root()? != root {
            return Err("canonical note pool became stale before proof construction".into());
        }
        Ok((root, notes))
    }

    pub fn note_ledger(
        &self,
        asset_id: [u8; 32],
        key: Pedersen,
        bits: usize,
        maximum: usize,
    ) -> Result<([u8; 32], NoteLedger, Vec<NoteOutput>), String> {
        let (root, outputs) = self.note_pool(asset_id, maximum)?;
        let mut ledger = NoteLedger::new(key, bits);
        for output in &outputs {
            ledger.add(output.to_note()?);
        }
        Ok((root, ledger, outputs))
    }

    fn submit<F>(
        &self,
        statement: [u8; 32],
        approval: &QuorumApproval,
        issue: F,
    ) -> Result<AcceptedTransition, String>
    where
        F: FnOnce(&C, &QuorumApproval, [u8; 32]) -> Result<String, String>,
    {
        let before = approval.before_root;
        if !self.authorizer.verify_now(&statement, &before, approval) {
            return Err(
                "the note transition approval is invalid or names another statement".into(),
            );
        }
        // Always submit the exact approved pre-state. The VM first checks
        // whether this exact transaction was already accepted and returns its
        // existing ID before comparing the current root. Consequently a crash
        // after consensus but before the client persisted the receipt can be
        // retried byte-for-byte, while a different transaction signed over a
        // stale root still fails closed.
        let transaction = issue(self.client, approval, before)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        if accepted.statement != statement || accepted.before_root != before {
            return Err("Avalanche accepted a different note transition or pre-state".into());
        }
        Ok(accepted)
    }

    pub fn register_asset(
        &self,
        asset: &AssetDefinition,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let statement = asset.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_asset(asset, approval, before)
        })
    }

    pub fn register_csd_issuer(
        &self,
        issuer: &CsdIssuerDefinition,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let statement = issuer.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_csd_issuer(issuer, approval, before)
        })
    }

    pub fn control_csd_issuer(
        &self,
        control: &CsdIssuerControl,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let statement = control.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_csd_issuer_control(control, approval, before)
        })
    }

    pub fn register_guarantor(
        &self,
        guarantor: &GuarantorDefinition,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let statement = guarantor.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_guarantor(guarantor, approval, before)
        })
    }

    pub fn grant_credit_facility(
        &self,
        grant: &CreditFacilityGrant,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let statement = grant.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_credit_grant(grant, approval, before)
        })
    }

    pub fn register_admission_committee(
        &self,
        plan: &AdmissionCommitteePlan,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let statement = plan.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_admission_committee(plan, approval, before)
        })
    }

    pub fn register_settlement_verifier(
        &self,
        config: &SettlementVerifierConfig,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let statement = config.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_settlement_verifier(config, approval, before)
        })
    }

    pub fn register_admission_batch(
        &self,
        plan: &AdmissionBatchPlan,
        lanes: &[Vec<NodeAdmissionAttestation>],
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let statement = plan.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_admission_batch(plan, lanes, approval, before)
        })
    }

    pub fn advance_admission(
        &self,
        advance: &AdmissionSlotAdvance,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let statement = advance.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_admission_advance(advance, approval, before)
        })
    }

    pub fn control_credit_facility(
        &self,
        control: &CreditFacilityControl,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let statement = control.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_credit_control(control, approval, before)
        })
    }

    pub fn amend_credit_facility(
        &self,
        amendment: &CreditFacilityAmendment,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let statement = amendment.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_credit_amendment(amendment, approval, before)
        })
    }

    pub fn issue_note(
        &self,
        issuance: &NoteIssuance,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let statement = issuance.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_note(issuance, approval, before)
        })
    }

    pub fn materialize_note_claim(
        &self,
        materialization: &NoteClaimMaterialization,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let statement = materialization.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_note_claim_materialization(materialization, approval, before)
        })
    }

    pub fn register_standing_note_pool(
        &self,
        registration: &StandingNotePoolRegistration,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let statement = registration.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_standing_note_pool(registration, approval, before)
        })
    }

    pub fn allocate_standing_note_pool(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
        allocation: &StandingNotePoolAllocation,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        if allocation.statement(transition, authorization)? != authorization.escrow_digest {
            return Err("standing allocation differs from the reservation authorization".into());
        }
        let statement = authorization.statement(transition)?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_standing_note_pool_allocation(
                transition,
                authorization,
                allocation,
                approval,
                before,
            )
        })
    }

    pub fn preview_standing_note_pool_allocation(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
        allocation: &StandingNotePoolAllocation,
        approval: &QuorumApproval,
    ) -> Result<StandingNotePoolAllocationPreview, String> {
        if allocation.statement(transition, authorization)? != authorization.escrow_digest {
            return Err("standing allocation differs from the reservation authorization".into());
        }
        let statement = authorization.statement(transition)?;
        if !self
            .authorizer
            .verify_now(&statement, &approval.before_root, approval)
        {
            return Err("standing allocation preview has an invalid approval".into());
        }
        let preview = self.client.preview_standing_note_pool_allocation(
            transition,
            authorization,
            allocation,
            approval,
            approval.before_root,
        )?;
        if preview.before_state_root != approval.before_root
            || preview.statement != statement
            || preview.pool_id != allocation.pool_id
            || preview.current_pool_note_id != allocation.remainder_note.note_id
            || preview.pool_sequence != allocation.expected_pool_sequence.saturating_add(1)
            || preview.reservation_hold_id != transition.hold_id
            || preview.escrow_note_id != allocation.escrow_note.note_id
            || preview.reservation_amount_commitment != transition.amount_commitment
            || preview.reserve_receipt_digest != statement
            || preview.hold_facility_id != transition.facility_id
            || preview.facility.facility_id != transition.facility_id
        {
            return Err("L1 preview produced another standing-pool successor".into());
        }
        Ok(preview)
    }

    pub fn reserve_product(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
        escrow: &NoteReservationEscrow,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let escrow_statement = escrow.statement(transition, authorization)?;
        if escrow_statement != authorization.escrow_digest {
            return Err("anonymous escrow differs from the signed reservation".into());
        }
        let statement = authorization.statement(transition)?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_note_product_reservation(
                transition,
                authorization,
                escrow,
                approval,
                before,
            )
        })
    }

    pub fn register_application_scope(
        &self,
        scope: &ApplicationReserveScope,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        self.submit(scope.statement()?, approval, |client, approval, before| {
            client.issue_application_reserve_scope(scope, approval, before)
        })
    }

    pub fn reserve_application(
        &self,
        verified: &VerifiedApplicationNoteReservation,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let reservation = verified.reservation();
        self.submit(
            reservation.statement()?,
            approval,
            |client, approval, before| {
                client.issue_application_note_reservation(reservation, approval, before)
            },
        )
    }

    /// Submit the already committee-certified zkPI and full monetary proofs.
    /// This does not ask either participant or the governance committee to
    /// sign after matching. Scope, signatures and proofs are verified by the
    /// native VM; no caller-supplied "verified" marker crosses the boundary.
    pub fn settle_application(
        &self,
        fill: &crate::application_settlement::ApplicationNoteFill,
    ) -> Result<AcceptedTransition, String> {
        self.submit_application(fill.signing_message()?, fill.before_root, |client| {
            client.issue_application_note_fill(fill)
        })
    }

    pub fn settle_application_batch(
        &self,
        batch: &crate::application_settlement::ApplicationNoteFillBatch,
    ) -> Result<AcceptedTransition, String> {
        self.submit_application(batch.statement()?, batch.before_root()?, |client| {
            client.issue_application_note_fill_batch(batch)
        })
    }

    /// The recipient's complete Schnorr signature is checked in every VM;
    /// governance approval cannot substitute for ownership of a native claim.
    pub fn redeem_note_claim(
        &self,
        redemption: &crate::claim_redemption::NoteClaimRedemption,
    ) -> Result<AcceptedTransition, String> {
        self.submit_application(
            redemption.signing_message()?,
            redemption.before_root,
            |client| client.issue_note_claim_redemption(redemption),
        )
    }

    /// Ordered cancellation carries the pre-authorized committee certificate;
    /// expiry carries no signature. The VM uses the accepted block timestamp.
    pub fn release_application(
        &self,
        release: &crate::application_settlement::ApplicationNoteRelease,
    ) -> Result<AcceptedTransition, String> {
        self.submit_application(release.signing_message()?, release.before_root, |client| {
            client.issue_application_note_release(release)
        })
    }

    fn submit_application<F>(
        &self,
        statement: [u8; 32],
        before_root: [u8; 32],
        issue: F,
    ) -> Result<AcceptedTransition, String>
    where
        F: FnOnce(&C) -> Result<String, String>,
    {
        // Do not substitute a freshly read root or regenerate the certificate:
        // an exact retry must find its previous accepted transaction even if
        // the chain has advanced since the client lost the receipt.
        let transaction = issue(self.client)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        if transaction.is_empty()
            || accepted.tx_id != transaction
            || accepted.statement != statement
            || accepted.before_root != before_root
            || accepted.after_root == [0; 32]
            || accepted.after_root == before_root
            || accepted.height == 0
            || accepted.block_id.is_empty()
        {
            return Err(
                "Avalanche returned another or incomplete application transition receipt".into(),
            );
        }
        Ok(accepted)
    }

    pub fn release_product(
        &self,
        order: &ProductNoteReleaseOrder,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let statement = order.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_note_product_release(order, approval, before)
        })
    }

    pub fn release_product_no_fill(
        &self,
        order: &ProductNoteNoFillReleaseOrder,
        evidence: &MpcNoFillEvidence,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        evidence.validate_encoding()?;
        if evidence.digest()? != order.no_fill_evidence_digest {
            return Err("no-fill release order carries another evidence digest".into());
        }
        let statement = order.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_note_product_no_fill_release(order, evidence, approval, before)
        })
    }

    pub fn settle(
        &self,
        order: &NoteSettlementOrder,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let statement = order.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_note_settlement(order, approval, before)
        })
    }

    pub fn settle_product(
        &self,
        order: &ProductNoteSettlementOrder,
        evidence: &ProductSettlementEvidence,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let statement = order.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_note_product_settlement(order, evidence, approval, before)
        })
    }

    pub fn settle_standing_pool_product(
        &self,
        request: StandingPoolProductSettlementRequest<'_>,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        request.evidence.validate_encoding()?;
        if request.allocation.statement(
            request.allocation_transition,
            request.allocation_authorization,
        )? != request.allocation_authorization.escrow_digest
        {
            return Err("atomic settlement allocation differs from its authorization".into());
        }
        let allocation_statement = request
            .allocation_authorization
            .statement(request.allocation_transition)?;
        if request.allocation_approval.before_root != approval.before_root
            || !self.authorizer.verify_now(
                &allocation_statement,
                &request.allocation_approval.before_root,
                request.allocation_approval,
            )
        {
            return Err("atomic settlement has an invalid allocation approval".into());
        }
        let statement = standing_pool_product_settlement_statement(
            request.allocation_transition,
            request.allocation_authorization,
            request.allocation,
            request.order,
            request.evidence.digest()?,
        )?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_standing_pool_product_settlement(request, approval, before)
        })
    }

    pub fn settle_product_batch(
        &self,
        batch: &ProductNoteSettlementBatch,
        orders: &[ProductNoteSettlementOrder],
        evidence: &[ProductSettlementEvidence],
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        batch.validate_orders(orders)?;
        if evidence.len() != orders.len() {
            return Err("one verifier-complete proof bundle is required per settlement".into());
        }
        let statement = batch.statement()?;
        self.submit(statement, approval, |client, approval, before| {
            client.issue_note_product_settlement_batch(batch, orders, evidence, approval, before)
        })
    }
}
