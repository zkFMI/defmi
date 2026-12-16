use super::*;

pub struct FacilityAvalancheBridge<'a, C: AvalancheClient> {
    pub facility: &'a DefmiFacility,
    pub client: &'a C,
}

impl<'a, C: AvalancheClient> FacilityAvalancheBridge<'a, C> {
    pub const fn new(facility: &'a DefmiFacility, client: &'a C) -> Self {
        Self { facility, client }
    }

    fn require_approval(
        &self,
        statement: &[u8; 32],
        before: &[u8; 32],
        approval: &QuorumApproval,
    ) -> Result<(), String> {
        if self
            .facility
            .authorizer
            .verify_now(statement, before, approval)
        {
            Ok(())
        } else {
            Err("the transition approval is not bound to this L1 and state root".into())
        }
    }

    fn check(
        accepted: &AcceptedTransition,
        statement: &[u8; 32],
        before: &[u8; 32],
    ) -> Result<(), String> {
        if accepted.statement != *statement {
            return Err("Avalanche accepted a different authorized statement".into());
        }
        if accepted.before_root != *before {
            return Err("Avalanche applied the transition to an unexpected state root".into());
        }
        Ok(())
    }

    pub fn register_asset(
        &self,
        asset: &AssetDefinition,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let before = self.facility.state_root()?;
        let statement = asset.statement()?;
        self.require_approval(&statement, &before, approval)?;
        let transaction = self.client.issue_asset(asset, approval, before)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        self.facility.register_asset(asset, approval)?;
        if self.facility.state_root()? != accepted.after_root {
            return Err("asset projection root differs from Avalanche".into());
        }
        Ok(accepted)
    }

    pub fn open_account(
        &self,
        opening: &AccountOpening,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let before = self.facility.state_root()?;
        let statement = opening.statement()?;
        self.require_approval(&statement, &before, approval)?;
        let transaction = self.client.issue_account(opening, approval, before)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        self.facility.open_account(opening, approval)?;
        if self.facility.state_root()? != accepted.after_root {
            return Err("account projection root differs from Avalanche".into());
        }
        Ok(accepted)
    }

    pub fn register_guarantor(
        &self,
        guarantor: &GuarantorDefinition,
        approval: &QuorumApproval,
    ) -> Result<AcceptedTransition, String> {
        let before = self.facility.state_root()?;
        let statement = guarantor.statement()?;
        self.require_approval(&statement, &before, approval)?;
        let transaction = self.client.issue_guarantor(guarantor, approval, before)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        self.facility.register_guarantor(guarantor, approval)?;
        if self.facility.state_root()? != accepted.after_root {
            return Err("guarantor projection root differs from Avalanche".into());
        }
        Ok(accepted)
    }

    pub fn grant_credit_facility(
        &self,
        grant: &CreditFacilityGrant,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(CreditFacilitySnapshot, AcceptedTransition), String> {
        let before = self.facility.state_root()?;
        let statement = grant.statement()?;
        self.require_approval(&statement, &before, approval)?;
        let transaction = self.client.issue_credit_grant(grant, approval, before)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        let snapshot = self.facility.grant_credit_facility(grant, approval, now)?;
        if self.facility.state_root()? != accepted.after_root {
            return Err("credit facility projection root differs from Avalanche".into());
        }
        Ok((snapshot, accepted))
    }

    /// Pin the resident-node receipt keys on Avalanche before any batch for
    /// the venue epoch can be accepted.
    pub fn register_admission_committee(
        &self,
        plan: &AdmissionCommitteePlan,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<AcceptedTransition, String> {
        plan.body()?;
        let before = self.facility.state_root()?;
        let statement = plan.statement()?;
        self.require_approval(&statement, &before, approval)?;
        let transaction = self
            .client
            .issue_admission_committee(plan, approval, before)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        self.facility
            .register_admission_committee(plan, approval, now)?;
        if self.facility.state_root()? != accepted.after_root {
            return Err("admission committee projection root differs from Avalanche".into());
        }
        Ok(accepted)
    }

    /// Pin the proof circuit, Maker registry and FROST group on Avalanche and
    /// project the identical trust anchor into the native DeFMI database.
    pub fn register_settlement_verifier(
        &self,
        config: &SettlementVerifierConfig,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<AcceptedTransition, String> {
        config.validate()?;
        let before = self.facility.state_root()?;
        let statement = config.statement()?;
        self.require_approval(&statement, &before, approval)?;
        let transaction = self
            .client
            .issue_settlement_verifier(config, approval, before)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        self.facility
            .register_settlement_verifier(config, approval, now)?;
        if self.facility.state_root()? != accepted.after_root {
            return Err("settlement verifier projection root differs from Avalanche".into());
        }
        Ok(accepted)
    }

    /// Register the complete fixed-size RFQ admission order on the Avalanche
    /// L1 first, then apply the byte-identical projection locally. No RFQ can
    /// consume a legal-entity facility before this transition is accepted.
    pub fn register_admission_batch(
        &self,
        plan: &AdmissionBatchPlan,
        admission_lanes: &[Vec<zkpi_committee::order::NodeAdmissionAttestation>],
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(AdmissionBatchSnapshot, AcceptedTransition), String> {
        plan.body()?;
        let before = self.facility.state_root()?;
        let statement = plan.statement()?;
        self.require_approval(&statement, &before, approval)?;
        let transaction =
            self.client
                .issue_admission_batch(plan, admission_lanes, approval, before)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        let snapshot =
            self.facility
                .register_admission_batch(plan, admission_lanes, approval, now)?;
        if self.facility.state_root()? != accepted.after_root {
            return Err("admission batch projection root differs from Avalanche".into());
        }
        Ok((snapshot, accepted))
    }

    /// Consume one non-reservation lane in the same durable total order used
    /// by real Taker reservations. The opaque lane digest does not disclose
    /// whether the sealed input was cover traffic.
    pub fn advance_admission_slot(
        &self,
        advance: &AdmissionSlotAdvance,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(AdmissionBatchSnapshot, AcceptedTransition), String> {
        advance.body()?;
        let before = self.facility.state_root()?;
        let statement = advance.statement()?;
        self.require_approval(&statement, &before, approval)?;
        let transaction = self
            .client
            .issue_admission_advance(advance, approval, before)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        let snapshot = self
            .facility
            .advance_admission_slot(advance, approval, now)?;
        if self.facility.state_root()? != accepted.after_root {
            return Err("admission advance projection root differs from Avalanche".into());
        }
        Ok((snapshot, accepted))
    }

    pub fn transition_credit_facility(
        &self,
        transition: &CreditFacilityTransition,
        relation_proof: &CreditFacilityRelationProof,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(CreditFacilitySnapshot, AcceptedTransition), String> {
        relation_proof.verify(transition)?;
        let before = self.facility.state_root()?;
        let statement = transition.statement()?;
        self.require_approval(&statement, &before, approval)?;
        let transaction = self
            .client
            .issue_credit_transition(transition, approval, before)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        let snapshot =
            self.facility
                .transition_credit_facility(transition, relation_proof, approval, now)?;
        if self.facility.state_root()? != accepted.after_root {
            return Err("credit transition projection root differs from Avalanche".into());
        }
        Ok((snapshot, accepted))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn reserve_maker(
        &self,
        transition: &CreditFacilityTransition,
        relation_proof: &CreditFacilityRelationProof,
        authorization: &ReservationAuthorization,
        escrow: &ReservationEscrow,
        escrow_proof: &crate::product::ReservationEscrowProof,
        typed_instruction: &TypedInstruction,
        typed_venue: &Venue,
        asset_link: &crate::asset_link::AssetLinkProof,
        mandate: &MakerPolicyMandate,
        identity: &crate::product::IdentityEvidence<'_>,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(CreditFacilitySnapshot, AcceptedTransition), String> {
        crate::product::verify_maker_reservation(
            transition,
            authorization,
            typed_instruction,
            mandate,
            identity,
            now,
        )?;
        crate::product::verify_reservation_escrow(
            self.facility,
            transition,
            authorization,
            escrow,
            escrow_proof,
            typed_instruction,
            typed_venue,
        )?;
        relation_proof.verify(transition)?;
        let before = self.facility.state_root()?;
        let statement = authorization.statement(transition)?;
        self.require_approval(&statement, &before, approval)?;
        let transaction = self.client.issue_product_reservation(
            transition,
            authorization,
            escrow,
            approval,
            before,
        )?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        let snapshot = crate::product::reserve_maker(
            self.facility,
            transition,
            relation_proof,
            authorization,
            escrow,
            escrow_proof,
            typed_instruction,
            typed_venue,
            asset_link,
            mandate,
            identity,
            approval,
            now,
        )?;
        if self.facility.state_root()? != accepted.after_root {
            return Err("Maker reservation projection root differs from Avalanche".into());
        }
        Ok((snapshot, accepted))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn reserve_taker(
        &self,
        transition: &CreditFacilityTransition,
        relation_proof: &CreditFacilityRelationProof,
        authorization: &ReservationAuthorization,
        escrow: &ReservationEscrow,
        escrow_proof: &crate::product::ReservationEscrowProof,
        typed_instruction: &TypedInstruction,
        typed_venue: &Venue,
        asset_link: &crate::asset_link::AssetLinkProof,
        ordered_admission: &zkpi_committee::order::OrderedAdmission,
        mandate: &TakerExecutionMandate,
        identity: &crate::product::IdentityEvidence<'_>,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(CreditFacilitySnapshot, AcceptedTransition), String> {
        crate::product::verify_taker_reservation(
            transition,
            authorization,
            typed_instruction,
            mandate,
            ordered_admission,
            identity,
            now,
        )?;
        crate::product::verify_reservation_escrow(
            self.facility,
            transition,
            authorization,
            escrow,
            escrow_proof,
            typed_instruction,
            typed_venue,
        )?;
        relation_proof.verify(transition)?;
        let before = self.facility.state_root()?;
        let statement = authorization.statement(transition)?;
        self.require_approval(&statement, &before, approval)?;
        let transaction = self.client.issue_product_reservation(
            transition,
            authorization,
            escrow,
            approval,
            before,
        )?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        let snapshot = crate::product::reserve_taker(
            self.facility,
            transition,
            relation_proof,
            authorization,
            escrow,
            escrow_proof,
            typed_instruction,
            typed_venue,
            asset_link,
            ordered_admission,
            mandate,
            identity,
            approval,
            now,
        )?;
        if self.facility.state_root()? != accepted.after_root {
            return Err("Taker reservation projection root differs from Avalanche".into());
        }
        Ok((snapshot, accepted))
    }

    pub fn amend_credit_facility(
        &self,
        amendment: &CreditFacilityAmendment,
        relation_proof: &CreditFacilityAmendmentProof,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(CreditFacilitySnapshot, AcceptedTransition), String> {
        relation_proof.verify(amendment)?;
        let before = self.facility.state_root()?;
        let statement = amendment.statement()?;
        self.require_approval(&statement, &before, approval)?;
        let transaction = self
            .client
            .issue_credit_amendment(amendment, approval, before)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        let snapshot =
            self.facility
                .amend_credit_facility(amendment, relation_proof, approval, now)?;
        if self.facility.state_root()? != accepted.after_root {
            return Err("credit amendment projection root differs from Avalanche".into());
        }
        Ok((snapshot, accepted))
    }

    pub fn control_credit_facility(
        &self,
        control: &CreditFacilityControl,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(CreditFacilitySnapshot, AcceptedTransition), String> {
        let before = self.facility.state_root()?;
        let statement = control.statement()?;
        self.require_approval(&statement, &before, approval)?;
        let transaction = self
            .client
            .issue_credit_control(control, approval, before)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        let snapshot = self
            .facility
            .control_credit_facility(control, approval, now)?;
        if self.facility.state_root()? != accepted.after_root {
            return Err("credit control projection root differs from Avalanche".into());
        }
        Ok((snapshot, accepted))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn release_product_reservation(
        &self,
        order: &ProductReleaseOrder,
        relation_proof: &CreditFacilityRelationProof,
        typed_instruction: &TypedInstruction,
        typed_venue: &Venue,
        asset_link: &crate::asset_link::AssetLinkProof,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(SettlementReceipt, AcceptedTransition), String> {
        relation_proof.verify(&order.transition)?;
        let before = self.facility.state_root()?;
        let statement = order.statement()?;
        self.require_approval(&statement, &before, approval)?;
        self.facility.preflight_product_release(
            order,
            relation_proof,
            typed_instruction,
            typed_venue,
            asset_link,
            approval,
            now,
        )?;
        let transaction = self.client.issue_product_release(order, approval, before)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        let receipt = crate::product::release_reservation(
            self.facility,
            order,
            relation_proof,
            typed_instruction,
            typed_venue,
            asset_link,
            approval,
            now,
        )?;
        if receipt.before_root != accepted.before_root || receipt.after_root != accepted.after_root
        {
            return Err("product release projection root differs from Avalanche".into());
        }
        Ok((receipt, accepted))
    }

    pub fn settle(
        &self,
        order: &SettlementOrder,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(SettlementReceipt, AcceptedTransition), String> {
        let before = self.facility.state_root()?;
        let statement = order.statement()?;
        self.require_approval(&statement, &before, approval)?;
        let transaction = self.client.issue_settlement(order, approval, before)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        let receipt = self.facility.settle(order, approval, now)?;
        if receipt.before_root != accepted.before_root || receipt.after_root != accepted.after_root
        {
            return Err("settlement projection root differs from Avalanche".into());
        }
        Ok((receipt, accepted))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn settle_product<R: RngCore + CryptoRng>(
        &self,
        order: &ProductSettlementOrder,
        relation_proofs: &[CreditFacilityRelationProof],
        typed_instruction: &TypedInstruction,
        typed_venue: &Venue,
        asset_link: &crate::asset_link::AssetLinkProof,
        dvp_package: &crate::settlement::DvpPackage,
        price_limit_proof: &PriceLimitProof,
        maker_mandate: &MakerPolicyMandate,
        maker_identity: &crate::product::IdentityEvidence<'_>,
        taker_mandate: &TakerExecutionMandate,
        taker_identity: &crate::product::IdentityEvidence<'_>,
        approval: &QuorumApproval,
        now: u64,
        rng: &mut R,
    ) -> Result<(SettlementReceipt, AcceptedTransition), String> {
        crate::product::verify_settlement_authority(
            order,
            typed_instruction,
            typed_venue,
            price_limit_proof,
            maker_mandate,
            maker_identity,
            taker_mandate,
            taker_identity,
            now,
        )?;
        if relation_proofs.len() != order.reservations.len() {
            return Err("each product reservation needs one credit relation proof".into());
        }
        for (reservation, proof) in order.reservations.iter().zip(relation_proofs) {
            proof.verify(&reservation.transition)?;
        }
        let before = self.facility.state_root()?;
        let statement = order.statement()?;
        self.require_approval(&statement, &before, approval)?;
        // Avalanche is the authoritative ordering layer, but it must never be
        // the first component to learn that locally supplied proof bytes were
        // malformed.  Execute the exact DeFMI verification and state transition
        // inside a rolled-back SQLite transaction before broadcasting.  The
        // accepted transaction is then projected for real below.
        self.facility.preflight_product(
            order,
            relation_proofs,
            typed_instruction,
            typed_venue,
            asset_link,
            dvp_package,
            approval,
            now,
            rng,
        )?;
        let transaction = self
            .client
            .issue_product_settlement(order, approval, before)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        let receipt = crate::product::settle_product(
            self.facility,
            order,
            relation_proofs,
            typed_instruction,
            typed_venue,
            asset_link,
            dvp_package,
            price_limit_proof,
            maker_mandate,
            maker_identity,
            taker_mandate,
            taker_identity,
            approval,
            now,
            rng,
        )?;
        if receipt.before_root != accepted.before_root || receipt.after_root != accepted.after_root
        {
            return Err("product settlement projection root differs from Avalanche".into());
        }
        Ok((receipt, accepted))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn settle_product_threshold<R: RngCore + CryptoRng>(
        &self,
        order: &ProductSettlementOrder,
        relation_proofs: &[CreditFacilityRelationProof],
        typed_instruction: &TypedInstruction,
        typed_venue: &Venue,
        asset_link: &crate::asset_link::AssetLinkProof,
        dvp_package: &crate::settlement::ThresholdDvpPackage,
        price_limit_proof: &PriceLimitProof,
        maker_mandate: &MakerPolicyMandate,
        maker_identity: &crate::product::IdentityEvidence<'_>,
        taker_mandate: &TakerExecutionMandate,
        taker_identity: &crate::product::IdentityEvidence<'_>,
        approval: &QuorumApproval,
        now: u64,
        rng: &mut R,
    ) -> Result<(SettlementReceipt, AcceptedTransition), String> {
        crate::product::verify_settlement_authority(
            order,
            typed_instruction,
            typed_venue,
            price_limit_proof,
            maker_mandate,
            maker_identity,
            taker_mandate,
            taker_identity,
            now,
        )?;
        if !relation_proofs.is_empty() {
            if relation_proofs.len() != order.reservations.len() {
                return Err("each product reservation needs one credit relation proof".into());
            }
            for (reservation, proof) in order.reservations.iter().zip(relation_proofs) {
                proof.verify(&reservation.transition)?;
            }
        }
        let before = self.facility.state_root()?;
        let statement = order.statement()?;
        self.require_approval(&statement, &before, approval)?;
        self.facility.preflight_product_threshold(
            order,
            relation_proofs,
            typed_instruction,
            typed_venue,
            asset_link,
            dvp_package,
            approval,
            now,
            rng,
        )?;
        let transaction = self
            .client
            .issue_product_settlement(order, approval, before)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        let receipt = crate::product::settle_product_threshold(
            self.facility,
            order,
            relation_proofs,
            typed_instruction,
            typed_venue,
            asset_link,
            dvp_package,
            price_limit_proof,
            maker_mandate,
            maker_identity,
            taker_mandate,
            taker_identity,
            approval,
            now,
            rng,
        )?;
        if receipt.before_root != accepted.before_root || receipt.after_root != accepted.after_root
        {
            return Err(
                "threshold product settlement projection root differs from Avalanche".into(),
            );
        }
        Ok((receipt, accepted))
    }

    /// Verify all private evidence and submit an atomic product batch without
    /// advancing the local projection. Keeping this boundary explicit lets a
    /// caller recover the exact failure window between L1 acceptance and the
    /// local SQLite commit by retrying `settle_product_threshold_batch`.
    pub fn submit_product_threshold_batch<R: RngCore + CryptoRng>(
        &self,
        batch: &ProductSettlementBatch,
        items: &[crate::product::ThresholdProductSettlement<'_>],
        typed_venue: &Venue,
        approval: &QuorumApproval,
        now: u64,
        rng: &mut R,
    ) -> Result<AcceptedTransition, String> {
        if items.is_empty() {
            return Err("product settlement batch cannot be empty".into());
        }
        let orders = items
            .iter()
            .map(|item| item.order.clone())
            .collect::<Vec<_>>();
        batch.validate_orders(&orders)?;
        let before = self.facility.state_root()?;
        let statement = batch.statement()?;
        self.require_approval(&statement, &before, approval)?;
        for item in items {
            crate::product::verify_settlement_authority(
                item.order,
                item.typed_instruction,
                typed_venue,
                item.price_limit_proof,
                item.maker_mandate,
                item.maker_identity,
                item.taker_mandate,
                item.taker_identity,
                now,
            )?;
            self.facility.preflight_product_threshold_for_batch(
                item.order,
                item.relation_proofs,
                item.typed_instruction,
                typed_venue,
                item.asset_link,
                item.dvp_package,
                before,
                now,
                rng,
            )?;
        }
        let transaction = self
            .client
            .issue_product_settlement_batch(batch, &orders, approval, before)?;
        let accepted = self
            .client
            .wait_finality(&transaction, CONSENSUS_POLL_INTERVAL)?;
        Self::check(&accepted, &statement, &before)?;
        Ok(accepted)
    }

    /// Submit all simultaneous, disjoint RFQs as one Avalanche consensus
    /// transaction, then project the accepted state into the local DeFMI
    /// database. Every proof and mandate is preflighted before broadcasting;
    /// neither layer can expose a partially settled batch.
    pub fn settle_product_threshold_batch<R: RngCore + CryptoRng>(
        &self,
        batch: &ProductSettlementBatch,
        items: &[crate::product::ThresholdProductSettlement<'_>],
        typed_venue: &Venue,
        approval: &QuorumApproval,
        now: u64,
        rng: &mut R,
    ) -> Result<(Vec<SettlementReceipt>, AcceptedTransition), String> {
        let accepted =
            self.submit_product_threshold_batch(batch, items, typed_venue, approval, now, rng)?;
        let receipts = crate::product::settle_product_threshold_batch(
            self.facility,
            batch,
            items,
            typed_venue,
            approval,
            now,
            rng,
        )?;
        if receipts.first().map(|receipt| receipt.before_root) != Some(accepted.before_root)
            || receipts.last().map(|receipt| receipt.after_root) != Some(accepted.after_root)
            || self.facility.state_root()? != accepted.after_root
        {
            return Err("atomic product batch projection root differs from Avalanche".into());
        }
        Ok((receipts, accepted))
    }
}
