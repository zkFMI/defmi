use super::*;

impl AvalancheClient for AvalancheRpcClient {
    fn state_root(&self) -> Result<[u8; 32], String> {
        let result = self.call("defmivm.stateRoot", json!({}))?;
        let raw = result
            .get("stateRoot")
            .and_then(Value::as_str)
            .ok_or_else(|| "L1 returned an invalid state root".to_string())?;
        hex::decode(raw)
            .map_err(|_| "L1 returned an invalid state root".to_string())?
            .try_into()
            .map_err(|_| "L1 state root must be 32 bytes".to_string())
    }

    fn asset_snapshot(&self, asset_id: [u8; 32]) -> Result<CanonicalAsset, String> {
        CanonicalAsset::parse(
            &self.call("defmivm.asset", json!({"assetID": hex::encode(asset_id)}))?,
        )
    }

    fn guarantor_snapshot(&self, guarantor_id: [u8; 32]) -> Result<CanonicalGuarantor, String> {
        CanonicalGuarantor::parse(&self.call(
            "defmivm.guarantor",
            json!({"guarantorID": hex::encode(guarantor_id)}),
        )?)
    }

    fn credit_facility_snapshot(
        &self,
        facility_id: [u8; 32],
    ) -> Result<CanonicalCreditFacility, String> {
        CanonicalCreditFacility::parse(&self.call(
            "defmivm.creditFacility",
            json!({"facilityID": hex::encode(facility_id)}),
        )?)
    }

    fn csd_issuer_snapshot(&self, issuer_id: [u8; 32]) -> Result<CanonicalCsdIssuer, String> {
        CanonicalCsdIssuer::parse(&self.call(
            "defmivm.cSDIssuer",
            json!({"issuerID": hex::encode(issuer_id)}),
        )?)
    }

    fn credit_hold_snapshot(&self, hold_id: [u8; 32]) -> Result<CanonicalCreditHold, String> {
        CanonicalCreditHold::parse(&self.call(
            "defmivm.creditHold",
            json!({"holdID": hex::encode(hold_id)}),
        )?)
    }

    fn note_snapshot(&self, note_id: [u8; 32]) -> Result<CanonicalNote, String> {
        CanonicalNote::parse(&self.call("defmivm.note", json!({"noteID": hex::encode(note_id)}))?)
    }

    fn note_serial_snapshot(&self, serial_point: [u8; 32]) -> Result<CanonicalNoteSerial, String> {
        CanonicalNoteSerial::parse(&self.call(
            "defmivm.noteSerial",
            json!({"serialPoint": hex::encode(serial_point)}),
        )?)
    }

    fn note_page(
        &self,
        asset_id: [u8; 32],
        after: Option<[u8; 32]>,
        limit: u32,
    ) -> Result<CanonicalNotePage, String> {
        if limit == 0 || limit > 256 {
            return Err("canonical note page limit must be between 1 and 256".into());
        }
        CanonicalNotePage::parse(&self.call(
            "defmivm.listNotes",
            json!({
                "assetID": hex::encode(asset_id),
                "after": after.map(hex::encode).unwrap_or_default(),
                "limit": limit,
            }),
        )?)
    }

    fn note_reservation_snapshot(
        &self,
        hold_id: [u8; 32],
    ) -> Result<CanonicalNoteReservation, String> {
        CanonicalNoteReservation::parse(&self.call(
            "defmivm.noteReservation",
            json!({"holdID": hex::encode(hold_id)}),
        )?)
    }

    fn application_reservation_snapshot(
        &self,
        hold_id: [u8; 32],
    ) -> Result<CanonicalApplicationReservation, String> {
        CanonicalApplicationReservation::parse(&self.call(
            "defmivm.applicationNoteReservation",
            json!({"holdID": hex::encode(hold_id)}),
        )?)
    }
    fn issue_application_note_fill(
        &self,
        fill: &crate::application_settlement::ApplicationNoteFill,
    ) -> Result<String, String> {
        Self::transaction_id(&self.call("defmivm.issueApplicationNoteFill", json!({"fill": fill}))?)
    }
    fn issue_application_note_fill_batch(
        &self,
        batch: &crate::application_settlement::ApplicationNoteFillBatch,
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueApplicationNoteFillBatch",
            json!({"batch": batch}),
        )?)
    }
    fn issue_application_note_release(
        &self,
        release: &crate::application_settlement::ApplicationNoteRelease,
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueApplicationNoteRelease",
            json!({"release": release}),
        )?)
    }

    fn issue_application_reserve_scope(
        &self,
        scope: &ApplicationReserveScope,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call("defmivm.issueApplicationReserveScope", json!({"scope": scope, "approval": approval_json(approval), "expectedBeforeRoot": hex::encode(expected_before_root)}))?)
    }

    fn issue_application_note_reservation(
        &self,
        reservation: &ApplicationNoteReservation,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call("defmivm.issueApplicationNoteReservation", json!({
            "binding": reservation.binding,
            "transition": credit_transition_json(&reservation.transition),
            "escrow": note_reservation_escrow_json(&reservation.escrow),
            "relationProof": BASE64.encode(&reservation.relation_proof),
            "spendProof": BASE64.encode(&reservation.spend_proof),
            "approval": approval_json(approval), "expectedBeforeRoot": hex::encode(expected_before_root),
        }))?)
    }

    fn standing_note_pool_snapshot(
        &self,
        pool_id: [u8; 32],
    ) -> Result<CanonicalStandingNotePool, String> {
        CanonicalStandingNotePool::parse(&self.call(
            "defmivm.standingNotePool",
            json!({"poolID": hex::encode(pool_id)}),
        )?)
    }

    fn settlement_verifier_snapshot(
        &self,
        venue_id: [u8; 32],
        epoch: u64,
    ) -> Result<CanonicalSettlementVerifier, String> {
        CanonicalSettlementVerifier::parse(&self.call(
            "defmivm.settlementVerifier",
            json!({"venueID": hex::encode(venue_id), "epoch": epoch}),
        )?)
    }

    fn admission_cursor(
        &self,
        venue_id: [u8; 32],
        epoch: u64,
    ) -> Result<CanonicalAdmissionCursor, String> {
        let cursor = CanonicalAdmissionCursor::parse(&self.call(
            "defmivm.admissionCursor",
            json!({"venueID": hex::encode(venue_id), "epoch": epoch}),
        )?)?;
        if cursor.venue_id != venue_id || cursor.epoch != epoch {
            return Err("L1 admission cursor belongs to another venue or epoch".into());
        }
        Ok(cursor)
    }

    fn note_claim_snapshot(&self, claim_id: [u8; 32]) -> Result<CanonicalNoteClaim, String> {
        CanonicalNoteClaim::parse(&self.call(
            "defmivm.noteClaim",
            json!({"claimID": hex::encode(claim_id)}),
        )?)
    }

    fn note_claim_page(
        &self,
        source_hold_id: [u8; 32],
        after: Option<[u8; 32]>,
        limit: u32,
    ) -> Result<CanonicalNoteClaimPage, String> {
        if source_hold_id == [0; 32] || limit == 0 || limit > 256 {
            return Err("canonical note-claim page parameters are outside product bounds".into());
        }
        CanonicalNoteClaimPage::parse(&self.call(
            "defmivm.listNoteClaims",
            json!({
                "sourceHoldID": hex::encode(source_hold_id),
                "after": after.map(hex::encode).unwrap_or_default(),
                "limit": limit,
            }),
        )?)
    }

    fn note_claim_recipient_page(
        &self,
        recipient_view: [u8; 32],
        after: Option<[u8; 32]>,
        limit: u32,
    ) -> Result<CanonicalNoteClaimPage, String> {
        if recipient_view == [0; 32] || limit == 0 || limit > 256 {
            return Err("recipient note-claim page parameters are outside product bounds".into());
        }
        CanonicalNoteClaimPage::parse(&self.call(
            "defmivm.listNoteClaims",
            json!({
                "recipientView": hex::encode(recipient_view),
                "after": after.map(hex::encode).unwrap_or_default(),
                "limit": limit,
            }),
        )?)
    }

    fn issue_asset(
        &self,
        asset: &AssetDefinition,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueAsset",
            json!({
                "asset": asset_json(asset),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_csd_issuer(
        &self,
        issuer: &CsdIssuerDefinition,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueCSDIssuer",
            json!({
                "issuer": csd_issuer_json(issuer),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_csd_issuer_control(
        &self,
        control: &CsdIssuerControl,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueCSDIssuerControl",
            json!({
                "control": csd_issuer_control_json(control),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_admission_committee(
        &self,
        plan: &AdmissionCommitteePlan,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueAdmissionCommittee",
            json!({
                "plan": admission_committee_json(plan),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_settlement_verifier(
        &self,
        config: &SettlementVerifierConfig,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueSettlementVerifier",
            json!({
                "config": settlement_verifier_json(config),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_admission_batch(
        &self,
        plan: &AdmissionBatchPlan,
        admission_lanes: &[Vec<NodeAdmissionAttestation>],
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueAdmissionBatch",
            json!({
                "plan": admission_batch_json(plan),
                "admissionLanes": admission_lanes_json(admission_lanes),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_admission_advance(
        &self,
        advance: &AdmissionSlotAdvance,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueAdmissionAdvance",
            json!({
                "advance": admission_advance_json(advance),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_product_reservation(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
        escrow: &ReservationEscrow,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueProductReservation",
            json!({
                "transition": credit_transition_json(transition),
                "authorization": reservation_authorization_json(authorization),
                "escrow": reservation_escrow_json(escrow),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_standing_note_pool(
        &self,
        registration: &StandingNotePoolRegistration,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueStandingNotePool",
            json!({
                "registration": standing_note_pool_registration_json(registration),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_standing_note_pool_allocation(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
        allocation: &StandingNotePoolAllocation,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueStandingNotePoolAllocation",
            json!({
                "transition": credit_transition_json(transition),
                "authorization": reservation_authorization_json(authorization),
                "allocation": standing_note_pool_allocation_json(allocation),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn preview_standing_note_pool_allocation(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
        allocation: &StandingNotePoolAllocation,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<StandingNotePoolAllocationPreview, String> {
        StandingNotePoolAllocationPreview::parse(&self.call(
            "defmivm.previewStandingNotePoolAllocation",
            json!({
                "transition": credit_transition_json(transition),
                "authorization": reservation_authorization_json(authorization),
                "allocation": standing_note_pool_allocation_json(allocation),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_note_product_reservation(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
        escrow: &NoteReservationEscrow,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueNoteProductReservation",
            json!({
                "transition": credit_transition_json(transition),
                "authorization": reservation_authorization_json(authorization),
                "escrow": note_reservation_escrow_json(escrow),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_product_release(
        &self,
        order: &ProductReleaseOrder,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueProductRelease",
            json!({
                "order": product_release_json(order),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_note_product_release(
        &self,
        order: &ProductNoteReleaseOrder,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueNoteProductRelease",
            json!({
                "order": note_product_release_json(order),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_note_product_no_fill_release(
        &self,
        order: &ProductNoteNoFillReleaseOrder,
        evidence: &MpcNoFillEvidence,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueNoteProductNoFillRelease",
            json!({
                "order": note_product_no_fill_release_json(order),
                "evidence": no_fill_evidence_json(evidence),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_account(
        &self,
        opening: &AccountOpening,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueAccount",
            json!({
                "opening": opening_json(opening),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_note(
        &self,
        issuance: &NoteIssuance,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueNote",
            json!({
                "issuance": note_issuance_json(issuance),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_note_claim_materialization(
        &self,
        materialization: &NoteClaimMaterialization,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueNoteClaimMaterialization",
            json!({
                "materialization": note_claim_materialization_json(materialization),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_note_claim_redemption(
        &self,
        redemption: &crate::claim_redemption::NoteClaimRedemption,
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueNoteClaimRedemption",
            json!({"redemption": redemption}),
        )?)
    }

    fn issue_guarantor(
        &self,
        guarantor: &GuarantorDefinition,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueGuarantor",
            json!({
                "guarantor": guarantor_json(guarantor),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_credit_grant(
        &self,
        grant: &CreditFacilityGrant,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueCreditGrant",
            json!({
                "grant": credit_grant_json(grant),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_credit_transition(
        &self,
        transition: &CreditFacilityTransition,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueCreditTransition",
            json!({
                "transition": credit_transition_json(transition),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_credit_control(
        &self,
        control: &CreditFacilityControl,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueCreditControl",
            json!({
                "control": credit_control_json(control),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_credit_amendment(
        &self,
        amendment: &CreditFacilityAmendment,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueCreditAmendment",
            json!({
                "amendment": credit_amendment_json(amendment),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_settlement(
        &self,
        order: &SettlementOrder,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueSettlement",
            json!({
                "order": order_json(order),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_note_settlement(
        &self,
        order: &NoteSettlementOrder,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueNoteSettlement",
            json!({
                "order": note_order_json(order),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_product_settlement(
        &self,
        order: &ProductSettlementOrder,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueProductSettlement",
            json!({
                "order": product_order_json(order),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_product_settlement_batch(
        &self,
        batch: &ProductSettlementBatch,
        orders: &[ProductSettlementOrder],
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueProductSettlementBatch",
            json!({
                "batch": product_batch_json(batch),
                "orders": orders.iter().map(product_order_json).collect::<Vec<_>>(),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_note_product_settlement(
        &self,
        order: &ProductNoteSettlementOrder,
        evidence: &ProductSettlementEvidence,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueNoteProductSettlement",
            json!({
                "order": note_product_order_json(order),
                "evidence": product_settlement_evidence_json(evidence)?,
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_standing_pool_product_settlement(
        &self,
        request: StandingPoolProductSettlementRequest<'_>,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueStandingPoolProductSettlement",
            json!({
                "allocationTransition": credit_transition_json(request.allocation_transition),
                "allocationAuthorization": reservation_authorization_json(request.allocation_authorization),
                "allocation": standing_note_pool_allocation_json(request.allocation),
                "allocationApproval": approval_json(request.allocation_approval),
                "order": note_product_order_json(request.order),
                "evidence": product_settlement_evidence_json(request.evidence)?,
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn issue_note_product_settlement_batch(
        &self,
        batch: &ProductNoteSettlementBatch,
        orders: &[ProductNoteSettlementOrder],
        evidence: &[ProductSettlementEvidence],
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueNoteProductSettlementBatch",
            json!({
                "batch": note_product_batch_json(batch),
                "orders": orders.iter().map(note_product_order_json).collect::<Vec<_>>(),
                "evidence": evidence.iter().map(product_settlement_evidence_json).collect::<Result<Vec<_>, _>>()?,
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    fn wait_accepted(
        &self,
        tx_id: &str,
        timeout: Duration,
        poll: Duration,
    ) -> Result<AcceptedTransition, String> {
        self.observe_finality(tx_id, Some(timeout), poll)
    }

    fn wait_finality(&self, tx_id: &str, poll: Duration) -> Result<AcceptedTransition, String> {
        self.observe_finality(tx_id, None, poll)
    }

    fn tx_status_finality(&self, tx_id: &str) -> Result<TransactionFinality, String> {
        let result = self.call("defmivm.txStatus", json!({"txID": tx_id}))?;
        TransactionFinality::parse(tx_id, &result)
    }
}

impl AvalancheRpcClient {
    /// Poll `defmivm.txStatus` until a terminal five-state finality outcome
    /// (`AcceptedWithReceipt`, `AcceptedWithoutReceipt`, or `Rejected`) is reached.
    pub fn wait_finality_state(
        &self,
        tx_id: &str,
        timeout: Option<Duration>,
        poll: Duration,
    ) -> Result<TransactionFinality, String> {
        if timeout.is_some_and(|limit| limit.is_zero()) || poll.is_zero() {
            return Err("acceptance timeout and polling interval must be positive".into());
        }
        let started = Instant::now();
        loop {
            let finality = self.tx_status_finality(tx_id)?;
            if finality.is_terminal() {
                return Ok(finality);
            }
            if timeout.is_some_and(|limit| started.elapsed() >= limit) {
                return Err(format!(
                    "Avalanche transaction {tx_id} was not accepted in time"
                ));
            }
            thread::sleep(poll);
        }
    }

    pub(super) fn observe_finality(
        &self,
        tx_id: &str,
        timeout: Option<Duration>,
        poll: Duration,
    ) -> Result<AcceptedTransition, String> {
        match self.wait_finality_state(tx_id, timeout, poll)? {
            TransactionFinality::AcceptedWithReceipt(receipt) => Ok(receipt),
            TransactionFinality::AcceptedWithoutReceipt { tx_id } => Err(format!(
                "Avalanche transaction {tx_id} is accepted on a state-synced node without a local historical receipt; do not reissue — fetch full receipt from an archival validator"
            )),
            TransactionFinality::Rejected { tx_id, reason } => Err(format!(
                "Avalanche consensus rejected transaction {tx_id}: {reason}"
            )),
            TransactionFinality::Unknown | TransactionFinality::Pending => Err(format!(
                "Avalanche transaction {tx_id} was not accepted in time"
            )),
        }
    }
}
