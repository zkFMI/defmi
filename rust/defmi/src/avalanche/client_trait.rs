use super::*;

pub trait AvalancheClient: Send + Sync {
    fn state_root(&self) -> Result<[u8; 32], String>;
    fn asset_snapshot(&self, _asset_id: [u8; 32]) -> Result<CanonicalAsset, String> {
        Err("Avalanche client does not support canonical asset reads".into())
    }
    fn guarantor_snapshot(&self, _guarantor_id: [u8; 32]) -> Result<CanonicalGuarantor, String> {
        Err("Avalanche client does not support canonical guarantor reads".into())
    }
    fn credit_facility_snapshot(
        &self,
        _facility_id: [u8; 32],
    ) -> Result<CanonicalCreditFacility, String> {
        Err("Avalanche client does not support canonical facility reads".into())
    }
    fn csd_issuer_snapshot(&self, _issuer_id: [u8; 32]) -> Result<CanonicalCsdIssuer, String> {
        Err("Avalanche client does not support canonical CSD issuer reads".into())
    }
    fn credit_hold_snapshot(&self, _hold_id: [u8; 32]) -> Result<CanonicalCreditHold, String> {
        Err("Avalanche client does not support canonical hold reads".into())
    }
    fn note_snapshot(&self, _note_id: [u8; 32]) -> Result<CanonicalNote, String> {
        Err("Avalanche client does not support canonical note reads".into())
    }
    fn note_serial_snapshot(&self, _serial_point: [u8; 32]) -> Result<CanonicalNoteSerial, String> {
        Err("Avalanche client does not support canonical note serial reads".into())
    }
    fn note_page(
        &self,
        _asset_id: [u8; 32],
        _after: Option<[u8; 32]>,
        _limit: u32,
    ) -> Result<CanonicalNotePage, String> {
        Err("Avalanche client does not support canonical note pages".into())
    }
    fn note_reservation_snapshot(
        &self,
        _hold_id: [u8; 32],
    ) -> Result<CanonicalNoteReservation, String> {
        Err("Avalanche client does not support canonical note reservations".into())
    }
    fn application_reservation_snapshot(
        &self,
        _hold_id: [u8; 32],
    ) -> Result<CanonicalApplicationReservation, String> {
        Err("Avalanche client does not support application note reservations".into())
    }
    fn issue_application_note_fill(
        &self,
        _fill: &crate::application_settlement::ApplicationNoteFill,
    ) -> Result<String, String> {
        Err("Avalanche client does not support application note fills".into())
    }
    fn issue_application_note_release(
        &self,
        _release: &crate::application_settlement::ApplicationNoteRelease,
    ) -> Result<String, String> {
        Err("Avalanche client does not support application note releases".into())
    }
    fn issue_application_note_fill_batch(
        &self,
        _batch: &crate::application_settlement::ApplicationNoteFillBatch,
    ) -> Result<String, String> {
        Err("Avalanche client does not support atomic application note fills".into())
    }
    fn issue_application_reserve_scope(
        &self,
        _scope: &ApplicationReserveScope,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support application reserve scopes".into())
    }
    fn issue_application_note_reservation(
        &self,
        _reservation: &ApplicationNoteReservation,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support application note reservations".into())
    }
    fn standing_note_pool_snapshot(
        &self,
        _pool_id: [u8; 32],
    ) -> Result<CanonicalStandingNotePool, String> {
        Err("Avalanche client does not support canonical standing note pools".into())
    }
    fn settlement_verifier_snapshot(
        &self,
        _venue_id: [u8; 32],
        _epoch: u64,
    ) -> Result<CanonicalSettlementVerifier, String> {
        Err("Avalanche client does not support canonical settlement verifier reads".into())
    }
    fn admission_cursor(
        &self,
        _venue_id: [u8; 32],
        _epoch: u64,
    ) -> Result<CanonicalAdmissionCursor, String> {
        Err("Avalanche client does not support canonical admission cursor reads".into())
    }
    fn note_claim_snapshot(&self, _claim_id: [u8; 32]) -> Result<CanonicalNoteClaim, String> {
        Err("Avalanche client does not support canonical note claims".into())
    }
    fn note_claim_page(
        &self,
        _source_hold_id: [u8; 32],
        _after: Option<[u8; 32]>,
        _limit: u32,
    ) -> Result<CanonicalNoteClaimPage, String> {
        Err("Avalanche client does not support canonical note-claim pages".into())
    }
    fn note_claim_recipient_page(
        &self,
        _recipient_view: [u8; 32],
        _after: Option<[u8; 32]>,
        _limit: u32,
    ) -> Result<CanonicalNoteClaimPage, String> {
        Err("Avalanche client does not support recipient note-claim pages".into())
    }
    fn issue_asset(
        &self,
        asset: &AssetDefinition,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String>;
    fn issue_csd_issuer(
        &self,
        _issuer: &CsdIssuerDefinition,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support CSD issuer registration".into())
    }
    fn issue_csd_issuer_control(
        &self,
        _control: &CsdIssuerControl,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support CSD issuer controls".into())
    }
    fn issue_account(
        &self,
        opening: &AccountOpening,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String>;
    fn issue_note(
        &self,
        _issuance: &NoteIssuance,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support confidential note issuance".into())
    }
    fn issue_note_claim_materialization(
        &self,
        _materialization: &NoteClaimMaterialization,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support note-claim materialization".into())
    }
    fn issue_note_claim_redemption(
        &self,
        _redemption: &crate::claim_redemption::NoteClaimRedemption,
    ) -> Result<String, String> {
        Err("Avalanche client does not support recipient note-claim redemption".into())
    }
    fn issue_guarantor(
        &self,
        _guarantor: &GuarantorDefinition,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support guarantor registration".into())
    }
    fn issue_credit_grant(
        &self,
        _grant: &CreditFacilityGrant,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support credit facility grants".into())
    }
    fn issue_credit_transition(
        &self,
        _transition: &CreditFacilityTransition,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support credit facility transitions".into())
    }
    fn issue_admission_committee(
        &self,
        _plan: &AdmissionCommitteePlan,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support admission committees".into())
    }
    fn issue_settlement_verifier(
        &self,
        _config: &SettlementVerifierConfig,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support settlement verifier registration".into())
    }
    fn issue_admission_batch(
        &self,
        _plan: &AdmissionBatchPlan,
        _admission_lanes: &[Vec<NodeAdmissionAttestation>],
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support admission batches".into())
    }
    fn issue_admission_advance(
        &self,
        _advance: &AdmissionSlotAdvance,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support admission advances".into())
    }
    fn issue_product_reservation(
        &self,
        _transition: &CreditFacilityTransition,
        _authorization: &ReservationAuthorization,
        _escrow: &ReservationEscrow,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support product reservations".into())
    }

    fn issue_standing_note_pool(
        &self,
        _registration: &StandingNotePoolRegistration,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support standing note pools".into())
    }
    fn issue_standing_note_pool_allocation(
        &self,
        _transition: &CreditFacilityTransition,
        _authorization: &ReservationAuthorization,
        _allocation: &StandingNotePoolAllocation,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support standing note pool allocations".into())
    }
    fn preview_standing_note_pool_allocation(
        &self,
        _transition: &CreditFacilityTransition,
        _authorization: &ReservationAuthorization,
        _allocation: &StandingNotePoolAllocation,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<StandingNotePoolAllocationPreview, String> {
        Err("Avalanche client does not support standing note pool previews".into())
    }

    fn issue_note_product_reservation(
        &self,
        _transition: &CreditFacilityTransition,
        _authorization: &ReservationAuthorization,
        _escrow: &NoteReservationEscrow,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support anonymous product reservations".into())
    }
    fn issue_product_release(
        &self,
        _order: &ProductReleaseOrder,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support product reservation releases".into())
    }

    fn issue_note_product_release(
        &self,
        _order: &ProductNoteReleaseOrder,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support anonymous reservation releases".into())
    }
    fn issue_note_product_no_fill_release(
        &self,
        _order: &ProductNoteNoFillReleaseOrder,
        _evidence: &MpcNoFillEvidence,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support MPC no-fill reservation releases".into())
    }
    fn issue_credit_control(
        &self,
        _control: &CreditFacilityControl,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support credit facility controls".into())
    }
    fn issue_credit_amendment(
        &self,
        _amendment: &CreditFacilityAmendment,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support credit facility amendments".into())
    }
    fn issue_settlement(
        &self,
        order: &SettlementOrder,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String>;
    fn issue_note_settlement(
        &self,
        _order: &NoteSettlementOrder,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support confidential note settlement".into())
    }
    fn issue_product_settlement(
        &self,
        _order: &ProductSettlementOrder,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support product settlements".into())
    }
    fn issue_product_settlement_batch(
        &self,
        _batch: &ProductSettlementBatch,
        _orders: &[ProductSettlementOrder],
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support atomic product settlement batches".into())
    }
    fn issue_note_product_settlement(
        &self,
        _order: &ProductNoteSettlementOrder,
        _evidence: &ProductSettlementEvidence,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support anonymous product settlements".into())
    }
    fn issue_standing_pool_product_settlement(
        &self,
        _request: StandingPoolProductSettlementRequest<'_>,
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support atomic standing-pool settlements".into())
    }
    fn issue_note_product_settlement_batch(
        &self,
        _batch: &ProductNoteSettlementBatch,
        _orders: &[ProductNoteSettlementOrder],
        _evidence: &[ProductSettlementEvidence],
        _approval: &QuorumApproval,
        _expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Err("Avalanche client does not support atomic anonymous product batches".into())
    }
    fn wait_accepted(
        &self,
        tx_id: &str,
        timeout: Duration,
        poll: Duration,
    ) -> Result<AcceptedTransition, String>;

    /// Observe an issued transaction until consensus accepts or rejects it.
    /// Implementations must not reissue the transaction while observing it.
    fn wait_finality(&self, tx_id: &str, poll: Duration) -> Result<AcceptedTransition, String> {
        self.wait_accepted(tx_id, Duration::MAX, poll)
    }

    /// Query the five-state finality status once without blocking.
    fn tx_status_finality(&self, _tx_id: &str) -> Result<TransactionFinality, String> {
        Err("Avalanche client does not implement tx_status_finality".into())
    }
}
