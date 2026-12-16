use super::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ApprovalDto {
    pub(super) suite: zkfmi_crypto::suite::Suite,
    pub(super) committee_digest: String,
    pub(super) statement: String,
    pub(super) signer_epoch: u64,
    pub(super) domain: String,
    pub(super) before_root: String,
    pub(super) approvals: Vec<NodeApprovalDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct NodeApprovalDto {
    #[serde(rename = "nodeID")]
    pub(super) node_id: String,
    pub(super) signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct AssetDto {
    #[serde(rename = "assetID")]
    pub(super) asset_id: String,
    pub(super) code: String,
    pub(super) kind: String,
    pub(super) decimals: u8,
    pub(super) terms_digest: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct AccountOpeningDto {
    pub(super) handle: String,
    #[serde(rename = "assetID")]
    pub(super) asset_id: String,
    pub(super) commitment: String,
    pub(super) issuance_nonce: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct GuarantorDto {
    #[serde(rename = "guarantorID")]
    pub(super) guarantor_id: String,
    pub(super) kind: String,
    pub(super) name: String,
    pub(super) public_key: String,
    pub(super) pq_public_key: String,
    pub(super) risk_policy_digest: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct BojParticipantDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "legalEntityID")]
    pub(super) legal_entity_id: String,
    #[serde(rename = "fundsAccountID")]
    pub(super) funds_account_id: String,
    #[serde(rename = "jgbAccountID")]
    pub(super) jgb_account_id: String,
    pub(super) current_account_balance_yen: u64,
    pub(super) other_secured_exposure_yen: u64,
    pub(super) business_day: u32,
    pub(super) repayment_deadline: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct BojCollateralPledgeDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    pub(super) expected_participant_sequence: u64,
    #[serde(rename = "lotID")]
    pub(super) lot_id: String,
    #[serde(rename = "assetID")]
    pub(super) asset_id: String,
    #[serde(rename = "ownerLegalEntityID")]
    pub(super) owner_legal_entity_id: String,
    pub(super) face_value_yen: u64,
    pub(super) market_price_per_100_micros: u64,
    pub(super) index_ratio_ppm: u64,
    pub(super) valuation_rate_bps: u16,
    pub(super) valuation_epoch: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct BojCollateralRevalueDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "lotID")]
    pub(super) lot_id: String,
    pub(super) expected_lot_sequence: u64,
    pub(super) expected_participant_sequence: u64,
    pub(super) market_price_per_100_micros: u64,
    pub(super) index_ratio_ppm: u64,
    pub(super) valuation_rate_bps: u16,
    pub(super) valuation_epoch: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct BojIntradayReserveDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "reservationID")]
    pub(super) reservation_id: String,
    #[serde(rename = "legalEntityID")]
    pub(super) legal_entity_id: String,
    pub(super) instruction_commitment: String,
    pub(super) expected_participant_sequence: u64,
    pub(super) amount_yen: u64,
    pub(super) expires_at: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct BojIntradayReleaseDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "reservationID")]
    pub(super) reservation_id: String,
    #[serde(rename = "legalEntityID")]
    pub(super) legal_entity_id: String,
    pub(super) expected_participant_sequence: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct BojCollateralReturnDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "lotID")]
    pub(super) lot_id: String,
    pub(super) expected_lot_sequence: u64,
    pub(super) expected_participant_sequence: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct BojFundsReceiptDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "receiptID")]
    pub(super) receipt_id: String,
    #[serde(rename = "legalEntityID")]
    pub(super) legal_entity_id: String,
    pub(super) expected_participant_sequence: u64,
    pub(super) amount_yen: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct BojOtherExposureDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "legalEntityID")]
    pub(super) legal_entity_id: String,
    pub(super) expected_participant_sequence: u64,
    pub(super) new_exposure_yen: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct BojOpenBusinessDayDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "legalEntityID")]
    pub(super) legal_entity_id: String,
    pub(super) expected_participant_sequence: u64,
    pub(super) business_day: u32,
    pub(super) repayment_deadline: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct BojSimultaneousDvpDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "settlementID")]
    pub(super) settlement_id: String,
    pub(super) instruction_commitment: String,
    #[serde(rename = "buyerLegalEntityID")]
    pub(super) buyer_legal_entity_id: String,
    #[serde(rename = "sellerLegalEntityID")]
    pub(super) seller_legal_entity_id: String,
    #[serde(rename = "lotID")]
    pub(super) lot_id: String,
    pub(super) payment_yen: u64,
    pub(super) buyer_pledges_on_receipt: bool,
    #[serde(rename = "overdraftReservationID")]
    pub(super) overdraft_reservation_id: String,
    pub(super) expected_buyer_sequence: u64,
    pub(super) expected_seller_sequence: u64,
    pub(super) expected_lot_sequence: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct BojEndOfDayDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "legalEntityID")]
    pub(super) legal_entity_id: String,
    pub(super) expected_participant_sequence: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct SettlementDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    pub(super) nullifier: String,
    pub(super) deadline: u64,
    pub(super) payment_instruction_digest: String,
    pub(super) proof_digest: String,
    pub(super) market_statement_digest: String,
    pub(super) legs: Vec<StateLegDto>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CrossDomainDto {
    #[serde(rename = "networkID")]
    pub(super) network_id: u32,
    #[serde(rename = "chainID")]
    pub(super) chain_id: String,
    #[serde(rename = "defmiID")]
    pub(super) defmi_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CrossDomainMemberDto {
    #[serde(rename = "memberID")]
    pub(super) member_id: String,
    pub(super) key: zkfmi_crypto::key::KeyRecord,
    pub(super) weight: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CrossDomainCommitteeDto {
    pub(super) domain: CrossDomainDto,
    pub(super) epoch: u64,
    pub(super) quorum_weight: u64,
    pub(super) members: Vec<CrossDomainMemberDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CrossDomainPrepareDto {
    pub(super) local_domain: CrossDomainDto,
    pub(super) remote_domain: CrossDomainDto,
    #[serde(rename = "localLegID")]
    pub(super) local_leg_id: String,
    pub(super) expected_remote_prepare_binding: String,
    pub(super) expected_remote_claim_binding: String,
    pub(super) owner_commitment: String,
    pub(super) escrow_commitment: String,
    pub(super) destination_commitment: String,
    pub(super) asset_commitment: String,
    pub(super) amount_commitment: String,
    pub(super) local_instruction_digest: String,
    pub(super) local_relation_proof_digest: String,
    pub(super) reserve_transfer_digest: String,
    pub(super) claim_transfer_digest: String,
    pub(super) refund_transfer_digest: String,
    pub(super) arm_deadline: u64,
    pub(super) claim_deadline: u64,
    pub(super) refund_after: u64,
    pub(super) release_condition: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CrossDomainReceiptSignatureDto {
    #[serde(rename = "memberID")]
    pub(super) member_id: String,
    pub(super) signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CrossDomainReceiptDto {
    pub(super) suite: zkfmi_crypto::suite::Suite,
    pub(super) committee_digest: String,
    pub(super) source_domain: CrossDomainDto,
    pub(super) destination_domain: CrossDomainDto,
    #[serde(rename = "destinationLegID")]
    pub(super) destination_leg_id: String,
    pub(super) event_binding: String,
    pub(super) event: String,
    pub(super) source_state_root: String,
    #[serde(rename = "sourceBlockID")]
    pub(super) source_block_id: String,
    pub(super) source_height: u64,
    pub(super) finalised_at: u64,
    pub(super) validator_epoch: u64,
    pub(super) signatures: Vec<CrossDomainReceiptSignatureDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct StateLegDto {
    pub(super) handle: String,
    #[serde(rename = "assetID")]
    pub(super) asset_id: String,
    pub(super) before_commitment: String,
    pub(super) after_commitment: String,
    pub(super) before_sequence: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CsdIssuerDto {
    #[serde(rename = "issuerID")]
    pub(super) issuer_id: String,
    pub(super) code: String,
    pub(super) jurisdiction: String,
    pub(super) operator_entity_commitment: String,
    pub(super) public_key: String,
    pub(super) pq_public_key: String,
    #[serde(rename = "permittedAssetIDs")]
    pub(super) permitted_asset_ids: Vec<String>,
    pub(super) policy_digest: String,
    pub(super) valid_from: u64,
    pub(super) valid_until: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CsdIssuerControlDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "issuerID")]
    pub(super) issuer_id: String,
    pub(super) kind: String,
    pub(super) before_sequence: u64,
    pub(super) reason_digest: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct NoteOutputDto {
    #[serde(rename = "noteID")]
    pub(super) note_id: String,
    #[serde(rename = "assetID")]
    pub(super) asset_id: String,
    pub(super) one_time: String,
    pub(super) value_commitment: String,
    pub(super) ephemeral: String,
    pub(super) encrypted_opening: zkpi_committee::standing_pool::NoteOpening,
    #[serde(rename = "lockID")]
    pub(super) lock_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct NoteIssuanceDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    pub(super) issuance_nonce: String,
    #[serde(rename = "issuerID")]
    pub(super) issuer_id: String,
    pub(super) issued_at: u64,
    pub(super) output: NoteOutputDto,
    pub(super) proof_digest: String,
    pub(super) issuer_signature: String,
    pub(super) issuer_pq_signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct NoteSpendDto {
    #[serde(rename = "assetID")]
    pub(super) asset_id: String,
    pub(super) ring: Vec<String>,
    pub(super) ring_root: String,
    pub(super) serial_point: String,
    #[serde(rename = "inputLockID")]
    pub(super) input_lock_id: String,
    pub(super) proof_digest: String,
    pub(super) outputs: Vec<NoteOutputDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct NoteSettlementDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    pub(super) nullifier: String,
    pub(super) deadline: u64,
    pub(super) payment_instruction_digest: String,
    pub(super) market_statement_digest: String,
    pub(super) dvp_proof_digest: String,
    pub(super) spends: Vec<NoteSpendDto>,
    pub(super) consolidated_output: Option<NoteOutputDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct NoteClaimMaterializationDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "claimID")]
    pub(super) claim_id: String,
    pub(super) output: NoteOutputDto,
    pub(super) ownership_proof_digest: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct NoteReservationEscrowDto {
    pub(super) spend: NoteSpendDto,
    #[serde(rename = "escrowNoteID")]
    pub(super) escrow_note_id: String,
    pub(super) delegation_digest: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct StandingNotePoolRegistrationDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "poolID")]
    pub(super) pool_id: String,
    #[serde(rename = "venueID")]
    pub(super) venue_id: String,
    #[serde(rename = "defmiID")]
    pub(super) defmi_id: String,
    pub(super) entity_commitment: String,
    pub(super) policy_digest: String,
    pub(super) mandate_digest: String,
    #[serde(rename = "assetID")]
    pub(super) asset_id: String,
    pub(super) direction: u8,
    pub(super) maximum_amount_commitment: String,
    #[serde(rename = "poolNoteID")]
    pub(super) pool_note_id: String,
    pub(super) delegation_digest: String,
    pub(super) committee_epoch: u64,
    pub(super) valid_until: u64,
    pub(super) spend: NoteSpendDto,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct StandingNotePoolAllocationDto {
    #[serde(rename = "poolID")]
    pub(super) pool_id: String,
    pub(super) delegation_digest: String,
    pub(super) committee_epoch: u64,
    pub(super) expected_pool_sequence: u64,
    #[serde(rename = "previousPoolNoteID")]
    pub(super) previous_pool_note_id: String,
    pub(super) previous_amount_commitment: String,
    pub(super) escrow_note: NoteOutputDto,
    pub(super) remainder_note: NoteOutputDto,
    #[serde(rename = "proofJobID")]
    pub(super) proof_job_id: String,
    pub(super) quote_proof_digest: String,
    pub(super) dvp_proof_digest: String,
    pub(super) remainder_range_proof_digest: String,
    pub(super) committee_signature: String,
    pub(super) pq_authorization: Option<zkpi::QuorumApproval>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ProductNoteReleaseDto {
    pub(super) transition: CreditTransitionDto,
    pub(super) role: String,
    pub(super) reserve_receipt_digest: String,
    pub(super) typed_instruction_digest: String,
    pub(super) release_nullifier: String,
    pub(super) release_deadline: u64,
    #[serde(rename = "assetID")]
    pub(super) asset_id: String,
    pub(super) asset_link_proof_digest: String,
    #[serde(rename = "escrowNoteID")]
    pub(super) escrow_note_id: String,
    pub(super) spend: NoteSpendDto,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ProductNoteNoFillReleaseDto {
    pub(super) release: ProductNoteReleaseDto,
    #[serde(rename = "venueID")]
    pub(super) venue_id: String,
    #[serde(rename = "defmiID")]
    pub(super) defmi_id: String,
    pub(super) admission_epoch: u64,
    pub(super) admission_sequence: u64,
    pub(super) no_fill_evidence_digest: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct MpcNoFillEvidenceDto {
    pub(super) signed_taker_mandate: String,
    pub(super) public_result_attestations: String,
    pub(super) fill_mask: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct OpeningShareDto {
    pub(super) party: usize,
    pub(super) recipient_public: Vec<u8>,
    pub(super) sealed: zkfmi_crypto::sealed::SealedMessage,
    pub(super) blinding_adjustment: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct OpeningEnvelopeDto {
    pub(super) context: String,
    pub(super) threshold: usize,
    pub(super) recipient_view: String,
    pub(super) shares: Vec<OpeningShareDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct NoteClaimDto {
    #[serde(rename = "claimID")]
    pub(super) claim_id: String,
    #[serde(rename = "assetID")]
    pub(super) asset_id: String,
    pub(super) value_commitment: String,
    pub(super) recipient_commitment: String,
    pub(super) authorization: defmi::note_chain::ClaimAuthorizationCommitment,
    #[serde(rename = "sourceHoldID")]
    pub(super) source_hold_id: String,
    pub(super) kind: String,
    pub(super) opening_envelope: OpeningEnvelopeDto,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct EscrowClaimSpendDto {
    #[serde(rename = "assetID")]
    pub(super) asset_id: String,
    #[serde(rename = "holdID")]
    pub(super) hold_id: String,
    #[serde(rename = "escrowNoteID")]
    pub(super) escrow_note_id: String,
    pub(super) delegation_digest: String,
    pub(super) proof_digest: String,
    pub(super) claims: Vec<NoteClaimDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DelegatedNoteSettlementDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    pub(super) nullifier: String,
    pub(super) deadline: u64,
    pub(super) payment_instruction_digest: String,
    pub(super) market_statement_digest: String,
    pub(super) dvp_proof_digest: String,
    pub(super) spends: Vec<EscrowClaimSpendDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ProductNoteSettlementDto {
    pub(super) settlement: DelegatedNoteSettlementDto,
    #[serde(rename = "venueID")]
    pub(super) venue_id: String,
    #[serde(rename = "defmiID")]
    pub(super) defmi_id: String,
    pub(super) maker_entity_commitment: String,
    pub(super) taker_entity_commitment: String,
    pub(super) rfq_nullifier: String,
    pub(super) taker_authorization_digest: String,
    pub(super) maker_policy_digest: String,
    pub(super) maker_mandate_digest: String,
    pub(super) taker_mandate_digest: String,
    pub(super) typed_instruction_digest: String,
    pub(super) quote_proof_digest: String,
    pub(super) price_limit_proof_digest: String,
    pub(super) dvp_proof_digest: String,
    pub(super) quantity_commitment: String,
    pub(super) cash_commitment: String,
    #[serde(rename = "tradedAssetID")]
    pub(super) traded_asset_id: String,
    pub(super) asset_link_proof_digest: String,
    pub(super) admission_receipt_digest: String,
    pub(super) admission_epoch: u64,
    pub(super) admission_sequence: u64,
    pub(super) reservations: Vec<ReservationConsumptionDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ProductSettlementEvidenceDto {
    pub(super) typed_instruction: String,
    pub(super) quote_verification: String,
    pub(super) price_limit_proof: String,
    pub(super) dvp_proofs: String,
    pub(super) mpc_execution_attestations: String,
    pub(super) asset_link: AssetLinkProofDto,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct AssetLinkProofDto {
    pub(super) announcement: String,
    pub(super) response: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CreditGrantDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "facilityID")]
    pub(super) facility_id: String,
    #[serde(rename = "guarantorID")]
    pub(super) guarantor_id: String,
    pub(super) beneficiary_commitment: String,
    #[serde(rename = "railAssetID")]
    pub(super) rail_asset_id: String,
    pub(super) cap_commitment: String,
    pub(super) available_commitment: String,
    pub(super) held_commitment: String,
    pub(super) outstanding_commitment: String,
    pub(super) collateral_commitment: String,
    pub(super) risk_policy_digest: String,
    pub(super) relation_proof_digest: String,
    pub(super) valid_from: u64,
    pub(super) valid_until: u64,
    pub(super) nonce: String,
    pub(super) guarantor_signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CreditTransitionDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "facilityID")]
    pub(super) facility_id: String,
    #[serde(rename = "holdID")]
    pub(super) hold_id: String,
    pub(super) kind: String,
    pub(super) query_commitment: String,
    pub(super) amount_commitment: String,
    pub(super) consumed_commitment: String,
    pub(super) refund_commitment: String,
    pub(super) before_available_commitment: String,
    pub(super) after_available_commitment: String,
    pub(super) before_held_commitment: String,
    pub(super) after_held_commitment: String,
    pub(super) before_outstanding_commitment: String,
    pub(super) after_outstanding_commitment: String,
    pub(super) before_sequence: u64,
    pub(super) expires_at: u64,
    pub(super) settlement_digest: String,
    pub(super) relation_proof_digest: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CreditControlDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "facilityID")]
    pub(super) facility_id: String,
    pub(super) action: String,
    pub(super) before_sequence: u64,
    pub(super) effective_at: u64,
    pub(super) reason_digest: String,
    pub(super) guarantor_signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CreditAmendmentDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "facilityID")]
    pub(super) facility_id: String,
    pub(super) mode: String,
    pub(super) before_cap_commitment: String,
    pub(super) after_cap_commitment: String,
    pub(super) before_available_commitment: String,
    pub(super) after_available_commitment: String,
    pub(super) before_held_commitment: String,
    pub(super) before_outstanding_commitment: String,
    pub(super) before_overlimit_commitment: String,
    pub(super) after_overlimit_commitment: String,
    pub(super) before_collateral_commitment: String,
    pub(super) after_collateral_commitment: String,
    pub(super) before_risk_policy_digest: String,
    pub(super) after_risk_policy_digest: String,
    pub(super) before_valid_until: u64,
    pub(super) after_valid_until: u64,
    pub(super) before_sequence: u64,
    pub(super) effective_at: u64,
    pub(super) reason_digest: String,
    pub(super) relation_proof_digest: String,
    pub(super) guarantor_signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct AdmissionCommitteeDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "venueID")]
    pub(super) venue_id: String,
    pub(super) epoch: u64,
    pub(super) node_keys: Vec<String>,
    pub(super) valid_from: u64,
    pub(super) valid_until: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct SettlementVerifierDto {
    #[serde(rename = "venueID")]
    pub(super) venue_id: String,
    #[serde(rename = "defmiID")]
    pub(super) defmi_id: String,
    pub(super) epoch: u64,
    pub(super) quote_registry_digest: String,
    pub(super) quote_eligibility_bits: u16,
    pub(super) quote_span_bits: u16,
    pub(super) amount_bits: u16,
    pub(super) price_bits: u16,
    pub(super) max_horizon: u64,
    pub(super) frost_public_package: String,
    pub(super) pq_committee: zkpi::QuorumPolicy,
    pub(super) valid_from: u64,
    pub(super) valid_until: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct AdmissionBatchDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "batchID")]
    pub(super) batch_id: String,
    #[serde(rename = "venueID")]
    pub(super) venue_id: String,
    pub(super) epoch: u64,
    pub(super) slot: u64,
    pub(super) batch_digest: String,
    pub(super) order_digest: String,
    pub(super) first_sequence: Option<u64>,
    pub(super) admission_digests: Vec<String>,
    pub(super) expires_at: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct AdmissionAttestationDto {
    pub(super) node: u16,
    pub(super) slot: u64,
    pub(super) sequence: u64,
    pub(super) principal_digest: String,
    #[serde(rename = "ticketID")]
    pub(super) ticket_id: String,
    pub(super) claim_digest: String,
    pub(super) batch_digest: String,
    pub(super) order_digest: String,
    pub(super) signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct AdmissionAdvanceDto {
    #[serde(rename = "operationID")]
    pub(super) operation_id: String,
    #[serde(rename = "batchID")]
    pub(super) batch_id: String,
    pub(super) sequence: u64,
    pub(super) admission_digest: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ReservationAuthorizationDto {
    pub(super) role: String,
    pub(super) entity_commitment: String,
    #[serde(rename = "assetID")]
    pub(super) asset_id: String,
    pub(super) direction: u8,
    pub(super) authorization_digest: String,
    pub(super) mandate_digest: String,
    pub(super) typed_reserve_digest: String,
    pub(super) reserve_nullifier: String,
    pub(super) asset_link_proof_digest: String,
    pub(super) limit_price_commitment: String,
    pub(super) escrow_digest: String,
    pub(super) rfq_nullifier: String,
    pub(super) policy_version: u64,
    #[serde(rename = "admissionTicketID")]
    pub(super) admission_ticket_id: String,
    pub(super) admission_slot: u64,
    pub(super) admission_receipt_digest: String,
    pub(super) admission_epoch: u64,
    pub(super) admission_sequence: u64,
    #[serde(rename = "admissionBatchID")]
    pub(super) admission_batch_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ReservationEscrowDto {
    pub(super) source_handle: String,
    pub(super) escrow_handle: String,
    #[serde(rename = "assetID")]
    pub(super) asset_id: String,
    pub(super) amount_commitment: String,
    pub(super) source_before_commitment: String,
    pub(super) source_after_commitment: String,
    pub(super) source_before_sequence: u64,
    pub(super) proof_digest: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ReservationConsumptionDto {
    pub(super) role: String,
    pub(super) reserve_receipt_digest: String,
    pub(super) transition: CreditTransitionDto,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ProductSettlementDto {
    pub(super) settlement: SettlementDto,
    #[serde(rename = "venueID")]
    pub(super) venue_id: String,
    #[serde(rename = "defmiID")]
    pub(super) defmi_id: String,
    pub(super) maker_entity_commitment: String,
    pub(super) taker_entity_commitment: String,
    pub(super) rfq_nullifier: String,
    pub(super) taker_authorization_digest: String,
    pub(super) maker_policy_digest: String,
    pub(super) maker_mandate_digest: String,
    pub(super) taker_mandate_digest: String,
    pub(super) typed_instruction_digest: String,
    pub(super) quote_proof_digest: String,
    pub(super) price_limit_proof_digest: String,
    pub(super) dvp_proof_digest: String,
    pub(super) quantity_commitment: String,
    pub(super) cash_commitment: String,
    #[serde(rename = "tradedAssetID")]
    pub(super) traded_asset_id: String,
    pub(super) asset_link_proof_digest: String,
    pub(super) admission_receipt_digest: String,
    pub(super) admission_epoch: u64,
    pub(super) admission_sequence: u64,
    pub(super) reservations: Vec<ReservationConsumptionDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ProductSettlementBatchDto {
    #[serde(rename = "batchID")]
    pub(super) batch_id: String,
    #[serde(rename = "venueID")]
    pub(super) venue_id: String,
    #[serde(rename = "defmiID")]
    pub(super) defmi_id: String,
    pub(super) admission_epoch: u64,
    pub(super) members: Vec<ProductSettlementBatchMemberDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ProductSettlementBatchMemberDto {
    pub(super) admission_sequence: u64,
    pub(super) settlement_statement: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ProductReleaseDto {
    pub(super) transition: CreditTransitionDto,
    pub(super) role: String,
    pub(super) reserve_receipt_digest: String,
    pub(super) typed_instruction_digest: String,
    pub(super) release_nullifier: String,
    pub(super) release_deadline: u64,
    #[serde(rename = "assetID")]
    pub(super) asset_id: String,
    pub(super) asset_link_proof_digest: String,
    pub(super) refund_leg: StateLegDto,
}
