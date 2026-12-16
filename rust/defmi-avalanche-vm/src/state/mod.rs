//! Canonical QOMM/DeFMI consensus state.
//!
//! The structures here deliberately contain no database handles. A candidate
//! block is evaluated against a clone and is persisted only by `BlockAccept`,
//! so rejected forks cannot leak writes into the authoritative ledger.

use std::collections::{BTreeMap, BTreeSet};

use curve25519_dalek::{ristretto::CompressedRistretto, scalar::Scalar};
use defmi::application_reservation::{ApplicationReservationBinding, ApplicationReserveScope};
use defmi::central_bank_liquidity::BojLiquidityBook;
use defmi::cross_domain::{
    Committee as CrossDomainCommittee, CrossDomainBook, Domain as CrossDomain,
};
use defmi::facility::{QuorumAuthorizer, ZERO};
use defmi::note_chain::{
    standing_note_pool_delegation_digest, standing_note_pool_id, CsdIssuerDefinition, NoteClaim,
    NoteClaimKind, NoteOutput,
};
use defmi::participant::ParticipantRegistry;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use zkfmi_crypto::mode::DeploymentCryptoPolicy;
use zkpi_proofs::opening_envelope::{EncryptedOpeningShare, OpeningEnvelope};

use crate::{execution, id::Id, transaction::TransactionEnvelope};

const STATE_DOMAIN: &[u8] = b"QOMM:DEFMI:STATE:v3";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssetRecord {
    pub code: String,
    pub kind: String,
    pub decimals: u8,
    pub terms_digest: [u8; 32],
    pub active: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CsdIssuerRecord {
    pub code: String,
    pub jurisdiction: String,
    pub operator_entity_commitment: [u8; 32],
    pub public_key: [u8; 32],
    pub pq_public_key: Vec<u8>,
    pub permitted_asset_ids: Vec<[u8; 32]>,
    pub policy_digest: [u8; 32],
    pub valid_from: u64,
    pub valid_until: u64,
    pub status: String,
    pub sequence: u64,
}

impl CsdIssuerRecord {
    pub fn definition(&self, issuer_id: [u8; 32]) -> CsdIssuerDefinition {
        CsdIssuerDefinition {
            issuer_id,
            code: self.code.clone(),
            jurisdiction: self.jurisdiction.clone(),
            operator_entity_commitment: self.operator_entity_commitment,
            public_key: self.public_key,
            pq_public_key: self.pq_public_key.clone(),
            permitted_asset_ids: self.permitted_asset_ids.clone(),
            policy_digest: self.policy_digest,
            valid_from: self.valid_from,
            valid_until: self.valid_until,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountRecord {
    pub asset_id: [u8; 32],
    pub commitment: [u8; 32],
    pub sequence: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NoteRecord {
    pub asset_id: [u8; 32],
    pub one_time: [u8; 32],
    pub value_commitment: [u8; 32],
    pub ephemeral: [u8; 32],
    pub encrypted_opening: zkpi_committee::standing_pool::NoteOpening,
    pub lock_id: [u8; 32],
}

impl NoteRecord {
    pub fn output(&self, note_id: [u8; 32]) -> NoteOutput {
        NoteOutput {
            note_id,
            asset_id: self.asset_id,
            one_time: self.one_time,
            value_commitment: self.value_commitment,
            ephemeral: self.ephemeral,
            encrypted_opening: self.encrypted_opening.clone(),
            lock_id: self.lock_id,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NoteReservationRecord {
    pub escrow_note_id: [u8; 32],
    pub asset_id: [u8; 32],
    pub amount_commitment: [u8; 32],
    pub proof_digest: [u8; 32],
    pub delegation_digest: [u8; 32],
    pub status: String,
    pub settlement_digest: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplicationReservationRecord {
    pub binding: ApplicationReservationBinding,
    pub escrow_note_id: [u8; 32],
    pub proof_digest: [u8; 32],
    pub receipt_digest: [u8; 32],
    pub status: String,
    pub settlement_digest: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_commitment: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_receipt: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_opening: Option<defmi::application_settlement::ApplicationOpening>,
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

impl ApplicationReservationRecord {
    pub fn remaining(&self) -> [u8; 32] {
        self.remaining_commitment
            .unwrap_or(self.binding.amount_commitment)
    }
    pub fn head_receipt(&self) -> [u8; 32] {
        self.last_receipt.unwrap_or(self.receipt_digest)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StandingNotePoolRecord {
    pub venue_id: [u8; 32],
    pub defmi_id: [u8; 32],
    pub entity_commitment: [u8; 32],
    pub policy_digest: [u8; 32],
    pub mandate_digest: [u8; 32],
    pub asset_id: [u8; 32],
    pub direction: u8,
    pub maximum_amount_commitment: [u8; 32],
    pub current_pool_note_id: [u8; 32],
    pub delegation_digest: [u8; 32],
    pub committee_epoch: u64,
    pub valid_until: u64,
    pub sequence: u64,
    pub status: String,
    pub statement: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EncryptedOpeningShareRecord {
    pub party: u16,
    pub recipient_public: Vec<u8>,
    pub sealed: zkfmi_crypto::sealed::SealedMessage,
    pub blinding_adjustment: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpeningEnvelopeRecord {
    pub context: [u8; 32],
    pub threshold: u16,
    pub recipient_view: [u8; 32],
    pub shares: Vec<EncryptedOpeningShareRecord>,
}

impl OpeningEnvelopeRecord {
    pub fn from_domain(envelope: &OpeningEnvelope) -> Result<Self, String> {
        Ok(Self {
            context: envelope.context,
            threshold: envelope
                .threshold
                .try_into()
                .map_err(|_| "opening threshold exceeds u16".to_string())?,
            recipient_view: envelope.recipient_view.compress().to_bytes(),
            shares: envelope
                .shares
                .iter()
                .map(|share| {
                    Ok(EncryptedOpeningShareRecord {
                        party: share
                            .party
                            .try_into()
                            .map_err(|_| "opening party exceeds u16".to_string())?,
                        recipient_public: share.recipient_public.clone(),
                        sealed: share.sealed.clone(),
                        blinding_adjustment: share.blinding_adjustment.to_bytes(),
                    })
                })
                .collect::<Result<Vec<_>, String>>()?,
        })
    }

    pub fn domain(&self) -> Result<OpeningEnvelope, String> {
        let point = |encoded: [u8; 32], name: &str| {
            CompressedRistretto(encoded)
                .decompress()
                .ok_or_else(|| format!("{name} is not a canonical Ristretto point"))
        };
        let scalar = |encoded: [u8; 32], name: &str| {
            Option::<Scalar>::from(Scalar::from_canonical_bytes(encoded))
                .ok_or_else(|| format!("{name} is not a canonical scalar"))
        };
        OpeningEnvelope::new(
            self.context,
            self.threshold.into(),
            point(self.recipient_view, "opening recipient view")?,
            self.shares
                .iter()
                .map(|share| {
                    Ok(EncryptedOpeningShare {
                        party: share.party.into(),
                        recipient_public: share.recipient_public.clone(),
                        sealed: share.sealed.clone(),
                        blinding_adjustment: scalar(
                            share.blinding_adjustment,
                            "opening masked blinding",
                        )?,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?,
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NoteClaimRecord {
    pub asset_id: [u8; 32],
    pub value_commitment: [u8; 32],
    pub recipient_commitment: [u8; 32],
    pub authorization: defmi::note_chain::ClaimAuthorizationCommitment,
    pub source_hold_id: [u8; 32],
    pub kind: String,
    pub opening_envelope: OpeningEnvelopeRecord,
    pub status: String,
    pub settlement_digest: [u8; 32],
    pub materialization: [u8; 32],
}

impl NoteClaimRecord {
    pub fn claim(&self, claim_id: [u8; 32]) -> Result<NoteClaim, String> {
        Ok(NoteClaim {
            claim_id,
            asset_id: self.asset_id,
            value_commitment: self.value_commitment,
            recipient_commitment: self.recipient_commitment,
            authorization: self.authorization,
            source_hold_id: self.source_hold_id,
            kind: match self.kind.as_str() {
                "delivery" => NoteClaimKind::Delivery,
                "refund" => NoteClaimKind::Refund,
                _ => return Err("note claim kind is invalid".into()),
            },
            opening_envelope: self.opening_envelope.domain()?,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NoteSerialRecord {
    pub deadline: u64,
    pub asset_id: [u8; 32],
    pub ring_root: [u8; 32],
    pub statement: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GuarantorRecord {
    pub kind: String,
    pub name: String,
    pub public_key: [u8; 32],
    pub pq_public_key: Vec<u8>,
    pub risk_policy_digest: [u8; 32],
    pub active: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreditFacilityRecord {
    pub guarantor_id: [u8; 32],
    pub beneficiary_commitment: [u8; 32],
    pub rail_asset_id: [u8; 32],
    pub cap_commitment: [u8; 32],
    pub available_commitment: [u8; 32],
    pub held_commitment: [u8; 32],
    pub outstanding_commitment: [u8; 32],
    pub overlimit_commitment: [u8; 32],
    pub collateral_commitment: [u8; 32],
    pub risk_policy_digest: [u8; 32],
    pub valid_from: u64,
    pub valid_until: u64,
    pub status: String,
    pub sequence: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreditHoldRecord {
    pub facility_id: [u8; 32],
    pub query_commitment: [u8; 32],
    pub amount_commitment: [u8; 32],
    pub expires_at: u64,
    pub status: String,
    pub settlement_digest: [u8; 32],
    pub created_sequence: u64,
    pub updated_sequence: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReservationBindingRecord {
    pub role: String,
    pub entity_commitment: [u8; 32],
    pub asset_id: [u8; 32],
    pub direction: u8,
    pub authorization_digest: [u8; 32],
    pub mandate_digest: [u8; 32],
    pub typed_reserve_digest: [u8; 32],
    pub reserve_nullifier: [u8; 32],
    pub asset_link_proof_digest: [u8; 32],
    pub limit_price_commitment: [u8; 32],
    pub rfq_nullifier: [u8; 32],
    pub policy_version: u64,
    pub admission_ticket_id: [u8; 32],
    pub admission_slot: u64,
    pub admission_receipt_digest: [u8; 32],
    pub admission_epoch: u64,
    pub admission_sequence: u64,
    pub admission_batch_id: [u8; 32],
    pub receipt_digest: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReservationEscrowRecord {
    pub source_handle: [u8; 32],
    pub escrow_handle: [u8; 32],
    pub asset_id: [u8; 32],
    pub amount_commitment: [u8; 32],
    pub source_before_commitment: [u8; 32],
    pub source_after_commitment: [u8; 32],
    pub source_before_sequence: u64,
    pub proof_digest: [u8; 32],
    pub status: String,
    pub settlement_digest: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NullifierRecord {
    pub deadline: u64,
    pub statement: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdmissionCommitteeRecord {
    pub venue_id: [u8; 32],
    pub epoch: u64,
    pub node_keys: Vec<[u8; 32]>,
    pub valid_from: u64,
    pub valid_until: u64,
    pub statement: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdmissionBatchRecord {
    pub venue_id: [u8; 32],
    pub epoch: u64,
    pub slot: u64,
    pub batch_digest: [u8; 32],
    pub order_digest: [u8; 32],
    pub population: u64,
    pub consumed: u64,
    pub expires_at: u64,
    pub statement: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdmissionEntryRecord {
    pub batch_id: [u8; 32],
    pub sequence: u64,
    pub admission_digest: [u8; 32],
    pub consumed_by: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettlementVerifierRecord {
    pub venue_id: [u8; 32],
    pub defmi_id: [u8; 32],
    pub epoch: u64,
    pub quote_registry_digest: [u8; 32],
    pub quote_eligibility_bits: u16,
    pub quote_span_bits: u16,
    pub amount_bits: u16,
    pub price_bits: u16,
    pub max_horizon: u64,
    pub frost_public_package: Vec<u8>,
    pub pq_committee: zkpi::QuorumPolicy,
    pub valid_from: u64,
    pub valid_until: u64,
    pub statement: [u8; 32],
}

/// No default during deserialization: legacy snapshots must not silently gain
/// the new nullifier rules and make previously spent inputs spendable again.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub enum NoteProofVersion {
    #[default]
    #[serde(rename = "triptych_v2")]
    TriptychV2,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct State {
    #[serde(
        default,
        skip_serializing_if = "zkpi_committee::optimistic::OptimisticState::is_empty"
    )]
    pub optimistic: zkpi_committee::optimistic::OptimisticState,
    pub note_proof_version: NoteProofVersion,
    #[serde(default, skip_serializing_if = "ConfidentialState::is_empty")]
    pub confidential: ConfidentialState,
    pub transition_count: u64,
    #[serde(
        rename = "deployment_crypto_policy",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub deployment_crypto_policy: Option<DeploymentCryptoPolicy>,
    pub applied_transactions: BTreeSet<[u8; 32]>,
    /// Opaque state owned and validated by the configured application runtime.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub application_states: BTreeMap<String, Vec<u8>>,
    #[cfg(feature = "research-cocode")]
    #[serde(
        default,
        skip_serializing_if = "crate::research_cocode::ResearchCoCodeState::is_empty"
    )]
    pub research_cocode: crate::research_cocode::ResearchCoCodeState,
    #[cfg(feature = "research-pqc-notes")]
    #[serde(
        default,
        skip_serializing_if = "crate::research_pqc_notes::ResearchPqcNotesState::is_empty"
    )]
    pub research_pqc_notes: crate::research_pqc_notes::ResearchPqcNotesState,
    #[serde(default)]
    pub assets: BTreeMap<String, AssetRecord>,
    #[serde(default)]
    pub csd_issuers: BTreeMap<String, CsdIssuerRecord>,
    #[serde(default)]
    pub accounts: BTreeMap<String, AccountRecord>,
    #[serde(default)]
    pub notes: BTreeMap<String, NoteRecord>,
    #[serde(default)]
    pub note_reservations: BTreeMap<String, NoteReservationRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub application_reserve_scopes: BTreeMap<String, ApplicationReserveScope>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub application_reservations: BTreeMap<String, ApplicationReservationRecord>,
    #[serde(default)]
    pub standing_note_pools: BTreeMap<String, StandingNotePoolRecord>,
    #[serde(default)]
    pub note_claims: BTreeMap<String, NoteClaimRecord>,
    #[serde(default)]
    pub guarantors: BTreeMap<String, GuarantorRecord>,
    #[serde(default)]
    pub credit_facilities: BTreeMap<String, CreditFacilityRecord>,
    #[serde(default)]
    pub credit_holds: BTreeMap<String, CreditHoldRecord>,
    #[serde(default)]
    pub reservation_bindings: BTreeMap<String, ReservationBindingRecord>,
    #[serde(default)]
    pub reservation_escrows: BTreeMap<String, ReservationEscrowRecord>,
    #[serde(default)]
    pub nullifiers: BTreeMap<String, NullifierRecord>,
    #[serde(default)]
    pub note_serials: BTreeMap<String, NoteSerialRecord>,
    #[serde(default)]
    pub note_issuances: BTreeMap<String, [u8; 32]>,
    #[serde(default)]
    pub rfq_nullifiers: BTreeMap<String, [u8; 32]>,
    #[serde(default)]
    pub admission_committees: BTreeMap<String, AdmissionCommitteeRecord>,
    #[serde(default)]
    pub admission_batches: BTreeMap<String, AdmissionBatchRecord>,
    #[serde(default)]
    pub admission_entries: BTreeMap<String, AdmissionEntryRecord>,
    #[serde(default)]
    pub settlement_verifiers: BTreeMap<String, SettlementVerifierRecord>,
    #[serde(default)]
    pub operations: BTreeMap<String, [u8; 32]>,
    #[serde(default, skip_serializing_if = "CrossDomainBook::is_empty")]
    pub cross_domain: CrossDomainBook,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_domain_local_domain: Option<CrossDomain>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cross_domain_committees: BTreeMap<String, CrossDomainCommittee>,
    #[serde(default, skip_serializing_if = "BojLiquidityBook::is_empty")]
    pub boj_liquidity: BojLiquidityBook,
    #[serde(default, skip_serializing_if = "ParticipantRegistry::is_empty")]
    pub participant_registry: ParticipantRegistry,
}

/// Versioned asset-confidential state. An asset identity is a randomized
/// commitment; no map from it to the selected plaintext asset is persisted.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfidentialState {
    pub identities: BTreeMap<String, defmi::confidential_notes::AssetIdentity>,
    pub notes: BTreeSet<String>,
    /// Tagged escrow values; the ordinary reservation stores normalized credit
    /// values under G. Their full equality proof is verified on admission.
    pub reservation_values: BTreeMap<String, [u8; 32]>,
    pub refunds: BTreeMap<String, defmi::confidential_notes::RetainedRefund>,
    pub claim_assets: BTreeMap<String, zkfmi_crypto::sealed::SealedMessage>,
}

impl ConfidentialState {
    pub fn is_empty(&self) -> bool {
        self.identities.is_empty()
            && self.notes.is_empty()
            && self.reservation_values.is_empty()
            && self.refunds.is_empty()
            && self.claim_assets.is_empty()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransitionReceipt {
    pub transaction_id: Id,
    pub statement: [u8; 32],
    pub before_root: [u8; 32],
    pub after_root: [u8; 32],
}

mod apply;
#[cfg(test)]
mod tests;
mod validate;

pub fn id_key(id: &[u8; 32]) -> String {
    hex::encode(id)
}

pub fn admission_committee_key(venue_id: &[u8; 32], epoch: u64) -> String {
    format!("{}:{epoch:020}", hex::encode(venue_id))
}

pub fn cross_domain_committee_key(domain_id: &[u8; 32], epoch: u64) -> String {
    format!("{}:{epoch:020}", hex::encode(domain_id))
}

pub fn admission_entry_key(batch_id: &[u8; 32], sequence: u64) -> String {
    format!("{}:{sequence:020}", hex::encode(batch_id))
}

fn is_hex_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
