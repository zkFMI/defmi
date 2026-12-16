//! Canonical Avalanche projection for DeFMI's account-free note rail.
//!
//! The cryptographic objects stay in Rust and are verified before a projection
//! can be built.  Avalanche stores only one-time note data, anonymity-set
//! roots, one-use serial points, proof digests, and the k-of-n-approved state
//! transition.  No stable account handle or owner identifier crosses this
//! boundary.

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

use crate::facility::{
    CreditFacilityTransition, CreditTransitionKind, ProductSettlementBatchMember,
    ReservationAuthorization, ReservationConsumption, ReservationRole, ZERO,
};
use crate::note_settlement::{NoteDefmi, NoteDvpPackage};
use crate::notes::{Address, Note, NoteLedger, SpendProof};
use crate::settlement::ThresholdDvpPackage;
use crate::MAX_UNIX_TIME;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use zkfmi_zk::pedersen::Pedersen;
use zkpi::{
    frost,
    typed::{OperationKind, TradeDirection, TypedInstruction},
};
use zkpi_committee::standing_pool::{
    standing_note_pool_delegation_digest as shared_standing_note_pool_delegation_digest,
    standing_note_pool_id as shared_standing_note_pool_id, StandingPoolAllocationBinding,
    StandingPoolMakerAuthorization, StandingPoolNote,
};
use zkpi_proofs::opening_envelope::{opening_context, OpeningEnvelope};

const NOTE_OUTPUT_DOMAIN: &[u8] = b"QOMM:DEFMI:NOTE-OUTPUT:v2";
const NOTE_ISSUE_DOMAIN: &[u8] = b"QOMM:DEFMI:NOTE-ISSUE:v2";
const NOTE_RING_DOMAIN: &[u8] = b"QOMM:DEFMI:NOTE-RING:v1";
const NOTE_SETTLEMENT_DOMAIN: &[u8] = b"QOMM:DEFMI:NOTE-SETTLEMENT:v1";
const NOTE_CLAIM_DOMAIN: &[u8] = b"QOMM:DEFMI:NOTE-CLAIM:v1";
const DELEGATED_NOTE_SETTLEMENT_DOMAIN: &[u8] = b"QOMM:DEFMI:DELEGATED-NOTE-SETTLEMENT:v1";
const NOTE_CLAIM_MATERIALIZE_DOMAIN: &[u8] = b"QOMM:DEFMI:NOTE-CLAIM-MATERIALIZE:v1";
const NOTE_CLAIM_RECIPIENT_DOMAIN: &[u8] = b"QOMM:DEFMI:NOTE-CLAIM-RECIPIENT:v1";
const NOTE_RESERVATION_ESCROW_DOMAIN: &[u8] = b"QOMM:DEFMI:NOTE-RESERVATION-ESCROW:v1";
const STANDING_NOTE_POOL_DOMAIN: &[u8] = b"QOMM:DEFMI:STANDING-NOTE-POOL:v1";
const STANDING_NOTE_POOL_ALLOCATION_DOMAIN: &[u8] = b"QOMM:DEFMI:STANDING-NOTE-POOL-ALLOCATION:v2";
const PRODUCT_NOTE_RELEASE_DOMAIN: &[u8] = b"QOMM:DEFMI:PRODUCT-NOTE-RELEASE:v1";
const PRODUCT_NOTE_NO_FILL_RELEASE_DOMAIN: &[u8] = b"QOMM:DEFMI:PRODUCT-NOTE-NO-FILL-RELEASE:v1";
const PRODUCT_NOTE_SETTLEMENT_DOMAIN: &[u8] = b"QOMM:DEFMI:PRODUCT-NOTE-SETTLEMENT:v1";
const STANDING_POOL_PRODUCT_SETTLEMENT_DOMAIN: &[u8] =
    b"QOMM:DEFMI:STANDING-POOL-PRODUCT-SETTLEMENT:v1";
const PRODUCT_SETTLEMENT_BATCH_DOMAIN: &[u8] = b"QOMM:DEFMI:PRODUCT-SETTLEMENT-BATCH:v1";
const NOTE_CLAIM_OWNERSHIP_DOMAIN: &[u8] = b"QOMM:DEFMI:NOTE-CLAIM-OWNERSHIP:v1";
const CSD_ISSUER_DOMAIN: &[u8] = b"QOMM:DEFMI:CSD-ISSUER:v2";
const CSD_ISSUER_CONTROL_DOMAIN: &[u8] = b"QOMM:DEFMI:CSD-ISSUER-CONTROL:v1";
const CSD_NOTE_AUTHORIZATION_DOMAIN: &[u8] = b"QOMM:DEFMI:CSD-NOTE-AUTHORIZATION:v2";

pub use crate::notes::{note_spend_output_count_is_provable, MAX_NOTE_SPEND_OUTPUTS};

mod claims;
mod notes;
mod pools;
mod product_settlement;

pub use claims::{
    escrow_claim_serial, materialize_claim, note_claim_recipient_commitment,
    verify_claim_materialization, ClaimAuthorizationCommitment, ClaimOwnershipProof,
    DelegatedNoteSettlementOrder, EscrowClaimSpend, NoteClaim, NoteClaimKind,
    NoteClaimMaterialization,
};
#[allow(unused_imports)]
use notes::{canonical, digest, nonzero};
pub use notes::{
    note_ring_root, note_spend_dimensions_are_canonical, CsdIssuerControl, CsdIssuerControlKind,
    CsdIssuerDefinition, NoteIssuance, NoteOutput, NoteSettlementOrder, NoteSpend, MAX_NOTE_RING,
    MIN_NOTE_RING,
};
pub use pools::{
    standing_note_pool_delegation_digest, standing_note_pool_id, NoteReservationEscrow,
    StandingNotePoolAllocation, StandingNotePoolRegistration,
};
pub use product_settlement::{
    standing_pool_product_settlement_statement, DelegatedClaimOpenings, DelegatedNoteLegProjection,
    NoteLegProjection, ProductNoteBindings, ProductNoteNoFillReleaseOrder, ProductNoteReleaseOrder,
    ProductNoteSettlementBatch, ProductNoteSettlementOrder,
    VerifiedDelegatedNoteSettlementProjection, VerifiedNoteSettlementProjection,
};

pub fn point_bytes(point: &RistrettoPoint) -> [u8; 32] {
    point.compress().to_bytes()
}
