//! Fail-closed Avalanche custom-VM JSON-RPC client and projection bridge.

mod confidential;
pub use confidential::{CanonicalConfidentialClaim, CanonicalConfidentialNotePage};

use crate::application_reservation::{
    ApplicationNoteReservation, ApplicationReservationBinding, ApplicationReserveScope,
    VerifiedApplicationNoteReservation,
};
use crate::facility::{
    AccountOpening, AdmissionBatchPlan, AdmissionBatchSnapshot, AdmissionCommitteePlan,
    AdmissionSlotAdvance, AssetDefinition, AssetKind, CreditFacilityAmendment,
    CreditFacilityAmendmentProof, CreditFacilityControl, CreditFacilityGrant,
    CreditFacilityRelationProof, CreditFacilitySnapshot, CreditFacilityStatus,
    CreditFacilityTransition, DefmiFacility, GuarantorDefinition, GuarantorKind,
    ProductReleaseOrder, ProductSettlementBatch, ProductSettlementOrder, QuorumApproval,
    QuorumAuthorizer, ReservationAuthorization, ReservationEscrow, SettlementOrder,
    SettlementReceipt,
};
use crate::note_chain::{
    standing_pool_product_settlement_statement, CsdIssuerControl, CsdIssuerDefinition,
    DelegatedNoteSettlementOrder, EscrowClaimSpend, NoteClaim, NoteClaimKind,
    NoteClaimMaterialization, NoteIssuance, NoteOutput, NoteReservationEscrow, NoteSettlementOrder,
    NoteSpend, ProductNoteNoFillReleaseOrder, ProductNoteReleaseOrder, ProductNoteSettlementBatch,
    ProductNoteSettlementOrder, StandingNotePoolAllocation, StandingNotePoolRegistration,
};
use crate::notes::NoteLedger;
use crate::participant::{
    AccountBinding, EntityApproval, MandateControl, MandateReservation,
    MandateReservationTransition, MpcService, ParticipantControl, ParticipantServiceBinding,
    RegisterParticipant, RegistryConfiguration, RotateParticipantKey, StandingMandate,
};
use crate::product_evidence::{MpcNoFillEvidence, ProductSettlementEvidence};
use crate::settlement_verifier::SettlementVerifierConfig;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::scalar::Scalar;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use rand_core::{CryptoRng, RngCore};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use zkfmi_zk::pedersen::Pedersen;
use zkpi::typed::TypedInstruction;
use zkpi::Venue;
use zkpi_committee::mandate::{MakerPolicyMandate, TakerExecutionMandate};
use zkpi_committee::order::NodeAdmissionAttestation;
use zkpi_proofs::opening_envelope::{EncryptedOpeningShare, OpeningEnvelope};
use zkpi_proofs::price_limit::PriceLimitProof;

const MAX_RESPONSE: usize = 1_048_576;
// Live operations observe the same transaction until consensus decides it.
const CONSENSUS_POLL_INTERVAL: Duration = Duration::from_millis(200);

mod client_rpc;
mod client_trait;
mod encode;
mod facility_bridge;
mod note_bridge;
mod rpc;
mod types;

pub use client_trait::AvalancheClient;
#[allow(unused_imports)]
use encode::*;
pub use facility_bridge::FacilityAvalancheBridge;
pub use note_bridge::AvalancheNoteBridge;
#[allow(unused_imports)]
use rpc::*;
pub use rpc::{AvalancheRpcClient, PublicEvmRpcClient};
#[allow(unused_imports)]
use types::*;
pub use types::{
    AcceptedTransition, CanonicalAdmissionCursor, CanonicalApplicationReservation, CanonicalAsset,
    CanonicalCreditFacility, CanonicalCreditHold, CanonicalCsdIssuer, CanonicalGuarantor,
    CanonicalNote, CanonicalNoteClaim, CanonicalNoteClaimPage, CanonicalNotePage,
    CanonicalNoteReservation, CanonicalNoteSerial, CanonicalSettlementVerifier,
    CanonicalStandingNotePool, StandingNotePoolAllocationPreview,
    StandingPoolProductSettlementRequest, TransactionFinality,
};
