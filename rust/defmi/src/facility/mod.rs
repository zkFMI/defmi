//! Chain-neutral, durable DeFMI settlement facility.
//!
//! The existing crate contains the proof-aware settlement primitives.  This
//! replay/nullifier protection, k-of-n authorization, and signed receipts.

use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use merlin::Transcript;
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use zkfmi_crypto::{
    hybrid::signature::{HybridSigner, HybridVerifier},
    key::KeyPurpose,
    mode::DeploymentCryptoPolicy,
    traits::{Signer as CryptoSigner, Verifier as CryptoVerifier},
};
use zkfmi_zk::pedersen::Pedersen;

use crate::MAX_UNIX_TIME;

const DOMAIN: &[u8] = b"QOMM:DEFMI:FACILITY:v3";
const ASSET_DOMAIN: &[u8] = b"QOMM:DEFMI:ASSET:v1";
const ACCOUNT_DOMAIN: &[u8] = b"QOMM:DEFMI:ACCOUNT:v1";
const GUARANTOR_DOMAIN: &[u8] = b"QOMM:DEFMI:GUARANTOR:v1";
const CREDIT_GRANT_DOMAIN: &[u8] = b"QOMM:DEFMI:CREDIT:GRANT:v1";
const CREDIT_TRANSITION_DOMAIN: &[u8] = b"QOMM:DEFMI:CREDIT:TRANSITION:v1";
const CREDIT_CONTROL_DOMAIN: &[u8] = b"QOMM:DEFMI:CREDIT:CONTROL:v1";
const CREDIT_AMENDMENT_DOMAIN: &[u8] = b"QOMM:DEFMI:CREDIT:AMENDMENT:v1";
const CREDIT_AMENDMENT_CONTEXT_DOMAIN: &[u8] = b"QOMM:DEFMI:CREDIT:AMENDMENT:CONTEXT:v1";
const CREDIT_AMENDMENT_PROOF_DOMAIN: &[u8] = b"QOMM:DEFMI:CREDIT:AMENDMENT:PROOF:v1";
const CREDIT_RELATION_CONTEXT_DOMAIN: &[u8] = b"QOMM:DEFMI:CREDIT:RELATION:CONTEXT:v1";
const CREDIT_RELATION_PROOF_DOMAIN: &[u8] = b"QOMM:DEFMI:CREDIT:RELATION:PROOF:v1";
const CREDIT_THRESHOLD_DVP_RELATION_DOMAIN: &[u8] = b"QOMM:DEFMI:CREDIT:THRESHOLD-DVP-RELATION:v1";
const GUARANTOR_SIGNATURE_DOMAIN: &[u8] = b"QOMM:DEFMI:GUARANTOR:SIGNATURE:v1";
const RESERVATION_DOMAIN: &[u8] = b"QOMM:DEFMI:BOUND-RESERVATION:v1";
const RESERVATION_ESCROW_DOMAIN: &[u8] = b"QOMM:DEFMI:RESERVATION-ESCROW:v1";
const ADMISSION_BATCH_DOMAIN: &[u8] = b"QOMM:DEFMI:ADMISSION-BATCH:v1";
const ADMISSION_COMMITTEE_DOMAIN: &[u8] = b"QOMM:DEFMI:ADMISSION-COMMITTEE:v2";
const ADMISSION_ADVANCE_DOMAIN: &[u8] = b"QOMM:DEFMI:ADMISSION-ADVANCE:v1";
const PRODUCT_RELEASE_DOMAIN: &[u8] = b"QOMM:DEFMI:PRODUCT-RELEASE:v1";
const SETTLEMENT_DOMAIN: &[u8] = b"QOMM:DEFMI:SETTLEMENT:v1";
const PRODUCT_SETTLEMENT_DOMAIN: &[u8] = b"QOMM:DEFMI:PRODUCT-SETTLEMENT:v1";
const PRODUCT_SETTLEMENT_BATCH_DOMAIN: &[u8] = b"QOMM:DEFMI:PRODUCT-SETTLEMENT-BATCH:v1";
const RECEIPT_DOMAIN: &[u8] = b"QOMM:DEFMI:RECEIPT:v2";
// v2 commits the global operation replay set. In v1, two nodes could expose
// the same root while disagreeing about whether an operation ID was spent.
// v3 additionally commits the governance-pinned quote/zkPI verifier epochs.
const STATE_DOMAIN: &[u8] = b"QOMM:DEFMI:STATE:v3";
pub const ZERO: [u8; 32] = [0; 32];
pub type AccountState = ([u8; 32], [u8; 32], u64);

mod admission;
mod credit_proofs;
mod credit_types;
mod engine_admission;
mod engine_batch;
mod engine_credit;
mod engine_db;
mod engine_reservations;
mod engine_settle;
mod orders;
mod quorum;
#[cfg(test)]
mod tests;

use admission::{canonical, digest, nonzero, parse_hex32, ProductDvpEvidence};
pub use admission::{
    reserve_handle_for, AdmissionBatchPlan, AdmissionBatchSnapshot, AdmissionCommitteePlan,
    AdmissionSlotAdvance,
};
use credit_proofs::verify_credit_relation_equations;
pub use credit_proofs::{
    CreditAmendmentMode, CreditControlAction, CreditFacilityAmendment,
    CreditFacilityAmendmentProof, CreditFacilityControl, CreditFacilityRelationProof,
    CreditFacilitySnapshot, CreditHoldSnapshot,
};
pub use credit_types::{
    sign_guarantor_message, verify_guarantor_signature, AccountOpening, AssetDefinition, AssetKind,
    CreditFacilityGrant, CreditFacilityStatus, CreditFacilityTransition, CreditTransitionKind,
    GuarantorDefinition, GuarantorKind,
};
use orders::verify_threshold_dvp_relation;
pub(crate) use orders::ReservationExecution;
pub use orders::{
    bind_threshold_dvp_relation, build_threshold_dvp_consumption,
    build_threshold_dvp_consumption_from_snapshot, ProductReleaseOrder, ProductSettlementBatch,
    ProductSettlementBatchMember, ProductSettlementOrder, ReservationAuthorization,
    ReservationConsumption, ReservationEscrow, ReservationRole, SettlementOrder, StateLeg,
};
use quorum::{blob, quoted, Database, ReceiptWire};
pub use quorum::{NodeApproval, QuorumApproval, QuorumAuthorizer, SettlementReceipt};

pub struct DefmiFacility {
    path: PathBuf,
    database: Mutex<Database>,
    pub authorizer: QuorumAuthorizer,
    receipt_key: Arc<HybridSigner>,
    pub receipt_public_key: Vec<u8>,
}
