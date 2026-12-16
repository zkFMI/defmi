//! Standard legal-entity participation modules for a shared DeFMI domain.
//!
//! A participant module is deliberately not a private copy of the canonical
//! ledger.  It binds one verified legal entity to purpose-specific keys,
//! opaque account references, service subscriptions and bounded standing
//! settlement mandates.  Balances, title, collateral and credit utilisation
//! remain on the shared authoritative DeFMI books.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::MAX_UNIX_TIME;

pub type Identifier = [u8; 32];
pub type Commitment = [u8; 32];

const ZERO: [u8; 32] = [0; 32];
const CONFIG_DOMAIN: &[u8] = b"QOMM:DEFMI:PARTICIPANT-CONFIG:v1";
const PARTICIPANT_DOMAIN: &[u8] = b"QOMM:DEFMI:PARTICIPANT:v1";
const CONTROL_DOMAIN: &[u8] = b"QOMM:DEFMI:PARTICIPANT-CONTROL:v1";
const KEY_ROTATION_DOMAIN: &[u8] = b"QOMM:DEFMI:PARTICIPANT-KEY-ROTATION:v1";
const ACCOUNT_BINDING_DOMAIN: &[u8] = b"QOMM:DEFMI:PARTICIPANT-ACCOUNT:v1";
const SERVICE_DOMAIN: &[u8] = b"QOMM:DEFMI:MPC-SERVICE:v1";
const SERVICE_BINDING_DOMAIN: &[u8] = b"QOMM:DEFMI:PARTICIPANT-SERVICE:v1";
const MANDATE_DOMAIN: &[u8] = b"QOMM:DEFMI:STANDING-MANDATE:v1";
const MANDATE_CONTROL_DOMAIN: &[u8] = b"QOMM:DEFMI:STANDING-MANDATE-CONTROL:v1";
const RESERVATION_DOMAIN: &[u8] = b"QOMM:DEFMI:MANDATE-RESERVATION:v1";
const RESERVATION_TRANSITION_DOMAIN: &[u8] = b"QOMM:DEFMI:MANDATE-RESERVATION-TRANSITION:v1";
const AUTOMATIC_TRANSITION_DOMAIN: &[u8] = b"QOMM:DEFMI:AUTOMATIC-MANDATE-TRANSITION:v1";
const ENTITY_SIGNATURE_DOMAIN: &[u8] = b"QOMM:DEFMI:ENTITY-SIGNATURE:v1";

fn id_key(id: &Identifier) -> String {
    hex::encode(id)
}

fn digest<T: Serialize>(domain: &[u8], value: &T) -> Result<Commitment, ParticipantError> {
    let encoded = serde_json::to_vec(value).map_err(|_| ParticipantError::Encoding)?;
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update((encoded.len() as u64).to_be_bytes());
    hash.update(encoded);
    Ok(hash.finalize().into())
}

fn valid_ascii(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:/+-".contains(c))
}

fn valid_window(valid_from: u64, valid_until: u64) -> bool {
    valid_from > 0 && valid_from <= valid_until && valid_until <= MAX_UNIX_TIME
}

fn verifying_key(bytes: &[u8; 32]) -> Result<VerifyingKey, ParticipantError> {
    if *bytes == ZERO {
        return Err(ParticipantError::InvalidKey);
    }
    VerifyingKey::from_bytes(bytes).map_err(|_| ParticipantError::InvalidKey)
}

mod registry;
#[cfg(test)]
mod tests;
mod types;

pub use registry::ParticipantRegistry;
pub use types::*;

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum ParticipantError {
    #[error("participant registry is not configured")]
    RegistryNotConfigured,
    #[error("participant registry is already configured")]
    RegistryAlreadyConfigured,
    #[error("participant registry configuration is invalid")]
    InvalidConfiguration,
    #[error("participant definition is invalid")]
    InvalidParticipant,
    #[error("participant key is invalid")]
    InvalidKey,
    #[error("participant control is invalid")]
    InvalidControl,
    #[error("participant is already registered")]
    DuplicateParticipant,
    #[error("participant is unknown")]
    UnknownParticipant,
    #[error("participant is unavailable")]
    ParticipantUnavailable,
    #[error("required participant role is missing")]
    MissingRole,
    #[error("entity approval is invalid")]
    InvalidEntityApproval,
    #[error("service definition is invalid")]
    InvalidService,
    #[error("service is already registered")]
    DuplicateService,
    #[error("service is unknown")]
    UnknownService,
    #[error("service is unavailable")]
    ServiceUnavailable,
    #[error("participant binding is invalid")]
    InvalidBinding,
    #[error("participant binding is already registered")]
    DuplicateBinding,
    #[error("participant binding is unknown")]
    UnknownBinding,
    #[error("standing mandate is invalid")]
    InvalidMandate,
    #[error("standing mandate is already registered")]
    DuplicateMandate,
    #[error("standing mandate is unknown")]
    UnknownMandate,
    #[error("mandate reservation is invalid")]
    InvalidReservation,
    #[error("mandate reservation is already registered")]
    DuplicateReservation,
    #[error("mandate reservation is unknown")]
    UnknownReservation,
    #[error("operation identifier was already used")]
    OperationAlreadyUsed,
    #[error("request was built against a stale sequence")]
    StaleSequence,
    #[error("request is outside its validity window")]
    OutsideValidityWindow,
    #[error("participant registry arithmetic overflow")]
    ArithmeticOverflow,
    #[error("participant registry encoding failed")]
    Encoding,
    #[error("participant registry state is internally inconsistent")]
    InvalidState,
}
