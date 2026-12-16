//! Bank-of-Japan-style common collateral and intraday overdraft.
//!
//! This is deliberately not a prefunded guarantee account.  A participating
//! legal entity has one common collateral pool.  Its usable intraday liquidity
//! is derived from the pool after subtracting other secured central-bank
//! exposures, outstanding overdraft and still-live settlement reservations.
//! JGB receipt, pledge, overdraft draw and payment can then be applied as one
//! state transition, matching BOJ-NET's simultaneous collateral facility.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const BPS: u128 = 10_000;
const PRICE_SCALE: u128 = 1_000_000;
const INDEX_SCALE: u128 = 1_000_000;
const PAR: u128 = 100;
const ZERO: [u8; 32] = [0; 32];

mod book;
#[cfg(test)]
mod tests;
mod types;

pub use book::BojLiquidityBook;
pub use types::*;

pub fn operation_statement<T: Serialize>(
    operation: &[u8],
    request: &T,
) -> Result<[u8; 32], String> {
    let encoded = serde_json::to_vec(request).map_err(|error| error.to_string())?;
    let mut hash = Sha256::new();
    hash.update(b"QOMM:DEFMI:BOJ-LIQUIDITY:v1");
    hash.update((operation.len() as u64).to_be_bytes());
    hash.update(operation);
    hash.update((encoded.len() as u64).to_be_bytes());
    hash.update(encoded);
    Ok(hash.finalize().into())
}

fn key(value: &[u8; 32]) -> String {
    hex::encode(value)
}

fn has_zero(values: &[[u8; 32]]) -> bool {
    values.contains(&ZERO)
}

fn check_sequence(actual: u64, expected: u64) -> Result<(), BojLiquidityError> {
    if actual != expected {
        return Err(BojLiquidityError::StaleSequence);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BojLiquidityError {
    #[error("invalid BOJ liquidity operation")]
    InvalidOperation,
    #[error("operation identifier was already used")]
    DuplicateOperation,
    #[error("invalid BOJ participant")]
    InvalidParticipant,
    #[error("participant already exists")]
    DuplicateParticipant,
    #[error("unknown BOJ participant")]
    UnknownParticipant,
    #[error("participant cannot receive new intraday credit")]
    ParticipantUnavailable,
    #[error("invalid JGB collateral")]
    InvalidCollateral,
    #[error("unknown JGB collateral")]
    UnknownCollateral,
    #[error("collateral valuation is stale")]
    StaleValuation,
    #[error("invalid intraday liquidity reservation")]
    InvalidReservation,
    #[error("unknown intraday liquidity reservation")]
    UnknownReservation,
    #[error("invalid BOJ current-account funds receipt")]
    InvalidFundsReceipt,
    #[error("BOJ current-account funds receipt was already applied")]
    DuplicateFundsReceipt,
    #[error("collateral surplus is insufficient")]
    InsufficientCollateral,
    #[error("invalid simultaneous collateral DvP")]
    InvalidSettlement,
    #[error("expected sequence does not match authoritative state")]
    StaleSequence,
    #[error("business-day close was requested before the repayment deadline")]
    TooEarlyForEndOfDay,
    #[error("BOJ business day was already closed")]
    BusinessDayAlreadyClosed,
    #[error("invalid BOJ business-day transition")]
    InvalidBusinessDay,
    #[error("arithmetic overflow")]
    ArithmeticOverflow,
    #[error("stored BOJ liquidity state is invalid")]
    InvalidStoredState,
}
