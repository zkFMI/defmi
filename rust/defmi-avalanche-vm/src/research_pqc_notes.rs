//! Post-quantum notes on a fresh PQC-on network: issuance and transfer.
//!
//! A transition enters in three kinds of transaction, each approved by the deployment's
//! quorum like every other: **begin** fixes the statement, what it is proved against and
//! the proof's length and digest; **chunk** carries the proof, which does not fit one
//! transaction; **commit** makes every validator check the proof and ends the transition:
//! if the proof verifies, the output notes are appended and the nullifiers marked spent,
//! and if it does not, the transition is dropped. **Abort** drops a transition that was
//! begun and will not be committed.
//!
//! The list of notes only grows. A spend is proved against a run of consecutive entries
//! of it, so the run a proof names stays the same forever and no history of roots is kept.
//!
//! A begun transition reserves what it will write: its nullifiers, its output commitments
//! and, for an issuance, its amount of the published supply. A commit therefore depends on
//! its proof alone.
//!
//! Every accepted transaction advances the ledger's sequence, so no state root occurs
//! twice. An approval is bound to the root it was given at and thus admits one transaction.
//!
//! A validator does proof work in one place, the commit, and a commit that reaches it is
//! accepted whatever the proof says. One approval therefore buys at most one check of one
//! proof. Begin, chunk and abort build no circuit: a begin holds the announced length to
//! [`MAX_PROOF_BYTES`] and leaves the question whether it is the right length to the
//! verifier.
//!
//! Research build only. The whole state is one document, which bounds this ledger to
//! [`MAX_NOTES`] notes; the proof system has had no external review.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use defmi::facility::QuorumAuthorizer;
use defmi::pqc_notes::Digest512;
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha512};

use crate::{execution::authorize, state::State};

mod client;
mod ledger;
mod query;
#[cfg(test)]
mod tests;
mod wire;

pub use client::{
    prove_issue, prove_issue_unchecked, prove_transfer, prove_transfer_unchecked, ListedNote,
    PqcNoteFinalityStage, PqcOperationFinality,
};
pub use ledger::{NoteReceipt, ResearchPqcNotesState};
pub use query::QUERY_METHODS;
pub use wire::{
    Action, BasisRequest, EpochRolloverRequest, OperationRef, ProofChunk, TransitionRequest,
};

pub const BEGIN_METHOD: &str = "defmivm.issuePqcNoteBegin";
pub const CHUNK_METHOD: &str = "defmivm.issuePqcNoteProofChunk";
pub const COMMIT_METHOD: &str = "defmivm.issuePqcNoteCommit";
pub const ABORT_METHOD: &str = "defmivm.issuePqcNoteAbort";
pub const ROLLOVER_METHOD: &str = "defmivm.rolloverPqcNoteEpoch";
pub const LEGACY_BEGIN_METHOD: &str = "defmivm.issueResearchPqcNoteBegin";
pub const LEGACY_CHUNK_METHOD: &str = "defmivm.issueResearchPqcNoteProofChunk";
pub const LEGACY_COMMIT_METHOD: &str = "defmivm.issueResearchPqcNoteCommit";
pub const LEGACY_ABORT_METHOD: &str = "defmivm.issueResearchPqcNoteAbort";
pub const METHODS: [&str; 9] = [
    BEGIN_METHOD,
    CHUNK_METHOD,
    COMMIT_METHOD,
    ABORT_METHOD,
    ROLLOVER_METHOD,
    LEGACY_BEGIN_METHOD,
    LEGACY_CHUNK_METHOD,
    LEGACY_COMMIT_METHOD,
    LEGACY_ABORT_METHOD,
];

pub const PROOF_CHUNK_BYTES: usize = 512 * 1024;
/// Largest proof of one transition: joint multi-prover venue fills or four-in four-out transfers.
pub const MAX_PROOF_BYTES: usize = 8 * 1024 * 1024;
/// Proof bytes all pending transitions may reserve together.
pub const MAX_PENDING_PROOF_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PENDING_TRANSITIONS: usize = 4;
/// Active full notes retained per epoch before quorum-authorized epoch rollover archives
/// their encrypted openings into compact commitment epochs (eliminating any lifetime cap).
pub const MAX_NOTES: usize = 4096;

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute(
    method: &str,
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
    block_height: u64,
    transaction_id: [u8; 32],
    before_root: [u8; 32],
) -> Result<[u8; 32], String> {
    let action = Action::decode(method, params)?;
    let statement = action.approval_statement()?;
    authorize(state, params, statement, authorizer)?;
    match action {
        Action::Begin(request) => {
            let (parent, policy) = (state.root(), state.deployment_crypto_policy.clone());
            state
                .research_pqc_notes
                .begin(*request, parent, policy.as_ref(), timestamp)?;
        }
        Action::Chunk(chunk) => state.research_pqc_notes.append(chunk)?,
        Action::Commit(operation_id) => state.research_pqc_notes.commit(
            &operation_id,
            timestamp,
            block_height,
            transaction_id,
            before_root,
        )?,
        Action::Abort(operation_id) => state.research_pqc_notes.abort(&operation_id)?,
        Action::RolloverEpoch(rollover) => {
            let policy = state.deployment_crypto_policy.clone();
            state
                .research_pqc_notes
                .rollover_epoch(rollover.expected_epoch, policy.as_ref())?;
        }
    }
    let ledger = &mut state.research_pqc_notes;
    ledger.sequence = ledger
        .sequence
        .checked_add(1)
        .ok_or("PQC note ledger sequence overflow")?;
    Ok(statement)
}

/// Bytes as canonical base64 text.
mod canonical_base64 {
    use super::*;

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes = BASE64.decode(&text).map_err(serde::de::Error::custom)?;
        if BASE64.encode(&bytes) != text {
            return Err(serde::de::Error::custom("base64 is not canonical"));
        }
        Ok(bytes)
    }
}

fn decode<T: DeserializeOwned>(value: &Value, what: &str) -> Result<T, String> {
    T::deserialize(value).map_err(|error| format!("invalid PQC note {what}: {error}"))
}

fn field<T: DeserializeOwned>(params: &Value, name: &str) -> Result<T, String> {
    let value = params
        .get(name)
        .ok_or_else(|| format!("missing field {name}"))?;
    decode(value, name)
}

fn sha512(bytes: &[u8]) -> Digest512 {
    Digest512::from_bytes(Sha512::digest(bytes).into())
}

fn action_digest<T: Serialize>(domain: &[u8], value: &T) -> Result<[u8; 32], String> {
    let encoded = serde_json::to_vec(value).map_err(|error| error.to_string())?;
    Ok(Sha256::new()
        .chain_update(domain)
        .chain_update((encoded.len() as u64).to_be_bytes())
        .chain_update(encoded)
        .finalize()
        .into())
}
