//! The transactions of the note ledger as they travel: their bodies, what the quorum signs
//! to approve them, and their canonical bytes.

use defmi::facility::QuorumApproval;
use defmi::pqc_notes::proof::IssuanceTerms;
use defmi::pqc_notes::{Digest512, TransitionStatement};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::{
    action_digest, canonical_base64, decode, sha512, ABORT_METHOD, BEGIN_METHOD, CHUNK_METHOD,
    COMMIT_METHOD, LEGACY_ABORT_METHOD, LEGACY_BEGIN_METHOD, LEGACY_CHUNK_METHOD,
    LEGACY_COMMIT_METHOD, PROOF_CHUNK_BYTES, ROLLOVER_METHOD,
};
use crate::{
    block::MAX_TRANSACTION_BYTES, execution::require_keys, transaction::TransactionEnvelope,
};

const BEGIN_DOMAIN: &[u8] = b"QOMM:DEFMI:RESEARCH-PQC-NOTES:BEGIN:v1";
const CHUNK_DOMAIN: &[u8] = b"QOMM:DEFMI:RESEARCH-PQC-NOTES:CHUNK:v1";
const COMMIT_DOMAIN: &[u8] = b"QOMM:DEFMI:RESEARCH-PQC-NOTES:COMMIT:v1";
const ABORT_DOMAIN: &[u8] = b"QOMM:DEFMI:RESEARCH-PQC-NOTES:ABORT:v1";
const ROLLOVER_DOMAIN: &[u8] = b"QOMM:DEFMI:RESEARCH-PQC-NOTES:ROLLOVER:v1";

/// What a transition is proved against, as a transaction names it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum BasisRequest {
    Issue {
        terms: IssuanceTerms,
    },
    /// Entries `window_start .. window_start + window_notes` of the ledger's note list.
    /// Used by both `Transfer` and `Reserve`.
    Transfer {
        window_start: u64,
        window_notes: u32,
    },
    /// Live reservations held by this ledger, in the exact order required by `Fill` or `Release`.
    Reservations {
        reservation_ids: Vec<Digest512>,
    },
}

/// The body of a begin transaction.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransitionRequest {
    pub statement: TransitionStatement,
    pub basis: BasisRequest,
    pub proof_len: u64,
    pub proof_sha512: Digest512,
}

impl TransitionRequest {
    pub fn new(statement: TransitionStatement, basis: BasisRequest, proof: &[u8]) -> Self {
        Self {
            statement,
            basis,
            proof_len: proof.len() as u64,
            proof_sha512: sha512(proof),
        }
    }

    pub(super) fn chunk_count(&self) -> usize {
        (self.proof_len as usize).div_ceil(PROOF_CHUNK_BYTES)
    }

    pub(super) fn chunk_len(&self, index: usize) -> usize {
        (self.proof_len as usize - index * PROOF_CHUNK_BYTES).min(PROOF_CHUNK_BYTES)
    }
}

/// The body of a chunk transaction: the next `PROOF_CHUNK_BYTES` of the proof, or its tail.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProofChunk {
    pub operation_id: Digest512,
    pub index: u32,
    #[serde(with = "canonical_base64")]
    pub data: Vec<u8>,
}

impl ProofChunk {
    pub fn from_proof(operation_id: Digest512, proof: &[u8], index: u32) -> Result<Self, String> {
        let data = proof
            .chunks(PROOF_CHUNK_BYTES)
            .nth(index as usize)
            .ok_or("the proof has no such chunk")?;
        Ok(Self {
            operation_id,
            index,
            data: data.to_vec(),
        })
    }
}

/// The body of a commit or an abort transaction.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperationRef {
    pub operation_id: Digest512,
}

/// The body of an epoch rollover transaction.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EpochRolloverRequest {
    pub expected_epoch: u64,
}

/// A transaction of this ledger.
#[derive(Clone, Debug)]
pub enum Action {
    Begin(Box<TransitionRequest>),
    Chunk(ProofChunk),
    Commit(Digest512),
    Abort(Digest512),
    RolloverEpoch(EpochRolloverRequest),
}

impl Action {
    pub fn begin(request: TransitionRequest) -> Self {
        Action::Begin(Box::new(request))
    }

    pub fn rollover_epoch(expected_epoch: u64) -> Self {
        Action::RolloverEpoch(EpochRolloverRequest { expected_epoch })
    }

    /// The method and the name of the field that carries the transaction's body.
    fn wire(&self) -> (&'static str, &'static str) {
        match self {
            Action::Begin(_) => (BEGIN_METHOD, "transition"),
            Action::Chunk(_) => (CHUNK_METHOD, "chunk"),
            Action::Commit(_) => (COMMIT_METHOD, "commit"),
            Action::Abort(_) => (ABORT_METHOD, "abort"),
            Action::RolloverEpoch(_) => (ROLLOVER_METHOD, "rollover"),
        }
    }

    pub(super) fn decode(method: &str, params: &Map<String, Value>) -> Result<Self, String> {
        let reference = |body| decode::<OperationRef>(body, "operation").map(|r| r.operation_id);
        let read = |name: &'static str| {
            require_keys(params, &[name, "approval", "expectedBeforeRoot"])?;
            params.get(name).ok_or(format!("missing field {name}"))
        };
        match method {
            BEGIN_METHOD | LEGACY_BEGIN_METHOD => {
                decode(read("transition")?, "transition").map(Action::begin)
            }
            CHUNK_METHOD | LEGACY_CHUNK_METHOD => {
                decode(read("chunk")?, "chunk").map(Action::Chunk)
            }
            COMMIT_METHOD | LEGACY_COMMIT_METHOD => reference(read("commit")?).map(Action::Commit),
            ABORT_METHOD | LEGACY_ABORT_METHOD => reference(read("abort")?).map(Action::Abort),
            ROLLOVER_METHOD => decode(read("rollover")?, "rollover").map(Action::RolloverEpoch),
            _ => Err(format!("{method} is not a PQC note transaction")),
        }
    }

    /// What the deployment's quorum signs to approve the transaction. For a chunk that is
    /// its digest and length, not a second copy of its bytes.
    pub fn approval_statement(&self) -> Result<[u8; 32], String> {
        match self {
            Action::Begin(request) => action_digest(BEGIN_DOMAIN, request.as_ref()),
            Action::Chunk(chunk) => action_digest(
                CHUNK_DOMAIN,
                &(
                    chunk.operation_id,
                    chunk.index,
                    sha512(&chunk.data),
                    chunk.data.len() as u64,
                ),
            ),
            Action::Commit(operation_id) => action_digest(COMMIT_DOMAIN, operation_id),
            Action::Abort(operation_id) => action_digest(ABORT_DOMAIN, operation_id),
            Action::RolloverEpoch(rollover) => action_digest(ROLLOVER_DOMAIN, rollover),
        }
    }

    /// The canonical transaction bytes, carrying `approval` over [`Self::approval_statement`].
    pub fn encode(
        &self,
        approval: &QuorumApproval,
        before_root: [u8; 32],
    ) -> Result<Vec<u8>, String> {
        let (method, name) = self.wire();
        let body = match self {
            Action::Begin(request) => serde_json::to_value(request),
            Action::Chunk(chunk) => serde_json::to_value(chunk),
            Action::Commit(operation_id) | Action::Abort(operation_id) => {
                serde_json::to_value(OperationRef {
                    operation_id: *operation_id,
                })
            }
            Action::RolloverEpoch(rollover) => serde_json::to_value(rollover),
        }
        .map_err(|error| error.to_string())?;
        let params = json!({
            name: body,
            "approval": approval_json(approval),
            "expectedBeforeRoot": hex::encode(before_root),
        });
        let transaction = TransactionEnvelope::new(method, params)?.encode()?;
        if transaction.len() > MAX_TRANSACTION_BYTES {
            return Err(format!(
                "PQC note transaction has {} bytes; maximum is {MAX_TRANSACTION_BYTES}",
                transaction.len()
            ));
        }
        Ok(transaction)
    }
}

/// The governance approval in the wire shape every DeFMI transaction carries.
fn approval_json(approval: &QuorumApproval) -> Value {
    json!({
        "statement": hex::encode(approval.statement),
        "signerEpoch": approval.signer_epoch,
        "suite": approval.suite,
        "committeeDigest": hex::encode(approval.committee_digest),
        "domain": approval.domain,
        "beforeRoot": hex::encode(approval.before_root),
        "approvals": approval.approvals.iter().map(|signed| json!({
            "nodeID": signed.node_id,
            "signature": hex::encode(&signed.signature),
        })).collect::<Vec<_>>(),
    })
}
