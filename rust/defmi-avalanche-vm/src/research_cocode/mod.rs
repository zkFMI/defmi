//! Opt-in canonical binding for the code-based confidential-settlement trial.
//!
//! This module is intentionally excluded from the default VM build.  It owns
//! no balances and cannot issue assets.  Governance may register an immutable
//! four-handle research book whose initial commitment came from the native
//! private-book owners, upload one bounded proof through ordinary consensus
//! transactions, and advance only that book after the trial verifier accepts
//! the exact authoritative statement.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use defmi::facility::{QuorumApproval, QuorumAuthorizer};
use serde::{
    de::DeserializeOwned, ser::SerializeStruct, Deserialize, Deserializer, Serialize, Serializer,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256, Sha512};
use zkfmi_cosnark_trial::integration::{
    verify_serialized, verify_serialized_query_agreement, SettlementStatement,
};
use zkfmi_crypto::mode::{DeploymentCryptoPolicy, PqcMode};

use crate::{
    block::MAX_TRANSACTION_BYTES,
    execution::{authorize, require_keys},
    state::State,
    transaction::TransactionEnvelope,
};

pub const DEPLOYMENT_MODE: &str = "pq-only-research";
pub const PROOF_PROTOCOL: &str = "cocode-defmi-private-dvp-research-v1";
pub const QUERY_AGREEMENT_PROOF_PROTOCOL: &str =
    "cocode-defmi-private-dvp-research-v2-hybrid-query-agreement";
pub const ACCOUNT_ORDER: [&str; 4] = ["asset-seller", "asset-buyer", "cash-buyer", "cash-seller"];
pub const PROOF_CHUNK_BYTES: usize = 512 * 1024;
pub const MAX_PROOF_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_PROOF_CHUNKS: usize = MAX_PROOF_BYTES / PROOF_CHUNK_BYTES;
const MAX_POLICIES: usize = 8;
const MAX_BOOKS: usize = 64;
const MAX_ACTIVE_UPLOADS: usize = 4;
const MAX_RECEIPTS: usize = 4096;

const POLICY_DOMAIN: &[u8] = b"QOMM:DEFMI:RESEARCH-COCODE:POLICY:v1";
const BOOK_DOMAIN: &[u8] = b"QOMM:DEFMI:RESEARCH-COCODE:BOOK:v1";
const BEGIN_DOMAIN: &[u8] = b"QOMM:DEFMI:RESEARCH-COCODE:BEGIN:v1";
const CHUNK_DOMAIN: &[u8] = b"QOMM:DEFMI:RESEARCH-COCODE:CHUNK:v1";
const COMMIT_DOMAIN: &[u8] = b"QOMM:DEFMI:RESEARCH-COCODE:COMMIT:v1";
const BOOK_KEY_DOMAIN: &[u8] = b"QOMM:DEFMI:RESEARCH-COCODE:BOOK-KEY:v1";
const STATE_DOMAIN: &[u8] = b"QOMM:DEFMI:RESEARCH-COCODE:STATE:v1";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeploymentPolicy {
    pub deployment_id: String,
    pub deployment_mode: String,
    pub proof_protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_query_roster_sha512: Option<String>,
    pub parties: u16,
    pub max_corrupt: u16,
    pub max_proof_bytes: u64,
    pub proof_chunk_bytes: u32,
}

impl DeploymentPolicy {
    pub fn native_v1(deployment_id: impl Into<String>) -> Self {
        Self {
            deployment_id: deployment_id.into(),
            deployment_mode: DEPLOYMENT_MODE.into(),
            proof_protocol: PROOF_PROTOCOL.into(),
            trusted_query_roster_sha512: None,
            parties: 7,
            max_corrupt: 2,
            max_proof_bytes: MAX_PROOF_BYTES as u64,
            proof_chunk_bytes: PROOF_CHUNK_BYTES as u32,
        }
    }

    pub fn native_query_agreement(
        deployment_id: impl Into<String>,
        trusted_query_roster_sha512: impl Into<String>,
    ) -> Result<Self, String> {
        let mut policy = Self::native_v1(deployment_id);
        policy.proof_protocol = QUERY_AGREEMENT_PROOF_PROTOCOL.into();
        policy.trusted_query_roster_sha512 = Some(trusted_query_roster_sha512.into());
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_id(&self.deployment_id, "deployment ID")?;
        if self.deployment_mode != DEPLOYMENT_MODE
            || self.parties != 7
            || self.max_corrupt != 2
            || self.max_proof_bytes != MAX_PROOF_BYTES as u64
            || self.proof_chunk_bytes != PROOF_CHUNK_BYTES as u32
        {
            return Err("unsupported research CoCode deployment policy".into());
        }
        match (
            self.proof_protocol.as_str(),
            self.trusted_query_roster_sha512.as_deref(),
        ) {
            (PROOF_PROTOCOL, None) => {}
            (QUERY_AGREEMENT_PROOF_PROTOCOL, Some(pin)) => {
                validate_hex_128(pin, "trusted query roster digest")?;
            }
            _ => return Err("research proof protocol and trusted roster policy disagree".into()),
        }
        Ok(())
    }

    fn verify_proof(&self, proof: &[u8], expected: &SettlementStatement) -> Result<(), String> {
        self.validate()?;
        match self.trusted_query_roster_sha512.as_deref() {
            None => verify_serialized(proof, expected),
            Some(pin) => verify_serialized_query_agreement(proof, expected, pin),
        }
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        self.validate()?;
        action_digest(POLICY_DOMAIN, self)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountAssetHandle {
    pub account_handle: String,
    pub asset_handle: String,
}

impl AccountAssetHandle {
    pub fn new(account_handle: impl Into<String>, asset_handle: impl Into<String>) -> Self {
        Self {
            account_handle: account_handle.into(),
            asset_handle: asset_handle.into(),
        }
    }

    fn validate(&self) -> Result<(), String> {
        validate_id(&self.account_handle, "account handle")?;
        validate_id(&self.asset_handle, "asset handle")
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResearchBookGenesis {
    pub deployment_id: String,
    pub book_id: String,
    /// Ordered as `ACCOUNT_ORDER`; these are opaque handles, not balance issuance.
    pub handles: [AccountAssetHandle; 4],
    pub initial_commitment: String,
}

impl ResearchBookGenesis {
    pub fn new(
        deployment_id: impl Into<String>,
        book_id: impl Into<String>,
        handles: [AccountAssetHandle; 4],
        initial_commitment: impl Into<String>,
    ) -> Self {
        Self {
            deployment_id: deployment_id.into(),
            book_id: book_id.into(),
            handles,
            initial_commitment: initial_commitment.into(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_id(&self.deployment_id, "deployment ID")?;
        validate_id(&self.book_id, "book ID")?;
        validate_hex_128(&self.initial_commitment, "initial book commitment")?;
        let mut accounts = BTreeSet::new();
        for handle in &self.handles {
            handle.validate()?;
            if !accounts.insert(&handle.account_handle) {
                return Err("research book repeats an account handle".into());
            }
        }
        let traded_asset = &self.handles[0].asset_handle;
        let cash_asset = &self.handles[2].asset_handle;
        if traded_asset != &self.handles[1].asset_handle
            || cash_asset != &self.handles[3].asset_handle
            || traded_asset == cash_asset
        {
            return Err(
                "research book must pair one traded asset and one distinct cash asset in ACCOUNT_ORDER"
                    .into(),
            );
        }
        Ok(())
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        self.validate()?;
        action_digest(BOOK_DOMAIN, self)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProofManifest {
    pub deployment_mode: String,
    pub statement: SettlementStatement,
    pub proof_len: u64,
    pub proof_sha512: String,
    pub chunk_bytes: u32,
    pub chunk_count: u32,
}

impl ProofManifest {
    pub fn from_proof(statement: SettlementStatement, proof: &[u8]) -> Result<Self, String> {
        let proof_len = u64::try_from(proof.len())
            .map_err(|_| "research proof length exceeds u64".to_string())?;
        let chunk_count = proof.len().div_ceil(PROOF_CHUNK_BYTES);
        let value = Self {
            deployment_mode: DEPLOYMENT_MODE.into(),
            statement,
            proof_len,
            proof_sha512: sha512_hex(proof),
            chunk_bytes: PROOF_CHUNK_BYTES as u32,
            chunk_count: u32::try_from(chunk_count)
                .map_err(|_| "research proof has too many chunks".to_string())?,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<(), String> {
        self.statement.validate()?;
        if self.deployment_mode != DEPLOYMENT_MODE {
            return Err("research proof deployment mode does not match policy".into());
        }
        validate_hex_128(&self.proof_sha512, "proof digest")?;
        let proof_len = usize::try_from(self.proof_len)
            .map_err(|_| "research proof length exceeds this platform".to_string())?;
        if proof_len == 0 || proof_len > MAX_PROOF_BYTES {
            return Err("research proof size is outside 1..=256 MiB".into());
        }
        if self.chunk_bytes != PROOF_CHUNK_BYTES as u32
            || usize::try_from(self.chunk_count).ok() != Some(proof_len.div_ceil(PROOF_CHUNK_BYTES))
            || self.chunk_count == 0
            || self.chunk_count as usize > MAX_PROOF_CHUNKS
        {
            return Err("research proof chunk plan is not canonical".into());
        }
        Ok(())
    }

    pub fn statement_digest(&self) -> Result<[u8; 32], String> {
        self.validate()?;
        action_digest(BEGIN_DOMAIN, self)
    }

    fn expected_chunk_len(&self, index: u32) -> Result<usize, String> {
        self.validate()?;
        if index >= self.chunk_count {
            return Err("research proof chunk index exceeds the manifest".into());
        }
        let offset = usize::try_from(index)
            .ok()
            .and_then(|index| index.checked_mul(PROOF_CHUNK_BYTES))
            .ok_or_else(|| "research proof chunk offset overflow".to_string())?;
        Ok(
            (usize::try_from(self.proof_len).expect("validated proof length") - offset)
                .min(PROOF_CHUNK_BYTES),
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProofChunkUpload {
    pub deployment_id: String,
    pub book_id: String,
    pub operation_id: String,
    pub proof_sha512: String,
    pub index: u32,
    pub chunk_sha512: String,
    pub data: String,
}

impl ProofChunkUpload {
    pub fn from_proof(manifest: &ProofManifest, proof: &[u8], index: u32) -> Result<Self, String> {
        manifest.validate()?;
        if proof.len() as u64 != manifest.proof_len || sha512_hex(proof) != manifest.proof_sha512 {
            return Err("proof bytes do not match the canonical manifest".into());
        }
        let expected_len = manifest.expected_chunk_len(index)?;
        let offset = index as usize * PROOF_CHUNK_BYTES;
        let chunk = &proof[offset..offset + expected_len];
        Ok(Self {
            deployment_id: manifest.statement.deployment_id.clone(),
            book_id: manifest.statement.book_id.clone(),
            operation_id: manifest.statement.operation_id.clone(),
            proof_sha512: manifest.proof_sha512.clone(),
            index,
            chunk_sha512: sha512_hex(chunk),
            data: BASE64.encode(chunk),
        })
    }

    pub fn decoded(&self) -> Result<Vec<u8>, String> {
        validate_id(&self.deployment_id, "deployment ID")?;
        validate_id(&self.book_id, "book ID")?;
        validate_id(&self.operation_id, "operation ID")?;
        validate_hex_128(&self.proof_sha512, "proof digest")?;
        validate_hex_128(&self.chunk_sha512, "proof chunk digest")?;
        let bytes = BASE64
            .decode(&self.data)
            .map_err(|_| "research proof chunk is not base64".to_string())?;
        if bytes.is_empty()
            || bytes.len() > PROOF_CHUNK_BYTES
            || BASE64.encode(&bytes) != self.data
            || sha512_hex(&bytes) != self.chunk_sha512
        {
            return Err("research proof chunk encoding or digest is invalid".into());
        }
        Ok(bytes)
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        let bytes = self.decoded()?;
        let body = ProofChunkBody {
            deployment_id: &self.deployment_id,
            book_id: &self.book_id,
            operation_id: &self.operation_id,
            proof_sha512: &self.proof_sha512,
            index: self.index,
            chunk_sha512: &self.chunk_sha512,
            chunk_len: bytes.len() as u32,
        };
        action_digest(CHUNK_DOMAIN, &body)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProofChunkBody<'a> {
    deployment_id: &'a str,
    book_id: &'a str,
    operation_id: &'a str,
    proof_sha512: &'a str,
    index: u32,
    chunk_sha512: &'a str,
    chunk_len: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CommitRequest {
    pub statement: SettlementStatement,
    pub proof_sha512: String,
}

impl CommitRequest {
    pub fn from_manifest(manifest: &ProofManifest) -> Self {
        Self {
            statement: manifest.statement.clone(),
            proof_sha512: manifest.proof_sha512.clone(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        self.statement.validate()?;
        validate_hex_128(&self.proof_sha512, "proof digest")
    }

    pub fn statement_digest(&self) -> Result<[u8; 32], String> {
        self.validate()?;
        action_digest(COMMIT_DOMAIN, self)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResearchBookRecord {
    pub genesis: ResearchBookGenesis,
    pub commitment: String,
    pub sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_proof_sha512: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettlementReceipt {
    pub deployment_id: String,
    pub book_id: String,
    pub operation_id: String,
    pub sequence: u64,
    pub before_commitment: String,
    pub after_commitment: String,
    pub no_fill: bool,
    pub proof_sha512: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StoredProofChunk {
    bytes: Arc<[u8]>,
    sha512: String,
}

/// Typed view used only by the persistence transport. A reference is never a
/// usable live-state placeholder: `StoredProofChunk` itself continues to
/// require the exact bytes and digest during every State validation.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PersistedProofChunk<'a> {
    pub(crate) operation_id: &'a str,
    pub(crate) index: usize,
    pub(crate) sha512: &'a str,
    pub(crate) bytes: &'a [u8],
}

impl StoredProofChunk {
    fn new(bytes: Vec<u8>, expected: &str) -> Result<Self, String> {
        validate_hex_128(expected, "proof chunk digest")?;
        if bytes.is_empty() || bytes.len() > PROOF_CHUNK_BYTES || sha512_hex(&bytes) != expected {
            return Err("stored research proof chunk is invalid".into());
        }
        Ok(Self {
            bytes: Arc::from(bytes),
            sha512: expected.into(),
        })
    }

    fn len(&self) -> usize {
        self.bytes.len()
    }
}

impl Serialize for StoredProofChunk {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut value = serializer.serialize_struct("StoredProofChunk", 2)?;
        value.serialize_field("sha512", &self.sha512)?;
        value.serialize_field("data", &BASE64.encode(&self.bytes))?;
        value.end()
    }
}

impl<'de> Deserialize<'de> for StoredProofChunk {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            sha512: String,
            data: String,
        }
        let wire = Wire::deserialize(deserializer)?;
        let bytes = BASE64
            .decode(&wire.data)
            .map_err(serde::de::Error::custom)?;
        if BASE64.encode(&bytes) != wire.data {
            return Err(serde::de::Error::custom(
                "stored proof chunk base64 is not canonical",
            ));
        }
        StoredProofChunk::new(bytes, &wire.sha512).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProofUploadRecord {
    manifest: ProofManifest,
    chunks: Vec<StoredProofChunk>,
}

impl ProofUploadRecord {
    fn validate(&self) -> Result<(), String> {
        self.manifest.validate()?;
        if self.chunks.len() > self.manifest.chunk_count as usize {
            return Err("research proof upload has too many chunks".into());
        }
        let mut total = 0usize;
        for (index, chunk) in self.chunks.iter().enumerate() {
            if chunk.len() != self.manifest.expected_chunk_len(index as u32)? {
                return Err("research proof upload has a noncanonical chunk length".into());
            }
            total = total
                .checked_add(chunk.len())
                .ok_or_else(|| "research proof upload length overflow".to_string())?;
        }
        if total > self.manifest.proof_len as usize
            || (self.chunks.len() == self.manifest.chunk_count as usize
                && total != self.manifest.proof_len as usize)
        {
            return Err("research proof upload length disagrees with its manifest".into());
        }
        Ok(())
    }

    fn assemble(&self) -> Result<Vec<u8>, String> {
        self.validate()?;
        if self.chunks.len() != self.manifest.chunk_count as usize {
            return Err("research proof upload is incomplete".into());
        }
        let mut proof = Vec::with_capacity(self.manifest.proof_len as usize);
        for chunk in &self.chunks {
            proof.extend_from_slice(&chunk.bytes);
        }
        if proof.len() as u64 != self.manifest.proof_len
            || sha512_hex(&proof) != self.manifest.proof_sha512
        {
            return Err("assembled research proof differs from its manifest".into());
        }
        Ok(proof)
    }
}

mod ops;
mod state;
#[cfg(test)]
mod tests;

#[cfg(test)]
use ops::ensure_policy_matches_fresh_deployment;
#[allow(unused_imports)]
use ops::{action_digest, book_key, sha512_hex, validate_hex_128, validate_id, validate_receipt};
pub(crate) use ops::{
    append_proof_chunk, begin_proof, commit_settlement, register_book, register_policy,
};
pub use ops::{
    approval_json, encode_begin_transaction, encode_book_transaction, encode_chunk_transaction,
    encode_commit_transaction, encode_policy_transaction,
};
pub use state::ResearchCoCodeState;
