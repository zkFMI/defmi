//! The state of the note ledger, its invariants and the four ways it changes.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, OnceLock},
};

use defmi::pqc_notes::proof::{self, Basis, IssuanceTerms, Window, MAX_WINDOW_NOTES};
use defmi::pqc_notes::{Digest512, Operation, PqcNote, ReleaseReason, Reservation};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use zkfmi_crypto::mode::{DeploymentCryptoPolicy, PqcMode};

use super::{
    action_digest, canonical_base64, sha512, BasisRequest, ProofChunk, TransitionRequest,
    MAX_NOTES, MAX_PENDING_PROOF_BYTES, MAX_PENDING_TRANSITIONS, MAX_PROOF_BYTES,
};

const STATE_DOMAIN: &[u8] = b"QOMM:DEFMI:RESEARCH-PQC-NOTES:STATE:v1";
const NOTE_DOMAIN: &[u8] = b"QOMM:DEFMI:RESEARCH-PQC-NOTES:NOTE:v1";
const EPOCH_DOMAIN: &[u8] = b"QOMM:DEFMI:RESEARCH-PQC-NOTES:EPOCH:v1";

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

mod cb58_tx_id {
    use crate::id::Id;
    use serde::{Deserialize, Deserializer, Serializer};
    use std::str::FromStr as _;

    pub fn serialize<S: Serializer>(id: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        if *id == [0u8; 32] {
            serializer.serialize_str("")
        } else {
            serializer.serialize_str(&Id(*id).to_cb58())
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.is_empty() {
            return Ok([0u8; 32]);
        }
        Id::from_str(&text)
            .map(|id| id.0)
            .map_err(serde::de::Error::custom)
    }
}

mod hex_root {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(root: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        if *root == [0u8; 32] {
            serializer.serialize_str("")
        } else {
            serializer.serialize_str(&hex::encode(root))
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.is_empty() {
            return Ok([0u8; 32]);
        }
        let bytes = hex::decode(&text).map_err(serde::de::Error::custom)?;
        bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("root must be 32 bytes"))
    }
}

fn is_zero_bytes(bytes: &[u8; 32]) -> bool {
    *bytes == [0u8; 32]
}

/// What a committed transition left: where its notes are, which proof was checked,
/// and the exact commit-specific finality metadata preserved across state-sync.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NoteReceipt {
    pub statement_digest: Digest512,
    pub proof_sha512: Digest512,
    /// Position of the transition's first output in the note list.
    pub first_output: u64,
    pub outputs: u32,
    /// Consensus block height at which the commit transaction was applied.
    #[serde(default)]
    pub committed_height: u64,
    /// CB58 transaction ID of the commit transaction, preserved across state-sync.
    #[serde(default, skip_serializing_if = "is_zero_bytes", with = "cb58_tx_id")]
    pub committed_tx_id: [u8; 32],
    /// Canonical state root immediately before the commit transaction ran.
    #[serde(default, skip_serializing_if = "is_zero_bytes", with = "hex_root")]
    pub committed_before_root: [u8; 32],
}

/// Proof bytes held between transactions. Shared, so that copying a state does not copy
/// megabytes. Stored as canonical base64; the digest is computed when the bytes arrive.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct StoredChunk {
    bytes: Arc<[u8]>,
    sha512: Digest512,
}

impl StoredChunk {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            sha512: sha512(&bytes),
            bytes: Arc::from(bytes),
        }
    }
}

impl Serialize for StoredChunk {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        canonical_base64::serialize(&self.bytes, serializer)
    }
}

impl<'de> Deserialize<'de> for StoredChunk {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        canonical_base64::deserialize(deserializer).map(StoredChunk::new)
    }
}

/// A note of the ledger. Notes never change once listed, and the state root is taken
/// several times per transaction, so the digest of a note's encoding is computed once and
/// kept beside it in memory. It is no part of the stored state.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(transparent)]
pub(super) struct LedgerNote {
    pub(super) note: PqcNote,
    #[serde(skip)]
    digest: OnceLock<[u8; 32]>,
}

impl LedgerNote {
    fn digest(&self) -> [u8; 32] {
        *self.digest.get_or_init(|| {
            action_digest(NOTE_DOMAIN, &self.note).expect("a listed PQC note serializes")
        })
    }
}

impl From<PqcNote> for LedgerNote {
    fn from(note: PqcNote) -> Self {
        Self {
            note,
            digest: OnceLock::new(),
        }
    }
}

impl PartialEq for LedgerNote {
    fn eq(&self, other: &Self) -> bool {
        self.note == other.note
    }
}

impl Eq for LedgerNote {}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct PendingTransition {
    pub(super) request: TransitionRequest,
    pub(super) chunks: Vec<StoredChunk>,
}

impl PendingTransition {
    fn validate_chunks(&self) -> Result<(), String> {
        if self.chunks.len() > self.request.chunk_count()
            || self
                .chunks
                .iter()
                .enumerate()
                .any(|(index, chunk)| chunk.bytes.len() != self.request.chunk_len(index))
        {
            return Err("pending PQC note proof has chunks its length does not allow".into());
        }
        Ok(())
    }

    fn is_uploaded(&self) -> bool {
        self.chunks.len() == self.request.chunk_count()
    }

    /// The uploaded bytes, if they are the ones the begin announced.
    fn proof(&self) -> Result<Vec<u8>, String> {
        let proof = self
            .chunks
            .iter()
            .flat_map(|chunk| chunk.bytes.iter().copied())
            .collect::<Vec<u8>>();
        if proof.len() as u64 != self.request.proof_len
            || sha512(&proof) != self.request.proof_sha512
        {
            return Err("uploaded PQC note proof differs from the digest that was approved".into());
        }
        Ok(proof)
    }
}

enum OwnedBasis {
    Issue(IssuanceTerms),
    Transfer(Window),
    Reservations(Vec<Reservation>),
}

impl OwnedBasis {
    fn borrowed(&self) -> Basis<'_> {
        match self {
            OwnedBasis::Issue(terms) => Basis::Issue(terms),
            OwnedBasis::Transfer(window) => Basis::Transfer(window),
            OwnedBasis::Reservations(reservations) => Basis::Reservations(reservations),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResearchPqcNotesState {
    /// Transactions this ledger has accepted.
    #[serde(default)]
    pub(super) sequence: u64,
    /// Active epoch number (monotonically incremented by `rollover_epoch`).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub(super) epoch: u64,
    /// Total number of notes archived across all finalized prior epochs (global offset of `notes[0]`).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub(super) archived_note_count: u64,
    /// Compact 64-byte commitments of recent archived epochs retained for cross-epoch spend proofs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) archived_commitments: Vec<Digest512>,
    /// Finalized cryptographic root digests of all rolled-over historical epochs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) archived_epoch_roots: Vec<[u8; 32]>,
    /// Full notes of the current active epoch (encrypted openings + commitments).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) notes: Vec<LedgerNote>,
    /// Nullifiers of every note ever spent.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(super) nullifiers: BTreeSet<Digest512>,
    /// Amount issued per asset, by hexadecimal asset identifier.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) supply: BTreeMap<String, u64>,
    /// Live venue reservations keyed by `head.reservation_id`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) reservations: BTreeMap<Digest512, Reservation>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) pending: BTreeMap<Digest512, PendingTransition>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) receipts: BTreeMap<Digest512, NoteReceipt>,
}

impl ResearchPqcNotesState {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn archived_note_count(&self) -> u64 {
        self.archived_note_count
    }

    pub fn active_note_count(&self) -> usize {
        self.notes.len()
    }

    /// Global total number of notes created across archived epochs + active epoch.
    pub fn note_count(&self) -> u64 {
        self.archived_note_count + self.notes.len() as u64
    }

    /// Active-epoch full notes at global indices `start .. start + count`, or `None` if any
    /// requested index has been archived or does not exist.
    pub fn notes(&self, start: u64, count: usize) -> Option<Vec<&PqcNote>> {
        let local_start = usize::try_from(start.checked_sub(self.archived_note_count)?).ok()?;
        let listed = self
            .notes
            .get(local_start..local_start.checked_add(count)?)?;
        Some(listed.iter().map(|listed| &listed.note).collect())
    }

    /// Note commitments at global indices `start .. start + count`, seamlessly spanning
    /// retained archived commitments and active-epoch notes for cross-epoch spend windows.
    pub fn commitments(&self, start: u64, count: usize) -> Option<Vec<Digest512>> {
        let end = start.checked_add(count as u64)?;
        if end > self.note_count() {
            return None;
        }
        let retained_start = self
            .archived_note_count
            .checked_sub(self.archived_commitments.len() as u64)?;
        if start < retained_start {
            return None;
        }
        let mut out = Vec::with_capacity(count);
        for pos in start..end {
            if pos < self.archived_note_count {
                let idx = (pos - retained_start) as usize;
                out.push(self.archived_commitments[idx]);
            } else {
                let idx = (pos - self.archived_note_count) as usize;
                out.push(self.notes[idx].note.commitment);
            }
        }
        Some(out)
    }

    pub fn is_spent(&self, nullifier: &Digest512) -> bool {
        self.nullifiers.contains(nullifier)
    }

    pub fn issued(&self, asset_id: &[u8; 32]) -> u64 {
        self.supply
            .get(&hex::encode(asset_id))
            .copied()
            .unwrap_or(0)
    }

    pub fn receipt(&self, operation_id: &Digest512) -> Option<&NoteReceipt> {
        self.receipts.get(operation_id)
    }

    pub fn reservation(&self, reservation_id: &Digest512) -> Option<&Reservation> {
        self.reservations.get(reservation_id)
    }

    pub fn reservation_count(&self) -> usize {
        self.reservations.len()
    }

    /// Chunks received so far for a pending transition.
    pub fn uploaded_chunks(&self, operation_id: &Digest512) -> Option<usize> {
        self.pending.get(operation_id).map(|p| p.chunks.len())
    }

    fn basis(&self, request: &TransitionRequest) -> Result<OwnedBasis, String> {
        match &request.basis {
            BasisRequest::Issue { terms } => Ok(OwnedBasis::Issue(*terms)),
            BasisRequest::Transfer {
                window_start,
                window_notes,
            } => {
                let count = *window_notes as usize;
                let commitments = self
                    .commitments(*window_start, count)
                    .filter(|_| (1..=MAX_WINDOW_NOTES).contains(&count))
                    .ok_or("PQC membership window is not a run of the ledger's notes")?;
                Ok(OwnedBasis::Transfer(Window {
                    start: *window_start,
                    commitments,
                }))
            }
            BasisRequest::Reservations { reservation_ids } => {
                if reservation_ids.is_empty() || reservation_ids.len() > 2 {
                    return Err("PQC reservation basis must name 1 or 2 live reservations".into());
                }
                let mut seen = BTreeSet::new();
                let mut list = Vec::with_capacity(reservation_ids.len());
                for id in reservation_ids {
                    if !seen.insert(*id) {
                        return Err("PQC reservation basis repeats a reservation".into());
                    }
                    let reservation = self
                        .reservations
                        .get(id)
                        .ok_or("PQC reservation does not exist or is already closed")?;
                    list.push(reservation.clone());
                }
                Ok(OwnedBasis::Reservations(list))
            }
        }
    }

    /// Every invariant of the ledger. A state that passes can commit each of its pending
    /// transitions as soon as its proof is complete and verifies.
    ///
    /// No circuit is built here, and so none before a commit. Whether the length a begin
    /// announced is the length of a proof of its statement is the verifier's question:
    /// sizing the circuit to answer it earlier would be proof work done for a transaction
    /// that can be refused and sent again.
    pub fn validate(&self, policy: Option<&DeploymentCryptoPolicy>) -> Result<(), String> {
        if self.is_empty() {
            return Ok(());
        }
        let policy = policy
            .filter(|policy| policy.mode == PqcMode::On)
            .ok_or("PQC notes exist only on a PQC-on deployment")?;
        let unbound = Digest512::from_bytes([0; 64]);

        if self.archived_commitments.len() > MAX_WINDOW_NOTES
            || self.archived_commitments.len() as u64 != self.archived_note_count
            || self.archived_epoch_roots.len() as u64 != self.epoch
        {
            return Err("PQC archived epoch metadata is inconsistent".into());
        }
        let mut commitments = BTreeSet::new();
        for &c in &self.archived_commitments {
            if c == unbound {
                return Err("PQC archived commitment is unbound".into());
            }
            if !commitments.insert(c) {
                return Err("PQC note ledger repeats a commitment".into());
            }
        }
        for LedgerNote { note, .. } in &self.notes {
            note.validate_syntax()?;
            if !commitments.insert(note.commitment) {
                return Err("PQC note ledger repeats a commitment".into());
            }
        }
        let mut spent: BTreeSet<_> = self.nullifiers.iter().copied().collect();
        if spent.contains(&unbound) {
            return Err("PQC note ledger holds an unbound nullifier".into());
        }
        if self.supply.iter().any(|(asset, amount)| {
            *amount == 0
                || asset.len() != 64
                || hex::decode(asset).map_or(true, |bytes| hex::encode(bytes) != *asset)
        }) {
            return Err("PQC note supply is not canonical".into());
        }

        // Validate live reservations.
        for (id, reservation) in &self.reservations {
            reservation.validate_syntax()?;
            if reservation.head.reservation_id != *id {
                return Err("PQC reservation is misfiled under another identifier".into());
            }
        }

        // The receipts account for every note exactly once (zero-output reserves are allowed).
        let mut created: Vec<_> = self
            .receipts
            .values()
            .filter(|receipt| receipt.outputs > 0)
            .map(|receipt| (receipt.first_output, u64::from(receipt.outputs)))
            .collect();
        created.sort_unstable();
        let mut next = 0u64;
        for (first, outputs) in created {
            if first != next {
                return Err("PQC note receipts do not account for the note list".into());
            }
            next += outputs;
        }
        if next != self.note_count() {
            return Err("PQC note receipts do not account for the note list".into());
        }

        let (mut reserved_bytes, mut reserved_notes) = (0usize, self.notes.len());
        let mut supply = self.supply.clone();
        let mut pending_new_reservations: BTreeSet<Digest512> =
            self.reservations.keys().copied().collect();
        let mut locked_reservations: BTreeSet<Digest512> = BTreeSet::new();
        for (operation_id, pending) in &self.pending {
            let request = &pending.request;
            if request.statement.operation_id != *operation_id
                || request.statement.policy != *policy
                || self.receipts.contains_key(operation_id)
            {
                return Err("pending PQC note transition is misfiled or already committed".into());
            }
            proof::require_provable(&request.statement, self.basis(request)?.borrowed())?;
            let announced = usize::try_from(request.proof_len)
                .ok()
                .filter(|announced| *announced <= MAX_PROOF_BYTES)
                .ok_or_else(|| {
                    format!(
                        "PQC note proof may have at most {MAX_PROOF_BYTES} bytes, not {}",
                        request.proof_len
                    )
                })?;
            pending.validate_chunks()?;
            if request
                .statement
                .nullifiers
                .iter()
                .any(|n| !spent.insert(*n))
            {
                return Err("PQC nullifier is already spent or reserved".into());
            }
            if request
                .statement
                .outputs
                .iter()
                .any(|note| !commitments.insert(note.commitment))
            {
                return Err("PQC output commitment already exists or is reserved".into());
            }
            if matches!(request.statement.operation, Operation::Reserve { .. }) {
                for head in &request.statement.reservation_heads {
                    if !pending_new_reservations.insert(head.reservation_id) {
                        return Err(
                            "PQC reservation identifier already exists or is pending".into()
                        );
                    }
                }
            }
            if let BasisRequest::Reservations { reservation_ids } = &request.basis {
                for id in reservation_ids {
                    if !locked_reservations.insert(*id) {
                        return Err(
                            "PQC reservation is already locked by another pending transition"
                                .into(),
                        );
                    }
                }
            }
            if let BasisRequest::Issue { terms } = &request.basis {
                let total = supply.entry(hex::encode(terms.asset_id)).or_default();
                *total = total
                    .checked_add(terms.amount)
                    .ok_or("PQC note supply would overflow")?;
            }
            reserved_bytes += announced;
            reserved_notes += request.statement.outputs.len();
        }
        if self.pending.len() > MAX_PENDING_TRANSITIONS
            || reserved_bytes > MAX_PENDING_PROOF_BYTES
            || reserved_notes > MAX_NOTES
        {
            return Err("PQC note ledger is at capacity".into());
        }
        Ok(())
    }

    /// Commits to everything above. Notes and proof bytes enter through their digests.
    pub(crate) fn root_digest(&self) -> [u8; 32] {
        let pending: BTreeMap<_, _> = self
            .pending
            .iter()
            .map(|(operation_id, pending)| {
                let chunks: Vec<_> = pending
                    .chunks
                    .iter()
                    .map(|chunk| (chunk.sha512, chunk.bytes.len()))
                    .collect();
                (operation_id, (&pending.request, chunks))
            })
            .collect();
        let rest = serde_json::to_vec(&(
            self.sequence,
            self.epoch,
            self.archived_note_count,
            &self.archived_epoch_roots,
            &self.nullifiers,
            &self.supply,
            &self.reservations,
            pending,
            &self.receipts,
        ))
        .expect("validated PQC note state serializes");
        let mut hash = Sha256::new();
        hash.update(STATE_DOMAIN);
        hash.update(self.note_count().to_be_bytes());
        hash.update((self.archived_commitments.len() as u64).to_be_bytes());
        for c in &self.archived_commitments {
            hash.update(c.as_bytes());
        }
        for note in &self.notes {
            hash.update(note.digest());
        }
        hash.update((rest.len() as u64).to_be_bytes());
        hash.update(rest);
        hash.finalize().into()
    }

    fn check_reservation_time(
        &self,
        statement: &defmi::pqc_notes::TransitionStatement,
        timestamp: u64,
    ) -> Result<(), String> {
        match statement.operation {
            Operation::Reserve { .. } => {
                if statement
                    .reservation_heads
                    .iter()
                    .any(|head| head.expires_at <= timestamp)
                {
                    return Err("PQC reservation expiry must be after block timestamp".into());
                }
            }
            Operation::Fill {
                securities_reservation,
                cash_reservation,
                ..
            } => {
                for id in [securities_reservation, cash_reservation] {
                    let reservation = self
                        .reservations
                        .get(&id)
                        .ok_or("PQC reservation does not exist or is already closed")?;
                    if timestamp >= reservation.head.expires_at {
                        return Err("PQC reservation has expired and cannot be filled".into());
                    }
                }
            }
            Operation::Release {
                reservation_id,
                reason: ReleaseReason::Expired,
            } => {
                let reservation = self
                    .reservations
                    .get(&reservation_id)
                    .ok_or("PQC reservation does not exist or is already closed")?;
                if timestamp < reservation.head.expires_at {
                    return Err("PQC reservation has not yet expired".into());
                }
            }
            Operation::Issue { .. }
            | Operation::Transfer
            | Operation::Release {
                reason: ReleaseReason::Cancelled,
                ..
            }
            | Operation::Claim { .. } => {}
        }
        Ok(())
    }

    pub(super) fn begin(
        &mut self,
        request: TransitionRequest,
        parent: [u8; 32],
        policy: Option<&DeploymentCryptoPolicy>,
        timestamp: u64,
    ) -> Result<(), String> {
        let operation_id = request.statement.operation_id;
        if request.statement.canonical_parent != parent {
            return Err("PQC note transition was stated against another parent state".into());
        }
        if self.pending.contains_key(&operation_id) || self.receipts.contains_key(&operation_id) {
            return Err("PQC note operation was already begun or committed".into());
        }
        self.check_reservation_time(&request.statement, timestamp)?;
        self.pending.insert(
            operation_id,
            PendingTransition {
                request,
                chunks: Vec::new(),
            },
        );
        self.validate(policy).inspect_err(|_| {
            self.pending.remove(&operation_id);
        })
    }

    pub(super) fn append(&mut self, chunk: ProofChunk) -> Result<(), String> {
        let pending = self
            .pending
            .get_mut(&chunk.operation_id)
            .ok_or("PQC note transition is not pending")?;
        let index = pending.chunks.len();
        if chunk.index as usize != index
            || index >= pending.request.chunk_count()
            || chunk.data.len() != pending.request.chunk_len(index)
        {
            return Err("PQC note proof chunk is out of order or has the wrong length".into());
        }
        pending.chunks.push(StoredChunk::new(chunk.data));
        Ok(())
    }

    /// Ends a pending transition whose proof has arrived in full, one way or the other.
    ///
    /// The proof is checked here and nowhere else. If the uploaded bytes are the announced
    /// ones and verify, the outputs are listed, the nullifiers spent and a receipt stored.
    /// If they do not, the transition is dropped: what it held is free again and nothing
    /// of it enters the ledger. Both ways the transaction is accepted and the sequence
    /// moves on, so the approval that reached the check cannot reach it a second time.
    /// Checking a proof is the one expensive step of this ledger, and a refusal that left
    /// the state as it was could be asked for again and again with the same approved bytes.
    pub(super) fn commit(
        &mut self,
        operation_id: &Digest512,
        timestamp: u64,
        committed_height: u64,
        committed_tx_id: [u8; 32],
        committed_before_root: [u8; 32],
    ) -> Result<(), String> {
        let pending = self
            .pending
            .get(operation_id)
            .ok_or("PQC note transition is not pending")?;
        if !pending.is_uploaded() {
            return Err("PQC note proof upload is incomplete".into());
        }
        let request = &pending.request;
        self.check_reservation_time(&request.statement, timestamp)?;
        let basis = self.basis(request)?;
        let issued = match &basis {
            OwnedBasis::Issue(terms) => {
                let total = self
                    .issued(&terms.asset_id)
                    .checked_add(terms.amount)
                    .ok_or("PQC note supply would overflow")?;
                Some((hex::encode(terms.asset_id), total))
            }
            OwnedBasis::Transfer(_) | OwnedBasis::Reservations(_) => None,
        };
        let receipt = NoteReceipt {
            statement_digest: request.statement.digest()?,
            proof_sha512: request.proof_sha512,
            first_output: self.note_count(),
            outputs: request.statement.outputs.len() as u32,
            committed_height,
            committed_tx_id,
            committed_before_root,
        };
        let verdict = pending
            .proof()
            .and_then(|proof| proof::verify(&request.statement, basis.borrowed(), &proof));
        let pending = self
            .pending
            .remove(operation_id)
            .expect("the transition was pending above");
        if verdict.is_err() {
            // The verdict is the absence of a receipt for this operation. Its wording can
            // be had from `proof::verify` by anyone who holds the statement and the proof.
            return Ok(());
        }
        match pending.request.statement.operation {
            Operation::Reserve { .. } => {
                for head in pending.request.statement.reservation_heads {
                    self.reservations.insert(
                        head.reservation_id,
                        Reservation {
                            head,
                            written_by: *operation_id,
                        },
                    );
                }
            }
            Operation::Fill { .. } => {
                for head in pending.request.statement.reservation_heads {
                    self.reservations.insert(
                        head.reservation_id,
                        Reservation {
                            head,
                            written_by: *operation_id,
                        },
                    );
                }
            }
            Operation::Release { reservation_id, .. } => {
                self.reservations.remove(&reservation_id);
            }
            Operation::Issue { .. } | Operation::Transfer | Operation::Claim { .. } => {}
        }
        self.notes.extend(
            pending
                .request
                .statement
                .outputs
                .into_iter()
                .map(LedgerNote::from),
        );
        self.nullifiers.extend(pending.request.statement.nullifiers);
        self.supply.extend(issued);
        self.receipts.insert(*operation_id, receipt);
        Ok(())
    }

    pub(super) fn abort(&mut self, operation_id: &Digest512) -> Result<(), String> {
        self.pending
            .remove(operation_id)
            .map(drop)
            .ok_or_else(|| "PQC note transition is not pending".into())
    }

    /// Seals the current active epoch of full notes into compact archived commitments and
    /// an immutable epoch root digest, opening `MAX_NOTES` fresh active slots without any
    /// lifetime cap while preserving cross-epoch spendability across `MAX_WINDOW_NOTES`.
    pub(super) fn rollover_epoch(
        &mut self,
        expected_epoch: u64,
        policy: Option<&DeploymentCryptoPolicy>,
    ) -> Result<(), String> {
        let policy = policy
            .filter(|policy| policy.mode == PqcMode::On)
            .ok_or("PQC notes exist only on a PQC-on deployment")?;
        if expected_epoch != self.epoch {
            return Err(format!(
                "PQC epoch rollover expected epoch {expected_epoch}, found {}",
                self.epoch
            ));
        }
        if !self.pending.is_empty() {
            return Err("cannot roll over PQC note epoch while transitions are pending".into());
        }
        if self.notes.len() < MAX_NOTES {
            return Err(format!(
                "PQC note epoch rollover requires a full active epoch of {MAX_NOTES} notes (have {})",
                self.notes.len()
            ));
        }
        let next_archived = self
            .archived_commitments
            .len()
            .checked_add(self.notes.len())
            .ok_or("PQC archived commitment count overflow")?;
        if next_archived > MAX_WINDOW_NOTES {
            return Err(format!(
                "PQC archived commitment capacity ({MAX_WINDOW_NOTES}) reached; lossless rollover refuses to drop unspent commitments"
            ));
        }

        let mut epoch_hash = Sha256::new();
        epoch_hash.update(EPOCH_DOMAIN);
        epoch_hash.update(self.epoch.to_be_bytes());
        epoch_hash.update(self.archived_note_count.to_be_bytes());
        epoch_hash.update((self.notes.len() as u64).to_be_bytes());
        for note in &self.notes {
            epoch_hash.update(note.digest());
        }
        let epoch_root: [u8; 32] = epoch_hash.finalize().into();

        self.archived_epoch_roots.push(epoch_root);
        self.archived_commitments
            .extend(self.notes.iter().map(|n| n.note.commitment));
        self.archived_note_count = self
            .archived_note_count
            .checked_add(self.notes.len() as u64)
            .ok_or("PQC archived note count overflow")?;
        self.epoch = self.epoch.checked_add(1).ok_or("PQC note epoch overflow")?;
        self.notes.clear();
        self.validate(Some(policy))
    }
}
