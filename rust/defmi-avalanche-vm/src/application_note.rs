//! Native application exercise of a DeFMI receivable note.
//!
//! This adapter uses the ordinary Triptych note proof and canonical note
//! projection. Inputs must satisfy the supplied lock predicate, and every
//! output keeps the caller-specified lock. Ownership can therefore move only
//! through a value-conserving note spend that preserves the receivable's
//! series restriction. It cannot alter terms or mint an unrestricted output.
//!
//! Notes remain transferable among holders of notes with the same asset and
//! input lock. Each transfer consumes a fresh serial and preserves the output
//! lock; the adapter does not claim to prove a unique legal assignment chain
//! or to prevent a later holder from transferring the note again. A claim can
//! exercise only the currently owned note value, and replay of any prior spend
//! is rejected by the canonical serial ledger.
//!
//! The proof's eligibility mask contains only the designated receivable note.
//! Since note IDs and the ring are public, this does not provide input-note
//! anonymity; it proves ownership of the named note without publishing its
//! opening or value.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use curve25519_dalek::scalar::Scalar;
use defmi::{
    note_chain::{note_ring_root, note_spend_dimensions_are_canonical, NoteOutput},
    notes::{
        decode_spend_proof, encode_spend_proof, Address, Note, NoteLedger, Opening, Spend,
        SpendProof,
    },
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use zkfmi_zk::pedersen::Pedersen;

use crate::state::{id_key, NoteProofVersion, NoteRecord, NoteSerialRecord, State};

const NOTE_AMOUNT_BITS: [usize; 4] = [8, 16, 32, 64];
const MAX_PROOF_BYTES: usize = 2 * 1024 * 1024;

/// RPC-facing proof package for exercising a receivable note.
///
/// `ring` is ordered exactly as the Triptych proof's ring. `outputs` are the
/// public native note outputs, each of which must carry `output_lock` at
/// application time. `proof` is the base64 encoding of
/// `defmi::notes::encode_spend_proof`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceivableSpend {
    pub ring: Vec<[u8; 32]>,
    pub outputs: Vec<NoteOutput>,
    pub proof: String,
}

impl ReceivableSpend {
    /// Build the RPC package from the holder's canonical note wallet. The
    /// supplied wallet ledger must contain the canonical ring notes and the
    /// opening for `receivable_note`; destination values must sum to that
    /// opening. The built proof is checked against the public ring before it
    /// is serialized.
    #[allow(clippy::too_many_arguments)]
    pub fn build<R: rand_core::RngCore + rand_core::CryptoRng>(
        wallet_ledger: &NoteLedger,
        receivable_note: [u8; 32],
        ring: &[NoteOutput],
        asset_id: [u8; 32],
        input_lock: [u8; 32],
        output_lock: [u8; 32],
        opening: &Opening,
        destinations: &[(Address, u64)],
        context: [u8; 32],
        rng: &mut R,
    ) -> Result<Self, String> {
        Self::build_with_recovery(
            wallet_ledger,
            receivable_note,
            ring,
            asset_id,
            input_lock,
            output_lock,
            opening,
            destinations,
            None,
            context,
            rng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_recovery<R: rand_core::RngCore + rand_core::CryptoRng>(
        wallet_ledger: &NoteLedger,
        receivable_note: [u8; 32],
        ring: &[NoteOutput],
        asset_id: [u8; 32],
        input_lock: [u8; 32],
        output_lock: [u8; 32],
        opening: &Opening,
        destinations: &[(Address, u64)],
        recovery: &defmi::notes::RecoverySlot,
        paid_blinding: Scalar,
        context: [u8; 32],
        rng: &mut R,
    ) -> Result<Self, String> {
        Self::build_with_recovery(
            wallet_ledger,
            receivable_note,
            ring,
            asset_id,
            input_lock,
            output_lock,
            opening,
            destinations,
            Some((recovery, paid_blinding)),
            context,
            rng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_with_recovery<R: rand_core::RngCore + rand_core::CryptoRng>(
        wallet_ledger: &NoteLedger,
        receivable_note: [u8; 32],
        ring: &[NoteOutput],
        asset_id: [u8; 32],
        input_lock: [u8; 32],
        output_lock: [u8; 32],
        opening: &Opening,
        destinations: &[(Address, u64)],
        recovery: Option<(&defmi::notes::RecoverySlot, Scalar)>,
        context: [u8; 32],
        rng: &mut R,
    ) -> Result<Self, String> {
        if !NOTE_AMOUNT_BITS.contains(&wallet_ledger.bits) {
            return Err("receivable note wallet uses an unsupported amount range".into());
        }
        let ring_ids = ring.iter().map(|note| note.note_id).collect::<Vec<_>>();
        let target_position = ring_ids
            .iter()
            .position(|note_id| *note_id == receivable_note)
            .ok_or("receivable note is absent from the proof ring")?;
        let mut indexes = Vec::with_capacity(ring.len());
        for output in ring {
            output.validate()?;
            if output.asset_id != asset_id {
                return Err("receivable proof ring crosses asset rails".into());
            }
            let index = wallet_ledger
                .notes
                .iter()
                .position(|note| {
                    NoteOutput::from_note(note, asset_id, output.lock_id)
                        .is_ok_and(|candidate| candidate.note_id == output.note_id)
                })
                .ok_or("wallet ledger does not contain a canonical ring note")?;
            indexes.push(index);
        }
        if ring[target_position].lock_id != input_lock {
            return Err("receivable note does not satisfy the input lock".into());
        }
        let eligibility = (0..ring.len())
            .map(|position| position == target_position)
            .collect::<Vec<_>>();
        let key = Pedersen::new(b"qomm:defmi:v1");
        let spend = match recovery {
            Some((slot, blinding)) => wallet_ledger.build_recovery_spend(
                &indexes,
                indexes[target_position],
                opening,
                destinations,
                slot,
                blinding,
                &eligibility,
                &context,
                rng,
            ),
            None => wallet_ledger.build_spend_constrained(
                &indexes,
                indexes[target_position],
                opening,
                &key.g,
                &Scalar::ZERO,
                destinations,
                &eligibility,
                &context,
                rng,
            ),
        }
        .map_err(str::to_string)?;
        Self::from_spend(
            receivable_note,
            ring,
            &spend,
            asset_id,
            input_lock,
            output_lock,
            context,
            rng,
        )
    }

    /// Construct an RPC package from the standard wallet proof and canonical
    /// ring outputs. `Spend` must have been built against `context`, with the
    /// same `input_lock` eligibility predicate.
    #[allow(clippy::too_many_arguments)]
    pub fn from_spend<R: rand_core::RngCore + rand_core::CryptoRng>(
        receivable_note: [u8; 32],
        ring: &[NoteOutput],
        spend: &Spend,
        asset_id: [u8; 32],
        input_lock: [u8; 32],
        output_lock: [u8; 32],
        context: [u8; 32],
        rng: &mut R,
    ) -> Result<Self, String> {
        let proof = encode_spend_proof(&spend.proof)?;
        let candidate = Self {
            ring: ring.iter().map(|note| note.note_id).collect(),
            outputs: spend
                .notes
                .iter()
                .map(|note| NoteOutput::from_note(note, asset_id, output_lock))
                .collect::<Result<Vec<_>, _>>()?,
            proof: BASE64.encode(proof),
        };
        // The membership proof pads a ring to the next power of two, so it
        // verifies for ring sizes the ledger refuses. Every package leaves
        // through here, and none leaves with dimensions the ledger refuses.
        candidate.require_canonical_dimensions()?;
        candidate.verify_against_ring(
            ring,
            receivable_note,
            asset_id,
            input_lock,
            output_lock,
            context,
            &spend.proof,
            rng,
        )?;
        Ok(candidate)
    }

    /// Public note identifiers created by this spend, for the enclosing
    /// Aethel claim to bind into its settlement digest.
    pub fn output_note_ids(&self) -> Vec<[u8; 32]> {
        self.outputs.iter().map(|output| output.note_id).collect()
    }

    /// Digest of the complete RPC package. The enclosing claim should bind
    /// this value, including the output lock-bearing note identifiers.
    pub fn digest(&self) -> Result<[u8; 32], String> {
        let encoded = serde_json::to_vec(self).map_err(|error| error.to_string())?;
        Ok(Sha256::new()
            .chain_update(b"DEFMI:APPLICATION:RECEIVABLE-SPEND:v1")
            .chain_update(encoded)
            .finalize()
            .into())
    }

    /// Verify and apply the receivable exercise to the canonical native note
    /// ledger. `receivable_note` must be present in the ring and satisfy
    /// `input_lock`; the proof establishes ownership of an eligible ring note
    /// and value conservation, while the serial is recorded once in State.
    /// Every created note retains exactly `output_lock`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_apply(
        &self,
        ledger: &mut State,
        receivable_note: [u8; 32],
        asset_id: [u8; 32],
        input_lock: [u8; 32],
        output_lock: [u8; 32],
        context: [u8; 32],
        deadline: u64,
        statement: [u8; 32],
    ) -> Result<(), String> {
        if deadline == 0 || statement == [0; 32] {
            return Err("receivable spend deadline or statement is empty".into());
        }
        if ledger.note_proof_version != NoteProofVersion::TriptychV2 {
            return Err("receivable spend requires Triptych V2 note state".into());
        }
        if !ledger
            .assets
            .get(&id_key(&asset_id))
            .is_some_and(|asset| asset.active)
        {
            return Err("receivable spend asset is inactive or unknown".into());
        }
        if ledger
            .confidential
            .identities
            .contains_key(&id_key(&asset_id))
        {
            return Err("tagged confidential assets require their dedicated spend path".into());
        }

        let proof_bytes = BASE64
            .decode(&self.proof)
            .map_err(|_| "receivable spend proof is not base64")?;
        if proof_bytes.is_empty() || proof_bytes.len() > MAX_PROOF_BYTES {
            return Err("receivable spend proof size is invalid".into());
        }
        let proof = decode_spend_proof(&proof_bytes)?;
        let ring = self.canonical_ring(ledger, asset_id, output_lock)?;
        if !self.ring.contains(&receivable_note) {
            return Err("receivable note is absent from the proof ring".into());
        }
        let target = ledger
            .notes
            .get(&id_key(&receivable_note))
            .ok_or("receivable note is absent from canonical state")?;
        if target.asset_id != asset_id || target.lock_id != input_lock {
            return Err("receivable note does not satisfy the required asset and lock".into());
        }

        let serial = proof.serial_point.compress().to_bytes();
        let serial_key = id_key(&serial);
        if ledger.note_serials.contains_key(&serial_key)
            || ledger.nullifiers.contains_key(&serial_key)
            || ledger.rfq_nullifiers.contains_key(&serial_key)
        {
            return Err("receivable spend serial was already used".into());
        }
        if self.outputs.iter().any(|output| {
            ledger.notes.contains_key(&id_key(&output.note_id))
                || ledger.note_serials.contains_key(&id_key(&output.note_id))
        }) {
            return Err("receivable spend reuses an existing output".into());
        }

        let statement_digest = self.digest()?;
        let seed = Sha256::new()
            .chain_update(b"DEFMI:APPLICATION:RECEIVABLE-VERIFY-COINS:v1")
            .chain_update(ledger.root())
            .chain_update(context)
            .chain_update(statement)
            .chain_update(statement_digest)
            .finalize()
            .into();
        let mut rng = ChaCha20Rng::from_seed(seed);
        verify_note_proof(
            &ring,
            &self.outputs,
            &proof,
            receivable_note,
            asset_id,
            input_lock,
            output_lock,
            &context,
            &mut rng,
        )?;

        // All fallible validation is complete before the canonical state is
        // mutated, so a rejected proof cannot leave a partial note transfer.
        ledger.note_serials.insert(
            serial_key,
            NoteSerialRecord {
                deadline,
                asset_id,
                ring_root: note_ring_root(asset_id, &self.ring)?,
                statement,
            },
        );
        for output in &self.outputs {
            ledger.notes.insert(
                id_key(&output.note_id),
                NoteRecord {
                    asset_id: output.asset_id,
                    one_time: output.one_time,
                    value_commitment: output.value_commitment,
                    ephemeral: output.ephemeral,
                    encrypted_opening: output.encrypted_opening.clone(),
                    lock_id: output.lock_id,
                },
            );
        }
        Ok(())
    }

    /// The native note rail's one rule for ring and output counts, applied
    /// identically where a package is built and where the ledger reads it.
    fn require_canonical_dimensions(&self) -> Result<(), String> {
        if note_spend_dimensions_are_canonical(&self.ring, self.outputs.len()) {
            Ok(())
        } else {
            Err("receivable spend ring or output dimensions are invalid".into())
        }
    }

    fn canonical_ring(
        &self,
        state: &State,
        asset_id: [u8; 32],
        output_lock: [u8; 32],
    ) -> Result<Vec<NoteOutput>, String> {
        self.require_canonical_dimensions()?;
        let mut ring = Vec::with_capacity(self.ring.len());
        for note_id in &self.ring {
            let record = state
                .notes
                .get(&id_key(note_id))
                .ok_or("receivable spend ring names an absent note")?;
            if record.asset_id != asset_id {
                return Err("receivable spend ring crosses asset rails".into());
            }
            let output = record.output(*note_id);
            output.validate()?;
            ring.push(output);
        }
        if note_ring_root(asset_id, &self.ring)? == [0; 32] {
            return Err("receivable spend ring root is empty".into());
        }
        let mut output_ids = BTreeSet::new();
        for output in &self.outputs {
            output.validate()?;
            if output.asset_id != asset_id || output.lock_id != output_lock {
                return Err("receivable spend output changes its asset or series lock".into());
            }
            if !output_ids.insert(output.note_id) {
                return Err("receivable spend repeats an output note".into());
            }
        }
        Ok(ring)
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_against_ring<R: rand_core::RngCore + rand_core::CryptoRng>(
        &self,
        ring: &[NoteOutput],
        receivable_note: [u8; 32],
        asset_id: [u8; 32],
        input_lock: [u8; 32],
        output_lock: [u8; 32],
        context: [u8; 32],
        proof: &SpendProof,
        rng: &mut R,
    ) -> Result<(), String> {
        verify_note_proof(
            ring,
            &self.outputs,
            proof,
            receivable_note,
            asset_id,
            input_lock,
            output_lock,
            &context,
            rng,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_note_proof<R: rand_core::RngCore + rand_core::CryptoRng>(
    ring_outputs: &[NoteOutput],
    outputs: &[NoteOutput],
    proof: &SpendProof,
    receivable_note: [u8; 32],
    asset_id: [u8; 32],
    input_lock: [u8; 32],
    output_lock: [u8; 32],
    context: &[u8],
    rng: &mut R,
) -> Result<(), String> {
    if ring_outputs.iter().any(|note| note.asset_id != asset_id)
        || outputs
            .iter()
            .any(|note| note.asset_id != asset_id || note.lock_id != output_lock)
    {
        return Err("receivable spend proof changes the asset or required lock".into());
    }
    let key = Pedersen::new(b"qomm:defmi:v1");
    if proof.tag != key.g {
        return Err("receivable note proof uses a non-canonical amount generator".into());
    }
    let eligibility = ring_outputs
        .iter()
        .map(|output| output.note_id == receivable_note && output.lock_id == input_lock)
        .collect::<Vec<_>>();
    let notes = outputs
        .iter()
        .map(NoteOutput::to_note)
        .collect::<Result<Vec<Note>, _>>()?;
    if !proof.matches_output_notes(&notes)
        || notes.len() != proof.outputs.len()
        || notes
            .iter()
            .zip(&proof.outputs)
            .any(|(note, commitment)| note.value_commitment != *commitment)
    {
        return Err("receivable spend proof differs from the canonical output notes".into());
    }
    let notes = ring_outputs
        .iter()
        .map(NoteOutput::to_note)
        .collect::<Result<Vec<_>, _>>()?;
    for bits in NOTE_AMOUNT_BITS {
        let mut note_ledger = NoteLedger::new(key.clone(), bits);
        for note in &notes {
            note_ledger.add(note.clone());
        }
        if note_ledger
            .check_spend_constrained(
                &(0..ring_outputs.len()).collect::<Vec<_>>(),
                proof,
                &eligibility,
                context,
                rng,
            )
            .is_ok()
        {
            return Ok(());
        }
    }
    Err("receivable note spend proof failed under every supported amount range".into())
}

#[cfg(test)]
mod tests;
