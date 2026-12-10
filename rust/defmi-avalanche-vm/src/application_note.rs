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
    note_chain::{note_ring_root, NoteOutput},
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

    fn canonical_ring(
        &self,
        state: &State,
        asset_id: [u8; 32],
        output_lock: [u8; 32],
    ) -> Result<Vec<NoteOutput>, String> {
        if self.ring.len() < 2
            || self.ring.len() > 64
            || !self.ring.len().is_power_of_two()
            || self.ring.iter().copied().collect::<BTreeSet<_>>().len() != self.ring.len()
            || self.outputs.is_empty()
            || self.outputs.len() > 4
        {
            return Err("receivable spend ring or output dimensions are invalid".into());
        }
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
mod tests {
    use super::*;
    use crate::state::{AssetRecord, NoteRecord};
    use curve25519_dalek::scalar::Scalar;
    use curve25519_dalek::traits::Identity;
    use defmi::notes::Wallet;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    fn note_record(output: &NoteOutput) -> NoteRecord {
        NoteRecord {
            asset_id: output.asset_id,
            one_time: output.one_time,
            value_commitment: output.value_commitment,
            ephemeral: output.ephemeral,
            encrypted_opening: output.encrypted_opening.clone(),
            lock_id: output.lock_id,
        }
    }

    #[test]
    fn native_receivable_spend_applies_and_replay_or_mutation_fails_closed() {
        let mut rng = ChaCha20Rng::from_seed([91; 32]);
        let key = Pedersen::new(b"qomm:defmi:v1");
        let asset_id = [11; 32];
        let context = [12; 32];
        let statement = [13; 32];
        let input_lock = [0; 32];
        let output_lock = [0; 32];
        let holder = Wallet::new(&mut rng);
        let decoy = Wallet::new(&mut rng);
        let recipient = Wallet::new(&mut rng);
        let input_blinding = Scalar::from(27_u64);
        let decoy_blinding = Scalar::from(28_u64);
        let mut wallet_ledger = NoteLedger::new(key.clone(), 32);
        let input_note = wallet_ledger
            .build_note(
                &holder.address,
                40,
                key.commit_u64(40, &input_blinding),
                &input_blinding,
                &mut rng,
            )
            .unwrap();
        let input_id = NoteOutput::from_note(&input_note, asset_id, input_lock)
            .unwrap()
            .note_id;
        let input_opening = Opening {
            value: 40,
            blinding: input_blinding,
            serial: holder.serial(&input_note.ephemeral),
        };
        let decoy_note = wallet_ledger
            .build_note(
                &decoy.address,
                75,
                key.commit_u64(75, &decoy_blinding),
                &decoy_blinding,
                &mut rng,
            )
            .unwrap();
        let input_index = wallet_ledger.add(input_note);
        let decoy_index = wallet_ledger.add(decoy_note);
        let ring = vec![
            NoteOutput::from_note(&wallet_ledger.notes[input_index], asset_id, input_lock).unwrap(),
            NoteOutput::from_note(&wallet_ledger.notes[decoy_index], asset_id, input_lock).unwrap(),
        ];
        let recovery = defmi::notes::RecoverySlot::new(&recipient.address, &mut rng);
        let claim_blind = Scalar::from(43u64);
        let assigned = ReceivableSpend::build_recovery(
            &wallet_ledger,
            input_id,
            &ring,
            asset_id,
            input_lock,
            output_lock,
            &input_opening,
            &[(recipient.address, 25), (holder.address, 15)],
            &recovery,
            claim_blind,
            context,
            &mut rng,
        )
        .unwrap();
        assert_eq!(assigned.outputs[0].one_time, recovery.one_time);
        assert_eq!(assigned.outputs[0].ephemeral, recovery.ephemeral);
        assert_eq!(
            assigned.outputs[0].value_commitment,
            key.commit_u64(25, &claim_blind).compress().to_bytes()
        );
        let mut delivered = NoteLedger::new(key.clone(), 32);
        for n in &assigned.outputs {
            delivered.add(n.to_note().unwrap());
        }
        let recovered = delivered.scan(&recipient, &key);
        let change = delivered.scan(&holder, &key);
        assert_eq!((recovered.len(), recovered[0].1.value), (1, 25));
        assert_eq!((change.len(), change[0].1.value), (1, 15));
        let spend = ReceivableSpend::build(
            &wallet_ledger,
            input_id,
            &ring,
            asset_id,
            input_lock,
            output_lock,
            &input_opening,
            &[(recipient.address.clone(), 40)],
            context,
            &mut rng,
        )
        .unwrap();

        let mut state = State::default();
        state.assets.insert(
            id_key(&asset_id),
            AssetRecord {
                code: "REC".into(),
                kind: "security".into(),
                decimals: 0,
                terms_digest: [14; 32],
                active: true,
            },
        );
        for output in &ring {
            state
                .notes
                .insert(id_key(&output.note_id), note_record(output));
        }
        let initial_root = state.root();
        let before_spend = state.clone();
        let applied = spend.verify_and_apply(
            &mut state,
            input_id,
            asset_id,
            input_lock,
            output_lock,
            context,
            100,
            statement,
        );
        assert!(applied.is_ok());
        assert_eq!(state.note_serials.len(), 1);
        assert_eq!(state.notes.len(), ring.len() + 1);
        assert_ne!(state.root(), initial_root);
        state.validate().unwrap();

        let settled_root = state.root();
        assert!(spend
            .verify_and_apply(
                &mut state,
                input_id,
                asset_id,
                input_lock,
                output_lock,
                context,
                100,
                [15; 32],
            )
            .unwrap_err()
            .contains("serial was already used"));
        assert_eq!(state.root(), settled_root);

        let mut wrong_note = spend.clone();
        let encoded = BASE64.decode(&wrong_note.proof).unwrap();
        let mut proof = decode_spend_proof(&encoded).unwrap();
        proof.tag = curve25519_dalek::ristretto::RistrettoPoint::identity();
        wrong_note.proof = BASE64.encode(encode_spend_proof(&proof).unwrap());
        let mut wrong_generator_state = before_spend.clone();
        let root_before_bad_generator = wrong_generator_state.root();
        assert!(wrong_note
            .verify_and_apply(
                &mut wrong_generator_state,
                input_id,
                asset_id,
                input_lock,
                output_lock,
                context,
                100,
                [16; 32],
            )
            .unwrap_err()
            .contains("non-canonical amount generator"));
        assert_eq!(wrong_generator_state.root(), root_before_bad_generator);

        let wrong_target = spend;
        let mut unchanged = before_spend;
        let root_before_wrong_target = unchanged.root();
        assert!(wrong_target
            .verify_and_apply(
                &mut unchanged,
                ring[1].note_id,
                asset_id,
                input_lock,
                output_lock,
                context,
                100,
                statement,
            )
            .unwrap_err()
            .contains("every supported amount range"));
        assert_eq!(unchanged.root(), root_before_wrong_target);
    }
}
