//! Balances that do not sit at an address.
//!
//! A holding is a note `C = g^S · A_a^v · h^r`. The recipient, not the sender,
//! controls the serial: an address is `(A, B) = (g^a, g^b)`, a sender draws an
//! ephemeral `e`, publishes `E = g^e`, and builds against `g^{H(A^e)}·B`. That
//! point is computable from public data but `S = H(A^e) + b` is not, so a
//! sender can address a note it cannot spend.
//!
//! Version 2 uses the pinned upstream parallel Triptych/RingCT proof. It binds
//! ownership and value at the SAME hidden ring position and publishes `U/S`,
//! not the note's public owner key `g^S`. Conservation is a fixed-zero proof.
//! V1 wire is rejected; a live V1 ledger requires an explicit reviewed migration.

use crate::note_membership;
pub use crate::note_membership::NoteMembershipProof;
use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use merlin::Transcript;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};
use std::{collections::HashSet, sync::Arc};
use zkfmi_crypto::{
    hybrid::kem::HybridKemKey,
    sealed::{SealedMessage, SealingPurpose, RECIPIENT_PUBLIC_BYTES},
    traits::KemDecapsulator,
};
use zkfmi_crypto::{hybrid::signature::HybridVerifier, key::KeyPurpose, traits::Verifier};
use zkfmi_zk::pedersen::Pedersen;
use zkfmi_zk::sigma::{prove_zero_opening, verify_zero_opening, OpeningProof};
pub use zkpi_committee::standing_pool::NoteOpening;

fn scalar_from(label: &[u8], parts: &[&[u8]]) -> Scalar {
    let mut hasher = Sha512::new();
    hasher.update(b"qomm:defmi:note:v1:");
    hasher.update(label);
    for part in parts {
        hasher.update((part.len() as u32).to_be_bytes());
        hasher.update(part);
    }
    Scalar::from_bytes_mod_order_wide(&hasher.finalize().into())
}

#[derive(Clone, Copy)]
pub struct Address {
    pub view: RistrettoPoint,
    pub spend: RistrettoPoint,
    /// Independently generated hybrid recipient key; never derived from a curve scalar.
    pub opening_public: [u8; RECIPIENT_PUBLIC_BYTES],
}

/// One-use destination designated before a payment amount is known. The
/// recipient can scan and spend the resulting ordinary native note.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecoverySlot {
    pub one_time: [u8; 32],
    pub ephemeral: [u8; 32],
    pub opening_public: Vec<u8>,
}

impl RecoverySlot {
    pub fn new<R: RngCore + CryptoRng>(address: &Address, rng: &mut R) -> Self {
        let secret = Scalar::random(rng);
        let shared = scalar_from(b"shared", &[(address.view * secret).compress().as_bytes()]);
        Self {
            one_time: (address.spend + G * shared).compress().to_bytes(),
            ephemeral: (G * secret).compress().to_bytes(),
            opening_public: address.opening_public.to_vec(),
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.opening_public.len() != RECIPIENT_PUBLIC_BYTES
            || self.opening_public.iter().all(|&b| b == 0)
            || [self.one_time, self.ephemeral]
                .iter()
                .any(|p| *p == [0; 32] || CompressedRistretto(*p).decompress().is_none())
        {
            return Err("invalid one-use recovery note destination");
        }
        Ok(())
    }
}

/// The two secrets behind an address, split because they do different jobs: the
/// view key finds your own notes and could be handed to an auditor, while only
/// the spend key turns a note into a serial number.
pub struct Wallet {
    view: Scalar,
    spend: Scalar,
    opening_key: Arc<HybridKemKey>,
    pub address: Address,
}

impl Wallet {
    pub fn new<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let view = Scalar::random(rng);
        let spend = Scalar::random(rng);
        let mut seed = zeroize::Zeroizing::new([0; 96]);
        rng.fill_bytes(seed.as_mut());
        Self::from_parts(view, spend, HybridKemKey::from_seed(&seed))
    }

    /// Restore every independent secret. A missing recipient key is never
    /// replaced by one derived from the view or spend scalar.
    pub fn from_parts(
        view: Scalar,
        spend: Scalar,
        opening_key: impl Into<Arc<HybridKemKey>>,
    ) -> Self {
        let opening_key = opening_key.into();
        let opening_public = opening_key
            .public_key()
            .try_into()
            .expect("fixed hybrid public key");
        Wallet {
            view,
            spend,
            opening_key,
            address: Address {
                view: G * view,
                spend: G * spend,
                opening_public,
            },
        }
    }

    pub fn opening_key(&self) -> &HybridKemKey {
        &self.opening_key
    }

    /// The half that finds notes and cannot move them.
    pub fn view_key(&self) -> ViewKey {
        ViewKey {
            scalar: self.view,
            opening_key: Arc::clone(&self.opening_key),
        }
    }
    fn shared(&self, ephemeral: &RistrettoPoint) -> Scalar {
        scalar_from(b"shared", &[(ephemeral * self.view).compress().as_bytes()])
    }
    pub fn serial(&self, ephemeral: &RistrettoPoint) -> Scalar {
        self.shared(ephemeral) + self.spend
    }
}

/// Enough to find notes addressed to one address, and not enough to spend one.
///
/// Withholding the spend key is not a policy here: the scalar a serial number
/// needs is simply not in this type, so there is no method to refuse.
#[derive(Clone)]
pub struct ViewKey {
    pub(crate) scalar: Scalar,
    opening_key: Arc<HybridKemKey>,
}

impl ViewKey {
    pub fn new(scalar: Scalar, opening_key: HybridKemKey) -> Self {
        ViewKey {
            scalar,
            opening_key: Arc::new(opening_key),
        }
    }

    pub fn opening_public(&self) -> [u8; RECIPIENT_PUBLIC_BYTES] {
        self.opening_key
            .public_key()
            .try_into()
            .expect("fixed hybrid public key")
    }

    pub fn address_view(&self) -> RistrettoPoint {
        G * self.scalar
    }

    pub(crate) fn shared(&self, ephemeral: &RistrettoPoint) -> Scalar {
        scalar_from(
            b"shared",
            &[(ephemeral * self.scalar).compress().as_bytes()],
        )
    }
}

/// What lands on the ledger. The one-time point is published separately so a
/// settlement can check that a note carries the value commitment its proof is
/// about; folded together, that check has nothing to compare.
#[derive(Clone)]
pub struct Note {
    pub one_time: RistrettoPoint,
    pub value_commitment: RistrettoPoint,
    pub ephemeral: RistrettoPoint,
    pub encrypted_opening: NoteOpening,
}

#[derive(Clone, Copy)]
pub struct Opening {
    pub value: u64,
    pub blinding: Scalar,
    pub serial: Scalar,
}

/// Recipient-only asset metadata. In particular, a zero-valued note still
/// has an unambiguous asset: guessing a generator from its value would not.
pub struct ConfidentialOpening {
    pub asset_id: [u8; 32],
    pub tag_blinding: Scalar,
    pub opening: Opening,
}

const CONFIDENTIAL_OPENING_MAGIC: &[u8; 4] = b"DCA3";
const CONFIDENTIAL_OPENING_BYTES: usize = 108;

/// Stable, unlinkable linking tag. A valid secret must be nonzero; the
/// membership verifier rejects the identity produced for a zero secret.
pub fn note_nullifier(serial: &Scalar) -> RistrettoPoint {
    note_membership::nullifier(serial)
}

/// What a spend hands back: the proof that goes on the wire, the notes that go
/// into the pool, and the blindings the payer keeps.
pub struct Spend {
    pub proof: SpendProof,
    pub notes: Vec<Note>,
    /// One per output, against the asset tag the leg was proved under.
    pub tagged_blindings: Vec<Scalar>,
}

pub struct SpendProof {
    pub serial_point: RistrettoPoint,
    pub pseudo: RistrettoPoint,
    pub ring: NoteMembershipProof,
    pub outputs: Vec<RistrettoPoint>,
    pub output_notes: Vec<[u8; 32]>,
    pub output_range: RangeProof,
    pub output_range_commitments: Vec<CompressedRistretto>,
    pub balance: OpeningProof,
    pub tag: RistrettoPoint,
}

const SPEND_PROOF_WIRE_MAGIC: &[u8] = b"QOMMNSP2";
const MAX_SPEND_PROOF_WIRE: usize = 2 << 20;
const MAX_SPEND_VECTOR: usize = 64;

/// Canonical transport for a verifier-complete anonymous note spend.  The
/// wire contains only public proof material; wallet openings and long-lived
/// view/spend scalars are never serialized.
pub fn encode_spend_proof(proof: &SpendProof) -> Result<Vec<u8>, String> {
    fn push_point(out: &mut Vec<u8>, point: &RistrettoPoint) {
        out.extend_from_slice(point.compress().as_bytes());
    }
    fn push_scalar(out: &mut Vec<u8>, scalar: &Scalar) {
        out.extend_from_slice(&scalar.to_bytes());
    }
    fn push_points(out: &mut Vec<u8>, values: &[RistrettoPoint]) -> Result<(), String> {
        if values.len() > MAX_SPEND_VECTOR {
            return Err("note-spend proof point vector exceeds its bound".into());
        }
        out.extend_from_slice(&(values.len() as u32).to_be_bytes());
        for value in values {
            push_point(out, value);
        }
        Ok(())
    }
    let mut out = Vec::new();
    out.extend_from_slice(SPEND_PROOF_WIRE_MAGIC);
    push_point(&mut out, &proof.serial_point);
    push_point(&mut out, &proof.pseudo);
    let ring = proof.ring.to_bytes();
    out.extend_from_slice(&(ring.len() as u32).to_be_bytes());
    out.extend_from_slice(&ring);
    push_points(&mut out, &proof.outputs)?;
    if proof.output_notes.len() != proof.outputs.len() {
        return Err("output note binding count mismatch".into());
    }
    out.extend_from_slice(&(proof.output_notes.len() as u32).to_be_bytes());
    for binding in &proof.output_notes {
        out.extend_from_slice(binding);
    }
    let range = proof.output_range.to_bytes();
    if range.is_empty() || range.len() > MAX_SPEND_PROOF_WIRE {
        return Err("note-spend range proof exceeds its bound".into());
    }
    out.extend_from_slice(&(range.len() as u32).to_be_bytes());
    out.extend_from_slice(&range);
    if proof.output_range_commitments.len() > MAX_SPEND_VECTOR {
        return Err("note-spend range commitments exceed their bound".into());
    }
    out.extend_from_slice(&(proof.output_range_commitments.len() as u32).to_be_bytes());
    for commitment in &proof.output_range_commitments {
        out.extend_from_slice(commitment.as_bytes());
    }
    push_point(&mut out, &proof.balance.t);
    push_scalar(&mut out, &proof.balance.z_value);
    push_scalar(&mut out, &proof.balance.z_blinding);
    push_point(&mut out, &proof.tag);
    if out.len() > MAX_SPEND_PROOF_WIRE {
        return Err("note-spend proof wire exceeds its bound".into());
    }
    Ok(out)
}

pub fn decode_spend_proof(raw: &[u8]) -> Result<SpendProof, String> {
    struct Reader<'a> {
        raw: &'a [u8],
        at: usize,
    }
    impl<'a> Reader<'a> {
        fn take(&mut self, length: usize) -> Result<&'a [u8], String> {
            if self.raw.len().saturating_sub(self.at) < length {
                return Err("note-spend proof wire is truncated".into());
            }
            let value = &self.raw[self.at..self.at + length];
            self.at += length;
            Ok(value)
        }
        fn count(&mut self) -> Result<usize, String> {
            let count = u32::from_be_bytes(
                self.take(4)?
                    .try_into()
                    .expect("four-byte note-spend count"),
            ) as usize;
            if count > MAX_SPEND_VECTOR {
                return Err("note-spend proof vector exceeds its bound".into());
            }
            Ok(count)
        }
        fn point(&mut self) -> Result<RistrettoPoint, String> {
            let encoded: [u8; 32] = self
                .take(32)?
                .try_into()
                .expect("thirty-two-byte Ristretto encoding");
            CompressedRistretto(encoded)
                .decompress()
                .ok_or_else(|| "note-spend proof contains a non-canonical point".into())
        }
        fn scalar(&mut self) -> Result<Scalar, String> {
            let encoded: [u8; 32] = self
                .take(32)?
                .try_into()
                .expect("thirty-two-byte scalar encoding");
            Option::<Scalar>::from(Scalar::from_canonical_bytes(encoded))
                .ok_or_else(|| "note-spend proof contains a non-canonical scalar".into())
        }
        fn points(&mut self) -> Result<Vec<RistrettoPoint>, String> {
            let count = self.count()?;
            (0..count).map(|_| self.point()).collect()
        }
    }

    if raw.len() > MAX_SPEND_PROOF_WIRE || !raw.starts_with(SPEND_PROOF_WIRE_MAGIC) {
        return Err("note-spend proof wire has an invalid header or length".into());
    }
    let mut reader = Reader {
        raw,
        at: SPEND_PROOF_WIRE_MAGIC.len(),
    };
    let serial_point = reader.point()?;
    let pseudo = reader.point()?;
    let ring_length = u32::from_be_bytes(reader.take(4)?.try_into().unwrap()) as usize;
    let ring =
        NoteMembershipProof::from_bytes(reader.take(ring_length)?).map_err(str::to_string)?;
    let outputs = reader.points()?;
    let output_count = reader.count()?;
    if output_count != outputs.len() {
        return Err("output note binding count mismatch".into());
    }
    let output_notes = (0..output_count)
        .map(|_| Ok(reader.take(32)?.try_into().unwrap()))
        .collect::<Result<Vec<[u8; 32]>, String>>()?;
    let range_length = u32::from_be_bytes(
        reader
            .take(4)?
            .try_into()
            .expect("four-byte range-proof length"),
    ) as usize;
    if range_length == 0 || range_length > MAX_SPEND_PROOF_WIRE {
        return Err("note-spend range proof length is invalid".into());
    }
    let output_range = RangeProof::from_bytes(reader.take(range_length)?)
        .map_err(|_| "note-spend range proof is malformed".to_string())?;
    let commitment_count = reader.count()?;
    let output_range_commitments = (0..commitment_count)
        .map(|_| {
            Ok(CompressedRistretto(
                reader
                    .take(32)?
                    .try_into()
                    .expect("thirty-two-byte range commitment"),
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let balance = OpeningProof {
        t: reader.point()?,
        z_value: reader.scalar()?,
        z_blinding: reader.scalar()?,
    };
    let tag = reader.point()?;
    if reader.at != raw.len() {
        return Err("note-spend proof wire has trailing bytes".into());
    }
    Ok(SpendProof {
        serial_point,
        pseudo,
        ring,
        outputs,
        output_notes,
        output_range,
        output_range_commitments,
        balance,
        tag,
    })
}

impl SpendProof {
    /// Stable identifier for the complete verifier input carried off chain.
    /// The Avalanche statement binds this digest together with the ring root,
    /// serial, lock predicate and exact output notes.  Validators trust only a
    /// k-of-n approval whose signers verified these bytes.
    pub fn digest(&self) -> [u8; 32] {
        fn point(hash: &mut sha2::Sha256, value: &RistrettoPoint) {
            hash.update(value.compress().as_bytes());
        }
        fn scalar(hash: &mut sha2::Sha256, value: &Scalar) {
            hash.update(value.to_bytes());
        }
        fn points(hash: &mut sha2::Sha256, values: &[RistrettoPoint]) {
            hash.update((values.len() as u64).to_be_bytes());
            for value in values {
                point(hash, value);
            }
        }
        let mut hash = sha2::Sha256::new();
        hash.update(b"QOMM:DEFMI:NOTE-SPEND-PROOF:v2");
        point(&mut hash, &self.serial_point);
        point(&mut hash, &self.pseudo);
        let ring = self.ring.to_bytes();
        hash.update((ring.len() as u64).to_be_bytes());
        hash.update(ring);
        points(&mut hash, &self.outputs);
        hash.update((self.output_notes.len() as u64).to_be_bytes());
        for binding in &self.output_notes {
            hash.update(binding);
        }
        let range = self.output_range.to_bytes();
        hash.update((range.len() as u64).to_be_bytes());
        hash.update(range);
        hash.update((self.output_range_commitments.len() as u64).to_be_bytes());
        for commitment in &self.output_range_commitments {
            hash.update(commitment.as_bytes());
        }
        point(&mut hash, &self.balance.t);
        scalar(&mut hash, &self.balance.z_value);
        scalar(&mut hash, &self.balance.z_blinding);
        point(&mut hash, &self.tag);
        hash.finalize().into()
    }

    pub fn matches_output_notes(&self, notes: &[Note]) -> bool {
        notes.len() == self.output_notes.len()
            && notes.len() == self.outputs.len()
            && notes.iter().zip(&self.output_notes).zip(&self.outputs).all(
                |((note, binding), commitment)| {
                    note_binding(note) == *binding && note.value_commitment == *commitment
                },
            )
    }
}

/// Hash all delivered bytes, so a proof cannot be redirected by changing only
/// the one-time destination key or its encrypted opening.
fn note_binding(note: &Note) -> [u8; 32] {
    sha2::Sha256::new()
        .chain_update(b"DEFMI:NOTE:BODY:v3")
        .chain_update(note.one_time.compress().as_bytes())
        .chain_update(note.value_commitment.compress().as_bytes())
        .chain_update(note.ephemeral.compress().as_bytes())
        .chain_update(note.encrypted_opening.binding_bytes())
        .finalize()
        .into()
}

fn opening_context(
    one_time: &RistrettoPoint,
    commitment: &RistrettoPoint,
    ephemeral: &RistrettoPoint,
) -> [u8; 32] {
    sha2::Sha256::new()
        .chain_update(b"DEFMI:NOTE:OPENING:v3")
        .chain_update(one_time.compress().as_bytes())
        .chain_update(commitment.compress().as_bytes())
        .chain_update(ephemeral.compress().as_bytes())
        .finalize()
        .into()
}

/// Ownership relation used by an existing publicly specified covenant. This
/// computes no payload opening and supplies no post-quantum anonymity guarantee.
pub fn note_serial(view: &Scalar, spend: &Scalar, ephemeral: &RistrettoPoint) -> Scalar {
    scalar_from(b"shared", &[(ephemeral * view).compress().as_bytes()]) + spend
}

pub struct NoteLedger {
    pub key: Pedersen,
    pub bits: usize,
    gens: BulletproofGens,
    pub notes: Vec<Note>,
    spent: HashSet<[u8; 32]>,
    /// The state root, kept rather than recomputed. See `snapshot`.
    rolling: sha2::Sha256,
    /// Who may create notes. `None` accepts any `add` and says so.
    issuer: Option<Vec<u8>>,
    issued: std::collections::BTreeSet<Vec<u8>>,
}

/// What an issuer signs to let one note exist.
pub fn note_issuance_body(commitment: &RistrettoPoint, nonce: &[u8]) -> Vec<u8> {
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"QOMM:DEFMI:NOTE-ISSUE:v1");
    hasher.update(commitment.compress().as_bytes());
    hasher.update((nonce.len() as u64).to_be_bytes());
    hasher.update(nonce);
    hasher.finalize().to_vec()
}

/// Most output notes one spend may create. A spend's outputs share one
/// aggregated range proof, so this is also the number of parties the proof
/// generators are built for, and every count up to it has to be a size that
/// proof can aggregate: one and two are. Three is not, and four needs more
/// generators, so raising this takes a padding rule that the builder and the
/// verifier apply alike.
pub const MAX_NOTE_SPEND_OUTPUTS: usize = 2;

/// Whether one spend may create this many notes. The builder, the proof
/// verifier and the consensus rule for a spend's public dimensions all ask
/// here, so none of them admits a count the others cannot follow.
pub fn note_spend_output_count_is_provable(outputs: usize) -> bool {
    (1..=MAX_NOTE_SPEND_OUTPUTS).contains(&outputs)
}

const UNPROVABLE_OUTPUT_COUNT: &str =
    "a spend creates at least one note and no more than its range proof covers";

mod ledger;
mod spend;

/// Decoys drawn from the newest `window` notes, with the real note inside.
///
/// `ring_for` draws uniformly over the whole pool, and that is only an
/// anonymity set if a real spend is uniform over the whole pool too. It is not:
/// a settlement pays with a note it was paid, so the spent note is recent, and
/// a uniform decoy usually is not. An observer that guesses the newest member
/// of the ring then wins far more often than one over the ring size ---
/// `benches/rings.rs` measures how much more.
///
/// The fix is to draw the decoys from where the real ones come from. `window`
/// is how far back that is, in notes; a pool shorter than the window falls back
/// to the whole pool, which is the same thing when there is no history to
/// stand out against.
pub fn ring_recent(
    pool: usize,
    index: usize,
    size: usize,
    window: usize,
    seed: u64,
) -> Result<Vec<usize>, &'static str> {
    if size < 2 || !size.is_power_of_two() {
        return Err("ring size must be a power of two, at least two");
    }
    if pool < size {
        return Err("the pool is smaller than the ring");
    }
    if index >= pool {
        return Err("the note is not in the pool");
    }
    // The window has to hold the ring, and it has to reach back far enough to
    // cover the real note --- a window that excluded it would name it outright.
    let span = window.max(size).max(pool - index);
    let span = span.min(pool);
    let floor = pool - span;
    let mut ring: Vec<usize> = Vec::with_capacity(size);
    ring.push(index);
    let mut state = seed | 1;
    while ring.len() < size {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let candidate = floor + (state >> 33) as usize % span;
        if !ring.contains(&candidate) {
            ring.push(candidate);
        }
    }
    for i in (1..ring.len()).rev() {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ring.swap(i, (state >> 33) as usize % (i + 1));
    }
    Ok(ring)
}

/// Decoys drawn from the pool, with the real note somewhere inside.
pub fn ring_for(
    pool: usize,
    index: usize,
    size: usize,
    seed: u64,
) -> Result<Vec<usize>, &'static str> {
    if size < 2 || !size.is_power_of_two() {
        return Err("ring size must be a power of two, at least two");
    }
    if pool < size {
        return Err("the pool is smaller than the ring");
    }
    let mut ring: Vec<usize> = Vec::with_capacity(size);
    ring.push(index);
    let mut state = seed | 1;
    while ring.len() < size {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let candidate = (state >> 33) as usize % pool;
        if !ring.contains(&candidate) {
            ring.push(candidate);
        }
    }
    // deterministic shuffle, so the real note is not always first
    for i in (1..ring.len()).rev() {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ring.swap(i, (state >> 33) as usize % (i + 1));
    }
    let _ = RistrettoPoint::identity();
    Ok(ring)
}
