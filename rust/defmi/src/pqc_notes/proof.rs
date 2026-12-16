//! Proofs that a note transition is valid, resting on hash functions alone.
//!
//! Three operations have a relation here that one holder proves alone; what a venue's nodes
//! prove together is in [`super::venue`], and [`verify`] checks either kind.
//!
//! **Issue.** The public terms name an asset and an amount. The proof shows that every
//! output commitment opens to a note of that asset and that the output values add up to
//! exactly that amount. Who may issue is not decided here: the transition that carries the
//! terms needs the deployment's own approval.
//!
//! **Transfer.** For each published nullifier the proof shows a note that (a) is one of the
//! commitments in the membership window, at a position that stays hidden, (b) is owned by a
//! spending key the prover knows, and (c) has exactly that nullifier. It shows that every
//! output commitment opens to a note of the same hidden asset, and that the values spent
//! and created are equal as integers, with no wrap-around.
//!
//! **Reserve.** A transfer whose first created commitment is not listed as a note but held
//! by the ledger as a reservation for a venue, under the asset the reservation names. The
//! proof is the transfer's, with that asset made public.
//!
//! The hashes inside the proof are the wallet's own: both sides build their preimages from
//! [`identity_prefix`] and the `OPENING_*` ranges.
//!
//! Proved inside VOLEitH (relation v2):
//!
//! - Exact value conservation, membership in the named window, nullifier derivation,
//!   and nonzero witness invariants (`asset`, `salt`, `nullifier_secret`, `owner`,
//!   and recipient `delivery_key_digest`).
//! - **Verifiable opening ciphertext & delivery-key binding.** For every holder-created
//!   output note, the circuit derives `delivery_secret` from the opening's own secrets,
//!   `delivery_context`, and recipient `delivery_key_digest`, proves bit-for-bit that
//!   `verifiable_opening.masked_opening` encrypts the exact 232-byte `NoteOpening`
//!   committed in `note.commitment`, and proves `verifiable_opening.delivery_tag` binds
//!   `(delivery_secret, delivery_context, owner, delivery_key_digest, commitment)`.
//!
//! Explicit cryptographic boundary outside the binary SHA-512 circuit:
//!
//! - The 128-byte hybrid KEM envelope (`SealedMessage`, `X25519 + ML-KEM-768 + AES-256-GCM`)
//!   delivers `(delivery_secret, delivery_key_digest)` to the recipient outside the binary
//!   circuit (direct ML-KEM-768 Boolean circuits exceed 128 GiB). A payee confirms receipt
//!   via [`super::PqcNote::open`], which verifies the KEM envelope, delivery key digest,
//!   `delivery_secret`, `delivery_tag`, `masked_opening`, `commitment`, and `spending_key`.
//! - That a reservation's venue was given the opening of what was reserved. A venue that
//!   was not cannot fill it, and it comes back to its owner when it is released.

use super::delivery::{DELIVERY_SECRET_DOMAIN, DELIVERY_STREAM_DOMAIN, DELIVERY_TAG_DOMAIN};
use super::venue::{self, VenueRelation};
use super::{
    delivery_context, identity, identity_prefix, policy_encoding, Digest512, NoteOpening,
    Operation, Reservation, ReservationHead, SpendingKey, TransitionStatement, NOTE_OPENING_BYTES,
    NULLIFIER_DOMAIN, OPENING_ASSET, OPENING_DOMAIN, OPENING_NULLIFIER_SECRET, OPENING_OWNER,
    OPENING_SALT, OPENING_VALUE, SPENDING_KEY_DOMAIN, VERSION,
};
use serde::{Deserialize, Serialize};
use std::marker::PhantomData;
use zkfmi_crypto::mode::DeploymentCryptoPolicy;
use zkfmi_voleith::gadgets::bytes::{self, Byte};
use zkfmi_voleith::gadgets::{arith, select, sha512};
use zkfmi_voleith::{Bit, Circuit, Core, Level, Relation, Shape};

#[cfg(test)]
mod reserve_tests;
#[cfg(test)]
pub(super) mod tests;

/// Security level of every note proof: 192 bits, alongside ML-KEM-768 and ML-DSA-65.
pub const LEVEL: Level = Level::L192;
/// Most commitments a spend may hide among.
pub const MAX_WINDOW_NOTES: usize = 1 << 16;

const MEMBERSHIP_DOMAIN: &[u8] = b"DEFMI:PQC-NOTE-MEMBERSHIP:v1";
const ISSUANCE_DOMAIN: &[u8] = b"DEFMI:PQC-NOTE-ISSUANCE:v1";
const RELATION_LABEL: &[u8] = b"DEFMI:PQC-NOTE-RELATION:v2";

/// A run of consecutive entries of the append-only list of note commitments. Because the
/// list only grows, a window names the same commitments forever.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Window {
    /// Position of the first commitment in the whole list.
    pub start: u64,
    pub commitments: Vec<Digest512>,
}

impl Window {
    /// The window an issuance is stated against: it spends nothing.
    pub fn empty() -> Self {
        Self {
            start: 0,
            commitments: Vec::new(),
        }
    }

    /// The value a transition publishes as its membership root.
    pub fn root(&self, policy: &DeploymentCryptoPolicy) -> Result<Digest512, String> {
        let count = self.commitments.len();
        if count > MAX_WINDOW_NOTES || self.start.checked_add(count as u64).is_none() {
            return Err("PQC membership window is out of range".into());
        }
        let mut body = Vec::with_capacity(16 + 64 * count);
        body.extend(self.start.to_be_bytes());
        body.extend((count as u64).to_be_bytes());
        for commitment in &self.commitments {
            body.extend(commitment.as_bytes());
        }
        identity(MEMBERSHIP_DOMAIN, policy, &body)
    }

    /// Where the note at `position` of the whole list sits inside this window.
    fn offset(&self, position: u64) -> Result<u64, String> {
        position
            .checked_sub(self.start)
            .filter(|offset| *offset < self.commitments.len() as u64)
            .ok_or_else(|| "the spent PQC note is outside the membership window".into())
    }
}

/// What an issuance creates. Its digest is the `issuance_authority` of the operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuanceTerms {
    pub asset_id: [u8; 32],
    pub amount: u64,
}

impl IssuanceTerms {
    pub fn authority(&self, policy: &DeploymentCryptoPolicy) -> Result<Digest512, String> {
        if self.asset_id == [0; 32] || self.amount == 0 {
            return Err("PQC issuance needs an asset and a positive amount".into());
        }
        let mut body = [0u8; 40];
        body[..32].copy_from_slice(&self.asset_id);
        body[32..].copy_from_slice(&self.amount.to_be_bytes());
        identity(ISSUANCE_DOMAIN, policy, &body)
    }
}

/// The public value a transition is proved against, besides its own statement.
#[derive(Clone, Copy, Debug)]
pub enum Basis<'a> {
    Issue(&'a IssuanceTerms),
    /// The listed notes that a transfer or a reservation spends from.
    Transfer(&'a Window),
    /// The reservations a fill or a release touches, as the ledger holds them and in the
    /// order the operation names them.
    Reservations(&'a [Reservation]),
}

/// A note being spent: its opening, the key that owns it, and where its commitment sits in
/// the whole list of commitments.
pub struct SpentNote<'a> {
    pub opening: &'a NoteOpening,
    pub spending_key: &'a SpendingKey,
    pub position: u64,
}

/// What a payee hands a payer: the commitment to their spending key and the public key
/// notes for them are sealed to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Recipient {
    pub owner: Digest512,
    pub delivery_key: Vec<u8>,
}

/// A transition as its author holds it: the public statement and the openings of what it
/// creates. They are in the order of the statement's outputs; a reservation has the
/// opening of what it reserves before them.
pub struct Draft {
    pub statement: TransitionStatement,
    pub outputs: Vec<NoteOpening>,
}

/// What a holder sets aside for a venue.
#[derive(Clone, Copy, Debug)]
pub struct Escrow {
    /// The venue: the digest its nodes are known by ([`venue::authority`]).
    pub venue: Digest512,
    pub value: u64,
    /// Who is paid by fills and gets back what is left: the commitment to their spending key.
    pub owner: Digest512,
    /// What the holder told the venue to do with it. Nothing here reads it.
    pub mandate: Digest512,
    pub expires_at: u64,
}

/// States an issuance of `terms` as the given amounts to the given recipients.
pub fn draft_issue(
    policy: &DeploymentCryptoPolicy,
    canonical_parent: [u8; 32],
    operation_id: Digest512,
    terms: &IssuanceTerms,
    outputs: &[(u64, &Recipient)],
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<Draft, String> {
    let operation = Operation::Issue {
        issuance_authority: terms.authority(policy)?,
    };
    let context = (
        canonical_parent,
        operation_id,
        Window::empty().root(policy)?,
    );
    draft(
        policy,
        context,
        operation,
        vec![],
        terms.asset_id,
        outputs,
        rng,
    )
}

/// States a transfer of `inputs`, all of one asset and listed in `window`, into the given
/// amounts to the given recipients.
pub fn draft_transfer(
    policy: &DeploymentCryptoPolicy,
    canonical_parent: [u8; 32],
    operation_id: Digest512,
    window: &Window,
    inputs: &[SpentNote<'_>],
    outputs: &[(u64, &Recipient)],
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<Draft, String> {
    let asset_id = inputs
        .first()
        .ok_or("a PQC note transfer spends at least one note")?
        .opening
        .asset_id();
    let nullifiers = inputs
        .iter()
        .map(|input| input.opening.nullifier(policy, input.spending_key))
        .collect::<Result<_, _>>()?;
    let context = (canonical_parent, operation_id, window.root(policy)?);
    draft(
        policy,
        context,
        Operation::Transfer,
        nullifiers,
        asset_id,
        outputs,
        rng,
    )
}

/// States the reservation of `escrow.value` out of `inputs`, all of one asset and listed in
/// `window`; the rest goes into the given amounts to the given recipients. The first
/// opening of the draft is what is reserved: its holder splits it among the venue's nodes
/// ([`venue::deal_reservation`]) and keeps it, to derive what comes back.
#[allow(clippy::too_many_arguments)]
pub fn draft_reserve(
    policy: &DeploymentCryptoPolicy,
    canonical_parent: [u8; 32],
    operation_id: Digest512,
    window: &Window,
    inputs: &[SpentNote<'_>],
    escrow: &Escrow,
    change: &[(u64, &Recipient)],
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<Draft, String> {
    let asset_id = inputs
        .first()
        .ok_or("a PQC note reservation spends at least one note")?
        .opening
        .asset_id();
    let nullifiers = inputs
        .iter()
        .map(|input| input.opening.nullifier(policy, input.spending_key))
        .collect::<Result<_, _>>()?;
    let reserved = NoteOpening::generate(asset_id, escrow.value, escrow.owner, rng)?;
    let head = ReservationHead {
        reservation_id: operation_id,
        authority_digest: escrow.venue,
        asset_id,
        remaining_commitment: reserved.commitment(policy)?,
        sequence: 0,
        previous_receipt: escrow.mandate,
        expires_at: escrow.expires_at,
    };
    let context = (canonical_parent, operation_id, window.root(policy)?);
    let operation = Operation::Reserve {
        mandate: escrow.mandate,
    };
    let mut draft = draft(
        policy, context, operation, nullifiers, asset_id, change, rng,
    )?;
    draft.statement.reservation_heads.push(head);
    draft.statement.validate_syntax()?;
    draft.outputs.insert(0, reserved);
    Ok(draft)
}

fn draft(
    policy: &DeploymentCryptoPolicy,
    (canonical_parent, operation_id, membership_root): ([u8; 32], Digest512, Digest512),
    operation: Operation,
    nullifiers: Vec<Digest512>,
    asset_id: [u8; 32],
    outputs: &[(u64, &Recipient)],
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<Draft, String> {
    let mut openings = Vec::with_capacity(outputs.len());
    let mut notes = Vec::with_capacity(outputs.len());
    for (index, (value, recipient)) in outputs.iter().enumerate() {
        let index = u32::try_from(index).map_err(|_| "too many PQC note outputs")?;
        let mut opening = NoteOpening::generate(asset_id, *value, recipient.owner, rng)?;
        opening.bind_delivery_key(policy, &recipient.delivery_key)?;
        let sealed_under = delivery_context(policy, &operation_id, index)?;
        notes.push(opening.seal(policy, &recipient.delivery_key, &sealed_under)?);
        openings.push(opening);
    }
    let statement = TransitionStatement {
        version: VERSION,
        policy: policy.clone(),
        canonical_parent,
        membership_root,
        operation_id,
        operation,
        nullifiers,
        outputs: notes,
        reservation_heads: Vec::new(),
    };
    statement.validate_syntax()?;
    Ok(Draft {
        statement,
        outputs: openings,
    })
}

/// Proves the transition. `inputs` are in the order of the statement's nullifiers and
/// `outputs` in the order of its output notes, after the opening of what a reservation
/// reserves; an issuance has no inputs.
pub fn prove(
    statement: &TransitionStatement,
    basis: Basis<'_>,
    inputs: &[SpentNote<'_>],
    outputs: &[&NoteOpening],
) -> Result<Vec<u8>, String> {
    prove_by(zkfmi_voleith::prove, statement, basis, inputs, outputs)
}

/// As [`prove`], without the prover's own check that the witness satisfies the relation.
/// For a false statement this returns a proof of the right length that [`verify`] must
/// refuse. Tests and acceptance runs use it to show that the verifier refuses what the
/// prover refuses; it gives a dishonest prover nothing it could not compute itself.
pub fn prove_unchecked(
    statement: &TransitionStatement,
    basis: Basis<'_>,
    inputs: &[SpentNote<'_>],
    outputs: &[&NoteOpening],
) -> Result<Vec<u8>, String> {
    prove_by(
        zkfmi_voleith::prove_unchecked,
        statement,
        basis,
        inputs,
        outputs,
    )
}

fn prove_by<'w>(
    prover: fn(Level, &NoteRelation<'w>, &Witness<'w>) -> Result<Vec<u8>, zkfmi_voleith::Error>,
    statement: &TransitionStatement,
    basis: Basis<'_>,
    inputs: &'w [SpentNote<'w>],
    outputs: &'w [&'w NoteOpening],
) -> Result<Vec<u8>, String> {
    let relation = NoteRelation::new(statement, basis)?;
    if inputs.len() != statement.nullifiers.len() || outputs.len() != relation.outputs.len() {
        return Err("PQC note witness does not match the statement's inputs and outputs".into());
    }
    let offsets = match basis {
        Basis::Transfer(window) => inputs
            .iter()
            .map(|input| window.offset(input.position))
            .collect::<Result<_, _>>()?,
        Basis::Issue(_) | Basis::Reservations(_) => Vec::new(),
    };
    let witness = Witness {
        inputs,
        offsets,
        outputs,
    };
    prover(LEVEL, &relation, &witness).map_err(refusal)
}

/// What a statement is shown by.
enum Shown<'w> {
    /// A proof by one holder who knows the whole witness.
    Holder(NoteRelation<'w>),
    /// A proof that the nodes of a venue make together.
    Venue(Box<VenueRelation>),
    /// No proof: a release of a reservation past its time, which the ledger's clock decides.
    Nothing,
}

impl Shown<'_> {
    fn of(statement: &TransitionStatement, basis: Basis<'_>) -> Result<Self, String> {
        match statement.operation {
            Operation::Fill { .. } | Operation::Release { .. } => {
                let relation = VenueRelation::new(statement, basis)?;
                Ok(relation.map_or(Shown::Nothing, |relation| Shown::Venue(Box::new(relation))))
            }
            _ => NoteRelation::new(statement, basis).map(Shown::Holder),
        }
    }
}

/// Accepts the transition only if `proof` shows the relation for exactly this statement.
pub fn verify(
    statement: &TransitionStatement,
    basis: Basis<'_>,
    proof: &[u8],
) -> Result<(), String> {
    let provers = venue::ACCESS.provers();
    match Shown::of(statement, basis)? {
        Shown::Holder(relation) => zkfmi_voleith::verify(LEVEL, &relation, proof),
        Shown::Venue(relation) => zkfmi_voleith::verify_joint(LEVEL, provers, &*relation, proof),
        Shown::Nothing if proof.is_empty() => Ok(()),
        Shown::Nothing => Err(zkfmi_voleith::Error::Malformed {
            expected: 0,
            actual: proof.len(),
        }),
    }
    .map_err(refusal)
}

/// Refuses a statement that has no relation against this basis, without building a
/// circuit. [`verify`] refuses every proof of a statement that this refuses.
pub fn require_provable(statement: &TransitionStatement, basis: Basis<'_>) -> Result<(), String> {
    Shown::of(statement, basis).map(drop)
}

/// Size of the circuit a transition of this form is proved with.
pub fn shape(statement: &TransitionStatement, basis: Basis<'_>) -> Result<Shape, String> {
    match Shown::of(statement, basis)? {
        Shown::Holder(relation) => zkfmi_voleith::shape(&relation),
        Shown::Venue(relation) => zkfmi_voleith::shape(&*relation),
        Shown::Nothing => Ok(Shape::default()),
    }
    .map_err(refusal)
}

/// Exact length of a valid proof of this transition.
pub fn proof_len(statement: &TransitionStatement, basis: Basis<'_>) -> Result<usize, String> {
    let provers = venue::ACCESS.provers();
    match Shown::of(statement, basis)? {
        Shown::Holder(relation) => zkfmi_voleith::proof_len(LEVEL, &relation),
        Shown::Venue(relation) => zkfmi_voleith::joint_proof_len(LEVEL, provers, &*relation),
        Shown::Nothing => Ok(0),
    }
    .map_err(refusal)
}

pub(super) fn refusal(error: zkfmi_voleith::Error) -> String {
    format!("PQC note proof: {error}")
}

/// [`identity`] over wires: the same prefix bytes, then the body.
pub(super) fn identity_wires<C: Core>(
    circuit: &mut Circuit<C>,
    policy: &[u8],
    domain: &[u8],
    body: &[&[Byte<C::Wire>]],
) -> Vec<Byte<C::Wire>> {
    let body = body.concat();
    let mut message = bytes::constant(&identity_prefix(domain, policy, body.len()));
    message.extend(body);
    sha512::sha512(circuit, &message)
}

enum Source {
    Issued {
        asset_id: [u8; 32],
        amount: u64,
    },
    Spent {
        /// The window's commitments, 64 bytes each.
        table: Vec<u8>,
        /// Bits of a position inside the window.
        position_bits: usize,
        nullifiers: Vec<Digest512>,
    },
}

struct OutputDeliveryPublic {
    context: [u8; 32],
    masked_opening: Vec<u8>,
    delivery_tag: Digest512,
}

struct OutputPublic {
    commitment: Digest512,
    delivery: Option<OutputDeliveryPublic>,
}

/// The circuit of one transition. Every public value it depends on is fixed by the
/// transition digest: the policy, the nullifiers and the outputs directly, the window
/// through the membership root, and the terms through the issuance authority.
struct NoteRelation<'w> {
    statement: Vec<u8>,
    policy: Vec<u8>,
    source: Source,
    /// The asset of a reservation, which its head publishes.
    reserved_asset: Option<[u8; 32]>,
    /// The commitments created: for a reservation what it reserves, then the output notes.
    outputs: Vec<OutputPublic>,
    witness: PhantomData<&'w ()>,
}

struct Witness<'w> {
    inputs: &'w [SpentNote<'w>],
    /// Position of each input inside the window.
    offsets: Vec<u64>,
    outputs: &'w [&'w NoteOpening],
}

impl NoteRelation<'_> {
    fn new(statement: &TransitionStatement, basis: Basis<'_>) -> Result<Self, String> {
        let digest = statement.digest()?;
        if statement
            .outputs
            .iter()
            .any(|note| note.encrypted_opening.is_none() || note.verifiable_opening.is_none())
        {
            return Err(
                "a PQC note that a holder creates carries its encrypted and verifiable opening"
                    .into(),
            );
        }
        let spent = |window: &Window| -> Result<Source, String> {
            let count = window.commitments.len();
            if statement.nullifiers.is_empty()
                || count == 0
                || statement.membership_root != window.root(&statement.policy)?
            {
                return Err("PQC transfer statement differs from its membership window".into());
            }
            Ok(Source::Spent {
                table: window
                    .commitments
                    .iter()
                    .flat_map(|commitment| *commitment.as_bytes())
                    .collect(),
                position_bits: (usize::BITS - (count - 1).leading_zeros()) as usize,
                nullifiers: statement.nullifiers.clone(),
            })
        };
        let (kind, source, reserved) = match (&statement.operation, basis) {
            (Operation::Issue { issuance_authority }, Basis::Issue(terms)) => {
                if *issuance_authority != terms.authority(&statement.policy)?
                    || !statement.nullifiers.is_empty()
                    || statement.membership_root != Window::empty().root(&statement.policy)?
                {
                    return Err("PQC issuance statement differs from its terms".into());
                }
                let source = Source::Issued {
                    asset_id: terms.asset_id,
                    amount: terms.amount,
                };
                (0u8, source, None)
            }
            (Operation::Transfer, Basis::Transfer(window)) => (1u8, spent(window)?, None),
            (Operation::Reserve { mandate }, Basis::Transfer(window)) => {
                let [head] = &statement.reservation_heads[..] else {
                    return Err("a PQC reservation states the one head it creates".into());
                };
                if head.sequence != 0
                    || head.reservation_id != statement.operation_id
                    || head.previous_receipt != *mandate
                {
                    return Err(
                        "a new PQC reservation is named by its operation, follows its \
                                mandate and starts at sequence zero"
                            .into(),
                    );
                }
                (2u8, spent(window)?, Some(head))
            }
            _ => return Err("this PQC note operation has no proved relation".into()),
        };
        if reserved.is_none()
            && (statement.outputs.is_empty() || !statement.reservation_heads.is_empty())
        {
            return Err(
                "a proved PQC note transition creates notes and touches no reservation".into(),
            );
        }
        let mut outputs =
            Vec::with_capacity(usize::from(reserved.is_some()) + statement.outputs.len());
        if let Some(head) = reserved {
            outputs.push(OutputPublic {
                commitment: head.remaining_commitment,
                delivery: None,
            });
        }
        for (index, note) in statement.outputs.iter().enumerate() {
            let verifiable = note
                .verifiable_opening
                .as_ref()
                .ok_or("a PQC note that a holder creates carries its verifiable opening")?;
            verifiable.validate_syntax()?;
            let ctx = delivery_context(&statement.policy, &statement.operation_id, index as u32)?;
            outputs.push(OutputPublic {
                commitment: note.commitment,
                delivery: Some(OutputDeliveryPublic {
                    context: ctx,
                    masked_opening: verifiable.masked_opening.clone(),
                    delivery_tag: verifiable.delivery_tag,
                }),
            });
        }
        let mut bound = RELATION_LABEL.to_vec();
        bound.push(kind);
        bound.extend(digest.as_bytes());
        Ok(Self {
            statement: bound,
            policy: policy_encoding(&statement.policy)?,
            source,
            reserved_asset: reserved.map(|head| head.asset_id),
            outputs,
            witness: PhantomData,
        })
    }

    fn identity<C: Core>(
        &self,
        circuit: &mut Circuit<C>,
        domain: &[u8],
        body: &[&[Byte<C::Wire>]],
    ) -> Vec<Byte<C::Wire>> {
        identity_wires(circuit, &self.policy, domain, body)
    }
}

/// The value, salt and nullifier secret of an opening as secret wires.
fn opening_secrets<C: Core>(
    circuit: &mut Circuit<C>,
    opening: Option<&NoteOpening>,
) -> [Vec<Byte<C::Wire>>; 3] {
    [OPENING_VALUE, OPENING_SALT, OPENING_NULLIFIER_SECRET]
        .map(|field| bytes::secret(circuit, field.len(), opening.map(|o| &o.bytes[field])))
}

impl<'w> Relation for NoteRelation<'w> {
    type Witness = Witness<'w>;

    fn statement(&self) -> Vec<u8> {
        self.statement.clone()
    }

    fn synthesize<C: Core>(&self, circuit: &mut Circuit<C>, witness: Option<&Self::Witness>) {
        let mut spent = Vec::new();
        let asset = match &self.source {
            Source::Issued { asset_id, .. } => bytes::constant(asset_id),
            Source::Spent {
                table,
                position_bits,
                nullifiers,
            } => {
                let first = witness.and_then(|w| w.inputs.first());
                let asset = bytes::secret(
                    circuit,
                    OPENING_ASSET.len(),
                    first.map(|i| &i.opening.bytes[OPENING_ASSET]),
                );
                for (index, nullifier) in nullifiers.iter().enumerate() {
                    let input = witness.and_then(|w| w.inputs.get(index));
                    let [value, salt, nullifier_secret] =
                        opening_secrets(circuit, input.map(|i| i.opening));
                    let key = bytes::secret(circuit, 64, input.map(|i| &i.spending_key.secret[..]));
                    let owner = self.identity(circuit, SPENDING_KEY_DOMAIN, &[&key]);
                    let commitment = self.identity(
                        circuit,
                        OPENING_DOMAIN,
                        &[&asset, &value, &salt, &nullifier_secret, &owner],
                    );
                    let derived = self.identity(
                        circuit,
                        NULLIFIER_DOMAIN,
                        &[&commitment, &nullifier_secret, &key],
                    );
                    bytes::assert_equal(circuit, &derived, &bytes::constant(nullifier.as_bytes()));

                    let offset = witness.and_then(|w| w.offsets.get(index));
                    let position: Vec<_> = (0..*position_bits)
                        .map(|bit| circuit.secret(offset.map(|offset| offset >> bit & 1 == 1)))
                        .collect();
                    let one_hot = select::one_hot(circuit, &position);
                    let listed = select::read(circuit, &one_hot, table, 64);
                    bytes::assert_equal(circuit, &listed, &commitment);
                    spent.push(arith::from_be_bytes(&value));
                }
                asset
            }
        };
        if let Some(public) = &self.reserved_asset {
            bytes::assert_equal(circuit, &asset, &bytes::constant(public));
        }

        assert_bytes_nonzero(circuit, &asset);
        let mut created = Vec::new();
        for (index, public) in self.outputs.iter().enumerate() {
            let output = witness.and_then(|w| w.outputs.get(index)).copied();
            let [value, salt, nullifier_secret] = opening_secrets(circuit, output);
            let owner = bytes::secret(circuit, 64, output.map(|o| &o.bytes[OPENING_OWNER]));
            assert_bytes_nonzero(circuit, &salt);
            assert_bytes_nonzero(circuit, &nullifier_secret);
            assert_bytes_nonzero(circuit, &owner);
            let commitment = self.identity(
                circuit,
                OPENING_DOMAIN,
                &[&asset, &value, &salt, &nullifier_secret, &owner],
            );
            bytes::assert_equal(
                circuit,
                &commitment,
                &bytes::constant(public.commitment.as_bytes()),
            );

            if let Some(delivery) = &public.delivery {
                let dk_opt = output.and_then(|o| o.delivery_key_digest());
                let dk_digest = bytes::secret(
                    circuit,
                    64,
                    dk_opt.as_ref().map(|d| d.as_bytes().as_slice()),
                );
                assert_bytes_nonzero(circuit, &dk_digest);

                let ctx = bytes::constant(&delivery.context);
                let delivery_secret = self.identity(
                    circuit,
                    DELIVERY_SECRET_DOMAIN,
                    &[&salt, &nullifier_secret, &ctx, &dk_digest],
                );

                let mut pad = Vec::with_capacity(256);
                let stream_domain = bytes::constant(DELIVERY_STREAM_DOMAIN);
                for block_idx in 0u32..4 {
                    let idx_bytes = bytes::constant(&block_idx.to_be_bytes());
                    let mut stream_in = Vec::with_capacity(DELIVERY_STREAM_DOMAIN.len() + 64 + 4);
                    stream_in.extend_from_slice(&stream_domain);
                    stream_in.extend_from_slice(&delivery_secret);
                    stream_in.extend_from_slice(&idx_bytes);
                    let block = sha512::sha512(circuit, &stream_in);
                    pad.extend(block);
                }

                let mut opening_wires = Vec::with_capacity(NOTE_OPENING_BYTES);
                opening_wires.extend_from_slice(&asset);
                opening_wires.extend_from_slice(&value);
                opening_wires.extend_from_slice(&salt);
                opening_wires.extend_from_slice(&nullifier_secret);
                opening_wires.extend_from_slice(&owner);

                let masked = xor_bytes(circuit, &opening_wires, &pad[..NOTE_OPENING_BYTES]);
                bytes::assert_equal(circuit, &masked, &bytes::constant(&delivery.masked_opening));

                let tag = self.identity(
                    circuit,
                    DELIVERY_TAG_DOMAIN,
                    &[&delivery_secret, &ctx, &owner, &dk_digest, &commitment],
                );
                bytes::assert_equal(
                    circuit,
                    &tag,
                    &bytes::constant(delivery.delivery_tag.as_bytes()),
                );
            }

            created.push(arith::from_be_bytes(&value));
        }

        let source = match &self.source {
            Source::Issued { amount, .. } => arith::constant(u128::from(*amount), 64),
            Source::Spent { .. } => arith::sum(circuit, &spent),
        };
        let created = arith::sum(circuit, &created);
        arith::assert_equal(circuit, &source, &created);
    }
}

fn assert_bytes_nonzero<C: Core>(circuit: &mut Circuit<C>, data: &[Byte<C::Wire>]) {
    let mut any = Bit::Const(false);
    for &bit in data.iter().flatten() {
        let not_any = circuit.not(any);
        let not_bit = circuit.not(bit);
        let both_zero = circuit.and(not_any, not_bit);
        any = circuit.not(both_zero);
    }
    circuit.assert_equal(any, Bit::Const(true));
}

fn xor_bytes<C: Core>(
    circuit: &mut Circuit<C>,
    a: &[Byte<C::Wire>],
    b: &[Byte<C::Wire>],
) -> Vec<Byte<C::Wire>> {
    a.iter()
        .zip(b.iter())
        .map(|(x, y)| std::array::from_fn(|bit| circuit.xor(x[bit], y[bit])))
        .collect()
}
