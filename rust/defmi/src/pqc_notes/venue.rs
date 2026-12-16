//! What the nodes of a venue do with reservations, together, while none of them holds what
//! they act on.
//!
//! A holder who reserves keeps the opening of what they reserved and splits its secret part
//! among the venue's nodes ([`deal_reservation`]) so that no [`ACCESS`]`.threshold` of them
//! learn anything of it. From then on the nodes compute on shares.
//!
//! **Fill.** Two reservations of one venue, securities and cash, meet at an amount and a
//! price that the nodes also hold only shares of. The nodes compute what both reservations
//! are left with and what each side is paid, and open nothing but four commitments
//! ([`draft_fill`]). They then prove together ([`prove_fill`]) that these commitments are
//! right: that both reservations open as the ledger has them, that the cash paid is the
//! amount times the price, that neither side gives more than it holds, and that the nodes
//! hold the key their venue is known by. The securities go to the owner of the cash
//! reservation and the cash to the owner of the securities reservation.
//!
//! **Release.** What a reservation holds becomes a listed note with the commitment it has.
//! Before the reservation's time is up this needs a proof that the venue's nodes agree,
//! which is a proof that they hold the venue's key ([`prove_cancellation`]). After that
//! time it needs no proof; a ledger decides by its clock.
//!
//! **What the owner derives.** Every commitment of a reservation is made under the secrets
//! it was reserved with: the same nullifier secret and owner, and the salt with a public
//! pattern laid over it that depends on the use and on the reservation's sequence number.
//! So whoever reserved can open what is left and what they were paid from the opening they
//! kept and the amounts the nodes report ([`NoteOpening::remaining`],
//! [`NoteOpening::proceeds`], [`read_report`]), and nobody has to encrypt an opening that
//! nobody holds.
//!
//! Not here, and so still open:
//!
//! - **Channels.** The nodes run in the caller's process. The steps are those of
//!   `zkfmi_voleith::shared`; a venue whose nodes are different machines needs them over
//!   channels that do not exist yet.
//! - **The nodes' common keys.** [`deal_nodes`] takes them from one dealer.
//! - **Where the amount and the price come from.** A venue's matching would leave its nodes
//!   with shares of both. Turning what a matching engine holds into the shares used here is
//!   not done; [`deal_number`] splits a number for one who knows it.
//! - **The mandate.** The proof does not show that the price is one the holder agreed to.
//! - **Nodes that do not follow the steps.** What the nodes open of a computation is
//!   private against nodes that follow the steps; what one that sends wrong bits can learn
//!   from an opened result was not examined. A proof made that way does not verify.

use rand_core::CryptoRngCore;
use zeroize::{Zeroize, Zeroizing};
use zkfmi_crypto::mode::DeploymentCryptoPolicy;
use zkfmi_voleith::shared::{self, Access, Party};
use zkfmi_voleith::Function;

pub use zkfmi_voleith::shared::{Components, Traffic};

use self::circuit::{
    result_number, FillFunction, Held, KeyDigest, Stated, DIGEST_BITS, FILL_BYTES, KEY_BYTES,
    NUMBER_BITS, NUMBER_BYTES, RESERVED_BYTES,
};
pub(super) use self::relation::VenueRelation;
use super::proof::{refusal, Basis, Window, LEVEL};
use super::{
    policy_encoding, Digest512, NoteOpening, Operation, PqcNote, ReleaseReason, Reservation,
    ReservationHead, TransitionStatement, OPENING_ASSET, VERSION,
};

mod circuit;
mod relation;
mod salt;
#[cfg(test)]
mod tests;
pub mod transport;

/// The nodes of a venue and how many of them may collude without learning anything. A
/// proof they make together is verified as one of `ACCESS.provers()` provers.
pub const ACCESS: Access = Access {
    parties: 7,
    threshold: 2,
};

/// Entries of a node's share of a reservation: one for every bit of its secret part, which
/// is the value, the salt, the nullifier secret and the owner, as an opening has them.
pub const RESERVATION_BITS: usize = 8 * RESERVED_BYTES;
/// Secret inputs of the largest joint computation here, the proof of a fill.
const MOST_INPUTS: usize = 8 * (KEY_BYTES + FILL_BYTES);

const KEY_SHARES_LABEL: &[u8] = b"DEFMI:PQC-NOTE-VENUE-KEY-SHARES:v1";

/// One node of a venue: the keys it has in common with other nodes, and its components of
/// the venue's key. That key is drawn from the nodes' common keys; no node and nobody else
/// ever holds it.
pub struct Node {
    keys: Vec<Option<[u8; 32]>>,
    key: Components,
}

impl Node {
    fn new(keys: Vec<Option<[u8; 32]>>) -> Result<Self, String> {
        let key = shared::derive(&keys, KEY_SHARES_LABEL, 8 * KEY_BYTES).map_err(refusal)?;
        Ok(Self { keys, key })
    }

    /// Reconstruct one venue node from its own persisted common-key vector.
    /// Each node holds ONLY its own `keys` entry; no node holds another node's keys.
    pub fn from_common_keys(keys: Vec<Option<[u8; 32]>>) -> Result<Self, String> {
        Self::new(keys)
    }

    /// Export this single node's common-key vector for local encrypted/0600 storage.
    pub fn common_keys(&self) -> &[Option<[u8; 32]>] {
        &self.keys
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.keys.zeroize();
    }
}

/// The nodes of a new venue, with common keys from one dealer who must forget them. Nodes
/// that agree on these keys among themselves need no dealer; that is not done here.
pub fn deal_nodes(rng: &mut impl CryptoRngCore) -> Result<Vec<Node>, String> {
    let keys = shared::keys(ACCESS, rng).map_err(refusal)?;
    keys.into_iter().map(Node::new).collect()
}

/// The nodes as parties of one joint computation. `inputs` appends a node's components of
/// the secret inputs.
fn parties(
    nodes: &[Node],
    inputs: impl Fn(usize, &mut Vec<u64>) -> Result<(), String>,
    rng: &mut impl CryptoRngCore,
) -> Result<Vec<Party>, String> {
    let party = |(index, node): (usize, &Node)| -> Result<Party, String> {
        // Made first, so that what is put into it is erased whatever happens next.
        let mut party = Party {
            keys: node.keys.clone(),
            inputs: Vec::with_capacity(MOST_INPUTS),
            entropy: [0; 64],
        };
        rng.try_fill_bytes(&mut party.entropy)
            .map_err(|_| "PQC venue randomness unavailable")?;
        inputs(index, &mut party.inputs)?;
        Ok(party)
    };
    nodes.iter().enumerate().map(party).collect()
}

/// Appends one node's components of something every node holds `bits` entries of.
fn append(
    shares: &[Components],
    bits: usize,
    node: usize,
    inputs: &mut Vec<u64>,
) -> Result<(), String> {
    let own = shares
        .get(node)
        .filter(|own| shares.len() == ACCESS.parties && own.len() == bits)
        .ok_or("the nodes of the PQC venue do not each hold their share")?;
    inputs.extend_from_slice(own);
    Ok(())
}

/// Bytes from bits in the order a circuit takes them: each byte from its lowest bit.
fn packed(bits: &[bool]) -> Vec<u8> {
    bits.chunks(8)
        .map(|byte| {
            byte.iter()
                .rev()
                .fold(0, |byte, bit| (byte << 1) | u8::from(*bit))
        })
        .collect()
}

fn digest(bits: &[bool]) -> Result<Digest512, String> {
    let bytes: [u8; 64] = (bits.len() == DIGEST_BITS)
        .then(|| packed(bits))
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("a PQC digest has 512 bits")?;
    Ok(Digest512::from_bytes(bytes))
}

/// The nodes compute a digest on their shares and open it.
fn opened_digest<F: Function>(function: &F, parties: &[Party]) -> Result<Digest512, String> {
    let (shares, _) = shared::evaluate(ACCESS, function, parties).map_err(refusal)?;
    digest(&shared::open(ACCESS, &shares).map_err(refusal)?)
}

/// The digest a venue is known by and its reservations name: of the venue's key, which the
/// nodes hash on their shares and open.
pub fn authority(
    policy: &DeploymentCryptoPolicy,
    nodes: &[Node],
    rng: &mut impl CryptoRngCore,
) -> Result<Digest512, String> {
    let function = KeyDigest {
        policy: policy_encoding(policy)?,
    };
    let own_key = |node: usize, inputs: &mut Vec<u64>| -> Result<(), String> {
        inputs.extend_from_slice(&nodes[node].key);
        Ok(())
    };
    opened_digest(&function, &parties(nodes, own_key, rng)?)
}

/// Splits the secret part of what a holder reserved among the venue's nodes: entry `i` is
/// for node `i` and for nobody else.
pub fn deal_reservation(
    reserved: &NoteOpening,
    rng: &mut impl CryptoRngCore,
) -> Result<Vec<Components>, String> {
    deal(&reserved.bytes[OPENING_ASSET.end..], rng)
}

/// Splits a number among the venue's nodes, for one who knows it. A venue whose matching
/// runs on shares leaves its nodes with their components of an amount and a price, and
/// nobody with the numbers.
pub fn deal_number(value: u64, rng: &mut impl CryptoRngCore) -> Result<Vec<Components>, String> {
    deal(&value.to_be_bytes(), rng)
}

/// The bits are in the order in which a circuit takes secret bytes: byte after byte, each
/// from its lowest bit.
fn deal(bytes: &[u8], rng: &mut impl CryptoRngCore) -> Result<Vec<Components>, String> {
    let bits: Zeroizing<Vec<bool>> = Zeroizing::new(
        bytes
            .iter()
            .flat_map(|byte| (0..8).map(move |bit| byte >> bit & 1 == 1))
            .collect(),
    );
    let shares = shared::share(ACCESS, &bits, rng).map_err(refusal)?;
    Ok(shares.into_iter().map(Zeroizing::new).collect())
}

/// The nodes check what a holder dealt them against the reservation as the ledger holds
/// it: they compute its commitment on their shares and open it. A venue takes orders on a
/// reservation after this.
pub fn check_reservation(
    policy: &DeploymentCryptoPolicy,
    reservation: &Reservation,
    nodes: &[Node],
    shares: &[Components],
    rng: &mut impl CryptoRngCore,
) -> Result<(), String> {
    let function = Held {
        policy: policy_encoding(policy)?,
        line: Stated::of(reservation)?,
    };
    let own = |node: usize, inputs: &mut Vec<u64>| append(shares, RESERVATION_BITS, node, inputs);
    if opened_digest(&function, &parties(nodes, own, rng)?)?
        != reservation.head.remaining_commitment
    {
        return Err("the nodes of the PQC venue were not dealt what this reservation holds".into());
    }
    Ok(())
}

/// The public terms of a fill.
pub struct FillTerms<'a> {
    pub canonical_parent: [u8; 32],
    pub operation_id: Digest512,
    pub round_id: [u8; 32],
    pub slot: u16,
    pub public_output_digest: [u8; 32],
    /// The two reservations as the ledger holds them.
    pub securities: &'a Reservation,
    pub cash: &'a Reservation,
}

/// What the nodes hold of a fill: for each of the two reservations and for the amount and
/// the price, every node's components, node after node.
#[derive(Clone, Copy)]
pub struct FillShares<'a> {
    pub securities: &'a [Components],
    pub cash: &'a [Components],
    pub amount: &'a [Components],
    pub price: &'a [Components],
}

impl FillShares<'_> {
    /// Appends one node's components of the secret inputs of a fill, in the order of its circuit.
    fn append(&self, node: usize, inputs: &mut Vec<u64>) -> Result<(), String> {
        append(self.securities, RESERVATION_BITS, node, inputs)?;
        append(self.cash, RESERVATION_BITS, node, inputs)?;
        append(self.amount, NUMBER_BITS, node, inputs)?;
        append(self.price, NUMBER_BITS, node, inputs)
    }
}

/// A fill as the nodes state it, and what each node has of its result.
pub struct FillDraft {
    pub statement: TransitionStatement,
    /// For every node, its share of each reservation as the fill leaves it. A node keeps
    /// these in place of what it held once a ledger has committed the fill, not before.
    pub securities: Vec<Components>,
    pub cash: Vec<Components>,
    /// For every node, its components of the amount of securities and of the cash that
    /// change hands. A node sends its entry to the two sides of the fill and to nobody
    /// else; [`read_report`] puts the entries together.
    pub report: Vec<Components>,
    /// What the nodes sent each other to compute this.
    pub traffic: Traffic,
}

/// The statement of a fill that makes these four commitments, in the order of
/// the fill's circuit.
fn fill_statement(
    policy: &DeploymentCryptoPolicy,
    terms: &FillTerms<'_>,
    made: [Digest512; 4],
) -> Result<TransitionStatement, String> {
    let next = |held: &Reservation, remaining: Digest512| -> Result<ReservationHead, String> {
        let sequence = held.head.sequence.checked_add(1);
        Ok(ReservationHead {
            remaining_commitment: remaining,
            sequence: sequence.ok_or("PQC reservation sequence overflow")?,
            previous_receipt: held.written_by,
            ..held.head.clone()
        })
    };
    let statement = TransitionStatement {
        version: VERSION,
        policy: policy.clone(),
        canonical_parent: terms.canonical_parent,
        membership_root: Window::empty().root(policy)?,
        operation_id: terms.operation_id,
        operation: Operation::Fill {
            round_id: terms.round_id,
            slot: terms.slot,
            public_output_digest: terms.public_output_digest,
            securities_reservation: terms.securities.head.reservation_id,
            cash_reservation: terms.cash.head.reservation_id,
        },
        nullifiers: Vec::new(),
        outputs: vec![PqcNote::derived(made[2]), PqcNote::derived(made[3])],
        reservation_heads: vec![next(terms.securities, made[0])?, next(terms.cash, made[1])?],
    };
    statement.validate_syntax()?;
    Ok(statement)
}

/// The nodes compute a fill on their shares and state it. They open the four commitments
/// it makes and nothing else.
///
/// Nothing here says that the fill is one the two reservations can pay for. If it is not,
/// the statement is still made, of numbers that wrapped, and [`prove_fill`] fails for it.
pub fn draft_fill(
    policy: &DeploymentCryptoPolicy,
    terms: &FillTerms<'_>,
    nodes: &[Node],
    shares: &FillShares<'_>,
    rng: &mut impl CryptoRngCore,
) -> Result<FillDraft, String> {
    let function = FillFunction {
        policy: policy_encoding(policy)?,
        lines: [Stated::of(terms.securities)?, Stated::of(terms.cash)?],
    };
    let own = |node: usize, inputs: &mut Vec<u64>| shares.append(node, inputs);
    let parties = parties(nodes, own, rng)?;
    let (results, traffic) = shared::evaluate(ACCESS, &function, &parties).map_err(refusal)?;
    let public: Vec<&[u64]> = results.iter().map(|own| &own[..4 * DIGEST_BITS]).collect();
    let opened = shared::open(ACCESS, &public).map_err(refusal)?;
    let made = |index: usize| digest(&opened[index * DIGEST_BITS..][..DIGEST_BITS]);
    let statement = fill_statement(policy, terms, [made(0)?, made(1)?, made(2)?, made(3)?])?;

    // A share of a reservation begins with the share of what it holds; the rest stays.
    let left = |held: &[Components], number: usize| -> Vec<Components> {
        let after = |(held, own): (&Components, &Components)| {
            let mut after = Zeroizing::new(Vec::with_capacity(RESERVATION_BITS));
            after.extend_from_slice(result_number(own, number));
            after.extend_from_slice(&held[NUMBER_BITS..]);
            after
        };
        held.iter().zip(&results).map(after).collect()
    };
    let report = |(amount, own): (&Components, &Components)| {
        let mut report = Zeroizing::new(Vec::with_capacity(2 * NUMBER_BITS));
        report.extend_from_slice(amount);
        report.extend_from_slice(result_number(own, 0));
        report
    };
    Ok(FillDraft {
        statement,
        securities: left(shares.securities, 1),
        cash: left(shares.cash, 2),
        report: shares.amount.iter().zip(&results).map(report).collect(),
        traffic,
    })
}

/// The amount of securities and the cash that changed hands in a fill, from what the
/// venue's nodes sent one of its two sides ([`FillDraft::report`]).
pub fn read_report(report: &[Components]) -> Result<(u64, u64), String> {
    let bits = shared::open(ACCESS, report).map_err(refusal)?;
    if bits.len() != 2 * NUMBER_BITS {
        return Err("a PQC fill report is two numbers".into());
    }
    let number = |bits: &[bool]| {
        let bytes: [u8; NUMBER_BYTES] = packed(bits).try_into().expect("64 bits are eight bytes");
        u64::from_be_bytes(bytes)
    };
    Ok((number(&bits[..NUMBER_BITS]), number(&bits[NUMBER_BITS..])))
}

/// The nodes prove together that a fill they stated is right.
pub fn prove_fill(
    statement: &TransitionStatement,
    held: &[Reservation],
    nodes: &[Node],
    shares: &FillShares<'_>,
    rng: &mut impl CryptoRngCore,
) -> Result<(Vec<u8>, Traffic), String> {
    let rest = |node: usize, inputs: &mut Vec<u64>| shares.append(node, inputs);
    prove(shared::prove, statement, held, nodes, rest, rng)
}

/// As [`prove_fill`], without the nodes' check of what they made. For a fill that is not
/// right this returns a proof of the right length that [`super::proof::verify`] must
/// refuse; tests and acceptance runs use it to show that it does.
pub fn prove_fill_unchecked(
    statement: &TransitionStatement,
    held: &[Reservation],
    nodes: &[Node],
    shares: &FillShares<'_>,
    rng: &mut impl CryptoRngCore,
) -> Result<(Vec<u8>, Traffic), String> {
    let rest = |node: usize, inputs: &mut Vec<u64>| shares.append(node, inputs);
    prove(shared::prove_unchecked, statement, held, nodes, rest, rng)
}

/// States the release of a reservation: what it holds becomes a listed note with the
/// commitment it has. Anyone can state it. A cancellation needs [`prove_cancellation`];
/// a release for expiry needs no proof and a ledger that finds the time is up.
pub fn draft_release(
    policy: &DeploymentCryptoPolicy,
    canonical_parent: [u8; 32],
    operation_id: Digest512,
    reservation: &Reservation,
    reason: ReleaseReason,
) -> Result<TransitionStatement, String> {
    let statement = TransitionStatement {
        version: VERSION,
        policy: policy.clone(),
        canonical_parent,
        membership_root: Window::empty().root(policy)?,
        operation_id,
        operation: Operation::Release {
            reservation_id: reservation.head.reservation_id,
            reason,
        },
        nullifiers: Vec::new(),
        outputs: vec![PqcNote::derived(reservation.head.remaining_commitment)],
        reservation_heads: Vec::new(),
    };
    statement.validate_syntax()?;
    Ok(statement)
}

/// The nodes prove together that they are the venue of the reservation a cancellation
/// releases: that they hold its key.
pub fn prove_cancellation(
    statement: &TransitionStatement,
    held: &[Reservation],
    nodes: &[Node],
    rng: &mut impl CryptoRngCore,
) -> Result<(Vec<u8>, Traffic), String> {
    prove(shared::prove, statement, held, nodes, |_, _| Ok(()), rng)
}

/// How the nodes make a proof: with or without their own check of the result.
type JointProver = fn(
    zkfmi_voleith::Level,
    Access,
    &VenueRelation,
    &[Party],
) -> Result<(Vec<u8>, Traffic), zkfmi_voleith::Error>;

/// `rest` appends a node's components of the secret inputs that follow the venue's key.
fn prove(
    prover: JointProver,
    statement: &TransitionStatement,
    held: &[Reservation],
    nodes: &[Node],
    rest: impl Fn(usize, &mut Vec<u64>) -> Result<(), String>,
    rng: &mut impl CryptoRngCore,
) -> Result<(Vec<u8>, Traffic), String> {
    let relation = VenueRelation::new(statement, Basis::Reservations(held))?
        .ok_or("this PQC release needs no proof")?;
    let inputs = |node: usize, inputs: &mut Vec<u64>| -> Result<(), String> {
        inputs.extend_from_slice(&nodes[node].key);
        rest(node, inputs)
    };
    let parties = parties(nodes, inputs, rng)?;
    prover(LEVEL, ACCESS, &relation, &parties).map_err(refusal)
}
