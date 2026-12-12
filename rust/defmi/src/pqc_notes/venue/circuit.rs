//! The circuits of a venue: what its nodes compute on shares, and the wires that what
//! they prove is made of.
//!
//! Every circuit takes its secret inputs as whole bytes in a fixed order, and the nodes
//! hold their shares in that order: see [`Known`].

use zkfmi_voleith::gadgets::arith;
use zkfmi_voleith::gadgets::bytes::{self, Byte};
use zkfmi_voleith::{Bit, Circuit, Core, Function};

use super::salt::{salt_pattern, Salted};
use crate::pqc_notes::proof::identity_wires;
use crate::pqc_notes::{
    identity_prefix, Reservation, NOTE_OPENING_BYTES, OPENING_ASSET, OPENING_DOMAIN,
    OPENING_NULLIFIER_SECRET, OPENING_OWNER, OPENING_SALT, OPENING_VALUE,
};

pub(super) const KEY_BYTES: usize = 64;
pub(super) const NUMBER_BYTES: usize = 8;
pub(super) const NUMBER_BITS: usize = 8 * NUMBER_BYTES;
pub(super) const DIGEST_BITS: usize = 8 * 64;
/// Bytes of an opening that a venue's nodes hold shares of: all but the asset, which a
/// reservation publishes. They are the value, the salt, the nullifier secret and the
/// owner, as an opening has them.
pub(super) const RESERVED_BYTES: usize = NOTE_OPENING_BYTES - OPENING_ASSET.end;
const _: () = assert!(
    OPENING_VALUE.start == OPENING_ASSET.end
        && OPENING_SALT.start == OPENING_VALUE.end
        && OPENING_NULLIFIER_SECRET.start == OPENING_SALT.end
        && OPENING_OWNER.start == OPENING_NULLIFIER_SECRET.end
        && OPENING_OWNER.end == NOTE_OPENING_BYTES
);
/// Secret bytes of a fill: both reservations, the amount and the price.
pub(super) const FILL_BYTES: usize = 2 * RESERVED_BYTES + 2 * NUMBER_BYTES;

pub(super) const VENUE_KEY_DOMAIN: &[u8] = b"DEFMI:PQC-NOTE-VENUE-KEY:v1";
const KEY_DIGEST_LABEL: &[u8] = b"DEFMI:PQC-NOTE-VENUE-KEY-DIGEST:v1";
const HELD_LABEL: &[u8] = b"DEFMI:PQC-NOTE-VENUE-HELD:v1";
const FILL_LABEL: &[u8] = b"DEFMI:PQC-NOTE-VENUE-FILL:v1";

/// The secret inputs of a circuit as one who knew them all would give them: the bytes in
/// the order the circuit takes them. Nobody gives a venue's circuits these bytes. The nodes
/// hold every bit of them in shares, in this order, each byte from its lowest bit.
pub(super) struct Known<'a> {
    bytes: Option<&'a [u8]>,
    taken: usize,
}

impl<'a> Known<'a> {
    /// Bytes of another length than the circuit takes count as no bytes at all.
    pub(super) fn new(bytes: Option<&'a Vec<u8>>, len: usize) -> Self {
        Self {
            bytes: bytes
                .map(|bytes| &bytes[..])
                .filter(|bytes| bytes.len() == len),
            taken: 0,
        }
    }

    pub(super) fn take<C: Core>(
        &mut self,
        circuit: &mut Circuit<C>,
        len: usize,
    ) -> Vec<Byte<C::Wire>> {
        let value = self
            .bytes
            .and_then(|bytes| bytes.get(self.taken..self.taken + len));
        self.taken += len;
        bytes::secret(circuit, len, value)
    }
}

fn flat<W: Copy>(bytes: &[Byte<W>]) -> Vec<Bit<W>> {
    bytes.iter().flatten().copied().collect()
}

/// What a function that the nodes compute on shares is named by.
fn named(label: &[u8], policy: &[u8], lines: &[Stated]) -> Vec<u8> {
    let mut name = identity_prefix(label, policy, lines.len());
    for line in lines {
        name.extend(line.asset_id);
        name.extend(line.sequence.to_be_bytes());
    }
    name
}

/// What the nodes compute of their venue's key: the digest the venue is known by.
pub(super) struct KeyDigest {
    pub(super) policy: Vec<u8>,
}

impl Function for KeyDigest {
    type Input = Vec<u8>;

    fn statement(&self) -> Vec<u8> {
        named(KEY_DIGEST_LABEL, &self.policy, &[])
    }

    fn synthesize<C: Core>(
        &self,
        circuit: &mut Circuit<C>,
        input: Option<&Vec<u8>>,
    ) -> Vec<Bit<C::Wire>> {
        let key = Known::new(input, KEY_BYTES).take(circuit, KEY_BYTES);
        flat(&identity_wires(
            circuit,
            &self.policy,
            VENUE_KEY_DOMAIN,
            &[&key],
        ))
    }
}

/// The secret part of a reservation as wires. `salt` is the salt it was reserved with.
pub(super) struct Line<W> {
    value: Vec<Byte<W>>,
    salt: Vec<Byte<W>>,
    nullifier_secret: Vec<Byte<W>>,
    owner: Vec<Byte<W>>,
}

fn line<C: Core>(circuit: &mut Circuit<C>, known: &mut Known<'_>) -> Line<C::Wire> {
    Line {
        value: known.take(circuit, OPENING_VALUE.len()),
        salt: known.take(circuit, OPENING_SALT.len()),
        nullifier_secret: known.take(circuit, OPENING_NULLIFIER_SECRET.len()),
        owner: known.take(circuit, OPENING_OWNER.len()),
    }
}

/// What is public of a reservation that a computation finds at some sequence number.
#[derive(Clone, Copy)]
pub(super) struct Stated {
    asset_id: [u8; 32],
    sequence: u64,
}

impl Stated {
    /// Refuses a reservation that cannot be moved on.
    pub(super) fn of(reservation: &Reservation) -> Result<Self, String> {
        let sequence = reservation.head.sequence;
        sequence
            .checked_add(1)
            .ok_or("PQC reservation sequence overflow")?;
        Ok(Self {
            asset_id: reservation.head.asset_id,
            sequence,
        })
    }
}

/// The commitment to `value` of `asset_id` under a reservation's secrets, for this use at
/// this sequence number.
fn commit<C: Core>(
    circuit: &mut Circuit<C>,
    policy: &[u8],
    (asset_id, value): (&[u8; 32], &[Byte<C::Wire>]),
    line: &Line<C::Wire>,
    (of, sequence): (Salted, u64),
) -> Vec<Byte<C::Wire>> {
    let salt = bytes::xor_constant(circuit, &line.salt, &salt_pattern(policy, of, sequence));
    let asset = bytes::constant(asset_id);
    identity_wires(
        circuit,
        policy,
        OPENING_DOMAIN,
        &[&asset, value, &salt, &line.nullifier_secret, &line.owner],
    )
}

/// The commitment to what a reservation holds where it stands.
pub(super) fn held<C: Core>(
    circuit: &mut Circuit<C>,
    policy: &[u8],
    stated: &Stated,
    line: &Line<C::Wire>,
) -> Vec<Byte<C::Wire>> {
    let of = (Salted::Remaining, stated.sequence);
    commit(circuit, policy, (&stated.asset_id, &line.value), line, of)
}

/// What the nodes compute of a reservation they were dealt: the commitment it opens to.
pub(super) struct Held {
    pub(super) policy: Vec<u8>,
    pub(super) line: Stated,
}

impl Function for Held {
    type Input = Vec<u8>;

    fn statement(&self) -> Vec<u8> {
        named(HELD_LABEL, &self.policy, &[self.line])
    }

    fn synthesize<C: Core>(
        &self,
        circuit: &mut Circuit<C>,
        input: Option<&Vec<u8>>,
    ) -> Vec<Bit<C::Wire>> {
        let line = line(circuit, &mut Known::new(input, RESERVED_BYTES));
        flat(&held(circuit, &self.policy, &self.line, &line))
    }
}

/// The wires of a fill.
pub(super) struct Filled<W> {
    /// The securities and the cash reservation.
    pub(super) lines: [Line<W>; 2],
    /// The amount times the price, exactly: 128 bits.
    pub(super) paid: Vec<Bit<W>>,
    /// What each reservation is left with, and whether it was asked for more than it held.
    pub(super) left: [(Vec<Bit<W>>, Bit<W>); 2],
    /// Commitments to what is left of the securities and of the cash, to the securities
    /// for the owner of the cash, and to the cash for the owner of the securities.
    pub(super) commitments: [Vec<Byte<W>>; 4],
}

/// Secret inputs, in this order: the securities reservation, the cash reservation, the
/// amount, the price.
pub(super) fn fill<C: Core>(
    circuit: &mut Circuit<C>,
    policy: &[u8],
    [securities, cash]: &[Stated; 2],
    known: &mut Known<'_>,
) -> Filled<C::Wire> {
    let lines = [line(circuit, known), line(circuit, known)];
    let amount = known.take(circuit, NUMBER_BYTES);
    let price = known.take(circuit, NUMBER_BYTES);
    let amount_bits = arith::from_be_bytes(&amount);
    let paid = arith::mul(circuit, &amount_bits, &arith::from_be_bytes(&price));
    let left = [
        arith::sub(
            circuit,
            &arith::from_be_bytes(&lines[0].value),
            &amount_bits,
        ),
        arith::sub(
            circuit,
            &arith::from_be_bytes(&lines[1].value),
            &paid[..NUMBER_BITS],
        ),
    ];
    let payment = arith::to_be_bytes(&paid[..NUMBER_BITS]);
    let left_bytes = left.each_ref().map(|(left, _)| arith::to_be_bytes(left));
    // `Stated::of` has seen that both sequence numbers have a successor.
    let after = [securities.sequence + 1, cash.sequence + 1];
    let commitments = [
        commit(
            circuit,
            policy,
            (&securities.asset_id, &left_bytes[0]),
            &lines[0],
            (Salted::Remaining, after[0]),
        ),
        commit(
            circuit,
            policy,
            (&cash.asset_id, &left_bytes[1]),
            &lines[1],
            (Salted::Remaining, after[1]),
        ),
        commit(
            circuit,
            policy,
            (&securities.asset_id, &amount),
            &lines[1],
            (Salted::Proceeds, after[1]),
        ),
        commit(
            circuit,
            policy,
            (&cash.asset_id, &payment),
            &lines[0],
            (Salted::Proceeds, after[0]),
        ),
    ];
    Filled {
        lines,
        paid,
        left,
        commitments,
    }
}

/// What the nodes compute of a fill before they can state it: the four commitments, then
/// the cash paid and what each reservation is left with, as eight bytes each.
pub(super) struct FillFunction {
    pub(super) policy: Vec<u8>,
    pub(super) lines: [Stated; 2],
}

impl Function for FillFunction {
    type Input = Vec<u8>;

    fn statement(&self) -> Vec<u8> {
        named(FILL_LABEL, &self.policy, &self.lines)
    }

    fn synthesize<C: Core>(
        &self,
        circuit: &mut Circuit<C>,
        input: Option<&Vec<u8>>,
    ) -> Vec<Bit<C::Wire>> {
        let mut known = Known::new(input, FILL_BYTES);
        let filled = fill(circuit, &self.policy, &self.lines, &mut known);
        let numbers = [
            &filled.paid[..NUMBER_BITS],
            &filled.left[0].0[..],
            &filled.left[1].0[..],
        ]
        .map(arith::to_be_bytes);
        let bytes = filled.commitments.iter().chain(&numbers).flatten();
        bytes.flatten().copied().collect()
    }
}

/// A number among what a node has of a fill's result: the cash paid, then what is left of
/// the securities and of the cash.
pub(super) fn result_number(own: &[u64], index: usize) -> &[u64] {
    &own[4 * DIGEST_BITS + NUMBER_BITS * index..][..NUMBER_BITS]
}
