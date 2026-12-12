//! What the nodes of a venue prove together.

use sha2::{Digest, Sha512};
use zkfmi_voleith::gadgets::bytes;
use zkfmi_voleith::{Circuit, Core, Relation};

use super::circuit::{
    fill, held, Known, Stated, FILL_BYTES, KEY_BYTES, NUMBER_BITS, VENUE_KEY_DOMAIN,
};
use crate::pqc_notes::proof::{identity_wires, Basis, Window};
use crate::pqc_notes::{
    policy_encoding, Digest512, Operation, ReleaseReason, Reservation, ReservationHead,
    TransitionStatement,
};

const RELATION_LABEL: &[u8] = b"DEFMI:PQC-NOTE-VENUE-RELATION:v1";

/// What a fill is proved against, besides the venue's key.
struct FillStated {
    lines: [Stated; 2],
    /// The commitments the ledger has for the two reservations.
    held: [Digest512; 2],
    /// The four commitments the fill makes, in the order of `Filled::commitments`.
    made: [Digest512; 4],
}

/// "We hold the key of this venue", and for a fill also "and the fill is right". Every
/// public value the circuit depends on is fixed by the statement bytes: by the transition
/// digest and by a digest of the reservations it is stated against.
pub(in crate::pqc_notes) struct VenueRelation {
    statement: Vec<u8>,
    policy: Vec<u8>,
    authority: Digest512,
    fill: Option<FillStated>,
}

/// Whether `next` is the head a reservation has after one more operation on it.
fn continues(held: &Reservation, next: &ReservationHead) -> bool {
    let head = &held.head;
    next.reservation_id == head.reservation_id
        && next.authority_digest == head.authority_digest
        && next.asset_id == head.asset_id
        && next.expires_at == head.expires_at
        && Some(next.sequence) == head.sequence.checked_add(1)
        && next.previous_receipt == held.written_by
}

impl VenueRelation {
    /// The relation that shows a fill or a cancellation, or nothing for the release of a
    /// reservation past its time, which needs no proof.
    pub(in crate::pqc_notes) fn new(
        statement: &TransitionStatement,
        basis: Basis<'_>,
    ) -> Result<Option<Self>, String> {
        let digest = statement.digest()?;
        let Basis::Reservations(held) = basis else {
            return Err("a PQC venue operation is stated against the reservations it names".into());
        };
        if !statement.nullifiers.is_empty()
            || statement.membership_root != Window::empty().root(&statement.policy)?
            || statement
                .outputs
                .iter()
                .any(|note| note.encrypted_opening.is_some())
        {
            return Err(
                "a PQC venue operation spends no listed note and creates notes that their \
                 owners derive"
                    .into(),
            );
        }
        let made = |index: usize| statement.outputs[index].commitment;
        let heads = &statement.reservation_heads[..];
        let (kind, authority, fill) = match (&statement.operation, held, heads) {
            (
                Operation::Fill {
                    securities_reservation,
                    cash_reservation,
                    ..
                },
                [securities, cash],
                [left_securities, left_cash],
            ) if statement.outputs.len() == 2 => {
                if securities.head.reservation_id != *securities_reservation
                    || cash.head.reservation_id != *cash_reservation
                    || !continues(securities, left_securities)
                    || !continues(cash, left_cash)
                    || securities.head.authority_digest != cash.head.authority_digest
                {
                    return Err(
                        "a PQC fill moves the two reservations it names, of one venue, on by \
                         one step each"
                            .into(),
                    );
                }
                let stated = FillStated {
                    lines: [Stated::of(securities)?, Stated::of(cash)?],
                    held: [
                        securities.head.remaining_commitment,
                        cash.head.remaining_commitment,
                    ],
                    made: [
                        left_securities.remaining_commitment,
                        left_cash.remaining_commitment,
                        made(0),
                        made(1),
                    ],
                };
                (3u8, securities.head.authority_digest, Some(stated))
            }
            (
                Operation::Release {
                    reservation_id,
                    reason,
                },
                [reservation],
                [],
            ) if statement.outputs.len() == 1 => {
                if reservation.head.reservation_id != *reservation_id
                    || made(0) != reservation.head.remaining_commitment
                {
                    return Err("a PQC release lists what the reservation it names holds".into());
                }
                match reason {
                    ReleaseReason::Expired => return Ok(None),
                    ReleaseReason::Cancelled => (4u8, reservation.head.authority_digest, None),
                }
            }
            _ => {
                return Err(
                    "this PQC operation is not one a venue does with these reservations".into(),
                )
            }
        };
        let mut bound = RELATION_LABEL.to_vec();
        bound.push(kind);
        bound.extend(digest.as_bytes());
        let held = serde_json::to_vec(held).map_err(|_| "PQC reservation encoding")?;
        bound.extend(Sha512::digest(held));
        Ok(Some(Self {
            statement: bound,
            policy: policy_encoding(&statement.policy)?,
            authority,
            fill,
        }))
    }
}

impl Relation for VenueRelation {
    /// The secret inputs as bytes, for one who knew them all: see `Known`.
    type Witness = Vec<u8>;

    fn statement(&self) -> Vec<u8> {
        self.statement.clone()
    }

    /// Secret inputs: the venue's key, then those of `fill`.
    fn synthesize<C: Core>(&self, circuit: &mut Circuit<C>, witness: Option<&Vec<u8>>) {
        let filling = if self.fill.is_some() { FILL_BYTES } else { 0 };
        let mut known = Known::new(witness, KEY_BYTES + filling);
        let key = known.take(circuit, KEY_BYTES);
        let authority = identity_wires(circuit, &self.policy, VENUE_KEY_DOMAIN, &[&key]);
        bytes::assert_equal(
            circuit,
            &authority,
            &bytes::constant(self.authority.as_bytes()),
        );
        let Some(stated) = &self.fill else { return };

        let filled = fill(circuit, &self.policy, &stated.lines, &mut known);
        // Both reservations hold what the ledger has for them.
        for side in 0..2 {
            let commitment = held(
                circuit,
                &self.policy,
                &stated.lines[side],
                &filled.lines[side],
            );
            bytes::assert_equal(
                circuit,
                &commitment,
                &bytes::constant(stated.held[side].as_bytes()),
            );
        }
        // Neither gives more than it holds, and the cash is the product itself, not the
        // product cut to 64 bits.
        for (_, short) in &filled.left {
            circuit.assert_zero(*short);
        }
        for bit in &filled.paid[NUMBER_BITS..] {
            circuit.assert_zero(*bit);
        }
        for (commitment, made) in filled.commitments.iter().zip(&stated.made) {
            bytes::assert_equal(circuit, commitment, &bytes::constant(made.as_bytes()));
        }
    }
}
