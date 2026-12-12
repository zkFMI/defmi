use std::collections::BTreeSet;
use std::time::Instant;

use rand_core::OsRng;
use zkfmi_voleith::Error;

use super::circuit::VENUE_KEY_DOMAIN;
use super::*;
use crate::pqc_notes::proof::tests::{hashed, policy, sealed, window, Party, BLOCK, GOLD, SILVER};
use crate::pqc_notes::proof::{proof_len, require_provable, shape, verify};
use crate::pqc_notes::{identity, NOTE_OPENING_BYTES, OPENING_DOMAIN};

struct Venue {
    nodes: Vec<Node>,
    authority: Digest512,
}

impl Venue {
    fn new() -> Self {
        let nodes = deal_nodes(&mut OsRng).unwrap();
        let authority = authority(&policy(), &nodes, &mut OsRng).unwrap();
        Self { nodes, authority }
    }

    /// The venue's key. Only a test puts it together.
    fn key(&self) -> Vec<u8> {
        let shares: Vec<&[u64]> = self.nodes.iter().map(|node| &node.key[..]).collect();
        packed(&shared::open(ACCESS, &shares).unwrap())
    }

    /// A reservation of this venue as a ledger holds it at `sequence`, if it was made with
    /// `first` and holds `value` now.
    fn reservation(&self, id: u8, first: &NoteOpening, sequence: u64, value: u64) -> Reservation {
        let holds = first.remaining(&policy(), sequence, value).unwrap();
        Reservation {
            head: ReservationHead {
                reservation_id: Digest512::from_bytes([id; 64]),
                authority_digest: self.authority,
                asset_id: first.asset_id(),
                remaining_commitment: holds.commitment(&policy()).unwrap(),
                sequence,
                previous_receipt: Digest512::from_bytes([id ^ 0x80; 64]),
                expires_at: 2_000_000_000,
            },
            written_by: Digest512::from_bytes([id ^ 0x40; 64]),
        }
    }
}

/// A seller's securities and a buyer's cash, as they were reserved.
struct Sides {
    goods: NoteOpening,
    money: NoteOpening,
}

impl Sides {
    fn new(goods: u64, money: u64) -> Self {
        Self {
            goods: Party::new().note(GOLD, goods),
            money: Party::new().note(SILVER, money),
        }
    }

    /// Both reservations at the start, and what the venue's nodes are dealt of them.
    fn reserved(&self, venue: &Venue) -> ([Reservation; 2], [Vec<Components>; 2]) {
        let sides = [(5, &self.goods), (6, &self.money)];
        (
            sides.map(|(id, first)| venue.reservation(id, first, 0, first.value())),
            sides.map(|(_, first)| deal_reservation(first, &mut OsRng).unwrap()),
        )
    }

    /// A fill as its two sides derive it from what they kept and the two numbers reported
    /// to them: the statement, and the secret inputs of its circuit after the venue's key.
    /// `before` is what the securities and the cash reservation hold. The numbers wrap as
    /// the circuit's do, so that a fill that is not right is stated as the nodes state it.
    fn fill(
        &self,
        terms: &FillTerms<'_>,
        before: [u64; 2],
        amount: u64,
        price: u64,
    ) -> (TransitionStatement, Vec<u8>) {
        let p = policy();
        let paid = amount.wrapping_mul(price);
        let [securities, cash] = [terms.securities, terms.cash].map(|held| &held.head);
        let after = [securities.sequence + 1, cash.sequence + 1];
        let left = [before[0].wrapping_sub(amount), before[1].wrapping_sub(paid)];
        let made = [
            self.goods.remaining(&p, after[0], left[0]),
            self.money.remaining(&p, after[1], left[1]),
            self.money
                .proceeds(&p, after[1], securities.asset_id, amount),
            self.goods.proceeds(&p, after[0], cash.asset_id, paid),
        ]
        .map(|opening| opening.unwrap().commitment(&p).unwrap());
        let secrets = [
            secret_part(&self.goods, before[0]),
            secret_part(&self.money, before[1]),
            amount.to_be_bytes().to_vec(),
            price.to_be_bytes().to_vec(),
        ]
        .concat();
        (fill_statement(&p, terms, made).unwrap(), secrets)
    }
}

/// The secret part of a reservation that was made with `first` and holds `value` now.
fn secret_part(first: &NoteOpening, value: u64) -> Vec<u8> {
    let mut bytes = first.bytes[OPENING_ASSET.end..].to_vec();
    bytes[..NUMBER_BYTES].copy_from_slice(&value.to_be_bytes());
    bytes
}

fn terms(held: &[Reservation; 2], operation: u8) -> FillTerms<'_> {
    FillTerms {
        canonical_parent: [1; 32],
        operation_id: Digest512::from_bytes([operation; 64]),
        round_id: [2; 32],
        slot: 3,
        public_output_digest: [4; 32],
        securities: &held[0],
        cash: &held[1],
    }
}

/// Whether the venue's key and these further secret inputs satisfy the relation of the
/// statement against what the ledger holds.
fn satisfied(
    statement: &TransitionStatement,
    held: &[Reservation],
    key: &[u8],
    secrets: &[u8],
) -> Result<zkfmi_voleith::Shape, Error> {
    let relation = VenueRelation::new(statement, Basis::Reservations(held))
        .unwrap()
        .unwrap();
    zkfmi_voleith::check(&relation, &[key, secrets].concat())
}

fn refused(statement: &TransitionStatement, held: &[Reservation]) -> bool {
    require_provable(statement, Basis::Reservations(held)).is_err()
}

#[test]
fn a_venue_is_known_by_the_digest_of_a_key_that_nobody_holds() {
    let venue = Venue::new();
    let key = venue.key();
    assert_eq!(key.len(), KEY_BYTES);
    assert_eq!(
        venue.authority,
        identity(VENUE_KEY_DOMAIN, &policy(), &key).unwrap()
    );
    // One who knew the key would compute from it what the nodes compute from their shares.
    let function = KeyDigest {
        policy: policy_encoding(&policy()).unwrap(),
    };
    let alone = zkfmi_voleith::evaluate(&function, &key).unwrap();
    assert_eq!(venue.authority, digest(&alone).unwrap());
    // The nodes get this digest whenever they compute it. Other nodes get another, and
    // fewer nodes than the venue has get none.
    assert_eq!(
        venue.authority,
        authority(&policy(), &venue.nodes, &mut OsRng).unwrap()
    );
    assert_ne!(venue.authority, Venue::new().authority);
    assert!(authority(&policy(), &venue.nodes[..ACCESS.parties - 1], &mut OsRng).is_err());
}

#[test]
fn whoever_reserved_opens_what_is_left_and_what_they_were_paid() {
    let (alice, p) = (Party::new(), policy());
    let first = alice.note(GOLD, 100);
    let commitment =
        |opening: Result<NoteOpening, String>| opening.unwrap().commitment(&p).unwrap();
    // A reservation starts with the opening it was made with.
    let reserved = first.commitment(&p).unwrap();
    assert_eq!(commitment(first.remaining(&p, 0, 100)), reserved);
    // Every later step, and each of its two uses, has a commitment of its own.
    let mut seen = BTreeSet::from([reserved]);
    for sequence in 1..4 {
        assert!(seen.insert(commitment(first.remaining(&p, sequence, 100))));
        assert!(seen.insert(commitment(first.proceeds(&p, sequence, GOLD, 100))));
    }
    assert!(first.proceeds(&p, 0, SILVER, 1).is_err());
    // What comes back is its owner's and nobody else's: their key spends it.
    let paid = first.proceeds(&p, 1, SILVER, 2_100).unwrap();
    assert_eq!((paid.asset_id(), paid.value()), (SILVER, 2_100));
    let left = first.remaining(&p, 1, 70).unwrap();
    assert_eq!((left.asset_id(), left.value()), (GOLD, 70));
    assert_ne!(
        paid.nullifier(&p, &alice.key).unwrap(),
        left.nullifier(&p, &alice.key).unwrap()
    );
    assert!(paid.nullifier(&p, &Party::new().key).is_err());
}

#[test]
fn the_nodes_compute_fills_that_both_sides_can_open() {
    let (venue, p) = (Venue::new(), policy());
    let sides = Sides::new(100, 5_000);
    let (mut held, mut lines) = sides.reserved(&venue);
    // The operation, the amount, the price, and what both reservations hold before it.
    let fills = [(7, 30, 70, [100, 5_000]), (8, 70, 10, [70, 2_900])];
    for (operation, amount, price, before) in fills {
        for (reservation, shares) in held.iter().zip(&lines) {
            check_reservation(&p, reservation, &venue.nodes, shares, &mut OsRng).unwrap();
        }
        let terms = terms(&held, operation);
        let amounts = deal_number(amount, &mut OsRng).unwrap();
        let prices = deal_number(price, &mut OsRng).unwrap();
        let shares = FillShares {
            securities: &lines[0],
            cash: &lines[1],
            amount: &amounts,
            price: &prices,
        };
        let draft = draft_fill(&p, &terms, &venue.nodes, &shares, &mut OsRng).unwrap();

        // Each side learns the two numbers and derives the rest; the nodes stated the same.
        assert_eq!(
            read_report(&draft.report).unwrap(),
            (amount, amount * price)
        );
        let (derived, secrets) = sides.fill(&terms, before, amount, price);
        assert_eq!(draft.statement, derived);
        satisfied(&draft.statement, &held, &venue.key(), &secrets).unwrap();

        // The ledger moves both reservations on, and the nodes keep what they hold now.
        held = [0, 1].map(|side| Reservation {
            head: draft.statement.reservation_heads[side].clone(),
            written_by: draft.statement.operation_id,
        });
        lines = [draft.securities, draft.cash];
    }
    // The securities are all sold; the buyer opens what is left of the cash.
    let left = sides.money.remaining(&p, 2, 2_200).unwrap();
    assert_eq!(
        held[1].head.remaining_commitment,
        left.commitment(&p).unwrap()
    );
    for (reservation, shares) in held.iter().zip(&lines) {
        check_reservation(&p, reservation, &venue.nodes, shares, &mut OsRng).unwrap();
    }
    // Nodes that were dealt something else find out, and so do nodes that are not all there.
    assert!(check_reservation(&p, &held[0], &venue.nodes, &lines[1], &mut OsRng).is_err());
    assert!(check_reservation(&p, &held[0], &venue.nodes, &lines[0][..6], &mut OsRng).is_err());
}

#[test]
fn a_fill_is_proved_by_the_nodes_together() {
    let (venue, p) = (Venue::new(), policy());
    let sides = Sides::new(100, 5_000);
    let (held, lines) = sides.reserved(&venue);
    let amounts = deal_number(30, &mut OsRng).unwrap();
    let prices = deal_number(70, &mut OsRng).unwrap();
    let shares = FillShares {
        securities: &lines[0],
        cash: &lines[1],
        amount: &amounts,
        price: &prices,
    };
    let terms = terms(&held, 7);
    let started = Instant::now();
    let draft = draft_fill(&p, &terms, &venue.nodes, &shares, &mut OsRng).unwrap();
    let drafting = started.elapsed();
    let (statement, basis) = (&draft.statement, Basis::Reservations(&held));

    let started = Instant::now();
    let (proof, traffic) = prove_fill(statement, &held, &venue.nodes, &shares, &mut OsRng).unwrap();
    let proving = started.elapsed();
    assert_eq!(proof.len(), proof_len(statement, basis).unwrap());
    let started = Instant::now();
    verify(statement, basis, &proof).unwrap();
    println!(
        "fill: {:?}, {} bytes; drafted in {drafting:?} with {:?}; proved in {proving:?} with \
         {traffic:?}; verified in {:?}",
        shape(statement, basis).unwrap(),
        proof.len(),
        draft.traffic,
        started.elapsed()
    );

    // What was proved is this statement against these reservations.
    let mut swapped = statement.clone();
    swapped.outputs.swap(0, 1);
    assert!(verify(&swapped, basis, &proof).is_err());
    let mut elsewhere = held.clone();
    elsewhere[0].head.remaining_commitment = held[1].head.remaining_commitment;
    assert!(verify(statement, Basis::Reservations(&elsewhere), &proof).is_err());
    let mut damaged = proof.clone();
    damaged[proof.len() / 2] ^= 0x10;
    assert!(verify(statement, basis, &damaged).is_err());
    // It is a proof by the venue's nodes: what one prover makes of the same witness, which
    // only this test has, is not one.
    let (_, secrets) = sides.fill(&terms, [100, 5_000], 30, 70);
    let relation = VenueRelation::new(statement, basis).unwrap().unwrap();
    let alone = zkfmi_voleith::prove(LEVEL, &relation, &[venue.key(), secrets].concat()).unwrap();
    assert!(verify(statement, basis, &alone)
        .unwrap_err()
        .contains("needs exactly"));
}

#[test]
fn a_fill_for_more_than_a_side_holds_is_stated_and_cannot_be_proved() {
    let (venue, p) = (Venue::new(), policy());
    let sides = Sides::new(100, 5_000);
    let (held, lines) = sides.reserved(&venue);
    let amounts = deal_number(101, &mut OsRng).unwrap();
    let prices = deal_number(10, &mut OsRng).unwrap();
    let shares = FillShares {
        securities: &lines[0],
        cash: &lines[1],
        amount: &amounts,
        price: &prices,
    };
    let terms = terms(&held, 7);
    let draft = draft_fill(&p, &terms, &venue.nodes, &shares, &mut OsRng).unwrap();
    let (statement, basis) = (&draft.statement, Basis::Reservations(&held));

    // The nodes do not see that what is left of the securities wrapped. One who knew the
    // numbers would state the same and would see it.
    let (derived, secrets) = sides.fill(&terms, [100, 5_000], 101, 10);
    assert_eq!(*statement, derived);
    assert_eq!(
        satisfied(statement, &held, &venue.key(), &secrets),
        Err(Error::Unsatisfied)
    );
    let (forged, _) =
        prove_fill_unchecked(statement, &held, &venue.nodes, &shares, &mut OsRng).unwrap();
    assert_eq!(forged.len(), proof_len(statement, basis).unwrap());
    assert!(verify(statement, basis, &forged)
        .unwrap_err()
        .contains("does not verify"));
}

#[test]
fn only_a_right_fill_satisfies_the_relation() {
    let (venue, p) = (Venue::new(), policy());
    let key = venue.key();
    // Reservations that fills have moved on before, and that hold large numbers.
    let sides = Sides::new(1, 1);
    let before = [1 << 40, 1 << 50];
    let held = [
        venue.reservation(5, &sides.goods, 3, before[0]),
        venue.reservation(6, &sides.money, 7, before[1]),
    ];
    let terms = terms(&held, 9);
    let fill = |amount: u64, price: u64| sides.fill(&terms, before, amount, price);
    let unsatisfied = |statement: &TransitionStatement, key: &[u8], secrets: &[u8], why: &str| {
        let result = satisfied(statement, &held, key, secrets);
        assert_eq!(result, Err(Error::Unsatisfied), "{why}");
    };

    // All the buyer's cash for a part of the securities.
    let (statement, secrets) = fill(1 << 20, 1 << 30);
    let size = satisfied(&statement, &held, &key, &secrets).unwrap();
    assert_eq!(size.secrets, 8 * (KEY_BYTES + FILL_BYTES));
    let blocks = 6 * hashed(OPENING_DOMAIN, NOTE_OPENING_BYTES, OPENING_ASSET.len())
        + hashed(VENUE_KEY_DOMAIN, KEY_BYTES, 0);
    // The product, and two differences.
    let arithmetic = 64 * 64 + 63 * 64 + 2 * 64;
    println!("fill: {size:?}, {blocks} blocks");
    assert!(size.ands <= blocks * BLOCK + arithmetic);
    assert!(size.ands >= blocks * BLOCK * 9 / 10 + arithmetic);
    // Everything both sides hold, and nothing at all, are fills too.
    let (all, all_secrets) = fill(1 << 40, 1 << 10);
    satisfied(&all, &held, &key, &all_secrets).unwrap();
    let (none, none_secrets) = fill(0, 5);
    satisfied(&none, &held, &key, &none_secrets).unwrap();

    // Not without the venue's key, and not of other numbers than the statement was made of.
    let mut other_key = key.clone();
    other_key[0] ^= 1;
    unsatisfied(&statement, &other_key, &secrets, "another key");
    unsatisfied(
        &statement,
        &key,
        &fill((1 << 20) + 1, 1 << 30).1,
        "another amount",
    );
    unsatisfied(
        &statement,
        &key,
        &fill(1 << 20, (1 << 30) - 1).1,
        "another price",
    );
    assert_eq!(
        satisfied(&statement, &held, &key, &secrets[1..]),
        Err(Error::MissingWitness)
    );

    // Not for more than either side holds. Each statement is what the nodes would state.
    let (over, over_secrets) = fill((1 << 40) + 1, 1);
    unsatisfied(
        &over,
        &key,
        &over_secrets,
        "more securities than are reserved",
    );
    let (over, over_secrets) = fill(1 << 20, (1 << 30) + 1);
    unsatisfied(&over, &key, &over_secrets, "more cash than is reserved");
    // Not for a product that does not fit: cut to 64 bits it is nothing, or little, and
    // the seller would give the securities for that.
    let (free, free_secrets) = fill(1 << 40, 1 << 24);
    unsatisfied(&free, &key, &free_secrets, "a product of exactly 2^64");
    let (cheap, cheap_secrets) = fill(1 << 40, (1 << 24) + 1);
    unsatisfied(&cheap, &key, &cheap_secrets, "a product above 2^64");

    // Not with the securities paid to the seller, and not with securities both sold and
    // still reserved.
    let commitment = |opening: NoteOpening| opening.commitment(&p).unwrap();
    let mut kept = statement.clone();
    let back = sides.goods.proceeds(&p, 4, GOLD, 1 << 20).unwrap();
    kept.outputs[0] = PqcNote::derived(commitment(back));
    unsatisfied(&kept, &key, &secrets, "the securities paid to the seller");
    let mut twice = statement.clone();
    let whole = sides.goods.remaining(&p, 4, before[0]).unwrap();
    twice.reservation_heads[0].remaining_commitment = commitment(whole);
    unsatisfied(&twice, &key, &secrets, "securities sold and still reserved");

    // Not against cash the ledger does not hold, and not for reservations of another venue.
    let mut elsewhere = held.clone();
    elsewhere[1] = venue.reservation(6, &sides.money, 7, before[1] + 1);
    assert_eq!(
        satisfied(&statement, &elsewhere, &key, &secrets),
        Err(Error::Unsatisfied)
    );
    let other = Venue::new();
    let foreign = [
        other.reservation(5, &sides.goods, 3, before[0]),
        other.reservation(6, &sides.money, 7, before[1]),
    ];
    let (taken, taken_secrets) = sides.fill(&self::terms(&foreign, 9), before, 1 << 20, 1 << 30);
    assert_eq!(
        satisfied(&taken, &foreign, &key, &taken_secrets),
        Err(Error::Unsatisfied)
    );
    satisfied(&taken, &foreign, &other.key(), &taken_secrets).unwrap();
}

#[test]
fn a_fill_is_stated_against_the_two_reservations_it_names() {
    let venue = Venue::new();
    let sides = Sides::new(100, 5_000);
    let (held, _) = sides.reserved(&venue);
    let (statement, _) = sides.fill(&terms(&held, 7), [100, 5_000], 30, 70);
    assert!(!refused(&statement, &held));

    // The reservations: both, in the order the fill names them, of one venue, and each
    // one step behind the head the fill states for it.
    assert!(refused(&statement, &held[..1]));
    assert!(refused(&statement, &[held[1].clone(), held[0].clone()]));
    let moved = |change: fn(&mut Reservation)| {
        let mut moved = held.clone();
        change(&mut moved[0]);
        refused(&statement, &moved)
    };
    assert!(moved(
        |held| held.written_by = Digest512::from_bytes([1; 64])
    ));
    assert!(moved(|held| held.head.sequence = 1));
    assert!(moved(|held| held.head.expires_at += 1));
    assert!(moved(|held| held.head.asset_id = SILVER));
    assert!(moved(
        |held| held.head.authority_digest = Digest512::from_bytes([1; 64])
    ));
    let listed = window(0, &[&sides.goods]);
    assert!(require_provable(&statement, Basis::Transfer(&listed)).is_err());

    // The statement: two notes that their owners derive, two heads, nothing spent.
    let altered = |change: fn(&mut TransitionStatement)| {
        let mut altered = statement.clone();
        change(&mut altered);
        refused(&altered, &held)
    };
    assert!(altered(|fill| drop(fill.outputs.pop())));
    assert!(altered(|fill| {
        let _ = fill.reservation_heads.pop();
    }));
    assert!(altered(|fill| fill.reservation_heads.swap(0, 1)));
    assert!(altered(|fill| fill
        .nullifiers
        .push(Digest512::from_bytes([1; 64]))));
    assert!(altered(
        |fill| fill.membership_root = Digest512::from_bytes([1; 64])
    ));
    let mut with_opening = statement.clone();
    with_opening.outputs[0] = sealed(&[&sides.goods], &Party::new()).remove(0);
    assert!(refused(&with_opening, &held));
}

#[test]
fn a_cancellation_is_proved_by_the_venue_and_an_expiry_by_nobody() {
    let (venue, p) = (Venue::new(), policy());
    let alice = Party::new();
    let goods = alice.note(GOLD, 100);
    let held = [venue.reservation(5, &goods, 0, 100)];
    let basis = Basis::Reservations(&held);
    let release = |operation: u8, reason: ReleaseReason| {
        let operation = Digest512::from_bytes([operation; 64]);
        draft_release(&p, [1; 32], operation, &held[0], reason).unwrap()
    };

    let cancelled = release(7, ReleaseReason::Cancelled);
    let (proof, traffic) = prove_cancellation(&cancelled, &held, &venue.nodes, &mut OsRng).unwrap();
    assert_eq!(proof.len(), proof_len(&cancelled, basis).unwrap());
    verify(&cancelled, basis, &proof).unwrap();
    let size = shape(&cancelled, basis).unwrap();
    println!("cancellation: {size:?}, {} bytes, {traffic:?}", proof.len());
    assert_eq!(size.secrets, 8 * KEY_BYTES);
    let blocks = hashed(VENUE_KEY_DOMAIN, KEY_BYTES, 0);
    assert!(size.ands <= blocks * BLOCK && size.ands >= blocks * BLOCK * 9 / 10);
    // What is listed is what the reservation holds, and whoever reserved it opens it.
    let back = goods.remaining(&p, 0, 100).unwrap();
    assert_eq!(
        cancelled.outputs[0],
        PqcNote::derived(back.commitment(&p).unwrap())
    );
    back.nullifier(&p, &alice.key).unwrap();

    // The proof is of this release of this reservation, and it is not nothing.
    assert!(verify(&cancelled, basis, &[]).is_err());
    assert!(verify(&release(8, ReleaseReason::Cancelled), basis, &proof).is_err());
    let mut moved = held.clone();
    moved[0].written_by = Digest512::from_bytes([3; 64]);
    assert!(verify(&cancelled, Basis::Reservations(&moved), &proof).is_err());
    // The nodes of another venue cannot make it.
    let others = Venue::new();
    assert!(
        prove_cancellation(&cancelled, &held, &others.nodes, &mut OsRng)
            .unwrap_err()
            .contains("does not satisfy the relation")
    );

    // Past its time a reservation is released without a proof, and only without one. A
    // ledger decides whether the time has come; nothing here does.
    let expired = release(7, ReleaseReason::Expired);
    assert_eq!(proof_len(&expired, basis).unwrap(), 0);
    assert_eq!(
        shape(&expired, basis).unwrap(),
        zkfmi_voleith::Shape::default()
    );
    verify(&expired, basis, &[]).unwrap();
    assert!(verify(&expired, basis, &proof).is_err());
    assert!(
        prove_cancellation(&expired, &held, &venue.nodes, &mut OsRng)
            .unwrap_err()
            .contains("needs no proof")
    );

    // Either way a release lists exactly what the one reservation it names holds.
    for released in [&cancelled, &expired] {
        let altered = |change: fn(&mut TransitionStatement)| {
            let mut altered = released.clone();
            change(&mut altered);
            refused(&altered, &held)
        };
        assert!(!refused(released, &held));
        assert!(altered(
            |release| release.outputs[0] = PqcNote::derived(Digest512::from_bytes([5; 64]))
        ));
        assert!(altered(|release| release.outputs.clear()));
        assert!(altered(|release| release
            .nullifiers
            .push(Digest512::from_bytes([1; 64]))));
        let mut with_opening = (*released).clone();
        with_opening.outputs = sealed(&[&goods], &alice);
        assert!(refused(&with_opening, &held));
        assert!(refused(released, &[]));
        assert!(refused(released, &[venue.reservation(6, &goods, 0, 100)]));
        let listed = window(0, &[&goods]);
        assert!(require_provable(released, Basis::Transfer(&listed)).is_err());
    }
}
