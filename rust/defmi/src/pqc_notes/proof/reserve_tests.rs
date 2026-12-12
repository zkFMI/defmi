use rand_core::OsRng;
use zkfmi_crypto::traits::KemDecapsulator;

use super::tests::{
    altered, assert_unprovable, input, operation_id, policy, window, Party, GOLD, SILVER,
};
use super::*;
use crate::pqc_notes::{delivery_context, PqcNote};

fn escrow(owner: &Party, value: u64) -> Escrow {
    Escrow {
        venue: Digest512::from_bytes([0x33; 64]),
        value,
        owner: owner.key.commitment(&policy()).unwrap(),
        mandate: Digest512::from_bytes([0x44; 64]),
        expires_at: 2_000_000_000,
    }
}

fn payee(party: &Party) -> Recipient {
    Recipient {
        owner: party.key.commitment(&policy()).unwrap(),
        delivery_key: party.delivery.public_key(),
    }
}

/// Alice reserves `value` out of the one note of 100 she has listed, and takes the given
/// change.
fn reserve(alice: &Party, mine: &NoteOpening, value: u64, change: &[u64]) -> Draft {
    let me = payee(alice);
    let change: Vec<_> = change.iter().map(|value| (*value, &me)).collect();
    draft_reserve(
        &policy(),
        [1; 32],
        operation_id(),
        &window(0, &[mine]),
        &[input(mine, &alice.key, 0)],
        &escrow(alice, value),
        &change,
        &mut OsRng,
    )
    .unwrap()
}

#[test]
fn a_reservation_is_proved_as_a_transfer_into_its_head() {
    let (alice, bob) = (Party::new(), Party::new());
    let (mine, also_mine) = (alice.note(GOLD, 70), alice.note(GOLD, 30));
    let listed = window(40, &[&bob.note(GOLD, 5), &mine, &also_mine]);
    let inputs = [
        input(&mine, &alice.key, 41),
        input(&also_mine, &alice.key, 42),
    ];
    let terms = escrow(&alice, 80);
    let draft = draft_reserve(
        &policy(),
        [1; 32],
        operation_id(),
        &listed,
        &inputs,
        &terms,
        &[(20, &payee(&alice))],
        &mut OsRng,
    )
    .unwrap();
    let statement = &draft.statement;
    let stated = ReservationHead {
        reservation_id: operation_id(),
        authority_digest: terms.venue,
        asset_id: GOLD,
        remaining_commitment: draft.outputs[0].commitment(&policy()).unwrap(),
        sequence: 0,
        previous_receipt: terms.mandate,
        expires_at: terms.expires_at,
    };
    assert_eq!(statement.reservation_heads, [stated]);
    assert_eq!(statement.outputs.len(), 1);
    assert_eq!(
        (draft.outputs[0].value(), draft.outputs[1].value()),
        (80, 20)
    );

    let outputs: Vec<_> = draft.outputs.iter().collect();
    let basis = Basis::Transfer(&listed);
    let proof = prove(statement, basis, &inputs, &outputs).unwrap();
    assert_eq!(proof.len(), proof_len(statement, basis).unwrap());
    verify(statement, basis, &proof).unwrap();
    println!(
        "reserve 2 notes among 3 into a head and 1 note: {:?}, {} bytes",
        shape(statement, basis).unwrap(),
        proof.len()
    );

    // What is reserved stays its owner's: their key spends it when it comes back.
    draft.outputs[0].nullifier(&policy(), &alice.key).unwrap();
    // The change is read by its recipient like any other note.
    let context = delivery_context(&policy(), &operation_id(), 0).unwrap();
    let change = statement.outputs[0]
        .open(&policy(), &alice.delivery, &alice.key, &context)
        .unwrap();
    assert_eq!((change.asset_id(), change.value()), (GOLD, 20));

    // The head is part of what was proved.
    let changes: [fn(&mut ReservationHead); 4] = [
        |head| head.authority_digest = Digest512::from_bytes([1; 64]),
        |head| head.expires_at += 1,
        |head| head.remaining_commitment = Digest512::from_bytes([1; 64]),
        |head| head.asset_id = SILVER,
    ];
    for change in changes {
        let mut other = statement.clone();
        change(&mut other.reservation_heads[0]);
        assert!(verify(&other, basis, &proof).is_err());
    }
    // And it is a reservation that was proved, not a transfer of the same notes.
    let mut transfer = statement.clone();
    transfer.operation = Operation::Transfer;
    transfer.reservation_heads.clear();
    assert!(verify(&transfer, basis, &proof).is_err());
}

#[test]
fn a_reservation_needs_what_a_transfer_needs_and_the_asset_it_names() {
    let alice = Party::new();
    let mine = alice.note(GOLD, 100);
    let listed = window(0, &[&mine]);
    let inputs = [input(&mine, &alice.key, 0)];
    let basis = Basis::Transfer(&listed);

    // All of a note can be reserved, with nothing left over.
    let whole = reserve(&alice, &mine, 100, &[]);
    assert!(whole.statement.outputs.is_empty());
    let proof = prove(&whole.statement, basis, &inputs, &[&whole.outputs[0]]).unwrap();
    verify(&whole.statement, basis, &proof).unwrap();

    // Not more than was spent, with or without change.
    let more = reserve(&alice, &mine, 101, &[]);
    assert_unprovable(
        &more.statement,
        basis,
        &inputs,
        &[&more.outputs[0]],
        "more reserved than spent",
    );
    let more = reserve(&alice, &mine, 80, &[21]);
    let outputs: Vec<_> = more.outputs.iter().collect();
    assert_unprovable(
        &more.statement,
        basis,
        &inputs,
        &outputs,
        "what is reserved and the change exceed what was spent",
    );

    // The head commits to what was reserved, under the asset it names.
    let other = altered(&whole.outputs[0], 40);
    assert_unprovable(
        &whole.statement,
        basis,
        &inputs,
        &[&other],
        "another opening than the head commits to",
    );
    let mut silver = whole.statement.clone();
    silver.reservation_heads[0].asset_id = SILVER;
    assert_unprovable(
        &silver,
        basis,
        &inputs,
        &[&whole.outputs[0]],
        "an asset that the spent note is not of",
    );
}

#[test]
fn a_reservation_states_the_one_head_it_creates() {
    let alice = Party::new();
    let mine = alice.note(GOLD, 100);
    let listed = window(0, &[&mine]);
    let basis = Basis::Transfer(&listed);
    let whole = reserve(&alice, &mine, 100, &[]);
    require_provable(&whole.statement, basis).unwrap();

    let refused = |change: fn(&mut TransitionStatement)| {
        let mut other = whole.statement.clone();
        change(&mut other);
        require_provable(&other, basis).is_err()
    };
    // A new head: named by the operation, following its mandate, at sequence zero.
    assert!(refused(|reserve| reserve.reservation_heads[0].sequence = 1));
    assert!(refused(|reserve| {
        reserve.reservation_heads[0].reservation_id = Digest512::from_bytes([1; 64])
    }));
    assert!(refused(|reserve| {
        reserve.reservation_heads[0].previous_receipt = Digest512::from_bytes([1; 64])
    }));
    // One head, no more and no fewer.
    assert!(refused(|reserve| reserve.reservation_heads.clear()));
    assert!(refused(|reserve| {
        let second = ReservationHead {
            reservation_id: Digest512::from_bytes([2; 64]),
            ..reserve.reservation_heads[0].clone()
        };
        reserve.reservation_heads.push(second)
    }));
    // Spent notes, and change that carries its opening.
    assert!(refused(|reserve| reserve.nullifiers.clear()));
    assert!(refused(|reserve| {
        let unreadable = PqcNote::derived(Digest512::from_bytes([3; 64]));
        reserve.outputs.push(unreadable)
    }));
    // No other operation states a head it creates.
    assert!(refused(|reserve| reserve.operation = Operation::Transfer));

    // It is stated against the notes it spends from and nothing else.
    let terms = IssuanceTerms {
        asset_id: GOLD,
        amount: 100,
    };
    assert!(require_provable(&whole.statement, Basis::Issue(&terms)).is_err());
    assert!(require_provable(&whole.statement, Basis::Reservations(&[])).is_err());
}
