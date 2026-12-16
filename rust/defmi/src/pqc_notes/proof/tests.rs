use super::*;
use crate::pqc_notes::{delivery_context, PqcNote, NOTE_OPENING_BYTES, VERSION};
use rand_core::OsRng;
use zeroize::Zeroizing;
use zkfmi_crypto::{
    hybrid::kem::HybridKemKey, mode::PqcMode, suite::Version, traits::KemDecapsulator,
};

pub(in crate::pqc_notes) const GOLD: [u8; 32] = [0x11; 32];
pub(in crate::pqc_notes) const SILVER: [u8; 32] = [0x22; 32];

pub(in crate::pqc_notes) fn policy() -> DeploymentCryptoPolicy {
    DeploymentCryptoPolicy {
        version: Version::V1,
        deployment_id: "pqc-notes-test".into(),
        mode: PqcMode::On,
    }
}

pub(in crate::pqc_notes) struct Party {
    pub delivery: HybridKemKey,
    pub key: SpendingKey,
}

impl Party {
    pub fn new() -> Self {
        Self {
            delivery: HybridKemKey::generate().unwrap(),
            key: SpendingKey::generate(&mut OsRng).unwrap(),
        }
    }

    pub fn note(&self, asset: [u8; 32], value: u64) -> NoteOpening {
        let owner = self.key.commitment(&policy()).unwrap();
        let mut opening = NoteOpening::generate(asset, value, owner, &mut OsRng).unwrap();
        opening
            .bind_delivery_key(&policy(), &self.delivery.public_key())
            .unwrap();
        opening
    }
}

pub(in crate::pqc_notes) fn operation_id() -> Digest512 {
    Digest512::from_bytes([9; 64])
}

pub(in crate::pqc_notes) fn sealed(outputs: &[&NoteOpening], recipient: &Party) -> Vec<PqcNote> {
    outputs
        .iter()
        .enumerate()
        .map(|(index, opening)| {
            let context = delivery_context(&policy(), &operation_id(), index as u32).unwrap();
            opening
                .seal(&policy(), &recipient.delivery.public_key(), &context)
                .unwrap()
        })
        .collect()
}

fn issuance(
    terms: &IssuanceTerms,
    outputs: &[&NoteOpening],
    recipient: &Party,
) -> TransitionStatement {
    TransitionStatement {
        version: VERSION,
        policy: policy(),
        canonical_parent: [1; 32],
        membership_root: Window::empty().root(&policy()).unwrap(),
        operation_id: operation_id(),
        operation: Operation::Issue {
            issuance_authority: terms.authority(&policy()).unwrap(),
        },
        nullifiers: vec![],
        outputs: sealed(outputs, recipient),
        reservation_heads: vec![],
    }
}

fn transfer(
    window: &Window,
    inputs: &[SpentNote<'_>],
    outputs: &[&NoteOpening],
    recipient: &Party,
) -> TransitionStatement {
    TransitionStatement {
        version: VERSION,
        policy: policy(),
        canonical_parent: [1; 32],
        membership_root: window.root(&policy()).unwrap(),
        operation_id: operation_id(),
        operation: Operation::Transfer,
        nullifiers: inputs
            .iter()
            .map(|input| {
                input
                    .opening
                    .nullifier(&policy(), input.spending_key)
                    .unwrap()
            })
            .collect(),
        outputs: sealed(outputs, recipient),
        reservation_heads: vec![],
    }
}

pub(in crate::pqc_notes) fn window(start: u64, notes: &[&NoteOpening]) -> Window {
    Window {
        start,
        commitments: notes
            .iter()
            .map(|note| note.commitment(&policy()).unwrap())
            .collect(),
    }
}

pub(in crate::pqc_notes) fn input<'a>(
    opening: &'a NoteOpening,
    spending_key: &'a SpendingKey,
    position: u64,
) -> SpentNote<'a> {
    SpentNote {
        opening,
        spending_key,
        position,
    }
}

/// The same opening with one bit of one private byte changed.
pub(in crate::pqc_notes) fn altered(opening: &NoteOpening, offset: usize) -> NoteOpening {
    let mut bytes = Zeroizing::new(*opening.bytes);
    bytes[offset] ^= 1;
    let mut changed = NoteOpening::from_private_bytes(bytes).unwrap();
    changed.delivery_key_digest = opening.delivery_key_digest;
    changed
}

/// A false statement. The prover refuses to prove it, and what its algorithm computes when
/// that refusal is skipped is a proof of the right length that the verifier refuses.
pub(in crate::pqc_notes) fn assert_unprovable(
    statement: &TransitionStatement,
    basis: Basis<'_>,
    inputs: &[SpentNote<'_>],
    outputs: &[&NoteOpening],
    why: &str,
) {
    match prove(statement, basis, inputs, outputs) {
        Ok(_) => panic!("{why}: a proof was produced"),
        Err(error) => assert!(
            error.contains("does not satisfy the relation"),
            "{why}: {error}"
        ),
    }
    let forged = prove_unchecked(statement, basis, inputs, outputs).unwrap();
    assert_eq!(forged.len(), proof_len(statement, basis).unwrap(), "{why}");
    match verify(statement, basis, &forged) {
        Ok(()) => panic!("{why}: the verifier accepted a proof of it"),
        Err(error) => assert!(error.contains("does not verify"), "{why}: {error}"),
    }
}

/// A true statement proved without the prover's own check verifies: the unchecked prover
/// is the same prover, so what `assert_unprovable` sees refused is the statement.
fn assert_unchecked_prover_is_the_prover(
    statement: &TransitionStatement,
    basis: Basis<'_>,
    inputs: &[SpentNote<'_>],
    outputs: &[&NoteOpening],
) {
    let proof = prove_unchecked(statement, basis, inputs, outputs).unwrap();
    verify(statement, basis, &proof).unwrap();
}

/// The first and last byte of each field of an opening.
const ASSET: [usize; 2] = [0, 31];
const VALUE_SALT_SECRET: [usize; 6] = [32, 39, 40, 103, 104, 167];
const OWNER: [usize; 2] = [168, 231];

#[test]
fn issuance_is_proved_against_its_terms() {
    let alice = Party::new();
    let (a, b) = (alice.note(GOLD, 70), alice.note(GOLD, 30));
    let terms = IssuanceTerms {
        asset_id: GOLD,
        amount: 100,
    };
    let statement = issuance(&terms, &[&a, &b], &alice);
    let basis = Basis::Issue(&terms);
    let proof = prove(&statement, basis, &[], &[&a, &b]).unwrap();
    assert_eq!(proof.len(), proof_len(&statement, basis).unwrap());
    verify(&statement, basis, &proof).unwrap();

    // The recipient reads the second output with nothing but the published transition.
    let context = delivery_context(&policy(), &statement.operation_id, 1).unwrap();
    let received = statement.outputs[1]
        .open(&policy(), &alice.delivery, &alice.key, &context)
        .unwrap();
    assert_eq!((received.asset_id(), received.value()), (GOLD, 30));
    let other = delivery_context(&policy(), &statement.operation_id, 0).unwrap();
    assert!(statement.outputs[1]
        .open(&policy(), &alice.delivery, &alice.key, &other)
        .is_err());

    // Other terms are not what the statement names.
    for other in [
        IssuanceTerms {
            asset_id: GOLD,
            amount: 101,
        },
        IssuanceTerms {
            asset_id: SILVER,
            amount: 100,
        },
    ] {
        assert!(verify(&statement, Basis::Issue(&other), &proof).is_err());
    }
    assert!(verify(&statement, Basis::Transfer(&window(0, &[&a])), &proof).is_err());

    // The proof belongs to this statement only.
    let mut moved = statement.clone();
    moved.canonical_parent = [2; 32];
    assert!(verify(&moved, basis, &proof).is_err());
    let mut reordered = statement.clone();
    reordered.outputs.swap(0, 1);
    assert!(verify(&reordered, basis, &proof).is_err());

    // About sixty bytes spread over the proof, one bit of each: none of them is slack. The
    // proof system's own tests step through a small proof, at every 89th byte and at both
    // ends of each of its regions.
    for index in (0..proof.len()).step_by(proof.len() / 61) {
        let mut damaged = proof.clone();
        damaged[index] ^= 0x10;
        assert!(verify(&statement, basis, &damaged).is_err(), "byte {index}");
    }
    assert!(verify(&statement, basis, &proof[..proof.len() - 1]).is_err());
    let mut longer = proof.clone();
    longer.push(0);
    assert!(verify(&statement, basis, &longer).is_err());
}

#[test]
fn issuance_cannot_create_more_or_another_asset() {
    let alice = Party::new();
    let (a, b) = (alice.note(GOLD, 70), alice.note(GOLD, 30));
    for (terms, why) in [
        (
            IssuanceTerms {
                asset_id: GOLD,
                amount: 99,
            },
            "outputs exceed the amount",
        ),
        (
            IssuanceTerms {
                asset_id: GOLD,
                amount: 101,
            },
            "outputs fall short of the amount",
        ),
        (
            IssuanceTerms {
                asset_id: SILVER,
                amount: 100,
            },
            "outputs are of another asset",
        ),
    ] {
        let statement = issuance(&terms, &[&a, &b], &alice);
        assert_unprovable(&statement, Basis::Issue(&terms), &[], &[&a, &b], why);
    }

    // Values are added exactly, not modulo 2^64. These two outputs come to 2^64 + 70, which
    // a sum that wrapped would take for the 70 of the terms.
    let (big, rest) = (alice.note(GOLD, u64::MAX), alice.note(GOLD, 71));
    let wrapped = IssuanceTerms {
        asset_id: GOLD,
        amount: 70,
    };
    assert_eq!(u64::MAX.wrapping_add(71), wrapped.amount);
    let statement = issuance(&wrapped, &[&big, &rest], &alice);
    assert_unprovable(
        &statement,
        Basis::Issue(&wrapped),
        &[],
        &[&big, &rest],
        "2^64 - 1 plus 71 is not 70",
    );

    for unusable in [
        IssuanceTerms {
            asset_id: [0; 32],
            amount: 1,
        },
        IssuanceTerms {
            asset_id: GOLD,
            amount: 0,
        },
    ] {
        assert!(unusable.authority(&policy()).is_err());
    }

    // The witness must be the statement's outputs, in order and in full.
    let terms = IssuanceTerms {
        asset_id: GOLD,
        amount: 100,
    };
    let statement = issuance(&terms, &[&a, &b], &alice);
    let basis = Basis::Issue(&terms);
    assert_unchecked_prover_is_the_prover(&statement, basis, &[], &[&a, &b]);
    assert_unprovable(&statement, basis, &[], &[&b, &a], "outputs swapped");
    assert!(prove(&statement, basis, &[], &[&a]).is_err());
    assert!(prove(&statement, basis, &[], &[&a, &b, &b]).is_err());
    for offset in VALUE_SALT_SECRET.into_iter().chain(OWNER) {
        assert_unprovable(
            &statement,
            basis,
            &[],
            &[&altered(&a, offset), &b],
            &format!("output byte {offset} changed"),
        );
    }
    // The asset of an issuance is the terms' own. The prover takes nothing else for it, so
    // what it proves is still the published statement.
    for offset in ASSET {
        let proof = prove(&statement, basis, &[], &[&altered(&a, offset), &b]).unwrap();
        verify(&statement, basis, &proof).unwrap();
    }
}

#[test]
fn transfer_is_proved_without_naming_what_it_spends() {
    let (alice, bob, carol) = (Party::new(), Party::new(), Party::new());
    let (mine, also_mine) = (alice.note(GOLD, 70), alice.note(GOLD, 30));
    let fillers: Vec<_> = (0..4).map(|value| bob.note(GOLD, 5 + value)).collect();
    let listed = window(
        40,
        &[
            &fillers[0],
            &mine,
            &fillers[1],
            &fillers[2],
            &also_mine,
            &fillers[3],
        ],
    );
    let inputs = [
        SpentNote {
            opening: &mine,
            spending_key: &alice.key,
            position: 41,
        },
        SpentNote {
            opening: &also_mine,
            spending_key: &alice.key,
            position: 44,
        },
    ];
    let (paid, change) = (carol.note(GOLD, 64), carol.note(GOLD, 36));
    let statement = transfer(&listed, &inputs, &[&paid, &change], &carol);
    let basis = Basis::Transfer(&listed);
    let proof = prove(&statement, basis, &inputs, &[&paid, &change]).unwrap();
    assert_eq!(proof.len(), proof_len(&statement, basis).unwrap());
    verify(&statement, basis, &proof).unwrap();

    // The window is part of what was proved: one other commitment in it is another statement.
    let mut elsewhere = listed.clone();
    elsewhere.commitments[5] = bob.note(GOLD, 1).commitment(&policy()).unwrap();
    assert!(verify(&statement, Basis::Transfer(&elsewhere), &proof).is_err());
    let mut shifted = listed.clone();
    shifted.start = 39;
    assert!(verify(&statement, Basis::Transfer(&shifted), &proof).is_err());
    let mut rebound = statement.clone();
    rebound.membership_root = elsewhere.root(&policy()).unwrap();
    assert!(verify(&rebound, Basis::Transfer(&elsewhere), &proof).is_err());

    // So are the nullifiers and the outputs.
    let mut renamed = statement.clone();
    renamed.nullifiers[1] = Digest512::from_bytes([7; 64]);
    assert!(verify(&renamed, basis, &proof).is_err());
    let mut reordered = statement.clone();
    reordered.nullifiers.swap(0, 1);
    assert!(verify(&reordered, basis, &proof).is_err());
    let mut redirected = statement.clone();
    redirected.outputs[0] = sealed(&[&paid], &bob).remove(0);
    assert!(verify(&redirected, basis, &proof).is_err());
    let terms = IssuanceTerms {
        asset_id: GOLD,
        amount: 100,
    };
    assert!(verify(&statement, Basis::Issue(&terms), &proof).is_err());

    for index in (0..proof.len()).step_by(proof.len() / 61) {
        let mut damaged = proof.clone();
        damaged[index] ^= 0x10;
        assert!(verify(&statement, basis, &damaged).is_err(), "byte {index}");
    }
}

#[test]
fn transfer_needs_the_owner_the_listed_note_and_equal_value() {
    let (alice, bob, carol) = (Party::new(), Party::new(), Party::new());
    let mine = alice.note(GOLD, 70);
    let theirs = bob.note(GOLD, 70);
    let unlisted = alice.note(GOLD, 70);
    let listed = window(8, &[&theirs, &mine, &bob.note(GOLD, 9)]);
    let honest = [input(&mine, &alice.key, 9)];
    let paid = carol.note(GOLD, 70);
    let statement = transfer(&listed, &honest, &[&paid], &carol);
    let basis = Basis::Transfer(&listed);
    let attempt = |inputs: &[SpentNote<'_>]| prove(&statement, basis, inputs, &[&paid]);
    verify(&statement, basis, &attempt(&honest).unwrap()).unwrap();

    assert_unchecked_prover_is_the_prover(&statement, basis, &honest, &[&paid]);
    let unprovable = |inputs: &[SpentNote<'_>], why: &str| {
        assert_unprovable(&statement, basis, inputs, &[&paid], why)
    };
    unprovable(
        &[input(&mine, &bob.key, 9)],
        "a key that does not own the note",
    );
    unprovable(
        &[input(&mine, &alice.key, 8)],
        "another position of the window",
    );
    unprovable(
        &[input(&mine, &alice.key, 10)],
        "another position of the window",
    );
    for outside in [7, 11, u64::MAX] {
        assert!(attempt(&[input(&mine, &alice.key, outside)])
            .unwrap_err()
            .contains("outside the membership window"));
    }
    for offset in ASSET.into_iter().chain(VALUE_SALT_SECRET) {
        let changed = altered(&mine, offset);
        unprovable(
            &[input(&changed, &alice.key, 9)],
            &format!("input byte {offset} changed"),
        );
    }
    for offset in VALUE_SALT_SECRET.into_iter().chain(OWNER) {
        assert_unprovable(
            &statement,
            basis,
            &honest,
            &[&altered(&paid, offset)],
            &format!("output byte {offset} changed"),
        );
    }
    // The owner of a spent note is derived from the spending key and an output's asset is
    // the one spent, so those bytes of the witness are never read.
    let unread = (altered(&mine, OWNER[0]), altered(&paid, ASSET[0]));
    let proof = prove(
        &statement,
        basis,
        &[input(&unread.0, &alice.key, 9)],
        &[&unread.1],
    )
    .unwrap();
    verify(&statement, basis, &proof).unwrap();
    assert!(attempt(&[]).is_err());
    assert!(attempt(&[input(&mine, &alice.key, 9), input(&mine, &alice.key, 9)]).is_err());

    // A note that is not in the window cannot be spent, even by its owner.
    let forged = transfer(
        &listed,
        &[input(&unlisted, &alice.key, 9)],
        &[&paid],
        &carol,
    );
    for position in 8..11 {
        assert_unprovable(
            &forged,
            basis,
            &[input(&unlisted, &alice.key, position)],
            &[&paid],
            "the spent note is not listed",
        );
    }

    // Value and asset are conserved.
    for (outputs, why) in [
        (vec![carol.note(GOLD, 71)], "creates more than it spends"),
        (vec![carol.note(GOLD, 69)], "creates less than it spends"),
        (vec![carol.note(SILVER, 70)], "creates another asset"),
        (
            vec![carol.note(GOLD, 35), carol.note(SILVER, 35)],
            "creates two assets",
        ),
        (
            vec![carol.note(GOLD, u64::MAX), carol.note(GOLD, 71)],
            "wraps around 2^64",
        ),
    ] {
        let outputs: Vec<_> = outputs.iter().collect();
        let statement = transfer(&listed, &honest, &outputs, &carol);
        assert_unprovable(&statement, basis, &honest, &outputs, why);
    }

    // A note has one nullifier, whatever it is spent into.
    let again = transfer(&listed, &honest, &[&carol.note(GOLD, 70)], &carol);
    assert_eq!(again.nullifiers, statement.nullifiers);
    assert_ne!(again.digest().unwrap(), statement.digest().unwrap());
    let twice = transfer(
        &listed,
        &[input(&mine, &alice.key, 9), input(&mine, &alice.key, 9)],
        &[&carol.note(GOLD, 140)],
        &carol,
    );
    assert!(twice
        .validate_syntax()
        .unwrap_err()
        .contains("duplicate PQC nullifier"));
    // Nothing is proved or verified for such a statement: no relation is built for it.
    for refusal in [
        require_provable(&twice, basis),
        proof_len(&twice, basis).map(drop),
        verify(&twice, basis, &attempt(&honest).unwrap()),
    ] {
        assert!(refusal.unwrap_err().contains("duplicate PQC nullifier"));
    }
}

#[test]
fn a_spent_note_is_named_by_its_own_nullifier() {
    let (alice, bob, carol) = (Party::new(), Party::new(), Party::new());
    let mine = alice.note(GOLD, 70);
    let listed = window(8, &[&bob.note(GOLD, 70), &mine, &bob.note(GOLD, 9)]);
    let honest = [input(&mine, &alice.key, 9)];
    let paid = carol.note(GOLD, 70);
    let statement = transfer(&listed, &honest, &[&paid], &carol);
    let basis = Basis::Transfer(&listed);
    assert_unchecked_prover_is_the_prover(&statement, basis, &honest, &[&paid]);

    // Everything is as in the honest transfer except the nullifier that is published. If
    // such a statement could be proved, a note could be spent again under a fresh name each
    // time, and a list of spent nullifiers would never catch it.
    let elsewhere = alice.note(GOLD, 70);
    for (nullifier, why) in [
        (Digest512::from_bytes([7; 64]), "an arbitrary nullifier"),
        (
            elsewhere.nullifier(&policy(), &alice.key).unwrap(),
            "the nullifier of another note of the same owner",
        ),
    ] {
        let mut renamed = statement.clone();
        renamed.nullifiers[0] = nullifier;
        assert_unprovable(&renamed, basis, &honest, &[&paid], why);
    }
}

#[test]
fn a_note_is_not_spent_with_a_key_that_does_not_own_it() {
    let (alice, bob, carol) = (Party::new(), Party::new(), Party::new());
    let mine = alice.note(GOLD, 70);
    let listed = window(8, &[&bob.note(GOLD, 70), &mine, &bob.note(GOLD, 9)]);
    let paid = carol.note(GOLD, 70);
    let basis = Basis::Transfer(&listed);

    // Bob knows the whole opening of Alice's note, as the sender of a note does, but not her
    // key. The wallet names no nullifier for him, so the one his key would give is built
    // here by hand. With it every published value agrees with what he proves from, and all
    // that stands in his way is that the owner of a spent note is derived from the key.
    assert!(mine.nullifier(&policy(), &bob.key).is_err());
    let mut body = Zeroizing::new([0u8; 192]);
    body[..64].copy_from_slice(mine.commitment(&policy()).unwrap().as_bytes());
    body[64..128].copy_from_slice(&mine.bytes[OPENING_NULLIFIER_SECRET]);
    body[128..].copy_from_slice(&bob.key.secret[..]);
    let under_bob = identity(NULLIFIER_DOMAIN, &policy(), &body[..]).unwrap();
    let mut stolen = transfer(&listed, &[input(&mine, &alice.key, 9)], &[&paid], &carol);
    assert_ne!(stolen.nullifiers[0], under_bob);
    stolen.nullifiers[0] = under_bob;
    assert_unprovable(
        &stolen,
        basis,
        &[input(&mine, &bob.key, 9)],
        &[&paid],
        "a key that does not own the note, with the nullifier that key gives",
    );
}

#[test]
fn spent_values_are_added_without_wrapping() {
    let (alice, carol) = (Party::new(), Party::new());
    // Notes worth 2^64 + 70 together cannot be issued on a ledger whose supply is a u64, but
    // the relation does not lean on that: what is spent is added exactly, like what is made.
    let (big, rest) = (alice.note(GOLD, u64::MAX), alice.note(GOLD, 71));
    let listed = window(0, &[&big, &rest]);
    let inputs = [input(&big, &alice.key, 0), input(&rest, &alice.key, 1)];
    let paid = carol.note(GOLD, 70);
    let statement = transfer(&listed, &inputs, &[&paid], &carol);
    assert_unprovable(
        &statement,
        Basis::Transfer(&listed),
        &inputs,
        &[&paid],
        "2^64 + 70 spent is not 70 made",
    );
}

#[test]
fn a_drafted_transition_is_proved_and_read_by_its_recipients() {
    let (alice, bob) = (Party::new(), Party::new());
    let payee = |party: &Party| Recipient {
        owner: party.key.commitment(&policy()).unwrap(),
        delivery_key: party.delivery.public_key(),
    };
    let terms = IssuanceTerms {
        asset_id: GOLD,
        amount: 100,
    };
    let issued = draft_issue(
        &policy(),
        [1; 32],
        operation_id(),
        &terms,
        &[(100, &payee(&alice))],
        &mut OsRng,
    )
    .unwrap();
    let outputs: Vec<_> = issued.outputs.iter().collect();
    let basis = Basis::Issue(&terms);
    let proof = prove(&issued.statement, basis, &[], &outputs).unwrap();
    verify(&issued.statement, basis, &proof).unwrap();

    // Alice spends what she reads from the published statement, not what the issuer kept.
    let context = delivery_context(&policy(), &operation_id(), 0).unwrap();
    let held = issued.statement.outputs[0]
        .open(&policy(), &alice.delivery, &alice.key, &context)
        .unwrap();
    let listed = Window {
        start: 0,
        commitments: vec![issued.statement.outputs[0].commitment],
    };
    let spent = [input(&held, &alice.key, 0)];
    let second = Digest512::from_bytes([8; 64]);
    let moved = draft_transfer(
        &policy(),
        [2; 32],
        second,
        &listed,
        &spent,
        &[(64, &payee(&bob)), (36, &payee(&alice))],
        &mut OsRng,
    )
    .unwrap();
    let outputs: Vec<_> = moved.outputs.iter().collect();
    let basis = Basis::Transfer(&listed);
    let proof = prove(&moved.statement, basis, &spent, &outputs).unwrap();
    verify(&moved.statement, basis, &proof).unwrap();
    for (index, (party, value)) in [(&bob, 64), (&alice, 36)].into_iter().enumerate() {
        let context = delivery_context(&policy(), &second, index as u32).unwrap();
        let received = moved.statement.outputs[index]
            .open(&policy(), &party.delivery, &party.key, &context)
            .unwrap();
        assert_eq!((received.asset_id(), received.value()), (GOLD, value));
    }
    assert!(draft_transfer(&policy(), [2; 32], second, &listed, &[], &[], &mut OsRng).is_err());
}

/// Whether a statement has a relation, asked both ways: by `proof_len`, which sizes the
/// circuit, and by `require_provable`, which builds none. The two must agree.
pub(in crate::pqc_notes) fn relation(
    statement: &TransitionStatement,
    basis: Basis<'_>,
) -> Result<(), String> {
    let answer = require_provable(statement, basis);
    assert_eq!(answer, proof_len(statement, basis).map(drop));
    answer
}

#[test]
fn a_claim_has_no_relation() {
    let alice = Party::new();
    let note = alice.note(GOLD, 5);
    let terms = IssuanceTerms {
        asset_id: GOLD,
        amount: 5,
    };
    let listed = window(0, &[&note]);
    let mut statement = issuance(&terms, &[&note], &alice);
    statement.operation = Operation::Claim {
        claim_id: Digest512::from_bytes([4; 64]),
    };
    relation(&issuance(&terms, &[&note], &alice), Basis::Issue(&terms)).unwrap();
    for basis in [Basis::Issue(&terms), Basis::Transfer(&listed)] {
        assert!(relation(&statement, basis)
            .unwrap_err()
            .contains("no proved relation"));
    }
    let mut empty = issuance(&terms, &[&note], &alice);
    empty.outputs.clear();
    assert!(relation(&empty, Basis::Issue(&terms)).is_err());
    let mut spending = issuance(&terms, &[&note], &alice);
    spending.nullifiers.push(Digest512::from_bytes([5; 64]));
    assert!(relation(&spending, Basis::Issue(&terms)).is_err());
    let mut large = Window::empty();
    large.commitments = vec![Digest512::from_bytes([6; 64]); MAX_WINDOW_NOTES + 1];
    assert!(large.root(&policy()).is_err());
    assert_eq!(NOTE_OPENING_BYTES, OPENING_OWNER.end);
}

/// One compression of SHA-512 is 57,947 multiplication gates when its state is secret.
pub(in crate::pqc_notes) const BLOCK: usize = 57_947;

/// SHA-512 blocks that an identity hashes over secret data, if its body has `body` bytes
/// of which the first `public` are public. A block whose bytes are all public costs
/// nothing.
pub(in crate::pqc_notes) fn hashed(domain: &[u8], body: usize, public: usize) -> usize {
    let encoding = policy_encoding(&policy()).unwrap();
    let prefix = identity_prefix(domain, &encoding, body).len();
    (prefix + body + 17).div_ceil(128) - (prefix + public) / 128
}

/// SHA-512 blocks a transition hashes over secret data, counted from the wallet's own
/// preimage lengths: a spend hashes its key, its opening and its nullifier; an output
/// hashes its opening. An issuance publishes its asset, which is the start of every
/// opening.
fn blocks(inputs: usize, outputs: usize) -> usize {
    let public_asset = if inputs == 0 { OPENING_ASSET.len() } else { 0 };
    let opening = hashed(OPENING_DOMAIN, NOTE_OPENING_BYTES, public_asset);
    let delivery = hashed(DELIVERY_SECRET_DOMAIN, 224, 0) + 4 + hashed(DELIVERY_TAG_DOMAIN, 288, 0);
    inputs * (hashed(SPENDING_KEY_DOMAIN, 64, 0) + opening + hashed(NULLIFIER_DOMAIN, 192, 0))
        + outputs * (opening + delivery)
}

#[test]
fn verifiable_opening_and_delivery_tag_tampering_are_rejected_by_voleith() {
    let carol = Party::new();
    let other = Party::new();
    let output = carol.note(GOLD, 50);
    let terms = IssuanceTerms {
        asset_id: GOLD,
        amount: 50,
    };
    let statement = issuance(&terms, &[&output], &carol);
    let proof = prove(&statement, Basis::Issue(&terms), &[], &[&output]).unwrap();
    verify(&statement, Basis::Issue(&terms), &proof).unwrap();

    // 1. Flip 1 bit in verifiable_opening.masked_opening -> proof must fail
    let mut bad_masked = statement.clone();
    bad_masked.outputs[0]
        .verifiable_opening
        .as_mut()
        .unwrap()
        .masked_opening[0] ^= 1;
    let fake_proof = prove_unchecked(&bad_masked, Basis::Issue(&terms), &[], &[&output]).unwrap();
    assert!(verify(&bad_masked, Basis::Issue(&terms), &fake_proof).is_err());

    // 2. Flip 1 bit in verifiable_opening.delivery_tag -> proof must fail
    let mut bad_tag = statement.clone();
    let mut tag = *bad_tag.outputs[0]
        .verifiable_opening
        .as_ref()
        .unwrap()
        .delivery_tag
        .as_bytes();
    tag[0] ^= 1;
    bad_tag.outputs[0]
        .verifiable_opening
        .as_mut()
        .unwrap()
        .delivery_tag = Digest512::from_bytes(tag);
    let fake_proof = prove_unchecked(&bad_tag, Basis::Issue(&terms), &[], &[&output]).unwrap();
    assert!(verify(&bad_tag, Basis::Issue(&terms), &fake_proof).is_err());

    // 3. Mismatched delivery_key witness (sealed to other, witnessed for carol) -> fails
    let wrong_sealed = issuance(&terms, &[&output], &other);
    assert!(prove(&wrong_sealed, Basis::Issue(&terms), &[], &[&output]).is_err());
    let fake_proof = prove_unchecked(&wrong_sealed, Basis::Issue(&terms), &[], &[&output]).unwrap();
    assert!(verify(&wrong_sealed, Basis::Issue(&terms), &fake_proof).is_err());
}

#[test]
fn circuits_are_as_large_as_their_hashes() {
    let (alice, carol) = (Party::new(), Party::new());
    let notes: Vec<_> = (0..2).map(|_| alice.note(GOLD, 50)).collect();
    let outputs: Vec<_> = (0..2).map(|_| carol.note(GOLD, 50)).collect();

    let terms = IssuanceTerms {
        asset_id: GOLD,
        amount: 50,
    };
    let statement = issuance(&terms, &[&outputs[0]], &carol);
    let issue = shape(&statement, Basis::Issue(&terms)).unwrap();
    // 8 (value) + 64 (salt) + 64 (nullifier_secret) + 64 (owner) + 64 (delivery_key_digest)
    assert_eq!(issue.secrets, 8 * (8 + 64 + 64 + 64 + 64));
    println!(
        "issue 0->1: {issue:?}, blocks {}, bytes {}",
        blocks(0, 1),
        proof_len(&statement, Basis::Issue(&terms)).unwrap()
    );
    assert!(issue.ands <= blocks(0, 1) * BLOCK + 4096);
    assert!(issue.ands >= blocks(0, 1) * BLOCK * 9 / 10);

    for (spent, created, window_notes) in [(1, 1, 1), (1, 2, 1), (2, 2, 2), (2, 2, 300)] {
        let fillers: Vec<_> = (notes.len()..window_notes)
            .map(|_| alice.note(GOLD, 1))
            .collect();
        let all: Vec<_> = notes.iter().chain(&fillers).take(window_notes).collect();
        let listed = window(0, &all);
        let inputs: Vec<_> = (0..spent)
            .map(|index| SpentNote {
                opening: &notes[index],
                spending_key: &alice.key,
                position: index as u64,
            })
            .collect();
        let total = 50 * spent as u64;
        let made: Vec<_> = match created {
            1 => vec![carol.note(GOLD, total)],
            _ => vec![carol.note(GOLD, total - 1), carol.note(GOLD, 1)],
        };
        let made: Vec<_> = made.iter().collect();
        let statement = transfer(&listed, &inputs, &made, &carol);
        let size = shape(&statement, Basis::Transfer(&listed)).unwrap();
        let position_bits = window_notes.next_power_of_two().trailing_zeros() as usize;
        assert_eq!(
            size.secrets,
            256 + spent * (8 * (8 + 64 + 64 + 64) + position_bits) + created * 8 * 264
        );
        let hashing = blocks(spent, created) * BLOCK;
        let selecting = spent * ((1 << position_bits) - 2 * usize::from(position_bits > 0));
        println!(
            "transfer {spent}->{created} among {window_notes}: {size:?}, blocks {}, \
             bytes {}",
            blocks(spent, created),
            proof_len(&statement, Basis::Transfer(&listed)).unwrap()
        );
        assert!(size.ands <= hashing + selecting + 4096 * (spent + created));
        assert!(size.ands >= hashing * 9 / 10 + selecting);
    }
}
