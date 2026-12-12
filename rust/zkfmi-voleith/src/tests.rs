//! End-to-end checks: known answers, round trips, altered proofs, and proofs of false
//! statements.

use sha2::{Digest, Sha512};

use crate::circuit::{Circuit, Core, Relation};
use crate::gadgets::{arith, bytes, select, sha512::sha512};
use crate::layout::Layout;
use crate::{
    check, joint_proof_len, proof_len, prove_with_entropy, prover, shape, verify, verify_joint,
    Error, Level,
};

const LEVELS: [Level; 3] = [Level::L128, Level::L192, Level::L256];
const ENTROPY: [u8; 64] = [0x5a; 64];

/// "I know a message of `len` bytes with this SHA-512 digest."
pub(crate) struct Preimage {
    pub len: usize,
    pub digest: [u8; 64],
}

impl Relation for Preimage {
    type Witness = Vec<u8>;
    fn statement(&self) -> Vec<u8> {
        [&(self.len as u64).to_le_bytes()[..], &self.digest].concat()
    }
    fn synthesize<C: Core>(&self, circuit: &mut Circuit<C>, witness: Option<&Vec<u8>>) {
        let message = bytes::secret(circuit, self.len, witness.map(Vec::as_slice));
        let digest = sha512(circuit, &message);
        bytes::assert_equal(circuit, &digest, &bytes::constant(&self.digest));
    }
}

pub(crate) fn preimage(len: usize) -> (Preimage, Vec<u8>) {
    let message: Vec<u8> = (0..len).map(|i| (i * 131 + 17) as u8).collect();
    let digest = Sha512::digest(&message).into();
    (Preimage { len, digest }, message)
}

/// "I know x and y with x + y = total (no wrapping) and x at a hidden position of the table."
pub(crate) struct Toy {
    pub total: u128,
    pub table: Vec<u8>,
}

pub(crate) struct ToyWitness {
    pub x: u64,
    pub y: u64,
    pub position: u8,
}

impl Relation for Toy {
    type Witness = ToyWitness;
    fn statement(&self) -> Vec<u8> {
        [&self.total.to_le_bytes()[..], &self.table].concat()
    }
    fn synthesize<C: Core>(&self, circuit: &mut Circuit<C>, witness: Option<&ToyWitness>) {
        let x = bytes::secret(
            circuit,
            8,
            witness.map(|w| w.x.to_be_bytes()).as_ref().map(|b| &b[..]),
        );
        let y = bytes::secret(
            circuit,
            8,
            witness.map(|w| w.y.to_be_bytes()).as_ref().map(|b| &b[..]),
        );
        let position: Vec<_> = (0..3)
            .map(|bit| circuit.secret(witness.map(|w| w.position >> bit & 1 == 1)))
            .collect();
        let total = arith::sum(
            circuit,
            &[arith::from_be_bytes(&x), arith::from_be_bytes(&y)],
        );
        arith::assert_equal(circuit, &total, &arith::constant(self.total, 65));
        let wires = select::one_hot(circuit, &position);
        let entry = select::read(circuit, &wires, &self.table, 8);
        bytes::assert_equal(circuit, &entry, &x);
    }
}

pub(crate) fn toy() -> (Toy, ToyWitness) {
    let x = 0xfedc_ba98_7654_3210u64;
    let y = 0x8000_0000_0000_0001u64;
    let mut table = Vec::new();
    for entry in 0..6u64 {
        table.extend(
            (if entry == 5 {
                x
            } else {
                entry * 0x0101_0101_0101_0101 + 3
            })
            .to_be_bytes(),
        );
    }
    (
        Toy {
            total: u128::from(x) + u128::from(y),
            table,
        },
        ToyWitness { x, y, position: 5 },
    )
}

#[test]
fn sha512_circuit_matches_the_reference_at_every_padding_boundary() {
    for len in [
        0usize, 1, 3, 55, 111, 112, 113, 127, 128, 129, 200, 239, 240, 241, 300,
    ] {
        let (relation, message) = preimage(len);
        check(&relation, &message).unwrap_or_else(|error| panic!("length {len}: {error}"));
        let mut wrong = Preimage {
            len,
            digest: relation.digest,
        };
        wrong.digest[63] ^= 1;
        assert_eq!(
            check(&wrong, &message),
            Err(Error::Unsatisfied),
            "length {len}"
        );
        let mut other = message.clone();
        if let Some(first) = other.first_mut() {
            *first ^= 0x80;
            assert_eq!(
                check(&relation, &other),
                Err(Error::Unsatisfied),
                "length {len}"
            );
        }
    }
}

#[test]
fn a_compression_of_a_secret_state_and_message_costs_57947_gates() {
    // Messages of 111, 239 and 367 bytes fill one, two and three blocks. The block that the
    // third adds has a secret state and a secret message, which is the general case. It costs
    // as many gates as the Bristol-fashion SHA-512 circuit has AND gates; that circuit also
    // maps a block and a chaining state to the next state. A first block starts from the
    // public initial state, so some of its gates fold.
    let [one, two, three] = [111, 239, 367].map(|len| shape(&preimage(len).0).unwrap());
    assert_eq!(three.ands - two.ands, 57_947);
    assert_eq!(one.ands, 56_935);
    assert_eq!(one.secrets, 8 * 111);
    assert_eq!(one.assertions, 512);
}

#[test]
fn a_witness_of_the_wrong_length_is_reported_not_trimmed() {
    let (relation, mut message) = preimage(40);
    message.push(0);
    assert_eq!(check(&relation, &message), Err(Error::MissingWitness));
    message.truncate(39);
    assert_eq!(check(&relation, &message), Err(Error::MissingWitness));
}

#[test]
fn toy_relation_round_trips_at_every_level() {
    let (relation, witness) = toy();
    let size = shape(&relation).unwrap();
    assert_eq!(size.secrets, 131);
    assert_eq!(size.ands, 64 + 6);
    for level in LEVELS {
        let proof = prove_with_entropy(level, &relation, &witness, &ENTROPY).unwrap();
        assert_eq!(proof.len(), proof_len(level, &relation).unwrap());
        verify(level, &relation, &proof).unwrap();
        // The same inputs give the same proof; fresh entropy gives another one.
        assert_eq!(
            proof,
            prove_with_entropy(level, &relation, &witness, &ENTROPY).unwrap()
        );
        let again = prove_with_entropy(level, &relation, &witness, &[0x33; 64]).unwrap();
        assert_ne!(proof, again);
        verify(level, &relation, &again).unwrap();
    }
}

#[test]
fn a_false_witness_is_refused_by_the_prover() {
    let (relation, mut witness) = toy();
    witness.y += 1;
    assert_eq!(
        prove_with_entropy(Level::L192, &relation, &witness, &ENTROPY),
        Err(Error::Unsatisfied)
    );
    let (relation, mut witness) = toy();
    witness.position = 4;
    assert_eq!(
        prove_with_entropy(Level::L192, &relation, &witness, &ENTROPY),
        Err(Error::Unsatisfied)
    );
}

#[test]
fn every_part_of_a_proof_is_checked() {
    let (relation, witness) = toy();
    for level in LEVELS {
        let proof = prove_with_entropy(level, &relation, &witness, &ENTROPY).unwrap();
        // Region boundaries of the layout, and a walk through the whole proof.
        let layout = Layout::new(level.limbs(), shape(&relation).unwrap().committed(), 1);
        let mut positions: Vec<usize> = (0..proof.len()).step_by(89).collect();
        let mut edge = 0;
        for size in [
            layout.commitment(),
            (layout.repetitions() - 1) * layout.position_bytes(),
            layout.image(),
            layout.witness_bytes(),
            layout.seed(),
            layout.repetitions() * layout.opening(),
            layout.seed(),
        ] {
            positions.extend([edge, edge + size - 1]);
            edge += size;
        }
        assert_eq!(edge, proof.len());
        for position in positions {
            for bit in [0, 7] {
                let mut altered = proof.clone();
                altered[position] ^= 1 << bit;
                assert_eq!(
                    verify(level, &relation, &altered),
                    Err(Error::Rejected),
                    "{level:?}: byte {position} bit {bit}"
                );
            }
        }
        let expected = proof.len();
        assert_eq!(
            verify(level, &relation, &proof[..expected - 1]),
            Err(Error::Malformed {
                expected,
                actual: expected - 1
            })
        );
        let mut longer = proof.clone();
        longer.push(0);
        assert_eq!(
            verify(level, &relation, &longer),
            Err(Error::Malformed {
                expected,
                actual: expected + 1
            })
        );
    }
}

#[test]
fn a_proof_is_bound_to_its_statement_and_level() {
    let (relation, witness) = toy();
    let proof = prove_with_entropy(Level::L192, &relation, &witness, &ENTROPY).unwrap();
    let mut other_total = toy().0;
    other_total.total += 1;
    assert_eq!(
        verify(Level::L192, &other_total, &proof),
        Err(Error::Rejected)
    );
    let mut other_table = toy().0;
    other_table.table[3] ^= 1;
    assert_eq!(
        verify(Level::L192, &other_table, &proof),
        Err(Error::Rejected)
    );
    assert!(matches!(
        verify(Level::L128, &relation, &proof),
        Err(Error::Malformed { .. })
    ));
    assert!(matches!(
        verify(Level::L256, &relation, &proof),
        Err(Error::Malformed { .. })
    ));
    // A proof of another level has another length, so the two refusals above come before
    // anything is hashed. The level and the size of the circuit are also in the first value
    // the transcript absorbs, next to the statement.
    let size = shape(&relation).unwrap();
    let bytes = relation.statement();
    let bound = crate::transcript::statement::<3>(&size, &bytes);
    assert_ne!(bound, crate::transcript::statement::<2>(&size, &bytes));
    assert_ne!(bound, crate::transcript::statement::<4>(&size, &bytes));
    let resized: [fn(&mut crate::circuit::Shape); 3] = [
        |size| size.secrets += 1,
        |size| size.ands += 1,
        |size| size.assertions += 1,
    ];
    for resize in resized {
        let mut other = size;
        resize(&mut other);
        assert_ne!(bound, crate::transcript::statement::<3>(&other, &bytes));
    }
}

/// Runs the honest prover on committed bits that do not satisfy the relation.
fn forged<const N: usize>(relation: &Toy, witness: &ToyWitness, flip: Option<usize>) -> Vec<u8> {
    let (size, mut bits, _) = prover::evaluate(relation, witness).unwrap();
    if let Some(index) = flip {
        bits[index / 8] ^= 1 << (index % 8);
    }
    prover::prove_committed::<N, Toy>(relation, witness, size, bits, &ENTROPY, 1).unwrap()
}

/// A proof in the form that `provers` parties publish together, made by one process that
/// holds all their secrets, from committed bits that may or may not satisfy the relation.
fn joint(
    level: Level,
    relation: &Toy,
    witness: &ToyWitness,
    flip: Option<usize>,
    provers: usize,
) -> Vec<u8> {
    let (size, mut bits, _) = prover::evaluate(relation, witness).unwrap();
    if let Some(index) = flip {
        bits[index / 8] ^= 1 << (index % 8);
    }
    let made = match level {
        Level::L128 => {
            prover::prove_committed::<2, Toy>(relation, witness, size, bits, &ENTROPY, provers)
        }
        Level::L192 => {
            prover::prove_committed::<3, Toy>(relation, witness, size, bits, &ENTROPY, provers)
        }
        Level::L256 => {
            prover::prove_committed::<4, Toy>(relation, witness, size, bits, &ENTROPY, provers)
        }
    };
    made.unwrap()
}

#[test]
fn a_joint_proof_verifies_for_its_number_of_provers_and_no_other() {
    let (relation, witness) = toy();
    for level in LEVELS {
        let single = proof_len(level, &relation).unwrap();
        let layout = Layout::new(level.limbs(), shape(&relation).unwrap().committed(), 1);
        let openings = layout.repetitions() * layout.opening();
        // One prover through this path is the ordinary proof, byte for byte.
        assert_eq!(
            joint(level, &relation, &witness, None, 1),
            prove_with_entropy(level, &relation, &witness, &ENTROPY).unwrap()
        );
        for provers in [2usize, 3, 4] {
            let proof = joint(level, &relation, &witness, None, provers);
            assert_eq!(proof.len(), single + (provers - 1) * openings);
            assert_eq!(
                proof.len(),
                joint_proof_len(level, provers, &relation).unwrap()
            );
            verify_joint(level, provers, &relation, &proof).unwrap();
            for other in [1, provers - 1, provers + 1] {
                if other != provers {
                    assert!(
                        matches!(
                            verify_joint(level, other, &relation, &proof),
                            Err(Error::Malformed { .. })
                        ),
                        "{level:?}: made by {provers}, verified for {other}"
                    );
                }
            }
        }
        assert_eq!(verify_joint(level, 0, &relation, &[]), Err(Error::Rejected));
        assert_eq!(joint_proof_len(level, 0, &relation), Err(Error::Rejected));
    }
}

#[test]
fn every_part_of_a_joint_proof_is_checked() {
    let (relation, witness) = toy();
    for (level, provers) in [(Level::L128, 2usize), (Level::L192, 3), (Level::L256, 2)] {
        let proof = joint(level, &relation, &witness, None, provers);
        let layout = Layout::new(level.limbs(), shape(&relation).unwrap().committed(), 1);
        let openings = layout.repetitions() * layout.opening();
        let first_opening = proof.len() - layout.seed() - provers * openings;
        let mut positions: Vec<usize> = (0..proof.len()).step_by(97).collect();
        // Both ends of every prover's openings, and every seed and leaf commitment of the
        // last prover's first and last tree.
        for prover in 0..provers {
            let start = first_opening + prover * openings;
            positions.extend([start, start + openings - 1]);
        }
        let last = first_opening + (provers - 1) * openings;
        positions.extend((last..last + layout.opening()).step_by(layout.seed()));
        positions.extend((last + openings - layout.opening()..last + openings).step_by(7));
        for position in positions {
            for bit in [0, 7] {
                let mut altered = proof.clone();
                altered[position] ^= 1 << bit;
                assert_eq!(
                    verify_joint(level, provers, &relation, &altered),
                    Err(Error::Rejected),
                    "{level:?}: byte {position} bit {bit}"
                );
            }
        }
        // The openings of two provers are not interchangeable.
        let mut swapped = proof.clone();
        let (a, b) = swapped[first_opening..].split_at_mut(openings);
        a.swap_with_slice(&mut b[..openings]);
        assert_eq!(
            verify_joint(level, provers, &relation, &swapped),
            Err(Error::Rejected),
            "{level:?}: swapped openings"
        );
    }
}

#[test]
fn joint_proofs_of_false_statements_do_not_verify() {
    let (relation, honest) = toy();
    let size = shape(&relation).unwrap();
    let wrong_sum = ToyWitness {
        y: honest.y + 1,
        ..toy().1
    };
    let wrong_entry = ToyWitness {
        position: 2,
        ..toy().1
    };
    for (level, provers) in [(Level::L128, 3usize), (Level::L192, 2), (Level::L192, 3)] {
        let refused = |proof: Vec<u8>, what: &str| {
            assert_eq!(
                verify_joint(level, provers, &relation, &proof),
                Err(Error::Rejected),
                "{level:?}, {provers} provers: {what}"
            );
        };
        refused(joint(level, &relation, &wrong_sum, None, provers), "sum");
        refused(
            joint(level, &relation, &wrong_entry, None, provers),
            "entry",
        );
        let step = if level == Level::L192 { 1 } else { 23 };
        for index in (0..size.committed()).step_by(step) {
            refused(
                joint(level, &relation, &honest, Some(index), provers),
                &format!("bit {index}"),
            );
        }
    }
}

#[test]
fn proofs_of_false_statements_do_not_verify() {
    let (relation, honest) = toy();
    let size = shape(&relation).unwrap();

    // An assertion fails: the sum is off by one, or the table entry is another one.
    let wrong_sum = ToyWitness {
        y: honest.y + 1,
        ..toy().1
    };
    let wrong_entry = ToyWitness {
        position: 2,
        ..toy().1
    };
    // A gate fails: one committed bit is flipped after the circuit was evaluated. Every
    // committed bit is tried at the level used in deployment.
    for level in LEVELS {
        let check = |proof: Vec<u8>, what: &str| {
            assert_eq!(
                verify(level, &relation, &proof),
                Err(Error::Rejected),
                "{level:?}: {what}"
            );
        };
        match level {
            Level::L128 => {
                check(forged::<2>(&relation, &wrong_sum, None), "sum");
                check(forged::<2>(&relation, &wrong_entry, None), "entry");
                check(forged::<2>(&relation, &honest, Some(150)), "gate");
            }
            Level::L192 => {
                check(forged::<3>(&relation, &wrong_sum, None), "sum");
                check(forged::<3>(&relation, &wrong_entry, None), "entry");
                for index in 0..size.committed() {
                    check(
                        forged::<3>(&relation, &honest, Some(index)),
                        &format!("bit {index}"),
                    );
                }
            }
            Level::L256 => {
                check(forged::<4>(&relation, &wrong_sum, None), "sum");
                check(forged::<4>(&relation, &wrong_entry, None), "entry");
                check(forged::<4>(&relation, &honest, Some(150)), "gate");
            }
        }
    }
    // The unaltered bits do verify through the same path, so the refusals above are about
    // the statement and not about the test's way of calling the prover.
    verify(
        Level::L192,
        &relation,
        &forged::<3>(&relation, &honest, None),
    )
    .unwrap();
}

#[test]
fn sha512_preimage_round_trips() {
    let (relation, message) = preimage(64);
    let proof = prove_with_entropy(Level::L192, &relation, &message, &ENTROPY).unwrap();
    assert_eq!(proof.len(), proof_len(Level::L192, &relation).unwrap());
    verify(Level::L192, &relation, &proof).unwrap();
    let mut other = Preimage {
        len: 64,
        digest: relation.digest,
    };
    other.digest[0] ^= 1;
    assert_eq!(verify(Level::L192, &other, &proof), Err(Error::Rejected));
}

/// Proof bytes for fixed inputs, as commit 83f307d produced them. A change here is a change
/// of the proof format or of the transcript, wanted or not.
const PINNED: [&str; 4] = [
    "3df21c888076edfabdf16241493cc272",
    "a95396fca7373522aa9c80fcdabd0ebc",
    "256a7c10a22143a3e860270b6f700afb",
    "f73b16846ca2181c5bc0689b6f3da62c",
];

#[test]
fn single_prover_proofs_are_pinned() {
    let (toy_relation, toy_witness) = toy();
    let (hash_relation, message) = preimage(200);
    let mut digests: Vec<String> = LEVELS
        .iter()
        .map(|level| prove_with_entropy(*level, &toy_relation, &toy_witness, &ENTROPY).unwrap())
        .map(|proof| hex::encode(&Sha512::digest(&proof)[..16]))
        .collect();
    let proof = prove_with_entropy(Level::L192, &hash_relation, &message, &ENTROPY).unwrap();
    digests.push(hex::encode(&Sha512::digest(&proof)[..16]));
    assert_eq!(digests, PINNED);
}
