//! The pieces against what they must equal, then whole proofs from shared witnesses.

use rand_core::RngCore;
use sha3::digest::XofReader;
use sha3::Shake256Reader;

use super::access::{Points, Structure};
use super::committer::Committer;
use super::netlist::{Gate, Netlist};
use super::{check, evaluate, inputs, keys, prove, run, share, Access, Party, Traffic};
use crate::circuit::Relation;
use crate::field::Gf;
use crate::layout::Layout;
use crate::tests::{preimage, toy, ToyWitness};
use crate::xof::{Domain, Xof};
use crate::{joint_proof_len, prover, verify_joint, Error, Level};

const fn access(parties: usize, threshold: usize) -> Access {
    Access { parties, threshold }
}

const ACCESSES: [Access; 4] = [access(3, 1), access(4, 1), access(5, 2), access(7, 2)];
const SEVEN: Access = ACCESSES[3];

/// Repeatable randomness.
struct TestRng(Shake256Reader);

fn rng(label: &[u8]) -> TestRng {
    TestRng(
        Xof::new(Domain::Seeds)
            .absorb(b"shared tests")
            .absorb(label)
            .reader(),
    )
}

impl RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.0.read(&mut bytes);
        u32::from_le_bytes(bytes)
    }
    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.0.read(&mut bytes);
        u64::from_le_bytes(bytes)
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        self.0.read(out);
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0.read(out);
        Ok(())
    }
}

/// Shares a witness that the test knows, as a dealer would.
fn dealt<R: Relation>(
    access: Access,
    relation: &R,
    witness: &R::Witness,
    label: &[u8],
) -> Vec<Party> {
    let mut rng = rng(label);
    let bits = inputs(relation, witness).unwrap();
    let shares = share(access, &bits, &mut rng).unwrap();
    let all_keys = keys(access, &mut rng).unwrap();
    shares
        .into_iter()
        .zip(all_keys)
        .map(|(inputs, keys)| {
            let mut entropy = [0u8; 64];
            rng.fill_bytes(&mut entropy);
            Party {
                keys,
                inputs,
                entropy,
            }
        })
        .collect()
}

fn unpacked(bits: &[u8], count: usize) -> Vec<bool> {
    (0..count)
        .map(|index| bits[index / 8] >> (index % 8) & 1 == 1)
        .collect()
}

#[test]
fn who_holds_and_who_computes_what() {
    for access in ACCESSES {
        let structure = Structure::new(access).unwrap();
        let count = structure.sets.len();
        for (component, set) in structure.sets.iter().enumerate() {
            assert_eq!(set.count_ones() as usize, access.threshold);
            for party in 0..structure.parties {
                assert_eq!(
                    structure.held[party] >> component & 1 == 1,
                    set >> party & 1 == 0,
                    "{access:?}: a component is held exactly outside its set"
                );
            }
            for holder in structure.holders(component) {
                assert_eq!(
                    structure.pseudorandom[component] >> holder & 1 == 1,
                    structure.open[holder] != component
                );
                assert_eq!(structure.held[holder] >> structure.open[holder] & 1, 1);
            }
        }
        for a in 0..count {
            for b in 0..count {
                let computing: Vec<usize> = (0..structure.parties)
                    .filter(|party| structure.products[*party][a] >> b & 1 == 1)
                    .collect();
                assert_eq!(computing.len(), 1, "{access:?}: {a} times {b}");
                let held = structure.held[computing[0]];
                assert!(held >> a & 1 == 1 && held >> b & 1 == 1);
            }
        }
        // Every component is owned by one prover, who holds it.
        assert_eq!(structure.owned.len(), access.provers());
        let owned: u32 = structure.owned.iter().map(|owned| owned.count_ones()).sum();
        assert_eq!(owned as usize, count);
        assert_eq!(
            structure.owned.iter().fold(0, |all, owned| all | owned),
            u64::MAX >> (64 - count)
        );
        for (prover, owned) in structure.owned.iter().enumerate() {
            assert_eq!(owned & !structure.held[prover], 0);
        }
    }
    // No threshold, a threshold of half or more, too many parties, too many components.
    for refused in [
        access(3, 0),
        access(2, 1),
        access(4, 2),
        access(17, 1),
        access(12, 5),
    ] {
        assert_eq!(
            Structure::new(refused).err(),
            Some(Error::Access),
            "{refused:?}"
        );
    }
}

#[test]
fn components_give_values_of_polynomials_that_multiply() {
    fn holds<const N: usize>(access: Access) {
        let structure = Structure::new(access).unwrap();
        let points = Points::<N>::new(&structure);
        let values = |components: u64| -> Vec<Gf<N>> {
            (0..structure.parties)
                .map(|party| {
                    (0..structure.sets.len())
                        .filter(|component| {
                            (components & structure.held[party]) >> component & 1 == 1
                        })
                        .fold(Gf::ZERO, |sum, component| {
                            sum ^ points.weights[party][component]
                        })
                })
                .collect()
        };
        let at_zero = |values: &[Gf<N>]| {
            values
                .iter()
                .zip(&points.at_zero)
                .fold(Gf::ZERO, |sum, (value, weight)| sum ^ (*value * *weight))
        };
        let bit = |components: u64| Gf::<N>::from_small(u64::from(components.count_ones() & 1));
        let all = u64::MAX >> (64 - structure.sets.len());
        let mut rng = rng(b"points");
        for _ in 0..40 {
            let (a, b) = (rng.next_u64() & all, rng.next_u64() & all);
            let (of_a, of_b) = (values(a), values(b));
            assert_eq!(at_zero(&of_a), bit(a));
            assert!(points.on_one_polynomial(&of_a));
            let product: Vec<Gf<N>> = of_a.iter().zip(&of_b).map(|(x, y)| *x * *y).collect();
            assert_eq!(at_zero(&product), bit(a) * bit(b));
            for party in [0, structure.parties - 1] {
                let mut altered = of_a.clone();
                altered[party] ^= Gf::ONE;
                assert!(
                    !points.on_one_polynomial(&altered),
                    "{access:?}: party {party}"
                );
            }
        }
    }
    for access in ACCESSES {
        holds::<2>(access);
        holds::<3>(access);
        holds::<4>(access);
    }
}

/// The committed bits when the gates are evaluated in the parties' order.
fn in_rounds(netlist: &Netlist, inputs: &[bool]) -> Vec<bool> {
    let mut wires = vec![false; netlist.gates.len()];
    let mut seen = vec![false; netlist.gates.len()];
    for round in 0..netlist.rounds() {
        assert_eq!(round == 0, netlist.products(round).is_empty());
        for gate in netlist.products(round).iter().chain(netlist.linear(round)) {
            let known = |wire: u32| {
                assert!(seen[wire as usize], "a gate comes after its inputs");
                wires[wire as usize]
            };
            let value = match netlist.gates[*gate as usize] {
                Gate::Secret => inputs[netlist.input(*gate)],
                Gate::Xor(a, b) => known(a) ^ known(b),
                Gate::Not(a) => !known(a),
                Gate::And(a, b) => known(a) & known(b),
            };
            wires[*gate as usize] = value;
            assert!(!seen[*gate as usize], "a gate comes once");
            seen[*gate as usize] = true;
        }
    }
    assert!(seen.iter().all(|seen| *seen), "every gate comes");
    netlist
        .committed
        .iter()
        .map(|gate| wires[*gate as usize])
        .collect()
}

#[test]
fn gates_taken_round_by_round_give_the_committed_bits() {
    fn agrees<R: Relation>(relation: &R, witness: &R::Witness) -> usize {
        let netlist = Netlist::record(relation).unwrap();
        let (size, bits, satisfied) = prover::evaluate(relation, witness).unwrap();
        assert!(satisfied);
        assert_eq!(netlist.shape, size);
        assert_eq!(netlist.committed.len(), size.committed());
        assert_eq!(netlist.inputs.len(), size.secrets);
        assert_eq!(
            in_rounds(&netlist, &inputs(relation, witness).unwrap()),
            unpacked(&bits, size.committed())
        );
        netlist.rounds()
    }
    let (relation, witness) = toy();
    // A 64-bit addition whose carries pass through every position, and a table lookup.
    assert!(agrees(&relation, &witness) > 64);
    let (relation, message) = preimage(200);
    assert!(agrees(&relation, &message) > 1_000);
}

#[test]
fn the_parties_components_add_up_to_the_committed_bits() {
    let (relation, witness) = toy();
    let (size, bits, _) = prover::evaluate(&relation, &witness).unwrap();
    let expected = unpacked(&bits, size.committed());
    for access in ACCESSES {
        let structure = Structure::new(access).unwrap();
        let netlist = Netlist::record(&relation).unwrap();
        let parties = dealt(access, &relation, &witness, b"evaluate");
        let mut traffic = Traffic::default();
        let held = evaluate(&structure, &netlist, &parties, b"session", &mut traffic);
        // What the parties put into the components is drawn anew for every session.
        let mut again = Traffic::default();
        assert!(held == evaluate(&structure, &netlist, &parties, b"session", &mut again));
        assert_eq!(traffic, again);
        assert!(held != evaluate(&structure, &netlist, &parties, b"another", &mut again));
        for (position, bit) in expected.iter().enumerate() {
            let mut sum = false;
            for component in 0..structure.sets.len() {
                let mut holders = structure
                    .holders(component)
                    .map(|party| held[party][position] >> component & 1 == 1);
                let first = holders.next().unwrap();
                assert!(
                    holders.all(|other| other == first),
                    "{access:?}: holders differ"
                );
                sum ^= first;
            }
            assert_eq!(sum, *bit, "{access:?}: committed bit {position}");
            for (party, components) in held.iter().enumerate() {
                assert_eq!(components[position] & !structure.held[party], 0);
            }
        }
        assert_eq!(traffic.rounds, netlist.rounds() - 1);
        assert_eq!(traffic.public_bytes, 0);
        assert!(traffic.private_bytes >= (size.ands / 8) as u64);
    }
}

#[test]
fn parts_of_zero_add_up_to_zero() {
    for access in ACCESSES {
        let structure = Structure::new(access).unwrap();
        let all_keys = keys(access, &mut rng(b"zero")).unwrap();
        let parts = |context: [u8; 64]| -> Vec<(Gf<3>, Gf<3>)> {
            (0..access.parties)
                .map(|party| check::zero_shares::<3>(&structure, party, &all_keys[party], &context))
                .collect()
        };
        let first = parts([4u8; 64]);
        let sum = first.iter().fold((Gf::ZERO, Gf::ZERO), |sum, part| {
            (sum.0 ^ part.0, sum.1 ^ part.1)
        });
        assert_eq!(sum, (Gf::ZERO, Gf::ZERO), "{access:?}");
        for (part, other) in first.iter().zip(parts([5u8; 64])) {
            assert!(part.0 != Gf::ZERO && part.1 != Gf::ZERO && part.0 != part.1);
            assert!(part.0 != other.0 && part.1 != other.1);
        }
    }
}

#[test]
fn values_handed_out_for_the_tags_lie_on_polynomials_of_the_threshold_degree() {
    let structure = Structure::new(SEVEN).unwrap();
    let points = Points::<3>::new(&structure);
    let committed = 100;
    let layout = Layout::new(3, committed, SEVEN.provers());
    let salt = vec![7u8; layout.commitment()];
    let secret: Vec<u8> = (0..layout.repetitions() * layout.seed() + 64)
        .map(|index| index as u8)
        .collect();
    let prover = Committer::<3>::commit(&layout, &salt, 1, &secret, committed, SEVEN.threshold);
    let mut shares = vec![vec![Gf::<3>::ZERO; committed + 1]; SEVEN.parties];
    for (party, shares) in shares.iter_mut().enumerate() {
        prover.add_shares(party, shares);
    }
    for position in 0..=committed {
        let values: Vec<Gf<3>> = shares.iter().map(|shares| shares[position]).collect();
        assert!(points.on_one_polynomial(&values), "position {position}");
        let at_zero = values
            .iter()
            .zip(&points.at_zero)
            .fold(Gf::ZERO, |sum, (value, weight)| sum ^ (*value * *weight));
        if position < committed {
            assert_eq!(at_zero, prover.tags[position], "position {position}");
        }
        // Two parties' values say nothing about the value at zero: they are not constant.
        assert!(values[0] != at_zero && values[1] != values[0]);
    }
    // What the parties publish for the test of the degrees is on one polynomial, and one
    // wrong value handed to one party takes it off.
    let challenge = [9u8; 64];
    let combined = |shares: &[Vec<Gf<3>>]| -> Vec<Gf<3>> {
        shares
            .iter()
            .map(|shares| check::combine(&challenge, shares))
            .collect()
    };
    assert!(points.on_one_polynomial(&combined(&shares)));
    for (party, position) in [(0, 0), (6, 57), (3, committed)] {
        let mut wrong = shares.clone();
        wrong[party][position] ^= Gf::ONE;
        assert!(
            !points.on_one_polynomial(&combined(&wrong)),
            "party {party}, position {position}"
        );
    }
}

#[test]
fn a_shared_witness_gives_a_proof_that_verifies() {
    let (relation, witness) = toy();
    for (level, access) in [
        (Level::L128, ACCESSES[0]),
        (Level::L192, ACCESSES[0]),
        (Level::L192, ACCESSES[1]),
        (Level::L192, ACCESSES[2]),
        (Level::L192, SEVEN),
        (Level::L256, ACCESSES[2]),
    ] {
        let what = format!("{level:?}, {access:?}");
        let parties = dealt(access, &relation, &witness, b"proof");
        let (proof, traffic) = prove(level, access, &relation, &parties).expect(&what);
        let provers = access.provers();
        assert_eq!(
            proof.len(),
            joint_proof_len(level, provers, &relation).unwrap()
        );
        verify_joint(level, provers, &relation, &proof).expect(&what);
        assert!(
            matches!(
                verify_joint(level, provers + 1, &relation, &proof),
                Err(Error::Malformed { .. })
            ),
            "{what}"
        );
        // The same shares and keys with the same entropy give the same proof; other
        // shares, keys and entropy give another one.
        assert_eq!(prove(level, access, &relation, &parties).unwrap().0, proof);
        let others = dealt(access, &relation, &witness, b"again");
        let (again, _) = prove(level, access, &relation, &others).expect(&what);
        assert_ne!(proof, again);
        verify_joint(level, provers, &relation, &again).expect(&what);
        assert!(traffic.rounds > 64 && traffic.private_bytes > 0, "{what}");
        assert!(traffic.public_bytes > proof.len() as u64, "{what}");
    }
}

#[test]
fn a_shared_sha512_preimage_gives_a_proof_that_verifies() {
    let (relation, message) = preimage(64);
    let parties = dealt(SEVEN, &relation, &message, b"sha512");
    let (proof, _) = prove(Level::L192, SEVEN, &relation, &parties).unwrap();
    verify_joint(Level::L192, SEVEN.provers(), &relation, &proof).unwrap();
    let mut other = preimage(64).0;
    other.digest[0] ^= 1;
    assert_eq!(
        verify_joint(Level::L192, SEVEN.provers(), &other, &proof),
        Err(Error::Rejected)
    );
}

#[test]
fn shares_of_a_false_witness_give_no_proof() {
    let (relation, honest) = toy();
    let wrong_sum = ToyWitness {
        y: honest.y + 1,
        ..toy().1
    };
    let wrong_entry = ToyWitness {
        position: 2,
        ..toy().1
    };
    for (what, witness) in [("sum", wrong_sum), ("entry", wrong_entry)] {
        let parties = dealt(SEVEN, &relation, &witness, b"false");
        assert_eq!(
            prove(Level::L192, SEVEN, &relation, &parties).err(),
            Some(Error::Unsatisfied),
            "{what}"
        );
        // What the parties would have published is refused by the verifier.
        let (proof, _) = run::<3, _>(SEVEN, &relation, &parties, None).unwrap();
        assert_eq!(
            verify_joint(Level::L192, SEVEN.provers(), &relation, &proof),
            Err(Error::Rejected),
            "{what}"
        );
    }
    // The honest witness through the same path does verify.
    let parties = dealt(SEVEN, &relation, &honest, b"false");
    let (proof, _) = run::<3, _>(SEVEN, &relation, &parties, None).unwrap();
    verify_joint(Level::L192, SEVEN.provers(), &relation, &proof).unwrap();
}

#[test]
fn a_prover_that_hands_out_a_wrong_value_is_stopped() {
    let (relation, witness) = toy();
    let size = crate::shape(&relation).unwrap();
    let parties = dealt(SEVEN, &relation, &witness, b"wrong value");
    for fault in [
        (0, 0),
        (4, 130),
        (6, size.committed() - 1),
        (2, size.committed()),
    ] {
        assert_eq!(
            run::<3, _>(SEVEN, &relation, &parties, Some(fault)).err(),
            Some(Error::Disagreement),
            "party {}, value {}",
            fault.0,
            fault.1
        );
    }
    run::<3, _>(SEVEN, &relation, &parties, None).unwrap();
}

#[test]
fn holders_that_differ_about_a_component_are_stopped() {
    let (relation, witness) = toy();
    let structure = Structure::new(SEVEN).unwrap();
    for component in [0usize, 5, 20] {
        for holder in [
            structure.holders(component).next().unwrap(),
            structure.holders(component).last().unwrap(),
        ] {
            let mut parties = dealt(SEVEN, &relation, &witness, b"differ");
            parties[holder].inputs[17] ^= 1 << component;
            assert_eq!(
                prove(Level::L192, SEVEN, &relation, &parties).err(),
                Some(Error::Disagreement),
                "component {component}, party {holder}"
            );
        }
    }
    // A change that all holders make is another witness: nothing to disagree about, and
    // no proof.
    let mut parties = dealt(SEVEN, &relation, &witness, b"differ");
    for holder in structure.holders(5) {
        parties[holder].inputs[17] ^= 1 << 5;
    }
    assert_eq!(
        prove(Level::L192, SEVEN, &relation, &parties).err(),
        Some(Error::Unsatisfied)
    );
}

#[test]
fn what_a_party_brings_must_fit_the_access_and_the_relation() {
    let (relation, witness) = toy();
    let structure = Structure::new(SEVEN).unwrap();
    let attempt = |change: &dyn Fn(&mut Vec<Party>)| {
        let mut parties = dealt(SEVEN, &relation, &witness, b"fit");
        change(&mut parties);
        prove(Level::L192, SEVEN, &relation, &parties).err()
    };
    assert_eq!(attempt(&|_| {}), None);
    assert_eq!(attempt(&|parties| parties.truncate(6)), Some(Error::Access));
    // A key for a component the party does not hold, a missing key, a component of an
    // input that the party does not hold.
    let foreign = (!structure.held[0]).trailing_zeros() as usize;
    assert_eq!(
        attempt(&|parties| parties[0].keys[foreign] = Some([1u8; 32])),
        Some(Error::Access)
    );
    let own = structure.held[0].trailing_zeros() as usize;
    assert_eq!(
        attempt(&|parties| parties[0].keys[own] = None),
        Some(Error::Access)
    );
    assert_eq!(
        attempt(&|parties| parties[0].inputs[3] |= 1 << foreign),
        Some(Error::Access)
    );
    assert_eq!(
        attempt(&|parties| parties[4].inputs.truncate(100)),
        Some(Error::MissingWitness)
    );
    assert_eq!(
        attempt(&|parties| parties[4].inputs.push(0)),
        Some(Error::MissingWitness)
    );
}
