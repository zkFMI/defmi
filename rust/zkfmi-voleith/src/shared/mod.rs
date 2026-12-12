//! Proofs about a witness that nobody holds.
//!
//! The witness is shared among `parties` parties so that any `threshold` of them together
//! know nothing of it ([`Access`]). The parties evaluate the circuit on their shares and
//! make one proof, which [`crate::verify_joint`] checks like any other. The witness is never
//! put together, and neither is any wire of the circuit.
//!
//! How it works. `threshold + 1` of the parties each commit a correlation of their own, as a
//! single prover would, and the proof is about the sum of these correlations; at least one
//! of them is outside any colluding group, and its part hides the sum. The masked witness is
//! published in as many parts, each masked by one of them. For the check of the gates, each
//! of them hands every party a value of a polynomial for each of its tags; the parties
//! multiply locally and publish their parts of the two coefficients, hidden by parts of
//! zero.
//!
//! What is and is not claimed. A proof made here is sound for the same reason an ordinary
//! one is: the verifier treats all provers as one, and it does not matter if they all
//! collude. That the parties learn nothing rests on arguments written in the README, for
//! parties that follow the protocol but pool what they see; two ways in which a party that
//! does not follow it could learn something are closed by checks ([`Error::Disagreement`]),
//! and whether there are others has not been established. Nobody has reviewed any of this.
//!
//! All parties run in the caller's process: [`prove`] passes each party's messages to the
//! others. A deployment in which the parties are different machines needs the same steps
//! over channels, private where [`Traffic`] says so; that transport does not exist here.

mod access;
mod bits;
mod check;
mod committer;
mod dealer;
mod netlist;

#[cfg(test)]
mod tests;

pub use access::Access;
pub use dealer::{inputs, keys, share};

use zeroize::{Zeroize, Zeroizing};

use crate::circuit::{Circuit, Relation};
use crate::field::Gf;
use crate::layout::Layout;
use crate::vole::xor_into;
use crate::xof::{Domain, Xof};
use crate::{consistency, transcript, Error, Level};

use access::{Points, Structure};
use bits::Evaluation;
use check::CheckCore;
use committer::Committer;
use netlist::Netlist;

/// Bytes each party contributes to the salt.
const SALT_PART: usize = 32;

/// What one party brings to a proof.
pub struct Party {
    /// For every component, in the order of [`keys`]: the key this party has in common with
    /// the component's other holders, or nothing for a component it does not hold.
    pub keys: Vec<Option<[u8; 32]>>,
    /// For every secret input of the relation, in circuit order: the components of the bit
    /// that this party holds, as [`share`] returns them.
    pub inputs: Vec<u64>,
    /// Secret, and fresh for every proof.
    pub entropy: [u8; 64],
}

impl Drop for Party {
    fn drop(&mut self) {
        self.keys.zeroize();
        self.inputs.zeroize();
        self.entropy.zeroize();
    }
}

/// What the parties sent each other for one proof.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    /// Times every party waits for the others' messages before it can go on.
    pub rounds: usize,
    /// Bytes sent to single parties over channels that only the two ends may read.
    pub private_bytes: u64,
    /// Bytes sent to all parties.
    pub public_bytes: u64,
}

/// Makes a proof that the shared witness satisfies the relation, for
/// `verify_joint(level, access.provers(), relation, proof)`.
///
/// `Unsatisfied` means that the result did not verify: the shares do not add up to a
/// witness of the relation, or a party did not do its part.
pub fn prove<R: Relation>(
    level: Level,
    access: Access,
    relation: &R,
    parties: &[Party],
) -> Result<(Vec<u8>, Traffic), Error> {
    let made = match level {
        Level::L128 => run::<2, R>(access, relation, parties, None)?,
        Level::L192 => run::<3, R>(access, relation, parties, None)?,
        Level::L256 => run::<4, R>(access, relation, parties, None)?,
    };
    crate::verify_joint(level, access.provers(), relation, &made.0)
        .map_err(|_| Error::Unsatisfied)?;
    Ok(made)
}

/// The parties' components of every committed bit, from their components of the inputs.
pub(crate) fn evaluate(
    structure: &Structure,
    netlist: &Netlist,
    parties: &[Party],
    session: &[u8],
    traffic: &mut Traffic,
) -> Vec<Zeroizing<Vec<u64>>> {
    let mut evaluations: Vec<Evaluation> = parties
        .iter()
        .enumerate()
        .map(|(index, party)| Evaluation::new(netlist, index, &party.keys, session))
        .collect();
    let receivers = (structure.parties - structure.threshold - 1) as u64;
    for round in 0..netlist.rounds() {
        if round > 0 {
            let opened: Vec<Vec<u8>> = evaluations
                .iter()
                .map(|evaluation| evaluation.multiply(structure, netlist, round))
                .collect();
            for (index, evaluation) in evaluations.iter_mut().enumerate() {
                let received: Vec<Option<&[u8]>> = opened
                    .iter()
                    .enumerate()
                    .map(|(dealer, message)| {
                        let holds = structure.held[index] >> structure.open[dealer] & 1 == 1;
                        holds.then_some(&message[..])
                    })
                    .collect();
                evaluation.absorb(structure, netlist, round, &received);
            }
            traffic.rounds += 1;
            traffic.private_bytes += receivers
                * opened
                    .iter()
                    .map(|message| message.len() as u64)
                    .sum::<u64>();
        }
        for (evaluation, party) in evaluations.iter_mut().zip(parties) {
            evaluation.linear(structure, netlist, round, &party.inputs);
        }
    }
    evaluations
        .iter()
        .map(|evaluation| evaluation.committed(netlist))
        .collect()
}

/// Runs the parties and returns what they publish, verified or not.
///
/// `fault` is for the tests of the check that catches it and is nothing otherwise: a party
/// and a committed bit for which one prover hands that party a wrong value.
pub(crate) fn run<const N: usize, R: Relation>(
    access: Access,
    relation: &R,
    parties: &[Party],
    fault: Option<(usize, usize)>,
) -> Result<(Vec<u8>, Traffic), Error> {
    let structure = Structure::new(access)?;
    let points = Points::<N>::new(&structure);
    let netlist = Netlist::record(relation).ok_or(Error::Rejected)?;
    let shape = netlist.shape;
    let (count, threshold) = (structure.parties, structure.threshold);
    if parties.len() != count {
        return Err(Error::Access);
    }
    for (party, held) in parties.iter().zip(&structure.held) {
        let fits = party.keys.len() == structure.sets.len()
            && party
                .keys
                .iter()
                .enumerate()
                .all(|(component, key)| key.is_some() == (held >> component & 1 == 1))
            && party
                .inputs
                .iter()
                .all(|components| components & !held == 0);
        if !fits {
            return Err(Error::Access);
        }
        if party.inputs.len() != shape.secrets {
            return Err(Error::MissingWitness);
        }
    }
    let layout = Layout::new(N, shape.committed(), access.provers());
    let statement = transcript::statement::<N>(&shape, &relation.statement());
    let mut traffic = Traffic::default();
    let (everyone, element) = (count as u64, 8 * N as u64);

    // Each party's own randomness: its part of the salt, then, used only if it commits a
    // correlation, the roots of its seed trees and the seed of its polynomials. Its inputs
    // are mixed in so that a repeated `entropy` cannot make two witnesses share one mask.
    let secrets: Vec<Zeroizing<Vec<u8>>> = parties
        .iter()
        .enumerate()
        .map(|(index, party)| {
            let len = SALT_PART + layout.repetitions() * layout.seed() + 64;
            let mut secret = Zeroizing::new(vec![0u8; len]);
            party
                .inputs
                .iter()
                .fold(
                    Xof::new(Domain::PartySeeds)
                        .absorb(&party.entropy)
                        .absorb(&statement)
                        .absorb_u64(index as u64),
                    |xof, components| xof.absorb_u64(*components),
                )
                .fill(&mut secret);
            secret
        })
        .collect();
    let mut salt = vec![0u8; layout.commitment()];
    secrets
        .iter()
        .fold(
            Xof::new(Domain::JointSalt).absorb(&statement),
            |xof, secret| xof.absorb(&secret[..SALT_PART]),
        )
        .fill(&mut salt);
    traffic.rounds += 1;
    traffic.public_bytes += everyone * SALT_PART as u64;

    // The circuit, on shares. Then the holders of every component compare what they hold of
    // it; a difference would let a later message depend on the witness in a way that one
    // dishonest party could read.
    let components = evaluate(&structure, &netlist, parties, &salt, &mut traffic);
    let codes: Vec<Vec<Option<[u8; 64]>>> = parties
        .iter()
        .zip(&components)
        .map(|(party, held)| check::agreement(&party.keys, held, &salt))
        .collect();
    for component in 0..structure.sets.len() {
        let mut holders = codes.iter().filter_map(|codes| codes[component].as_ref());
        let first = holders.next().expect("a component has holders");
        if holders.any(|code| code != first) {
            return Err(Error::Disagreement);
        }
    }
    let holders = (count - threshold) as u64;
    traffic.rounds += 1;
    traffic.private_bytes += structure.sets.len() as u64 * holders * (holders - 1) * 64;

    // The provers commit, and hand out values of the polynomials of their tags.
    let provers: Vec<Committer<N>> = (0..access.provers())
        .map(|prover| {
            Committer::commit(
                &layout,
                &salt,
                prover,
                &secrets[prover][SALT_PART..],
                shape.committed(),
                threshold,
            )
        })
        .collect();
    let commitment = transcript::commitment(
        provers
            .iter()
            .flat_map(|prover| prover.correlation.digests()),
    );
    let mut corrections = vec![0u8; (layout.repetitions() - 1) * layout.position_bytes()];
    let mut tags: Vec<Zeroizing<Vec<Gf<N>>>> = (0..count)
        .map(|_| Zeroizing::new(vec![Gf::ZERO; shape.committed() + 1]))
        .collect();
    for prover in &provers {
        xor_into(&mut corrections, &prover.correlation.corrections());
        for (party, shares) in tags.iter_mut().enumerate() {
            prover.add_shares(party, shares);
        }
    }
    if let Some((party, position)) = fault {
        tags[party][position] ^= Gf::ONE;
    }
    let committing = provers.len() as u64;
    traffic.rounds += 1;
    traffic.public_bytes +=
        committing * (64 * layout.repetitions() as u64 + corrections.len() as u64);
    traffic.private_bytes += committing * (everyone - 1) * (shape.committed() as u64 + 1) * element;
    let challenge_1 = transcript::challenge_1(&statement, &commitment, &corrections, &salt);

    // Each prover's part of the consistency hash and of the masked witness.
    let mut image = vec![0u8; layout.image()];
    let mut rows = vec![Gf::<N>::ZERO; 8 * layout.image()];
    let mut masked = vec![0u8; layout.witness_bytes()];
    for (index, prover) in provers.iter().enumerate() {
        let (own_image, own_rows) =
            consistency::hash::<N>(&challenge_1, &prover.tags, Some(prover.correlation.u()));
        xor_into(&mut image, &own_image);
        for (row, own) in rows.iter_mut().zip(&own_rows) {
            *row ^= *own;
        }
        let own_masked = prover.masked(&layout, &components[index], structure.owned[index]);
        xor_into(&mut masked, &own_masked);
    }
    traffic.rounds += 1;
    traffic.public_bytes +=
        committing * (image.len() as u64 + rows.len() as u64 * element + masked.len() as u64);
    let challenge_2 =
        transcript::challenge_2(&challenge_1, &image, &consistency::digest(&rows), &masked);

    // The values the parties were handed must lie on polynomials of the right degree, or a
    // party's part of the gate check could depend on the witness in a way the one who
    // handed them out could read. One random combination is published and looked at.
    let combined: Vec<Gf<N>> = tags
        .iter()
        .map(|shares| check::combine(&challenge_2, shares))
        .collect();
    if !points.on_one_polynomial(&combined) {
        return Err(Error::Disagreement);
    }
    traffic.rounds += 1;
    traffic.public_bytes += everyone * element;

    // Every party's part of the two coefficients of the gate check.
    let (mut constant, mut linear) = (Gf::<N>::ZERO, Gf::<N>::ZERO);
    for (index, party) in parties.iter().enumerate() {
        let mut circuit = Circuit::new(CheckCore::new(
            &points.weights[index],
            &components[index],
            &tags[index][..shape.committed()],
            &challenge_2,
        ));
        relation.synthesize(&mut circuit, None);
        let (own_constant, own_linear) = circuit
            .finish()
            .0
            .finish(shape.committed())
            .ok_or(Error::Inconsistent)?;
        let zero = check::zero_shares::<N>(&structure, index, &party.keys, &challenge_2);
        let mask = provers
            .get(index)
            .map_or((Gf::ZERO, Gf::ZERO), |prover| prover.masks(&layout));
        constant ^= (points.at_zero[index] * own_constant) ^ zero.0 ^ mask.0;
        linear ^= (points.at_zero[index] * own_linear) ^ zero.1 ^ mask.1;
    }
    traffic.rounds += 1;
    traffic.public_bytes += everyone * 2 * element;

    // Delta is fixed; the provers open their trees.
    let challenge_3 = transcript::challenge_3::<N>(&challenge_2, constant, linear);
    let mut proof = Vec::with_capacity(layout.proof_len());
    proof.extend_from_slice(&salt);
    proof.extend_from_slice(&corrections);
    proof.extend_from_slice(&image);
    proof.extend_from_slice(&masked);
    proof.extend_from_slice(&linear.to_bytes());
    for prover in &provers {
        prover.correlation.open(&layout, &challenge_3, &mut proof);
    }
    proof.extend_from_slice(&challenge_3);
    traffic.rounds += 1;
    traffic.public_bytes += committing * (layout.repetitions() * layout.opening()) as u64;
    assert_eq!(proof.len(), layout.proof_len(), "proof layout");
    Ok((proof, traffic))
}
