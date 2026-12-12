use zeroize::Zeroizing;

use crate::circuit::{Circuit, PlainCore, Relation, Shape};
use crate::correlation::Correlation;
use crate::field::Gf;
use crate::layout::Layout;
use crate::quicksilver::{self, ProveCore};
use crate::vole::xor_into;
use crate::xof::{Domain, Xof};
use crate::{consistency, transcript, Error};

/// Evaluates the circuit on the witness: the committed bits, and whether every assertion
/// holds.
pub(crate) fn evaluate<R: Relation>(
    relation: &R,
    witness: &R::Witness,
) -> Result<(Shape, Zeroizing<Vec<u8>>, bool), Error> {
    let mut circuit = Circuit::new(PlainCore::default());
    relation.synthesize(&mut circuit, Some(witness));
    let (core, contradiction) = circuit.finish();
    if core.missing {
        return Err(Error::MissingWitness);
    }
    Ok((core.shape, core.bits, !(contradiction || core.unsatisfied)))
}

pub(crate) fn prove<const N: usize, R: Relation>(
    relation: &R,
    witness: &R::Witness,
    entropy: &[u8; 64],
) -> Result<Vec<u8>, Error> {
    let (shape, bits, satisfied) = evaluate(relation, witness)?;
    if !satisfied {
        return Err(Error::Unsatisfied);
    }
    prove_committed::<N, R>(relation, witness, shape, bits, entropy, 1)
}

/// Proves from committed bits that are taken as given. `prove` only reaches this with bits
/// that satisfy the relation; `prove_unchecked` and the tests also call it with bits that
/// do not, to show that the verifier refuses the result.
///
/// With `provers` above one the proof has the form of a joint proof: what that many parties
/// would publish if each committed a correlation of its own and they added everything else.
/// Here one process holds all of them, which is how the tests get joint proofs of false
/// statements; parties that share a witness use [`crate::shared`].
pub(crate) fn prove_committed<const N: usize, R: Relation>(
    relation: &R,
    witness: &R::Witness,
    shape: Shape,
    mut bits: Zeroizing<Vec<u8>>,
    entropy: &[u8; 64],
    provers: usize,
) -> Result<Vec<u8>, Error> {
    let layout = Layout::new(N, shape.committed(), provers);
    bits.resize(layout.witness_bytes(), 0);
    let statement = transcript::statement::<N>(&shape, &relation.statement());

    // Salt and tree roots. The witness is mixed in so that a repeated `entropy` cannot make
    // two different witnesses share one mask.
    let roots_per_prover = layout.repetitions() * layout.seed();
    let mut randomness =
        Zeroizing::new(vec![0u8; layout.commitment() + provers * roots_per_prover]);
    Xof::new(Domain::Seeds)
        .absorb(entropy)
        .absorb(&statement)
        .absorb(&bits)
        .fill(&mut randomness);
    let (salt, roots) = randomness.split_at(layout.commitment());

    let correlations: Vec<Correlation<N>> = roots
        .chunks_exact(roots_per_prover)
        .enumerate()
        .map(|(prover, roots)| Correlation::commit(&layout, salt, prover, roots))
        .collect();
    let commitment = transcript::commitment(correlations.iter().flat_map(|c| c.digests()));
    // Everything below is about the sum of the provers' correlations.
    let (first, others) = correlations.split_first().expect("at least one prover");
    let mut u = Zeroizing::new(first.u().to_vec());
    let mut corrections = first.corrections();
    let mut tags = first.tags(&layout);
    for other in others {
        xor_into(&mut u, other.u());
        xor_into(&mut corrections, &other.corrections());
        for (tag, own) in tags.iter_mut().zip(other.tags(&layout).iter()) {
            *tag ^= *own;
        }
    }

    let mut proof = Vec::with_capacity(layout.proof_len());
    proof.extend_from_slice(salt);
    proof.extend_from_slice(&corrections);
    let challenge_1 = transcript::challenge_1(&statement, &commitment, &corrections, salt);

    let (image, rows) = consistency::hash::<N>(&challenge_1, &tags, Some(&u[..]));
    proof.extend_from_slice(&image);
    let masked_at = proof.len();
    proof.extend(bits.iter().zip(u.iter()).map(|(w, mask)| w ^ mask));
    let challenge_2 = transcript::challenge_2(
        &challenge_1,
        &image,
        &consistency::digest(&rows),
        &proof[masked_at..],
    );

    let mut circuit = Circuit::new(ProveCore::new(
        &bits,
        &tags[..layout.witness_bits],
        &challenge_2,
    ));
    relation.synthesize(&mut circuit, Some(witness));
    let (constant, linear) = circuit
        .finish()
        .0
        .finish(shape.committed())
        .ok_or(Error::Inconsistent)?;
    let mask = &tags[layout.witness_bits..][..layout.lambda()];
    let constant = constant ^ quicksilver::fold(mask);
    let linear = linear ^ Gf::<N>::from_bytes(&u[layout.witness_bytes()..][..layout.seed()]);
    proof.extend_from_slice(&linear.to_bytes());

    let challenge_3 = transcript::challenge_3::<N>(&challenge_2, constant, linear);
    for correlation in &correlations {
        correlation.open(&layout, &challenge_3, &mut proof);
    }
    proof.extend_from_slice(&challenge_3);
    assert_eq!(proof.len(), layout.proof_len(), "proof layout");
    Ok(proof)
}
