use zeroize::Zeroizing;

use crate::circuit::{Circuit, PlainCore, Relation, Shape};
use crate::field::Gf;
use crate::layout::Layout;
use crate::quicksilver::{self, ProveCore};
use crate::xof::{Domain, Xof};
use crate::{consistency, ggm, transcript, vole, Error};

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
    Ok((
        core.shape,
        Zeroizing::new(core.bits),
        !(contradiction || core.unsatisfied),
    ))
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
    prove_committed::<N, R>(relation, witness, shape, bits, entropy)
}

/// Proves from committed bits that are taken as given. `prove` only reaches this with bits
/// that satisfy the relation; `prove_unchecked` and the tests also call it with bits that
/// do not, to show that the verifier refuses the result.
pub(crate) fn prove_committed<const N: usize, R: Relation>(
    relation: &R,
    witness: &R::Witness,
    shape: Shape,
    mut bits: Zeroizing<Vec<u8>>,
    entropy: &[u8; 64],
) -> Result<Vec<u8>, Error> {
    let layout = Layout::new(N, shape.committed());
    bits.resize(layout.witness_bytes(), 0);
    let statement = transcript::statement::<N>(&shape, &relation.statement());

    // Salt and tree roots. The witness is mixed in so that a repeated `entropy` cannot make
    // two different witnesses share one mask.
    let mut randomness = Zeroizing::new(vec![
        0u8;
        layout.commitment()
            + layout.repetitions() * layout.seed()
    ]);
    Xof::new(Domain::Seeds)
        .absorb(entropy)
        .absorb(&statement)
        .absorb(&bits)
        .fill(&mut randomness);
    let (salt, roots) = randomness.split_at(layout.commitment());

    let repetitions = vole::for_each_repetition(layout.repetitions(), |i| {
        vole::commit::<N>(
            salt,
            i,
            &roots[i * layout.seed()..][..layout.seed()],
            layout.position_bytes(),
        )
    });
    let commitment = transcript::commitment(repetitions.iter().map(|r| &r.digest));
    let u = &repetitions[0].u;

    let mut proof = Vec::with_capacity(layout.proof_len());
    proof.extend_from_slice(salt);
    for repetition in &repetitions[1..] {
        proof.extend(u.iter().zip(&repetition.u).map(|(a, b)| a ^ b));
    }
    let challenge_1 = transcript::challenge_1(&statement, &commitment, &proof[salt.len()..], salt);

    let tags = Zeroizing::new(vole::assemble::<N>(
        repetitions.iter().map(|r| &r.columns),
        layout.positions(),
    ));
    let (image, rows) = consistency::hash::<N>(&challenge_1, &tags, Some(u));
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
    for (repetition, hidden) in repetitions.iter().zip(&challenge_3) {
        let hidden = usize::from(*hidden);
        ggm::open::<N>(&repetition.tree, hidden, &mut proof);
        proof.extend_from_slice(
            &repetition.commitments[hidden * layout.commitment()..][..layout.commitment()],
        );
    }
    proof.extend_from_slice(&challenge_3);
    assert_eq!(proof.len(), layout.proof_len(), "proof layout");
    Ok(proof)
}
