use crate::circuit::{Circuit, CountCore, Relation, Shape};
use crate::field::Gf;
use crate::ggm::DEPTH;
use crate::layout::Layout;
use crate::quicksilver::{self, VerifyCore};
use crate::{consistency, transcript, vole, Error};

/// The circuit's size, or nothing if it asserts that a constant one is zero.
pub(crate) fn count<R: Relation>(relation: &R) -> Option<Shape> {
    let mut circuit = Circuit::new(CountCore::default());
    relation.synthesize(&mut circuit, None);
    let (core, contradiction) = circuit.finish();
    (!contradiction).then_some(core.0)
}

/// `provers` is the number of parties that each committed a correlation of their own. The
/// verifier opens every one of them at the same delta and adds what it gets, which is the
/// verifier's side of the sum of the provers' correlations: one prover whose leaves are the
/// sums of theirs. Nothing here depends on the provers being different parties.
pub(crate) fn verify<const N: usize, R: Relation>(
    relation: &R,
    provers: usize,
    proof: &[u8],
) -> Result<(), Error> {
    let shape = count(relation).ok_or(Error::Rejected)?;
    let layout = Layout::new(N, shape.committed(), provers);
    let parts = layout.split(proof).ok_or(Error::Malformed {
        expected: layout.proof_len(),
        actual: proof.len(),
    })?;
    let statement = transcript::statement::<N>(&shape, &relation.statement());
    let delta = Gf::<N>::from_bytes(parts.challenge);
    let mask = |bits: &[u8], index: usize| {
        delta.and_mask(0u64.wrapping_sub(u64::from(bits[index / 8] >> (index % 8) & 1)))
    };

    let bytes = layout.position_bytes();
    let trees = provers * layout.repetitions();
    let repetitions = vole::for_each_repetition(trees, |tree| {
        let i = tree % layout.repetitions();
        let opening = &parts.openings[tree * layout.opening()..][..layout.opening()];
        let (path, hidden_commitment) = opening.split_at(DEPTH * layout.seed());
        // The corrections are those of the provers' sum, so they are applied once: to the
        // first prover's part.
        let correction =
            (tree == i && i > 0).then(|| &parts.corrections[(i - 1) * bytes..][..bytes]);
        vole::reconstruct::<N>(
            parts.salt,
            tree,
            usize::from(parts.challenge[i]),
            path,
            hidden_commitment,
            correction,
            bytes,
        )
    });
    let commitment = transcript::commitment(repetitions.iter().map(|r| &r.digest));
    let challenge_1 =
        transcript::challenge_1(&statement, &commitment, parts.corrections, parts.salt);

    let mut keys = vole::assemble::<N>(
        repetitions.iter().map(|r| &r.columns),
        layout.repetitions(),
        layout.positions(),
    );
    let (_, mut rows) = consistency::hash::<N>(&challenge_1, &keys, None);
    for (index, row) in rows.iter_mut().enumerate() {
        *row ^= mask(parts.image, index);
    }
    let challenge_2 = transcript::challenge_2(
        &challenge_1,
        parts.image,
        &consistency::digest(&rows),
        parts.masked_witness,
    );

    // Keys of the committed bits: the masked witness moves each key from u to the bit.
    let (wire_keys, mask_keys) = keys.split_at_mut(layout.witness_bits);
    for (index, key) in wire_keys.iter_mut().enumerate() {
        *key ^= mask(parts.masked_witness, index);
    }
    let mut circuit = Circuit::new(VerifyCore::new(wire_keys, delta, &challenge_2));
    relation.synthesize(&mut circuit, None);
    let combined = circuit
        .finish()
        .0
        .finish(shape.committed())
        .ok_or(Error::Inconsistent)?;

    let linear = Gf::<N>::from_bytes(parts.linear);
    let constant = combined ^ quicksilver::fold(&mask_keys[..layout.lambda()]) ^ (linear * delta);
    if transcript::challenge_3::<N>(&challenge_2, constant, linear) == parts.challenge {
        Ok(())
    } else {
        Err(Error::Rejected)
    }
}
