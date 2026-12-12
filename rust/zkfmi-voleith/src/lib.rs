//! Zero-knowledge proofs for Boolean circuits whose only assumption is a hash function.
//!
//! The construction is VOLE-in-the-head (Baum et al., CRYPTO 2023) with the QuickSilver
//! gate check (Yang et al., CCS 2021), the same skeleton as the FAEST signature scheme, over
//! GF(2) with tags in GF(2^lambda). Seed expansion, commitments and all challenges are
//! SHAKE256. A proof costs `lambda / 64` bytes per committed bit (secret input or
//! multiplication gate) plus a constant of a few kilobytes.
//!
//! This is research code. See README.md for what has and has not been checked.

#![forbid(unsafe_code)]

pub mod circuit;
pub mod gadgets;
pub mod shared;

mod consistency;
mod correlation;
mod field;
mod ggm;
mod layout;
mod prover;
mod quicksilver;
mod transcript;
mod verifier;
mod vole;
mod xof;

#[cfg(test)]
mod tests;

pub use circuit::{Bit, Circuit, Core, Relation, Shape};

use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

/// Security parameter: the size of the tag field and of every seed, in bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    L128,
    L192,
    L256,
}

impl Level {
    pub const fn bits(self) -> usize {
        64 * self.limbs()
    }

    const fn limbs(self) -> usize {
        match self {
            Level::L128 => 2,
            Level::L192 => 3,
            Level::L256 => 4,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The relation asked for a secret bit the witness did not supply.
    MissingWitness,
    /// The witness does not satisfy the relation; no proof was produced.
    Unsatisfied,
    /// The operating system returned no randomness.
    Entropy,
    /// The relation built a different circuit on a second pass.
    Inconsistent,
    /// The proof has the wrong length for this relation and level.
    Malformed { expected: usize, actual: usize },
    /// The proof does not verify.
    Rejected,
    /// The parties, the threshold, or what a party brought do not allow a joint proof.
    Access,
    /// What the parties hold or sent does not fit together; no proof was produced.
    Disagreement,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::MissingWitness => write!(f, "the witness does not supply every secret bit"),
            Error::Unsatisfied => write!(f, "the witness does not satisfy the relation"),
            Error::Entropy => write!(f, "the operating system returned no randomness"),
            Error::Inconsistent => write!(f, "the relation is not a fixed circuit"),
            Error::Malformed { expected, actual } => {
                write!(
                    f,
                    "proof has {actual} bytes; this relation needs exactly {expected}"
                )
            }
            Error::Rejected => write!(f, "the proof does not verify"),
            Error::Access => write!(f, "the parties cannot make a joint proof as set up"),
            Error::Disagreement => write!(f, "the parties' values do not fit together"),
        }
    }
}

impl std::error::Error for Error {}

/// Size of the relation's circuit, or `Rejected` if it can never be satisfied.
pub fn shape<R: Relation>(relation: &R) -> Result<Shape, Error> {
    verifier::count(relation).ok_or(Error::Rejected)
}

/// Exact length of a proof for this relation.
pub fn proof_len<R: Relation>(level: Level, relation: &R) -> Result<usize, Error> {
    joint_proof_len(level, 1, relation)
}

/// Exact length of a proof that `provers` parties made together; see [`verify_joint`].
pub fn joint_proof_len<R: Relation>(
    level: Level,
    provers: usize,
    relation: &R,
) -> Result<usize, Error> {
    if provers == 0 {
        return Err(Error::Rejected);
    }
    Ok(layout::Layout::new(level.limbs(), shape(relation)?.committed(), provers).proof_len())
}

/// Evaluates the relation on a witness without proving anything.
pub fn check<R: Relation>(relation: &R, witness: &R::Witness) -> Result<Shape, Error> {
    match prover::evaluate(relation, witness)? {
        (shape, _, true) => Ok(shape),
        _ => Err(Error::Unsatisfied),
    }
}

pub fn prove<R: Relation>(
    level: Level,
    relation: &R,
    witness: &R::Witness,
) -> Result<Vec<u8>, Error> {
    let entropy = fresh_entropy()?;
    prove_with_entropy(level, relation, witness, &entropy)
}

/// Runs the prover on a witness without asking whether it satisfies the relation.
///
/// For a witness that does not, what this returns must be refused by [`verify`], and this
/// is the function to test that with. It hands a dishonest prover nothing: the check that
/// [`prove`] makes only spares an honest one a proof that will be refused.
pub fn prove_unchecked<R: Relation>(
    level: Level,
    relation: &R,
    witness: &R::Witness,
) -> Result<Vec<u8>, Error> {
    let entropy = fresh_entropy()?;
    let (shape, bits, _) = prover::evaluate(relation, witness)?;
    match level {
        Level::L128 => prover::prove_committed::<2, R>(relation, witness, shape, bits, &entropy, 1),
        Level::L192 => prover::prove_committed::<3, R>(relation, witness, shape, bits, &entropy, 1),
        Level::L256 => prover::prove_committed::<4, R>(relation, witness, shape, bits, &entropy, 1),
    }
}

fn fresh_entropy() -> Result<Zeroizing<[u8; 64]>, Error> {
    let mut entropy = Zeroizing::new([0u8; 64]);
    OsRng
        .try_fill_bytes(&mut *entropy)
        .map_err(|_| Error::Entropy)?;
    Ok(entropy)
}

/// As [`prove`], with the caller's 64 bytes in place of the operating system's. The bytes
/// must be secret and fresh.
pub fn prove_with_entropy<R: Relation>(
    level: Level,
    relation: &R,
    witness: &R::Witness,
    entropy: &[u8; 64],
) -> Result<Vec<u8>, Error> {
    match level {
        Level::L128 => prover::prove::<2, R>(relation, witness, entropy),
        Level::L192 => prover::prove::<3, R>(relation, witness, entropy),
        Level::L256 => prover::prove::<4, R>(relation, witness, entropy),
    }
}

pub fn verify<R: Relation>(level: Level, relation: &R, proof: &[u8]) -> Result<(), Error> {
    verify_joint(level, 1, relation, proof)
}

/// Verifies a proof in which `provers` parties each committed a correlation of their own,
/// as the parties of [`shared::prove`] do: `provers` is one more than their threshold.
///
/// The caller fixes `provers`; it is not read from the proof. A proof for another number
/// has another length and is refused as malformed. The work of verifying grows with
/// `provers`, since the seed trees of every one of them are opened.
pub fn verify_joint<R: Relation>(
    level: Level,
    provers: usize,
    relation: &R,
    proof: &[u8],
) -> Result<(), Error> {
    if provers == 0 {
        return Err(Error::Rejected);
    }
    match level {
        Level::L128 => verifier::verify::<2, R>(relation, provers, proof),
        Level::L192 => verifier::verify::<3, R>(relation, provers, proof),
        Level::L256 => verifier::verify::<4, R>(relation, provers, proof),
    }
}
