//! The Fiat-Shamir transcript. Each challenge is derived from everything the prover has
//! fixed so far, in three rounds:
//!
//! 1. after the seed-tree commitments and the corrections: the consistency hash;
//! 2. after the hash image and the masked witness: the coefficients of the gate check;
//! 3. after the two coefficients of the gate check: delta, which decides the leaf of every
//!    repetition that stays hidden.

use crate::circuit::Shape;
use crate::field::Gf;
use crate::xof::{Domain, Xof};

pub(crate) fn statement<const N: usize>(shape: &Shape, bytes: &[u8]) -> [u8; 64] {
    [N, shape.secrets, shape.ands, shape.assertions, bytes.len()]
        .iter()
        .fold(Xof::new(Domain::Statement), |xof, value| {
            xof.absorb_u64(*value as u64)
        })
        .absorb(bytes)
        .digest()
}

pub(crate) fn commitment<'a>(digests: impl Iterator<Item = &'a [u8; 64]>) -> [u8; 64] {
    digests
        .fold(Xof::new(Domain::Commitment), |xof, digest| {
            xof.absorb(digest)
        })
        .digest()
}

pub(crate) fn challenge_1(
    statement: &[u8; 64],
    commitment: &[u8; 64],
    corrections: &[u8],
    salt: &[u8],
) -> [u8; 64] {
    Xof::new(Domain::Challenge1)
        .absorb(statement)
        .absorb(commitment)
        .absorb(corrections)
        .absorb(salt)
        .digest()
}

pub(crate) fn challenge_2(
    challenge_1: &[u8; 64],
    image: &[u8],
    rows: &[u8; 64],
    masked_witness: &[u8],
) -> [u8; 64] {
    Xof::new(Domain::Challenge2)
        .absorb(challenge_1)
        .absorb(image)
        .absorb(rows)
        .absorb(masked_witness)
        .digest()
}

/// The bytes of delta: byte `i` is the hidden leaf of repetition `i`.
pub(crate) fn challenge_3<const N: usize>(
    challenge_2: &[u8; 64],
    constant: Gf<N>,
    linear: Gf<N>,
) -> Vec<u8> {
    let mut out = vec![0u8; 8 * N];
    Xof::new(Domain::Challenge3)
        .absorb(challenge_2)
        .absorb(&constant.to_bytes())
        .absorb(&linear.to_bytes())
        .fill(&mut out);
    out
}
