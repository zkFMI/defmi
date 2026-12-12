//! A party that commits a correlation of its own.
//!
//! It masks its part of the witness with its own u, and it gives every party a value of a
//! polynomial of degree `threshold` for each of its tags, so that the parties can multiply
//! tags without any `threshold` of them learning one.

use sha3::digest::XofReader;
use zeroize::Zeroizing;

use crate::correlation::Correlation;
use crate::field::Gf;
use crate::layout::Layout;
use crate::quicksilver;
use crate::xof::{Domain, Xof};

pub(crate) struct Committer<const N: usize> {
    pub correlation: Correlation<N>,
    pub tags: Zeroizing<Vec<Gf<N>>>,
    /// For every committed bit, and then once more for the polynomial that hides the test
    /// of the degrees: the `threshold` coefficients above the constant one.
    coefficients: Zeroizing<Vec<Gf<N>>>,
    /// The constant coefficient of that last polynomial.
    hiding: Zeroizing<Vec<Gf<N>>>,
    committed: usize,
    threshold: usize,
}

impl<const N: usize> Committer<N> {
    /// `secret` is this party's own: the roots of its seed trees, then 64 bytes from which
    /// its polynomials are drawn.
    pub fn commit(
        layout: &Layout,
        salt: &[u8],
        prover: usize,
        secret: &[u8],
        committed: usize,
        threshold: usize,
    ) -> Self {
        let (roots, seed) = secret.split_at(layout.repetitions() * layout.seed());
        let correlation = Correlation::commit(layout, salt, prover, roots);
        let tags = correlation.tags(layout);
        let mut reader = Xof::new(Domain::Polynomial).absorb(seed).reader();
        let mut draw = |count: usize| {
            let mut bytes = Zeroizing::new(vec![0u8; 8 * N * count]);
            reader.read(&mut bytes);
            Zeroizing::new(
                bytes
                    .chunks_exact(8 * N)
                    .map(Gf::from_bytes)
                    .collect::<Vec<Gf<N>>>(),
            )
        };
        let coefficients = draw((committed + 1) * threshold);
        let hiding = draw(1);
        Self {
            correlation,
            tags,
            coefficients,
            hiding,
            committed,
            threshold,
        }
    }

    /// Adds to `shares` what party `party` is sent: its value of the polynomial of every
    /// committed bit's tag, and last its value of the hiding polynomial.
    pub fn add_shares(&self, party: usize, shares: &mut [Gf<N>]) {
        assert_eq!(shares.len(), self.committed + 1, "one value per polynomial");
        let point = party as u64 + 1;
        let polynomials = self.coefficients.chunks_exact(self.threshold);
        for (position, (share, above)) in shares.iter_mut().zip(polynomials).enumerate() {
            let at_zero = if position < self.committed {
                self.tags[position]
            } else {
                self.hiding[0]
            };
            let rest = above.iter().rev().fold(Gf::ZERO, |sum, coefficient| {
                (sum ^ *coefficient).mul_small(point)
            });
            *share ^= at_zero ^ rest;
        }
    }

    /// This prover's part of the masked witness: the components it owns of every committed
    /// bit, added up and masked with its own u.
    pub fn masked(&self, layout: &Layout, components: &[u64], owned: u64) -> Vec<u8> {
        let mut out = self.correlation.u()[..layout.witness_bytes()].to_vec();
        for (position, held) in components.iter().enumerate() {
            out[position / 8] ^= (((held & owned).count_ones() & 1) as u8) << (position % 8);
        }
        out
    }

    /// What hides this prover's part of the two coefficients of the gate check.
    pub fn masks(&self, layout: &Layout) -> (Gf<N>, Gf<N>) {
        let u = &self.correlation.u()[layout.witness_bytes()..][..layout.seed()];
        (
            quicksilver::fold(&self.tags[layout.witness_bits..][..layout.lambda()]),
            Gf::from_bytes(u),
        )
    }
}
