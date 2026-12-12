//! What every party computes for the check of the gates, and the two tests that the
//! parties' values fit together before anything that depends on the witness is published.
//!
//! For the gate check each party holds, for every wire, its value of two polynomials of
//! degree `threshold`: one that is the wire's bit at zero and one that is the wire's tag at
//! zero. Multiplying values gives values of the product polynomial, whose degree is below
//! the number of parties, so the two coefficients of the check are sums of what the parties
//! compute, each weighted for the value at zero.

use zeroize::Zeroize;

use crate::circuit::Core;
use crate::field::Gf;
use crate::quicksilver::Coefficients;
use crate::shared::access::Structure;
use crate::xof::{Domain, Xof};

/// One party's values for a wire.
#[derive(Clone, Copy)]
pub(crate) struct Share<const N: usize> {
    value: Gf<N>,
    tag: Gf<N>,
}

pub(crate) struct CheckCore<'a, const N: usize> {
    weights: &'a [Gf<N>],
    components: &'a [u64],
    tags: &'a [Gf<N>],
    next: usize,
    coefficients: Coefficients<N>,
    constant: Gf<N>,
    linear: Gf<N>,
}

impl<'a, const N: usize> CheckCore<'a, N> {
    /// `weights` are the party's weights of the components; `components` and `tags` are
    /// what it holds of every committed bit and of that bit's tag, in circuit order.
    pub fn new(
        weights: &'a [Gf<N>],
        components: &'a [u64],
        tags: &'a [Gf<N>],
        challenge: &[u8; 64],
    ) -> Self {
        Self {
            weights,
            components,
            tags,
            next: 0,
            coefficients: Coefficients::new(Domain::Combination, challenge),
            constant: Gf::ZERO,
            linear: Gf::ZERO,
        }
    }

    fn committed(&mut self) -> Share<N> {
        let index = self.next;
        self.next += 1;
        let (Some(components), Some(tag)) = (self.components.get(index), self.tags.get(index))
        else {
            return Share {
                value: Gf::ZERO,
                tag: Gf::ZERO,
            };
        };
        let mut value = Gf::ZERO;
        let mut rest = *components;
        while rest != 0 {
            value ^= self.weights[rest.trailing_zeros() as usize];
            rest &= rest - 1;
        }
        Share { value, tag: *tag }
    }

    /// The party's part of the constant and of the linear coefficient, not yet weighted;
    /// or nothing if the circuit did not use exactly the `expected` committed bits.
    pub fn finish(self, expected: usize) -> Option<(Gf<N>, Gf<N>)> {
        (self.next == expected).then_some((self.constant, self.linear))
    }
}

impl<const N: usize> Core for CheckCore<'_, N> {
    type Wire = Share<N>;

    fn secret(&mut self, _: Option<bool>) -> Share<N> {
        self.committed()
    }

    fn xor(&mut self, a: Share<N>, b: Share<N>) -> Share<N> {
        Share {
            value: a.value ^ b.value,
            tag: a.tag ^ b.tag,
        }
    }

    // The polynomial that is one everywhere is added to the bit's.
    fn not(&mut self, a: Share<N>) -> Share<N> {
        Share {
            value: a.value ^ Gf::ONE,
            tag: a.tag,
        }
    }

    fn and(&mut self, a: Share<N>, b: Share<N>) -> Share<N> {
        let z = self.committed();
        let coefficient = self.coefficients.next();
        self.constant ^= coefficient * (a.tag * b.tag);
        self.linear ^= coefficient * ((a.value * b.tag) ^ (b.value * a.tag) ^ z.tag);
        z
    }

    fn assert_zero(&mut self, a: Share<N>) {
        let coefficient = self.coefficients.next();
        self.linear ^= coefficient * a.tag;
    }
}

/// A code for every component the party holds, the same for all holders exactly when they
/// hold the same bits of it. Only the holders have the key, so the code tells nobody else
/// anything.
pub(crate) fn agreement(
    keys: &[Option<[u8; 32]>],
    components: &[u64],
    session: &[u8],
) -> Vec<Option<[u8; 64]>> {
    keys.iter()
        .enumerate()
        .map(|(component, key)| {
            key.as_ref().map(|key| {
                let mut bits = vec![0u8; components.len().div_ceil(8)];
                for (position, held) in components.iter().enumerate() {
                    bits[position / 8] |= ((held >> component & 1) as u8) << (position % 8);
                }
                let code = Xof::new(Domain::Agreement)
                    .absorb(key)
                    .absorb_u64(component as u64)
                    .absorb(session)
                    .absorb(&bits)
                    .digest();
                bits.zeroize();
                code
            })
        })
        .collect()
}

/// The party's value of one random combination of all the polynomials it was sent values
/// of. `shares` ends with its value of the polynomial that hides the combination.
pub(crate) fn combine<const N: usize>(challenge: &[u8; 64], shares: &[Gf<N>]) -> Gf<N> {
    let (hiding, tags) = shares
        .split_last()
        .expect("the value that hides the others");
    let mut coefficients = Coefficients::<N>::new(Domain::DegreeTest, challenge);
    tags.iter()
        .fold(*hiding, |sum, share| sum ^ (coefficients.next() * *share))
}

/// The party's two parts of sums that are zero over all parties and that hide everything
/// else about what the parties add up. For every component, each holder but the last takes
/// a pseudorandom pair and the last takes the sum of those pairs.
pub(crate) fn zero_shares<const N: usize>(
    structure: &Structure,
    party: usize,
    keys: &[Option<[u8; 32]>],
    context: &[u8; 64],
) -> (Gf<N>, Gf<N>) {
    let mut sums = (Gf::<N>::ZERO, Gf::<N>::ZERO);
    for (component, key) in keys.iter().enumerate() {
        let Some(key) = key else { continue };
        let holders: Vec<usize> = structure.holders(component).collect();
        let (last, others) = holders.split_last().expect("a component has holders");
        for holder in others {
            if *holder == party || *last == party {
                let mut pair = [0u8; 64];
                Xof::new(Domain::ZeroShare)
                    .absorb(key)
                    .absorb_u64(component as u64)
                    .absorb(context)
                    .absorb_u64(*holder as u64)
                    .fill(&mut pair[..16 * N]);
                sums.0 ^= Gf::from_bytes(&pair[..8 * N]);
                sums.1 ^= Gf::from_bytes(&pair[8 * N..16 * N]);
                pair.zeroize();
            }
        }
    }
    sums
}
