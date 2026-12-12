//! The check that every multiplication gate and every assertion holds.
//!
//! For a committed bit w the prover holds a tag v and the verifier holds the key
//! k = v + w * delta. For a gate z = x * y,
//!
//!   k_x * k_y + delta * k_z = v_x v_y + (x v_y + y v_x + v_z) delta + (x y + z) delta^2,
//!
//! so the delta^2 term vanishes exactly when the gate holds. An assertion t = 0 contributes
//! delta * k_t = v_t delta + t delta^2. All constraints are combined with independent random
//! coefficients drawn after the commitments are fixed, and the two remaining coefficients
//! are masked with correlation positions that are used for nothing else.

use sha3::digest::XofReader;
use sha3::Shake256Reader;

use crate::circuit::Core;
use crate::field::Gf;
use crate::xof::{Domain, Xof};

/// A stream of random field elements drawn from a challenge. For the gate check: one per
/// constraint, in the order the circuit states them.
pub(crate) struct Coefficients<const N: usize> {
    reader: Shake256Reader,
    buffer: Vec<u8>,
    at: usize,
}

impl<const N: usize> Coefficients<N> {
    pub fn new(domain: Domain, challenge: &[u8; 64]) -> Self {
        let buffer = vec![0u8; 8 * N * 512];
        let at = buffer.len();
        Self {
            reader: Xof::new(domain).absorb(challenge).reader(),
            buffer,
            at,
        }
    }

    pub fn next(&mut self) -> Gf<N> {
        if self.at == self.buffer.len() {
            self.reader.read(&mut self.buffer);
            self.at = 0;
        }
        let element = Gf::from_bytes(&self.buffer[self.at..self.at + 8 * N]);
        self.at += 8 * N;
        element
    }
}

fn bit_mask(bits: &[u8], index: usize) -> u64 {
    0u64.wrapping_sub(u64::from(bits[index / 8] >> (index % 8) & 1))
}

/// Sum over j of elements[j] * x^j: the field element whose "bits" are the given elements.
pub(crate) fn fold<const N: usize>(elements: &[Gf<N>]) -> Gf<N> {
    elements
        .iter()
        .rev()
        .fold(Gf::ZERO, |acc, element| acc.mul_x() ^ *element)
}

#[derive(Clone, Copy)]
pub(crate) struct Tagged<const N: usize> {
    /// All ones if the wire carries 1, all zeros if it carries 0.
    mask: u64,
    tag: Gf<N>,
}

pub(crate) struct ProveCore<'a, const N: usize> {
    bits: &'a [u8],
    tags: &'a [Gf<N>],
    next: usize,
    coefficients: Coefficients<N>,
    constant: Gf<N>,
    linear: Gf<N>,
}

impl<'a, const N: usize> ProveCore<'a, N> {
    /// `bits` are the committed bits in circuit order and `tags` their tags.
    pub fn new(bits: &'a [u8], tags: &'a [Gf<N>], challenge: &[u8; 64]) -> Self {
        Self {
            bits,
            tags,
            next: 0,
            coefficients: Coefficients::new(Domain::Combination, challenge),
            constant: Gf::ZERO,
            linear: Gf::ZERO,
        }
    }

    fn committed(&mut self) -> Tagged<N> {
        let index = self.next;
        self.next += 1;
        match self.tags.get(index) {
            Some(tag) => Tagged {
                mask: bit_mask(self.bits, index),
                tag: *tag,
            },
            None => Tagged {
                mask: 0,
                tag: Gf::ZERO,
            },
        }
    }

    /// The constant and linear coefficients, or nothing if the circuit did not use exactly
    /// the `expected` committed bits it used when it was evaluated.
    pub fn finish(self, expected: usize) -> Option<(Gf<N>, Gf<N>)> {
        (self.next == expected).then_some((self.constant, self.linear))
    }
}

impl<const N: usize> Core for ProveCore<'_, N> {
    type Wire = Tagged<N>;

    fn secret(&mut self, _: Option<bool>) -> Tagged<N> {
        self.committed()
    }

    fn xor(&mut self, a: Tagged<N>, b: Tagged<N>) -> Tagged<N> {
        Tagged {
            mask: a.mask ^ b.mask,
            tag: a.tag ^ b.tag,
        }
    }

    fn not(&mut self, a: Tagged<N>) -> Tagged<N> {
        Tagged {
            mask: !a.mask,
            tag: a.tag,
        }
    }

    fn and(&mut self, a: Tagged<N>, b: Tagged<N>) -> Tagged<N> {
        let z = self.committed();
        let coefficient = self.coefficients.next();
        self.constant ^= coefficient * (a.tag * b.tag);
        self.linear ^= coefficient * (b.tag.and_mask(a.mask) ^ a.tag.and_mask(b.mask) ^ z.tag);
        z
    }

    fn assert_zero(&mut self, a: Tagged<N>) {
        let coefficient = self.coefficients.next();
        self.linear ^= coefficient * a.tag;
    }
}

pub(crate) struct VerifyCore<'a, const N: usize> {
    keys: &'a [Gf<N>],
    delta: Gf<N>,
    next: usize,
    coefficients: Coefficients<N>,
    products: Gf<N>,
    scaled: Gf<N>,
}

impl<'a, const N: usize> VerifyCore<'a, N> {
    /// `keys` are the keys of the committed bits in circuit order.
    pub fn new(keys: &'a [Gf<N>], delta: Gf<N>, challenge: &[u8; 64]) -> Self {
        Self {
            keys,
            delta,
            next: 0,
            coefficients: Coefficients::new(Domain::Combination, challenge),
            products: Gf::ZERO,
            scaled: Gf::ZERO,
        }
    }

    fn committed(&mut self) -> Gf<N> {
        let index = self.next;
        self.next += 1;
        self.keys.get(index).copied().unwrap_or(Gf::ZERO)
    }

    /// The combined left-hand side, or nothing if the circuit did not use exactly the
    /// `expected` committed bits.
    pub fn finish(self, expected: usize) -> Option<Gf<N>> {
        (self.next == expected).then_some(self.products ^ (self.delta * self.scaled))
    }
}

impl<const N: usize> Core for VerifyCore<'_, N> {
    type Wire = Gf<N>;

    fn secret(&mut self, _: Option<bool>) -> Gf<N> {
        self.committed()
    }

    fn xor(&mut self, a: Gf<N>, b: Gf<N>) -> Gf<N> {
        a ^ b
    }

    fn not(&mut self, a: Gf<N>) -> Gf<N> {
        a ^ self.delta
    }

    fn and(&mut self, a: Gf<N>, b: Gf<N>) -> Gf<N> {
        let z = self.committed();
        let coefficient = self.coefficients.next();
        self.products ^= coefficient * (a * b);
        self.scaled ^= coefficient * z;
        z
    }

    fn assert_zero(&mut self, a: Gf<N>) {
        let coefficient = self.coefficients.next();
        self.scaled ^= coefficient * a;
    }
}
