//! GF(2^128), GF(2^192) and GF(2^256) as `N` little-endian 64-bit limbs.
//!
//! Portable and free of secret-dependent branches or table lookups. The carry-less
//! multiplication uses integer multiplications on operands with three empty bits between
//! every data bit, so that carries never reach the next data bit.

use std::ops::{BitXor, BitXorAssign, Mul};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Gf<const N: usize>(pub [u64; N]);

impl<const N: usize> Default for Gf<N> {
    fn default() -> Self {
        Self::ZERO
    }
}

impl<const N: usize> zeroize::DefaultIsZeroes for Gf<N> {}

impl<const N: usize> Gf<N> {
    pub const ZERO: Self = Self([0; N]);
    pub const ONE: Self = {
        let mut limbs = [0u64; N];
        limbs[0] = 1;
        Self(limbs)
    };

    /// Exponents of the reduction polynomial between its leading term and its constant 1:
    /// x^128 + x^7 + x^2 + x + 1, x^192 + x^7 + x^2 + x + 1, x^256 + x^10 + x^5 + x^2 + 1.
    const TAPS: [u32; 3] = match N {
        2 | 3 => [1, 2, 7],
        4 => [2, 5, 10],
        _ => panic!("GF(2^(64N)) is defined for N = 2, 3, 4 only"),
    };

    pub fn from_bytes(bytes: &[u8]) -> Self {
        assert_eq!(bytes.len(), 8 * N, "field element has 8N bytes");
        let mut limbs = [0u64; N];
        for (limb, chunk) in limbs.iter_mut().zip(bytes.chunks_exact(8)) {
            *limb = u64::from_le_bytes(chunk.try_into().expect("chunk of eight bytes"));
        }
        Self(limbs)
    }

    pub fn to_bytes(self) -> Vec<u8> {
        self.0.iter().flat_map(|limb| limb.to_le_bytes()).collect()
    }

    /// The element if `mask` is all ones, zero if it is all zeros.
    pub fn and_mask(self, mask: u64) -> Self {
        Self(self.0.map(|limb| limb & mask))
    }

    /// Multiplication by the generator x.
    pub fn mul_x(self) -> Self {
        let mut out = [0u64; N];
        let mut carry = 0u64;
        for (target, limb) in out.iter_mut().zip(self.0) {
            *target = (limb << 1) | carry;
            carry = limb >> 63;
        }
        let low = Self::TAPS.iter().fold(1u64, |acc, tap| acc | (1 << tap));
        out[0] ^= low & 0u64.wrapping_sub(carry);
        Self(out)
    }

    /// The element whose polynomial has the bits of `value` as its coefficients.
    pub fn from_small(value: u64) -> Self {
        let mut limbs = [0u64; N];
        limbs[0] = value;
        Self(limbs)
    }

    /// The product with `from_small(small)`. The time it takes depends on `small`, which
    /// must be public.
    pub fn mul_small(self, small: u64) -> Self {
        let (mut shifted, mut rest, mut out) = (self, small, Self::ZERO);
        while rest != 0 {
            if rest & 1 == 1 {
                out ^= shifted;
            }
            shifted = shifted.mul_x();
            rest >>= 1;
        }
        out
    }

    /// The inverse, or zero for zero: the power 2^(64N) - 2, which is the product of the
    /// squares self^2, self^4, ..., self^(2^(64N - 1)). For public elements only: the
    /// number of multiplications is fixed, but nothing else was looked at.
    pub fn invert(self) -> Self {
        let mut square = self * self;
        let mut out = square;
        for _ in 2..64 * N {
            square = square * square;
            out = out * square;
        }
        out
    }
}

impl<const N: usize> BitXor for Gf<N> {
    type Output = Self;
    fn bitxor(mut self, rhs: Self) -> Self {
        self ^= rhs;
        self
    }
}

impl<const N: usize> BitXorAssign for Gf<N> {
    fn bitxor_assign(&mut self, rhs: Self) {
        for (limb, other) in self.0.iter_mut().zip(rhs.0) {
            *limb ^= other;
        }
    }
}

impl<const N: usize> Mul for Gf<N> {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        let mut wide = [0u64; 8];
        for i in 0..N {
            for j in 0..N {
                let (low, high) = carryless(self.0[i], rhs.0[j]);
                wide[i + j] ^= low;
                wide[i + j + 1] ^= high;
            }
        }
        // Fold the upper half down, highest limb first: x^(64N) = x^t3 + x^t2 + x^t1 + 1.
        for i in (N..2 * N).rev() {
            let limb = wide[i];
            let mut low = limb;
            let mut high = 0u64;
            for tap in Self::TAPS {
                low ^= limb << tap;
                high ^= limb >> (64 - tap);
            }
            wide[i - N] ^= low;
            wide[i - N + 1] ^= high;
        }
        let mut out = [0u64; N];
        out.copy_from_slice(&wide[..N]);
        Self(out)
    }
}

/// Low 64 bits of the carry-less product.
fn carryless_low(x: u64, y: u64) -> u64 {
    const M: [u64; 4] = [
        0x1111_1111_1111_1111,
        0x2222_2222_2222_2222,
        0x4444_4444_4444_4444,
        0x8888_8888_8888_8888,
    ];
    let a = M.map(|mask| x & mask);
    let b = M.map(|mask| y & mask);
    let mut out = 0u64;
    for (k, mask) in M.iter().enumerate() {
        let mut sum = 0u64;
        for i in 0..4 {
            sum ^= a[i].wrapping_mul(b[(4 + k - i) % 4]);
        }
        out |= sum & mask;
    }
    out
}

/// Full 127-bit carry-less product as (low, high) limbs.
pub(crate) fn carryless(x: u64, y: u64) -> (u64, u64) {
    let low = carryless_low(x, y);
    let high = carryless_low(x.reverse_bits(), y.reverse_bits()).reverse_bits() >> 1;
    (low, high)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xof::{Domain, Xof};
    use sha3::digest::XofReader;

    fn samples<const N: usize>(count: usize) -> Vec<Gf<N>> {
        let mut reader = Xof::new(Domain::Seeds).absorb(b"field test").reader();
        let mut bytes = vec![0u8; 8 * N];
        let mut out = vec![Gf::ZERO, Gf::from_bytes(&vec![0xff; 8 * N])];
        for _ in 0..count {
            reader.read(&mut bytes);
            out.push(Gf::from_bytes(&bytes));
        }
        out
    }

    #[test]
    fn carryless_matches_shift_and_xor() {
        let mut reader = Xof::new(Domain::Seeds).absorb(b"carryless test").reader();
        let mut bytes = [0u8; 16];
        let mut cases = vec![
            (0, 0),
            (u64::MAX, u64::MAX),
            (1, u64::MAX),
            (1 << 63, 1 << 63),
        ];
        for _ in 0..2000 {
            reader.read(&mut bytes);
            cases.push((
                u64::from_le_bytes(bytes[..8].try_into().unwrap()),
                u64::from_le_bytes(bytes[8..].try_into().unwrap()),
            ));
        }
        for (x, y) in cases {
            let mut expected = 0u128;
            for bit in 0..64 {
                if x >> bit & 1 == 1 {
                    expected ^= u128::from(y) << bit;
                }
            }
            let (low, high) = carryless(x, y);
            assert_eq!(
                u128::from(low) | u128::from(high) << 64,
                expected,
                "{x:#x} * {y:#x}"
            );
        }
    }

    fn multiply_by_shifting<const N: usize>(a: Gf<N>, b: Gf<N>) -> Gf<N> {
        let mut shifted = b;
        let mut out = Gf::ZERO;
        for bit in 0..64 * N {
            out ^= shifted.and_mask(0u64.wrapping_sub(a.0[bit / 64] >> (bit % 64) & 1));
            shifted = shifted.mul_x();
        }
        out
    }

    fn multiplication_agrees<const N: usize>() {
        let values = samples::<N>(24);
        for a in &values {
            for b in &values {
                assert_eq!(*a * *b, multiply_by_shifting(*a, *b));
                assert_eq!(*a * *b, *b * *a);
            }
        }
        let (a, b, c) = (values[2], values[3], values[4]);
        assert_eq!((a * b) * c, a * (b * c));
        assert_eq!(a * (b ^ c), (a * b) ^ (a * c));
    }

    #[test]
    fn inverses_and_small_factors_agree_with_multiplication() {
        fn agree<const N: usize>() {
            assert_eq!(Gf::<N>::ZERO.invert(), Gf::ZERO);
            assert_eq!(Gf::<N>::ONE.invert(), Gf::ONE);
            for value in &samples::<N>(6)[1..] {
                assert_eq!(*value * value.invert(), Gf::ONE);
                for small in [0u64, 1, 2, 3, 7, 16, 0xff, u64::MAX] {
                    assert_eq!(value.mul_small(small), *value * Gf::from_small(small));
                }
            }
        }
        agree::<2>();
        agree::<3>();
        agree::<4>();
    }

    #[test]
    fn multiplication_agrees_with_shift_and_reduce() {
        multiplication_agrees::<2>();
        multiplication_agrees::<3>();
        multiplication_agrees::<4>();
    }

    // Polynomials over GF(2) of degree at most 319, for the irreducibility check only.
    type Poly = [u64; 5];

    fn degree(p: &Poly) -> Option<usize> {
        (0..320)
            .rev()
            .find(|bit| p[bit / 64] >> (bit % 64) & 1 == 1)
    }

    fn shifted(p: &Poly, by: usize) -> Poly {
        let mut out = [0u64; 5];
        for bit in 0..320 - by {
            if p[bit / 64] >> (bit % 64) & 1 == 1 {
                out[(bit + by) / 64] |= 1 << ((bit + by) % 64);
            }
        }
        out
    }

    fn gcd(mut a: Poly, mut b: Poly) -> Poly {
        while let Some(db) = degree(&b) {
            while let Some(da) = degree(&a) {
                if da < db {
                    break;
                }
                let s = shifted(&b, da - db);
                for (limb, other) in a.iter_mut().zip(s) {
                    *limb ^= other;
                }
            }
            std::mem::swap(&mut a, &mut b);
        }
        a
    }

    /// Rabin's test: f of degree n is irreducible iff x^(2^n) = x mod f and, for every prime
    /// q dividing n, x^(2^(n/q)) - x is coprime to f.
    fn modulus_is_irreducible<const N: usize>(prime_factors: &[usize]) {
        let n = 64 * N;
        let mut x = Gf::<N>::ZERO;
        x.0[0] = 2;
        let frobenius = |times: usize| (0..times).fold(x, |acc, _| acc * acc);
        assert_eq!(frobenius(n), x, "x^(2^n) must equal x");
        let mut modulus: Poly = [0; 5];
        modulus[N] = 1;
        modulus[0] = Gf::<N>::TAPS.iter().fold(1u64, |acc, tap| acc | (1 << tap));
        for q in prime_factors {
            let difference = frobenius(n / q) ^ x;
            let mut poly: Poly = [0; 5];
            poly[..N].copy_from_slice(&difference.0);
            assert_eq!(gcd(modulus, poly), [1, 0, 0, 0, 0], "n = {n}, q = {q}");
        }
    }

    #[test]
    fn moduli_are_irreducible() {
        modulus_is_irreducible::<2>(&[2]);
        modulus_is_irreducible::<3>(&[2, 3]);
        modulus_is_irreducible::<4>(&[2]);
    }
}
