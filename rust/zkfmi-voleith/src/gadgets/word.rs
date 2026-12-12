//! 64-bit words for SHA-512.

use crate::circuit::{Bit, Circuit, Core};
use crate::gadgets::bytes::Byte;

pub(crate) type Word<W> = [Bit<W>; 64];

pub(crate) fn constant<W: Copy>(value: u64) -> Word<W> {
    std::array::from_fn(|bit| Bit::Const(value >> bit & 1 == 1))
}

/// Eight bytes, most significant first.
pub(crate) fn from_be_bytes<W: Copy>(bytes: &[Byte<W>]) -> Word<W> {
    std::array::from_fn(|bit| bytes[7 - bit / 8][bit % 8])
}

pub(crate) fn to_be_bytes<W: Copy>(word: &Word<W>) -> [Byte<W>; 8] {
    std::array::from_fn(|byte| std::array::from_fn(|bit| word[8 * (7 - byte) + bit]))
}

pub(crate) fn rotate_right<W: Copy>(word: &Word<W>, by: usize) -> Word<W> {
    std::array::from_fn(|bit| word[(bit + by) % 64])
}

pub(crate) fn shift_right<W: Copy>(word: &Word<W>, by: usize) -> Word<W> {
    std::array::from_fn(|bit| {
        if bit + by < 64 {
            word[bit + by]
        } else {
            Bit::Const(false)
        }
    })
}

pub(crate) fn xor<C: Core>(
    circuit: &mut Circuit<C>,
    a: &Word<C::Wire>,
    b: &Word<C::Wire>,
) -> Word<C::Wire> {
    std::array::from_fn(|bit| circuit.xor(a[bit], b[bit]))
}

/// Addition modulo 2^64: one multiplication gate per carry, 63 in all.
pub(crate) fn add<C: Core>(
    circuit: &mut Circuit<C>,
    a: &Word<C::Wire>,
    b: &Word<C::Wire>,
) -> Word<C::Wire> {
    let mut carry = Bit::Const(false);
    let mut out = [Bit::Const(false); 64];
    for bit in 0..64 {
        let x = circuit.xor(a[bit], carry);
        let y = circuit.xor(b[bit], carry);
        out[bit] = circuit.xor(x, b[bit]);
        if bit < 63 {
            // majority(a, b, carry) = ((a + carry) * (b + carry)) + carry
            let product = circuit.and(x, y);
            carry = circuit.xor(product, carry);
        }
    }
    out
}
