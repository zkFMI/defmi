//! Unsigned integers as bit vectors, least-significant bit first.

use crate::circuit::{Bit, Circuit, Core};
use crate::gadgets::bytes::Byte;

/// The bits of a number given as big-endian bytes.
pub fn from_be_bytes<W: Copy>(bytes: &[Byte<W>]) -> Vec<Bit<W>> {
    bytes.iter().rev().flatten().copied().collect()
}

pub fn constant<W: Copy>(value: u128, width: usize) -> Vec<Bit<W>> {
    (0..width)
        .map(|bit| Bit::Const(bit < 128 && value >> bit & 1 == 1))
        .collect()
}

/// a + b without wrapping: the result is one bit longer than the longer operand.
fn add<C: Core>(
    circuit: &mut Circuit<C>,
    a: &[Bit<C::Wire>],
    b: &[Bit<C::Wire>],
) -> Vec<Bit<C::Wire>> {
    let width = a.len().max(b.len());
    let at =
        |bits: &[Bit<C::Wire>], index: usize| bits.get(index).copied().unwrap_or(Bit::Const(false));
    let mut carry = Bit::Const(false);
    let mut out = Vec::with_capacity(width + 1);
    for index in 0..width {
        let (p, q) = (at(a, index), at(b, index));
        if matches!((p, q), (Bit::Const(false), Bit::Const(false))) {
            // Nothing to add at this position: the carry lands here and stops.
            out.push(carry);
            carry = Bit::Const(false);
            continue;
        }
        let x = circuit.xor(p, carry);
        let y = circuit.xor(q, carry);
        out.push(circuit.xor(x, q));
        let product = circuit.and(x, y);
        carry = circuit.xor(product, carry);
    }
    out.push(carry);
    out
}

/// The exact sum of the terms; no term and no partial sum is reduced.
pub fn sum<C: Core>(circuit: &mut Circuit<C>, terms: &[Vec<Bit<C::Wire>>]) -> Vec<Bit<C::Wire>> {
    terms
        .iter()
        .fold(Vec::new(), |total, term| add(circuit, &total, term))
}

/// Asserts that two numbers are equal; the shorter one is extended with zeros.
pub fn assert_equal<C: Core>(circuit: &mut Circuit<C>, a: &[Bit<C::Wire>], b: &[Bit<C::Wire>]) {
    for index in 0..a.len().max(b.len()) {
        let x = a.get(index).copied().unwrap_or(Bit::Const(false));
        let y = b.get(index).copied().unwrap_or(Bit::Const(false));
        circuit.assert_equal(x, y);
    }
}
