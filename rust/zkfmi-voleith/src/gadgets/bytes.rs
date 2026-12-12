use crate::circuit::{Bit, Circuit, Core};

/// Eight wires, least-significant bit first.
pub type Byte<W> = [Bit<W>; 8];

pub fn constant<W: Copy>(bytes: &[u8]) -> Vec<Byte<W>> {
    bytes
        .iter()
        .map(|byte| std::array::from_fn(|bit| Bit::Const(byte >> bit & 1 == 1)))
        .collect()
}

/// `len` secret bytes. A value of any other length counts as no value at all, so that a
/// malformed witness is reported instead of being cut or padded.
pub fn secret<C: Core>(
    circuit: &mut Circuit<C>,
    len: usize,
    value: Option<&[u8]>,
) -> Vec<Byte<C::Wire>> {
    let value = value.filter(|value| value.len() == len);
    (0..len)
        .map(|index| {
            std::array::from_fn(|bit| circuit.secret(value.map(|v| v[index] >> bit & 1 == 1)))
        })
        .collect()
}

/// Asserts that two byte strings are equal. Strings of different lengths are never equal.
pub fn assert_equal<C: Core>(circuit: &mut Circuit<C>, a: &[Byte<C::Wire>], b: &[Byte<C::Wire>]) {
    if a.len() != b.len() {
        circuit.assert_zero(Bit::Const(true));
    }
    for (x, y) in a.iter().flatten().zip(b.iter().flatten()) {
        circuit.assert_equal(*x, *y);
    }
}
