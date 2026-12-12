//! Reading one entry of a public table at a secret position.
//!
//! The position becomes one wire per entry, exactly one of which carries 1. Because the
//! table is public, each output bit is then a plain sum of those wires and costs no gate.

use crate::circuit::{Bit, Circuit, Core};
use crate::gadgets::bytes::Byte;

/// `2^index.len()` wires; the wire at the position `index` encodes is 1, all others 0.
/// Costs `2^index.len() - 2` multiplication gates.
pub fn one_hot<C: Core>(circuit: &mut Circuit<C>, index: &[Bit<C::Wire>]) -> Vec<Bit<C::Wire>> {
    let mut wires = vec![Bit::Const(true)];
    for bit in index.iter().rev() {
        let mut next = Vec::with_capacity(2 * wires.len());
        for wire in &wires {
            let high = circuit.and(*wire, *bit);
            next.push(circuit.xor(*wire, high));
            next.push(high);
        }
        wires = next;
    }
    wires
}

/// The `width`-byte entry of `table` at the hidden position. Positions past the end of the
/// table read as zero bytes; a table that is longer than `one_hot`, or not a whole number of
/// entries, cannot be read and makes the circuit unsatisfiable.
pub fn read<C: Core>(
    circuit: &mut Circuit<C>,
    one_hot: &[Bit<C::Wire>],
    table: &[u8],
    width: usize,
) -> Vec<Byte<C::Wire>> {
    let mut out = vec![[Bit::Const(false); 8]; width];
    if width == 0 || !table.len().is_multiple_of(width) || table.len() / width > one_hot.len() {
        circuit.assert_zero(Bit::Const(true));
        return out;
    }
    for (entry, wire) in table.chunks_exact(width).zip(one_hot) {
        for (byte, target) in entry.iter().zip(out.iter_mut()) {
            for (bit, slot) in target.iter_mut().enumerate() {
                if byte >> bit & 1 == 1 {
                    *slot = circuit.xor(*slot, *wire);
                }
            }
        }
    }
    out
}
