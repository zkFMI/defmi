//! Boolean circuits written as code.
//!
//! A relation calls `secret`, `xor`, `and` and `assert_zero` on a [`Circuit`]. The same calls
//! are replayed over four cores: counting, plain evaluation, proving and verifying. Constant
//! wires are folded here, so public inputs cost nothing and the cores only ever see wires
//! that depend on a secret.

use zeroize::Zeroizing;

/// What a circuit is replayed over.
pub trait Core {
    type Wire: Copy;
    /// A fresh committed bit. `value` is what the prover knows; other cores ignore it.
    fn secret(&mut self, value: Option<bool>) -> Self::Wire;
    fn xor(&mut self, a: Self::Wire, b: Self::Wire) -> Self::Wire;
    fn not(&mut self, a: Self::Wire) -> Self::Wire;
    /// A multiplication gate. Its output is a fresh committed bit.
    fn and(&mut self, a: Self::Wire, b: Self::Wire) -> Self::Wire;
    fn assert_zero(&mut self, a: Self::Wire);
}

#[derive(Clone, Copy, Debug)]
pub enum Bit<W> {
    Const(bool),
    Var(W),
}

pub struct Circuit<C: Core> {
    core: C,
    contradiction: bool,
}

impl<C: Core> Circuit<C> {
    pub(crate) fn new(core: C) -> Self {
        Self {
            core,
            contradiction: false,
        }
    }

    /// The core and whether a constant was asserted to be zero while being one.
    pub(crate) fn finish(self) -> (C, bool) {
        (self.core, self.contradiction)
    }

    pub fn secret(&mut self, value: Option<bool>) -> Bit<C::Wire> {
        Bit::Var(self.core.secret(value))
    }

    pub fn xor(&mut self, a: Bit<C::Wire>, b: Bit<C::Wire>) -> Bit<C::Wire> {
        match (a, b) {
            (Bit::Const(x), Bit::Const(y)) => Bit::Const(x ^ y),
            (Bit::Const(false), other) | (other, Bit::Const(false)) => other,
            (Bit::Const(true), Bit::Var(w)) | (Bit::Var(w), Bit::Const(true)) => {
                Bit::Var(self.core.not(w))
            }
            (Bit::Var(x), Bit::Var(y)) => Bit::Var(self.core.xor(x, y)),
        }
    }

    pub fn not(&mut self, a: Bit<C::Wire>) -> Bit<C::Wire> {
        match a {
            Bit::Const(x) => Bit::Const(!x),
            Bit::Var(w) => Bit::Var(self.core.not(w)),
        }
    }

    pub fn and(&mut self, a: Bit<C::Wire>, b: Bit<C::Wire>) -> Bit<C::Wire> {
        match (a, b) {
            (Bit::Const(false), _) | (_, Bit::Const(false)) => Bit::Const(false),
            (Bit::Const(true), other) | (other, Bit::Const(true)) => other,
            (Bit::Var(x), Bit::Var(y)) => Bit::Var(self.core.and(x, y)),
        }
    }

    pub fn assert_zero(&mut self, a: Bit<C::Wire>) {
        match a {
            Bit::Const(false) => {}
            Bit::Const(true) => self.contradiction = true,
            Bit::Var(w) => self.core.assert_zero(w),
        }
    }

    pub fn assert_equal(&mut self, a: Bit<C::Wire>, b: Bit<C::Wire>) {
        let difference = self.xor(a, b);
        self.assert_zero(difference);
    }
}

/// A statement to prove: public values that fix a circuit, and the secret that satisfies it.
pub trait Relation {
    type Witness;

    /// Canonical bytes of every public value the circuit depends on. Proofs are bound to
    /// these bytes; two relations with the same bytes must build the same circuit.
    fn statement(&self) -> Vec<u8>;

    /// Builds the circuit. The sequence of calls must depend on `self` only; `witness` may
    /// only supply the values passed to `secret`.
    fn synthesize<C: Core>(&self, circuit: &mut Circuit<C>, witness: Option<&Self::Witness>);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Shape {
    pub secrets: usize,
    pub ands: usize,
    pub assertions: usize,
}

impl Shape {
    /// Bits the prover commits to: one per secret input and one per multiplication gate.
    pub fn committed(&self) -> usize {
        self.secrets + self.ands
    }
}

#[derive(Default)]
pub(crate) struct CountCore(pub Shape);

impl Core for CountCore {
    type Wire = ();
    fn secret(&mut self, _: Option<bool>) {
        self.0.secrets += 1;
    }
    fn xor(&mut self, _: (), _: ()) {}
    fn not(&mut self, _: ()) {}
    fn and(&mut self, _: (), _: ()) {
        self.0.ands += 1;
    }
    fn assert_zero(&mut self, _: ()) {
        self.0.assertions += 1;
    }
}

/// Evaluates the circuit on the prover's values and records every committed bit in order.
/// The record's last buffer is wiped when it is dropped, however the evaluation ends; the
/// smaller buffers it outgrew on the way are not.
#[derive(Default)]
pub(crate) struct PlainCore {
    pub shape: Shape,
    pub bits: Zeroizing<Vec<u8>>,
    pub unsatisfied: bool,
    pub missing: bool,
}

impl PlainCore {
    fn commit(&mut self, bit: bool) -> bool {
        let index = self.shape.committed();
        if index.is_multiple_of(8) {
            self.bits.push(0);
        }
        self.bits[index / 8] |= u8::from(bit) << (index % 8);
        bit
    }
}

impl Core for PlainCore {
    type Wire = bool;
    fn secret(&mut self, value: Option<bool>) -> bool {
        self.missing |= value.is_none();
        let bit = self.commit(value.unwrap_or(false));
        self.shape.secrets += 1;
        bit
    }
    fn xor(&mut self, a: bool, b: bool) -> bool {
        a ^ b
    }
    fn not(&mut self, a: bool) -> bool {
        !a
    }
    fn and(&mut self, a: bool, b: bool) -> bool {
        let bit = self.commit(a & b);
        self.shape.ands += 1;
        bit
    }
    fn assert_zero(&mut self, a: bool) {
        self.unsatisfied |= a;
        self.shape.assertions += 1;
    }
}
