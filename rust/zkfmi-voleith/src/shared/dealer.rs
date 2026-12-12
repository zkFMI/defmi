//! For whoever hands a witness or keys out in parts.
//!
//! Parties that already hold their components and keys, because they computed the witness
//! together, need none of this. These functions are for a caller that knows what it hands
//! out: a test, or one who shares a value of their own among the parties.

use rand_core::RngCore;
use zeroize::Zeroizing;

use crate::circuit::{Circuit, Core, Relation};
use crate::shared::access::{Access, Structure};
use crate::Error;

struct Inputs {
    bits: Zeroizing<Vec<bool>>,
    missing: bool,
}

impl Core for Inputs {
    type Wire = ();
    fn secret(&mut self, value: Option<bool>) {
        self.missing |= value.is_none();
        self.bits.push(value.unwrap_or(false));
    }
    fn xor(&mut self, _: (), _: ()) {}
    fn not(&mut self, _: ()) {}
    fn and(&mut self, _: (), _: ()) {}
    fn assert_zero(&mut self, _: ()) {}
}

/// The relation's secret input bits for a witness, in circuit order: the bits to share.
pub fn inputs<R: Relation>(
    relation: &R,
    witness: &R::Witness,
) -> Result<Zeroizing<Vec<bool>>, Error> {
    let mut circuit = Circuit::new(Inputs {
        bits: Zeroizing::new(Vec::new()),
        missing: false,
    });
    relation.synthesize(&mut circuit, Some(witness));
    let (core, _) = circuit.finish();
    if core.missing {
        return Err(Error::MissingWitness);
    }
    Ok(core.bits)
}

/// Splits every bit at random into one component for every set of `threshold` parties and
/// returns, for each party, the components it holds: bit `c` of a party's entry is
/// component `c`.
pub fn share(
    access: Access,
    bits: &[bool],
    rng: &mut impl RngCore,
) -> Result<Vec<Vec<u64>>, Error> {
    let structure = Structure::new(access)?;
    let all = u64::MAX >> (64 - structure.sets.len());
    let mut shares = vec![Vec::with_capacity(bits.len()); structure.parties];
    for bit in bits {
        let mut random = [0u8; 8];
        rng.try_fill_bytes(&mut random)
            .map_err(|_| Error::Entropy)?;
        // Every component but the first is random; the first makes the sum the bit.
        let mut components = u64::from_le_bytes(random) & all & !1;
        components |= u64::from(*bit) ^ u64::from(components.count_ones() & 1);
        for (share, held) in shares.iter_mut().zip(&structure.held) {
            share.push(components & held);
        }
    }
    Ok(shares)
}

/// A fresh key for every component, given to the parties that hold it: entry `c` of a
/// party's list is the key of component `c`, or nothing if the party does not hold it.
pub fn keys(access: Access, rng: &mut impl RngCore) -> Result<Vec<Vec<Option<[u8; 32]>>>, Error> {
    let structure = Structure::new(access)?;
    let mut fresh = Zeroizing::new(vec![[0u8; 32]; structure.sets.len()]);
    for key in fresh.iter_mut() {
        rng.try_fill_bytes(key).map_err(|_| Error::Entropy)?;
    }
    let of = |held: &u64| {
        fresh
            .iter()
            .enumerate()
            .map(|(component, key)| (held >> component & 1 == 1).then_some(*key))
            .collect()
    };
    Ok(structure.held.iter().map(of).collect())
}
