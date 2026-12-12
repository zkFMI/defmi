//! Who holds what when a witness is shared.
//!
//! A secret bit is the sum of one component for every set of `threshold` parties, and a
//! component is held by every party outside its set. Any `threshold` parties together miss
//! the component of their own set, so the bit stays hidden from them. Any two components
//! have a party that holds both, because two sets together have fewer than all parties, so
//! every product of components can be computed by someone who already knows both factors.
//!
//! The same components give a value of a polynomial of degree `threshold` to every party:
//! the polynomial that is the bit at zero. That is the form in which the parties multiply
//! bits with field elements.

use crate::field::Gf;
use crate::Error;

/// `parties` parties, of whom any `threshold` together learn nothing about the witness.
/// The threshold must be at least one and below half of the parties.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    pub parties: usize,
    pub threshold: usize,
}

impl Access {
    /// The parties that commit a correlation of their own; the proof carries the seed trees
    /// of each. One more than the threshold, so that one of them is outside any group that
    /// the threshold allows to collude.
    pub const fn provers(&self) -> usize {
        self.threshold + 1
    }
}

pub(crate) struct Structure {
    pub parties: usize,
    pub threshold: usize,
    /// `sets[c]`: the parties, as a bit mask, that do not hold component `c`.
    pub sets: Vec<u64>,
    /// `held[j]`: the components, as a bit mask, that party `j` holds.
    pub held: Vec<u64>,
    /// `products[j][c]`: the components whose product with component `c` party `j` computes.
    /// Every pair of components is in exactly one party's list.
    pub products: Vec<Vec<u64>>,
    /// `open[j]`: when party `j` shares a value afresh, all its components but this one are
    /// pseudorandom bits the holders already have; this one makes the sum right and is sent
    /// to its other holders.
    pub open: Vec<usize>,
    /// `pseudorandom[c]`: the parties whose fresh sharings put a pseudorandom bit into
    /// component `c`; the other holders of `c` send theirs.
    pub pseudorandom: Vec<u16>,
    /// `owned[g]`: the components that prover `g` adds to its masked witness. Every
    /// component is owned by exactly one prover, who holds it.
    pub owned: Vec<u64>,
}

impl Structure {
    pub fn new(access: Access) -> Result<Self, Error> {
        let Access { parties, threshold } = access;
        if threshold == 0 || 2 * threshold >= parties || parties > 16 {
            return Err(Error::Access);
        }
        let sets: Vec<u64> = (0..1u64 << parties)
            .filter(|set| set.count_ones() as usize == threshold)
            .collect();
        if sets.len() > 64 {
            return Err(Error::Access);
        }
        let outside = |party: usize, component: usize| sets[component] >> party & 1 == 0;
        let components = |keep: &dyn Fn(usize) -> bool| -> u64 {
            (0..sets.len())
                .filter(|component| keep(*component))
                .fold(0, |mask, component| mask | 1 << component)
        };
        let held: Vec<u64> = (0..parties)
            .map(|party| components(&|component| outside(party, component)))
            .collect();
        // The lowest party outside both sets.
        let computes = |a: usize, b: usize| (!(sets[a] | sets[b])).trailing_zeros() as usize;
        let products = (0..parties)
            .map(|party| {
                (0..sets.len())
                    .map(|a| components(&|b| computes(a, b) == party))
                    .collect()
            })
            .collect();
        let open: Vec<usize> = held
            .iter()
            .map(|mask| mask.trailing_zeros() as usize)
            .collect();
        let pseudorandom = (0..sets.len())
            .map(|component| {
                (0..parties)
                    .filter(|party| outside(*party, component) && open[*party] != component)
                    .fold(0u16, |mask, party| mask | 1 << party)
            })
            .collect();
        // The lowest party outside a set is among the first `threshold + 1` parties.
        let owned = (0..=threshold)
            .map(|prover| {
                components(&|component| (!sets[component]).trailing_zeros() as usize == prover)
            })
            .collect();
        Ok(Self {
            parties,
            threshold,
            sets,
            held,
            products,
            open,
            pseudorandom,
            owned,
        })
    }

    /// The parties that hold a component, lowest first.
    pub fn holders(&self, component: usize) -> impl Iterator<Item = usize> + '_ {
        (0..self.parties).filter(move |party| self.sets[component] >> party & 1 == 0)
    }
}

/// The parties' points on the polynomials, and the constants that go with them.
pub(crate) struct Points<const N: usize> {
    /// `weights[j][c]`: the value at party `j`'s point of the polynomial of degree
    /// `threshold` that is one at zero and zero at the points of set `c`. The sum of a
    /// party's components, each times its weight, is the party's value of the polynomial
    /// that is the shared bit at zero.
    pub weights: Vec<Vec<Gf<N>>>,
    /// `at_zero[j]`: what party `j`'s value counts for in the value at zero of a polynomial
    /// of degree below the number of parties.
    pub at_zero: Vec<Gf<N>>,
    points: Vec<Gf<N>>,
    threshold: usize,
}

impl<const N: usize> Points<N> {
    pub fn new(structure: &Structure) -> Self {
        let points: Vec<Gf<N>> = (0..structure.parties)
            .map(|party| Gf::from_small(party as u64 + 1))
            .collect();
        let weights = points
            .iter()
            .map(|point| {
                structure
                    .sets
                    .iter()
                    .map(|set| {
                        points
                            .iter()
                            .enumerate()
                            .filter(|(party, _)| *set >> *party & 1 == 1)
                            .fold(Gf::ONE, |product, (_, member)| {
                                product * (*member ^ *point) * member.invert()
                            })
                    })
                    .collect()
            })
            .collect();
        let at_zero = points
            .iter()
            .enumerate()
            .map(|(party, point)| {
                points
                    .iter()
                    .enumerate()
                    .filter(|(other, _)| *other != party)
                    .fold(Gf::ONE, |product, (_, other)| {
                        product * *other * (*other ^ *point).invert()
                    })
            })
            .collect();
        Self {
            weights,
            at_zero,
            points,
            threshold: structure.threshold,
        }
    }

    /// Whether the parties' values are those of one polynomial of degree at most the
    /// threshold: the first `threshold + 1` values fix it, and the others must lie on it.
    pub fn on_one_polynomial(&self, values: &[Gf<N>]) -> bool {
        let fixed = self.threshold + 1;
        (fixed..values.len()).all(|party| {
            let expected = (0..fixed).fold(Gf::ZERO, |sum, i| {
                let weight = (0..fixed).filter(|m| *m != i).fold(Gf::ONE, |product, m| {
                    product
                        * (self.points[party] ^ self.points[m])
                        * (self.points[i] ^ self.points[m]).invert()
                });
                sum ^ (weight * values[i])
            });
            expected == values[party]
        })
    }
}
