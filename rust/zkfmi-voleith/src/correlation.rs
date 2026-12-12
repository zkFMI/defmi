//! One prover's correlation: its seed trees, the u they are corrected to, and a tag for
//! every position.

use zeroize::Zeroizing;

use crate::field::Gf;
use crate::ggm;
use crate::layout::Layout;
use crate::vole::{self, Committed};

pub(crate) struct Correlation<const N: usize> {
    repetitions: Vec<Committed>,
}

impl<const N: usize> Correlation<N> {
    /// Commits the seed trees of prover number `prover`; `roots` holds one seed for each.
    /// A tree is numbered among all the trees of the proof, so no two provers hash alike.
    pub fn commit(layout: &Layout, salt: &[u8], prover: usize, roots: &[u8]) -> Self {
        assert_eq!(
            roots.len(),
            layout.repetitions() * layout.seed(),
            "one root for every repetition"
        );
        let first = prover * layout.repetitions();
        let repetitions = vole::for_each_repetition(layout.repetitions(), |i| {
            vole::commit::<N>(
                salt,
                first + i,
                &roots[i * layout.seed()..][..layout.seed()],
                layout.position_bytes(),
            )
        });
        Self { repetitions }
    }

    /// What binds the prover to each tree's leaves.
    pub fn digests(&self) -> impl Iterator<Item = &[u8; 64]> {
        self.repetitions.iter().map(|repetition| &repetition.digest)
    }

    /// The u of the first repetition, which every other one is corrected to.
    pub fn u(&self) -> &[u8] {
        &self.repetitions[0].u
    }

    /// For every repetition after the first, side by side: what turns its u into the first.
    pub fn corrections(&self) -> Vec<u8> {
        let u = self.u();
        self.repetitions[1..]
            .iter()
            .flat_map(move |repetition| u.iter().zip(&repetition.u).map(|(a, b)| a ^ b))
            .collect()
    }

    pub fn tags(&self, layout: &Layout) -> Zeroizing<Vec<Gf<N>>> {
        Zeroizing::new(vole::assemble::<N>(
            self.repetitions
                .iter()
                .map(|repetition| &repetition.columns),
            layout.repetitions(),
            layout.positions(),
        ))
    }

    /// Appends, for every tree, the seeds that give all its leaves but the one `challenge`
    /// names, and that leaf's commitment.
    pub fn open(&self, layout: &Layout, challenge: &[u8], out: &mut Vec<u8>) {
        for (repetition, hidden) in self.repetitions.iter().zip(challenge) {
            let hidden = usize::from(*hidden);
            ggm::open::<N>(&repetition.tree, hidden, out);
            out.extend_from_slice(
                &repetition.commitments[hidden * layout.commitment()..][..layout.commitment()],
            );
        }
    }
}
