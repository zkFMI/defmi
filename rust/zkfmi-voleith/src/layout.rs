//! Sizes that follow from the security level and the number of committed bits, and the
//! byte layout of a proof.

use crate::ggm::DEPTH;

pub(crate) struct Layout {
    limbs: usize,
    /// Parties that each committed a correlation of their own: one for an ordinary proof.
    provers: usize,
    /// Committed bits rounded up to a multiple of 64.
    pub witness_bits: usize,
}

pub(crate) struct Parts<'a> {
    pub salt: &'a [u8],
    pub corrections: &'a [u8],
    pub image: &'a [u8],
    pub masked_witness: &'a [u8],
    pub linear: &'a [u8],
    pub openings: &'a [u8],
    pub challenge: &'a [u8],
}

impl Layout {
    pub fn new(limbs: usize, committed: usize, provers: usize) -> Self {
        Self {
            limbs,
            provers,
            witness_bits: committed.div_ceil(64) * 64,
        }
    }

    /// Security parameter in bits; also the size of the field.
    pub fn lambda(&self) -> usize {
        64 * self.limbs
    }
    pub fn seed(&self) -> usize {
        8 * self.limbs
    }
    pub fn commitment(&self) -> usize {
        16 * self.limbs
    }
    pub fn repetitions(&self) -> usize {
        8 * self.limbs
    }
    pub fn witness_bytes(&self) -> usize {
        self.witness_bits / 8
    }
    /// Output bytes of the consistency hash.
    pub fn image(&self) -> usize {
        self.seed() + 8
    }
    /// Correlation positions: the witness, the mask of the gate check, the mask of the
    /// consistency hash.
    pub fn positions(&self) -> usize {
        self.witness_bits + self.lambda() + 8 * self.image()
    }
    pub fn position_bytes(&self) -> usize {
        self.positions() / 8
    }
    pub fn opening(&self) -> usize {
        DEPTH * self.seed() + self.commitment()
    }

    fn sizes(&self) -> [usize; 7] {
        [
            self.commitment(),
            (self.repetitions() - 1) * self.position_bytes(),
            self.image(),
            self.witness_bytes(),
            self.seed(),
            self.provers * self.repetitions() * self.opening(),
            self.seed(),
        ]
    }

    pub fn proof_len(&self) -> usize {
        self.sizes().iter().sum()
    }

    pub fn split<'a>(&self, proof: &'a [u8]) -> Option<Parts<'a>> {
        if proof.len() != self.proof_len() {
            return None;
        }
        let mut rest = proof;
        let mut take = |len: usize| {
            let (head, tail) = rest.split_at(len);
            rest = tail;
            head
        };
        let [salt, corrections, image, masked_witness, linear, openings, challenge] =
            self.sizes().map(&mut take);
        Some(Parts {
            salt,
            corrections,
            image,
            masked_witness,
            linear,
            openings,
            challenge,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_length_is_limbs_bytes_per_committed_bit_plus_a_constant() {
        for (limbs, constant) in [(2usize, 3_248usize), (3, 7_176), (4, 12_640)] {
            for committed in [0usize, 1, 64, 65, 1_000_000] {
                let layout = Layout::new(limbs, committed, 1);
                let rounded = committed.div_ceil(64) * 64;
                assert_eq!(layout.proof_len(), limbs * rounded + constant);
                assert!(layout.split(&vec![0u8; layout.proof_len()]).is_some());
                assert!(layout.split(&vec![0u8; layout.proof_len() + 1]).is_none());
                // Every further prover adds the openings of its own seed trees and nothing else.
                let openings = layout.repetitions() * layout.opening();
                assert_eq!(openings, [0, 0, 2_560, 5_760, 10_240][limbs]);
                for provers in [2usize, 3, 7] {
                    assert_eq!(
                        Layout::new(limbs, committed, provers).proof_len(),
                        layout.proof_len() + (provers - 1) * openings
                    );
                }
            }
        }
    }
}
