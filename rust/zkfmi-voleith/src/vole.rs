//! One repetition of the correlation: 256 leaf strings folded into the prover's pair (u, V)
//! or, with one leaf missing, into the verifier's Q = V + u * delta.
//!
//! Strings are bit vectors packed least-significant bit first. For every bit position the
//! repetition yields one byte, and the bytes of all repetitions side by side form one field
//! element per position.

use zeroize::{Zeroize, Zeroizing};

use crate::field::Gf;
use crate::ggm::{self, DEPTH, LEAVES};
use crate::xof::{Domain, Xof};

pub(crate) fn xor_into(target: &mut [u8], source: &[u8]) {
    for (t, s) in target.iter_mut().zip(source) {
        *t ^= *s;
    }
}

/// Eight running sums; row `j` collects the strings whose label has bit `j` set.
struct Rows {
    rows: Vec<u8>,
    len: usize,
}

impl Rows {
    fn new(len: usize) -> Self {
        Self {
            rows: vec![0u8; DEPTH * len],
            len,
        }
    }

    fn add(&mut self, label: u8, string: &[u8]) {
        for (j, row) in self.rows.chunks_exact_mut(self.len).enumerate() {
            if label >> j & 1 == 1 {
                xor_into(row, string);
            }
        }
    }

    /// One byte per bit position: bit `j` of the byte is the position's bit in row `j`.
    fn columns(&self) -> Vec<u8> {
        let mut columns = vec![0u8; 8 * self.len];
        for (index, out) in columns.chunks_exact_mut(8).enumerate() {
            let mut matrix = 0u64;
            for j in 0..DEPTH {
                matrix |= u64::from(self.rows[j * self.len + index]) << (8 * j);
            }
            out.copy_from_slice(&transpose(matrix).to_le_bytes());
        }
        columns
    }
}

impl Drop for Rows {
    fn drop(&mut self) {
        self.rows.zeroize();
    }
}

/// Transposes an 8 x 8 bit matrix whose entry (row, column) is bit `8 * row + column`.
fn transpose(mut x: u64) -> u64 {
    let mut t = (x ^ (x << 28)) & 0x0f0f_0f0f_0000_0000;
    x ^= t ^ (t >> 28);
    t = (x ^ (x << 14)) & 0x3333_0000_3333_0000;
    x ^= t ^ (t >> 14);
    t = (x ^ (x << 7)) & 0x5500_5500_5500_5500;
    x ^= t ^ (t >> 7);
    x
}

fn commitment_digest(commitments: &[u8]) -> [u8; 64] {
    Xof::new(Domain::Repetition).absorb(commitments).digest()
}

pub(crate) struct Committed {
    pub tree: Vec<u8>,
    pub commitments: Vec<u8>,
    pub digest: [u8; 64],
    pub u: Vec<u8>,
    pub columns: Vec<u8>,
}

impl Drop for Committed {
    fn drop(&mut self) {
        self.tree.zeroize();
        self.u.zeroize();
        self.columns.zeroize();
    }
}

/// The prover's side of repetition `repetition` over `bytes * 8` bit positions.
pub(crate) fn commit<const N: usize>(
    salt: &[u8],
    repetition: usize,
    root: &[u8],
    bytes: usize,
) -> Committed {
    let tree = ggm::full_tree::<N>(salt, repetition, root);
    let mut commitments = vec![0u8; LEAVES * 16 * N];
    let mut rows = Rows::new(bytes);
    let mut u = vec![0u8; bytes];
    let mut string = Zeroizing::new(vec![0u8; bytes]);
    for (leaf, commitment) in commitments.chunks_exact_mut(16 * N).enumerate() {
        let seed = ggm::leaf_seed::<N>(&tree, leaf);
        ggm::leaf_commitment(salt, repetition, leaf, seed, commitment);
        ggm::leaf_stream(salt, repetition, leaf, seed, &mut string);
        xor_into(&mut u, &string);
        rows.add(leaf as u8, &string);
    }
    let digest = commitment_digest(&commitments);
    Committed {
        tree,
        commitments,
        digest,
        u,
        columns: rows.columns(),
    }
}

pub(crate) struct Opened {
    pub digest: [u8; 64],
    pub columns: Vec<u8>,
}

/// The verifier's side: every leaf except `hidden`, shifted so that the missing leaf carries
/// label zero, plus the published correction that aligns this repetition's u with the first.
pub(crate) fn reconstruct<const N: usize>(
    salt: &[u8],
    repetition: usize,
    hidden: usize,
    path: &[u8],
    hidden_commitment: &[u8],
    correction: Option<&[u8]>,
    bytes: usize,
) -> Opened {
    let tree = ggm::partial_tree::<N>(salt, repetition, hidden, path);
    let mut commitments = vec![0u8; LEAVES * 16 * N];
    let mut rows = Rows::new(bytes);
    let mut string = vec![0u8; bytes];
    for (leaf, commitment) in commitments.chunks_exact_mut(16 * N).enumerate() {
        if leaf == hidden {
            commitment.copy_from_slice(hidden_commitment);
            continue;
        }
        let seed = ggm::leaf_seed::<N>(&tree, leaf);
        ggm::leaf_commitment(salt, repetition, leaf, seed, commitment);
        ggm::leaf_stream(salt, repetition, leaf, seed, &mut string);
        rows.add((leaf ^ hidden) as u8, &string);
    }
    if let Some(correction) = correction {
        rows.add(hidden as u8, correction);
    }
    Opened {
        digest: commitment_digest(&commitments),
        columns: rows.columns(),
    }
}

/// Places repetition `i`'s byte for each position at byte `i` of that position's element.
/// The columns of several provers come one prover after the other, `repetitions` each, and
/// what the provers have for the same repetition is added.
pub(crate) fn assemble<'a, const N: usize>(
    columns: impl Iterator<Item = &'a Vec<u8>>,
    repetitions: usize,
    positions: usize,
) -> Vec<Gf<N>> {
    let mut out = vec![Gf::<N>::ZERO; positions];
    for (index, column) in columns.enumerate() {
        assert_eq!(column.len(), positions, "one byte per position");
        let repetition = index % repetitions;
        let (limb, shift) = (repetition / 8, 8 * (repetition % 8));
        for (element, byte) in out.iter_mut().zip(column) {
            element.0[limb] ^= u64::from(*byte) << shift;
        }
    }
    out
}

/// Runs `work(0..count)` on the available cores and returns the results in order.
pub(crate) fn for_each_repetition<T: Send>(
    count: usize,
    work: impl Fn(usize) -> T + Sync,
) -> Vec<T> {
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .clamp(1, count);
    let mut slots: Vec<Option<T>> = (0..count).map(|_| None).collect();
    std::thread::scope(|scope| {
        let work = &work;
        let handles: Vec<_> = (0..threads)
            .map(|first| {
                scope.spawn(move || {
                    (first..count)
                        .step_by(threads)
                        .map(|i| (i, work(i)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        for handle in handles {
            for (index, value) in handle.join().expect("repetition worker does not panic") {
                slots[index] = Some(value);
            }
        }
    });
    slots
        .into_iter()
        .map(|slot| slot.expect("every repetition ran"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transpose_matches_definition() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..500 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let x = state ^ (state >> 29);
            let mut expected = 0u64;
            for row in 0..8 {
                for column in 0..8 {
                    expected |= (x >> (8 * row + column) & 1) << (8 * column + row);
                }
            }
            assert_eq!(transpose(x), expected);
        }
    }

    /// The defining property of the whole construction: for every position,
    /// Q = V + u * delta, where the verifier never saw leaf delta.
    fn correlation_holds<const N: usize>() {
        let bytes = 40;
        let salt = vec![3u8; 16 * N];
        let roots: Vec<Vec<u8>> = (0..8 * N).map(|i| vec![i as u8 + 1; 8 * N]).collect();
        let committed: Vec<Committed> =
            for_each_repetition(8 * N, |i| commit::<N>(&salt, i, &roots[i], bytes));
        let delta_bytes: Vec<u8> = (0..8 * N).map(|i| (i * 37 + 11) as u8).collect();
        let delta = Gf::<N>::from_bytes(&delta_bytes);
        let opened: Vec<Opened> = for_each_repetition(8 * N, |i| {
            let hidden = delta_bytes[i] as usize;
            let mut path = Vec::new();
            ggm::open::<N>(&committed[i].tree, hidden, &mut path);
            let hidden_commitment = &committed[i].commitments[hidden * 16 * N..][..16 * N];
            let correction: Vec<u8> = committed[0]
                .u
                .iter()
                .zip(&committed[i].u)
                .map(|(a, b)| a ^ b)
                .collect();
            reconstruct::<N>(
                &salt,
                i,
                hidden,
                &path,
                hidden_commitment,
                (i > 0).then_some(&correction[..]),
                bytes,
            )
        });
        for (c, o) in committed.iter().zip(&opened) {
            assert_eq!(c.digest, o.digest);
        }
        let v = assemble::<N>(committed.iter().map(|c| &c.columns), 8 * N, 8 * bytes);
        let q = assemble::<N>(opened.iter().map(|o| &o.columns), 8 * N, 8 * bytes);
        let u = &committed[0].u;
        assert!(u.iter().any(|byte| *byte != 0) && v.iter().any(|e| *e != Gf::ZERO));
        for position in 0..8 * bytes {
            let bit = u64::from(u[position / 8] >> (position % 8) & 1);
            assert_eq!(
                q[position],
                v[position] ^ delta.and_mask(0u64.wrapping_sub(bit))
            );
        }
    }

    #[test]
    fn verifier_strings_equal_prover_strings_plus_u_times_delta() {
        correlation_holds::<2>();
        correlation_holds::<3>();
        correlation_holds::<4>();
    }
}
