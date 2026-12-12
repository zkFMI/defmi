//! The check that all repetitions were corrected to the same u.
//!
//! A uniformly random GF(2)-linear map H = [R | I] with `64N + 64` output bits is drawn from
//! the transcript. The prover publishes H(u) and a digest of H applied to V; the verifier
//! applies H to Q and removes H(u) * delta. The identity block adds the last `64N + 64`
//! positions unchanged, which is what hides R * u.

use sha3::digest::XofReader;

use crate::field::Gf;
use crate::vole::xor_into;
use crate::xof::{Domain, Xof};

const BATCH: usize = 1024;

/// Returns (H(bits), H(elements)). `bits` is absent on the verifier's side, which has no u.
pub(crate) fn hash<const N: usize>(
    challenge: &[u8; 64],
    elements: &[Gf<N>],
    bits: Option<&[u8]>,
) -> (Vec<u8>, Vec<Gf<N>>) {
    let groups = 8 * N + 8;
    let data = elements.len() - 8 * groups;
    let mut reader = Xof::new(Domain::Matrix).absorb(challenge).reader();
    let mut columns = vec![0u8; BATCH * groups];
    // table[group][value] collects the elements whose matrix column has `value` in byte
    // `group`; the indices are public, the collected elements are not.
    let mut table = vec![Gf::<N>::ZERO; groups * 256];
    let mut image = vec![0u8; groups];
    for start in (0..data).step_by(BATCH) {
        let count = BATCH.min(data - start);
        reader.read(&mut columns[..count * groups]);
        for (offset, column) in columns[..count * groups].chunks_exact(groups).enumerate() {
            let position = start + offset;
            let element = elements[position];
            for (group, byte) in column.iter().enumerate() {
                table[group * 256 + usize::from(*byte)] ^= element;
            }
            if let Some(bits) = bits {
                let mask = 0u8.wrapping_sub(bits[position / 8] >> (position % 8) & 1);
                for (target, byte) in image.iter_mut().zip(column) {
                    *target ^= byte & mask;
                }
            }
        }
    }
    let mut rows = vec![Gf::<N>::ZERO; 8 * groups];
    for (group, entries) in table.chunks_exact(256).enumerate() {
        for (value, element) in entries.iter().enumerate() {
            for bit in 0..8 {
                if value >> bit & 1 == 1 {
                    rows[8 * group + bit] ^= *element;
                }
            }
        }
    }
    for (row, mask) in rows.iter_mut().zip(&elements[data..]) {
        *row ^= *mask;
    }
    if let Some(bits) = bits {
        xor_into(&mut image, &bits[data / 8..]);
    }
    (image, rows)
}

pub(crate) fn digest<const N: usize>(rows: &[Gf<N>]) -> [u8; 64] {
    rows.iter()
        .fold(Xof::new(Domain::Rows), |xof, row| {
            xof.absorb(&row.to_bytes())
        })
        .digest()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same map, one matrix bit at a time.
    fn hash_by_definition<const N: usize>(
        challenge: &[u8; 64],
        elements: &[Gf<N>],
        bits: &[u8],
    ) -> (Vec<u8>, Vec<Gf<N>>) {
        let groups = 8 * N + 8;
        let data = elements.len() - 8 * groups;
        let mut matrix = vec![0u8; data * groups];
        Xof::new(Domain::Matrix).absorb(challenge).fill(&mut matrix);
        let mut image = vec![0u8; groups];
        let mut rows = vec![Gf::<N>::ZERO; 8 * groups];
        for row in 0..8 * groups {
            let mut bit_sum = 0u8;
            for position in 0..data {
                if matrix[position * groups + row / 8] >> (row % 8) & 1 == 1 {
                    rows[row] ^= elements[position];
                    bit_sum ^= bits[position / 8] >> (position % 8) & 1;
                }
            }
            rows[row] ^= elements[data + row];
            bit_sum ^= bits[(data + row) / 8] >> ((data + row) % 8) & 1;
            image[row / 8] |= bit_sum << (row % 8);
        }
        (image, rows)
    }

    fn agrees<const N: usize>(data_bits: usize) {
        let groups = 8 * N + 8;
        let positions = data_bits + 8 * groups;
        let mut bytes = vec![0u8; positions * 8 * N + positions / 8];
        Xof::new(Domain::Seeds)
            .absorb(b"consistency test")
            .fill(&mut bytes);
        let (element_bytes, bits) = bytes.split_at(positions * 8 * N);
        let elements: Vec<Gf<N>> = element_bytes
            .chunks_exact(8 * N)
            .map(Gf::from_bytes)
            .collect();
        let challenge = [5u8; 64];
        let fast = hash::<N>(&challenge, &elements, Some(bits));
        assert_eq!(fast, hash_by_definition::<N>(&challenge, &elements, bits));
        assert_eq!(hash::<N>(&challenge, &elements, None).1, fast.1);
    }

    #[test]
    fn bucketed_hash_matches_the_matrix_definition() {
        agrees::<2>(64);
        agrees::<3>(2048 + 64);
        agrees::<4>(128);
    }
}
