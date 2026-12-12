//! Depth-8 seed trees: commit to 256 leaf seeds, then reveal all of them but one.
//!
//! Nodes are numbered as in a heap: the root is 1, the children of `n` are `2n` and `2n + 1`,
//! and leaf `x` is node `256 + x`. A tree is stored as 512 seeds of `8N` bytes each; entry 0
//! is unused.

use crate::xof::{Domain, Xof};

pub(crate) const LEAVES: usize = 256;
pub(crate) const DEPTH: usize = 8;

fn expand<const N: usize>(salt: &[u8], repetition: usize, node: usize, tree: &mut [u8]) {
    let seed = 8 * N;
    let (parents, children) = tree.split_at_mut(2 * node * seed);
    Xof::new(Domain::Node)
        .absorb(salt)
        .absorb_u64(repetition as u64)
        .absorb_u64(node as u64)
        .absorb(&parents[node * seed..(node + 1) * seed])
        .fill(&mut children[..2 * seed]);
}

pub(crate) fn full_tree<const N: usize>(salt: &[u8], repetition: usize, root: &[u8]) -> Vec<u8> {
    let seed = 8 * N;
    let mut tree = vec![0u8; 2 * LEAVES * seed];
    tree[seed..2 * seed].copy_from_slice(root);
    for node in 1..LEAVES {
        expand::<N>(salt, repetition, node, &mut tree);
    }
    tree
}

pub(crate) fn leaf_seed<const N: usize>(tree: &[u8], leaf: usize) -> &[u8] {
    &tree[(LEAVES + leaf) * 8 * N..][..8 * N]
}

fn leaf_input(domain: Domain, salt: &[u8], repetition: usize, leaf: usize, seed: &[u8]) -> Xof {
    Xof::new(domain)
        .absorb(salt)
        .absorb_u64(repetition as u64)
        .absorb_u64(leaf as u64)
        .absorb(seed)
}

/// Binding commitment to one leaf seed; `out` has `16N` bytes.
pub(crate) fn leaf_commitment(
    salt: &[u8],
    repetition: usize,
    leaf: usize,
    seed: &[u8],
    out: &mut [u8],
) {
    leaf_input(Domain::LeafCommitment, salt, repetition, leaf, seed).fill(out);
}

/// The pseudorandom string a leaf contributes to the correlation.
pub(crate) fn leaf_stream(
    salt: &[u8],
    repetition: usize,
    leaf: usize,
    seed: &[u8],
    out: &mut [u8],
) {
    leaf_input(Domain::LeafStream, salt, repetition, leaf, seed).fill(out);
}

/// Appends the eight sibling seeds on the way from `hidden` up to the root's children.
pub(crate) fn open<const N: usize>(tree: &[u8], hidden: usize, out: &mut Vec<u8>) {
    let seed = 8 * N;
    let mut node = LEAVES + hidden;
    for _ in 0..DEPTH {
        out.extend_from_slice(&tree[(node ^ 1) * seed..][..seed]);
        node >>= 1;
    }
}

/// Rebuilds every seed that is not an ancestor of `hidden`. The entries on that path stay
/// zero and must not be read; in particular leaf `hidden` is unknown.
pub(crate) fn partial_tree<const N: usize>(
    salt: &[u8],
    repetition: usize,
    hidden: usize,
    path: &[u8],
) -> Vec<u8> {
    let seed = 8 * N;
    let mut tree = vec![0u8; 2 * LEAVES * seed];
    let mut known = [false; 2 * LEAVES];
    let mut node = LEAVES + hidden;
    for sibling_seed in path.chunks_exact(seed) {
        let sibling = node ^ 1;
        tree[sibling * seed..][..seed].copy_from_slice(sibling_seed);
        known[sibling] = true;
        node >>= 1;
    }
    for node in 2..LEAVES {
        if known[node] {
            expand::<N>(salt, repetition, node, &mut tree);
            known[2 * node] = true;
            known[2 * node + 1] = true;
        }
    }
    tree
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_rebuilds_every_other_leaf() {
        const N: usize = 3;
        let salt = [7u8; 48];
        let root = [9u8; 24];
        let tree = full_tree::<N>(&salt, 5, &root);
        for hidden in [0usize, 1, 2, 127, 128, 200, 255] {
            let mut path = Vec::new();
            open::<N>(&tree, hidden, &mut path);
            assert_eq!(path.len(), DEPTH * 8 * N);
            let rebuilt = partial_tree::<N>(&salt, 5, hidden, &path);
            for leaf in 0..LEAVES {
                if leaf == hidden {
                    assert_eq!(leaf_seed::<N>(&rebuilt, leaf), &[0u8; 24][..]);
                } else {
                    assert_eq!(leaf_seed::<N>(&rebuilt, leaf), leaf_seed::<N>(&tree, leaf));
                }
            }
        }
    }

    #[test]
    fn leaves_differ_across_repetitions_and_salts() {
        const N: usize = 2;
        let a = full_tree::<N>(&[1u8; 32], 0, &[3u8; 16]);
        let b = full_tree::<N>(&[1u8; 32], 1, &[3u8; 16]);
        let c = full_tree::<N>(&[2u8; 32], 0, &[3u8; 16]);
        assert_ne!(leaf_seed::<N>(&a, 0), leaf_seed::<N>(&b, 0));
        assert_ne!(leaf_seed::<N>(&a, 0), leaf_seed::<N>(&c, 0));
        assert_ne!(leaf_seed::<N>(&a, 0), leaf_seed::<N>(&a, 1));
    }
}
