//! Binary Merkle tree over the account set (`V7` `accounts_root`) with inclusion proofs.
//!
//! Leaves are `H("QTN-ACCT-LEAF-V7|" || account_id || account_state_hash)` in ascending
//! `AccountId` order; inner nodes are `H("QTN-ACCT-NODE-V7|" || left || right)`. An odd node at
//! the end of a level is promoted unchanged. The tree shape is fully determined by
//! `(leaf_index, leaf_count)`, so proofs carry only the sibling hashes.

use crate::account_id::AccountId;
use crate::smt_ct::Hash256;
use cbor2::Cbor;
use serde_bytes::ByteArray;
use sha3::{Digest, Sha3_256};

const LEAF_TAG: &[u8] = b"QTN-ACCT-LEAF-V7|";
const NODE_TAG: &[u8] = b"QTN-ACCT-NODE-V7|";
const EMPTY_TAG: &[u8] = b"QTN-ACCT-EMPTY-V7|";

/// Leaf hash of one account.
pub fn account_leaf_hash(account_id: &AccountId, state_hash: &Hash256) -> Hash256 {
    let mut h = Sha3_256::new();
    h.update(LEAF_TAG);
    h.update(account_id.as_bytes());
    h.update(state_hash);
    h.finalize().into()
}

fn node_hash(left: &Hash256, right: &Hash256) -> Hash256 {
    let mut h = Sha3_256::new();
    h.update(NODE_TAG);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Merkle root of `leaves` (empty set: `H("QTN-ACCT-EMPTY-V7|")`).
pub fn merkle_root(leaves: &[Hash256]) -> Hash256 {
    if leaves.is_empty() {
        return Sha3_256::digest(EMPTY_TAG).into();
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [l, r] => node_hash(l, r),
                [single] => *single,
                _ => unreachable!(),
            })
            .collect();
    }
    level[0]
}

/// Inclusion proof for one leaf.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MerkleProof {
    #[cbor(key = 1)]
    pub leaf_index: u64,
    #[cbor(key = 2)]
    pub leaf_count: u64,
    /// Sibling hashes from the leaf level upwards (levels where the node is promoted have none).
    #[cbor(key = 3)]
    pub siblings: Vec<ByteArray<32>>,
}

/// Builds the inclusion proof for `leaves[index]`.
pub fn merkle_proof(leaves: &[Hash256], index: usize) -> Option<MerkleProof> {
    if index >= leaves.len() {
        return None;
    }
    let mut siblings = Vec::new();
    let mut level = leaves.to_vec();
    let mut i = index;
    while level.len() > 1 {
        let sib = if i % 2 == 1 { Some(i - 1) } else if i + 1 < level.len() { Some(i + 1) } else { None };
        if let Some(s) = sib {
            siblings.push(ByteArray::new(level[s]));
        }
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [l, r] => node_hash(l, r),
                [single] => *single,
                _ => unreachable!(),
            })
            .collect();
        i /= 2;
    }
    Some(MerkleProof {
        leaf_index: index as u64,
        leaf_count: leaves.len() as u64,
        siblings,
    })
}

/// Verifies that `leaf` is at `proof.leaf_index` of a tree with root `root`.
pub fn verify_merkle_proof(leaf: &Hash256, proof: &MerkleProof, root: &Hash256) -> bool {
    if proof.leaf_count == 0 || proof.leaf_index >= proof.leaf_count {
        return false;
    }
    let (mut i, mut n) = (proof.leaf_index, proof.leaf_count);
    let mut h = *leaf;
    let mut sibs = proof.siblings.iter();
    while n > 1 {
        if i % 2 == 1 {
            let Some(s) = sibs.next() else { return false };
            h = node_hash(s, &h);
        } else if i + 1 < n {
            let Some(s) = sibs.next() else { return false };
            h = node_hash(&h, s);
        }
        i /= 2;
        n = n.div_ceil(2);
    }
    sibs.next().is_none() && crate::ring::ct_eq_bytes(&h, root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proofs_verify_for_every_leaf_and_reject_tampering() {
        for n in [1usize, 2, 3, 5, 8, 13] {
            let leaves: Vec<Hash256> = (0..n)
                .map(|i| account_leaf_hash(&AccountId::from_bytes([i as u8 + 1; 16]), &[i as u8; 32]))
                .collect();
            let root = merkle_root(&leaves);
            for (i, leaf) in leaves.iter().enumerate() {
                let p = merkle_proof(&leaves, i).unwrap();
                assert!(verify_merkle_proof(leaf, &p, &root), "n={n} i={i}");
                let mut wrong_index = p.clone();
                wrong_index.leaf_index = (p.leaf_index + 1) % p.leaf_count;
                if n > 1 {
                    assert!(!verify_merkle_proof(leaf, &wrong_index, &root));
                }
                let mut extra = p.clone();
                extra.siblings.push(ByteArray::new([0u8; 32]));
                assert!(!verify_merkle_proof(leaf, &extra, &root));
                assert!(!verify_merkle_proof(&[0xEE; 32], &p, &root));
            }
        }
        assert_ne!(merkle_root(&[]), [0u8; 32]);
    }
}
