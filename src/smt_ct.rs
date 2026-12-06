//! 256-Level Sparse Merkle Certificate Transparency & Real-Time Revocation State Tree.
//! Uses RFC 6962 / RFC 9162 domain separation (`0x00` leaf, `0x01` internal node) over SHA3-256
//! and bitmask-compressed audit paths (~100-200 bytes) for embedding directly inside X.509v3 extensions.

use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;

pub type Hash256 = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertLifecycleStatus {
    Active,
    Revoked { reason_code: u8 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtCertRecord {
    pub serial_bytes: Vec<u8>,
    pub subject_dn: String,
    pub spki_sha256: Hash256,
    pub logged_at_height: u64,
    pub updated_at_height: u64,
    pub status: CertLifecycleStatus,
}

impl CtCertRecord {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(b"QTN-CT-LEAF-V1|");
        out.push(self.serial_bytes.len() as u8);
        out.extend_from_slice(&self.serial_bytes);
        let subj = self.subject_dn.as_bytes();
        out.extend_from_slice(&(subj.len() as u16).to_be_bytes());
        out.extend_from_slice(subj);
        out.extend_from_slice(&self.spki_sha256);
        out.extend_from_slice(&self.logged_at_height.to_be_bytes());
        out.extend_from_slice(&self.updated_at_height.to_be_bytes());
        match self.status {
            CertLifecycleStatus::Active => {
                out.push(0x01);
                out.push(0x00);
            }
            CertLifecycleStatus::Revoked { reason_code } => {
                out.push(0x02);
                out.push(reason_code);
            }
        }
        out
    }

    pub fn leaf_hash(&self) -> Hash256 {
        let mut h = Sha3_256::new();
        h.update([0x00]); // Leaf domain separator
        h.update(self.canonical_bytes());
        h.finalize().into()
    }
}

#[inline]
pub fn hash_internal(left: &Hash256, right: &Hash256) -> Hash256 {
    let mut h = Sha3_256::new();
    h.update([0x01]); // Internal node domain separator
    h.update(left);
    h.update(right);
    h.finalize().into()
}

pub fn cert_smt_key(issuer_ski: &[u8; 20], serial_bytes: &[u8]) -> Hash256 {
    let mut h = Sha3_256::new();
    h.update(b"QTN-SMT-KEY-V1|");
    h.update(issuer_ski);
    h.update(serial_bytes);
    h.finalize().into()
}

#[inline]
fn get_bit_msb(key: &Hash256, depth: usize) -> bool {
    // depth 0 = root split (MSB of byte 0), depth 255 = leaf parent split (LSB of byte 31)
    let byte = key[depth / 8];
    let shift = 7 - (depth % 8);
    ((byte >> shift) & 1) == 1
}

/// Compact bitmask-compressed Sparse Merkle Inclusion / Status Proof.
/// Only non-default sibling hashes along the 256-level path are transmitted!
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompressedSmtProof {
    pub block_height: u64,
    pub state_root: Hash256,
    pub key: Hash256,
    /// 32-byte bitmask: bit `d` is 1 iff level `d` (`0..256`, from leaf `255` up to `0`) has a non-empty sibling.
    pub non_empty_bitmap: [u8; 32],
    pub non_empty_siblings: Vec<Hash256>,
}

impl CompressedSmtProof {
    /// Deterministic compact binary serialization for embedding inside X.509v3 extension `1.3.6.1.4.1.56555.1.1`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 32 + 32 + 32 + 2 + self.non_empty_siblings.len() * 32);
        out.extend_from_slice(b"QTCT"); // 4-byte magic
        out.extend_from_slice(&self.block_height.to_be_bytes());
        out.extend_from_slice(&self.state_root);
        out.extend_from_slice(&self.key);
        out.extend_from_slice(&self.non_empty_bitmap);
        out.extend_from_slice(&(self.non_empty_siblings.len() as u16).to_be_bytes());
        for sib in &self.non_empty_siblings {
            out.extend_from_slice(sib);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 110 || &bytes[0..4] != b"QTCT" {
            return Err("invalid QTCT proof header");
        }
        let block_height = u64::from_be_bytes(bytes[4..12].try_into().unwrap());
        let state_root: Hash256 = bytes[12..44].try_into().unwrap();
        let key: Hash256 = bytes[44..76].try_into().unwrap();
        let non_empty_bitmap: [u8; 32] = bytes[76..108].try_into().unwrap();
        let count = u16::from_be_bytes(bytes[108..110].try_into().unwrap()) as usize;
        if bytes.len() != 110 + count * 32 {
            return Err("truncated QTCT sibling list");
        }
        let mut non_empty_siblings = Vec::with_capacity(count);
        for i in 0..count {
            let start = 110 + i * 32;
            non_empty_siblings.push(bytes[start..start + 32].try_into().unwrap());
        }
        Ok(Self {
            block_height,
            state_root,
            key,
            non_empty_bitmap,
            non_empty_siblings,
        })
    }

    /// Verifies that `record` (or `None` for non-existence proof) is committed at `self.key` under `self.state_root`.
    pub fn verify(&self, record: Option<&CtCertRecord>, empty_hashes: &[Hash256; 257]) -> bool {
        let mut cur = match record {
            Some(rec) => rec.leaf_hash(),
            None => empty_hashes[256],
        };
        let mut sib_iter = self.non_empty_siblings.iter();
        for depth in (0..256).rev() {
            let has_non_empty = get_bit_msb(&self.non_empty_bitmap, depth);
            let sibling = if has_non_empty {
                match sib_iter.next() {
                    Some(s) => *s,
                    None => return false,
                }
            } else {
                empty_hashes[depth + 1]
            };
            if get_bit_msb(&self.key, depth) {
                cur = hash_internal(&sibling, &cur);
            } else {
                cur = hash_internal(&cur, &sibling);
            }
        }
        sib_iter.next().is_none() && cur == self.state_root
    }
}

pub struct SparseMerklePkiTree {
    /// Precomputed default hashes: `empty_hashes[256] = [0u8; 32]`, `empty_hashes[d] = H(0x01 || empty[d+1] || empty[d+1])`.
    pub empty_hashes: [Hash256; 257],
    /// Stores non-empty node hashes keyed by `(depth 0..=256, prefix_bits_packed)`.
    nodes: BTreeMap<(u16, Hash256), Hash256>,
    pub records: BTreeMap<Hash256, CtCertRecord>,
    pub block_height: u64,
}

pub fn compute_empty_hashes() -> [Hash256; 257] {
    let mut table = [[0u8; 32]; 257];
    for d in (0..256).rev() {
        table[d] = hash_internal(&table[d + 1], &table[d + 1]);
    }
    table
}

fn prefix_key(key: &Hash256, depth: usize) -> Hash256 {
    if depth == 0 {
        return [0u8; 32];
    }
    let mut out = [0u8; 32];
    let full_bytes = depth / 8;
    out[..full_bytes].copy_from_slice(&key[..full_bytes]);
    let rem_bits = depth % 8;
    if rem_bits > 0 {
        let mask = !((1u8 << (8 - rem_bits)) - 1);
        out[full_bytes] = key[full_bytes] & mask;
    }
    out
}

fn flip_last_bit_of_prefix(prefix: &Hash256, depth_plus_1: usize) -> Hash256 {
    let mut sib = *prefix;
    let bit_pos = depth_plus_1 - 1;
    sib[bit_pos / 8] ^= 1u8 << (7 - (bit_pos % 8));
    sib
}

impl SparseMerklePkiTree {
    pub fn new() -> Self {
        let empty_hashes = compute_empty_hashes();
        Self {
            empty_hashes,
            nodes: BTreeMap::new(),
            records: BTreeMap::new(),
            block_height: 0,
        }
    }

    pub fn root(&self) -> Hash256 {
        *self
            .nodes
            .get(&(0, [0u8; 32]))
            .unwrap_or(&self.empty_hashes[0])
    }

    pub fn upsert_record(&mut self, key: Hash256, record: CtCertRecord, new_height: u64) -> Hash256 {
        self.block_height = new_height;
        let mut cur_hash = record.leaf_hash();
        self.records.insert(key, record);
        self.nodes.insert((256, key), cur_hash);

        for depth in (0..256).rev() {
            let child_prefix = prefix_key(&key, depth + 1);
            let sib_prefix = flip_last_bit_of_prefix(&child_prefix, depth + 1);
            let sib_hash = *self
                .nodes
                .get(&((depth + 1) as u16, sib_prefix))
                .unwrap_or(&self.empty_hashes[depth + 1]);

            cur_hash = if get_bit_msb(&key, depth) {
                hash_internal(&sib_hash, &cur_hash)
            } else {
                hash_internal(&cur_hash, &sib_hash)
            };
            let parent_prefix = prefix_key(&key, depth);
            self.nodes.insert((depth as u16, parent_prefix), cur_hash);
        }
        cur_hash
    }

    pub fn revoke_certificate(
        &mut self,
        key: &Hash256,
        reason_code: u8,
        new_height: u64,
    ) -> Result<Hash256, &'static str> {
        let mut rec = self
            .records
            .get(key)
            .cloned()
            .ok_or("certificate not found in Sparse Merkle CT tree")?;
        rec.status = CertLifecycleStatus::Revoked { reason_code };
        rec.updated_at_height = new_height;
        Ok(self.upsert_record(*key, rec, new_height))
    }

    pub fn generate_proof(&self, key: &Hash256) -> CompressedSmtProof {
        let mut bitmap = [0u8; 32];
        let mut non_empty_siblings = Vec::new();

        for depth in (0..256).rev() {
            let child_prefix = prefix_key(key, depth + 1);
            let sib_prefix = flip_last_bit_of_prefix(&child_prefix, depth + 1);
            if let Some(&sib_hash) = self.nodes.get(&((depth + 1) as u16, sib_prefix)) {
                if sib_hash != self.empty_hashes[depth + 1] {
                    bitmap[depth / 8] |= 1u8 << (7 - (depth % 8));
                    non_empty_siblings.push(sib_hash);
                }
            }
        }

        CompressedSmtProof {
            block_height: self.block_height,
            state_root: self.root(),
            key: *key,
            non_empty_bitmap: bitmap,
            non_empty_siblings,
        }
    }
}

impl Default for SparseMerklePkiTree {
    fn default() -> Self {
        Self::new()
    }
}
