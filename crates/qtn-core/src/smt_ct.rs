//! 256-Level Sparse Merkle Certificate Transparency & Real-Time Revocation State Tree (v0.3.0).
//!
//! Uses RFC 6962 / RFC 9162 domain separation (`0x00` leaf, `0x01` internal node) over SHA3-256
//! and bitmask-compressed audit paths.
//!
//! ## Security & Scaling Notes (v0.3.0)
//! - **`expires_at_height` is now committed inside `CtCertRecord::canonical_bytes()`**, preventing
//!   relying TLS servers from forging arbitrary lifetimes during MTC handshake verification.
//! - **Per-certificate `revocation_dates`** are stored so rebuilding X.509v2 CRLs preserves each
//!   certificate's original RFC 5280 `revocationDate`.
//! - **Honest proof-size scaling**: `CompressedSmtProof` carries a `110 B` fixed header plus
//!   `32 B` per non-empty sibling (`~142–174 B` with 2–3 certs in tests; **`~748 B` at 1M certs**,
//!   **`~854 B` at 10M certs**, **`~960 B` at 100M certs**).
//! - **Prototype storage note**: Uncompacted in-memory `BTreeMap` stores 256 entries per leaf.
//!   Production CQRP deployments must migrate to persistent storage with radix path compression
//!   and an **append-only dense IETF PLANTS Merkle tree** for public browser MTC windows.

use cbor2::Cbor;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;

pub type Hash256 = [u8; 32];
pub type Bytes32 = ByteArray<32>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub enum CertLifecycleStatus {
    Active,
    Revoked {
        #[cbor(key = 1)]
        reason_code: u8,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CtCertRecord {
    #[cbor(key = 1)]
    pub serial_bytes: ByteBuf,
    #[cbor(key = 2)]
    pub subject_dn: String,
    #[cbor(key = 3)]
    pub spki_sha256: Bytes32,
    #[cbor(key = 4)]
    pub logged_at_height: u64,
    #[cbor(key = 5)]
    pub updated_at_height: u64,
    /// Protocol-committed expiry block height (included in `leaf_hash()`!).
    #[cbor(key = 6)]
    pub expires_at_height: u64,
    #[cbor(key = 7)]
    pub status: CertLifecycleStatus,
}

impl CtCertRecord {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        assert!(
            self.serial_bytes.len() <= u8::MAX as usize,
            "certificate serial length exceeds 255 bytes"
        );
        let subj = self.subject_dn.as_bytes();
        assert!(
            subj.len() <= u16::MAX as usize,
            "subject_dn length exceeds 65535 bytes"
        );
        let mut out = Vec::with_capacity(144);
        out.extend_from_slice(b"QTN-CT-LEAF-V3|");
        out.push(self.serial_bytes.len() as u8);
        out.extend_from_slice(&self.serial_bytes);
        out.extend_from_slice(&(subj.len() as u16).to_be_bytes());
        out.extend_from_slice(subj);
        out.extend_from_slice(&*self.spki_sha256);
        out.extend_from_slice(&self.logged_at_height.to_be_bytes());
        out.extend_from_slice(&self.updated_at_height.to_be_bytes());
        out.extend_from_slice(&self.expires_at_height.to_be_bytes());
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
    let byte = key[depth / 8];
    let shift = 7 - (depth % 8);
    ((byte >> shift) & 1) == 1
}

/// Compact bitmask-compressed Sparse Merkle Inclusion / Status Proof.
/// Fixed header is `110` bytes + `32 * non_empty_siblings.len()` bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompressedSmtProof {
    pub block_height: u64,
    pub state_root: Hash256,
    pub key: Hash256,
    /// 32-byte bitmask: bit `d` is 1 iff level `d` (`0..256`) has a non-empty sibling.
    pub non_empty_bitmap: [u8; 32],
    pub non_empty_siblings: Vec<Hash256>,
}

impl CompressedSmtProof {
    /// Deterministic binary serialization for embedding inside X.509v3 extension `1.3.6.1.4.1.56555.1.1`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(4 + 8 + 32 + 32 + 32 + 2 + self.non_empty_siblings.len() * 32);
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
        if count > 256 || bytes.len() != 110 + count * 32 {
            return Err("invalid or truncated QTCT sibling list");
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

#[derive(Clone, Debug, Cbor)]
pub struct SmtTreeSnapshot {
    #[cbor(key = 1)]
    pub block_height: u64,
    #[cbor(key = 2)]
    pub expected_root: Bytes32,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<(Bytes32, CtCertRecord)>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revocation_dates: Vec<(Bytes32, String)>,
}

#[derive(Clone)]
pub struct SparseMerklePkiTree {
    pub empty_hashes: [Hash256; 257],
    nodes: BTreeMap<(u16, Hash256), Hash256>,
    pub records: BTreeMap<Hash256, CtCertRecord>,
    /// Preserves original RFC 5280 `revocationDate` per certificate key.
    pub revocation_dates: BTreeMap<Hash256, String>,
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
            revocation_dates: BTreeMap::new(),
            block_height: 0,
        }
    }

    pub fn root(&self) -> Hash256 {
        *self
            .nodes
            .get(&(0, [0u8; 32]))
            .unwrap_or(&self.empty_hashes[0])
    }

    /// Exports compact self-verifying snapshot entries (key -> record, revocation dates, height, root).
    pub fn to_snapshot(&self) -> SmtTreeSnapshot {
        SmtTreeSnapshot {
            block_height: self.block_height,
            expected_root: ByteArray::new(self.root()),
            records: self
                .records
                .iter()
                .map(|(k, v)| (ByteArray::new(*k), v.clone()))
                .collect(),
            revocation_dates: self
                .revocation_dates
                .iter()
                .map(|(k, v)| (ByteArray::new(*k), v.clone()))
                .collect(),
        }
    }

    /// Rebuilds the 256-level SMT deterministically from persisted leaf records and verifies root equality.
    pub fn from_snapshot(snap: SmtTreeSnapshot) -> Result<Self, String> {
        let mut tree = Self::new();
        for (k, rec) in snap.records {
            tree.upsert_record(k.into_array(), rec, snap.block_height);
        }
        tree.block_height = snap.block_height;
        for (k, dt) in snap.revocation_dates {
            tree.revocation_dates.insert(k.into_array(), dt);
        }
        if tree.root() != snap.expected_root.into_array() {
            return Err("SMT-CT snapshot integrity check failed: reconstructed root mismatch".into());
        }
        Ok(tree)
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

    /// Inserts or updates a record while refusing to overwrite an already-revoked entry back to
    /// `Active` (revocation is strictly monotonic once committed).
    pub fn try_upsert_record(
        &mut self,
        key: Hash256,
        record: CtCertRecord,
        new_height: u64,
    ) -> Result<Hash256, &'static str> {
        if matches!(
            self.records.get(&key).map(|r| &r.status),
            Some(CertLifecycleStatus::Revoked { .. })
        ) {
            return Err("SMT_RECORD_ALREADY_REVOKED: cannot overwrite a revoked certificate record");
        }
        Ok(self.upsert_record(key, record, new_height))
    }

    /// Revokes a subscriber certificate record using only CA/B BR §7.2.2 subscriber reason codes
    /// (`{0, 1, 3, 4, 5, 9}`).
    pub fn revoke_certificate_at(
        &mut self,
        key: &Hash256,
        reason_code: u8,
        revocation_utc: &str,
        new_height: u64,
    ) -> Result<Hash256, &'static str> {
        if !crate::x509::SUBSCRIBER_REVOCATION_REASONS.contains(&reason_code) {
            return Err("INVALID_REVOCATION_REASON: allowed reasonCodes are 0, 1, 3, 4, 5, 9");
        }
        self.revoke_record_unchecked_reason(key, reason_code, revocation_utc, new_height)
    }

    /// Revokes a CA certificate record, permitting RFC 5280 CA reason codes including
    /// `cACompromise(2)` and `aACompromise(10)` in addition to subscriber reasons.
    pub fn revoke_ca_certificate_at(
        &mut self,
        key: &Hash256,
        reason_code: u8,
        revocation_utc: &str,
        new_height: u64,
    ) -> Result<Hash256, &'static str> {
        const CA_REVOCATION_REASONS: [u8; 8] = [0, 1, 2, 3, 4, 5, 9, 10];
        if !CA_REVOCATION_REASONS.contains(&reason_code) {
            return Err("INVALID_CA_REVOCATION_REASON: allowed CA reasonCodes are 0, 1, 2, 3, 4, 5, 9, 10");
        }
        self.revoke_record_unchecked_reason(key, reason_code, revocation_utc, new_height)
    }

    fn revoke_record_unchecked_reason(
        &mut self,
        key: &Hash256,
        reason_code: u8,
        revocation_utc: &str,
        new_height: u64,
    ) -> Result<Hash256, &'static str> {
        if crate::time_util::parse_x509_time(revocation_utc).is_none() {
            return Err("INVALID_REVOCATION_TIME: expected an RFC 5280 UTCTime/GeneralizedTime");
        }
        let mut rec = self
            .records
            .get(key)
            .cloned()
            .ok_or("certificate not found in Sparse Merkle CT tree")?;
        if matches!(rec.status, CertLifecycleStatus::Revoked { .. }) {
            return Err("certificate is already revoked");
        }
        rec.status = CertLifecycleStatus::Revoked { reason_code };
        rec.updated_at_height = new_height;
        self.revocation_dates
            .entry(*key)
            .or_insert_with(|| revocation_utc.to_string());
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
