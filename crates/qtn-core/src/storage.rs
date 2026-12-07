//! Atomic RFC 8949 Canonical CBOR Disk Persistence (`cbor2`, `schema_version = 6`).
//!
//! Persists single-host Devnet state across restarts so Root/ICA certificates, Passkey accounts,
//! `QTN` balances, pure-BME `Gas` balances & rate controller state, delegations, SMT-CT transparency tree,
//! CRL, rolling MTC tree head, ACME accounts/orders/certificates, `PQ-ICCSA` registry, and
//! monotonically increasing `next_bundle_id` / `next_vetkd_session` survive process restarts.
//!
//! Per-replica consumed nonce tombstones live in separate `fsync`ed append-only WAL files at
//! `<data_dir>/wal/replica-{id}.wal` so no pre-signature nonce bundle can ever be reused even
//! after an abrupt crash.
//!
//! > **Devnet Keystore Notice**: `<data_dir>/devnet_keys.cbor` stores a single-host 32-byte
//! > deterministic genesis seed (`0o600` on Unix) so the prototype reloads the same CA/committee
//! > keys across restarts. Production mainnet deployments MUST isolate each validator's key share
//! > on separate machines / FIPS 140-3 Level 3 HSMs.

use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec, StableCodec};
use cbor2::Cbor;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

pub const STORAGE_SCHEMA_VERSION: u32 = 6;

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct DevnetKeystoreFile {
    #[cbor(key = 1)]
    pub schema_version: u32,
    #[cbor(key = 2)]
    pub warning: String,
    #[cbor(key = 3)]
    pub genesis_seed: ByteArray<32>,
}

impl Drop for DevnetKeystoreFile {
    fn drop(&mut self) {
        (*self.genesis_seed).zeroize();
    }
}

/// Atomically writes `data` to `path` via a sibling `.tmp` file + `sync_all()` + `rename()`.
pub fn atomic_write_bytes(path: &Path, data: &[u8], restrictive_mode: bool) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create directory {}: {}", parent.display(), e))?;
    }
    let tmp_path = path.with_extension("cbor.tmp");
    {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("create temp file {}: {}", tmp_path.display(), e))?;
        #[cfg(unix)]
        if restrictive_mode {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        f.write_all(data)
            .map_err(|e| format!("write temp file {}: {}", tmp_path.display(), e))?;
        f.sync_all()
            .map_err(|e| format!("fsync temp file {}: {}", tmp_path.display(), e))?;
    }
    #[cfg(not(unix))]
    let _ = restrictive_mode;
    fs::rename(&tmp_path, path)
        .map_err(|e| format!("rename {} -> {}: {}", tmp_path.display(), path.display(), e))?;
    Ok(())
}

/// Encodes `value` as RFC 8949 canonical CBOR (`cbor2`) and atomically persists it to `path`.
pub fn save_cbor_atomic<T: Serialize>(
    path: &Path,
    value: &T,
    restrictive_mode: bool,
) -> Result<(), String> {
    let bytes = cbor2::to_canonical_vec(value)
        .map_err(|e| format!("CBOR encode {}: {}", path.display(), e))?;
    atomic_write_bytes(path, &bytes, restrictive_mode)
}

/// Reads and decodes a CBOR file if it exists; returns `Ok(None)` if not found.
pub fn load_cbor_if_exists<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(path).map_err(|e| format!("read {}: {}", path.display(), e))?;
    let val: T = cbor2::from_slice(&bytes)
        .map_err(|e| format!("CBOR decode {}: {}", path.display(), e))?;
    Ok(Some(val))
}

/// Encodes `value` via its compact [`StableCodec::Repr`] into canonical RFC 8949 CBOR
/// (`cbor2`) and atomically persists it to `path`.
#[inline(never)]
pub fn save_compact_cbor_atomic<T: StableCodec>(
    path: &Path,
    value: &T,
    restrictive_mode: bool,
) -> Result<(), String> {
    let bytes = to_canonical_compact_vec(value)
        .map_err(|e| format!("compact CBOR encode {}: {}", path.display(), e))?;
    atomic_write_bytes(path, &bytes, restrictive_mode)
}

/// Reads and decodes a compact [`StableCodec`] CBOR file if it exists; returns `Ok(None)` if not found.
#[inline(never)]
pub fn load_compact_cbor_if_exists<T: StableCodec>(path: &Path) -> Result<Option<T>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(path).map_err(|e| format!("read {}: {}", path.display(), e))?;
    let val = from_compact_slice(&bytes)
        .map_err(|e| format!("compact CBOR decode {}: {}", path.display(), e))?;
    Ok(Some(val))
}

/// Loads or initializes `<data_dir>/devnet_keys.cbor` (`0o600` on Unix) and ensures
/// `<data_dir>/wal/` exists. Returns `(genesis_seed, was_created_fresh)`.
pub fn load_or_create_devnet_seed(
    data_dir: &Path,
    rng: &mut impl RngExt,
) -> Result<([u8; 32], bool), String> {
    fs::create_dir_all(data_dir.join("wal"))
        .map_err(|e| format!("create wal dir in {}: {}", data_dir.display(), e))?;
    let key_path = data_dir.join("devnet_keys.cbor");
    if let Some(existing) = load_compact_cbor_if_exists::<DevnetKeystoreFile>(&key_path)? {
        if existing.schema_version != STORAGE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported devnet_keys.cbor schema_version {} (expected {})",
                existing.schema_version, STORAGE_SCHEMA_VERSION
            ));
        }
        return Ok((existing.genesis_seed.into_array(), false));
    }
    let mut seed = [0u8; 32];
    rng.fill(&mut seed);
    let file = DevnetKeystoreFile {
        schema_version: STORAGE_SCHEMA_VERSION,
        warning: "SINGLE-HOST DEVNET KEYSTORE ONLY — NOT FOR PRODUCTION OR REAL FUNDS".into(),
        genesis_seed: ByteArray::new(seed),
    };
    save_compact_cbor_atomic(&key_path, &file, true)?;
    Ok((seed, true))
}

pub fn replica_wal_path(data_dir: &Path, node_id: u32) -> PathBuf {
    data_dir.join("wal").join(format!("replica-{}.wal", node_id))
}

pub fn state_snapshot_path(data_dir: &Path) -> PathBuf {
    data_dir.join("state.cbor")
}
