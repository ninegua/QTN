//! Exact FIPS 204 `ML-DSA-65` polynomial ring R_q = Z_q[X]/(X^256 + 1), NTT,
//! bit-packing, high/low bit decomposition, full-rank matrix expansion, and
//! constant-time / zeroize utility helpers.

use rand::rngs::SysRng;
use rand::{SeedableRng, TryRng};
use rand_chacha::ChaCha20Rng;
use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};
use zeroize::Zeroize;

pub const Q: i32 = 8_380_417;
pub const ZETA: i32 = 1753;
pub const D: usize = 13;
pub const K: usize = 6;
pub const L: usize = 5;
pub const ETA: i32 = 4;
pub const TAU: usize = 49;
pub const BETA: i32 = 196; // TAU * ETA = 49 * 4
pub const GAMMA1: i32 = 1 << 19; // 524,288
pub const GAMMA2: i32 = (Q - 1) / 32; // 261,888
pub const OMEGA: usize = 55;

pub const PK_BYTES: usize = 1952;
pub const SIG_BYTES: usize = 3309;
pub const W1_BYTES: usize = 768; // 6 * 128 bytes (4 bits per coeff)
pub const CTILDE_BYTES: usize = 48;

/// Reads 32 bytes directly from the OS kernel CSPRNG (`SysRng` / `getrandom`), bypassing
/// user-space `ThreadRng` buffers so fork / VM snapshot clones cannot reuse buffered entropy.
fn fill_os_entropy(dst: &mut [u8; 32]) {
    SysRng
        .try_fill_bytes(dst)
        .expect("OS CSPRNG (SysRng) failure");
}

/// Seeds a fresh `ChaCha20Rng` from the operating system CSPRNG (`getrandom`).
pub fn os_seeded_rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    fill_os_entropy(&mut seed);
    let rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    rng
}

fn absorb_len_prefixed(h: &mut Shake256, bytes: &[u8]) {
    h.update(&(bytes.len() as u64).to_be_bytes());
    h.update(bytes);
}

/// Derives an independent, domain-separated 32-byte sub-seed from a long-term master seed:
/// `SHAKE256("QTN-GENESIS-SUBSEED-V1|" || len(label) || label || master)`.
///
/// Every deterministic genesis key component (Root/ICA DKG, mirror witnesses, fast-plane BFT keys,
/// `PQ-vetKD` DKG, coordinator identity, sponsor keys, MAC keys) consumes its OWN sub-seed, so the
/// key material of one component never depends on how many RNG words another component consumed
/// (e.g. rejection-sampling retries inside a signing ceremony).
pub fn derive_subseed(master: &[u8; 32], label: &str) -> [u8; 32] {
    let mut h = Shake256::default();
    h.update(b"QTN-GENESIS-SUBSEED-V1|");
    absorb_len_prefixed(&mut h, label.as_bytes());
    h.update(master);
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out
}

/// Deterministic `ChaCha20Rng` seeded from [`derive_subseed`] (for key generation ONLY — never
/// use a deterministic stream for signing nonces; see [`hedged_rng`]).
pub fn subseed_rng(master: &[u8; 32], label: &str) -> ChaCha20Rng {
    let mut seed = derive_subseed(master, label);
    let rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    rng
}

static HEDGED_RNG_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Hedged nonce RNG for every signing / pre-signature ceremony:
/// `SHAKE256("QTN-HEDGED-NONCE-RNG-V1|" || label || secret || 32 B fresh OS entropy ||
/// process-wide counter || wall-clock nanos || pid)`.
///
/// Mixing fresh OS randomness guarantees that replaying a deterministic genesis seed (e.g. a
/// restart with `devnet_keys.cbor` but without `state.cbor`) can NEVER reproduce a previously used
/// nonce, while the long-term `secret` keeps nonces unpredictable even if the OS RNG is weak.
pub fn hedged_rng(label: &str, secret: &[u8]) -> ChaCha20Rng {
    use std::sync::atomic::Ordering;
    use std::time::{SystemTime, UNIX_EPOCH};
    let mut os_entropy = [0u8; 32];
    fill_os_entropy(&mut os_entropy);
    let counter = HEDGED_RNG_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = Shake256::default();
    h.update(b"QTN-HEDGED-NONCE-RNG-V1|");
    absorb_len_prefixed(&mut h, label.as_bytes());
    absorb_len_prefixed(&mut h, secret);
    h.update(&os_entropy);
    h.update(&counter.to_be_bytes());
    h.update(&nanos.to_be_bytes());
    h.update(&std::process::id().to_be_bytes());
    let mut seed = [0u8; 32];
    h.finalize_xof().read(&mut seed);
    os_entropy.zeroize();
    let rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    rng
}

/// Constant-time byte-slice equality comparison.
#[inline]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Poly(pub [i32; 256]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NttPoly(pub [i32; 256]);

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Zeroize for NttPoly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Default for Poly {
    fn default() -> Self {
        Self([0i32; 256])
    }
}

impl Default for NttPoly {
    fn default() -> Self {
        Self([0i32; 256])
    }
}

/// Branchless reduction into `[0, Q - 1]`.
/// Note: still uses hardware `%` instruction; production HSM/TEE targets should
/// replace with constant-time Barrett reduction.
#[inline]
pub const fn mod_q(a: i64) -> i32 {
    let r = a % (Q as i64);
    let mask = r >> 63; // -1 if r < 0 else 0
    (r + (mask & (Q as i64))) as i32
}

/// Branchless centered reduction into `[-(Q - 1)/2, (Q - 1)/2]`.
#[inline]
pub const fn center_mod(a: i32) -> i32 {
    let r = mod_q(a as i64);
    let diff = (Q / 2) - r; // < 0 iff r > Q / 2
    let mask = diff >> 31; // -1 iff r > Q / 2 else 0
    r - (mask & Q)
}

#[inline]
pub const fn mont_reduce(a: i64) -> i32 {
    const QINV: i32 = 58_728_449;
    let t = (a as i32).wrapping_mul(QINV);
    ((a - (t as i64).wrapping_mul(Q as i64)) >> 32) as i32
}

#[inline]
pub const fn to_mont_scalar(a: i32) -> i32 {
    mod_q((a as i64) << 32)
}

const fn gen_zeta_table_mont() -> [i32; 256] {
    let mut result = [0i32; 256];
    let mut x = 1i64;
    let mut i = 0u32;
    while i < 256 {
        result[(i as u8).reverse_bits() as usize] = ((x << 32) % (Q as i64)) as i32;
        x = (x * ZETA as i64) % (Q as i64);
        i += 1;
    }
    result
}

pub static ZETA_TABLE_MONT: [i32; 256] = gen_zeta_table_mont();

impl Poly {
    pub const ZERO: Self = Self([0i32; 256]);

    #[inline]
    pub fn add(&self, other: &Self) -> Self {
        let mut out = [0i32; 256];
        for i in 0..256 {
            out[i] = mod_q(self.0[i] as i64 + other.0[i] as i64);
        }
        Self(out)
    }

    #[inline]
    pub fn sub(&self, other: &Self) -> Self {
        let mut out = [0i32; 256];
        for i in 0..256 {
            out[i] = mod_q(self.0[i] as i64 - other.0[i] as i64);
        }
        Self(out)
    }

    #[inline]
    pub fn scale(&self, scalar: i32) -> Self {
        let s = mod_q(scalar as i64) as i64;
        let mut out = [0i32; 256];
        for i in 0..256 {
            out[i] = mod_q(self.0[i] as i64 * s);
        }
        Self(out)
    }

    #[inline]
    pub fn inf_norm(&self) -> i32 {
        let mut max_v = 0i32;
        for &c in &self.0 {
            let cc = center_mod(c);
            let sign = cc >> 31;
            let abs_c = (cc ^ sign) - sign;
            let gt = (max_v - abs_c) >> 31; // -1 if abs_c > max_v
            max_v = (abs_c & gt) | (max_v & !gt);
        }
        max_v
    }

    pub fn to_centered(&self) -> Self {
        let mut out = [0i32; 256];
        for i in 0..256 {
            out[i] = center_mod(self.0[i]);
        }
        Self(out)
    }

    /// FIPS 204 Algorithm 41: Forward NTT.
    pub fn ntt(&self) -> NttPoly {
        let mut a = self.0;
        let mut m = 0usize;
        let mut len = 128usize;
        while len >= 1 {
            let mut start = 0usize;
            while start < 256 {
                m += 1;
                let zeta = ZETA_TABLE_MONT[m] as i64;
                for j in start..(start + len) {
                    let t = mont_reduce(zeta * a[j + len] as i64);
                    a[j + len] = a[j] - t;
                    a[j] += t;
                }
                start += 2 * len;
            }
            len >>= 1;
        }
        for c in &mut a {
            *c = mod_q(*c as i64);
        }
        NttPoly(a)
    }
}

impl NttPoly {
    pub const ZERO: Self = Self([0i32; 256]);

    /// FIPS 204 Algorithm 42: Inverse NTT.
    pub fn inv_ntt(&self) -> Poly {
        const F_MONT: i64 = ((8_347_681_i128 << 32) % (Q as i128)) as i64;
        let mut a = self.0;
        let mut m = 256usize;
        let mut len = 1usize;
        while len < 256 {
            let mut start = 0usize;
            while start < 256 {
                m -= 1;
                let zeta = -(ZETA_TABLE_MONT[m] as i64);
                for j in start..(start + len) {
                    let t = a[j];
                    a[j] = mod_q(t as i64 + a[j + len] as i64);
                    let diff = t as i64 - a[j + len] as i64;
                    a[j + len] = mont_reduce(zeta * diff);
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        for c in &mut a {
            *c = mod_q(mont_reduce(F_MONT * (*c as i64)) as i64);
        }
        Poly(a)
    }

    #[inline]
    pub fn pointwise_mul(&self, rhs: &Self) -> Self {
        let mut out = [0i32; 256];
        for i in 0..256 {
            let rhs_mont = to_mont_scalar(rhs.0[i]) as i64;
            out[i] = mod_q(mont_reduce(self.0[i] as i64 * rhs_mont) as i64);
        }
        Self(out)
    }

    #[inline]
    pub fn add(&self, rhs: &Self) -> Self {
        let mut out = [0i32; 256];
        for i in 0..256 {
            out[i] = mod_q(self.0[i] as i64 + rhs.0[i] as i64);
        }
        Self(out)
    }
}

pub fn mat_vec_mul_ntt(a_hat: &[[NttPoly; L]; K], u_hat: &[NttPoly; L]) -> [NttPoly; K] {
    let mut out = [NttPoly::ZERO; K];
    for i in 0..K {
        let mut acc = NttPoly::ZERO;
        for j in 0..L {
            let prod = a_hat[i][j].pointwise_mul(&u_hat[j]);
            acc = acc.add(&prod);
        }
        out[i] = acc;
    }
    out
}

pub fn mat_vec_mul(a_hat: &[[NttPoly; L]; K], v: &[Poly; L]) -> [Poly; K] {
    let v_hat: [NttPoly; L] = core::array::from_fn(|j| v[j].ntt());
    let w_hat = mat_vec_mul_ntt(a_hat, &v_hat);
    core::array::from_fn(|i| w_hat[i].inv_ntt())
}

/// Square `K x K` (`6 x 6`) matrix-vector multiplication over `R_q` via NTT.
pub fn mat_vec_mul_k(b_hat: &[[NttPoly; K]; K], v: &[Poly; K]) -> [Poly; K] {
    let v_hat: [NttPoly; K] = core::array::from_fn(|j| v[j].ntt());
    core::array::from_fn(|i| {
        let mut acc = NttPoly::ZERO;
        for j in 0..K {
            let prod = b_hat[i][j].pointwise_mul(&v_hat[j]);
            acc = acc.add(&prod);
        }
        acc.inv_ntt()
    })
}

pub fn poly_mul(c: &Poly, v: &Poly) -> Poly {
    c.ntt().pointwise_mul(&v.ntt()).inv_ntt()
}

pub fn vec_inf_norm<const N: usize>(v: &[Poly; N]) -> i32 {
    v.iter().map(Poly::inf_norm).max().unwrap_or(0)
}

/// FIPS 204 Algorithm 30 & 32: ExpandA(rho) -> K x L matrix in NTT domain.
pub fn expand_a(rho: &[u8; 32]) -> [[NttPoly; L]; K] {
    let mut mat = [[NttPoly::ZERO; L]; K];
    for r in 0..K {
        for s in 0..L {
            let mut hasher = Shake128::default();
            hasher.update(rho);
            hasher.update(&[s as u8, r as u8]);
            let mut xof = hasher.finalize_xof();
            let mut idx = 0usize;
            let mut coeffs = [0i32; 256];
            while idx < 256 {
                let mut b = [0u8; 3];
                xof.read(&mut b);
                let z = ((b[2] as i32 & 0x7F) << 16) | ((b[1] as i32) << 8) | (b[0] as i32);
                if z < Q {
                    coeffs[idx] = z;
                    idx += 1;
                }
            }
            mat[r][s] = NttPoly(coeffs);
        }
    }
    mat
}

fn pow_mod_q_internal(mut base: i64, mut exp: u32) -> i64 {
    base = mod_q(base) as i64;
    let mut acc = 1i64;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = (acc * base) % (Q as i64);
        }
        base = (base * base) % (Q as i64);
        exp >>= 1;
    }
    acc
}

/// Checks whether a `K x K` matrix in NTT domain has full rank `K` (invertible, `ker(B^T) = {0}`)
/// across ALL 256 NTT evaluation slots.
pub fn is_full_rank_k_ntt(mat: &[[NttPoly; K]; K]) -> bool {
    for slot in 0..256 {
        let mut m = [[0i64; K]; K];
        for r in 0..K {
            for c in 0..K {
                m[r][c] = mod_q(mat[r][c].0[slot] as i64) as i64;
            }
        }
        for col in 0..K {
            let Some(pivot) = (col..K).find(|&r| m[r][col] != 0) else {
                return false;
            };
            if pivot != col {
                m.swap(pivot, col);
            }
            let inv_p = pow_mod_q_internal(m[col][col], (Q - 2) as u32);
            for r in (col + 1)..K {
                if m[r][col] == 0 {
                    continue;
                }
                let factor = (m[r][col] * inv_p) % (Q as i64);
                for c in col..K {
                    m[r][c] = mod_q(m[r][c] - factor * m[col][c]) as i64;
                }
            }
        }
    }
    true
}

/// Expands a provably invertible `K x K` (`6 x 6`) blinding matrix `B` over `R_q` in NTT domain.
/// Guarantees `ker(B^T) = {0}` across all 256 NTT slots so `C_i = A * s_i + B * blind_i`
/// has ZERO left-kernel leakage (unlike a tall `6 x 5` matrix).
pub fn expand_invertible_k_ntt(rho: &[u8; 32], domain: &[u8]) -> [[NttPoly; K]; K] {
    let mut counter = 0u32;
    loop {
        let mut mat = [[NttPoly::ZERO; K]; K];
        for r in 0..K {
            for s in 0..K {
                let mut hasher = Shake128::default();
                hasher.update(domain);
                hasher.update(rho);
                hasher.update(&counter.to_le_bytes());
                hasher.update(&[s as u8, r as u8]);
                let mut xof = hasher.finalize_xof();
                let mut idx = 0usize;
                let mut coeffs = [0i32; 256];
                while idx < 256 {
                    let mut b = [0u8; 3];
                    xof.read(&mut b);
                    let z = ((b[2] as i32 & 0x7F) << 16) | ((b[1] as i32) << 8) | (b[0] as i32);
                    if z < Q {
                        coeffs[idx] = z;
                        idx += 1;
                    }
                }
                mat[r][s] = NttPoly(coeffs);
            }
        }
        if is_full_rank_k_ntt(&mat) {
            return mat;
        }
        counter = counter.wrapping_add(1);
    }
}

/// FIPS 204 Algorithm 29: SampleInBall(c_tilde) with weight TAU = 49.
pub fn sample_in_ball(c_tilde: &[u8; CTILDE_BYTES]) -> Poly {
    let mut c = [0i32; 256];
    let mut hasher = Shake256::default();
    hasher.update(c_tilde);
    let mut xof = hasher.finalize_xof();
    let mut signs = [0u8; 8];
    xof.read(&mut signs);

    for i in (256 - TAU)..256 {
        let mut j = [0u8; 1];
        loop {
            xof.read(&mut j);
            if (j[0] as usize) <= i {
                break;
            }
        }
        let j_idx = j[0] as usize;
        c[i] = c[j_idx];
        let bit_idx = i + TAU - 256;
        let sign_bit = (signs[bit_idx / 8] >> (bit_idx & 7)) & 1;
        c[j_idx] = mod_q(1 - 2 * (sign_bit as i64));
    }
    Poly(c)
}

/// FIPS 204 Algorithm 35: Power2Round(t) -> (t1, t0) where t = t1 * 2^13 + t0 (mod q).
pub fn power2round_vec(t: &[Poly; K]) -> ([Poly; K], [Poly; K]) {
    let mut t1 = [Poly::ZERO; K];
    let mut t0 = [Poly::ZERO; K];
    let half = 1i32 << (D - 1);
    for i in 0..K {
        for n in 0..256 {
            let r = mod_q(t[i].0[n] as i64);
            let r1 = (r + half - 1) >> D;
            let r0 = r - (r1 << D); // centered in (-2^{d-1}, 2^{d-1}]
            t1[i].0[n] = r1;
            t0[i].0[n] = mod_q(r0 as i64);
        }
    }
    (t1, t0)
}

/// FIPS 204 Algorithm 36: Decompose(r) for GAMMA2 = (Q - 1) / 32 = 261,888.
/// Returns (r1 in 0..16, centered r0 in [-GAMMA2, GAMMA2]).
#[inline]
pub fn decompose(r: i32) -> (i32, i32) {
    let rp = mod_q(r as i64);
    let mut r1 = (rp + 127) >> 7;
    r1 = (r1 * 1025 + (1 << 21)) >> 22;
    r1 &= 15;
    let r0 = rp - r1 * 2 * GAMMA2;
    let gt = ((Q - 1) / 2 - r0) >> 31;
    let r0_adj = r0 - (gt & Q);
    (r1, r0_adj)
}

pub fn high_bits_vec(w: &[Poly; K]) -> [Poly; K] {
    core::array::from_fn(|i| Poly(core::array::from_fn(|n| decompose(w[i].0[n]).0)))
}

pub fn low_bits_centered_vec(w: &[Poly; K]) -> [Poly; K] {
    core::array::from_fn(|i| Poly(core::array::from_fn(|n| decompose(w[i].0[n]).1)))
}

/// FIPS 204 Algorithm 39: MakeHint(z, r) -> (hint_vec, weight).
pub fn make_hint_vec(z: &[Poly; K], r: &[Poly; K]) -> ([Poly; K], usize) {
    let mut h = [Poly::ZERO; K];
    let mut count = 0usize;
    for i in 0..K {
        for n in 0..256 {
            let r1 = decompose(r[i].0[n]).0;
            let v1 = decompose(mod_q(r[i].0[n] as i64 + z[i].0[n] as i64)).0;
            if r1 != v1 {
                h[i].0[n] = 1;
                count += 1;
            }
        }
    }
    (h, count)
}

fn bit_length(x: i32) -> usize {
    x.ilog2() as usize + 1
}

/// FIPS 204 Algorithm 17: BitPack(w, a, b) where w has centered coefficients in [-a, b].
pub fn bit_pack(w: &Poly, a: i32, b: i32, out: &mut [u8]) {
    let bitlen = bit_length(a + b);
    let mut acc: u64 = 0;
    let mut bits = 0usize;
    let mut byte_idx = 0usize;
    for &raw_c in &w.0 {
        let val = if a > 0 {
            let c = center_mod(raw_c);
            debug_assert!(c >= -a && c <= b, "coeff {} outside [-{}, {}]", c, a, b);
            (b - c) as u64
        } else {
            debug_assert!(raw_c >= 0 && raw_c <= b);
            raw_c as u64
        };
        acc |= val << bits;
        bits += bitlen;
        while bits >= 8 {
            out[byte_idx] = (acc & 0xFF) as u8;
            acc >>= 8;
            bits -= 8;
            byte_idx += 1;
        }
    }
}

/// FIPS 204 Algorithm 22: pkEncode(rho, t1) -> 1,952 bytes.
pub fn pk_encode(rho: &[u8; 32], t1: &[Poly; K]) -> [u8; PK_BYTES] {
    let mut pk = [0u8; PK_BYTES];
    pk[0..32].copy_from_slice(rho);
    for i in 0..K {
        bit_pack(&t1[i], 0, (1 << 10) - 1, &mut pk[32 + i * 320..32 + (i + 1) * 320]);
    }
    pk
}

/// FIPS 204 Algorithm 28: w1Encode(w1) -> 768 bytes.
pub fn w1_encode(w1: &[Poly; K]) -> [u8; W1_BYTES] {
    let mut out = [0u8; W1_BYTES];
    for i in 0..K {
        bit_pack(&w1[i], 0, 15, &mut out[i * 128..(i + 1) * 128]);
    }
    out
}

/// FIPS 204 Algorithm 26: sigEncode(c_tilde, z, h) -> 3,309 bytes.
pub fn sig_encode(c_tilde: &[u8; CTILDE_BYTES], z: &[Poly; L], h: &[Poly; K]) -> [u8; SIG_BYTES] {
    let mut sig = [0u8; SIG_BYTES];
    sig[0..CTILDE_BYTES].copy_from_slice(c_tilde);
    let step = 32 * 20; // 640 bytes per z[i]
    for i in 0..L {
        let start = CTILDE_BYTES + i * step;
        bit_pack(&z[i], GAMMA1 - 1, GAMMA1, &mut sig[start..start + step]);
    }
    let hint_slice = &mut sig[CTILDE_BYTES + L * step..];
    hint_slice.fill(0);
    let mut idx = 0usize;
    for i in 0..K {
        for j in 0..256 {
            if h[i].0[j] != 0 {
                hint_slice[idx] = j as u8;
                idx += 1;
            }
        }
        hint_slice[OMEGA + i] = idx as u8;
    }
    sig
}

/// Computes `tr = SHAKE256(pk_bytes, 64)` and `mu = SHAKE256(tr || 0x00 || |ctx| || ctx || msg, 64)`.
pub fn compute_tr(pk_bytes: &[u8; PK_BYTES]) -> [u8; 64] {
    let mut h = Shake256::default();
    h.update(pk_bytes);
    let mut xof = h.finalize_xof();
    let mut tr = [0u8; 64];
    xof.read(&mut tr);
    tr
}

pub fn compute_mu(tr: &[u8; 64], msg: &[u8], ctx: &[u8]) -> [u8; 64] {
    assert!(ctx.len() <= 255, "FIPS 204 context must be <= 255 bytes");
    let mut h = Shake256::default();
    h.update(tr);
    h.update(&[0u8, ctx.len() as u8]);
    h.update(ctx);
    h.update(msg);
    let mut xof = h.finalize_xof();
    let mut mu = [0u8; 64];
    xof.read(&mut mu);
    mu
}

pub fn compute_c_tilde(mu: &[u8; 64], w1_bytes: &[u8; W1_BYTES]) -> [u8; CTILDE_BYTES] {
    let mut h = Shake256::default();
    h.update(mu);
    h.update(w1_bytes);
    let mut xof = h.finalize_xof();
    let mut c_tilde = [0u8; CTILDE_BYTES];
    xof.read(&mut c_tilde);
    c_tilde
}
