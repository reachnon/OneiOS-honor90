// SPDX-License-Identifier: GPL-3.0-or-later
//! Native iKernel iOS 27 device passcode state, verifier cryptography, and AppleKeyStore interest notifications.
//!
//! Design invariant (authentication gate ONLY — never a data-protection encryption key):
//! - Keychain wrap/unwrap (`AppleKeyStore` selectors 10/11) and APFS file I/O are never locked or re-keyed, so
//!   Apple ID, iCloud, Wi-Fi, and existing user data are never disrupted.
//! - `ss` always keeps bit 2 (`UNLOCKED_SINCE_BOOT = 0x4`); locking toggles bit 0 (`LOCKED = 0x1`) and `sls` (`0`/`1`).
//! - Controlled by `ONEIOS_PASSCODE` (default `0` = upstream passcode-free behavior; `1` = passcode + UI lock;
//!   `2` = passcode without reporting locked; `3` = passcode + locked at boot when a passcode is stored).
//! - Instant recovery wipe via `ONEIOS_PASSCODE_RESET=1` at boot.
//! - All live state (verifier, lock bit, backoff, assertion count, and ACM 64-context store) lives in cross-process
//!   `shm` allocated before the first `fork(2)`, so `SpringBoard`, `Preferences`, `keybagd`, `coreauthd`, `profiled`,
//!   and `backboardd` share a single coherent view.

use core::ffi::{c_char, c_uint, c_void};
use core::mem::{size_of, MaybeUninit};
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

use crate::global::Global;
use crate::lock::{Hold, Lock};
use crate::{commpage, ipc, path, shm, signals};

pub const GUEST_LOCKED: u64 = 1;
pub const GUEST_NO_PASSCODE: u64 = 2;
pub const GUEST_UNLOCKED_SINCE_BOOT: u64 = 4;
pub const GUEST_LOCK_STATE_NONE: u64 = GUEST_NO_PASSCODE | GUEST_UNLOCKED_SINCE_BOOT;

/// `AppleKeyStore` `IOGeneralInterest` message: keybag lock/passcode state changed (`MobileKeyBag` `aksNotificationCB`).
pub const AKS_MSG_STATUS: u32 = 0xe3ffd00d;
/// `MobileKeyBag` bad passcode return code (`kIOReturn` mapped to `-14` by `MobileKeyBag`).
pub const AKS_BAD_PASSCODE: i32 = 0xe007c008_u32 as i32;

const kOSNotificationMessageID: u32 = 53;
const kIOServiceMessageNotificationType: u32 = 160;

const PC_DIR_GUEST: &core::ffi::CStr = c"/private/var/keybags";
const PC_FILE_GUEST: &core::ffi::CStr = c"/private/var/keybags/honor90-passcode.v1";
const PC_FILE_TMP_GUEST: &core::ffi::CStr = c"/private/var/keybags/honor90-passcode.v1.tmp";

const PC_ITER: u32 = 100_000;
const PC_ITER_MIN: u32 = 1_000;
const PC_ITER_MAX: u32 = 10_000_000;
const PC_SALT: usize = 16;
const PC_DK: usize = 32;
pub const PC_MAXLEN: usize = 128;
const PC_FREE_FAILS: u32 = 5;
const PC_BACKOFF_MAX: u64 = 900;

const ST_UNKNOWN: u8 = 0;
const ST_NONE: u8 = 1;
const ST_SET: u8 = 2;
const ST_BAD: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckError {
    Wrong,
    Backoff,
    Invalid,
    Permission,
    Io,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AksState {
    pub ss: u64,
    pub sls: u32,
    pub sfa: u32,
    pub sb: u32,
    pub sas: u32,
}

// ---- Cross-process shared memory state ------------------------------------------------------------------------------

#[repr(C)]
struct Shared {
    lock: shm::Lock,
    io_lock: shm::Lock,
    generation: AtomicU32,
    mode: AtomicU32,
    assert_count: AtomicU32,
    stored: u8,
    locked: u8,
    lock_at_load: u8,
    _pad0: u8,
    iter: u32,
    fails: u32,
    cpg: u32,
    _pad1: u32,
    gen_seq: u64,
    last_load_try_s: u64,
    backoff_until_s: u64,
    salt: [u8; PC_SALT],
    dk: [u8; PC_DK],
}

static SHARED: AtomicPtr<Shared> = AtomicPtr::new(ptr::null_mut());

#[repr(C, packed)]
struct InterestBody {
    content_size: u32,
    notification_type: u32,
    refs: [u64; 8],
    message: u32,
    argument: u64,
}
const _: () = assert!(size_of::<InterestBody>() == 84);

struct Client {
    notifier: u64,
    generation: u32,
    refs: [u64; 8],
}

static CLIENTS_LOCK: Lock = Lock::new();
static CLIENTS: Global<Vec<Client>> = Global::new(Vec::new());
static WATCHING: Global<bool> = Global::new(false);

fn shared_ptr() -> *mut Shared {
    let p = SHARED.load(Ordering::Acquire);
    if !p.is_null() {
        return p;
    }
    init();
    SHARED.load(Ordering::Acquire)
}

fn parse_env_mode() -> u32 {
    match std::env::var("ONEIOS_PASSCODE").ok().as_deref() {
        Some("1") => 1,
        Some("2") => 2,
        Some("3") => 3,
        _ => 0,
    }
}

fn env_reset_requested() -> bool {
    std::env::var("ONEIOS_PASSCODE_RESET").ok().as_deref() == Some("1")
}

/// Monotonic uptime seconds (>= 1 so 0 always means unset), immune to wall-clock jumps.
pub fn now_s() -> u64 {
    (commpage::absolute_time() / commpage::kFrequency).saturating_add(1)
}

/// Allocates cross-process `shm` state for passcode & ACM. Must be called once before the first `fork(2)`.
pub fn init() {
    if !SHARED.load(Ordering::Acquire).is_null() {
        return;
    }
    let ptr = shm::alloc(size_of::<Shared>()).cast::<Shared>();
    let mode = parse_env_mode();
    // SAFETY: `ptr` is freshly allocated from `shm::alloc` with size_of::<Shared>().
    unsafe {
        ptr.write(Shared {
            lock: shm::Lock::new(),
            io_lock: shm::Lock::new(),
            generation: AtomicU32::new(1),
            mode: AtomicU32::new(mode),
            assert_count: AtomicU32::new(0),
            stored: ST_UNKNOWN,
            locked: 0,
            lock_at_load: u8::from(mode == 3),
            _pad0: 0,
            iter: 0,
            fails: 0,
            cpg: 0,
            _pad1: 0,
            gen_seq: 0,
            last_load_try_s: 0,
            backoff_until_s: 0,
            salt: [0; PC_SALT],
            dk: [0; PC_DK],
        });
    }
    if SHARED.compare_exchange(ptr::null_mut(), ptr, Ordering::AcqRel, Ordering::Acquire).is_err() {
        // Another thread initialized first in a test; leak is tiny and harmless.
        return;
    }
    crate::iokit::acm_init();
    if mode != 0 && env_reset_requested() {
        let _ = reset_passcode();
        logf!("ikernel: passcode: ONEIOS_PASSCODE_RESET=1 cleared stored passcode verifier");
    }
    if mode != 0 {
        logf!("ikernel: passcode: enabled (mode=%u, auth-gate only)", mode as c_uint);
    }
}

pub fn mode() -> u32 {
    let p = SHARED.load(Ordering::Acquire);
    if p.is_null() {
        return 0;
    }
    // SAFETY: `p` lives in process-shared `shm` for the lifetime of the session.
    unsafe { (*p).mode.load(Ordering::Acquire) }
}

pub fn is_enabled() -> bool {
    mode() != 0
}

#[cfg(test)]
pub fn set_mode_for_test(new_mode: u32) {
    let sh = shared_ptr();
    // SAFETY: serialized by test caller.
    unsafe {
        let _h = shm::Hold::new(&(*sh).lock);
        (*sh).mode.store(new_mode, Ordering::Release);
        (*sh).stored = ST_NONE;
        (*sh).locked = 0;
        (*sh).lock_at_load = u8::from(new_mode == 3);
        (*sh).fails = 0;
        (*sh).backoff_until_s = 0;
        (*sh).cpg = 0;
        (*sh).gen_seq = 0;
        (*sh).iter = 0;
        (*sh).salt = [0; PC_SALT];
        (*sh).dk = [0; PC_DK];
        (*sh).assert_count.store(0, Ordering::Release);
    }
}

// ---- Constant-time crypto primitives (SHA-256, HMAC, PBKDF2, HKDF, AES-256-GCM) ------------------------------------

pub fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: volatile write to owned slice prevents dead-store elimination.
        unsafe { ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Clone)]
struct Sha256 {
    h: [u32; 8],
    len: u64,
    buf: [u8; 64],
    blen: usize,
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            len: 0,
            buf: [0; 64],
            blen: 0,
        }
    }

    fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let take = (64 - self.blen).min(data.len());
            self.buf[self.blen..self.blen + take].copy_from_slice(&data[..take]);
            self.blen += take;
            data = &data[take..];
            if self.blen == 64 {
                let blk = self.buf;
                Self::compress(&mut self.h, &blk);
                self.blen = 0;
            }
        }
    }

    fn finish(mut self) -> [u8; 32] {
        let bits = self.len.wrapping_mul(8);
        self.update(&[0x80]);
        let zeros = [0u8; 64];
        if self.blen > 56 {
            self.update(&zeros[..64 - self.blen]);
        }
        self.update(&zeros[..56 - self.blen]);
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[4 * i..4 * i + 4].copy_from_slice(&self.h[i].to_be_bytes());
        }
        out
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut s = Sha256::new();
    s.update(data);
    s.finish()
}

pub fn hmac_sha256(key: &[u8], a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let h = sha256(key);
        k[..32].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    if !a.is_empty() {
        inner.update(a);
    }
    if !b.is_empty() {
        inner.update(b);
    }
    let mut ih = inner.finish();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&ih);
    let out = outer.finish();
    zeroize(&mut k);
    zeroize(&mut ipad);
    zeroize(&mut opad);
    zeroize(&mut ih);
    out
}

pub fn pbkdf2_hmac_sha256(pw: &[u8], salt: &[u8], iter: u32) -> [u8; 32] {
    let mut k = [0u8; 64];
    if pw.len() > 64 {
        let h = sha256(pw);
        k[..32].copy_from_slice(&h);
    } else {
        k[..pw.len()].copy_from_slice(pw);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    let mut in0 = Sha256::new();
    in0.update(&ipad);
    let mut out0 = Sha256::new();
    out0.update(&opad);

    let mut s = in0.clone();
    s.update(salt);
    s.update(&[0, 0, 0, 1]);
    let mut u = s.finish();
    let mut s2 = out0.clone();
    s2.update(&u);
    u = s2.finish();
    let mut t = u;
    for _ in 1..iter {
        let mut si = in0.clone();
        si.update(&u);
        u = si.finish();
        let mut so = out0.clone();
        so.update(&u);
        u = so.finish();
        for j in 0..32 {
            t[j] ^= u[j];
        }
    }
    zeroize(&mut k);
    zeroize(&mut ipad);
    zeroize(&mut opad);
    zeroize(&mut u);
    t
}

/// HKDF-SHA256 (RFC 5869, 32-byte single block) matching iOS 27 `cchkdf` for `acm_transport`.
pub fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let zero = [0u8; 32];
    let eff_salt = if salt.is_empty() { &zero[..] } else { salt };
    let mut prk = hmac_sha256(eff_salt, ikm, &[]);
    let out = hmac_sha256(&prk, info, &[1u8]);
    zeroize(&mut prk);
    out
}

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

#[inline]
fn aes_xtime(x: u8) -> u8 {
    (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0 }
}

fn aes256_expand(key: &[u8; 32], rk: &mut [u8; 240]) {
    let mut rcon = 1u8;
    rk[..32].copy_from_slice(key);
    for i in 8..60 {
        let mut t = [rk[4 * (i - 1)], rk[4 * (i - 1) + 1], rk[4 * (i - 1) + 2], rk[4 * (i - 1) + 3]];
        if i % 8 == 0 {
            let a = t[0];
            t[0] = AES_SBOX[t[1] as usize] ^ rcon;
            t[1] = AES_SBOX[t[2] as usize];
            t[2] = AES_SBOX[t[3] as usize];
            t[3] = AES_SBOX[a as usize];
            rcon = aes_xtime(rcon);
        } else if i % 8 == 4 {
            for b in &mut t {
                *b = AES_SBOX[*b as usize];
            }
        }
        for j in 0..4 {
            rk[4 * i + j] = rk[4 * (i - 8) + j] ^ t[j];
        }
    }
}

fn aes256_encrypt_block(rk: &[u8; 240], inp: &[u8; 16]) -> [u8; 16] {
    let mut s = [0u8; 16];
    let mut t = [0u8; 16];
    for i in 0..16 {
        s[i] = inp[i] ^ rk[i];
    }
    for r in 1..=14 {
        for i in 0..16 {
            t[i] = AES_SBOX[s[(i + 4 * (i % 4)) % 16] as usize];
        }
        if r < 14 {
            for c in 0..4 {
                let b = 4 * c;
                let (a0, a1, a2, a3) = (t[b], t[b + 1], t[b + 2], t[b + 3]);
                let x = a0 ^ a1 ^ a2 ^ a3;
                t[b] ^= x ^ aes_xtime(a0 ^ a1);
                t[b + 1] ^= x ^ aes_xtime(a1 ^ a2);
                t[b + 2] ^= x ^ aes_xtime(a2 ^ a3);
                t[b + 3] ^= x ^ aes_xtime(a3 ^ a0);
            }
        }
        for i in 0..16 {
            s[i] = t[i] ^ rk[16 * r + i];
        }
    }
    s
}

fn gcm_mul(x: &mut [u8; 16], y: &[u8; 16]) {
    let mut z = [0u8; 16];
    let mut v = *y;
    for i in 0..128 {
        if (x[i / 8] & (0x80 >> (i % 8))) != 0 {
            for j in 0..16 {
                z[j] ^= v[j];
            }
        }
        let lsb = v[15] & 1;
        for j in (1..16).rev() {
            v[j] = (v[j] >> 1) | (v[j - 1] << 7);
        }
        v[0] >>= 1;
        if lsb != 0 {
            v[0] ^= 0xe1;
        }
    }
    *x = z;
}

/// AES-256-GCM authenticated decryption with 16-byte IV and empty AAD, matching Apple `ACMEncryptDataEx` mode 2
/// (`0x02 | IV16 | ct | tag16`) and `NamiACMGCM.h:gcm_open16`.
pub fn aes256_gcm_open_iv16(key: &[u8; 32], iv: &[u8; 16], ct: &[u8], tag: &[u8; 16], out: &mut [u8]) -> bool {
    if out.len() < ct.len() {
        return false;
    }
    let mut rk = [0u8; 240];
    aes256_expand(key, &mut rk);
    let h = aes256_encrypt_block(&rk, &[0u8; 16]);
    // J0 = GHASH(IV || 0^64 || [128]_64) for non-96-bit (128-bit) IV.
    let mut j0 = *iv;
    gcm_mul(&mut j0, &h);
    j0[15] ^= 128;
    gcm_mul(&mut j0, &h);
    let mut ctr = j0;
    let mut s = [0u8; 16];
    let mut off = 0;
    while off < ct.len() {
        for j in (12..16).rev() {
            ctr[j] = ctr[j].wrapping_add(1);
            if ctr[j] != 0 {
                break;
            }
        }
        let blk = aes256_encrypt_block(&rk, &ctr);
        let take = (ct.len() - off).min(16);
        for j in 0..take {
            s[j] ^= ct[off + j];
            out[off + j] = ct[off + j] ^ blk[j];
        }
        gcm_mul(&mut s, &h);
        off += 16;
    }
    let bits = (ct.len() as u64).wrapping_mul(8);
    for j in 0..8 {
        s[15 - j] ^= (bits >> (8 * j)) as u8;
    }
    gcm_mul(&mut s, &h);
    let mut tag_mask = aes256_encrypt_block(&rk, &j0);
    let mut diff = 0u8;
    for j in 0..16 {
        diff |= tag_mask[j] ^ s[j] ^ tag[j];
    }
    zeroize(&mut rk);
    zeroize(&mut tag_mask);
    if diff != 0 {
        zeroize(&mut out[..ct.len()]);
        return false;
    }
    true
}

#[cfg(test)]
pub fn aes256_gcm_seal_iv16(key: &[u8; 32], iv: &[u8; 16], pt: &[u8]) -> (Vec<u8>, [u8; 16]) {
    let mut rk = [0u8; 240];
    aes256_expand(key, &mut rk);
    let h = aes256_encrypt_block(&rk, &[0u8; 16]);
    let mut j0 = *iv;
    gcm_mul(&mut j0, &h);
    j0[15] ^= 128;
    gcm_mul(&mut j0, &h);
    let mut ctr = j0;
    let mut s = [0u8; 16];
    let mut ct = vec![0u8; pt.len()];
    let mut off = 0;
    while off < pt.len() {
        for j in (12..16).rev() {
            ctr[j] = ctr[j].wrapping_add(1);
            if ctr[j] != 0 {
                break;
            }
        }
        let blk = aes256_encrypt_block(&rk, &ctr);
        let take = (pt.len() - off).min(16);
        for j in 0..take {
            ct[off + j] = pt[off + j] ^ blk[j];
            s[j] ^= ct[off + j];
        }
        gcm_mul(&mut s, &h);
        off += 16;
    }
    let bits = (ct.len() as u64).wrapping_mul(8);
    for j in 0..8 {
        s[15 - j] ^= (bits >> (8 * j)) as u8;
    }
    gcm_mul(&mut s, &h);
    let tag_mask = aes256_encrypt_block(&rk, &j0);
    let mut tag = [0u8; 16];
    for j in 0..16 {
        tag[j] = tag_mask[j] ^ s[j];
    }
    zeroize(&mut rk);
    (ct, tag)
}

// ---- Verifier file I/O ----------------------------------------------------------------------------------------------

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

fn from_hex(s: &[u8], out: &mut [u8]) -> bool {
    if s.len() != out.len() * 2 {
        return false;
    }
    for i in 0..out.len() {
        let hi = match s[2 * i] {
            b'0'..=b'9' => s[2 * i] - b'0',
            b'a'..=b'f' => s[2 * i] - b'a' + 10,
            _ => return false,
        };
        let lo = match s[2 * i + 1] {
            b'0'..=b'9' => s[2 * i + 1] - b'0',
            b'a'..=b'f' => s[2 * i + 1] - b'a' + 10,
            _ => return false,
        };
        out[i] = (hi << 4) | lo;
    }
    true
}

fn parse_verifier_line(line: &[u8]) -> Option<Option<(u32, [u8; PC_SALT], [u8; PC_DK], u32)>> {
    let trimmed = line.split(|&b| b == b'\n' || b == b'\r').next().unwrap_or(&[]);
    if trimmed == b"H9PC1 none" {
        return Some(None);
    }
    let rest = trimmed.strip_prefix(b"H9PC1 ")?;
    let mut parts = rest.split(|&b| b == b' ');
    let iter_b = parts.next()?;
    let salt_b = parts.next()?;
    let dk_b = parts.next()?;
    let cpg = match parts.next() {
        Some(cpg_b) => {
            if parts.next().is_some() {
                return None;
            }
            let v: u32 = core::str::from_utf8(cpg_b).ok()?.parse().ok()?;
            (v & 0x7fff_ffff).max(1)
        }
        None => 1,
    };
    let iter: u32 = core::str::from_utf8(iter_b).ok()?.parse().ok()?;
    if !(PC_ITER_MIN..=PC_ITER_MAX).contains(&iter) {
        return None;
    }
    let mut salt = [0u8; PC_SALT];
    let mut dk = [0u8; PC_DK];
    if !from_hex(salt_b, &mut salt) || !from_hex(dk_b, &mut dk) {
        return None;
    }
    Some(Some((iter, salt, dk, cpg)))
}

fn resolve_host_cstr(guest: &core::ffi::CStr) -> [u8; path::kMax] {
    let mut hp = [0u8; path::kMax];
    path::resolve(guest, false, &mut hp, None, None);
    hp
}

fn cstr_path_bytes(hp: &[u8; path::kMax]) -> &str {
    let len = hp.iter().position(|&b| b == 0).unwrap_or(hp.len());
    core::str::from_utf8(&hp[..len]).unwrap_or("")
}

/// Loads persisted verifier file into `sh` (caller holds `sh.lock`).
unsafe fn load_locked(sh: *mut Shared) {
    // SAFETY: caller holds `(*sh).lock`.
    unsafe {
        if (*sh).stored != ST_UNKNOWN {
            return;
        }
        let now = now_s();
        if (*sh).last_load_try_s != 0 && now.saturating_sub((*sh).last_load_try_s) < 2 {
            return;
        }
        (*sh).last_load_try_s = now;
        let hp = resolve_host_cstr(PC_FILE_GUEST);
        let fd = libc::open(hp.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW);
        if fd < 0 {
            let err = crate::sys::errno();
            if err == libc::ENOENT {
                let dir_hp = resolve_host_cstr(c"/private/var");
                let mut st: libc::stat = core::mem::zeroed();
                if libc::stat(dir_hp.as_ptr().cast(), &mut st) == 0 {
                    (*sh).stored = ST_NONE;
                    (*sh).lock_at_load = 0;
                }
            }
            return;
        }
        let mut buf = [0u8; 256];
        let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
        libc::close(fd);
        if n <= 0 {
            (*sh).stored = ST_BAD;
            (*sh).lock_at_load = 0;
            return;
        }
        match parse_verifier_line(&buf[..n as usize]) {
            Some(None) => {
                (*sh).stored = ST_NONE;
                (*sh).lock_at_load = 0;
            }
            Some(Some((iter, salt, dk, cpg))) => {
                (*sh).iter = iter;
                (*sh).salt = salt;
                (*sh).dk = dk;
                (*sh).cpg = cpg;
                (*sh).stored = ST_SET;
                (*sh).gen_seq = (*sh).gen_seq.wrapping_add(1);
                if (*sh).lock_at_load != 0 && (*sh).mode.load(Ordering::Relaxed) == 3 {
                    (*sh).locked = 1;
                }
                (*sh).lock_at_load = 0;
                logf!(
                    "ikernel: passcode: verifier loaded (iter=%u%s)",
                    iter as c_uint,
                    if (*sh).locked != 0 { c", locked at boot".as_ptr() } else { c"".as_ptr() }
                );
            }
            None => {
                (*sh).stored = ST_BAD;
                (*sh).lock_at_load = 0;
                logf!("ikernel: passcode: verifier file unparsable; treated as no passcode");
            }
        }
        zeroize(&mut buf);
    }
}

/// Atomically stores verifier file (caller holds `sh.io_lock`, NOT `sh.lock`).
fn store_verifier_file(entry: Option<(u32, &[u8; PC_SALT], &[u8; PC_DK], u32)>) -> Result<(), CheckError> {
    let dir_hp = resolve_host_cstr(PC_DIR_GUEST);
    let tmp_hp = resolve_host_cstr(PC_FILE_TMP_GUEST);
    let dst_hp = resolve_host_cstr(PC_FILE_GUEST);
    if cstr_path_bytes(&dst_hp).is_empty() {
        return Err(CheckError::Io);
    }
    let mut line = match entry {
        Some((iter, salt, dk, cpg)) => {
            format!("H9PC1 {iter} {} {} {cpg}\n", to_hex(salt), to_hex(dk)).into_bytes()
        }
        None => b"H9PC1 none\n".to_vec(),
    };
    // SAFETY: NUL-terminated host paths and local buffer.
    let res = unsafe {
        let _ = libc::mkdir(dir_hp.as_ptr().cast(), 0o700);
        let fd = libc::open(
            tmp_hp.as_ptr().cast(),
            libc::O_CREAT | libc::O_TRUNC | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as c_uint,
        );
        if fd < 0 {
            Err(CheckError::Io)
        } else {
            let mut written = 0usize;
            let mut ok = true;
            while written < line.len() {
                let w = libc::write(fd, line[written..].as_ptr().cast(), line.len() - written);
                if w <= 0 {
                    ok = false;
                    break;
                }
                written += w as usize;
            }
            let _ = libc::fchmod(fd, 0o600);
            if ok && libc::fsync(fd) != 0 {
                ok = false;
            }
            libc::close(fd);
            if ok && libc::rename(tmp_hp.as_ptr().cast(), dst_hp.as_ptr().cast()) == 0 {
                Ok(())
            } else {
                let _ = libc::unlink(tmp_hp.as_ptr().cast());
                Err(CheckError::Io)
            }
        }
    };
    zeroize(&mut line);
    res
}

// ---- Interest notifications (`0xe3ffd00d` keybag status changed) ----------------------------------------------------

extern "C" fn watch_main(arg: *mut c_void) -> *mut c_void {
    let mut seen = arg as usize as u32;
    let shared = SHARED.load(Ordering::Acquire);
    // SAFETY: `shared` lives in `shm` for the lifetime of the session; `CLIENTS` is guarded by `CLIENTS_LOCK`.
    unsafe {
        let generation = &(*shared).generation;
        loop {
            shm::wait(generation, seen, -1, None);
            let _hold = Hold::new(&CLIENTS_LOCK);
            let now = generation.load(Ordering::Acquire);
            if now == seen {
                continue;
            }
            seen = now;
            (*CLIENTS.get()).retain_mut(|client| {
                if client.generation == now {
                    return true;
                }
                client.generation = now;
                let body = InterestBody {
                    content_size: (size_of::<u32>() + size_of::<u64>()) as u32,
                    notification_type: kIOServiceMessageNotificationType,
                    refs: client.refs,
                    message: AKS_MSG_STATUS,
                    argument: 0,
                };
                ipc::io_interest_notify(
                    client.notifier,
                    kOSNotificationMessageID,
                    ptr::from_ref(&body).cast(),
                    size_of::<InterestBody>() as u32,
                )
            });
        }
    }
}

fn notify_clients(why: &core::ffi::CStr) {
    let sh = SHARED.load(Ordering::Acquire);
    if sh.is_null() {
        return;
    }
    // SAFETY: `generation` is an atomic in `shm`.
    unsafe {
        (*sh).generation.fetch_add(1, Ordering::Release);
        shm::futex_wake_all(&(*sh).generation);
    }
    logf!("ikernel: passcode: keybag status event (%s)", why.as_ptr() as *const c_char);
}

pub fn add_interest(port: u32, refs: &[u64; 8], service_node: u64) -> u64 {
    let sh = shared_ptr();
    let _hold = Hold::new(&CLIENTS_LOCK);
    // SAFETY: `sh` is valid in `shm`.
    let generation = unsafe { (*sh).generation.load(Ordering::Acquire) };
    let notifier = ipc::io_interest_create(port, service_node);
    if notifier == 0 {
        return 0;
    }
    // SAFETY: `CLIENTS_LOCK` held.
    if unsafe { !*WATCHING.get() } {
        let mut thread = MaybeUninit::uninit();
        let err = signals::create_host_thread(
            thread.as_mut_ptr(),
            ptr::null(),
            watch_main,
            generation as usize as *mut c_void,
        );
        if err != 0 {
            logf!("ikernel: passcode: no watcher thread (errno %d)", err);
            ipc::io_interest_cancel(notifier);
            return 0;
        }
        // SAFETY: `thread` was initialized by `create_host_thread`.
        unsafe {
            libc::pthread_detach(thread.assume_init());
            *WATCHING.get() = true;
        }
    }
    // SAFETY: `CLIENTS_LOCK` held.
    unsafe {
        (*CLIENTS.get()).push(Client { notifier, generation, refs: *refs });
    }
    notifier
}

pub fn before_fork() {
    CLIENTS_LOCK.lock();
}

pub fn after_fork(child: bool) {
    if child {
        // SAFETY: `CLIENTS_LOCK` held; child has no watcher thread yet.
        unsafe {
            (*CLIENTS.get()).clear();
            *WATCHING.get() = false;
        }
    }
    CLIENTS_LOCK.unlock();
}

// ---- Public state, lock/unlock, verify, change, and assertion tracking ----------------------------------------------

fn backoff_left_locked(sh: *const Shared) -> u32 {
    let now = now_s();
    // SAFETY: caller holds `(*sh).lock`.
    let until = unsafe { (*sh).backoff_until_s };
    until.saturating_sub(now).min(u32::MAX as u64) as u32
}

pub fn aks_state() -> AksState {
    let m = mode();
    if m == 0 {
        return AksState { ss: GUEST_LOCK_STATE_NONE, sls: 3, sfa: 0, sb: 0, sas: 0 };
    }
    let sh = shared_ptr();
    // SAFETY: `sh` lives in `shm`.
    unsafe {
        let _h = shm::Hold::new(&(*sh).lock);
        load_locked(sh);
        let set = (*sh).stored == ST_SET;
        let locked = set && m != 2 && (*sh).locked != 0;
        AksState {
            ss: if set {
                if locked { GUEST_LOCKED | GUEST_UNLOCKED_SINCE_BOOT } else { GUEST_UNLOCKED_SINCE_BOOT }
            } else {
                GUEST_LOCK_STATE_NONE
            },
            sls: if set { u32::from(locked) } else { 3 },
            sfa: (*sh).fails,
            sb: backoff_left_locked(sh),
            sas: (*sh).assert_count.load(Ordering::Relaxed),
        }
    }
}

pub fn is_locked() -> bool {
    let m = mode();
    if m == 0 || m == 2 {
        return false;
    }
    let sh = shared_ptr();
    // SAFETY: `sh` lives in `shm`.
    unsafe {
        let _h = shm::Hold::new(&(*sh).lock);
        load_locked(sh);
        (*sh).stored == ST_SET && (*sh).locked != 0
    }
}

/// Monotonically incrementing passcode generation (`0` when no passcode is set; increments by `+1` per set/change
/// so `profiled`'s `old + 1` keypad-type filing matches on both `HasSEP=true` and `HasSEP=false` devices).
pub fn generation() -> u32 {
    if mode() == 0 {
        return 0;
    }
    let sh = shared_ptr();
    // SAFETY: `sh` lives in `shm`.
    unsafe {
        let _h = shm::Hold::new(&(*sh).lock);
        load_locked(sh);
        if (*sh).stored != ST_SET {
            return 0;
        }
        (*sh).cpg.max(1)
    }
}

pub fn assert_hold_global() -> bool {
    if is_locked() {
        return false;
    }
    let sh = shared_ptr();
    // SAFETY: `assert_count` is atomic in `shm`.
    unsafe {
        (*sh).assert_count.fetch_add(1, Ordering::Relaxed);
    }
    true
}

pub fn assert_drop_global(count: u32) {
    if count == 0 {
        return;
    }
    let sh = SHARED.load(Ordering::Acquire);
    if sh.is_null() {
        return;
    }
    // SAFETY: `assert_count` is atomic in `shm`.
    unsafe {
        let mut cur = (*sh).assert_count.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(count);
            match (*sh).assert_count.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(v) => cur = v,
            }
        }
    }
}

pub fn lock_device() {
    let m = mode();
    if m == 0 || m == 2 {
        return;
    }
    let sh = shared_ptr();
    let changed;
    // SAFETY: `sh` lives in `shm`.
    unsafe {
        let _h = shm::Hold::new(&(*sh).lock);
        load_locked(sh);
        if (*sh).stored != ST_SET {
            return;
        }
        changed = (*sh).locked == 0;
        (*sh).locked = 1;
    }
    if changed {
        notify_clients(c"locked");
    }
}

/// Called from `brightness.rs` when display power transitions to `DISPLAY_POWER_OFF`.
pub fn on_display_off() {
    lock_device();
}

/// Core constant-time PBKDF2 verification without holding `sh.lock` during key derivation.
fn check_inner(pw: &[u8], unlock: bool) -> (Result<(), CheckError>, u32, bool) {
    let sh = shared_ptr();
    for _ in 0..2 {
        let (salt, want_dk, iter, gen_seq) = unsafe {
            let _h = shm::Hold::new(&(*sh).lock);
            load_locked(sh);
            if (*sh).stored != ST_SET {
                return (Ok(()), (*sh).fails, false);
            }
            if backoff_left_locked(sh) > 0 {
                return (Err(CheckError::Backoff), (*sh).fails, false);
            }
            ((*sh).salt, (*sh).dk, (*sh).iter, (*sh).gen_seq)
        };
        let mut dk = pbkdf2_hmac_sha256(pw, &salt, iter);
        let ok = ct_eq(&dk, &want_dk);
        zeroize(&mut dk);

        let res = unsafe {
            let _h = shm::Hold::new(&(*sh).lock);
            if (*sh).gen_seq != gen_seq {
                continue;
            }
            if (*sh).stored != ST_SET {
                return (Ok(()), (*sh).fails, false);
            }
            if backoff_left_locked(sh) > 0 {
                return (Err(CheckError::Backoff), (*sh).fails, false);
            }
            if ok {
                (*sh).fails = 0;
                (*sh).backoff_until_s = 0;
                let unlocked_now = unlock && (*sh).locked != 0;
                if unlocked_now {
                    (*sh).locked = 0;
                }
                (Ok(()), 0, unlocked_now)
            } else {
                (*sh).fails = (*sh).fails.saturating_add(1);
                if (*sh).fails >= PC_FREE_FAILS {
                    let exp = ((*sh).fails - PC_FREE_FAILS).min(8);
                    let delay = (60u64 << exp).min(PC_BACKOFF_MAX);
                    (*sh).backoff_until_s = now_s().saturating_add(delay);
                }
                (Err(CheckError::Wrong), (*sh).fails, false)
            }
        };
        return res;
    }
    (Err(CheckError::Backoff), 0, false)
}

/// Checks raw passphrase bytes (never logged). Resolves 16-byte ACM context IDs when present.
pub fn check_bytes(raw: &[u8], unlock: bool) -> Result<(), CheckError> {
    if mode() == 0 {
        return Ok(());
    }
    if raw.len() > PC_MAXLEN {
        return Err(CheckError::Invalid);
    }
    let mut buf = [0u8; PC_MAXLEN];
    buf[..raw.len()].copy_from_slice(raw);
    let mut len = raw.len();
    let _ = crate::iokit::acm_resolve_secret(&mut buf, &mut len);
    let (res, fails, unlocked_now) = check_inner(&buf[..len], unlock);
    zeroize(&mut buf);
    logf!(
        "ikernel: passcode: check (len=%u%s) -> %s (fails=%u)",
        len as c_uint,
        if unlock { c", unlock".as_ptr() } else { c"".as_ptr() },
        match res {
            Ok(()) => c"ok".as_ptr(),
            Err(CheckError::Backoff) => c"backoff".as_ptr(),
            _ => c"WRONG".as_ptr(),
        },
        fails as c_uint
    );
    if unlocked_now {
        notify_clients(c"unlocked");
    } else if res == Err(CheckError::Wrong) {
        notify_clients(c"failed attempt");
    }
    res
}

/// Changes or removes the passcode (resolving 16-byte ACM context handles for both old and new secrets).
pub fn change_secret(old_raw: &[u8], new_raw: &[u8]) -> Result<(), CheckError> {
    if mode() == 0 {
        return Err(CheckError::Permission);
    }
    if old_raw.len() > PC_MAXLEN || new_raw.len() > PC_MAXLEN {
        return Err(CheckError::Invalid);
    }
    let mut old_buf = [0u8; PC_MAXLEN];
    let mut new_buf = [0u8; PC_MAXLEN];
    old_buf[..old_raw.len()].copy_from_slice(old_raw);
    new_buf[..new_raw.len()].copy_from_slice(new_raw);
    let mut old_len = old_raw.len();
    let mut new_len = new_raw.len();

    let _ = crate::iokit::acm_resolve_secret(&mut old_buf, &mut old_len);
    if crate::iokit::acm_resolve_secret(&mut new_buf, &mut new_len) == Err(()) {
        zeroize(&mut old_buf);
        zeroize(&mut new_buf);
        logf!("ikernel: passcode: change refused (unreadable wrapped ACM context)");
        return Err(CheckError::Invalid);
    }

    let sh = shared_ptr();
    let res = unsafe {
        let _io = shm::Hold::new(&(*sh).io_lock);
        let (chk, _, _) = check_inner(&old_buf[..old_len], false);
        match chk {
            Err(e) => Err(e),
            Ok(()) => {
                if new_len == 0 {
                    match store_verifier_file(None) {
                        Err(e) => Err(e),
                        Ok(()) => {
                            let _h = shm::Hold::new(&(*sh).lock);
                            (*sh).stored = ST_NONE;
                            (*sh).cpg = 0;
                            (*sh).gen_seq = (*sh).gen_seq.wrapping_add(1);
                            (*sh).locked = 0;
                            (*sh).fails = 0;
                            (*sh).backoff_until_s = 0;
                            (*sh).iter = 0;
                            zeroize(&mut (*sh).salt);
                            zeroize(&mut (*sh).dk);
                            Ok(())
                        }
                    }
                } else {
                    let prev_cpg = {
                        let _h = shm::Hold::new(&(*sh).lock);
                        if (*sh).stored == ST_SET { (*sh).cpg.max(1) } else { 0 }
                    };
                    let next_cpg = (prev_cpg.wrapping_add(1) & 0x7fff_ffff).max(1);
                    let mut salt = [0u8; PC_SALT];
                    if libc::getrandom(salt.as_mut_ptr().cast(), salt.len(), 0) != salt.len() as isize {
                        Err(CheckError::Io)
                    } else {
                        let mut dk = pbkdf2_hmac_sha256(&new_buf[..new_len], &salt, PC_ITER);
                        let wr = store_verifier_file(Some((PC_ITER, &salt, &dk, next_cpg)));
                        if wr.is_ok() {
                            let _h = shm::Hold::new(&(*sh).lock);
                            (*sh).salt = salt;
                            (*sh).dk = dk;
                            (*sh).iter = PC_ITER;
                            (*sh).cpg = next_cpg;
                            (*sh).stored = ST_SET;
                            (*sh).gen_seq = (*sh).gen_seq.wrapping_add(1);
                            (*sh).locked = 0;
                            (*sh).fails = 0;
                            (*sh).backoff_until_s = 0;
                        }
                        zeroize(&mut salt);
                        zeroize(&mut dk);
                        wr
                    }
                }
            }
        }
    };
    zeroize(&mut old_buf);
    zeroize(&mut new_buf);
    logf!(
        "ikernel: passcode: change (old_len=%u, new_len=%u) -> %s",
        old_len as c_uint,
        new_len as c_uint,
        match res {
            Ok(()) if new_len == 0 => c"removed".as_ptr(),
            Ok(()) => c"set".as_ptr(),
            Err(CheckError::Wrong) => c"old WRONG".as_ptr(),
            Err(CheckError::Backoff) => c"backoff".as_ptr(),
            _ => c"error".as_ptr(),
        }
    );
    if res.is_ok() {
        notify_clients(if new_len == 0 { c"passcode removed" } else { c"passcode set" });
    }
    res
}

pub fn reset_passcode() -> Result<(), CheckError> {
    let sh = shared_ptr();
    let res = unsafe {
        let _io = shm::Hold::new(&(*sh).io_lock);
        let r = store_verifier_file(None);
        let _h = shm::Hold::new(&(*sh).lock);
        (*sh).stored = ST_NONE;
        (*sh).cpg = 0;
        (*sh).gen_seq = (*sh).gen_seq.wrapping_add(1);
        (*sh).locked = 0;
        (*sh).fails = 0;
        (*sh).backoff_until_s = 0;
        (*sh).iter = 0;
        zeroize(&mut (*sh).salt);
        zeroize(&mut (*sh).dk);
        r
    };
    notify_clients(c"reset");
    res
}

/// Unpacks `aks_pack_data` (`u32 count | u32 item0_len | item0_bytes ...`) and verifies item 0 without unlocking.
pub fn verify_packed(packed: &[u8]) -> Result<(), CheckError> {
    if packed.len() < 8 {
        return Err(CheckError::Invalid);
    }
    let cnt = u32::from_le_bytes(packed[0..4].try_into().unwrap());
    let ilen = u32::from_le_bytes(packed[4..8].try_into().unwrap()) as usize;
    if cnt < 1 || ilen > packed.len() - 8 || ilen > PC_MAXLEN {
        return Err(CheckError::Invalid);
    }
    check_bytes(&packed[8..8 + ilen], false)
}

/// Encodes one DER `SEQUENCE { UTF8String key, INTEGER value }` with minimal signed two's-complement INTEGER.
pub fn der_pair(out: &mut Vec<u8>, key: &str, value: u32) {
    let kb = key.as_bytes();
    let mut iv = [0u8; 5];
    let mut il = 0usize;
    for shift in [24u32, 16, 8, 0] {
        let b = (value >> shift) as u8;
        if il == 0 && b == 0 && shift > 0 {
            continue;
        }
        if il == 0 && (b & 0x80) != 0 {
            iv[il] = 0;
            il += 1;
        }
        iv[il] = b;
        il += 1;
    }
    let seq_len = 2 + kb.len() + 2 + il;
    out.push(0x30);
    out.push(seq_len as u8);
    out.push(0x0c);
    out.push(kb.len() as u8);
    out.extend_from_slice(kb);
    out.push(0x02);
    out.push(il as u8);
    out.extend_from_slice(&iv[..il]);
}

/// Wraps a sequence of DER pairs in a DER SET (`0x31`).
pub fn der_set(pairs: &[(&str, u32)]) -> Vec<u8> {
    let mut body = Vec::with_capacity(pairs.len() * 12);
    for &(k, v) in pairs {
        der_pair(&mut body, k, v);
    }
    let mut der = Vec::with_capacity(body.len() + 4);
    der.push(0x31);
    if body.len() < 128 {
        der.push(body.len() as u8);
    } else if body.len() < 256 {
        der.push(0x81);
        der.push(body.len() as u8);
    } else {
        der.push(0x82);
        der.push((body.len() >> 8) as u8);
        der.push(body.len() as u8);
    }
    der.extend_from_slice(&body);
    der
}

pub fn check_error_to_ioreturn(err: CheckError) -> i32 {
    match err {
        CheckError::Wrong => AKS_BAD_PASSCODE,
        CheckError::Backoff | CheckError::Permission => 0xe00002e2_u32 as i32, // kIOReturnNotPermitted
        CheckError::Invalid => 0xe00002c2_u32 as i32,                          // kIOReturnBadArgument
        CheckError::Io => 0xe00002bc_u32 as i32,                               // kIOReturnError
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_primitives_match_standard_vectors() {
        // SHA-256("abc")
        assert_eq!(
            to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231 Test Case 2: HMAC-SHA256("Jefe", "what do ya want for nothing?")
        assert_eq!(
            to_hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?", &[])),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 6070 / PBKDF2-HMAC-SHA256("password", "salt", 2)
        assert_eq!(
            to_hex(&pbkdf2_hmac_sha256(b"password", b"salt", 2)),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
        // RFC 5869 Case 1 HKDF-SHA256 (32-byte OKM prefix)
        let ikm = [0x0bu8; 22];
        let salt = [0x00u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let info = [0xf0u8, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        assert_eq!(
            to_hex(&hkdf_sha256_32(&ikm, &salt, &info)),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );
        // AES-256-GCM 16-byte IV seal + open + tamper rejection
        let key = [0x42u8; 32];
        let iv = [0x11u8; 16];
        let pt = b"123456";
        let (ct, tag) = aes256_gcm_seal_iv16(&key, &iv, pt);
        let mut out = [0u8; 6];
        assert!(aes256_gcm_open_iv16(&key, &iv, &ct, &tag, &mut out));
        assert_eq!(&out, pt);
        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert!(!aes256_gcm_open_iv16(&key, &iv, &ct, &bad_tag, &mut out));
        assert_eq!(out, [0u8; 6]);
    }

    #[test]
    fn verifier_format_and_der_encoding() {
        assert_eq!(parse_verifier_line(b"H9PC1 none\n"), Some(None));
        let salt = [0xabu8; PC_SALT];
        let dk = [0xcdu8; PC_DK];
        let line = format!("H9PC1 100000 {} {} 7\n", to_hex(&salt), to_hex(&dk));
        assert_eq!(parse_verifier_line(line.as_bytes()), Some(Some((100_000, salt, dk, 7))));
        let line_v0 = format!("H9PC1 100000 {} {}\n", to_hex(&salt), to_hex(&dk));
        assert_eq!(parse_verifier_line(line_v0.as_bytes()), Some(Some((100_000, salt, dk, 1))));
        assert_eq!(parse_verifier_line(b"H9PC1 999 00 00\n"), None);

        // Signed minimal DER integers: 127 -> 0x7f (1B), 128 -> 0x00 0x80 (2B), 300 -> 0x01 0x2c (2B).
        let mut b = Vec::new();
        der_pair(&mut b, "sb", 127);
        assert_eq!(&b[b.len() - 3..], &[0x02, 0x01, 0x7f]);
        b.clear();
        der_pair(&mut b, "sb", 128);
        assert_eq!(&b[b.len() - 4..], &[0x02, 0x02, 0x00, 0x80]);
        b.clear();
        der_pair(&mut b, "sb", 300);
        assert_eq!(&b[b.len() - 4..], &[0x02, 0x02, 0x01, 0x2c]);
    }

    #[test]
    fn passcode_lifecycle_lock_backoff_and_persistence() {
        if !crate::proc::tests::isolated_guest_root("passcode::tests::passcode_lifecycle_lock_backoff_and_persistence")
        {
            return;
        }
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        let dir = std::env::temp_dir().join(format!("ikernel-pc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("private/var/keybags")).unwrap();
        let dir_c = std::ffi::CString::new(dir.to_string_lossy().as_bytes()).unwrap();
        let saved_root = path::root().to_owned();
        path::set_root(dir_c.as_c_str());

        set_mode_for_test(1);
        assert_eq!(aks_state().ss, GUEST_LOCK_STATE_NONE);
        assert_eq!(aks_state().sls, 3);
        assert_eq!(generation(), 0);

        // Set 6-digit passcode
        assert_eq!(change_secret(b"", b"123456"), Ok(()));
        let st = aks_state();
        assert_eq!((st.ss, st.sls, st.sfa, st.sb), (GUEST_UNLOCKED_SINCE_BOOT, 0, 0, 0));
        let gen1 = generation();
        assert_ne!(gen1, 0);

        // Lock -> assert_hold refused -> wrong passcode rejected -> right passcode unlocks
        lock_device();
        assert!(is_locked());
        assert_eq!(aks_state().ss, GUEST_LOCKED | GUEST_UNLOCKED_SINCE_BOOT);
        assert_eq!(aks_state().sls, 1);
        assert!(!assert_hold_global());
        assert_eq!(check_bytes(b"000000", true), Err(CheckError::Wrong));
        assert!(is_locked());
        assert_eq!(aks_state().sfa, 1);
        assert_eq!(check_bytes(b"123456", true), Ok(()));
        assert!(!is_locked());
        assert_eq!(aks_state().sfa, 0);
        assert!(assert_hold_global());
        assert_eq!(aks_state().sas, 1);
        assert_drop_global(1);

        // 5 consecutive wrong attempts trigger 60s backoff
        for _ in 0..5 {
            assert_eq!(check_bytes(b"999999", false), Err(CheckError::Wrong));
        }
        assert!(aks_state().sb > 0);
        assert_eq!(check_bytes(b"123456", false), Err(CheckError::Backoff));

        // Reset backoff + test mode 3 reload persistence (starts locked)
        unsafe {
            let sh = shared_ptr();
            let _h = shm::Hold::new(&(*sh).lock);
            (*sh).stored = ST_UNKNOWN;
            (*sh).mode.store(3, Ordering::Release);
            (*sh).lock_at_load = 1;
            (*sh).locked = 0;
            (*sh).fails = 0;
            (*sh).backoff_until_s = 0;
            (*sh).last_load_try_s = 0;
        }
        assert!(is_locked());
        assert_eq!(generation(), gen1);
        assert_eq!(check_bytes(b"123456", true), Ok(()));
        assert!(!is_locked());

        // Change passcode -> generation increments by exactly +1
        assert_eq!(change_secret(b"000000", b"654321"), Err(CheckError::Wrong));
        assert_eq!(change_secret(b"123456", b"654321"), Ok(()));
        assert_eq!(generation(), gen1 + 1);

        // Remove passcode (empty new secret)
        assert_eq!(change_secret(b"654321", b""), Ok(()));
        assert_eq!(aks_state().ss, GUEST_LOCK_STATE_NONE);
        assert_eq!(aks_state().sls, 3);
        assert_eq!(generation(), 0);

        set_mode_for_test(0);
        if !saved_root.as_bytes().is_empty() {
            path::set_root(&saved_root);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
