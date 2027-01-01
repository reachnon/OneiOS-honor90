// SPDX-License-Identifier: GPL-3.0-or-later

//! The lattice key encapsulation AppleKeyStore offers as reference keys: Kyber round 3 (key types 9 and 10) and
//! ML-KEM, FIPS 203 (key types 13 and 14), each with the 768 and 1024 parameter sets. iOS 27's identityservicesd
//! makes such a key at start and traps when it cannot.
//!
//! Both schemes share the lattice part and differ only in how they hash around it. A private key is kept as its
//! 64-byte seed `d || z` and expanded for each use. No branch, index or division depends on a secret.

const N: usize = 256;
const Q: u32 = 3329;

pub const SEED_SIZE: usize = 64;
pub const SECRET_SIZE: usize = 32;

type Poly = [u16; N];

// ---- Keccak ---------------------------------------------------------------------------------

struct Sponge {
    state: [u64; 25],
    rate: usize,
    pos: usize,
}

fn keccak_f(a: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000000000000001,
        0x0000000000008082,
        0x800000000000808a,
        0x8000000080008000,
        0x000000000000808b,
        0x0000000080000001,
        0x8000000080008081,
        0x8000000000008009,
        0x000000000000008a,
        0x0000000000000088,
        0x0000000080008009,
        0x000000008000000a,
        0x000000008000808b,
        0x800000000000008b,
        0x8000000000008089,
        0x8000000000008003,
        0x8000000000008002,
        0x8000000000000080,
        0x000000000000800a,
        0x800000008000000a,
        0x8000000080008081,
        0x8000000000008080,
        0x0000000080000001,
        0x8000000080008008,
    ];
    const ROT: [u32; 24] = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
    const PI: [usize; 24] = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];
    for rc in RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        let mut last = a[1];
        for i in 0..24 {
            let next = a[PI[i]];
            a[PI[i]] = last.rotate_left(ROT[i]);
            last = next;
        }
        for y in 0..5 {
            let row = [a[5 * y], a[5 * y + 1], a[5 * y + 2], a[5 * y + 3], a[5 * y + 4]];
            for x in 0..5 {
                a[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        a[0] ^= rc;
    }
}

impl Sponge {
    fn new(rate: usize, suffix: u8, parts: &[&[u8]]) -> Sponge {
        let mut s = Sponge { state: [0; 25], rate, pos: 0 };
        for part in parts {
            for &b in *part {
                s.xor(s.pos, b);
                s.pos += 1;
                if s.pos == rate {
                    keccak_f(&mut s.state);
                    s.pos = 0;
                }
            }
        }
        s.xor(s.pos, suffix);
        s.xor(rate - 1, 0x80);
        s.pos = rate; // the first squeeze permutes
        s
    }

    fn xor(&mut self, at: usize, b: u8) {
        self.state[at / 8] ^= (b as u64) << (8 * (at % 8));
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        for b in out {
            if self.pos == self.rate {
                keccak_f(&mut self.state);
                self.pos = 0;
            }
            *b = (self.state[self.pos / 8] >> (8 * (self.pos % 8))) as u8;
            self.pos += 1;
        }
    }
}

fn hash<const L: usize>(rate: usize, suffix: u8, parts: &[&[u8]]) -> [u8; L] {
    let mut out = [0u8; L];
    Sponge::new(rate, suffix, parts).squeeze(&mut out);
    out
}

fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    hash(136, 0x06, parts)
}

/// SHA3-512, as its two halves.
fn sha3_512(parts: &[&[u8]]) -> ([u8; 32], [u8; 32]) {
    let out: [u8; 64] = hash(72, 0x06, parts);
    (out[..32].try_into().unwrap(), out[32..].try_into().unwrap())
}

fn shake256<const L: usize>(parts: &[&[u8]]) -> [u8; L] {
    hash(136, 0x1f, parts)
}

// ---- arithmetic modulo q --------------------------------------------------------------------

/// `x / q` and `x % q` without a division instruction, whose time can depend on `x`.
const fn div_rem(x: u32) -> (u32, u16) {
    let quot = ((x as u64 * ((1u64 << 32) / Q as u64)) >> 32) as u32;
    let rem = x - quot * Q; // below 2q
    let over = 1 ^ (rem.wrapping_sub(Q) >> 31);
    (quot + over, (rem - over * Q) as u16)
}

const fn mul(a: u16, b: u16) -> u16 {
    div_rem(a as u32 * b as u32).1
}

const fn add(a: u16, b: u16) -> u16 {
    div_rem(a as u32 + b as u32).1
}

const fn sub(a: u16, b: u16) -> u16 {
    div_rem(a as u32 + Q - b as u32).1
}

/// 17^bitrev7(i) for the transform, and 17^(2 bitrev7(i) + 1) for the products.
const fn power_table(products: bool) -> [u16; 128] {
    let mut t = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        let rev = (i as u8).reverse_bits() as u32 >> 1;
        let e = if products { 2 * rev + 1 } else { rev };
        let mut v = 1u16;
        let mut n = 0;
        while n < e {
            v = mul(v, 17);
            n += 1;
        }
        t[i] = v;
        i += 1;
    }
    t
}

static ZETAS: [u16; 128] = power_table(false);
static GAMMAS: [u16; 128] = power_table(true);

fn ntt(f: &mut Poly) {
    let mut k = 1;
    let mut len = 128;
    while len >= 2 {
        for start in (0..N).step_by(2 * len) {
            let zeta = ZETAS[k];
            k += 1;
            for j in start..start + len {
                let t = mul(zeta, f[j + len]);
                f[j + len] = sub(f[j], t);
                f[j] = add(f[j], t);
            }
        }
        len /= 2;
    }
}

fn inverse_ntt(f: &mut Poly) {
    let mut k = 127;
    let mut len = 2;
    while len <= 128 {
        for start in (0..N).step_by(2 * len) {
            let zeta = ZETAS[k];
            k -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = add(t, f[j + len]);
                f[j + len] = mul(zeta, sub(f[j + len], t));
            }
        }
        len *= 2;
    }
    for c in f.iter_mut() {
        *c = mul(*c, 3303); // 1/128
    }
}

/// The sum of the products of two vectors in the transform domain.
fn dot(a: &[Poly], b: &[Poly]) -> Poly {
    let mut out = [0u16; N];
    for (x, y) in a.iter().zip(b) {
        for i in 0..128 {
            let (x0, x1, y0, y1) = (x[2 * i], x[2 * i + 1], y[2 * i], y[2 * i + 1]);
            out[2 * i] = add(out[2 * i], add(mul(x0, y0), mul(mul(x1, y1), GAMMAS[i])));
            out[2 * i + 1] = add(out[2 * i + 1], add(mul(x0, y1), mul(x1, y0)));
        }
    }
    out
}

fn add_poly(a: &mut Poly, b: &Poly) {
    for (x, y) in a.iter_mut().zip(b) {
        *x = add(*x, *y);
    }
}

// ---- sampling and packing -------------------------------------------------------------------

/// A uniform element of the transform domain; public input, so rejection may branch.
fn sample_uniform(rho: &[u8; 32], a: u8, b: u8) -> Poly {
    let mut xof = Sponge::new(168, 0x1f, &[rho, &[a, b]]);
    let mut out = [0u16; N];
    let mut n = 0;
    while n < N {
        let mut c = [0u8; 3];
        xof.squeeze(&mut c);
        let lo = c[0] as u16 | (c[1] as u16 & 15) << 8;
        let hi = (c[1] >> 4) as u16 | (c[2] as u16) << 4;
        for v in [lo, hi] {
            if (v as u32) < Q && n < N {
                out[n] = v;
                n += 1;
            }
        }
    }
    out
}

/// A small element: the centred binomial distribution with eta 2.
fn sample_small(seed: &[u8; 32], nonce: u8) -> Poly {
    let bytes: [u8; 128] = shake256(&[seed, &[nonce]]);
    let mut out = [0u16; N];
    for (i, c) in out.iter_mut().enumerate() {
        let bits = (bytes[i / 2] >> (4 * (i % 2))) as u16;
        *c = sub((bits & 1) + (bits >> 1 & 1), (bits >> 2 & 1) + (bits >> 3 & 1));
    }
    out
}

fn pack(out: &mut Vec<u8>, p: &Poly, bits: usize) {
    let (mut acc, mut have) = (0u32, 0);
    for &c in p {
        acc |= (c as u32) << have;
        have += bits;
        while have >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            have -= 8;
        }
    }
}

fn unpack(bytes: &[u8], bits: usize) -> Poly {
    let mut out = [0u16; N];
    let (mut acc, mut have, mut next) = (0u32, 0, 0);
    for c in out.iter_mut() {
        while have < bits {
            acc |= (bytes[next] as u32) << have;
            next += 1;
            have += 8;
        }
        *c = (acc & ((1 << bits) - 1)) as u16;
        acc >>= bits;
        have -= bits;
    }
    out
}

fn compress(p: &Poly, bits: usize) -> Poly {
    p.map(|c| (div_rem(((c as u32) << bits) + Q / 2).0 & ((1 << bits) - 1)) as u16)
}

fn decompress(p: &Poly, bits: usize) -> Poly {
    p.map(|c| ((c as u32 * Q + (1 << (bits - 1))) >> bits) as u16)
}

// ---- the schemes ----------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Kyber,
    MlKem,
}

#[derive(Clone, Copy)]
pub struct Kem {
    scheme: Scheme,
    k: usize,
    du: usize,
    dv: usize,
}

struct Expanded {
    s: Vec<Poly>,
    public: Vec<u8>,
}

impl Kem {
    /// The scheme of an AppleKeyStore reference key type, as CryptoTokenKit numbers them.
    pub fn of_key_type(key_type: i64) -> Option<Kem> {
        let (scheme, large) = match key_type {
            9 => (Scheme::Kyber, false),
            10 => (Scheme::Kyber, true),
            13 => (Scheme::MlKem, false),
            14 => (Scheme::MlKem, true),
            _ => return None,
        };
        Some(if large { Kem { scheme, k: 4, du: 11, dv: 5 } } else { Kem { scheme, k: 3, du: 10, dv: 4 } })
    }

    pub fn public_size(&self) -> usize {
        384 * self.k + 32
    }

    pub fn ciphertext_size(&self) -> usize {
        32 * (self.du * self.k + self.dv)
    }

    fn expand(&self, seed: &[u8; SEED_SIZE]) -> Expanded {
        let d = &seed[..32];
        let (rho, sigma) = match self.scheme {
            Scheme::Kyber => sha3_512(&[d]),
            Scheme::MlKem => sha3_512(&[d, &[self.k as u8]]),
        };
        let small = |first: usize| -> Vec<Poly> {
            (first..first + self.k)
                .map(|nonce| {
                    let mut p = sample_small(&sigma, nonce as u8);
                    ntt(&mut p);
                    p
                })
                .collect()
        };
        let (s, e) = (small(0), small(self.k));
        let mut public = Vec::with_capacity(self.public_size());
        for (i, e) in e.iter().enumerate() {
            let row: Vec<Poly> = (0..self.k).map(|j| sample_uniform(&rho, j as u8, i as u8)).collect();
            let mut t = dot(&row, &s);
            add_poly(&mut t, e);
            pack(&mut public, &t, 12);
        }
        public.extend_from_slice(&rho);
        Expanded { s, public }
    }

    pub fn public_key(&self, seed: &[u8; SEED_SIZE]) -> Vec<u8> {
        self.expand(seed).public
    }

    /// `public` has the right size.
    fn encrypt(&self, public: &[u8], message: &[u8; 32], coins: &[u8; 32]) -> Vec<u8> {
        let (t, rho) = public.split_at(384 * self.k);
        let rho: &[u8; 32] = rho.try_into().unwrap();
        let t: Vec<Poly> = t.chunks_exact(384).map(|c| unpack(c, 12)).collect();
        let y: Vec<Poly> = (0..self.k)
            .map(|nonce| {
                let mut p = sample_small(coins, nonce as u8);
                ntt(&mut p);
                p
            })
            .collect();
        let mut out = Vec::with_capacity(self.ciphertext_size());
        for i in 0..self.k {
            let column: Vec<Poly> = (0..self.k).map(|j| sample_uniform(rho, i as u8, j as u8)).collect();
            let mut u = dot(&column, &y);
            inverse_ntt(&mut u);
            add_poly(&mut u, &sample_small(coins, (self.k + i) as u8));
            pack(&mut out, &compress(&u, self.du), self.du);
        }
        let mut v = dot(&t, &y);
        inverse_ntt(&mut v);
        add_poly(&mut v, &sample_small(coins, 2 * self.k as u8));
        add_poly(&mut v, &decompress(&unpack(message, 1), 1));
        pack(&mut out, &compress(&v, self.dv), self.dv);
        out
    }

    /// `ciphertext` has the right size.
    fn decrypt(&self, s: &[Poly], ciphertext: &[u8]) -> [u8; 32] {
        let (u, v) = ciphertext.split_at(32 * self.du * self.k);
        let u: Vec<Poly> = u
            .chunks_exact(32 * self.du)
            .map(|c| {
                let mut p = decompress(&unpack(c, self.du), self.du);
                ntt(&mut p);
                p
            })
            .collect();
        let mut product = dot(s, &u);
        inverse_ntt(&mut product);
        let mut w = decompress(&unpack(v, self.dv), self.dv);
        for (x, y) in w.iter_mut().zip(&product) {
            *x = sub(*x, *y);
        }
        let mut message = Vec::with_capacity(32);
        pack(&mut message, &compress(&w, 1), 1);
        message.try_into().unwrap()
    }

    /// The ciphertext and shared secret for `public` from 32 random bytes; None for a malformed key.
    pub fn encapsulate(&self, public: &[u8], random: &[u8; 32]) -> Option<(Vec<u8>, [u8; SECRET_SIZE])> {
        if public.len() != self.public_size() {
            return None;
        }
        let reduced = |c: &[u8]| unpack(c, 12).iter().all(|&v| (v as u32) < Q);
        if !public[..384 * self.k].chunks_exact(384).all(reduced) {
            return None;
        }
        let message = match self.scheme {
            Scheme::Kyber => sha3_256(&[random]),
            Scheme::MlKem => *random,
        };
        let (key, coins) = sha3_512(&[&message, &sha3_256(&[public])]);
        let ciphertext = self.encrypt(public, &message, &coins);
        let secret = match self.scheme {
            Scheme::Kyber => shake256(&[&key, &sha3_256(&[&ciphertext])]),
            Scheme::MlKem => key,
        };
        Some((ciphertext, secret))
    }

    /// The shared secret of `ciphertext`; None for a wrong size. A forged ciphertext gives an unrelated secret,
    /// as both schemes require, not an error.
    pub fn decapsulate(&self, seed: &[u8; SEED_SIZE], ciphertext: &[u8]) -> Option<[u8; SECRET_SIZE]> {
        if ciphertext.len() != self.ciphertext_size() {
            return None;
        }
        let z = &seed[32..];
        let Expanded { s, public } = self.expand(seed);
        let message = self.decrypt(&s, ciphertext);
        let (key, coins) = sha3_512(&[&message, &sha3_256(&[&public])]);
        let again = self.encrypt(&public, &message, &coins);
        let diff = again.iter().zip(ciphertext).fold(0u8, |acc, (a, b)| acc | (a ^ b));
        let accept = std::hint::black_box(((diff as u32).wrapping_sub(1) >> 8) as u8); // 0xff when equal
        let pick =
            |yes: &[u8; 32], no: &[u8]| -> [u8; 32] { std::array::from_fn(|i| no[i] ^ (accept & (yes[i] ^ no[i]))) };
        Some(match self.scheme {
            Scheme::Kyber => shake256(&[&pick(&key, z), &sha3_256(&[ciphertext])]),
            Scheme::MlKem => pick(&key, &shake256::<32>(&[z, ciphertext])),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn hex(b: &[u8]) -> String {
        b.iter().map(|v| format!("{v:02x}")).collect()
    }

    fn sha(b: &[u8]) -> String {
        hex(&Sha256::digest(b))
    }

    fn seed() -> [u8; SEED_SIZE] {
        std::array::from_fn(|i| i as u8)
    }

    #[test]
    fn keccak_known_answers() {
        assert_eq!(hex(&sha3_256(&[])), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
        assert_eq!(hex(&sha3_256(&[b"a", b"bc"])), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
        assert_eq!(hex(&shake256::<32>(&[])), "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
    }

    #[test]
    fn division_is_exact() {
        for x in (0..16u32 << 20).chain(u32::MAX - 100_000..=u32::MAX) {
            assert_eq!(div_rem(x), (x / Q, (x % Q) as u16));
        }
    }

    /// Answers of OpenSSL 3.6.3 (`genpkey -pkeyopt hexseed:`, `pkeyutl -encap -pkeyopt hexikme:`, `pkeyutl -decap`)
    /// for the seed 00..3f and the message 40..5f; the last is for the ciphertext with its first bit flipped.
    #[test]
    fn ml_kem_matches_openssl() {
        let message: [u8; 32] = std::array::from_fn(|i| 0x40 + i as u8);
        for (key_type, public, ciphertext, secret, rejected) in [
            (
                13,
                "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9",
                "dbf4e9aa48b078ad46ec1c9c47bda8c2d2fec9d0e7a21bd48d2238a2abedb856",
                "9cddd089ffe70e3996e76f7c8d06746df34d07e8657bc0fcf2bb0e1c3084aea1",
                "dcfc80c6db46ff7028e3a4398651c063ae7a42c107a6dc8cb07141861698ab92",
            ),
            (
                14,
                "c7b8fa0aa471d5ae18922d6ccad5b31e1d84f92ae723abfd13747018740a8530",
                "7c89743960f7c3d17bb69572e49de14fe0990c9113a0706963a8f4c7b39afcdf",
                "0ad8d1ea1b8dd788979b4379581218df9321bdce5567eca42ae6be7d395f1a54",
                "8f2c880890996c587aa500cf8b6da03372de706a9f96075744bb0956ea6fbaac",
            ),
        ] {
            let kem = Kem::of_key_type(key_type).unwrap();
            let ek = kem.public_key(&seed());
            assert_eq!(sha(&ek), public);
            let (mut ct, ss) = kem.encapsulate(&ek, &message).unwrap();
            assert_eq!(sha(&ct), ciphertext);
            assert_eq!(hex(&ss), secret);
            assert_eq!(kem.decapsulate(&seed(), &ct), Some(ss));
            ct[0] ^= 1;
            assert_eq!(hex(&kem.decapsulate(&seed(), &ct).unwrap()), rejected);
        }
    }

    #[test]
    fn every_scheme_agrees_and_rejects() {
        for (key_type, public, ciphertext) in [(9, 1184, 1088), (10, 1568, 1568), (13, 1184, 1088), (14, 1568, 1568)] {
            let kem = Kem::of_key_type(key_type).unwrap();
            assert_eq!((kem.public_size(), kem.ciphertext_size()), (public, ciphertext));
            for round in 0..8u8 {
                let seed: [u8; SEED_SIZE] = std::array::from_fn(|i| (i as u8).wrapping_mul(31).wrapping_add(round));
                let ek = kem.public_key(&seed);
                assert_eq!(ek.len(), public);
                let (mut ct, ss) = kem.encapsulate(&ek, &[round; 32]).unwrap();
                assert_eq!(ct.len(), ciphertext);
                assert_eq!(kem.decapsulate(&seed, &ct), Some(ss));
                *ct.last_mut().unwrap() ^= 0x80;
                let other = kem.decapsulate(&seed, &ct).unwrap();
                assert_ne!(other, ss);
                assert_eq!(kem.decapsulate(&seed, &ct), Some(other));
                assert_eq!(kem.decapsulate(&seed, &ct[1..]), None);
            }
            let mut ek = kem.public_key(&seed());
            assert!(kem.encapsulate(&ek[1..], &[0; 32]).is_none());
            ek[..2].fill(0xff);
            assert!(kem.encapsulate(&ek, &[0; 32]).is_none());
        }
        // The same seed and message must not give the same key in the two schemes.
        let (kyber, ml_kem) = (Kem::of_key_type(10).unwrap(), Kem::of_key_type(14).unwrap());
        assert_ne!(kyber.public_key(&seed()), ml_kem.public_key(&seed()));
        assert!([0, 4, 7, 8, 11, 12, 15].iter().all(|&t| Kem::of_key_type(t).is_none()));
    }
}
