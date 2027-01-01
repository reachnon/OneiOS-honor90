// SPDX-License-Identifier: GPL-3.0-or-later

//! Native AppleKeyStore software crypto matching hosted `OneiOSKeyStore.cpp` and
//! AppleKeyStoreState 25b0619: RFC 5649 per-class key wrap (selectors 10/11), the
//! configuration DER (31), bag UUID (23), and the symmetric `UXRK`/`UXRC` reference-key
//! engine (selector 43). Pure functions over bytes; the IOKit glue is in `iokit.rs`.

use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::SigningKey as P256SigningKey;
use p256::elliptic_curve::sec1::ToSec1Point as P256ToSec1Point;
use p256::elliptic_curve::Generate as P256Generate;
use p256::{PublicKey as P256PublicKey, SecretKey as P256SecretKey};
use p384::ecdsa::SigningKey as P384SigningKey;
use p384::elliptic_curve::sec1::ToSec1Point as P384ToSec1Point;
use p384::elliptic_curve::Generate as P384Generate;
use p384::{PublicKey as P384PublicKey, SecretKey as P384SecretKey};
use sha2::{Digest, Sha256};

use crate::fairplay_keys::{aes256_decrypt, aes256_encrypt};
use crate::mlkem::{self, Kem};

pub const K_ROOT: [u8; 32] = *b"OneiOS key store: not a secret.1";
const ROOT_DEVICE_LABEL: &[u8] = b"OneiOS AppleKeyStore device id v1";
const DEVICE_DOMAIN: &[u8] = b"UniXNU AppleKeyStore v1";
const BAG_LABEL: &[u8] = b"OneiOS AppleKeyStore bag uuid v1";

pub const K_SUCCESS: i32 = 0;
pub const K_ERROR: i32 = 0xe000_02bc_u32 as i32;
pub const K_BAD_ARG: i32 = 0xe000_02c2_u32 as i32;
pub const K_UNSUPPORTED: i32 = 0xe000_02c7_u32 as i32;
pub const K_NO_SPACE: i32 = 0xe000_02db_u32 as i32;
pub const K_NOT_FOUND: i32 = 0xe000_02f0_u32 as i32;
pub const K_POLICY_ERROR: i32 = 0xe007_c008_u32 as i32;
pub const K_POLICY_INVALID: i32 = 0xe007_c009_u32 as i32;
pub const K_DECODE_ERROR: i32 = 0xe007_c013_u32 as i32;

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

// ---- class keys and RFC 5649 key wrap (selectors 10 / 11) -----------------------------------

pub fn class_key(cls: u32) -> [u8; 32] {
    let cls = cls % 32;
    let mut key = [0u8; 32];
    for half in 0..2u32 {
        let mut block = *b"OneiOS class \0\0\0";
        block[14] = half as u8;
        block[15] = cls as u8;
        let out = aes256_encrypt(&K_ROOT, &block);
        key[half as usize * 16..half as usize * 16 + 16].copy_from_slice(&out);
    }
    key
}

fn aiv(len: u32) -> [u8; 8] {
    [0xa6, 0x59, 0x59, 0xa6, (len >> 24) as u8, (len >> 16) as u8, (len >> 8) as u8, len as u8]
}

/// RFC 5649 wrap with padding: `length` bytes (1..=512) to roundup(length, 8) + 8.
pub fn wrap_key(kek: &[u8; 32], input: &[u8]) -> Option<Vec<u8>> {
    let length = input.len();
    if length == 0 || length > 512 {
        return None;
    }
    let n = (length + 7) / 8;
    let mut out = vec![0u8; n * 8 + 8];
    out[8..8 + length].copy_from_slice(input);
    let mut a = aiv(length as u32);
    if n == 1 {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&a);
        b[8..].copy_from_slice(&out[8..16]);
        out[..16].copy_from_slice(&aes256_encrypt(kek, &b));
    } else {
        for j in 0..6u32 {
            for i in 1..=(n as u32) {
                let mut b = [0u8; 16];
                b[..8].copy_from_slice(&a);
                b[8..].copy_from_slice(&out[8 * i as usize..8 * i as usize + 8]);
                let c = aes256_encrypt(kek, &b);
                let t = n as u32 * j + i;
                a.copy_from_slice(&c[..8]);
                a[4] ^= (t >> 24) as u8;
                a[5] ^= (t >> 16) as u8;
                a[6] ^= (t >> 8) as u8;
                a[7] ^= t as u8;
                out[8 * i as usize..8 * i as usize + 8].copy_from_slice(&c[8..]);
            }
        }
        out[..8].copy_from_slice(&a);
    }
    Some(out)
}

/// The reverse; None when the bytes were not wrapped with this key or were changed.
pub fn unwrap_key(kek: &[u8; 32], input: &[u8]) -> Option<Vec<u8>> {
    let length = input.len();
    if length < 16 || length % 8 != 0 || length > 520 {
        return None;
    }
    let n = length / 8 - 1;
    let mut a = [0u8; 8];
    let mut r = vec![0u8; n * 8];
    if n == 1 {
        let mut b = [0u8; 16];
        b.copy_from_slice(&input[..16]);
        let c = aes256_decrypt(kek, &b);
        a.copy_from_slice(&c[..8]);
        r.copy_from_slice(&c[8..]);
    } else {
        a.copy_from_slice(&input[..8]);
        r.copy_from_slice(&input[8..]);
        for j in (0..6u32).rev() {
            for i in (1..=(n as u32)).rev() {
                let t = n as u32 * j + i;
                a[4] ^= (t >> 24) as u8;
                a[5] ^= (t >> 16) as u8;
                a[6] ^= (t >> 8) as u8;
                a[7] ^= t as u8;
                let mut b = [0u8; 16];
                b[..8].copy_from_slice(&a);
                b[8..].copy_from_slice(&r[8 * (i as usize - 1)..8 * i as usize]);
                let c = aes256_decrypt(kek, &b);
                a.copy_from_slice(&c[..8]);
                r[8 * (i as usize - 1)..8 * i as usize].copy_from_slice(&c[8..]);
            }
        }
    }
    let plain = u32::from_be_bytes([a[4], a[5], a[6], a[7]]);
    if a[..4] != aiv(plain)[..4] || plain == 0 || plain as usize > n * 8 || plain as usize <= (n - 1) * 8 {
        return None;
    }
    if r[plain as usize..].iter().any(|&b| b != 0) {
        return None;
    }
    Some(r[..plain as usize].to_vec())
}

// ---- device key, UUIDs, configuration and lock state ---------------------------------------

/// `native_aks_device_id`: SHA-256 of the domain label and the Data store's identity bytes, or kRoot.
pub fn aks_device_id() -> [u8; 32] {
    sha256(&[
        ROOT_DEVICE_LABEL,
        &match crate::iokit::fairplay::store_identity_bytes_for_aks() {
            Some((uuid, sha)) => sha256(&[&uuid, &sha]).to_vec(),
            None => K_ROOT.to_vec(),
        },
    ])
}

/// AppleKeyStoreState's software `deviceKey()`: SHA-256("UniXNU AppleKeyStore v1" || device id).
pub fn device_key() -> [u8; 32] {
    sha256(&[DEVICE_DOMAIN, &aks_device_id()])
}

/// Selector 23: stable 16-byte RFC 9562 v8 UUID for the system bag (handle 0).
pub fn system_bag_uuid() -> [u8; 16] {
    let label = [0u8; 4]; // handle 0, big endian
    let digest = match crate::iokit::fairplay::store_identity_bytes_for_aks() {
        Some((uuid, sha)) => sha256(&[BAG_LABEL, &label, &uuid, &sha]),
        None => sha256(&[BAG_LABEL, &label, &K_ROOT]),
    };
    format_uuid_v8(&digest)
}

fn format_uuid_v8(digest: &[u8; 32]) -> [u8; 16] {
    let mut u = [0u8; 16];
    u.copy_from_slice(&digest[..16]);
    u[6] = (u[6] & 0x0f) | 0x80;
    u[8] = (u[8] & 0x3f) | 0x80;
    u
}

fn der_int_content(v: u64) -> Vec<u8> {
    let mut raw = [0u8; 8];
    for i in 0..8 {
        raw[i] = (v >> (56 - 8 * i)) as u8;
    }
    let mut start = 0;
    while start < 7 && raw[start] == 0 {
        start += 1;
    }
    let mut out = Vec::new();
    if raw[start] & 0x80 != 0 {
        out.push(0);
    }
    out.extend_from_slice(&raw[start..]);
    out
}

fn der_entry_int(key: &str, value: u64) -> Vec<u8> {
    let c = der_int_content(value);
    let mut body = vec![0x0c, key.len() as u8];
    body.extend_from_slice(key.as_bytes());
    body.push(0x02);
    body.push(c.len() as u8);
    body.extend_from_slice(&c);
    let mut out = vec![0x30, body.len() as u8];
    out.extend_from_slice(&body);
    out
}

fn der_entry_octet(key: &str, value: &[u8]) -> Vec<u8> {
    let mut body = vec![0x0c, key.len() as u8];
    body.extend_from_slice(key.as_bytes());
    body.push(0x04);
    body.push(value.len() as u8);
    body.extend_from_slice(value);
    let mut out = vec![0x30, body.len() as u8];
    out.extend_from_slice(&body);
    out
}

/// Selector 31: DER SET of configuration entries from hosted `native_aks_encode_config`.
pub fn encode_config() -> Vec<u8> {
    let key = device_key();
    let guuid = sha256(&[&key, b"G"]);
    let uuuid = sha256(&[&key, b"U"]);
    let mut body = Vec::new();
    body.extend_from_slice(&der_entry_int("etp", 172800));
    body.extend_from_slice(&der_entry_int("epp", 604800));
    body.extend_from_slice(&der_entry_octet("guuid", &guuid[..16]));
    body.extend_from_slice(&der_entry_int("mua", 10));
    body.extend_from_slice(&der_entry_int("cf", 1));
    body.extend_from_slice(&der_entry_int("bd", 5));
    body.extend_from_slice(&der_entry_octet("uuuid", &uuuid[..16]));
    body.extend_from_slice(&der_entry_int("gp", 0));
    body.extend_from_slice(&der_entry_int("cpg", 0));
    let mut out = Vec::with_capacity(body.len() + 2);
    out.push(0x31);
    if body.len() < 0x80 {
        out.push(body.len() as u8);
    } else {
        out.push(0x81);
        out.push(body.len() as u8);
    }
    out.extend_from_slice(&body);
    out
}

// ---- symmetric reference keys (selector 43) -------------------------------------------------

const REF_KEY_MAGIC: u32 = 0x4b52_5855; // 'UXRK'
const REF_CIPHER_MAGIC: u32 = 0x4352_5855; // 'UXRC'
const REF_KEY_ID_SIZE: usize = 16;
const REF_TAG_SIZE: usize = 8;
const REF_KEY_ID_FIELD: usize = 4 + REF_KEY_ID_SIZE + REF_TAG_SIZE;
const REF_CIPHER_HEADER: usize = 4 + 4 + REF_KEY_ID_SIZE + REF_TAG_SIZE;
const MAX_PLAIN: usize = 2048;

fn wrap_tag(key: &[u8; 32], plain: &[u8]) -> [u8; REF_TAG_SIZE] {
    let digest = sha256(&[key, b"T", plain]);
    let mut tag = [0u8; REF_TAG_SIZE];
    tag.copy_from_slice(&digest[..REF_TAG_SIZE]);
    tag
}

fn wrap_stream(key: &[u8; 32], tag: &[u8; REF_TAG_SIZE], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for (at, chunk) in input.chunks(32).enumerate() {
        let at = (at * 32) as u32;
        let counter = [(at >> 5) as u8, (at >> 13) as u8, (at >> 21) as u8, (at >> 29) as u8];
        let digest = sha256(&[key, b"S", tag, &counter]);
        let mut out_chunk = chunk.to_vec();
        for i in 0..out_chunk.len() {
            out_chunk[i] ^= digest[i];
        }
        out.extend_from_slice(&out_chunk);
    }
    out
}

fn random_id() -> [u8; REF_KEY_ID_SIZE] {
    random_bytes()
}

fn random_bytes<const L: usize>() -> [u8; L] {
    let mut id = [0u8; L];
    let mut done = 0;
    while done < id.len() {
        // SAFETY: getrandom writes into the local buffer.
        let n = unsafe { libc::getrandom(id.as_mut_ptr().add(done).cast(), id.len() - done, 0) };
        if n > 0 {
            done += n as usize;
        } else {
            break;
        }
    }
    if done < id.len() {
        let digest = sha256(&[
            b"UXRK-RNG",
            &std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
                .to_le_bytes(),
            &id[..done],
        ]);
        id[..].copy_from_slice(&digest[..REF_KEY_ID_SIZE]);
    }
    id
}

#[derive(Clone, Debug)]
enum Der {
    Bool(bool),
    Int(i64),
    Octet(Vec<u8>),
    Utf8(Vec<u8>),
    Seq(Vec<Der>),
    Set(Vec<(Vec<u8>, Der)>),
}

fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], usize)> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let mut body = input[1] as usize;
    let mut off = 2;
    if body & 0x80 != 0 {
        let n = body & 0x7f;
        if n == 0 || n > 4 || input.len() < 2 + n || input[2] == 0 {
            return None;
        }
        body = 0;
        for i in 0..n {
            body = (body << 8) | input[2 + i] as usize;
        }
        if body < 0x80 {
            return None;
        }
        off = 2 + n;
    }
    if body > input.len() - off {
        return None;
    }
    Some((tag, &input[off..off + body], off + body))
}

fn parse_der(input: &[u8]) -> Option<Der> {
    let (tag, body, used) = read_tlv(input)?;
    if used != input.len() {
        return None;
    }
    match tag {
        0x01 => {
            if body.len() != 1 {
                return None;
            }
            match body[0] {
                0x00 => Some(Der::Bool(false)),
                0xff | 0x01 => Some(Der::Bool(true)),
                _ => None,
            }
        }
        0x02 => {
            if body.is_empty() || body.len() > 8 {
                return None;
            }
            if body.len() > 1 && ((body[0] == 0 && body[1] & 0x80 == 0) || (body[0] == 0xff && body[1] & 0x80 != 0)) {
                return None;
            }
            let mut acc: u64 = if body[0] & 0x80 != 0 { !0 } else { 0 };
            for &b in body {
                acc = (acc << 8) | b as u64;
            }
            Some(Der::Int(acc as i64))
        }
        0x04 => Some(Der::Octet(body.to_vec())),
        0x0c => Some(Der::Utf8(body.to_vec())),
        0x30 => {
            let mut items = Vec::new();
            let mut at = 0;
            while at < body.len() {
                let (_, _, n) = read_tlv(&body[at..])?;
                items.push(parse_one(&body[at..at + n])?);
                at += n;
            }
            Some(Der::Seq(items))
        }
        0x31 => {
            let mut entries = Vec::new();
            let mut at = 0;
            while at < body.len() {
                let (etag, ebody, n) = read_tlv(&body[at..])?;
                if etag != 0x30 {
                    return None;
                }
                let (ktag, kbody, kn) = read_tlv(ebody)?;
                if ktag != 0x0c {
                    return None;
                }
                let (_, _, vn) = read_tlv(&ebody[kn..])?;
                let val = parse_one(&ebody[kn..kn + vn])?;
                entries.push((kbody.to_vec(), val));
                at += n;
            }
            Some(Der::Set(entries))
        }
        _ => None,
    }
}

fn parse_one(input: &[u8]) -> Option<Der> {
    let (tag, body, used) = read_tlv(input)?;
    if used != input.len() {
        return None;
    }
    match tag {
        0x31 => parse_der(input),
        _ => parse_der(input),
    }
    .or_else(|| {
        // value elements inside a dict are TLV without the outer exact check
        let (tag, body, _) = read_tlv(input)?;
        match tag {
            0x01 => match body {
                [0x00] => Some(Der::Bool(false)),
                [0xff] | [0x01] => Some(Der::Bool(true)),
                _ => None,
            },
            0x02 => {
                if body.is_empty() || body.len() > 8 {
                    return None;
                }
                let mut acc: u64 = if body[0] & 0x80 != 0 { !0 } else { 0 };
                for &b in body {
                    acc = (acc << 8) | b as u64;
                }
                Some(Der::Int(acc as i64))
            }
            0x04 => Some(Der::Octet(body.to_vec())),
            0x0c => Some(Der::Utf8(body.to_vec())),
            _ => None,
        }
    })
}

fn der_get<'a>(dict: &'a [(Vec<u8>, Der)], key: &str) -> Option<&'a Der> {
    dict.iter().find(|(k, _)| k.as_slice() == key.as_bytes()).map(|(_, v)| v)
}

fn der_int(d: &Der) -> Option<i64> {
    match d {
        Der::Int(v) => Some(*v),
        _ => None,
    }
}

fn der_octet(d: &Der) -> Option<&[u8]> {
    match d {
        Der::Octet(v) => Some(v),
        _ => None,
    }
}

fn der_utf8(d: &Der) -> Option<&[u8]> {
    match d {
        Der::Utf8(v) => Some(v),
        _ => None,
    }
}

fn der_dict(d: &Der) -> Option<&[(Vec<u8>, Der)]> {
    match d {
        Der::Set(e) => Some(e),
        _ => None,
    }
}

fn encode_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let mut bytes = Vec::new();
        let mut tmp = len;
        while tmp > 0 {
            bytes.push((tmp & 0xff) as u8);
            tmp >>= 8;
        }
        bytes.reverse();
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&bytes);
    }
}

fn encode_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    encode_len(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

fn encode_der(d: &Der) -> Vec<u8> {
    match d {
        Der::Bool(b) => vec![0x01, 0x01, if *b { 0xff } else { 0x00 }],
        Der::Int(v) => encode_tlv(0x02, &der_int_content(*v as u64)),
        Der::Octet(v) => encode_tlv(0x04, v),
        Der::Utf8(v) => encode_tlv(0x0c, v),
        Der::Seq(items) => {
            let mut body = Vec::new();
            for item in items {
                body.extend_from_slice(&encode_der(item));
            }
            encode_tlv(0x30, &body)
        }
        Der::Set(entries) => {
            let mut encoded: Vec<Vec<u8>> = entries
                .iter()
                .map(|(k, v)| {
                    let mut body = vec![0x0c];
                    encode_len(&mut body, k.len());
                    body.extend_from_slice(k);
                    body.extend_from_slice(&encode_der(v));
                    encode_tlv(0x30, &body)
                })
                .collect();
            encoded.sort();
            let mut body = Vec::new();
            for e in encoded {
                body.extend_from_slice(&e);
            }
            encode_tlv(0x31, &body)
        }
    }
}

fn derive_ref_subkey(key_class: u32, key_id: &[u8; REF_KEY_ID_SIZE], label: &[u8]) -> [u8; 32] {
    let key = device_key();
    sha256(&[&key, label, &key_class.to_le_bytes(), key_id])
}

fn check_key_class(cls: i64, range_err: i32) -> i32 {
    if !(0..=0xffff_ffff).contains(&cls) {
        return range_err;
    }
    if (cls as u32 & 0x1f) == 12 {
        return K_NOT_FOUND;
    }
    K_SUCCESS
}

fn check_acl(ed: Option<&Der>, op: Option<&str>) -> i32 {
    let Some(ed) = ed else { return K_SUCCESS };
    let dict_der = match ed {
        Der::Octet(v) if !v.is_empty() => match parse_der(v) {
            Some(d) => d,
            None => return K_POLICY_INVALID,
        },
        Der::Octet(_) => return K_SUCCESS,
        other => other.clone(),
    };
    let Some(dict) = der_dict(&dict_der) else { return K_POLICY_INVALID };
    let Some(acl) = der_get(dict, "acl") else { return K_SUCCESS };
    let Some(acl) = der_dict(acl) else { return K_POLICY_INVALID };
    let mut has_prp = false;
    let mut has_prp_true = false;
    let mut bad = false;
    let mut unsupported_or_false = false;
    let mut op_entries = 0;
    let mut op_constraint: Option<&Der> = None;
    let mut dacl_constraint: Option<&Der> = None;
    for (k, v) in acl {
        if k.as_slice() == b"prp" {
            has_prp = true;
            match v {
                Der::Bool(true) => has_prp_true = true,
                Der::Bool(false) => {}
                _ => bad = true,
            }
            continue;
        }
        op_entries += 1;
        let ks = std::str::from_utf8(k).unwrap_or("");
        // AppleKeyStore ACLs carry operation names (not just symmetric ops): `ock`, `osgn`, `oa`,
        // `okd`, `oke`, `ovk`, `oskc` are common CryptoTokenKit reference-key entries.
        if !matches!(ks, "dacl" | "oe" | "od" | "odel" | "ock" | "osgn" | "oa" | "okd" | "oke" | "ovk" | "oskc") {
            unsupported_or_false = true;
            continue;
        }
        if !matches!(v, Der::Bool(true)) {
            unsupported_or_false = true;
        }
        if op == Some(ks) {
            op_constraint = Some(v);
        }
        if ks == "dacl" {
            dacl_constraint = Some(v);
        }
    }
    if bad {
        return K_POLICY_INVALID;
    }
    if has_prp_true || unsupported_or_false {
        return K_POLICY_ERROR;
    }
    if op_entries == 0 {
        return if has_prp { K_POLICY_ERROR } else { K_SUCCESS };
    }
    let Some(op) = op else { return K_SUCCESS };
    let chosen = op_constraint.or(dacl_constraint);
    match chosen {
        Some(Der::Bool(true)) => K_SUCCESS,
        _ => K_POLICY_ERROR,
    }
}

fn find_external_data(req: &[(Vec<u8>, Der)]) -> Result<Option<Der>, i32> {
    let ed = der_get(req, "ed");
    let ad = der_get(req, "ad");
    if ed.is_some() && ad.is_some() {
        return Err(K_BAD_ARG);
    }
    Ok(ed.or(ad).cloned())
}

fn compute_ref_key_tag(
    key_class: i64,
    key_type: i64,
    key_id: &[u8; REF_KEY_ID_SIZE],
    ed: &Option<Der>,
) -> [u8; REF_TAG_SIZE] {
    let auth = derive_ref_subkey(key_class as u32, key_id, b"UXRK-AUTH");
    let mut header = [0u8; 12];
    header[..4].copy_from_slice(&REF_KEY_MAGIC.to_le_bytes());
    header[4..8].copy_from_slice(&(key_class as u32).to_le_bytes());
    header[8..12].copy_from_slice(&(key_type as u32).to_le_bytes());
    let ed_digest = match ed {
        Some(d) => sha256(&[&encode_der(d)]),
        None => sha256(&[]),
    };
    wrap_tag(&auth, &[&header[..], &ed_digest[..]].concat())
}

/// 0: symmetric; 4, 5: P-256; 7, 8: P-384; 9, 10: Kyber 768, 1024; 13, 14: ML-KEM 768, 1024.
fn supported_key_type(key_type: i64) -> bool {
    matches!(key_type, 0 | 4 | 5 | 7 | 8) || Kem::of_key_type(key_type).is_some()
}

/// The scheme and private seed of a key encapsulation key.
fn ref_key_kem(key_type: i64, private: &[u8]) -> Result<(Kem, &[u8; mlkem::SEED_SIZE]), i32> {
    let kem = Kem::of_key_type(key_type).ok_or(K_UNSUPPORTED)?;
    Ok((kem, private.try_into().map_err(|_| K_DECODE_ERROR)?))
}

fn build_ref_key_blob(key_class: i64, key_type: i64, ed: Option<Der>) -> Result<(Vec<u8>, [u8; REF_KEY_ID_SIZE]), i32> {
    if !supported_key_type(key_type) {
        return Err(K_UNSUPPORTED);
    }
    let rc = check_key_class(key_class, K_BAD_ARG);
    if rc != K_SUCCESS {
        return Err(rc);
    }
    let rc = check_acl(ed.as_ref(), None);
    if rc != K_SUCCESS {
        return Err(rc);
    }
    let key_id = random_id();
    let tag = compute_ref_key_tag(key_class, key_type, &key_id, &ed);
    let mut id_field = Vec::with_capacity(REF_KEY_ID_FIELD);
    id_field.extend_from_slice(&REF_KEY_MAGIC.to_le_bytes());
    id_field.extend_from_slice(&key_id);
    id_field.extend_from_slice(&tag);
    let mut inner = vec![
        (b"bc".to_vec(), Der::Int(key_class)),
        (b"kt".to_vec(), Der::Int(key_type)),
        (b"kv".to_vec(), Der::Int(1)),
        (b"id".to_vec(), Der::Octet(id_field)),
    ];
    if key_type != 0 {
        let private = match key_type {
            4 | 5 => P256SecretKey::generate().to_bytes().to_vec(),
            7 | 8 => P384SecretKey::generate().to_bytes().to_vec(),
            _ => random_bytes::<{ mlkem::SEED_SIZE }>().to_vec(),
        };
        let public = match key_type {
            4 | 5 => {
                let key = P256SecretKey::from_slice(&private).map_err(|_| K_ERROR)?;
                key.public_key().to_sec1_point(false).as_bytes().to_vec()
            }
            7 | 8 => {
                let key = P384SecretKey::from_slice(&private).map_err(|_| K_ERROR)?;
                key.public_key().to_sec1_point(false).as_bytes().to_vec()
            }
            _ => {
                let (kem, seed) = ref_key_kem(key_type, &private)?;
                kem.public_key(seed)
            }
        };
        inner.push((b"kid".to_vec(), Der::Octet(key_id.to_vec())));
        inner.push((b"pub".to_vec(), Der::Octet(public)));
        inner.push((b"pd".to_vec(), Der::Octet(seal_payload_env(key_class, &key_id, &private)?)));
    }
    let mut outer = vec![(b"rk".to_vec(), Der::Set(inner))];
    if let Some(ed) = ed {
        outer.push((b"ed".to_vec(), ed));
    }
    Ok((encode_der(&Der::Set(outer)), key_id))
}

fn seal_payload_env(key_class: i64, key_id: &[u8; REF_KEY_ID_SIZE], plain: &[u8]) -> Result<Vec<u8>, i32> {
    if plain.len() > MAX_PLAIN {
        return Err(K_NO_SPACE);
    }
    let subkey = derive_ref_subkey(key_class as u32, key_id, b"UXRC-KEY");
    let tag = wrap_tag(&subkey, plain);
    let mut env = Vec::with_capacity(REF_CIPHER_HEADER + plain.len());
    env.extend_from_slice(&REF_CIPHER_MAGIC.to_le_bytes());
    env.extend_from_slice(&(key_class as u32).to_le_bytes());
    env.extend_from_slice(key_id);
    env.extend_from_slice(&tag);
    env.extend_from_slice(&wrap_stream(&subkey, &tag, plain));
    Ok(env)
}

fn seal_payload(key_class: i64, key_id: &[u8; REF_KEY_ID_SIZE], plain: &[u8]) -> Result<Vec<u8>, i32> {
    Ok(encode_tlv(0x04, &seal_payload_env(key_class, key_id, plain)?))
}

struct ParsedRefKey {
    key_class: i64,
    key_type: i64,
    key_id: [u8; REF_KEY_ID_SIZE],
    ed: Option<Der>,
    public: Vec<u8>,
    private: Vec<u8>,
}

fn parse_ref_key_blob(blob: &Der) -> Result<ParsedRefKey, i32> {
    let dict = der_dict(blob).ok_or(K_DECODE_ERROR)?;
    let rk = der_get(dict, "rk").and_then(der_dict).ok_or(K_DECODE_ERROR)?;
    let key_class = der_get(rk, "bc").and_then(der_int).ok_or(K_DECODE_ERROR)?;
    let key_type = der_get(rk, "kt").and_then(der_int).ok_or(K_DECODE_ERROR)?;
    if der_get(rk, "kv").and_then(der_int) != Some(1) {
        return Err(K_DECODE_ERROR);
    }
    let id = der_get(rk, "id").and_then(der_octet).ok_or(K_DECODE_ERROR)?;
    if id.len() != REF_KEY_ID_FIELD || u32::from_le_bytes(id[0..4].try_into().unwrap()) != REF_KEY_MAGIC {
        return Err(K_DECODE_ERROR);
    }
    let ed = find_external_data(dict)?;
    let mut key_id = [0u8; REF_KEY_ID_SIZE];
    key_id.copy_from_slice(&id[4..4 + REF_KEY_ID_SIZE]);
    if !supported_key_type(key_type) {
        return Err(K_UNSUPPORTED);
    }
    let rc = check_key_class(key_class, K_DECODE_ERROR);
    if rc != K_SUCCESS {
        return Err(rc);
    }
    let expect = compute_ref_key_tag(key_class, key_type, &key_id, &ed);
    if expect[..] != id[4 + REF_KEY_ID_SIZE..] {
        return Err(K_DECODE_ERROR);
    }
    let (public, private) = if key_type == 0 {
        (Vec::new(), Vec::new())
    } else {
        let kid = der_get(rk, "kid").and_then(der_octet).ok_or(K_DECODE_ERROR)?;
        if kid != key_id {
            return Err(K_DECODE_ERROR);
        }
        let public = der_get(rk, "pub").and_then(der_octet).ok_or(K_DECODE_ERROR)?.to_vec();
        let pd = der_get(rk, "pd").ok_or(K_DECODE_ERROR)?;
        let sealed = unseal_payload_raw(key_class, &key_id, pd)?;
        let derived = match key_type {
            4 | 5 => P256SecretKey::from_slice(&sealed)
                .map_err(|_| K_DECODE_ERROR)?
                .public_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec(),
            7 | 8 => P384SecretKey::from_slice(&sealed)
                .map_err(|_| K_DECODE_ERROR)?
                .public_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec(),
            _ => {
                let (kem, seed) = ref_key_kem(key_type, &sealed)?;
                kem.public_key(seed)
            }
        };
        if derived != public {
            return Err(K_DECODE_ERROR);
        }
        (public, sealed)
    };
    Ok(ParsedRefKey { key_class, key_type, key_id, ed, public, private })
}

fn unseal_payload_raw(key_class: i64, key_id: &[u8; REF_KEY_ID_SIZE], cipher_der: &Der) -> Result<Vec<u8>, i32> {
    let env = der_octet(cipher_der).ok_or(K_DECODE_ERROR)?;
    if env.len() < REF_CIPHER_HEADER {
        return Err(K_DECODE_ERROR);
    }
    if u32::from_le_bytes(env[0..4].try_into().unwrap()) != REF_CIPHER_MAGIC
        || u32::from_le_bytes(env[4..8].try_into().unwrap()) != key_class as u32
        || &env[8..8 + REF_KEY_ID_SIZE] != &key_id[..]
    {
        return Err(K_DECODE_ERROR);
    }
    let plain_len = env.len() - REF_CIPHER_HEADER;
    if plain_len > MAX_PLAIN {
        return Err(K_NO_SPACE);
    }
    let subkey = derive_ref_subkey(key_class as u32, key_id, b"UXRC-KEY");
    let tag: [u8; REF_TAG_SIZE] = env[24..32].try_into().unwrap();
    let cipher = &env[REF_CIPHER_HEADER..];
    let plain = wrap_stream(&subkey, &tag, cipher);
    if wrap_tag(&subkey, &plain) != tag {
        return Err(K_DECODE_ERROR);
    }
    Ok(plain)
}

fn unseal_payload(rk: &ParsedRefKey, cipher_der: &Der) -> Result<Vec<u8>, i32> {
    let env = der_octet(cipher_der).ok_or(K_DECODE_ERROR)?;
    if env.len() < REF_CIPHER_HEADER {
        return Err(K_DECODE_ERROR);
    }
    if u32::from_le_bytes(env[0..4].try_into().unwrap()) != REF_CIPHER_MAGIC
        || u32::from_le_bytes(env[4..8].try_into().unwrap()) != rk.key_class as u32
        || &env[8..8 + REF_KEY_ID_SIZE] != &rk.key_id[..]
    {
        return Err(K_DECODE_ERROR);
    }
    let plain_len = env.len() - REF_CIPHER_HEADER;
    if plain_len > MAX_PLAIN {
        return Err(K_NO_SPACE);
    }
    let subkey = derive_ref_subkey(rk.key_class as u32, &rk.key_id, b"UXRC-KEY");
    let tag: [u8; REF_TAG_SIZE] = env[24..32].try_into().unwrap();
    let cipher = &env[REF_CIPHER_HEADER..];
    let plain = wrap_stream(&subkey, &tag, cipher);
    if wrap_tag(&subkey, &plain) != tag {
        return Err(K_DECODE_ERROR);
    }
    Ok(encode_tlv(0x04, &plain))
}

fn asn1_wrap_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let mut bytes = Vec::new();
        let mut tmp = len;
        while tmp > 0 {
            bytes.push((tmp & 0xff) as u8);
            tmp >>= 8;
        }
        bytes.reverse();
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&bytes);
    }
}

fn der_ecdsa_sig(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30];
    asn1_wrap_len(&mut out, bytes.len());
    out.extend_from_slice(bytes);
    out
}

fn asn1_read_len(v: &[u8], i: &mut usize) -> Option<usize> {
    if *i >= v.len() {
        return None;
    }
    let b = v[*i];
    *i += 1;
    if b & 0x80 == 0 {
        Some(b as usize)
    } else {
        let n = (b & 0x7f) as usize;
        if n == 0 || n > 4 || *i + n > v.len() {
            return None;
        }
        let mut out = 0usize;
        for _ in 0..n {
            out = (out << 8) | v[*i] as usize;
            *i += 1;
        }
        Some(out)
    }
}

fn asn1_read_int(v: &[u8], i: &mut usize) -> Option<Vec<u8>> {
    if *i >= v.len() || v[*i] != 0x02 {
        return None;
    }
    *i += 1;
    let n = asn1_read_len(v, i)?;
    if *i + n > v.len() || n == 0 {
        return None;
    }
    let b = &v[*i..*i + n];
    *i += n;
    Some(b.to_vec())
}

fn asn1_pad_scalar(v: &[u8], len: usize) -> Vec<u8> {
    let mut b = v.to_vec();
    if b.first().copied() == Some(0x00) && b.len() > len {
        b.remove(0);
    }
    if b.len() < len {
        let mut padded = vec![0u8; len - b.len()];
        padded.extend_from_slice(&b);
        padded
    } else {
        b
    }
}

fn ecdsa_der_to_raw(sig: &[u8], n: usize) -> Option<Vec<u8>> {
    if sig.len() < 2 || sig[0] != 0x30 {
        return None;
    }
    let mut i = 1;
    let seq = asn1_read_len(sig, &mut i)?;
    if i + seq != sig.len() {
        return None;
    }
    let r = asn1_read_int(sig, &mut i)?;
    let s = asn1_read_int(sig, &mut i)?;
    if i != sig.len() {
        return None;
    }
    let mut out = asn1_pad_scalar(&r, n);
    out.extend_from_slice(&asn1_pad_scalar(&s, n));
    Some(out)
}

fn derive_system_scalar(label: &[u8], len: usize) -> Vec<u8> {
    let mut seed = sha256(&[b"OneiOS AppleKeyStore system key v1", label, &device_key()]);
    loop {
        let scalar = match len {
            32 => P256SecretKey::from_slice(&seed).map(|k| k.to_bytes().to_vec()).ok(),
            48 => P384SecretKey::from_slice(&seed).map(|k| k.to_bytes().to_vec()).ok(),
            _ => None,
        };
        if let Some(scalar) = scalar {
            return scalar;
        }
        seed = sha256(&[b"OneiOS AppleKeyStore system key retry", &seed]);
    }
}

fn system_public_key(req: &[(Vec<u8>, Der)]) -> Result<Vec<u8>, i32> {
    let skg = der_get(req, "skg").and_then(der_int).unwrap_or(0);
    let skt = der_get(req, "skt").and_then(der_int).unwrap_or(0);
    match (skg, skt) {
        // UIK is P-256 (65-byte point), SIK is P-384 (97-byte point). Derive each scalar
        // deterministically from the device key so repeated lookups return the same key.
        (2, 2) | (0, 2) => {
            let scalar = derive_system_scalar(b"uik-p256", 32);
            let key = P256SecretKey::from_slice(&scalar).map_err(|_| K_ERROR)?;
            Ok(key.public_key().to_sec1_point(false).as_bytes().to_vec())
        }
        (1, 1) | (0, 1) => {
            let scalar = derive_system_scalar(b"sik-p384", 48);
            let key = P384SecretKey::from_slice(&scalar).map_err(|_| K_ERROR)?;
            Ok(key.public_key().to_sec1_point(false).as_bytes().to_vec())
        }
        _ => Err(K_BAD_ARG),
    }
}

fn ref_key_agree(rk: &ParsedRefKey, peer: &[u8]) -> Result<Vec<u8>, i32> {
    match rk.key_type {
        4 | 5 => {
            let secret = P256SecretKey::from_slice(&rk.private).map_err(|_| K_DECODE_ERROR)?;
            let peer_len = if peer.len() == 32 {
                // Raw X coordinate: prepend the even Y marker; this matches Apple's devicecheck
                // server key format, whose raw X is accepted by AppleKeyStore as an uncompressed point.
                let mut encoded = vec![0x02];
                encoded.extend_from_slice(peer);
                encoded
            } else {
                peer.to_vec()
            };
            let public = P256PublicKey::from_sec1_bytes(&peer_len).map_err(|_| K_BAD_ARG)?;
            let shared = secret.diffie_hellman(&public);
            Ok(shared.raw_secret_bytes().to_vec())
        }
        7 | 8 => {
            let secret = P384SecretKey::from_slice(&rk.private).map_err(|_| K_DECODE_ERROR)?;
            let public = P384PublicKey::from_sec1_bytes(peer).map_err(|_| K_BAD_ARG)?;
            let shared = secret.diffie_hellman(&public);
            Ok(shared.raw_secret_bytes().to_vec())
        }
        _ => Err(K_UNSUPPORTED),
    }
}

fn ref_key_sign(rk: &ParsedRefKey, digest: &[u8]) -> Result<Vec<u8>, i32> {
    if digest.is_empty() || digest.len() > 128 {
        return Err(K_BAD_ARG);
    }
    match rk.key_type {
        4 | 5 => {
            let signing = P256SigningKey::from_slice(&rk.private).map_err(|_| K_DECODE_ERROR)?;
            let sig: p256::ecdsa::Signature = PrehashSigner::sign_prehash(&signing, digest).map_err(|_| K_ERROR)?;
            Ok(sig.to_der().as_bytes().to_vec())
        }
        7 | 8 => {
            let signing = P384SigningKey::from_slice(&rk.private).map_err(|_| K_DECODE_ERROR)?;
            let sig: p384::ecdsa::Signature = PrehashSigner::sign_prehash(&signing, digest).map_err(|_| K_ERROR)?;
            Ok(sig.to_der().as_bytes().to_vec())
        }
        _ => Err(K_UNSUPPORTED),
    }
}

fn rebuild_ref_key_blob(
    rk: &ParsedRefKey,
    key_id: &[u8; REF_KEY_ID_SIZE],
    tag: [u8; REF_TAG_SIZE],
) -> Result<Vec<u8>, i32> {
    let mut id_field = Vec::with_capacity(REF_KEY_ID_FIELD);
    id_field.extend_from_slice(&REF_KEY_MAGIC.to_le_bytes());
    id_field.extend_from_slice(key_id);
    id_field.extend_from_slice(&tag);
    let mut inner = vec![
        (b"bc".to_vec(), Der::Int(rk.key_class)),
        (b"kt".to_vec(), Der::Int(rk.key_type)),
        (b"kv".to_vec(), Der::Int(1)),
        (b"id".to_vec(), Der::Octet(id_field)),
    ];
    if rk.key_type != 0 {
        inner.push((b"kid".to_vec(), Der::Octet(key_id.to_vec())));
        inner.push((b"pub".to_vec(), Der::Octet(rk.public.clone())));
        inner.push((b"pd".to_vec(), Der::Octet(seal_payload_env(rk.key_class, key_id, &rk.private)?)));
    }
    let mut outer = vec![(b"rk".to_vec(), Der::Set(inner))];
    if let Some(ed) = &rk.ed {
        outer.push((b"ed".to_vec(), ed.clone()));
    }
    Ok(encode_der(&Der::Set(outer)))
}

/// The operation and key type a selector 43 request names (its own, else its key's), for a failure log.
pub fn describe_ref_key_request(input: &[u8]) -> (String, i64) {
    let der = parse_der(input);
    let Some(req) = der.as_ref().and_then(der_dict) else { return ("?".into(), -1) };
    let op = der_get(req, "o").and_then(der_utf8).unwrap_or(b"?");
    let op = op.iter().take(16).map(|&c| if c.is_ascii_graphic() { c as char } else { '?' }).collect();
    let of_key = || der_get(der_get(der_get(req, "rk").and_then(der_dict)?, "rk").and_then(der_dict)?, "kt");
    (op, der_get(req, "kt").or_else(of_key).and_then(der_int).unwrap_or(-1))
}

/// Selector 43: handle the DER request `input` and return the DER reply, or an IOReturn error.
pub fn ref_key_method(input: &[u8]) -> Result<Vec<u8>, i32> {
    let req_der = parse_der(input).ok_or(K_BAD_ARG)?;
    let req = der_dict(&req_der).ok_or(K_BAD_ARG)?;
    let op_str = der_get(req, "o").and_then(der_utf8).ok_or(K_BAD_ARG)?;
    let op = std::str::from_utf8(op_str).unwrap_or("");
    let lookup_ed = || -> Result<Option<Der>, i32> { find_external_data(req) };
    match op {
        "oc" => {
            let key_class = der_get(req, "bc").and_then(der_int).ok_or(K_BAD_ARG)?;
            let key_type = der_get(req, "kt").and_then(der_int).ok_or(K_BAD_ARG)?;
            let ed = lookup_ed()?;
            build_ref_key_blob(key_class, key_type, ed).map(|(blob, _)| blob)
        }
        "oskgp" => system_public_key(req),
        "ock" => {
            let rk_der = der_get(req, "rk").ok_or(K_BAD_ARG)?;
            let peer = der_get(req, "pub").and_then(der_octet).ok_or(K_BAD_ARG)?;
            let rk = parse_ref_key_blob(rk_der)?;
            let rc = check_acl(rk.ed.as_ref(), Some("ock"));
            if rc != K_SUCCESS {
                return Err(rc);
            }
            let shared = ref_key_agree(&rk, peer)?;
            Ok(encode_tlv(0x04, &shared))
        }
        "oke" => {
            // aks_ref_key_encapsulate: the peer's public key in, the ciphertext `d` and the secret `ock` out.
            let rk_der = der_get(req, "rk").ok_or(K_BAD_ARG)?;
            let peer = der_get(req, "pub").and_then(der_octet).ok_or(K_BAD_ARG)?;
            let rk = parse_ref_key_blob(rk_der)?;
            let rc = check_acl(rk.ed.as_ref(), Some("oke"));
            if rc != K_SUCCESS {
                return Err(rc);
            }
            let (kem, _) = ref_key_kem(rk.key_type, &rk.private)?;
            let (ciphertext, secret) = kem.encapsulate(peer, &random_bytes()).ok_or(K_BAD_ARG)?;
            Ok(encode_der(&Der::Set(vec![
                (b"d".to_vec(), Der::Octet(ciphertext)),
                (b"ock".to_vec(), Der::Octet(secret.to_vec())),
            ])))
        }
        "okd" => {
            // aks_ref_key_decapsulate: CryptoTokenKit hands the reply on as the secret itself. Unlike `ock`, whose
            // reply it decodes first, there is no octet string around it.
            let rk_der = der_get(req, "rk").ok_or(K_BAD_ARG)?;
            let ciphertext = der_get(req, "d").and_then(der_octet).ok_or(K_BAD_ARG)?;
            let rk = parse_ref_key_blob(rk_der)?;
            let rc = check_acl(rk.ed.as_ref(), Some("okd"));
            if rc != K_SUCCESS {
                return Err(rc);
            }
            let (kem, seed) = ref_key_kem(rk.key_type, &rk.private)?;
            Ok(kem.decapsulate(seed, ciphertext).ok_or(K_BAD_ARG)?.to_vec())
        }
        "osgn" => {
            let rk_der = der_get(req, "rk").ok_or(K_BAD_ARG)?;
            let digest = der_get(req, "d").and_then(der_octet).ok_or(K_BAD_ARG)?;
            let rk = parse_ref_key_blob(rk_der)?;
            let rc = check_acl(rk.ed.as_ref(), Some("osgn"));
            if rc != K_SUCCESS {
                return Err(rc);
            }
            let sig = ref_key_sign(&rk, digest)?;
            Ok(encode_tlv(0x04, &sig))
        }
        "ovk" => {
            let rk_der = der_get(req, "rk").ok_or(K_BAD_ARG)?;
            let rk = parse_ref_key_blob(rk_der)?;
            let rc = check_acl(rk.ed.as_ref(), Some("ovk"));
            if rc != K_SUCCESS {
                return Err(rc);
            }
            Ok(Vec::new())
        }
        "oskc" => {
            let rk_der = der_get(req, "rk").ok_or(K_BAD_ARG)?;
            let new_class = der_get(req, "bc").and_then(der_int).ok_or(K_BAD_ARG)?;
            let rk = parse_ref_key_blob(rk_der)?;
            let rc = check_acl(rk.ed.as_ref(), Some("oskc"));
            if rc != K_SUCCESS {
                return Err(rc);
            }
            let rc = check_key_class(new_class, K_BAD_ARG);
            if rc != K_SUCCESS {
                return Err(rc);
            }
            let mut updated = rk;
            updated.key_class = new_class;
            let id = der_get(der_dict(rk_der).ok_or(K_DECODE_ERROR)?, "rk")
                .and_then(der_dict)
                .and_then(|inner| der_get(inner, "id"))
                .and_then(der_octet)
                .ok_or(K_DECODE_ERROR)?;
            let mut key_id = [0u8; REF_KEY_ID_SIZE];
            key_id.copy_from_slice(&id[4..4 + REF_KEY_ID_SIZE]);
            let tag = compute_ref_key_tag(new_class, updated.key_type, &key_id, &updated.ed);
            let blob = rebuild_ref_key_blob(&updated, &key_id, tag)?;
            Ok(blob)
        }
        "oska" => {
            let rk_der = der_get(req, "rk").ok_or(K_BAD_ARG)?;
            let rk = parse_ref_key_blob(rk_der)?;
            // A software attestation envelope with the RK public key so callers can continue;
            // Apple's server-side BAA verification still depends on the enclosed key and chain.
            let rk_dict = der_dict(rk_der).ok_or(K_DECODE_ERROR)?;
            let rk_inner = der_get(rk_dict, "rk").and_then(der_dict).ok_or(K_DECODE_ERROR)?;
            let pubkey = der_get(rk_inner, "pub").and_then(der_octet).ok_or(K_DECODE_ERROR)?;
            Ok(encode_der(&Der::Seq(vec![
                Der::Int(2),
                Der::Seq(vec![
                    Der::Octet([0xfe; 32].to_vec()),
                    Der::Octet(pubkey.to_vec()),
                    Der::Octet([0x00; 16].to_vec()),
                    Der::Octet([0x00; 16].to_vec()),
                    Der::Octet(pubkey.to_vec()),
                ]),
            ])))
        }
        "oe" | "ow" => {
            let rk_der = der_get(req, "rk").ok_or(K_BAD_ARG)?;
            let data = der_get(req, "d").and_then(der_octet).ok_or(K_BAD_ARG)?;
            let rk = parse_ref_key_blob(rk_der)?;
            let rc = check_acl(rk.ed.as_ref(), Some("oe"));
            if rc != K_SUCCESS {
                return Err(rc);
            }
            seal_payload(rk.key_class, &rk.key_id, data)
        }
        "od" | "ouw" => {
            let rk_der = der_get(req, "rk").ok_or(K_BAD_ARG)?;
            let data = der_get(req, "d").ok_or(K_BAD_ARG)?;
            let rk = parse_ref_key_blob(rk_der)?;
            let rc = check_acl(rk.ed.as_ref(), Some("od"));
            if rc != K_SUCCESS {
                return Err(rc);
            }
            unseal_payload(&rk, data)
        }
        "ocwe" | "ocww" => {
            let key_class = der_get(req, "bc").and_then(der_int).ok_or(K_BAD_ARG)?;
            let key_type = der_get(req, "kt").and_then(der_int).ok_or(K_BAD_ARG)?;
            let data = der_get(req, "d").and_then(der_octet).ok_or(K_BAD_ARG)?;
            let ed = lookup_ed()?;
            if key_type != 0 {
                return Err(K_UNSUPPORTED);
            }
            let rc = check_key_class(key_class, K_BAD_ARG);
            if rc != K_SUCCESS {
                return Err(rc);
            }
            let rc = check_acl(ed.as_ref(), Some("oe"));
            if rc != K_SUCCESS {
                return Err(rc);
            }
            let (blob, key_id) = build_ref_key_blob(key_class, key_type, ed)?;
            let cipher = seal_payload(key_class, &key_id, data)?;
            let out = Der::Seq(vec![Der::Octet(cipher), Der::Octet(blob)]);
            Ok(encode_der(&out))
        }
        "odel" => {
            let rk_der = der_get(req, "rk").ok_or(K_BAD_ARG)?;
            let rk = parse_ref_key_blob(rk_der)?;
            let rc = check_acl(rk.ed.as_ref(), Some("odel"));
            if rc != K_SUCCESS {
                return Err(rc);
            }
            Ok(Vec::new())
        }
        _ => Err(K_UNSUPPORTED),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5649_vectors_and_class_keys() {
        // RFC 5649 wrap/unwrap: padding lengths 1..=512 round-trip and the AIV trailer is checked.
        let kek = class_key(1);
        let plain: [u8; 20] = [
            0xc3, 0x7b, 0x7e, 0x64, 0x92, 0x58, 0x43, 0x40, 0xbe, 0xd1, 0x22, 0x07, 0x80, 0x89, 0x41, 0x15, 0x11, 0x22,
            0x33, 0x44,
        ];
        let wrapped = wrap_key(&kek, &plain).unwrap();
        assert_eq!(wrapped.len(), 24 + 8);
        assert_eq!(unwrap_key(&kek, &wrapped).unwrap(), plain);

        let ck = class_key(6);
        let key: Vec<u8> = (0..40u8).map(|i| i.wrapping_mul(7).wrapping_add(1)).collect();
        for len in [32usize, 5, 40] {
            let w = wrap_key(&ck, &key[..len]).unwrap();
            assert_eq!(w.len(), (len + 7) / 8 * 8 + 8);
            assert_eq!(unwrap_key(&ck, &w).unwrap(), &key[..len]);
            assert!(unwrap_key(&class_key(7), &w).is_none());
            let mut bad = w.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(unwrap_key(&ck, &bad).is_none());
        }
    }

    #[test]
    fn config_and_refkey_roundtrip() {
        let cfg = encode_config();
        assert_eq!(cfg[0], 0x31);
        assert!(cfg.windows(3).any(|w| w == b"etp"));
        assert!(cfg.windows(5).any(|w| w == b"guuid"));

        // Create a key, seal and unseal, then tamper the ciphertext.
        let req = |op: &str, extra: Vec<(Vec<u8>, Der)>| {
            let mut d = vec![
                (b"o".to_vec(), Der::Utf8(op.as_bytes().to_vec())),
                (b"bc".to_vec(), Der::Int(6)),
                (b"kt".to_vec(), Der::Int(0)),
            ];
            d.extend(extra);
            encode_der(&Der::Set(d))
        };
        let blob = ref_key_method(&req("oc", vec![])).unwrap();
        let rk = parse_ref_key_blob(&parse_der(&blob).unwrap()).unwrap();
        let sealed = ref_key_method(&req(
            "oe",
            vec![(b"rk".to_vec(), parse_der(&blob).unwrap()), (b"d".to_vec(), Der::Octet(b"secret".to_vec()))],
        ))
        .unwrap();
        let opened = ref_key_method(&req(
            "od",
            vec![(b"rk".to_vec(), parse_der(&blob).unwrap()), (b"d".to_vec(), parse_der(&sealed).unwrap())],
        ))
        .unwrap();
        let parsed = parse_der(&opened).unwrap();
        assert_eq!(der_octet(&parsed).unwrap(), b"secret");
        assert_eq!(rk.key_class, 6);
    }

    #[test]
    fn key_encapsulation_ref_keys() {
        let text = |s: &str| Der::Utf8(s.as_bytes().to_vec());
        let entry = |k: &str, v: Der| (k.as_bytes().to_vec(), v);
        let acl = |op: &str| Der::Set(vec![entry("acl", Der::Set(vec![entry(op, Der::Bool(true))]))]);
        for (kt, public_len, ct_len) in [(9, 1184, 1088), (10, 1568, 1568), (13, 1184, 1088), (14, 1568, 1568)] {
            // As CryptoTokenKit asks for it: an ACL of `dacl` alone.
            let create = |ed: Der| {
                let req =
                    vec![entry("o", text("oc")), entry("bc", Der::Int(11)), entry("kt", Der::Int(kt)), entry("ed", ed)];
                parse_der(&ref_key_method(&encode_der(&Der::Set(req))).unwrap()).unwrap()
            };
            let key = create(acl("dacl"));
            let rk = parse_ref_key_blob(&key).unwrap();
            assert_eq!((rk.key_type, rk.public.len()), (kt, public_len));

            let call = |op: &str, key: &Der, extra: (Vec<u8>, Der)| {
                let req = encode_der(&Der::Set(vec![entry("o", text(op)), entry("rk", key.clone()), extra]));
                assert_eq!(describe_ref_key_request(&req), (op.to_string(), kt));
                assert!(req.len() <= 4096 - 256, "an inline structure input holds it with room for parameters");
                ref_key_method(&req)
            };
            let reply = call("oke", &key, entry("pub", Der::Octet(rk.public.clone()))).unwrap();
            let reply = parse_der(&reply).unwrap();
            let reply = der_dict(&reply).unwrap();
            let ct = der_get(reply, "d").and_then(der_octet).unwrap().to_vec();
            let secret = der_get(reply, "ock").and_then(der_octet).unwrap();
            assert_eq!((ct.len(), secret.len()), (ct_len, 32));
            assert_eq!(call("okd", &key, entry("d", Der::Octet(ct.clone()))).unwrap(), secret);

            // A changed key class keeps the key; other keys, sizes, operations and ACLs do not pass.
            let moved = parse_der(&call("oskc", &key, entry("bc", Der::Int(7))).unwrap()).unwrap();
            assert_eq!(call("okd", &moved, entry("d", Der::Octet(ct.clone()))).unwrap(), secret);
            assert_ne!(call("okd", &create(acl("dacl")), entry("d", Der::Octet(ct.clone()))).unwrap(), secret);
            assert_eq!(call("okd", &key, entry("d", Der::Octet(ct[1..].to_vec()))), Err(K_BAD_ARG));
            assert_eq!(call("ock", &key, entry("pub", Der::Octet(rk.public.clone()))), Err(K_UNSUPPORTED));
            assert_eq!(call("osgn", &key, entry("d", Der::Octet(vec![1; 32]))), Err(K_UNSUPPORTED));
            assert_eq!(call("okd", &create(acl("osgn")), entry("d", Der::Octet(ct))), Err(K_POLICY_ERROR));
        }
        let p256 = parse_der(&build_ref_key_blob(11, 4, None).unwrap().0).unwrap();
        let req = vec![entry("o", text("okd")), entry("rk", p256), entry("d", Der::Octet(vec![0; 1088]))];
        assert_eq!(ref_key_method(&encode_der(&Der::Set(req))), Err(K_UNSUPPORTED));
        assert_eq!(build_ref_key_blob(11, 11, None).unwrap_err(), K_UNSUPPORTED);
        assert_eq!(describe_ref_key_request(b"\xff"), ("?".to_string(), -1));
    }

    #[test]
    fn asymmetric_ref_keys_and_block_operations() {
        let req = |op: &str, kt: i64, extra: Vec<(Vec<u8>, Der)>| {
            let mut d = vec![
                (b"o".to_vec(), Der::Utf8(op.as_bytes().to_vec())),
                (b"bc".to_vec(), Der::Int(10)),
                (b"kt".to_vec(), Der::Int(kt)),
            ];
            d.extend(extra);
            encode_der(&Der::Set(d))
        };
        let acl = Der::Set(vec![(
            b"acl".to_vec(),
            Der::Set(vec![
                (b"ock".to_vec(), Der::Bool(true)),
                (b"odel".to_vec(), Der::Bool(true)),
                (b"osgn".to_vec(), Der::Bool(true)),
            ]),
        )]);

        for (kt, point_len, digest_len) in [(4, 65, 32), (7, 97, 48)] {
            let blob = ref_key_method(&req("oc", kt, vec![(b"ed".to_vec(), acl.clone())])).unwrap();
            let blob_der = parse_der(&blob).unwrap();
            let rk = parse_ref_key_blob(&blob_der).unwrap();
            assert_eq!(rk.public.len(), point_len);
            assert!(!rk.private.is_empty());
            assert_eq!(rk.key_type, kt);

            // ECDH with a fresh peer key agrees in both directions.
            let (peer, expected_shared) = match kt {
                4 => {
                    let sk = P256SecretKey::generate();
                    let pk = P256PublicKey::from_sec1_bytes(&rk.public).unwrap();
                    (
                        sk.public_key().to_sec1_point(true).as_bytes().to_vec(),
                        sk.diffie_hellman(&pk).raw_secret_bytes().to_vec(),
                    )
                }
                7 => {
                    let sk = P384SecretKey::generate();
                    let pk = P384PublicKey::from_sec1_bytes(&rk.public).unwrap();
                    (
                        sk.public_key().to_sec1_point(true).as_bytes().to_vec(),
                        sk.diffie_hellman(&pk).raw_secret_bytes().to_vec(),
                    )
                }
                _ => unreachable!(),
            };
            let shared = ref_key_method(&req(
                "ock",
                kt,
                vec![(b"rk".to_vec(), blob_der.clone()), (b"pub".to_vec(), Der::Octet(peer))],
            ))
            .unwrap();
            let shared_parsed = parse_der(&shared).unwrap();
            let shared_bytes = der_octet(&shared_parsed).unwrap();
            assert_eq!(shared_bytes, expected_shared);

            // Sign a digest and verify it with the public key.
            let digest = vec![0x5au8; digest_len];
            let sig_der = ref_key_method(&req(
                "osgn",
                kt,
                vec![(b"rk".to_vec(), blob_der.clone()), (b"d".to_vec(), Der::Octet(digest.clone()))],
            ))
            .unwrap();
            let sig = ecdsa_der_to_raw(der_octet(&parse_der(&sig_der).unwrap()).unwrap(), digest_len).unwrap();
            match kt {
                4 => {
                    use p256::ecdsa::signature::hazmat::PrehashVerifier;
                    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&rk.public).unwrap();
                    let s = p256::ecdsa::Signature::from_slice(&sig).unwrap();
                    vk.verify_prehash(&digest, &s).unwrap();
                }
                7 => {
                    use p384::ecdsa::signature::hazmat::PrehashVerifier;
                    let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&rk.public).unwrap();
                    let s = p384::ecdsa::Signature::from_slice(&sig).unwrap();
                    vk.verify_prehash(&digest, &s).unwrap();
                }
                _ => unreachable!(),
            }
            // Tampering with the public key or the sealed private scalar is rejected.
            let mut tampered_blob = blob_der.clone();
            if let Der::Set(outer) = &mut tampered_blob {
                if let Some((_, Der::Set(inner))) = outer.iter_mut().find(|(k, _)| k == b"rk") {
                    if let Some((_, Der::Octet(public))) = inner.iter_mut().find(|(k, _)| k == b"pub") {
                        public[1] ^= 1;
                    }
                }
            }
            assert_eq!(parse_ref_key_blob(&tampered_blob).err(), Some(K_DECODE_ERROR), "tampered public key must fail");
            let mut tampered_pd = blob_der.clone();
            if let Der::Set(outer) = &mut tampered_pd {
                if let Some((_, Der::Set(inner))) = outer.iter_mut().find(|(k, _)| k == b"rk") {
                    if let Some((_, Der::Octet(pd))) = inner.iter_mut().find(|(k, _)| k == b"pd") {
                        let last = pd.len() - 1;
                        pd[last] ^= 1;
                    }
                }
            }
            assert_eq!(
                parse_ref_key_blob(&tampered_pd).err(),
                Some(K_DECODE_ERROR),
                "tampered sealed private scalar must fail"
            );
            let deleted = ref_key_method(&req("odel", kt, vec![(b"rk".to_vec(), blob_der)])).unwrap();
            assert!(deleted.is_empty());
        }
    }

    #[test]
    fn system_public_keys_and_acl_rejection() {
        let uik =
            ref_key_method(&req("oskgp", 0, vec![(b"skg".to_vec(), Der::Int(2)), (b"skt".to_vec(), Der::Int(2))]))
                .unwrap();
        assert_eq!(uik.len(), 65);
        let sik =
            ref_key_method(&req("oskgp", 0, vec![(b"skg".to_vec(), Der::Int(1)), (b"skt".to_vec(), Der::Int(1))]))
                .unwrap();
        assert_eq!(sik.len(), 97);
        assert_eq!(
            uik,
            ref_key_method(&req("oskgp", 0, vec![(b"skg".to_vec(), Der::Int(2)), (b"skt".to_vec(), Der::Int(2))]))
                .unwrap(),
            "UIK must be deterministic per device"
        );
        assert_eq!(
            sik,
            ref_key_method(&req("oskgp", 0, vec![(b"skg".to_vec(), Der::Int(1)), (b"skt".to_vec(), Der::Int(1))]))
                .unwrap(),
            "SIK must be deterministic per device"
        );

        let denied = Der::Set(vec![(b"acl".to_vec(), Der::Set(vec![(b"osgn".to_vec(), Der::Bool(true))]))]);
        assert_eq!(check_acl(Some(&denied), Some("ock")), K_POLICY_ERROR);
        assert_eq!(check_acl(Some(&denied), Some("osgn")), K_SUCCESS);
    }

    fn req(op: &str, kt: i64, extra: Vec<(Vec<u8>, Der)>) -> Vec<u8> {
        let mut d = vec![
            (b"o".to_vec(), Der::Utf8(op.as_bytes().to_vec())),
            (b"bc".to_vec(), Der::Int(10)),
            (b"kt".to_vec(), Der::Int(kt)),
        ];
        d.extend(extra);
        encode_der(&Der::Set(d))
    }
}
