// SPDX-License-Identifier: GPL-3.0-or-later
//! AppleCredentialManager (`AppleCredentialManagerUserClient`) for iKernel.
//!
//! - When `ONEIOS_PASSCODE=0` (default): upstream unprivileged software-phone contexts with no enrolled
//!   credentials, supporting inline, OOL, and host MIG buffers (`973f935f1`).
//! - When `ONEIOS_PASSCODE=1..3`: full cross-process `shm` ACM context store (`NamiACM` iOS 27.2/27.3
//!   semantics): 64 contexts + 16 recently-deleted context IDs + per-boot 32-byte `gKey13` seed,
//!   `ACMEncryptDataEx` mode-2 AES-256-GCM + `HKDF-SHA256("acm_transport")` `key 7` unwrap, `var 0x45`
//!   context pool, `VerifyPolicy` 532-byte type-1/type-3 replies, `AddCredential`, and `resolve_secret`
//!   for `AppleKeyStore` passcode operations.

use core::ffi::{c_char, c_uint, c_ulonglong, CStr};
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

use super::{
    chain, conforms, kIOReturnBadArgument, kIOReturnNoResources, kIOReturnNoSpace, kIOReturnNotFound,
    kIOReturnUnsupported, program_name, set_prop, vstr, Node, Reader, ReplySpec,
};
use crate::{passcode, shm};

const CLASS: &[u8] = b"AppleCredentialManager";
const LOCAL: &[u8] = b"OneiOSCredentialManager";
const RATCHET_STATE_SIZE: u32 = 0x200;
const MAX_OOL_INPUT: usize = 64 * 1024;
const MAX_OOL_OUTPUT: usize = 64 * 1024;
const MAX_REJECT_LOGS: u32 = 8;
const UNMET: [u32; 6] = [0, 1, 1, 1, 4, 0];
const DENIED: [u32; 5] = [0, 6, 1, 1, 0];
const NO_REQUIREMENT: [u32; 5] = [1, 6, 2, 1, 0];

// libACM IOReturn codes expected by iOS 27 LocalAuthenticationCore.
const ACM_ERR: i32 = -3;
const ACM_NOT_FOUND: i32 = -7;

const ACM_CTX_MAX: usize = 64;
const ACM_GONE_MAX: usize = 16;
const ACM_ID_LEN: usize = 16;
const ACM_DATA_SLOTS: usize = 4;
const ACM_DATA_MAX: usize = 64;
const ACM_CRED_HDR: usize = 32;
const ACM_TTL_S: u64 = 600;

const K_CRED_PASSCODE_VALIDATED: u32 = 1;
const K_CRED_PASSPHRASE_ENTERED: u32 = 2;
const K_CRED_BIOMETRY_MATCHED: u32 = 3;
const K_CRED_PASSCODE_VALIDATED2: u32 = 10;
const K_CRED_DEVICE_RESTRICTED_MODE: u32 = 11;
const K_CRED_MAX: u32 = 21;

static REJECT_LOGS: AtomicU32 = AtomicU32::new(0);

// ---- Cross-process `shm` ACM context store --------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
struct DataSlot {
    used: bool,
    _pad: [u8; 3],
    key: u32,
    len: u32,
    val: [u8; ACM_DATA_MAX],
}

impl DataSlot {
    const fn empty() -> Self {
        Self { used: false, _pad: [0; 3], key: 0, len: 0, val: [0; ACM_DATA_MAX] }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AcmCtx {
    used: bool,
    pwok: bool,
    _pad: [u8; 2],
    creds: u32,
    pwlen: u32,
    _pad2: u32,
    serial: u64,
    pass_at: u64,
    bio_at: u64,
    id: [u8; ACM_ID_LEN],
    pw: [u8; ACM_DATA_MAX],
    data: [DataSlot; ACM_DATA_SLOTS],
}

impl AcmCtx {
    const fn empty() -> Self {
        Self {
            used: false,
            pwok: false,
            _pad: [0; 2],
            creds: 0,
            pwlen: 0,
            _pad2: 0,
            serial: 0,
            pass_at: 0,
            bio_at: 0,
            id: [0; ACM_ID_LEN],
            pw: [0; ACM_DATA_MAX],
            data: [DataSlot::empty(); ACM_DATA_SLOTS],
        }
    }

    fn clear(&mut self) {
        passcode::zeroize(&mut self.pw);
        for d in &mut self.data {
            passcode::zeroize(&mut d.val);
        }
        *self = Self::empty();
    }
}

#[repr(C)]
struct AcmShared {
    lock: shm::Lock,
    serial: u64,
    gone_next: u32,
    key13_made: u8,
    _pad: [u8; 3],
    key13: [u8; 32],
    global: AcmCtx,
    ctx: [AcmCtx; ACM_CTX_MAX],
    gone: [[u8; ACM_ID_LEN]; ACM_GONE_MAX],
}

static ACM_SHARED: AtomicPtr<AcmShared> = AtomicPtr::new(ptr::null_mut());

pub(super) fn init() {
    if !ACM_SHARED.load(Ordering::Acquire).is_null() {
        return;
    }
    let ptr = shm::alloc(size_of::<AcmShared>()).cast::<AcmShared>();
    // SAFETY: `ptr` is freshly allocated from `shm::alloc`.
    unsafe {
        ptr.write(AcmShared {
            lock: shm::Lock::new(),
            serial: 0,
            gone_next: 0,
            key13_made: 0,
            _pad: [0; 3],
            key13: [0; 32],
            global: AcmCtx::empty(),
            ctx: [AcmCtx::empty(); ACM_CTX_MAX],
            gone: [[0; ACM_ID_LEN]; ACM_GONE_MAX],
        });
    }
    let _ = ACM_SHARED.compare_exchange(ptr::null_mut(), ptr, Ordering::AcqRel, Ordering::Acquire);
}

fn acm_shared() -> *mut AcmShared {
    let p = ACM_SHARED.load(Ordering::Acquire);
    if !p.is_null() {
        return p;
    }
    init();
    ACM_SHARED.load(Ordering::Acquire)
}

unsafe fn ensure_key13(sh: *mut AcmShared) -> [u8; 32] {
    // SAFETY: caller holds `(*sh).lock`.
    unsafe {
        if (*sh).key13_made == 0 {
            let _ = libc::getrandom((*sh).key13.as_mut_ptr().cast(), 32, 0);
            (*sh).key13_made = 1;
        }
        (*sh).key13
    }
}

unsafe fn find_ctx_idx(sh: *const AcmShared, id: &[u8]) -> Option<Option<usize>> {
    if id.len() < ACM_ID_LEN {
        return None;
    }
    let id16 = &id[..ACM_ID_LEN];
    if id16.iter().all(|&b| b == 0) {
        return Some(None); // global context
    }
    // SAFETY: caller holds `(*sh).lock`.
    unsafe {
        for i in 0..ACM_CTX_MAX {
            if (*sh).ctx[i].used && (*sh).ctx[i].id == id16 {
                return Some(Some(i));
            }
        }
    }
    None
}

unsafe fn ctx_mut<'a>(sh: *mut AcmShared, idx: Option<usize>) -> &'a mut AcmCtx {
    // SAFETY: caller holds `(*sh).lock`.
    unsafe {
        match idx {
            None => &mut (*sh).global,
            Some(i) => &mut (*sh).ctx[i],
        }
    }
}

unsafe fn alloc_ctx(sh: *mut AcmShared) -> Result<usize, i32> {
    // SAFETY: caller holds `(*sh).lock`.
    unsafe {
        let mut slot = None;
        for i in 0..ACM_CTX_MAX {
            if !(*sh).ctx[i].used {
                slot = Some(i);
                break;
            }
        }
        let i = slot.unwrap_or_else(|| {
            let mut oldest = 0usize;
            for j in 1..ACM_CTX_MAX {
                if (*sh).ctx[j].serial < (*sh).ctx[oldest].serial {
                    oldest = j;
                }
            }
            let gi = ((*sh).gone_next as usize) % ACM_GONE_MAX;
            (*sh).gone_next = (*sh).gone_next.wrapping_add(1);
            (*sh).gone[gi] = (*sh).ctx[oldest].id;
            oldest
        });
        (*sh).ctx[i].clear();
        (*sh).ctx[i].used = true;
        (*sh).serial = (*sh).serial.wrapping_add(1).max(1);
        (*sh).ctx[i].serial = (*sh).serial;
        if libc::getrandom((*sh).ctx[i].id.as_mut_ptr().cast(), ACM_ID_LEN, 0) != ACM_ID_LEN as isize {
            (*sh).ctx[i].used = false;
            return Err(kIOReturnNoResources);
        }
        (*sh).ctx[i].id[0] |= 1; // never the all-zero global context ID
        Ok(i)
    }
}

/// Unwraps `ACMEncryptDataEx` mode 2 (`0x02 | IV16 | ct | tag16`) under `HKDF-SHA256(key13, salt, "acm_transport")`,
/// trying own context ID, all live context IDs, recently deleted context IDs (`gone`), all-zero ID, and empty salt.
unsafe fn unwrap_key7(sh: *mut AcmShared, own_idx: Option<usize>, blob: &[u8], out: &mut [u8; ACM_DATA_MAX]) -> Option<usize> {
    if blob.len() < 33 || blob[0] != 2 || blob.len() - 33 > ACM_DATA_MAX {
        return None;
    }
    let pt_len = blob.len() - 33;
    let iv: &[u8; 16] = blob[1..17].try_into().ok()?;
    let ct = &blob[17..17 + pt_len];
    let tag: &[u8; 16] = blob[17 + pt_len..33 + pt_len].try_into().ok()?;
    // SAFETY: caller holds `(*sh).lock`.
    let k13 = unsafe { ensure_key13(sh) };
    let info = b"acm_transport";
    let zero = [0u8; ACM_ID_LEN];

    let mut try_salt = |salt: &[u8]| -> bool {
        let mut key = passcode::hkdf_sha256_32(&k13, salt, info);
        let ok = passcode::aes256_gcm_open_iv16(&key, iv, ct, tag, &mut out[..pt_len]);
        passcode::zeroize(&mut key);
        ok
    };

    // SAFETY: caller holds `(*sh).lock`.
    unsafe {
        if let Some(oi) = own_idx {
            if try_salt(&(*sh).ctx[oi].id) {
                return Some(pt_len);
            }
        }
        for i in 0..ACM_CTX_MAX {
            if Some(i) == own_idx || !(*sh).ctx[i].used {
                continue;
            }
            if try_salt(&(*sh).ctx[i].id) {
                return Some(pt_len);
            }
        }
        for g in &(*sh).gone {
            if *g != zero && try_salt(g) {
                return Some(pt_len);
            }
        }
        if try_salt(&zero) || try_salt(&[]) {
            return Some(pt_len);
        }
    }
    passcode::zeroize(&mut out[..pt_len]);
    None
}

fn is_fresh(ts: u64, now: u64) -> bool {
    ts != 0 && now >= ts && now - ts <= ACM_TTL_S
}

/// Resolves a 16-byte ACM context ID passed to `AppleKeyStore` (`aks_change_secret`, `aks_unlock_device`,
/// `aks_verify_password`) into its unwrapped `key 7` passcode.
/// - `Ok(true)`: `buf[..*len]` was a live ACM context ID and has been replaced with its passcode (`*len` updated).
/// - `Ok(false)`: `buf[..*len]` was not a live ACM context ID (left untouched).
/// - `Err(())`: `buf[..*len]` was a live ACM context whose `key 7` was wrapped mode 2 and could not be unwrapped.
pub(super) fn resolve_secret(buf: &mut [u8], len: &mut usize) -> Result<bool, ()> {
    if !passcode::is_enabled() || *len != ACM_ID_LEN || buf[..ACM_ID_LEN].iter().all(|&b| b == 0) {
        return Ok(false);
    }
    let sh = ACM_SHARED.load(Ordering::Acquire);
    if sh.is_null() {
        return Ok(false);
    }
    // SAFETY: `sh` lives in process-shared `shm`.
    unsafe {
        let _h = shm::Hold::new(&(*sh).lock);
        let Some(Some(idx)) = find_ctx_idx(sh, &buf[..ACM_ID_LEN]) else {
            return Ok(false);
        };
        let c = &(*sh).ctx[idx];
        let k7 = c.data.iter().position(|d| d.used && (d.key & 0xffff) == 7);
        let Some(slot_i) = k7 else {
            *len = 0;
            return Ok(true);
        };
        let slot = &c.data[slot_i];
        if c.pwok && (c.pwlen as usize) <= buf.len() {
            let n = c.pwlen as usize;
            buf[..n].copy_from_slice(&c.pw[..n]);
            *len = n;
            Ok(true)
        } else if (slot.len as usize) <= buf.len() && !(slot.len > 0 && slot.val[0] == 2) {
            let n = slot.len as usize;
            buf[..n].copy_from_slice(&slot.val[..n]);
            *len = n;
            Ok(true)
        } else {
            Err(())
        }
    }
}

// ---- Registry publishing & helpers ----------------------------------------------------------------------------------

pub(super) fn local(node: &Node) -> bool {
    node.cls == CLASS && node.name == LOCAL
}

pub(super) fn handles(node: &Node) -> bool {
    local(node) || node.cls == CLASS
}

pub(super) fn publish(nodes: &mut Vec<Node>) {
    if nodes.iter().any(|n| conforms(n, CLASS)) {
        return;
    }
    let Some(parent) = nodes.iter().position(|n| n.cls == b"IOResources") else { return };
    let Some(id) = nodes.iter().map(|n| n.id).max().and_then(|top| top.checked_add(1)) else { return };
    let mut node = Node {
        name: LOCAL.to_vec(),
        cls: CLASS.to_vec(),
        chain: chain(&[CLASS, b"IOService", b"IORegistryEntry", b"OSObject"]),
        id,
        planes: 1,
        parent: parent as i32,
        ..Default::default()
    };
    set_prop(&mut node.props, b"IOClass", vstr(CLASS));
    set_prop(&mut node.props, b"IOProviderClass", vstr(b"IOResources"));
    set_prop(&mut node.props, b"IOUserClientClass", vstr(b"AppleCredentialManagerUserClient"));
    let index = nodes.len() as i32;
    nodes[parent].children.push(index);
    nodes.push(node);
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8], i32> {
    let (value, rest) = bytes.split_at_checked(n).ok_or(kIOReturnBadArgument)?;
    *bytes = rest;
    Ok(value)
}

fn word(bytes: &mut &[u8]) -> Result<usize, i32> {
    Ok(u32::from_le_bytes(take(bytes, 4)?.try_into().unwrap()) as usize)
}

fn word_u64(bytes: &mut &[u8]) -> Result<u64, i32> {
    Ok(u64::from_le_bytes(take(bytes, 8)?.try_into().unwrap()))
}

fn field<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8], i32> {
    let len = word(bytes)?;
    take(bytes, len)
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}

#[allow(clippy::too_many_arguments)]
fn log_reject(
    reason: &CStr,
    err: i32,
    selector: usize,
    scalar_in: usize,
    inband_len: usize,
    ool_in_size: u64,
    inband_out: usize,
    scalar_out: usize,
    ool_out_size: u64,
    input: &[u8],
) {
    let n = REJECT_LOGS.fetch_add(1, Ordering::Relaxed);
    if n > MAX_REJECT_LOGS {
        return;
    }
    if n == MAX_REJECT_LOGS {
        logf!("ikernel: acm: further rejection logs suppressed");
        return;
    }
    let who = program_name();
    // Log only transport metadata and the 8-byte DRCS framing header, never body/credential bytes.
    if let Some(h) = input.get(..8) {
        logf!(
            "ikernel: acm: reject %s (%s) err=0x%x sel=%u sc_in=%u in=%u ool_in=%llu in_out=%u sc_out=%u ool_out=%llu hdr=%02x%02x%02x%02x/%02x:%02x:%02x:%02x",
            who.as_ptr().cast::<c_char>(),
            reason.as_ptr(),
            err as c_uint,
            selector as c_uint,
            scalar_in as c_uint,
            inband_len as c_uint,
            ool_in_size as c_ulonglong,
            inband_out as c_uint,
            scalar_out as c_uint,
            ool_out_size as c_ulonglong,
            h[0] as c_uint,
            h[1] as c_uint,
            h[2] as c_uint,
            h[3] as c_uint,
            h[4] as c_uint,
            h[5] as c_uint,
            h[6] as c_uint,
            h[7] as c_uint
        );
    } else {
        logf!(
            "ikernel: acm: reject %s (%s) err=0x%x sel=%u sc_in=%u in=%u ool_in=%llu in_out=%u sc_out=%u ool_out=%llu hdr_len=%u",
            who.as_ptr().cast::<c_char>(),
            reason.as_ptr(),
            err as c_uint,
            selector as c_uint,
            scalar_in as c_uint,
            inband_len as c_uint,
            ool_in_size as c_ulonglong,
            inband_out as c_uint,
            scalar_out as c_uint,
            ool_out_size as c_ulonglong,
            input.len() as c_uint
        );
    }
}

fn complete_set(der: &[u8]) -> bool {
    let [0x31, size, data @ ..] = der else { return false };
    if *size < 128 {
        return data.len() == *size as usize;
    }
    let width = (size & 127) as usize;
    if !(1..=4).contains(&width) || data.len() < width || data[0] == 0 {
        return false;
    }
    let count = data[..width].iter().fold(0usize, |n, b| (n << 8) | *b as usize);
    count >= 128 && data.len() - width == count
}

fn acl(mut body: &[u8], with_operation: bool) -> Result<&'static [u32], i32> {
    take(&mut body, 16)?;
    let condition = field(&mut body)?;
    if with_operation {
        field(&mut body)?;
    }
    take(&mut body, 5)?;
    let count = word(&mut body)?;
    if count > body.len() / 8 {
        return Err(kIOReturnBadArgument);
    }
    for _ in 0..count {
        word(&mut body)?;
        field(&mut body)?;
    }
    if !body.is_empty() {
        return Err(kIOReturnBadArgument);
    }
    match condition {
        [1, 1, 0xff | 1] => Ok(&NO_REQUIREMENT),
        [1, 1, 0] => Ok(&DENIED),
        der if complete_set(der) => Ok(&UNMET),
        _ => Err(kIOReturnBadArgument),
    }
}

fn absent_env_variable(body: &[u8]) -> bool {
    body.get(..4).is_some_and(|raw| matches!(u32::from_le_bytes(raw.try_into().unwrap()), 16 | 20))
}

fn sep_control(mut body: &[u8]) -> Result<u32, i32> {
    take(&mut body, 16)?;
    let parameters = word(&mut body)?;
    if parameters > body.len() / 8 {
        return Err(kIOReturnBadArgument);
    }
    for _ in 0..parameters {
        word(&mut body)?;
        field(&mut body)?;
    }
    let input = field(&mut body)?;
    if input.len() == 12 {
        let code = u32::from_le_bytes(input[0..4].try_into().unwrap());
        let operation = u32::from_le_bytes(input[4..8].try_into().unwrap());
        if code == 1 && operation == 2 {
            return Ok(RATCHET_STATE_SIZE);
        }
    }
    Ok(0)
}

// ---- Command dispatch (passcode-enabled iOS 27 mode vs upstream passcode-free mode) ---------------------------------

fn command_passcode(cmd: u8, body: &[u8], ocap: usize) -> Result<Vec<u8>, i32> {
    let sh = acm_shared();
    let now = passcode::now_s();
    match cmd {
        // ContextCreate (0x01) / ContextCreate2 (0x24) / ContextCreateWithFlags (0x34)
        0x01 | 0x24 | 0x34 => {
            let reply_len = if cmd == 0x01 || ocap == ACM_ID_LEN + 1 { ACM_ID_LEN + 1 } else { ACM_ID_LEN + 5 };
            if ocap < reply_len {
                return Err(ACM_ERR);
            }
            let id = unsafe {
                let _h = shm::Hold::new(&(*sh).lock);
                let idx = alloc_ctx(sh)?;
                (*sh).ctx[idx].id
            };
            let mut reply = vec![0u8; reply_len];
            reply[..ACM_ID_LEN].copy_from_slice(&id);
            Ok(reply)
        }
        // ContextDelete (0x02)
        0x02 => {
            if body.len() < ACM_ID_LEN {
                return Err(ACM_ERR);
            }
            unsafe {
                let _h = shm::Hold::new(&(*sh).lock);
                if let Some(Some(idx)) = find_ctx_idx(sh, body) {
                    let gi = ((*sh).gone_next as usize) % ACM_GONE_MAX;
                    (*sh).gone_next = (*sh).gone_next.wrapping_add(1);
                    (*sh).gone[gi] = (*sh).ctx[idx].id;
                    (*sh).ctx[idx].clear();
                }
            }
            Ok(Vec::new())
        }
        // ContextGetExternalForm (0x13)
        0x13 => {
            if body.len() < ACM_ID_LEN {
                return Err(ACM_ERR);
            }
            let known = unsafe {
                let _h = shm::Hold::new(&(*sh).lock);
                find_ctx_idx(sh, body).is_some()
            };
            if known { Ok(Vec::new()) } else { Err(ACM_NOT_FOUND) }
        }
        // ContextCreateWithExternalForm (0x12) / ContextCreateWithExternalForm2 (0x25)
        0x12 | 0x25 => {
            if body.len() < ACM_ID_LEN || (ocap != 5 && ocap != 9 && ocap < ACM_ID_LEN + 1) {
                return Err(ACM_ERR);
            }
            unsafe {
                let _h = shm::Hold::new(&(*sh).lock);
                let Some(Some(idx)) = find_ctx_idx(sh, body) else {
                    return Err(ACM_ERR);
                };
                let c = &(*sh).ctx[idx];
                if ocap == 5 || ocap == 9 {
                    let mut reply = vec![0u8; ocap];
                    reply[0..4].copy_from_slice(&(c.serial as u32).to_le_bytes());
                    if ocap == 9 {
                        reply[5..9].copy_from_slice(&(c.serial as u32).to_le_bytes());
                    }
                    Ok(reply)
                } else {
                    let mut reply = vec![0u8; ACM_ID_LEN + 1];
                    reply[..ACM_ID_LEN].copy_from_slice(&c.id);
                    Ok(reply)
                }
            }
        }
        // AddCredential (0x05): id16 | cred hdr32 (type @0, dlen @0x1c) | data[dlen] | scope
        0x05 => {
            if body.len() < ACM_ID_LEN + ACM_CRED_HDR {
                return Err(ACM_ERR);
            }
            let ty = le32(&body[ACM_ID_LEN..ACM_ID_LEN + 4]);
            let dlen = le32(&body[ACM_ID_LEN + 0x1c..ACM_ID_LEN + 0x20]) as usize;
            if dlen > body.len() - ACM_ID_LEN - ACM_CRED_HDR || ty > K_CRED_MAX {
                return Err(ACM_ERR);
            }
            if matches!(ty, K_CRED_PASSCODE_VALIDATED | K_CRED_PASSCODE_VALIDATED2 | K_CRED_DEVICE_RESTRICTED_MODE | K_CRED_BIOMETRY_MATCHED) {
                return Err(ACM_ERR);
            }
            if ty == K_CRED_PASSPHRASE_ENTERED {
                let data = &body[ACM_ID_LEN + ACM_CRED_HDR..ACM_ID_LEN + ACM_CRED_HDR + dlen];
                let ok = passcode::check_bytes(data, false).is_ok();
                let found = unsafe {
                    let _h = shm::Hold::new(&(*sh).lock);
                    if let Some(idx) = find_ctx_idx(sh, body) {
                        if ok {
                            let c = ctx_mut(sh, idx);
                            c.pass_at = now;
                            c.creds |= 1u32 << K_CRED_PASSCODE_VALIDATED;
                        }
                        true
                    } else {
                        false
                    }
                };
                return if found { Ok(Vec::new()) } else { Err(ACM_ERR) };
            }
            let found = unsafe {
                let _h = shm::Hold::new(&(*sh).lock);
                if let Some(idx) = find_ctx_idx(sh, body) {
                    ctx_mut(sh, idx).creds |= 1u32 << ty;
                    true
                } else {
                    false
                }
            };
            if found { Ok(Vec::new()) } else { Err(ACM_ERR) }
        }
        // RemoveCredentialsByValue (0x06) / RemoveCredentialsByType (0x09)
        0x06 | 0x09 => {
            if body.len() < ACM_ID_LEN {
                return Err(ACM_ERR);
            }
            unsafe {
                let _h = shm::Hold::new(&(*sh).lock);
                if let Some(idx) = find_ctx_idx(sh, body) {
                    let c = ctx_mut(sh, idx);
                    c.creds = 0;
                    c.pass_at = 0;
                    c.bio_at = 0;
                }
            }
            Ok(Vec::new())
        }
        // VerifyPolicy (0x03): id16 | policy cstring ... -> 4 + 16 + 512 bytes
        0x03 => {
            if body.len() < ACM_ID_LEN + 1 {
                return Err(ACM_ERR);
            }
            let pol_raw = &body[ACM_ID_LEN..];
            let pol_len = pol_raw.iter().position(|&b| b < 0x20 || b >= 0x7f).unwrap_or(pol_raw.len()).min(63);
            let pol = &pol_raw[..pol_len];
            let bio = pol.windows(14).any(|w| w == b"WithBiometrics");
            let mut sat = unsafe {
                let _h = shm::Hold::new(&(*sh).lock);
                match find_ctx_idx(sh, body) {
                    Some(idx) => {
                        let c = ctx_mut(sh, idx);
                        (!bio && is_fresh(c.pass_at, now)) || is_fresh(c.bio_at, now)
                    }
                    None => false,
                }
            };
            if pol == b"BiometricRatchetAuthentication" {
                sat = true;
            }
            let need = 4 + 16 + 512;
            if ocap < need {
                return Err(ACM_ERR);
            }
            let mut reply = vec![0u8; need];
            reply[0..4].copy_from_slice(&(u32::from(sat)).to_le_bytes());
            reply[4..8].copy_from_slice(&(if bio { 3u32 } else { 1u32 }).to_le_bytes());
            let req_state = if bio { if sat { 2u32 } else { 1u32 } } else { u32::from(sat) };
            reply[8..12].copy_from_slice(&req_state.to_le_bytes());
            reply[16..20].copy_from_slice(&512u32.to_le_bytes());
            Ok(reply)
        }
        // ContextSetData (0x28): id16 | u32 key | u32 len | data[len]
        0x28 => {
            if body.len() < ACM_ID_LEN + 8 {
                return Err(ACM_ERR);
            }
            let key = le32(&body[ACM_ID_LEN..ACM_ID_LEN + 4]);
            let dl = le32(&body[ACM_ID_LEN + 4..ACM_ID_LEN + 8]) as usize;
            if dl > ACM_DATA_MAX || ACM_ID_LEN + 8 + dl > body.len() {
                return Err(ACM_ERR);
            }
            let payload = &body[ACM_ID_LEN + 8..ACM_ID_LEN + 8 + dl];
            unsafe {
                let _h = shm::Hold::new(&(*sh).lock);
                let Some(idx) = find_ctx_idx(sh, body) else {
                    return Err(ACM_NOT_FOUND);
                };
                let (slot_idx, is_key7) = {
                    let c = ctx_mut(sh, idx);
                    let found = c.data.iter().position(|d| d.used && d.key == key);
                    let free = c.data.iter().position(|d| !d.used);
                    let si = found.or(free).unwrap_or(0);
                    c.data[si].used = true;
                    c.data[si].key = key;
                    c.data[si].len = dl as u32;
                    passcode::zeroize(&mut c.data[si].val);
                    c.data[si].val[..dl].copy_from_slice(payload);
                    (si, (key & 0xffff) == 7)
                };
                if is_key7 {
                    let mut plain = [0u8; ACM_DATA_MAX];
                    let unwrapped = if dl == 0 {
                        Some(0usize)
                    } else {
                        let blob = {
                            let c = ctx_mut(sh, idx);
                            let mut tmp = [0u8; ACM_DATA_MAX];
                            tmp[..dl].copy_from_slice(&c.data[slot_idx].val[..dl]);
                            tmp
                        };
                        unwrap_key7(sh, idx, &blob[..dl], &mut plain)
                    };
                    let c = ctx_mut(sh, idx);
                    passcode::zeroize(&mut c.pw);
                    if let Some(plen) = unwrapped {
                        c.pwok = true;
                        c.pwlen = plen as u32;
                        c.pw[..plen].copy_from_slice(&plain[..plen]);
                    } else {
                        c.pwok = false;
                        c.pwlen = 0;
                    }
                    passcode::zeroize(&mut plain);
                }
            }
            Ok(Vec::new())
        }
        // ContextGetData (0x29): id16 | u32 key | u8 size_only (optional) | extra...
        0x29 => {
            if body.len() < ACM_ID_LEN + 4 {
                return Err(ACM_ERR);
            }
            let key = le32(&body[ACM_ID_LEN..ACM_ID_LEN + 4]);
            let sizeq = body.len() > ACM_ID_LEN + 4 && body[ACM_ID_LEN + 4] != 0;
            unsafe {
                let _h = shm::Hold::new(&(*sh).lock);
                let Some(idx) = find_ctx_idx(sh, body) else {
                    return Err(ACM_NOT_FOUND);
                };
                let mut slot = {
                    let c = ctx_mut(sh, idx);
                    c.data.iter().position(|d| d.used && d.key == key)
                };
                if slot.is_none() && (key & 0xffff) == 13 {
                    let k13 = ensure_key13(sh);
                    let c = ctx_mut(sh, idx);
                    let si = c.data.iter().position(|d| !d.used).unwrap_or(0);
                    c.data[si].used = true;
                    c.data[si].key = 13;
                    c.data[si].len = 32;
                    c.data[si].val[..32].copy_from_slice(&k13);
                    slot = Some(si);
                }
                let c = ctx_mut(sh, idx);
                // Short read (< 32 B payload = profiled) of wrapped key 7 returns unwrapped UTF-8 passcode;
                // long read (>= 32 B = coreauthd) returns raw wrapped blob for Preferences to unwrap itself.
                if let Some(si) = slot {
                    let slen = c.data[si].len as usize;
                    if (key & 0xffff) == 7 && body.len() < ACM_ID_LEN + 16 && slen >= 33 && c.data[si].val[0] == 2 {
                        if !c.pwok {
                            return Err(ACM_ERR);
                        }
                        let plen = c.pwlen as usize;
                        if sizeq && ocap >= 4 {
                            return Ok((plen as u32).to_le_bytes().to_vec());
                        }
                        if ocap < plen {
                            return Err(ACM_NOT_FOUND);
                        }
                        return Ok(c.pw[..plen].to_vec());
                    }
                }
                if sizeq && ocap >= 4 {
                    let slen = slot.map_or(0u32, |si| c.data[si].len);
                    return Ok(slen.to_le_bytes().to_vec());
                }
                let Some(si) = slot else {
                    return Err(ACM_NOT_FOUND);
                };
                let slen = c.data[si].len as usize;
                if ocap < slen {
                    return Err(ACM_NOT_FOUND);
                }
                Ok(c.data[si].val[..slen].to_vec())
            }
        }
        // GetEnvironmentVariable (0x19)
        0x19 => {
            if body.len() >= 4 && le32(body) == 0x45 && ocap >= 26 {
                let used = unsafe {
                    let _h = shm::Hold::new(&(*sh).lock);
                    (*sh).ctx.iter().filter(|c| c.used).count() as u16
                };
                let mut reply = vec![0u8; 26];
                reply[0..2].copy_from_slice(&(ACM_CTX_MAX as u16).to_le_bytes());
                reply[2..4].copy_from_slice(&16u16.to_le_bytes());
                reply[6..8].copy_from_slice(&used.to_le_bytes());
                return Ok(reply);
            }
            Err(ACM_NOT_FOUND)
        }
        // EvaluateACL (0x0b) / EvaluateACLWithOperation (0x20)
        0x0b | 0x20 => Ok(acl(body, cmd == 0x20)?.iter().flat_map(|n| n.to_le_bytes()).collect()),
        // Accepted no-ops: KernelControl (0x1a), KernDoubleClickNotify (0x1c), SetEnvironmentVariable (0x2c)
        0x1a | 0x1c | 0x2c => Ok(Vec::new()),
        // SEPControl (0x33)
        0x33 => {
            let length = sep_control(body).map_err(|_| ACM_ERR)?;
            if length == 0 {
                return Err(ACM_ERR);
            }
            let mut reply = vec![0u8; 4 + length as usize];
            reply[..4].copy_from_slice(&length.to_le_bytes());
            Ok(reply)
        }
        _ => Err(ACM_ERR),
    }
}

// The name of an empty context carries no authentication state. Never retain
// or log request bodies.
fn command(input: &[u8], ocap: usize) -> Result<Vec<u8>, i32> {
    let Some((header, body)) = input.split_at_checked(8) else { return Err(kIOReturnBadArgument) };
    if &header[..4] != b"DRCS" {
        return Err(kIOReturnBadArgument);
    }
    if passcode::is_enabled() {
        if header[7] != 2 && header[7] != 0 {
            return Err(ACM_ERR);
        }
        return command_passcode(header[4], body, ocap);
    }
    if header[7] != 2 {
        return Err(kIOReturnBadArgument);
    }
    match header[4] {
        0x24 | 0x34 => {
            let mut reply = vec![0; 21];
            // SAFETY: the first 16 bytes of the reply hold a new opaque name.
            if unsafe { libc::getrandom(reply.as_mut_ptr().cast(), 16, 0) } != 16 {
                return Err(kIOReturnNoResources);
            }
            Ok(reply)
        }
        // Delete, add/remove credentials on an empty context, or export its name.
        0x02 | 0x05 | 0x06 | 0x09 | 0x13 if body.len() >= 16 => Ok(Vec::new()),
        0x12 | 0x25 => {
            // An external form imports a name only. It cannot import credentials
            // and is never evidence for a policy or a structured constraint.
            if body.len() != 16 {
                return Err(kIOReturnBadArgument);
            }
            let mut reply = vec![0; if header[4] == 0x25 { 9 } else { 5 }];
            if body.iter().any(|&b| b != 0) {
                reply[0] = 1;
                if header[4] == 0x25 {
                    reply[5] = 1;
                }
            }
            Ok(reply)
        }
        0x19 => {
            if absent_env_variable(body) {
                return Err(kIOReturnNotFound);
            }
            Ok(vec![0; 4])
        }
        0x29 => Ok(vec![0; 4]),
        0x0b | 0x20 => Ok(acl(body, header[4] == 0x20)?.iter().flat_map(|n| n.to_le_bytes()).collect()),
        0x03 => {
            let policy = body.get(16..).ok_or(kIOReturnBadArgument)?;
            let end = policy.iter().position(|&b| b == 0).ok_or(kIOReturnBadArgument)?;
            if !policy[..end].starts_with(b"DeviceOwnerAuthentication") {
                return Err(kIOReturnUnsupported);
            }
            Ok(UNMET.into_iter().flat_map(u32::to_le_bytes).collect())
        }
        0x33 => {
            let length = sep_control(body)?;
            let mut reply = vec![0u8; 4 + length as usize];
            reply[..4].copy_from_slice(&length.to_le_bytes());
            Ok(reply)
        }
        _ => Err(kIOReturnUnsupported),
    }
}

const FIXED: usize = 5 * 4 + 4 * 8;

pub(super) fn call(rd: &Reader, out: &mut ReplySpec) -> Result<(), i32> {
    // Validate a bounded snapshot. Real MIG requests arrive in a host buffer
    // inside ikernel (copied from the guest by ipc/mig), while unit tests may
    // pass a guest-mapped page; only use copy_in for guest-range addresses.
    let len = rd.left();
    if !(FIXED..=FIXED + 4096).contains(&len) {
        log_reject(c"len", kIOReturnBadArgument, 0, 0, len, 0, 0, 0, 0, &[]);
        return Err(kIOReturnBadArgument);
    }
    let addr = rd.p_ as u64;
    if crate::vm::range_in_guest(addr, len as u64) {
        let mut data = vec![0u8; len];
        if !crate::bsd_sysctl::copy_in(data.as_mut_ptr().cast(), addr, len) {
            log_reject(c"copy_in", kIOReturnBadArgument, 0, 0, len, 0, 0, 0, 0, &[]);
            return Err(kIOReturnBadArgument);
        }
        let r = respond(&data, out);
        passcode::zeroize(&mut data);
        r
    } else if rd.p_.is_null() {
        log_reject(c"null_in", kIOReturnBadArgument, 0, 0, len, 0, 0, 0, 0, &[]);
        Err(kIOReturnBadArgument)
    } else {
        // SAFETY: Reader wraps rq.data[..rq.data_size] in ikernel's host MIG buffer.
        let data = unsafe { core::slice::from_raw_parts(rd.p_, len) };
        respond(data, out)
    }
}

fn respond(mut data: &[u8], out: &mut ReplySpec) -> Result<(), i32> {
    // Synchronous IOConnect method with inline or OOL request/reply buffers.
    let selector = word(&mut data)?;
    let scalar_in = word(&mut data)?;
    if scalar_in > 16 {
        log_reject(c"scalar_in", kIOReturnBadArgument, selector, scalar_in, 0, 0, 0, 0, 0, &[]);
        return Err(kIOReturnBadArgument);
    }
    take(&mut data, scalar_in * 8)?;
    let inband = field(&mut data)?;
    if inband.len() > 4096 {
        log_reject(c"inband_len", kIOReturnBadArgument, selector, scalar_in, inband.len(), 0, 0, 0, 0, inband);
        return Err(kIOReturnBadArgument);
    }
    take(&mut data, inband.len().next_multiple_of(4) - inband.len())?;
    let ool_in = word_u64(&mut data)?;
    let ool_in_size = word_u64(&mut data)?;
    let inband_out = word(&mut data)?;
    let scalars = word(&mut data)?;
    let ool_out_addr = word_u64(&mut data)?;
    let ool_out_size = word_u64(&mut data)?;
    if !data.is_empty() || inband_out > 4096 || scalars > 16 || (ool_out_addr == 0) != (ool_out_size == 0) {
        log_reject(
            c"layout",
            kIOReturnBadArgument,
            selector,
            scalar_in,
            inband.len(),
            ool_in_size,
            inband_out,
            scalars,
            ool_out_size,
            inband,
        );
        return Err(kIOReturnBadArgument);
    }

    let mut ool_buf = Vec::new();
    let input: &[u8] = if ool_in != 0 || ool_in_size != 0 {
        if !inband.is_empty() || ool_in == 0 || ool_in_size == 0 || ool_in_size > MAX_OOL_INPUT as u64 {
            log_reject(
                c"ool_in_bounds",
                kIOReturnBadArgument,
                selector,
                scalar_in,
                inband.len(),
                ool_in_size,
                inband_out,
                scalars,
                ool_out_size,
                inband,
            );
            return Err(kIOReturnBadArgument);
        }
        ool_buf.resize(ool_in_size as usize, 0);
        if !crate::bsd_sysctl::copy_in(ool_buf.as_mut_ptr().cast(), ool_in, ool_buf.len()) {
            log_reject(
                c"ool_in_copy",
                kIOReturnBadArgument,
                selector,
                scalar_in,
                inband.len(),
                ool_in_size,
                inband_out,
                scalars,
                ool_out_size,
                &[],
            );
            return Err(kIOReturnBadArgument);
        }
        &ool_buf
    } else {
        inband
    };

    if scalar_in != 0 {
        log_reject(
            c"scalar_in_nonzero",
            kIOReturnBadArgument,
            selector,
            scalar_in,
            inband.len(),
            ool_in_size,
            inband_out,
            scalars,
            ool_out_size,
            input,
        );
        passcode::zeroize(&mut ool_buf);
        return Err(kIOReturnBadArgument);
    }

    let use_ool_out = ool_out_addr != 0 && ool_out_size != 0;
    if use_ool_out && inband_out != 0 {
        log_reject(
            c"ool_out_conflict",
            kIOReturnBadArgument,
            selector,
            scalar_in,
            inband.len(),
            ool_in_size,
            inband_out,
            scalars,
            ool_out_size,
            input,
        );
        passcode::zeroize(&mut ool_buf);
        return Err(kIOReturnBadArgument);
    }
    let capacity = if use_ool_out { ool_out_size.min(MAX_OOL_OUTPUT as u64) as usize } else { inband_out };

    let res = match selector {
        1 | 2 if input.is_empty() && (selector == 2 && scalars == 1 || passcode::is_enabled()) => {
            let zeros = vec![0u64; scalars];
            out.method_output(&[], &zeros, 0);
            Ok(())
        }
        0 if scalars == 0 => {
            let mut reply = match command(input, capacity) {
                Ok(reply) => reply,
                Err(err) => {
                    if !(matches!(err, kIOReturnNotFound | ACM_NOT_FOUND) && matches!(input.get(4), Some(0x19 | 0x29))) {
                        log_reject(
                            c"command",
                            err,
                            selector,
                            scalar_in,
                            inband.len(),
                            ool_in_size,
                            inband_out,
                            scalars,
                            ool_out_size,
                            input,
                        );
                    }
                    passcode::zeroize(&mut ool_buf);
                    return Err(err);
                }
            };
            if reply.len() > capacity {
                log_reject(
                    c"no_space",
                    kIOReturnNoSpace,
                    selector,
                    scalar_in,
                    inband.len(),
                    ool_in_size,
                    inband_out,
                    scalars,
                    ool_out_size,
                    input,
                );
                passcode::zeroize(&mut reply);
                passcode::zeroize(&mut ool_buf);
                return Err(kIOReturnNoSpace);
            }
            if use_ool_out {
                if !reply.is_empty() && !crate::bsd_sysctl::copy_out(ool_out_addr, reply.as_ptr().cast(), reply.len()) {
                    log_reject(
                        c"ool_out_copy",
                        kIOReturnBadArgument,
                        selector,
                        scalar_in,
                        inband.len(),
                        ool_in_size,
                        inband_out,
                        scalars,
                        ool_out_size,
                        input,
                    );
                    passcode::zeroize(&mut reply);
                    passcode::zeroize(&mut ool_buf);
                    return Err(kIOReturnBadArgument);
                }
                let rlen = reply.len() as u64;
                passcode::zeroize(&mut reply);
                out.method_output(&[], &[], rlen);
            } else {
                out.method_output(&reply, &[], 0);
                passcode::zeroize(&mut reply);
            }
            Ok(())
        }
        _ => {
            log_reject(
                c"selector",
                kIOReturnUnsupported,
                selector,
                scalar_in,
                inband.len(),
                ool_in_size,
                inband_out,
                scalars,
                ool_out_size,
                input,
            );
            Err(kIOReturnUnsupported)
        }
    };
    passcode::zeroize(&mut ool_buf);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mig::Request;

    fn request(op: u8) -> Vec<u8> {
        vec![b'D', b'R', b'C', b'S', op, 0, 0, 2]
    }

    fn method(command: &[u8], cap: u32) -> Vec<u8> {
        let mut data = ReplySpec::default();
        data.u32(0);
        data.u32(0);
        data.inband(command);
        data.u64(0);
        data.u64(0);
        data.u32(cap);
        data.u32(0);
        data.u64(0);
        data.u64(0);
        data.payload
    }

    fn invoke(bytes: &[u8]) -> Result<Vec<u8>, i32> {
        let mut out = ReplySpec::default();
        respond(bytes, &mut out)?;
        Ok(out.payload)
    }

    #[test]
    fn software_phone_client_reads_only_a_complete_synchronous_guest_request() {
        use crate::iokit::{
            building_registry, g_conns, serve, tests::REGISTRY_TEST_LOCK, Kobj, ObjectList, Registry, REGISTRY_READY,
        };
        use crate::{bsd_sysctl, ipc, shm, vm};
        use std::sync::atomic::Ordering;

        let _registry = REGISTRY_TEST_LOCK.lock().unwrap();
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        ipc::init(1);
        passcode::set_mode_for_test(0);
        let loaded = REGISTRY_READY.swap(true, Ordering::AcqRel);
        let mut tree = Registry::empty();
        tree.g_nodes.push(Node { cls: b"IOResources".to_vec(), id: 20, ..Default::default() });
        publish(&mut tree.g_nodes);
        let saved = std::mem::replace(building_registry(), tree);
        // SAFETY: the fixture owns the registry and the connection table until restored below.
        let conns = unsafe { g_conns.get().replace(ObjectList::new()) };
        let page = vm::test_guest_page();
        let dispatch = |kind, id, kobj_data, bytes: &[u8]| {
            assert!(bsd_sysctl::copy_out(page, bytes.as_ptr().cast(), bytes.len()));
            let rq =
                Request { id, kobj_data, data: page as *const u8, data_size: bytes.len() as u32, ..Default::default() };
            let mut out = ReplySpec::default();
            assert!(serve(kind, &rq, &mut out));
            out
        };
        assert_eq!(dispatch(Kobj::kIoObject, 2862, 1, &1u32.to_le_bytes()).ret, kIOReturnUnsupported);
        let open = dispatch(Kobj::kIoObject, 2862, 1, &[0; 4]);
        assert_eq!(open.ret, 0);
        let mut slot = 0;
        assert_eq!(ipc::kobject_of(open.ports[0], Some(&mut slot)), Kobj::kIoConnect);
        let input = method(&check(0x20, &[1, 1, 0], b"use"), 20);
        let reply = dispatch(Kobj::kIoConnect, 2865, slot, &input);
        assert_eq!(reply.ret, 0);
        assert_eq!(&reply.payload[..12], &[20, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0]);
        assert_eq!(dispatch(Kobj::kIoConnect, 2866, slot, &input).ret, kIOReturnUnsupported);
        assert_eq!(dispatch(Kobj::kIoConnect, 2865, slot, &input[..input.len() - 1]).ret, kIOReturnBadArgument);
        assert_eq!(dispatch(Kobj::kIoConnect, 2865, slot, &[0; FIXED + 4097]).ret, kIOReturnBadArgument);
        assert_eq!(ipc::port_deallocate(open.ports[0]), 0);
        // SAFETY: this test owns the page and retains both locks.
        unsafe {
            assert_eq!(libc::munmap(page as *mut _, vm::kPage as usize), 0);
            *g_conns.get() = conns;
        }
        *building_registry() = saved;
        REGISTRY_READY.store(loaded, Ordering::Release);
    }

    #[test]
    fn only_publish_under_resources_once_and_preserve_existing_services() {
        let mut nodes = Vec::new();
        publish(&mut nodes);
        assert!(nodes.is_empty());
        nodes.push(Node { cls: b"IOResources".to_vec(), id: 41, ..Default::default() });
        publish(&mut nodes);
        publish(&mut nodes);
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].children, [1]);
        assert_eq!(nodes[1].id, 42);
        assert!(local(&nodes[1]));
        nodes[1].name = CLASS.to_vec();
        publish(&mut nodes);
        assert_eq!(nodes.len(), 2);
        assert!(!local(&nodes[1]));
    }

    #[test]
    fn external_forms_only_name_empty_contexts() {
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        passcode::set_mode_for_test(0);
        for (op, len) in [(0x12, 5), (0x25, 9)] {
            let mut input = request(op);
            input.extend_from_slice(&[0; 16]);
            assert_eq!(command(&input, len), Ok(vec![0; len]));
            input[23] = 42;
            let mut expected = vec![0; len];
            expected[0] = 1;
            if len == 9 {
                expected[5] = 1;
            }
            assert_eq!(command(&input, len), Ok(expected));
            assert_eq!(invoke(&method(&input, len as u32 - 1)), Err(kIOReturnNoSpace));
            assert_eq!(command(&input[..23], len), Err(kIOReturnBadArgument));
            input.push(0);
            assert_eq!(command(&input, len), Err(kIOReturnBadArgument));
        }
    }

    fn check(op: u8, condition: &[u8], operation: &[u8]) -> Vec<u8> {
        let mut input = request(op);
        input.extend_from_slice(&[4; 16]);
        let mut add = |bytes: &[u8]| {
            input.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            input.extend_from_slice(bytes);
        };
        add(condition);
        if op == 0x20 {
            add(operation);
        }
        input.extend_from_slice(&[0; 5]);
        input.extend_from_slice(&1u32.to_le_bytes());
        input.extend_from_slice(&17u32.to_le_bytes());
        input.extend_from_slice(&2u32.to_le_bytes());
        input.extend_from_slice(&[0, 0]);
        input
    }

    #[test]
    fn only_unconditional_rules_have_no_requirement_with_or_without_operation() {
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        passcode::set_mode_for_test(0);
        for (op, operation) in [(0x0b, b"".as_slice()), (0x20, b""), (0x20, b"use")] {
            for (condition, expected) in [
                (&[1, 1, 0xff][..], &NO_REQUIREMENT[..]),
                (&[1, 1, 1], &NO_REQUIREMENT),
                (&[1, 1, 0], &DENIED),
                (&[0x31, 3, 1, 1, 0xff], &UNMET),
                (&[0x31, 0], &UNMET),
            ] {
                let input = check(op, condition, operation);
                let expected: Vec<_> = expected.iter().flat_map(|n| n.to_le_bytes()).collect();
                assert_eq!(command(&input, 4096), Ok(expected.clone()));
                assert_eq!(invoke(&method(&input, expected.len() as u32 - 1)), Err(kIOReturnNoSpace));
                let wire = invoke(&method(&input, 4096)).unwrap();
                assert_eq!(&wire[4..4 + expected.len()], expected);
            }
            let mut long = vec![0x31, 0x81, 0x80];
            long.extend_from_slice(&[0; 128]);
            assert_eq!(acl(&check(op, &long, operation)[8..], op == 0x20), Ok(&UNMET[..]));
        }
    }

    #[test]
    fn malformed_or_incomplete_messages_never_grant_access() {
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        passcode::set_mode_for_test(0);
        for invalid in [
            &[][..],
            &[1, 1, 7],
            &[1, 1, 1, 0],
            &[0x31, 0x80],
            &[0x31, 0x81, 0],
            &[0x31, 0x81, 1, 0],
            &[0x31, 0x82, 0, 0x80],
            &[0x31, 5, 1],
            &[0x31, 0x84, 0xff, 0xff, 0xff, 0xff],
            &[0x31, 0x85],
        ] {
            assert_eq!(command(&check(0x0b, invalid, &[]), 4096), Err(kIOReturnBadArgument));
        }
        let mut data = check(0x20, &[1, 1, 0xff], b"use");
        for n in 0..data.len() {
            assert_eq!(command(&data[..n], 4096), Err(kIOReturnBadArgument));
        }
        for i in [24, 31, data.len() - 14, data.len() - 6] {
            let mut broken = data.clone();
            broken[i..i + 4].fill(0xff);
            assert_eq!(command(&broken, 4096), Err(kIOReturnBadArgument));
        }
        data.push(0);
        assert_eq!(command(&data, 4096), Err(kIOReturnBadArgument));
    }

    #[test]
    fn empty_context_never_authenticates_or_stores_a_credential() {
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        passcode::set_mode_for_test(0);
        let new = request(0x24);
        let body = method(&new, 21);
        let reply = invoke(&body).unwrap();
        assert_eq!(&reply[..4], &21u32.to_le_bytes());
        assert!(reply[4..20].iter().any(|&b| b != 0));
        assert_eq!(&reply[20..25], &[0; 5]);
        for len in 0..body.len() {
            assert!(invoke(&body[..len]).is_err());
        }
        assert_eq!(invoke(&method(&new, 20)), Err(kIOReturnNoSpace));
        let mut check = request(0x03);
        check.extend_from_slice(&reply[4..20]);
        check.extend_from_slice(b"DeviceOwnerAuthenticationWithBiometrics\0");
        let unmet = invoke(&method(&check, 24)).unwrap();
        assert_eq!(&unmet[4..8], &[0; 4]);
        assert_eq!(command(&check[..check.len() - 1], 24), Err(kIOReturnBadArgument));
        check[4] = 0x05;
        assert_eq!(command(&check, 0), Ok(Vec::new()));
        check[4] = 0x7f;
        assert_eq!(command(&check, 0), Err(kIOReturnUnsupported));
        check[7] = 0;
        assert_eq!(command(&check, 0), Err(kIOReturnBadArgument));
    }

    #[test]
    fn macos_acm_commands_and_existing_service_dispatch() {
        use crate::iokit::{
            building_registry, g_conns, serve, tests::REGISTRY_TEST_LOCK, Kobj, ObjectList, Registry, REGISTRY_READY,
        };
        use crate::{bsd_sysctl, ipc, shm, vm};
        use std::sync::atomic::Ordering;

        let _registry = REGISTRY_TEST_LOCK.lock().unwrap();
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        ipc::init(1);
        passcode::set_mode_for_test(0);

        for absent in [16u32, 20] {
            let mut req = request(0x19);
            req.extend_from_slice(&absent.to_le_bytes());
            assert_eq!(command(&req, 4), Err(kIOReturnNotFound));
            assert_eq!(invoke(&method(&req, 4)), Err(kIOReturnNotFound));
        }
        for present in [0u32, 1, 15, 17, 19, 21] {
            let mut req = request(0x19);
            req.extend_from_slice(&present.to_le_bytes());
            assert_eq!(command(&req, 4), Ok(vec![0; 4]));
            assert_eq!(invoke(&method(&req, 3)), Err(kIOReturnNoSpace));
            let wire = invoke(&method(&req, 4)).unwrap();
            assert_eq!(&wire[..8], &[4, 0, 0, 0, 0, 0, 0, 0]);
        }
        assert_eq!(command(&request(0x19), 4), Ok(vec![0; 4]));

        let mut get_data = request(0x29);
        get_data.extend_from_slice(&[1; 16]);
        assert_eq!(command(&get_data, 4), Ok(vec![0; 4]));
        assert_eq!(invoke(&method(&get_data, 3)), Err(kIOReturnNoSpace));
        assert_eq!(&invoke(&method(&get_data, 4)).unwrap()[..8], &[4, 0, 0, 0, 0, 0, 0, 0]);

        let mut add_cred = request(0x05);
        add_cred.extend_from_slice(&[2; 16]);
        add_cred.extend_from_slice(&[9, 8, 7, 6]);
        assert_eq!(command(&add_cred, 0), Ok(Vec::new()));
        assert_eq!(&invoke(&method(&add_cred, 0)).unwrap()[..4], &0u32.to_le_bytes());

        let build_sep = |params: &[(u32, &[u8])], input: &[u32]| {
            let mut req = request(0x33);
            req.extend_from_slice(&[3; 16]);
            req.extend_from_slice(&(params.len() as u32).to_le_bytes());
            for &(ty, data) in params {
                req.extend_from_slice(&ty.to_le_bytes());
                req.extend_from_slice(&(data.len() as u32).to_le_bytes());
                req.extend_from_slice(data);
            }
            req.extend_from_slice(&((input.len() * 4) as u32).to_le_bytes());
            for &w in input {
                req.extend_from_slice(&w.to_le_bytes());
            }
            req
        };
        let ratchet = build_sep(&[(1, &[0xaa, 0xbb])], &[1, 2, 0]);
        let reply = command(&ratchet, 4 + RATCHET_STATE_SIZE as usize).unwrap();
        assert_eq!(reply.len(), 4 + RATCHET_STATE_SIZE as usize);
        assert_eq!(&reply[..4], &RATCHET_STATE_SIZE.to_le_bytes());
        assert!(reply[4..].iter().all(|&b| b == 0));
        assert_eq!(invoke(&method(&ratchet, 4 + RATCHET_STATE_SIZE - 1)), Err(kIOReturnNoSpace));

        let reset = build_sep(&[], &[1, 1, 0]);
        assert_eq!(command(&reset, 4), Ok(vec![0; 4]));
        assert_eq!(command(&ratchet[..24], 4), Err(kIOReturnBadArgument));

        let loaded = REGISTRY_READY.swap(true, Ordering::AcqRel);
        let mut tree = Registry::empty();
        tree.g_nodes.push(Node { cls: b"IOResources".to_vec(), id: 10, children: vec![1], ..Default::default() });
        tree.g_nodes.push(Node {
            name: CLASS.to_vec(),
            cls: CLASS.to_vec(),
            chain: chain(&[CLASS, b"IOService", b"IORegistryEntry", b"OSObject"]),
            id: 11,
            planes: 1,
            parent: 0,
            ..Default::default()
        });
        assert!(!local(&tree.g_nodes[1]));
        assert!(handles(&tree.g_nodes[1]));
        let saved = std::mem::replace(building_registry(), tree);
        let conns = unsafe { g_conns.get().replace(ObjectList::new()) };
        let page = vm::test_guest_page();
        let dispatch = |kind, id, kobj_data, bytes: &[u8]| {
            assert!(bsd_sysctl::copy_out(page, bytes.as_ptr().cast(), bytes.len()));
            let rq =
                Request { id, kobj_data, data: page as *const u8, data_size: bytes.len() as u32, ..Default::default() };
            let mut out = ReplySpec::default();
            assert!(serve(kind, &rq, &mut out));
            out
        };
        assert_eq!(dispatch(Kobj::kIoObject, 2862, 1, &1u32.to_le_bytes()).ret, kIOReturnUnsupported);
        let open = dispatch(Kobj::kIoObject, 2862, 1, &[0; 4]);
        assert_eq!(open.ret, 0);
        let mut slot = 0;
        assert_eq!(ipc::kobject_of(open.ports[0], Some(&mut slot)), Kobj::kIoConnect);
        let mut env16 = request(0x19);
        env16.extend_from_slice(&16u32.to_le_bytes());
        assert_eq!(dispatch(Kobj::kIoConnect, 2865, slot, &method(&env16, 4)).ret, kIOReturnNotFound);
        let sep_reply = dispatch(Kobj::kIoConnect, 2865, slot, &method(&ratchet, 4 + RATCHET_STATE_SIZE));
        assert_eq!(sep_reply.ret, 0);
        assert_eq!(u32::from_le_bytes(sep_reply.payload[0..4].try_into().unwrap()), 4 + RATCHET_STATE_SIZE);
        assert_eq!(u32::from_le_bytes(sep_reply.payload[4..8].try_into().unwrap()), RATCHET_STATE_SIZE);
        assert_eq!(ipc::port_deallocate(open.ports[0]), 0);
        unsafe {
            assert_eq!(libc::munmap(page as *mut _, vm::kPage as usize), 0);
            *g_conns.get() = conns;
        }
        *building_registry() = saved;
        REGISTRY_READY.store(loaded, Ordering::Release);
    }

    fn method_ool(
        inband: &[u8],
        ool_in: u64,
        ool_in_size: u64,
        inband_out: u32,
        ool_out: u64,
        ool_out_size: u64,
    ) -> Vec<u8> {
        let mut data = ReplySpec::default();
        data.u32(0);
        data.u32(0);
        data.inband(inband);
        data.u64(ool_in);
        data.u64(ool_in_size);
        data.u32(inband_out);
        data.u32(0);
        data.u64(ool_out);
        data.u64(ool_out_size);
        data.payload
    }

    #[test]
    fn ool_output_and_input_buffers_answer_acm_commands() {
        use crate::iokit::{
            building_registry, g_conns, serve, tests::REGISTRY_TEST_LOCK, Kobj, ObjectList, Registry, REGISTRY_READY,
        };
        use crate::{bsd_sysctl, ipc, shm, vm};
        use std::sync::atomic::Ordering;

        let _registry = REGISTRY_TEST_LOCK.lock().unwrap();
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        ipc::init(1);
        passcode::set_mode_for_test(0);
        let loaded = REGISTRY_READY.swap(true, Ordering::AcqRel);
        let mut tree = Registry::empty();
        tree.g_nodes.push(Node { cls: b"IOResources".to_vec(), id: 30, ..Default::default() });
        publish(&mut tree.g_nodes);
        let saved = std::mem::replace(building_registry(), tree);
        let conns = unsafe { g_conns.get().replace(ObjectList::new()) };
        let req_page = vm::test_guest_page();
        let ool_in_page = vm::test_guest_page();
        let ool_out_page = vm::test_guest_page();
        let dispatch = |kind, id, kobj_data, bytes: &[u8]| {
            assert!(bsd_sysctl::copy_out(req_page, bytes.as_ptr().cast(), bytes.len()));
            let rq = Request {
                id,
                kobj_data,
                data: req_page as *const u8,
                data_size: bytes.len() as u32,
                ..Default::default()
            };
            let mut out = ReplySpec::default();
            assert!(serve(kind, &rq, &mut out));
            out
        };
        let open = dispatch(Kobj::kIoObject, 2862, 1, &[0; 4]);
        assert_eq!(open.ret, 0);
        let mut slot = 0;
        assert_eq!(ipc::kobject_of(open.ports[0], Some(&mut slot)), Kobj::kIoConnect);

        for op in [0x34u8, 0x24u8] {
            let cmd = request(op);
            let call_bytes = method_ool(&cmd, 0, 0, 0, ool_out_page, 0x4000);
            let host_rq = Request {
                id: 2865,
                kobj_data: slot,
                data: call_bytes.as_ptr(),
                data_size: call_bytes.len() as u32,
                ..Default::default()
            };
            let mut host_reply = ReplySpec::default();
            assert!(serve(Kobj::kIoConnect, &host_rq, &mut host_reply));
            assert_eq!(host_reply.ret, 0);
            assert_eq!(u64::from_le_bytes(host_reply.payload[8..16].try_into().unwrap()), 21);

            let reply = dispatch(Kobj::kIoConnect, 2865, slot, &call_bytes);
            assert_eq!(reply.ret, 0);
            let mut buf = [0xffu8; 21];
            assert!(bsd_sysctl::copy_in(buf.as_mut_ptr().cast(), ool_out_page, buf.len()));
            assert!(buf[..16].iter().any(|&b| b != 0));
            assert_eq!(&buf[16..21], &[0; 5]);
        }

        // OOL input + OOL output for ACL check.
        let acl_cmd = check(0x20, &[1, 1, 0xff], b"use");
        assert!(bsd_sysctl::copy_out(ool_in_page, acl_cmd.as_ptr().cast(), acl_cmd.len()));
        let call_ool = method_ool(&[], ool_in_page, acl_cmd.len() as u64, 0, ool_out_page, 0x4000);
        let reply = dispatch(Kobj::kIoConnect, 2865, slot, &call_ool);
        assert_eq!(reply.ret, 0);
        assert_eq!(u64::from_le_bytes(reply.payload[8..16].try_into().unwrap()), 20);
        let mut out_words = [0u8; 20];
        assert!(bsd_sysctl::copy_in(out_words.as_mut_ptr().cast(), ool_out_page, 20));
        assert_eq!(u32::from_le_bytes(out_words[0..4].try_into().unwrap()), 1);

        assert_eq!(ipc::port_deallocate(open.ports[0]), 0);
        unsafe {
            assert_eq!(libc::munmap(req_page as *mut _, vm::kPage as usize), 0);
            assert_eq!(libc::munmap(ool_in_page as *mut _, vm::kPage as usize), 0);
            assert_eq!(libc::munmap(ool_out_page as *mut _, vm::kPage as usize), 0);
            *g_conns.get() = conns;
        }
        *building_registry() = saved;
        REGISTRY_READY.store(loaded, Ordering::Release);
    }

    #[test]
    fn ios27_passcode_acm_key7_unwrap_pool_and_verify_policy() {
        if !crate::proc::tests::isolated_guest_root(
            "iokit::acm::tests::ios27_passcode_acm_key7_unwrap_pool_and_verify_policy",
        ) {
            return;
        }
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init();
        let dir = std::env::temp_dir().join(format!("ikernel-acm-pc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("private/var/keybags")).unwrap();
        let dir_c = std::ffi::CString::new(dir.to_string_lossy().as_bytes()).unwrap();
        let saved_root = crate::path::root().to_owned();
        crate::path::set_root(dir_c.as_c_str());

        passcode::set_mode_for_test(1);

        // 1. Create two contexts (ctx1 holds salt, ctx2 receives wrapped key 7 — matching iOS 27 Preferences).
        let c1 = command(&request(0x24), 21).unwrap();
        let id1: [u8; 16] = c1[..16].try_into().unwrap();
        let c2 = command(&request(0x24), 21).unwrap();
        let id2: [u8; 16] = c2[..16].try_into().unwrap();
        assert_ne!(id1, id2);

        // Context pool var 0x45 reports max=64, disp=16, used>=2.
        let mut env45 = request(0x19);
        env45.extend_from_slice(&0x45u32.to_le_bytes());
        let pool = command(&env45, 26).unwrap();
        assert_eq!(u16::from_le_bytes([pool[0], pool[1]]), 64);
        assert_eq!(u16::from_le_bytes([pool[2], pool[3]]), 16);
        assert!(u16::from_le_bytes([pool[6], pool[7]]) >= 2);

        // Unknown env var returns ACM_NOT_FOUND (-7).
        let mut env2b = request(0x19);
        env2b.extend_from_slice(&0x2bu32.to_le_bytes());
        assert_eq!(command(&env2b, 26), Err(ACM_NOT_FOUND));

        // 2. Read key 13 size (flag 1) and 32-byte key13 seed (flag 0) on ctx1.
        let mut get13_sz = request(0x29);
        get13_sz.extend_from_slice(&id1);
        get13_sz.extend_from_slice(&13u32.to_le_bytes());
        get13_sz.push(1);
        assert_eq!(command(&get13_sz, 4).unwrap(), 32u32.to_le_bytes());

        let mut get13 = request(0x29);
        get13.extend_from_slice(&id1);
        get13.extend_from_slice(&13u32.to_le_bytes());
        get13.push(0);
        let k13 = command(&get13, 32).unwrap();
        assert_eq!(k13.len(), 32);

        // 3. Encrypt "123456" with ACMEncryptDataEx mode 2 using salt=id1, delete ctx1 (testing gGone!), then store key 7 on ctx2!
        let mut del1 = request(0x02);
        del1.extend_from_slice(&id1);
        assert_eq!(command(&del1, 0), Ok(Vec::new()));

        let derived = passcode::hkdf_sha256_32(&k13, &id1, b"acm_transport");
        let iv = [0x7au8; 16];
        let (ct, tag) = passcode::aes256_gcm_seal_iv16(&derived, &iv, b"123456");
        let mut blob = vec![2u8];
        blob.extend_from_slice(&iv);
        blob.extend_from_slice(&ct);
        blob.extend_from_slice(&tag);

        let mut set7 = request(0x28);
        set7.extend_from_slice(&id2);
        set7.extend_from_slice(&7u32.to_le_bytes());
        set7.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        set7.extend_from_slice(&blob);
        assert_eq!(command(&set7, 0), Ok(Vec::new()));

        // Short GetData (<32 B payload = profiled) gets unwrapped "123456" and size=6!
        let mut get7_short_sz = request(0x29);
        get7_short_sz.extend_from_slice(&id2);
        get7_short_sz.extend_from_slice(&7u32.to_le_bytes());
        get7_short_sz.push(1);
        assert_eq!(command(&get7_short_sz, 4).unwrap(), 6u32.to_le_bytes());

        let mut get7_short = request(0x29);
        get7_short.extend_from_slice(&id2);
        get7_short.extend_from_slice(&7u32.to_le_bytes());
        get7_short.push(0);
        assert_eq!(command(&get7_short, 64).unwrap(), b"123456");

        // Long GetData (>=32 B payload = coreauthd) gets raw wrapped blob!
        let mut get7_long = request(0x29);
        get7_long.extend_from_slice(&id2);
        get7_long.extend_from_slice(&7u32.to_le_bytes());
        get7_long.extend_from_slice(&[0u8; 14]);
        assert_eq!(command(&get7_long, 64).unwrap(), blob);

        // 4. resolve_secret resolves 16-byte ACM handle id2 -> "123456", and change_secret sets passcode!
        let mut sbuf = [0u8; 32];
        sbuf[..16].copy_from_slice(&id2);
        let mut slen = 16;
        assert_eq!(resolve_secret(&mut sbuf, &mut slen), Ok(true));
        assert_eq!(&sbuf[..slen], b"123456");
        assert_eq!(passcode::change_secret(b"", &id2), Ok(()));
        assert_eq!(passcode::check_bytes(b"123456", false), Ok(()));

        // 5. VerifyPolicy: BiometricRatchetAuthentication satisfied, WithBiometrics type 3 not satisfied,
        //    DeviceOwnerAuthentication satisfied only after AddCredential(PassphraseEntered="123456").
        let verify = |ctx_id: &[u8; 16], pol: &[u8]| {
            let mut req = request(0x03);
            req.extend_from_slice(ctx_id);
            req.extend_from_slice(pol);
            req.push(0);
            command(&req, 532).unwrap()
        };
        let r_ratchet = verify(&[0; 16], b"BiometricRatchetAuthentication");
        assert_eq!((r_ratchet.len(), le32(&r_ratchet[0..4])), (532, 1));
        let r_bio = verify(&id2, b"DeviceOwnerAuthenticationWithBiometrics");
        assert_eq!((le32(&r_bio[0..4]), le32(&r_bio[4..8]), le32(&r_bio[8..12])), (0, 3, 1));
        let r_owner_before = verify(&id2, b"DeviceOwnerAuthentication");
        assert_eq!((le32(&r_owner_before[0..4]), le32(&r_owner_before[4..8])), (0, 1));

        // AddCredential(type 1) from userland must be refused.
        let mut fake_val = request(0x05);
        fake_val.extend_from_slice(&id2);
        fake_val.extend_from_slice(&1u32.to_le_bytes());
        fake_val.extend_from_slice(&[0u8; 28]);
        assert_eq!(command(&fake_val, 0), Err(ACM_ERR));

        // AddCredential(type 2, "123456") validates and satisfies DeviceOwnerAuthentication.
        let mut add_pw = request(0x05);
        add_pw.extend_from_slice(&id2);
        add_pw.extend_from_slice(&2u32.to_le_bytes());
        add_pw.extend_from_slice(&[0u8; 24]);
        add_pw.extend_from_slice(&6u32.to_le_bytes());
        add_pw.extend_from_slice(b"123456");
        assert_eq!(command(&add_pw, 0), Ok(Vec::new()));
        let r_owner_after = verify(&id2, b"DeviceOwnerAuthentication");
        assert_eq!((le32(&r_owner_after[0..4]), le32(&r_owner_after[4..8]), le32(&r_owner_after[8..12])), (1, 1, 1));

        passcode::set_mode_for_test(0);
        if !saved_root.as_bytes().is_empty() {
            crate::path::set_root(&saved_root);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
