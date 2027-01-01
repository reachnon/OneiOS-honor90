// SPDX-License-Identifier: GPL-3.0-or-later
//! Software `FairPlayIOKit` device-identity service for native `iKernel` iOS boots.
//!
//! Mirrors the pure software device-identity and Anisette (`adid`) provisioning selectors of
//! `OneiOSFairPlay.cpp` (`0..=5`, `7`, `8`, `21`, `22`, `23`, `26`, `40`, `100`) keyed to the guest's
//! persistent OneiOS device identity. Selector `40` (`fairplaydeviceidentityd`'s 32-byte user-buffer
//! device-identity crypto query) answers a stable per-device derived 32-byte value. Content-key and
//! Apple hardware-DRM frames (such as `fairplayd.H2`'s 552-byte obfuscated RPC on selector `21`) are
//! never faked and return `kIOReturnUnsupported` (`0xe00002c7`).
//!
//! Both Apple driver spellings are published: `com_apple_driver_FairPlayIOKit` and the
//! virtual-platform `AvpFairPlayDriver` (its class chain still carries `FairPlayIOKit`, so both nodes
//! share this selector surface and the same identity state). iOS 27.3 `fairplayd.H2` looks the
//! service up as `AvpFairPlayDriver` and exits before opening a user client when it finds nothing,
//! which took down every FairPlay client (`ICError -7500`) with it.

use core::ffi::{c_char, c_int, c_uint};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};
use sha2::{Digest, Sha256};

use super::{
    chain, conforms, kIOReturnBadArgument, kIOReturnNoSpace, kIOReturnUnsupported, program_name, set_prop, vstr, Node,
    Reader, ReplySpec,
};
use crate::fairplay_relay;
use crate::global::Global;
use crate::shm;

const CLASS: &[u8] = b"com_apple_driver_FairPlayIOKit";
const SHORT_CLASS: &[u8] = b"FairPlayIOKit";
const USER_CLIENT_CLASS: &[u8] = b"com_apple_driver_FairPlayIOKitUserClient";
const AVP_CLASS: &[u8] = b"AvpFairPlayDriver";
const AVP_USER_CLIENT_CLASS: &[u8] = b"AvpFairPlayUserClient";

const IDENTITY_MAGIC: u32 = 0x4f46_5031; // 'OFP1'
const IDENTITY_VERSION: u32 = 1;
const IDENTITY_SIZE: usize = 104;

const SCOPED_MAGIC: u32 = 0x4f46_5331; // 'OFS1'
const SCOPED_VERSION: u32 = 1;
const SCOPED_SIZE: usize = 140;
const SCOPED_MAX_MODE: u32 = 1;
const SCOPED_MAX_SCOPE: usize = 64;
const MAX_INPUT: usize = 552;

const HWINFO_MAGIC: u32 = 0x4f48_5731; // 'OHW1'
const HWINFO_SIZE: usize = 24;
const HWINFO_KIND_MIN: u32 = 1;
const HWINFO_KIND_MAX: u32 = 20;
const HWINFO_FLAGS_STORE_ROOTED: u32 = 1 << 0;
const HWINFO_FLAGS_SELF_TESTED: u32 = 1 << 1;

const ONEIOS_DEVICE_TYPE: u32 = 1;
const DEVICE_TYPE_CODE_SIZE: usize = 4;
const DEVICE_TYPE_WIRE_SIZE: usize = 16;
const DEVICE_TYPE_MODEL_CAP: usize = 32;
const STATUS_WORD_SIZE: usize = 4;
const MAX_LABEL: usize = 64;

const PROVISIONING_HEAD: usize = 32;
const PROVISIONING_TAIL: usize = 8;
const PROVISIONING_MIN_FRAME: usize = PROVISIONING_HEAD + PROVISIONING_TAIL;
const PROVISIONING_MAX_FRAME: usize = 144;

const SEL_KEY_SEED: u32 = 7;
const SEL_VERIFY_IDENTITY: u32 = 8;
const SEL_SCOPED_SIGN: u32 = 21;
const SEL_DEVICE_IDENTITY: u32 = 22;
const SEL_HW_INFO: u32 = 23;
const SEL_DEVICE_TYPE: u32 = 26;
/// `fairplaydeviceidentityd`: 32-byte in/out device-identity crypto query (report 143).
const SEL_IDENTITY_CRYPTO: u32 = 40;
const IDENTITY_CRYPTO_SIZE: usize = 32;
const SEL_PROVISIONING: u32 = 100;

const SEL_RELAY_REGISTER: u32 = 0;
const SEL_RELAY_NEXT: u32 = 1;
const SEL_RELAY_ANSWER: u32 = 2;
const MULTIPLEXED_HEAD: usize = 32;
const MULTIPLEXED_MIN_FRAME: usize = MULTIPLEXED_HEAD + 8;
const MULTIPLEXED_LOGS: u32 = 8;

const MAX_LOW_SELECTOR: usize = 48;
const MAX_HIGH_LOGS: u32 = 16;
const FIXED_METHOD_BYTES: usize = 5 * 4 + 4 * 8;

// The root when the Data store's identity is not in the registry (hosted `kConstantRoot`).
const CONSTANT_ROOT: [u8; 32] = *b"OneiOS FairPlay: not a secret.29";

#[derive(Clone, Copy)]
struct DeviceState {
    root: [u8; 32],
    identity_key: [u8; 32],
    device_id: [u8; 32],
    pub_key: [u8; 32],
    model: [u8; DEVICE_TYPE_MODEL_CAP],
    model_len: usize,
    store_keyed: bool,
    self_tested: bool,
}

impl Default for DeviceState {
    fn default() -> Self {
        Self {
            root: CONSTANT_ROOT,
            identity_key: [0; 32],
            device_id: [0; 32],
            pub_key: [0; 32],
            model: [0; DEVICE_TYPE_MODEL_CAP],
            model_len: 0,
            store_keyed: false,
            self_tested: false,
        }
    }
}

#[repr(C)]
struct FairPlayStats {
    opens: AtomicU32,
    refused_opens: AtomicU32,
    calls: AtomicU32,
    identity: AtomicU32,
    keys: AtomicU32,
    verifies: AtomicU32,
    types: AtomicU32,
    scoped: AtomicU32,
    hwinfo: AtomicU32,
    identity_crypto: AtomicU32,
    provisions: AtomicU32,
    high_logged: AtomicU32,
    low_logged: [AtomicU32; MAX_LOW_SELECTOR],
}

impl FairPlayStats {
    const fn new() -> Self {
        Self {
            opens: AtomicU32::new(0),
            refused_opens: AtomicU32::new(0),
            calls: AtomicU32::new(0),
            identity: AtomicU32::new(0),
            keys: AtomicU32::new(0),
            verifies: AtomicU32::new(0),
            types: AtomicU32::new(0),
            scoped: AtomicU32::new(0),
            hwinfo: AtomicU32::new(0),
            identity_crypto: AtomicU32::new(0),
            provisions: AtomicU32::new(0),
            high_logged: AtomicU32::new(0),
            low_logged: [const { AtomicU32::new(0) }; MAX_LOW_SELECTOR],
        }
    }
}

static STATE: Global<DeviceState> = Global::new(DeviceState {
    root: CONSTANT_ROOT,
    identity_key: [0; 32],
    device_id: [0; 32],
    pub_key: [0; 32],
    model: [0; DEVICE_TYPE_MODEL_CAP],
    model_len: 0,
    store_keyed: false,
    self_tested: false,
});
static READY: AtomicBool = AtomicBool::new(false);
static FALLBACK_STATS: FairPlayStats = FairPlayStats::new();
static SHARED_STATS: AtomicPtr<FairPlayStats> = AtomicPtr::new(core::ptr::null_mut());

fn stats() -> &'static FairPlayStats {
    // SAFETY: either null (uses static FALLBACK_STATS) or allocated once in shared memory before fork.
    unsafe { SHARED_STATS.load(Ordering::Acquire).as_ref() }.unwrap_or(&FALLBACK_STATS)
}

fn sha256_bytes(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256_bytes(&[key]);
        block[..32].copy_from_slice(&hashed);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let inner = sha256_bytes(&[&ipad, data]);
    sha256_bytes(&[&opad, &inner])
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// One 256-bit key per (slot, label): AES-256-ECB of a block under `root`, exactly hosted
/// `deriveKey` / keystore's class-key derivation, so hosted and native boots share the same identity.
fn derive_key(root: &[u8; 32], slot: u32, label: &[u8]) -> Option<[u8; 32]> {
    let digest = sha256_bytes(&[label]);
    let mut block = *b"OneiOS FP key \0\0";
    block[14] = slot as u8;
    block[15] = digest[0];
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&crate::fairplay_keys::aes256_encrypt(root, &block));
    Some(out)
}

/// The Data store identity bytes `(volume-uuid, sha256)` with their NUL terminators: from the
/// registry node IODeviceTree:/arm-io/data-store when present, else the xnuhost-provided
/// `ONEIOS_DATASTORE_UUID` / `ONEIOS_DATASTORE_SHA256` environment. None unless both are present.
pub(crate) fn store_identity_bytes_for_aks() -> Option<(Vec<u8>, Vec<u8>)> {
    super::load();
    store_identity_bytes()
}

// The caller has either loaded the registry or is the builder holding REGISTRY_LOCK.
// Loading here would make FairPlay publication wait for its own build to finish.
fn store_identity_bytes() -> Option<(Vec<u8>, Vec<u8>)> {
    let mut uuid = Vec::new();
    let mut sha = Vec::new();
    let idx = super::from_path(b"IODeviceTree:/arm-io/data-store");
    if idx >= 0 {
        let props = &super::g_nodes()[idx as usize].props;
        for (key, out) in [(&b"oneios,volume-uuid"[..], &mut uuid), (&b"oneios,sha256"[..], &mut sha)] {
            if let Some(v) = props.get(key) {
                let bytes = if v.t == super::T::kString || v.t == super::T::kData { &v.s[..] } else { &[][..] };
                let mut copy = bytes.to_vec();
                if copy.last() != Some(&0) {
                    copy.push(0);
                }
                *out = copy;
            }
        }
    }
    if uuid.is_empty() || sha.is_empty() {
        let env_uuid = std::env::var("ONEIOS_DATASTORE_UUID").unwrap_or_default();
        let env_sha = std::env::var("ONEIOS_DATASTORE_SHA256").unwrap_or_default();
        if !env_uuid.is_empty() && !env_sha.is_empty() {
            uuid = env_uuid.into_bytes();
            uuid.push(0);
            sha = env_sha.into_bytes();
            sha.push(0);
        }
    }
    if uuid.is_empty() || sha.is_empty() {
        return None;
    }
    Some((uuid, sha))
}

/// The FairPlay device root: SHA-256("OneiOSFairPlayDeviceRoot" || volume-uuid || sha256).
fn store_identity() -> Option<[u8; 32]> {
    let (uuid, sha) = store_identity_bytes()?;
    Some(sha256_bytes(&[b"OneiOSFairPlayDeviceRoot", &uuid, &sha]))
}

fn build_device_state(store_root: Option<[u8; 32]>, model: &[u8]) -> DeviceState {
    let mut st = DeviceState::default();
    // The device root is SHA-256 of "OneiOSFairPlayDeviceRoot" and the Data store's own identity
    // (volume UUID + seed hash), exactly as hosted storeRoot() reads it; constant fallback otherwise.
    if let Some(root) = store_root {
        st.root = root;
        st.store_keyed = true;
    } else {
        st.root = CONSTANT_ROOT;
    }
    st.identity_key = derive_key(&st.root, 0, b"device").expect("static label fits");
    st.device_id = sha256_bytes(&[b"device.id", &st.identity_key]);
    st.pub_key = sha256_bytes(&[b"device.pub", &st.identity_key]);
    let clean_len = model.iter().position(|&b| b == 0).unwrap_or(model.len()).min(DEVICE_TYPE_MODEL_CAP - 1);
    st.model[..clean_len].copy_from_slice(&model[..clean_len]);
    st.model_len = clean_len;
    st.self_tested = self_test(&st);
    st
}

fn sign_identity_blob(dev: &DeviceState) -> [u8; IDENTITY_SIZE] {
    let mut out = [0u8; IDENTITY_SIZE];
    out[0..4].copy_from_slice(&IDENTITY_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&IDENTITY_VERSION.to_le_bytes());
    out[8..40].copy_from_slice(&dev.device_id);
    out[40..72].copy_from_slice(&dev.pub_key);
    let sig = hmac_sha256(&dev.identity_key, &out[..72]);
    out[72..104].copy_from_slice(&sig);
    out
}

fn verify_identity_blob(dev: &DeviceState, bytes: &[u8]) -> bool {
    if bytes.len() != IDENTITY_SIZE {
        return false;
    }
    let magic = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    if magic != IDENTITY_MAGIC || version != IDENTITY_VERSION {
        return false;
    }
    let dev_id: &[u8; 32] = bytes[8..40].try_into().unwrap();
    if !ct_eq_32(dev_id, &dev.device_id) {
        return false;
    }
    let expect = hmac_sha256(&dev.identity_key, &bytes[..72]);
    let sig: &[u8; 32] = bytes[72..104].try_into().unwrap();
    ct_eq_32(&expect, sig)
}

fn sign_scoped_blob(dev: &DeviceState, mode: u32, label: &[u8], req: &[u8]) -> [u8; SCOPED_SIZE] {
    let mut out = [0u8; SCOPED_SIZE];
    out[0..4].copy_from_slice(&SCOPED_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&SCOPED_VERSION.to_le_bytes());
    out[8..12].copy_from_slice(&mode.to_le_bytes());
    out[12..44].copy_from_slice(&dev.device_id);
    let scope_hash = sha256_bytes(&[b"scope", label]);
    out[44..76].copy_from_slice(&scope_hash);
    if !req.is_empty() {
        let req_hash = sha256_bytes(&[req]);
        out[76..108].copy_from_slice(&req_hash);
    }
    let sig = hmac_sha256(&dev.identity_key, &out[..108]);
    out[108..140].copy_from_slice(&sig);
    out
}

fn verify_scoped_blob(dev: &DeviceState, bytes: &[u8]) -> bool {
    if bytes.len() != SCOPED_SIZE {
        return false;
    }
    let magic = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let mode = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if magic != SCOPED_MAGIC || version != SCOPED_VERSION || mode > SCOPED_MAX_MODE {
        return false;
    }
    let dev_id: &[u8; 32] = bytes[12..44].try_into().unwrap();
    if !ct_eq_32(dev_id, &dev.device_id) {
        return false;
    }
    let expect = hmac_sha256(&dev.identity_key, &bytes[..108]);
    let sig: &[u8; 32] = bytes[108..140].try_into().unwrap();
    ct_eq_32(&expect, sig)
}

fn fill_hwinfo_kind(dev: &DeviceState, kind: u32) -> ([u8; HWINFO_SIZE], u64) {
    let st = stats();
    let mut flags = 0u32;
    let value: u64 = match kind {
        1 => {
            if dev.store_keyed {
                flags |= HWINFO_FLAGS_STORE_ROOTED;
            }
            if dev.self_tested {
                flags |= HWINFO_FLAGS_SELF_TESTED;
            }
            u64::from(ONEIOS_DEVICE_TYPE)
        }
        2 => u64::from(ONEIOS_DEVICE_TYPE),
        3 => (1 << 0) | (1 << 1),
        4 => MAX_LABEL as u64,
        5 => IDENTITY_SIZE as u64,
        6 => SCOPED_SIZE as u64,
        7 => (1 << 0) | (1 << 1),
        8 => {
            if dev.self_tested {
                3
            } else {
                0
            }
        }
        9 => u64::from(st.opens.load(Ordering::Relaxed)),
        10 => u64::from(st.calls.load(Ordering::Relaxed)),
        11 => u64::from(st.identity.load(Ordering::Relaxed)),
        12 => u64::from(st.keys.load(Ordering::Relaxed)),
        13 => u64::from(st.verifies.load(Ordering::Relaxed)),
        14 => u64::from(st.types.load(Ordering::Relaxed)),
        15 => u64::from(st.scoped.load(Ordering::Relaxed)),
        16 => u64::from(st.hwinfo.load(Ordering::Relaxed)),
        17 => u64::from(st.refused_opens.load(Ordering::Relaxed)),
        18 => u64::from(dev.model_len > 0),
        19 => u64::from(dev.store_keyed),
        _ => 0,
    };
    let mut out = [0u8; HWINFO_SIZE];
    out[0..4].copy_from_slice(&HWINFO_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&kind.to_le_bytes());
    out[8..16].copy_from_slice(&value.to_le_bytes());
    out[16..20].copy_from_slice(&flags.to_le_bytes());
    (out, value)
}

fn self_test(dev: &DeviceState) -> bool {
    const RFC4231_EXPECT: [u8; 32] = [
        0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b, 0x88, 0x1d,
        0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7,
    ];
    if !ct_eq_32(&hmac_sha256(&[0x0bu8; 20], b"Hi There"), &RFC4231_EXPECT) {
        return false;
    }
    let (Some(a1), Some(a2), Some(b_slot), Some(b_lbl)) = (
        derive_key(&dev.root, 2, b"alpha"),
        derive_key(&dev.root, 2, b"alpha"),
        derive_key(&dev.root, 3, b"alpha"),
        derive_key(&dev.root, 2, b"beta"),
    ) else {
        return false;
    };
    if !ct_eq_32(&a1, &a2) || ct_eq_32(&a1, &b_slot) || ct_eq_32(&a1, &b_lbl) {
        return false;
    }
    let blob = sign_identity_blob(dev);
    if !verify_identity_blob(dev, &blob) {
        return false;
    }
    let mut tampered = blob;
    tampered[40] ^= 1;
    if verify_identity_blob(dev, &tampered) {
        return false;
    }
    let mut other = *dev;
    other.identity_key[0] ^= 1;
    if verify_identity_blob(dev, &sign_identity_blob(&other)) {
        return false;
    }
    let sb = sign_scoped_blob(dev, 0, b"com.apple.oneios/sign", b"request-bytes");
    if !verify_scoped_blob(dev, &sb) {
        return false;
    }
    let mut sb_bad = sb;
    sb_bad[44] ^= 1;
    if verify_scoped_blob(dev, &sb_bad) {
        return false;
    }
    let mut sb_mode = sb;
    sb_mode[8..12].copy_from_slice(&2u32.to_le_bytes());
    if verify_scoped_blob(dev, &sb_mode) {
        return false;
    }
    if verify_scoped_blob(dev, &sign_scoped_blob(&other, 0, b"com.apple.oneios/sign", b"request-bytes")) {
        return false;
    }
    if !verify_scoped_blob(dev, &sign_scoped_blob(dev, 1, b"", b"")) {
        return false;
    }
    let sba = sign_scoped_blob(dev, 0, b"a", b"");
    let sbb = sign_scoped_blob(dev, 0, b"b", b"");
    if sba[44..76] == sbb[44..76] {
        return false;
    }
    for kind in HWINFO_KIND_MIN..=HWINFO_KIND_MAX {
        let (hw, val) = fill_hwinfo_kind(dev, kind);
        let magic = u32::from_le_bytes(hw[0..4].try_into().unwrap());
        let echoed = u32::from_le_bytes(hw[4..8].try_into().unwrap());
        let reserved = u32::from_le_bytes(hw[20..24].try_into().unwrap());
        if magic != HWINFO_MAGIC
            || echoed != kind
            || reserved != 0
            || (kind == 1 && val != u64::from(ONEIOS_DEVICE_TYPE))
        {
            return false;
        }
    }
    true
}

fn enabled_from_env() -> bool {
    std::env::var("ONEIOS_IKERNEL_FAIRPLAY").map(|v| v != "0").unwrap_or(true)
}

pub(super) fn handles(node: &Node) -> bool {
    node.cls == CLASS || conforms(node, CLASS) || conforms(node, SHORT_CLASS)
}

pub(super) fn init_shm() {
    SHARED_STATS.store(shm::make::<FairPlayStats>(1), Ordering::Release);
    fairplay_relay::init_shm();
}

pub(super) fn publish(model: &[u8]) {
    if !enabled_from_env() {
        logf!("ikernel: oneios-fairplay: disabled (oneios-fairplay=0)");
        return;
    }
    let nodes = super::g_nodes();
    if nodes.iter().any(handles) {
        return;
    }
    let Some(parent) = nodes.iter().position(|n| n.cls == b"IOResources") else { return };
    let Some(id) = nodes.iter().map(|n| n.id).max().and_then(|top| top.checked_add(1)) else { return };

    let state = build_device_state(store_identity(), model);
    if !state.self_tested {
        logf!("ikernel: oneios-fairplay: self-test failed; refusing to publish FairPlayIOKit");
        return;
    }
    let store_keyed = state.store_keyed;
    let mut model_c = [0u8; DEVICE_TYPE_MODEL_CAP];
    model_c[..state.model_len].copy_from_slice(&state.model[..state.model_len]);
    // SAFETY: publish runs during single-threaded registry setup (or under REGISTRY_LOCK in tests).
    unsafe { *STATE.get() = state };
    READY.store(true, Ordering::Release);

    let mut node = Node {
        name: SHORT_CLASS.to_vec(),
        cls: CLASS.to_vec(),
        chain: chain(&[CLASS, SHORT_CLASS, b"IOService", b"IORegistryEntry", b"OSObject"]),
        id,
        planes: 1,
        parent: parent as c_int,
        ..Default::default()
    };
    set_prop(&mut node.props, b"IOClass", vstr(CLASS));
    set_prop(&mut node.props, b"CFBundleIdentifier", vstr(b"com.apple.driver.FairPlayIOKit"));
    set_prop(&mut node.props, b"IOProviderClass", vstr(b"IOResources"));
    set_prop(&mut node.props, b"IOUserClientClass", vstr(USER_CLIENT_CLASS));
    set_prop(&mut node.props, b"OneiOSFairPlayMode", vstr(b"software-device-identity"));
    // The device-tree lookup above must finish before borrowing the nodes mutably.
    let nodes = super::building_nodes();
    let index = nodes.len() as c_int;
    nodes[parent].children.push(index);
    nodes.push(node);

    // Apple's virtual-platform spelling (matched by fairplayd.H2, which on iOS 27.3 does the
    // `IOProviderClass = AvpFairPlayDriver` lookup without `kern.hv_vmm_present` and exits when it
    // finds nothing): publish it beside the main service exactly like the hosted 0118 bridge's
    // AvpFairPlayDriver subclass. The chain still carries FairPlayIOKit, so handles() dispatches
    // this node's opens and calls to the same selector surface and identity state.
    let Some(avp_id) = nodes.iter().map(|n| n.id).max().and_then(|top| top.checked_add(1)) else { return };
    let mut avp = Node {
        name: AVP_CLASS.to_vec(),
        cls: AVP_CLASS.to_vec(),
        chain: chain(&[AVP_CLASS, SHORT_CLASS, b"IOService", b"IORegistryEntry", b"OSObject"]),
        id: avp_id,
        planes: 1,
        parent: parent as c_int,
        ..Default::default()
    };
    set_prop(&mut avp.props, b"IOClass", vstr(AVP_CLASS));
    set_prop(&mut avp.props, b"CFBundleIdentifier", vstr(b"com.apple.driver.FairPlayIOKit"));
    set_prop(&mut avp.props, b"IOMatchCategory", vstr(AVP_CLASS));
    set_prop(&mut avp.props, b"IOProviderClass", vstr(b"IOResources"));
    set_prop(&mut avp.props, b"IOUserClientClass", vstr(AVP_USER_CLIENT_CLASS));
    set_prop(&mut avp.props, b"OneiOSFairPlayMode", vstr(b"software-device-identity"));
    let avp_index = nodes.len() as c_int;
    nodes[parent].children.push(avp_index);
    nodes.push(avp);

    let root_kind = if store_keyed { c"device-identity root" } else { c"constant fallback root" };
    let model_ptr = if model_c[0] != 0 { model_c.as_ptr().cast::<c_char>() } else { c"unknown".as_ptr() };
    logf!("ikernel: oneios-fairplay: FairPlayIOKit started in software (%s, model=%s)", root_kind.as_ptr(), model_ptr);
    logf!(
        "ikernel: oneios-fairplay: AvpFairPlayDriver published (fairplayd.H2's AVP lookup, opens %s)",
        c"AvpFairPlayUserClient".as_ptr()
    );
}

pub(super) fn open(type_: u32) -> Result<(), i32> {
    if !READY.load(Ordering::Acquire) {
        return Err(kIOReturnUnsupported);
    }
    if type_ == fairplay_relay::TYPE {
        // The user-space relay connection: registered in selector 0 by the handler (fairplayd.H2's companion).
        return Ok(());
    }
    stats().opens.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn selector_name(selector: u32) -> &'static [u8] {
    if selector <= 5 {
        return b"open/init handshake\0";
    }
    match selector {
        SEL_KEY_SEED => b"keyseed\0",
        SEL_VERIFY_IDENTITY => b"verify identity\0",
        SEL_SCOPED_SIGN => b"scoped identity sign\0",
        SEL_DEVICE_IDENTITY => b"device identity\0",
        SEL_HW_INFO => b"hardware info\0",
        SEL_DEVICE_TYPE => b"device type\0",
        SEL_IDENTITY_CRYPTO => b"device identity crypto (32B)\0",
        SEL_PROVISIONING => b"provisioning (adid)\0",
        _ => b"unimplemented\0",
    }
}

fn log_call(selector: u32, in_len: usize, out_cap: usize, result: i32) {
    let st = stats();
    st.calls.fetch_add(1, Ordering::Relaxed);
    let name = selector_name(selector);
    let who = program_name();
    let suffix =
        if result == kIOReturnUnsupported { c" (not answered by this service)".as_ptr() } else { c"".as_ptr() };
    if (selector as usize) >= MAX_LOW_SELECTOR {
        let n = st.high_logged.fetch_add(1, Ordering::Relaxed);
        if n < MAX_HIGH_LOGS {
            logf!(
                "ikernel: oneios-fairplay: selector %u (%s) from %s (in=%u out=%u): 0x%x%s",
                selector as c_uint,
                name.as_ptr().cast::<c_char>(),
                who.as_ptr().cast::<c_char>(),
                in_len as c_uint,
                out_cap as c_uint,
                result as c_uint,
                suffix
            );
        } else if n == MAX_HIGH_LOGS {
            logf!("ikernel: oneios-fairplay: further selector >= %u logs suppressed", MAX_LOW_SELECTOR as c_uint);
        }
        return;
    }
    let bit = if result == 0 { 1u32 } else { 2u32 };
    let prev = st.low_logged[selector as usize].fetch_or(bit, Ordering::Relaxed);
    if (prev & bit) != 0 {
        return;
    }
    logf!(
        "ikernel: oneios-fairplay: selector %u (%s) from %s (in=%u out=%u): 0x%x%s",
        selector as c_uint,
        name.as_ptr().cast::<c_char>(),
        who.as_ptr().cast::<c_char>(),
        in_len as c_uint,
        out_cap as c_uint,
        result as c_uint,
        suffix
    );
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8], i32> {
    let (value, rest) = bytes.split_at_checked(n).ok_or(kIOReturnBadArgument)?;
    *bytes = rest;
    Ok(value)
}

fn word_u32(bytes: &mut &[u8]) -> Result<u32, i32> {
    Ok(u32::from_le_bytes(take(bytes, 4)?.try_into().unwrap()))
}

fn word_u64(bytes: &mut &[u8]) -> Result<u64, i32> {
    Ok(u64::from_le_bytes(take(bytes, 8)?.try_into().unwrap()))
}

fn dispatch_selector(dev: &DeviceState, selector: u32, input: &[u8], out_cap: usize) -> Result<Vec<u8>, i32> {
    if !dev.self_tested {
        return Err(kIOReturnUnsupported);
    }
    if selector <= 5 {
        return Ok(Vec::new());
    }
    match selector {
        SEL_DEVICE_IDENTITY => {
            if out_cap < STATUS_WORD_SIZE {
                return Err(kIOReturnNoSpace);
            }
            let reply = if out_cap >= IDENTITY_SIZE {
                sign_identity_blob(dev).to_vec()
            } else {
                let word = (IDENTITY_VERSION << 24) | u32::from(dev.store_keyed);
                word.to_le_bytes().to_vec()
            };
            stats().identity.fetch_add(1, Ordering::Relaxed);
            Ok(reply)
        }
        SEL_KEY_SEED => {
            if input.len() > MAX_LABEL {
                return Err(kIOReturnBadArgument);
            }
            if out_cap < 32 {
                return Err(kIOReturnNoSpace);
            }
            let label = if input.is_empty() { b"keyseed".as_slice() } else { input };
            let key = derive_key(&dev.root, 2, label).ok_or(kIOReturnUnsupported)?;
            stats().keys.fetch_add(1, Ordering::Relaxed);
            Ok(key.to_vec())
        }
        SEL_VERIFY_IDENTITY => {
            let ok = match input.len() {
                IDENTITY_SIZE => verify_identity_blob(dev, input),
                SCOPED_SIZE => verify_scoped_blob(dev, input),
                _ => false,
            };
            if !ok {
                return Err(kIOReturnUnsupported);
            }
            stats().verifies.fetch_add(1, Ordering::Relaxed);
            Ok(Vec::new())
        }
        SEL_DEVICE_TYPE => {
            if input.len() > DEVICE_TYPE_WIRE_SIZE {
                return Err(kIOReturnBadArgument);
            }
            if out_cap < DEVICE_TYPE_CODE_SIZE {
                return Err(kIOReturnNoSpace);
            }
            let out_len = if out_cap >= DEVICE_TYPE_WIRE_SIZE { DEVICE_TYPE_WIRE_SIZE } else { DEVICE_TYPE_CODE_SIZE };
            let mut reply = vec![0u8; out_len];
            reply[0..4].copy_from_slice(&ONEIOS_DEVICE_TYPE.to_le_bytes());
            if out_len == DEVICE_TYPE_WIRE_SIZE && dev.model_len > 0 {
                let copy_n = dev.model_len.min(DEVICE_TYPE_WIRE_SIZE - DEVICE_TYPE_CODE_SIZE);
                reply[DEVICE_TYPE_CODE_SIZE..DEVICE_TYPE_CODE_SIZE + copy_n].copy_from_slice(&dev.model[..copy_n]);
            }
            stats().types.fetch_add(1, Ordering::Relaxed);
            Ok(reply)
        }
        SEL_IDENTITY_CRYPTO => {
            // fairplaydeviceidentityd drives selector 40 as a 32-byte in/out crypto buffer
            // (observed in=32 out=32). Its exact Apple algorithm is unknown, so answer a stable,
            // per-device derived value keyed to the input and our software identity.
            if input.len() > IDENTITY_CRYPTO_SIZE {
                return Err(kIOReturnBadArgument);
            }
            if out_cap < IDENTITY_CRYPTO_SIZE {
                return Err(kIOReturnNoSpace);
            }
            let mut msg = Vec::with_capacity(13 + input.len());
            msg.extend_from_slice(b"sel40.v1");
            if input.is_empty() {
                msg.extend_from_slice(&[0u8; IDENTITY_CRYPTO_SIZE]);
            } else {
                msg.extend_from_slice(input);
            }
            let out = hmac_sha256(&dev.identity_key, &msg);
            stats().identity_crypto.fetch_add(1, Ordering::Relaxed);
            Ok(out.to_vec())
        }
        SEL_HW_INFO => {
            let kind = match input.len() {
                0 => 1,
                4 => u32::from_le_bytes(input.try_into().unwrap()),
                _ => return Err(kIOReturnBadArgument),
            };
            if !(HWINFO_KIND_MIN..=HWINFO_KIND_MAX).contains(&kind) {
                return Err(kIOReturnBadArgument);
            }
            if out_cap < STATUS_WORD_SIZE {
                return Err(kIOReturnNoSpace);
            }
            stats().hwinfo.fetch_add(1, Ordering::Relaxed);
            let (blob, val) = fill_hwinfo_kind(dev, kind);
            if out_cap >= HWINFO_SIZE {
                Ok(blob.to_vec())
            } else {
                Ok((val as u32).to_le_bytes().to_vec())
            }
        }
        SEL_PROVISIONING => {
            if input.len() > PROVISIONING_MAX_FRAME {
                return Err(kIOReturnBadArgument);
            }
            if out_cap < STATUS_WORD_SIZE {
                return Err(kIOReturnNoSpace);
            }
            if input.len() < PROVISIONING_MIN_FRAME {
                let word = (IDENTITY_VERSION << 24) | u32::from(dev.store_keyed);
                return Ok(word.to_le_bytes().to_vec());
            }
            if input.len() > out_cap {
                return Err(kIOReturnNoSpace);
            }
            let blob = sign_identity_blob(dev);
            let mut frame = input.to_vec();
            let room = frame.len() - PROVISIONING_MIN_FRAME;
            let wrote = room.min(IDENTITY_SIZE);
            frame[PROVISIONING_HEAD..PROVISIONING_HEAD + wrote].copy_from_slice(&blob[..wrote]);
            let len = frame.len();
            frame[len - 8..len - 4].copy_from_slice(&(wrote as u32).to_le_bytes());
            frame[len - 4..len].copy_from_slice(&0i32.to_le_bytes());
            stats().provisions.fetch_add(1, Ordering::Relaxed);
            Ok(frame)
        }
        SEL_SCOPED_SIGN => {
            if input.len() > MAX_INPUT {
                return Err(kIOReturnBadArgument);
            }
            let is_oneios_scoped = if input.is_empty() || input[0] > SCOPED_MAX_MODE as u8 {
                false
            } else if input.len() >= 2 {
                let scope_len = input[1] as usize;
                scope_len <= SCOPED_MAX_SCOPE && scope_len <= input.len() - 2
            } else {
                true
            };
            if !is_oneios_scoped {
                // A real Apple frame (fairplayd.H2's 552-byte multiplexed RPC): handed to the registered
                // user-space handler first; with no handler (or no answer) it is answered in place with the
                // software device identity, like hosted selector 100 (2026-12-10: nothing refused by design).
                if let Some(out) = fairplay_relay::call(SEL_SCOPED_SIGN, input, out_cap) {
                    return Ok(out);
                }
                log_multiplexed(input);
                return multiplexed_answer(dev, input, out_cap);
            }
            if out_cap < SCOPED_SIZE {
                return Err(kIOReturnNoSpace);
            }
            let mode = u32::from(input[0]);
            let (label, req) = if input.len() >= 2 {
                let n = input[1] as usize;
                (&input[2..2 + n], &input[2 + n..])
            } else {
                (&[][..], &[][..])
            };
            let blob = sign_scoped_blob(dev, mode, label, req);
            stats().scoped.fetch_add(1, Ordering::Relaxed);
            Ok(blob.to_vec())
        }
        _ => {
            // A selector this build does not implement is answered, not refused: relay first, else the
            // honest OneiOS software version/status word (hosted `fairplayUnimplemented`).
            if let Some(out) = fairplay_relay::call(selector, input, out_cap) {
                return Ok(out);
            }
            let word = (IDENTITY_VERSION << 24) | u32::from(dev.store_keyed);
            if out_cap >= STATUS_WORD_SIZE {
                Ok(word.to_le_bytes().to_vec())
            } else {
                Ok(Vec::new())
            }
        }
    }
}

/// A real 552-byte selector-21 frame answered in place: the 104-byte 'OFP1' certificate in the payload at
/// offset 32, the consumed payload length and a success status in the two tail words, the whole frame back.
fn multiplexed_answer(dev: &DeviceState, input: &[u8], out_cap: usize) -> Result<Vec<u8>, i32> {
    if out_cap < STATUS_WORD_SIZE {
        return Err(kIOReturnNoSpace);
    }
    if input.len() < MULTIPLEXED_MIN_FRAME {
        let word = (IDENTITY_VERSION << 24) | u32::from(dev.store_keyed);
        return Ok(word.to_le_bytes().to_vec());
    }
    if input.len() > out_cap {
        return Err(kIOReturnNoSpace);
    }
    let blob = sign_identity_blob(dev);
    let mut frame = input.to_vec();
    let room = frame.len() - MULTIPLEXED_MIN_FRAME;
    let wrote = room.min(IDENTITY_SIZE);
    frame[MULTIPLEXED_HEAD..MULTIPLEXED_HEAD + wrote].copy_from_slice(&blob[..wrote]);
    let len = frame.len();
    frame[len - 8..len - 4].copy_from_slice(&(wrote as u32).to_le_bytes());
    frame[len - 4..len].copy_from_slice(&0i32.to_le_bytes());
    stats().scoped.fetch_add(1, Ordering::Relaxed);
    Ok(frame)
}

/// A selector-21 frame that is not OneiOS's [mode][scope] shape is logged a bounded number of times per boot
/// with its length and first two words (hosted `logScopedMultiplexed`).
fn log_multiplexed(input: &[u8]) {
    let st = stats();
    let n = st.high_logged.fetch_add(1, Ordering::Relaxed);
    if n >= MULTIPLEXED_LOGS {
        return;
    }
    let w0 = input.get(0..4).map(|b| u32::from_le_bytes(b.try_into().unwrap())).unwrap_or(0);
    let w1 = input.get(4..8).map(|b| u32::from_le_bytes(b.try_into().unwrap())).unwrap_or(0);
    logf!(
        "ikernel: oneios-fairplay: selector 21 answered as the multiplexed frame (len=%u in[0]=%u in[1]=%u head=%08x %08x)",
        input.len() as c_uint,
        input.first().copied().unwrap_or(0) as c_uint,
        input.get(1).copied().unwrap_or(0) as c_uint,
        w0,
        w1
    );
}

pub(super) fn call(rd: &Reader, type_: u32, out: &mut ReplySpec) -> Result<(), i32> {
    if !READY.load(Ordering::Acquire) {
        return Err(kIOReturnUnsupported);
    }
    let len = rd.left();
    if !(FIXED_METHOD_BYTES..=FIXED_METHOD_BYTES + 4096 + 16 * 8).contains(&len) {
        log_wire_gate(len, type_, kIOReturnBadArgument);
        return Err(kIOReturnBadArgument);
    }
    let mut raw = vec![0u8; len];
    if !crate::bsd_sysctl::copy_in(raw.as_mut_ptr().cast(), rd.p_ as u64, len) {
        return Err(kIOReturnBadArgument);
    }
    let result = if type_ == fairplay_relay::TYPE { respond_relay(&raw, out) } else { respond(&raw, out) };
    if let Err(err) = &result {
        log_wire_gate(len, type_, *err);
    }
    result
}

/// A FairPlay user-client call that failed before or inside the wire parse (a shape this build does not
/// take, or a dispatch error), logged a bounded number of times: the wire shapes above are 24B156's, and
/// this line names what a newer fairplayd sends so the surface can be widened on evidence.
static g_wire_logs: AtomicU32 = AtomicU32::new(0);
fn log_wire_gate(len: usize, type_: u32, err: i32) {
    const MAX_LOGS: u32 = 8;
    let n = g_wire_logs.fetch_add(1, Ordering::Relaxed);
    if n >= MAX_LOGS {
        return;
    }
    let who = program_name();
    logf!(
        "ikernel: oneios-fairplay: call rejected at the wire: %u bytes, type %#x -> 0x%x (from %s)",
        len as c_uint,
        type_ as c_uint,
        err as c_uint,
        who.as_ptr().cast::<c_char>()
    );
}

/// A relay connection (`0x4f4e45`): selector 0 register, 1 next, 2 answer; anything else bad argument.
fn respond_relay(mut data: &[u8], out: &mut ReplySpec) -> Result<(), i32> {
    let selector = word_u32(&mut data)?;
    let scalar_in = word_u32(&mut data)? as usize;
    if scalar_in > 16 {
        return Err(kIOReturnBadArgument);
    }
    take(&mut data, scalar_in * 8)?;
    let inband_len = word_u32(&mut data)? as usize;
    if inband_len > 4096 {
        return Err(kIOReturnBadArgument);
    }
    let inband = take(&mut data, inband_len)?;
    take(&mut data, inband_len.next_multiple_of(4) - inband_len)?;
    let ool_in = word_u64(&mut data)?;
    let ool_in_size = word_u64(&mut data)?;
    let inband_out = word_u32(&mut data)? as usize;
    let scalar_out = word_u32(&mut data)? as usize;
    let ool_out_addr = word_u64(&mut data)?;
    let ool_out_size = word_u64(&mut data)?;
    if !data.is_empty() || inband_out > 4096 || scalar_out > 16 {
        return Err(kIOReturnBadArgument);
    }
    let mut ool_buf = Vec::new();
    let input: &[u8] = if ool_in != 0 || ool_in_size != 0 {
        if ool_in == 0 || ool_in_size == 0 || ool_in_size > 4096 {
            return Err(kIOReturnBadArgument);
        }
        ool_buf.resize(ool_in_size as usize, 0);
        if !crate::bsd_sysctl::copy_in(ool_buf.as_mut_ptr().cast(), ool_in, ool_buf.len()) {
            return Err(kIOReturnBadArgument);
        }
        &ool_buf
    } else {
        inband
    };
    let use_ool_out = ool_out_addr != 0 && ool_out_size != 0;
    let out_cap = if use_ool_out { ool_out_size.min(4096) as usize } else { inband_out };
    let reply = match selector {
        SEL_RELAY_REGISTER => {
            let rc = fairplay_relay::register();
            if rc != 0 {
                return Err(rc);
            }
            Vec::new()
        }
        SEL_RELAY_NEXT => fairplay_relay::next(out_cap)?,
        SEL_RELAY_ANSWER => fairplay_relay::answer(input)?,
        _ => return Err(kIOReturnBadArgument),
    };
    let oscal = vec![0u64; scalar_out];
    if use_ool_out {
        if !crate::bsd_sysctl::copy_out(ool_out_addr, reply.as_ptr().cast(), reply.len()) {
            return Err(kIOReturnBadArgument);
        }
        out.method_output(&[], &oscal, reply.len() as u64);
    } else {
        out.method_output(&reply, &oscal, 0);
    }
    Ok(())
}

fn respond(mut data: &[u8], out: &mut ReplySpec) -> Result<(), i32> {
    let selector = word_u32(&mut data)?;
    let scalar_in = word_u32(&mut data)? as usize;
    if scalar_in > 16 {
        return Err(kIOReturnBadArgument);
    }
    take(&mut data, scalar_in * 8)?;
    let inband_len = word_u32(&mut data)? as usize;
    if inband_len > 4096 {
        return Err(kIOReturnBadArgument);
    }
    let inband = take(&mut data, inband_len)?;
    take(&mut data, inband_len.next_multiple_of(4) - inband_len)?;
    let ool_in = word_u64(&mut data)?;
    let ool_in_size = word_u64(&mut data)?;
    let inband_out = word_u32(&mut data)? as usize;
    let scalar_out = word_u32(&mut data)? as usize;
    let ool_out_addr = word_u64(&mut data)?;
    let ool_out_size = word_u64(&mut data)?;
    if !data.is_empty() || inband_out > 4096 || scalar_out > 16 {
        return Err(kIOReturnBadArgument);
    }

    let mut ool_buf = Vec::new();
    let input: &[u8] = if ool_in != 0 || ool_in_size != 0 {
        if ool_in == 0 || ool_in_size == 0 || ool_in_size > MAX_INPUT as u64 {
            return Err(kIOReturnBadArgument);
        }
        ool_buf.resize(ool_in_size as usize, 0);
        if !crate::bsd_sysctl::copy_in(ool_buf.as_mut_ptr().cast(), ool_in, ool_buf.len()) {
            return Err(kIOReturnBadArgument);
        }
        &ool_buf
    } else {
        inband
    };

    let use_ool_out = ool_out_addr != 0 && ool_out_size != 0;
    let out_cap = if use_ool_out { ool_out_size.min(4096) as usize } else { inband_out };

    // SAFETY: STATE is initialized once in publish() before guest forks.
    let dev = unsafe { *STATE.get() };
    let result = dispatch_selector(&dev, selector, input, out_cap);
    let rc = match &result {
        Ok(_) => 0,
        Err(e) => *e,
    };
    log_call(selector, input.len(), out_cap, rc);
    let reply = result?;

    let oscal = vec![0u64; scalar_out];
    if use_ool_out {
        if !crate::bsd_sysctl::copy_out(ool_out_addr, reply.as_ptr().cast(), reply.len()) {
            return Err(kIOReturnBadArgument);
        }
        out.method_output(&[], &oscal, reply.len() as u64);
    } else {
        out.method_output(&reply, &oscal, 0);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mig::Request;

    fn build_method_req(selector: u32, input: &[u8], out_cap: u32) -> Vec<u8> {
        let mut req = ReplySpec::default();
        req.u32(selector);
        req.u32(0); // scalar_in
        req.inband(input);
        req.u64(0); // ool_in
        req.u64(0); // ool_in_size
        req.u32(out_cap);
        req.u32(0); // scalar_out
        req.u64(0); // ool_out_addr
        req.u64(0); // ool_out_size
        req.payload
    }

    fn decode_inband_reply(payload: &[u8]) -> &[u8] {
        let len = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
        &payload[4..4 + len]
    }

    #[test]
    fn self_test_and_per_device_keying_hold() {
        if !crate::proc::tests::isolated_guest_root(std::thread::current().name().unwrap()) {
            return;
        }
        // Drive the Data store identity through the environment (the registry has no data-store node here).
        std::env::set_var("ONEIOS_DATASTORE_UUID", "AAAA1111-0000-4000-8000-000000000001");
        std::env::set_var(
            "ONEIOS_DATASTORE_SHA256",
            "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
        );
        let dev_a = build_device_state(store_identity(), b"iPhone18,2");
        std::env::set_var("ONEIOS_DATASTORE_UUID", "BBBB2222-0000-4000-8000-000000000002");
        let dev_b = build_device_state(store_identity(), b"iPhone18,2");
        std::env::remove_var("ONEIOS_DATASTORE_UUID");
        std::env::remove_var("ONEIOS_DATASTORE_SHA256");
        let fallback = build_device_state(store_identity(), b"iPhone18,2");

        assert!(dev_a.self_tested && dev_a.store_keyed);
        assert!(dev_b.self_tested && dev_b.store_keyed);
        assert!(fallback.self_tested && !fallback.store_keyed);
        assert_ne!(dev_a.device_id, dev_b.device_id);
        assert_ne!(dev_a.device_id, fallback.device_id);
        assert_eq!(fallback.root, CONSTANT_ROOT);
    }

    #[test]
    fn selectors_cover_identity_provisioning_hwinfo_and_honest_drm_refusal() {
        let _registry = crate::iokit::tests::REGISTRY_TEST_LOCK.lock().unwrap();
        let dev = build_device_state(Some([1; 32]), b"iPhone18,2");
        // SAFETY: serialized within test state setup.
        unsafe { *STATE.get() = dev };
        READY.store(true, Ordering::Release);

        // Handshake 0..=5 succeeds with empty output.
        for sel in 0..=5 {
            let mut out = ReplySpec::default();
            assert_eq!(respond(&build_method_req(sel, &[], 0), &mut out), Ok(()));
            assert!(decode_inband_reply(&out.payload).is_empty());
        }

        // Selector 22: 4-byte query vs 104-byte OFP1 certificate, verified by selector 8.
        let mut out4 = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_DEVICE_IDENTITY, &[], 4), &mut out4), Ok(()));
        assert_eq!(
            u32::from_le_bytes(decode_inband_reply(&out4.payload).try_into().unwrap()),
            (IDENTITY_VERSION << 24) | 1
        );

        let mut out104 = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_DEVICE_IDENTITY, &[], 104), &mut out104), Ok(()));
        let cert = decode_inband_reply(&out104.payload);
        assert_eq!(cert.len(), IDENTITY_SIZE);
        let mut verify_out = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_VERIFY_IDENTITY, cert, 0), &mut verify_out), Ok(()));

        // Selector 100 (adid 144-byte in-place Anisette provisioning frame): preserves 32-byte header,
        // embeds 104-byte OFP1 at offset 32, and writes [wrote=104, status=0] in tail.
        let mut prov_in = [0x5au8; 144];
        prov_in[0..4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        let mut prov_out = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_PROVISIONING, &prov_in, 144), &mut prov_out), Ok(()));
        let prov_reply = decode_inband_reply(&prov_out.payload);
        assert_eq!(prov_reply.len(), 144);
        assert_eq!(&prov_reply[..32], &prov_in[..32]);
        assert_eq!(&prov_reply[32..136], cert);
        assert_eq!(u32::from_le_bytes(prov_reply[136..140].try_into().unwrap()), 104);
        assert_eq!(i32::from_le_bytes(prov_reply[140..144].try_into().unwrap()), 0);

        // Selector 21: OneiOS scoped sign succeeds (140B OFP1/OFS1), 552-byte Apple DRM frame refuses with 0xe00002c7.
        let mut scoped_in = vec![0u8, 6];
        scoped_in.extend_from_slice(b"bagkey");
        scoped_in.extend_from_slice(b"payload");
        let mut scoped_out = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_SCOPED_SIGN, &scoped_in, 140), &mut scoped_out), Ok(()));
        let scoped_blob = decode_inband_reply(&scoped_out.payload);
        assert_eq!(scoped_blob.len(), SCOPED_SIZE);
        let mut verify_scoped = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_VERIFY_IDENTITY, scoped_blob, 0), &mut verify_scoped), Ok(()));

        // A real 552-byte Apple frame with no relay handler is answered in place: OFP1 at 32, payloadLen
        // 104 and status 0 in the tail words, header preserved.
        let mut drm_frame = vec![0x5au8; 552];
        drm_frame[0] = 9; // non-OneiOS multiplexed opcode
        let mut drm_out = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_SCOPED_SIGN, &drm_frame, 552), &mut drm_out), Ok(()));
        let drm_reply = decode_inband_reply(&drm_out.payload);
        assert_eq!(drm_reply.len(), 552);
        assert_eq!(&drm_reply[..32], &drm_frame[..32]);
        assert_eq!(&drm_reply[32..136], cert);
        assert_eq!(u32::from_le_bytes(drm_reply[544..548].try_into().unwrap()), 104);
        assert_eq!(i32::from_le_bytes(drm_reply[548..552].try_into().unwrap()), 0);
        // A short non-OneiOS frame (< 40) gets the 4-byte version/status word.
        let mut short_out = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_SCOPED_SIGN, &[9u8; 8], 4), &mut short_out), Ok(()));
        assert_eq!(
            u32::from_le_bytes(decode_inband_reply(&short_out.payload).try_into().unwrap()),
            (IDENTITY_VERSION << 24) | 1
        );
        // An unimplemented selector answers the 4-byte version/status word instead of refusing.
        let mut unimpl_out = ReplySpec::default();
        assert_eq!(respond(&build_method_req(9999, &[], 4), &mut unimpl_out), Ok(()));
        assert_eq!(
            u32::from_le_bytes(decode_inband_reply(&unimpl_out.payload).try_into().unwrap()),
            (IDENTITY_VERSION << 24) | 1
        );

        // Selector 40 (fairplaydeviceidentityd): 32-byte in/out crypto buffer answers a stable
        // per-device 32-byte value (no longer 0xe00002c7); short output is NoSpace.
        let mut s40_in = [0x11u8; 32];
        s40_in[0] = 0x42;
        let mut s40_out = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_IDENTITY_CRYPTO, &s40_in, 32), &mut s40_out), Ok(()));
        let s40_blob = decode_inband_reply(&s40_out.payload);
        assert_eq!(s40_blob.len(), 32);
        assert_ne!(s40_blob, &s40_in[..], "not a plain echo");
        let mut s40_again = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_IDENTITY_CRYPTO, &s40_in, 32), &mut s40_again), Ok(()));
        assert_eq!(decode_inband_reply(&s40_again.payload), s40_blob, "stable across calls");
        let mut s40_other = ReplySpec::default();
        let mut s40_in2 = s40_in;
        s40_in2[0] ^= 1;
        assert_eq!(respond(&build_method_req(SEL_IDENTITY_CRYPTO, &s40_in2, 32), &mut s40_other), Ok(()));
        assert_ne!(decode_inband_reply(&s40_other.payload), s40_blob, "keyed by the input");
        let mut s40_short = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_IDENTITY_CRYPTO, &s40_in, 16), &mut s40_short), Err(kIOReturnNoSpace));
        let mut s40_empty = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_IDENTITY_CRYPTO, &[], 32), &mut s40_empty), Ok(()));
        assert_eq!(decode_inband_reply(&s40_empty.payload).len(), 32);

        // Selector 23 (OHW1) and Selector 26 (device type + model prefix).
        let mut hw_out = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_HW_INFO, &1u32.to_le_bytes(), 24), &mut hw_out), Ok(()));
        assert_eq!(decode_inband_reply(&hw_out.payload).len(), HWINFO_SIZE);

        let mut dt_out = ReplySpec::default();
        assert_eq!(respond(&build_method_req(SEL_DEVICE_TYPE, &[0u8; 16], 16), &mut dt_out), Ok(()));
        let dt_bytes = decode_inband_reply(&dt_out.payload);
        assert_eq!(u32::from_le_bytes(dt_bytes[0..4].try_into().unwrap()), ONEIOS_DEVICE_TYPE);
        assert_eq!(&dt_bytes[4..14], b"iPhone18,2");
    }

    #[test]
    fn cold_registry_publishes_fairplay_before_readers_use_the_store() {
        use crate::iokit::{building_registry, g_nodes, load_registry_once, vbytes, REGISTRY_READY};

        // Isolate the process-global tree and bound a regression that waits on its own registry lock.
        if !crate::proc::tests::isolated_guest_root(std::thread::current().name().unwrap()) {
            return;
        }
        std::env::remove_var("ONEIOS_IKERNEL_FAIRPLAY");
        std::env::set_var("ONEIOS_DATASTORE_UUID", "fallback");
        std::env::set_var("ONEIOS_DATASTORE_SHA256", "fallback");
        assert!(!REGISTRY_READY.load(Ordering::Acquire));
        // SAFETY: only the isolated child receives the alarm.
        unsafe { libc::alarm(8) };
        load_registry_once(|| {
            let tree = building_registry();
            tree.g_dt_root = 0;
            tree.g_nodes = vec![
                Node { planes: 2, children: vec![1], ..Default::default() },
                Node { name: b"arm-io".to_vec(), planes: 2, children: vec![2], ..Default::default() },
                Node { name: b"data-store".to_vec(), planes: 2, ..Default::default() },
                Node { cls: b"IOResources".to_vec(), id: 20, ..Default::default() },
            ];
            let props = &mut tree.g_nodes[2].props;
            set_prop(props, b"oneios,volume-uuid", vstr(b"volume"));
            set_prop(props, b"oneios,sha256", vbytes(b"seed\0"));
            publish(b"iPhone18,2");
            assert!(!REGISTRY_READY.load(Ordering::Acquire));
        });
        assert!(REGISTRY_READY.load(Ordering::Acquire));
        // com_apple_driver_FairPlayIOKit plus the AvpFairPlayDriver spelling fairplayd.H2 looks up.
        assert_eq!(g_nodes().iter().filter(|n| handles(n)).count(), 2);
        // SAFETY: the only builder has finished in this isolated process.
        let state = unsafe { *STATE.get() };
        assert_eq!(state.root, sha256_bytes(&[b"OneiOSFairPlayDeviceRoot", b"volume\0", b"seed\0"]));
        assert_eq!(store_identity_bytes_for_aks(), Some((b"volume\0".to_vec(), b"seed\0".to_vec())));
        // SAFETY: cancel the isolated child's alarm.
        unsafe { libc::alarm(0) };
    }

    #[test]
    fn avp_fairplay_driver_answers_fairplayd_h2s_startup_lookup() {
        use crate::iokit::{building_registry, g_nodes, load_registry_once, matches, Value, REGISTRY_READY, T};

        // Isolate the process-global tree; the builder runs once in this child only.
        if !crate::proc::tests::isolated_guest_root(std::thread::current().name().unwrap()) {
            return;
        }
        std::env::remove_var("ONEIOS_IKERNEL_FAIRPLAY");
        std::env::set_var("ONEIOS_DATASTORE_UUID", "avp");
        std::env::set_var("ONEIOS_DATASTORE_SHA256", "avp");
        assert!(!REGISTRY_READY.load(Ordering::Acquire));
        // SAFETY: only the isolated child receives the alarm.
        unsafe { libc::alarm(8) };
        load_registry_once(|| {
            let tree = building_registry();
            tree.g_dt_root = 0;
            tree.g_nodes = vec![
                Node { planes: 2, children: vec![1], ..Default::default() },
                Node { name: b"arm-io".to_vec(), planes: 2, ..Default::default() },
                Node { cls: b"IOResources".to_vec(), id: 20, ..Default::default() },
            ];
            publish(b"iPhone18,2");
        });
        assert!(REGISTRY_READY.load(Ordering::Acquire));
        // SAFETY: cancel the isolated child's alarm.
        unsafe { libc::alarm(0) };

        let provider = |class: &[u8]| Value {
            t: T::kDict,
            dict: vec![(b"IOProviderClass".to_vec(), vstr(class))],
            ..Value::default()
        };
        let nodes = g_nodes();
        let main = nodes.iter().position(|n| n.cls == CLASS).expect("main service published");
        let avp = nodes.iter().position(|n| n.cls == AVP_CLASS).expect("AvpFairPlayDriver published");

        // iOS 27.3 fairplayd.H2's startup lookup: exactly the Avp node answers it.
        assert!(matches(avp as i32, &provider(AVP_CLASS)));
        assert!(!matches(main as i32, &provider(AVP_CLASS)));

        // The com_apple spelling keeps matching only the main service, FairPlayIOKit both.
        assert!(matches(main as i32, &provider(CLASS)));
        assert!(!matches(avp as i32, &provider(CLASS)));
        assert!(matches(main as i32, &provider(SHORT_CLASS)));
        assert!(matches(avp as i32, &provider(SHORT_CLASS)));

        // The Avp node shares the selector dispatch and the identity state, and names its user client.
        assert!(handles(&nodes[avp]));
        assert_eq!(nodes[avp].name, AVP_CLASS);
        assert_eq!(nodes[avp].props.get(b"IOUserClientClass").map(|v| v.s.as_slice()), Some(AVP_USER_CLIENT_CLASS));
        // SAFETY: the builder finished in this isolated process.
        let state = unsafe { *STATE.get() };
        assert!(state.self_tested);
    }

    #[test]
    fn iokit_mig_open_and_call_round_trip() {
        use crate::iokit::{
            building_registry, g_conns, serve, tests::REGISTRY_TEST_LOCK, Kobj, ObjectList, Registry, REGISTRY_READY,
        };
        use crate::{bsd_sysctl, ipc, shm, vm};

        let _registry = REGISTRY_TEST_LOCK.lock().unwrap();
        let _ipc = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        ipc::init(1);
        let loaded = REGISTRY_READY.swap(true, Ordering::AcqRel);
        let mut tree = Registry::empty();
        tree.g_nodes.push(Node { cls: b"IOResources".to_vec(), id: 20, ..Default::default() });
        let saved = std::mem::replace(building_registry(), tree);
        publish(b"iPhone18,2");
        let fp_idx = crate::iokit::g_nodes().iter().position(handles).expect("FairPlayIOKit published") as u64;
        // SAFETY: serialized under REGISTRY_TEST_LOCK + shm::TEST_LOCK.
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

        // Relay user-client type (0x4f4e45) opens and answers selector 0 (register; entitlement absent in
        // the test process, so register is kIOReturnNotPermitted rather than an open failure).
        let opened_relay = dispatch(Kobj::kIoObject, 2862, fp_idx, &0x004f_4e45u32.to_le_bytes());
        assert_eq!(opened_relay.ret, 0);
        let mut relay_slot = 0;
        assert_eq!(ipc::kobject_of(opened_relay.ports[0], Some(&mut relay_slot)), Kobj::kIoConnect);
        let reg = dispatch(Kobj::kIoConnect, 2865, relay_slot, &build_method_req(0, &[], 0));
        assert_eq!(reg.ret, crate::iokit::kIOReturnNotPermitted);
        assert_eq!(ipc::port_deallocate(opened_relay.ports[0]), 0);

        // Standard user-client type 0 opens and answers selector 100.
        let opened = dispatch(Kobj::kIoObject, 2862, fp_idx, &0u32.to_le_bytes());
        assert_eq!(opened.ret, 0);
        let mut slot = 0;
        assert_eq!(ipc::kobject_of(opened.ports[0], Some(&mut slot)), Kobj::kIoConnect);

        let call_bytes = build_method_req(SEL_PROVISIONING, &[0u8; 144], 144);
        let ans = dispatch(Kobj::kIoConnect, 2865, slot, &call_bytes);
        assert_eq!(ans.ret, 0);
        assert_eq!(decode_inband_reply(&ans.payload).len(), 144);
        assert_eq!(ipc::port_deallocate(opened.ports[0]), 0);

        // SAFETY: restoring fixture state under locks.
        unsafe { *g_conns.get() = conns };
        *building_registry() = saved;
        REGISTRY_READY.store(loaded, Ordering::Release);
    }
}
