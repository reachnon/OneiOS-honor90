//! `oneios-tool sapd nac-fetch --out DIR [--ipsw URL|FILE] [--key-cache DIR]`:
//! extract the pinned macOS 27.0.1 (`26A434`) arm64e `AppleAccount` Mach-O
//! (`/System/Library/PrivateFrameworks/AppleAccount.framework/Versions/A/AppleAccount`,
//! exact size `4,771,992` bytes, SHA-256 `3ce4f8abcfadbd1728983b7f55b23098ef2ac14a3ea6f821d43e47dd79bbd145`)
//! directly from Apple's `UniversalMac_27.0.1_26A434_Restore.ipsw` over HTTP Range
//! (or a local IPSW file) without downloading the full multi-gigabyte archive,
//! and atomically install it at `<out>/AppleAccount_26A434` (mode 0600).
//!
//! No Apple binary is ever committed or shipped. When `<out>/AppleAccount_26A434`
//! already exists with the pinned size and SHA-256, this command succeeds
//! immediately with zero network traffic.
//!
//! Reference design & format details credited to `WindySha/iOSStore@9883225`
//! (MIT license: `sap_archive`, `sap_aea`, `apfs`, `decmpfs`, `lzbitmap`,
//! `lzfse`, `dyld_cache`, `sap_system_os`, `dyld_export`), built on OneiOS's
//! `oneios_image` HTTP Range transport (`transfer::Source`), ZIP64 directory
//! reader (`remotezip::RemoteZip`), and HPKE FCS key unwrapper
//! (`aea_decrypt::unwrap_key`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Context, Result};
use oneios_common::bytes::{u16_le, u32_le, u64_le};
use oneios_common::{sha256_file, sha256_hex};
use oneios_image::aea_decrypt::unwrap_key;
use oneios_image::remotezip::RemoteZip;
use oneios_image::transfer::Source;

// ---------------------------------------------------------------------------
// Pinned macOS 27.0.1 (26A434) restore + AppleAccount coordinates
// ---------------------------------------------------------------------------

/// macOS build the arm64e `AppleAccount` Mach-O is extracted from.
pub const APPLE_ACCOUNT_BUILD: &str = "26A434";
/// Installed cache file name inside `--out`.
pub const APPLE_ACCOUNT_CACHE_NAME: &str = "AppleAccount_26A434";
/// Mach-O install path inside the split arm64e dyld shared cache.
pub const APPLE_ACCOUNT_IMAGE_PATH: &str =
    "/System/Library/PrivateFrameworks/AppleAccount.framework/Versions/A/AppleAccount";
/// Exact pinned size of the exported arm64e `AppleAccount` Mach-O (`4,771,992` B).
pub const APPLE_ACCOUNT_SIZE: u64 = 4_771_992;
/// Exact pinned SHA-256 of the exported arm64e `AppleAccount` Mach-O.
pub const APPLE_ACCOUNT_SHA256: &str = "3ce4f8abcfadbd1728983b7f55b23098ef2ac14a3ea6f821d43e47dd79bbd145";
/// Default public Apple CDN URL for `UniversalMac_27.0.1_26A434_Restore.ipsw`.
pub const IPSW_URL: &str =
    "https://updates.cdn-apple.com/2026FallFCS/59241290-5d51-4ca8-9df4-31624b9a4eac/UniversalMac_27.0.1_26A434_Restore.ipsw";
/// Pinned SystemOS cryptex AEA member inside the restore IPSW.
pub const SYSTEM_OS_MEMBER: &str = "043-70701-651.dmg.aea";
/// Pinned encrypted size of `043-70701-651.dmg.aea`.
pub const SYSTEM_OS_ENCRYPTED_SIZE: u64 = 2_415_919_104;
/// Pinned decrypted APFS image size of the SystemOS cryptex.
pub const SYSTEM_OS_PLAIN_SIZE: u64 = 2_879_389_696;
/// Path of the primary arm64e dyld shared cache inside the SystemOS APFS volume.
pub const ARM64E_CACHE_PATH: &str = "/System/Library/dyld/dyld_shared_cache_arm64e";

const MAX_FCS_KEY_SIZE: u64 = 64 << 10;

// ---------------------------------------------------------------------------
// CLI options, usage, parsing, verification, and top-level entry point
// ---------------------------------------------------------------------------

/// Parsed CLI options for `oneios-tool sapd nac-fetch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opts {
    /// Destination directory where `AppleAccount_26A434` is installed.
    pub out: PathBuf,
    /// Optional IPSW URL or local file path overriding the default pinned Apple CDN URL.
    pub ipsw: Option<String>,
    /// Optional directory for caching Apple's FCS P-256 private key PEM (mode 0600).
    pub key_cache: Option<PathBuf>,
}

/// Usage text printed by `--help` or invalid command lines.
pub fn usage() -> &'static str {
    "usage: oneios-tool sapd nac-fetch --out DIR [--ipsw URL|FILE] [--key-cache DIR]\n\
     \x20 --out DIR         directory to install AppleAccount_26A434 (mode 0600)\n\
     \x20 --ipsw URL|FILE   override the default UniversalMac_27.0.1_26A434_Restore.ipsw URL\n\
     \x20 --key-cache DIR   cache Apple's WKMS FCS P-256 key PEM in DIR"
}

/// Parse `--out DIR [--ipsw URL|FILE] [--key-cache DIR]`.
pub fn parse(args: &[String]) -> std::result::Result<Opts, String> {
    let mut out: Option<PathBuf> = None;
    let mut ipsw: Option<String> = None;
    let mut key_cache: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                let value = args.get(i + 1).ok_or("--out needs a directory")?;
                if value.is_empty() {
                    return Err("--out needs a directory".to_string());
                }
                out = Some(PathBuf::from(value));
                i += 2;
            }
            "--ipsw" => {
                let value = args.get(i + 1).ok_or("--ipsw needs a URL or file path")?;
                if value.is_empty() {
                    return Err("--ipsw needs a URL or file path".to_string());
                }
                ipsw = Some(value.clone());
                i += 2;
            }
            "--key-cache" => {
                let value = args.get(i + 1).ok_or("--key-cache needs a directory")?;
                if value.is_empty() {
                    return Err("--key-cache needs a directory".to_string());
                }
                key_cache = Some(PathBuf::from(value));
                i += 2;
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let out = out.ok_or("--out DIR is required")?;
    Ok(Opts { out, ipsw, key_cache })
}

/// Verify in-memory bytes against the pinned arm64e `AppleAccount` size and SHA-256.
pub fn verify_appleaccount(data: &[u8]) -> Result<String> {
    verify_bytes_pin(data, APPLE_ACCOUNT_SIZE, APPLE_ACCOUNT_SHA256)
}

pub(crate) fn verify_bytes_pin(data: &[u8], expected_size: u64, expected_sha256: &str) -> Result<String> {
    if data.len() as u64 != expected_size {
        bail!("AppleAccount has size {}, expected {expected_size}", data.len());
    }
    let digest = sha256_hex(data);
    if digest != expected_sha256 {
        bail!("AppleAccount SHA-256 mismatch: got {digest}, expected {expected_sha256}");
    }
    Ok(digest)
}

/// Check whether `path` is already a verified regular file matching `(expected_size, expected_sha256)`.
/// Returns `Ok(true)` on a verified cache hit, `Ok(false)` if absent, and `Err` if present but tampered
/// or not a regular file.
pub(crate) fn check_cached_pin(path: &Path, expected_size: u64, expected_sha256: &str) -> Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
    };
    if !meta.file_type().is_file() {
        bail!("{} exists and is not a regular file", path.display());
    }
    if meta.len() != expected_size {
        bail!("{} has size {}, expected {expected_size}", path.display(), meta.len());
    }
    let (size, digest) = sha256_file(path).with_context(|| format!("hash {}", path.display()))?;
    if size != expected_size || digest != expected_sha256 {
        bail!("{} failed SHA-256 verification (got {digest}, expected {expected_sha256})", path.display());
    }
    Ok(true)
}

/// Atomically install `data` at `dest` with mode `0600` (owner read/write only).
pub(crate) fn install_atomic_0600(dest: &Path, data: &[u8]) -> Result<()> {
    let parent = dest.parent().ok_or_else(|| anyhow!("{} has no parent directory", dest.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    let name = dest.file_name().and_then(|n| n.to_str()).unwrap_or(APPLE_ACCOUNT_CACHE_NAME);
    let tmp = parent.join(format!(".{name}.tmp.{}", std::process::id()));
    let write_res = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 {}", tmp.display()))?;
        file.write_all(data).with_context(|| format!("write {}", tmp.display()))?;
        file.sync_data().with_context(|| format!("sync {}", tmp.display()))?;
        drop(file);
        fs::rename(&tmp, dest).with_context(|| format!("rename {} -> {}", tmp.display(), dest.display()))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

/// Fetch and extract the pinned arm64e `AppleAccount` Mach-O into `<out>/AppleAccount_26A434`.
/// Returns immediately with zero network traffic when the verified file is already present.
pub fn fetch(opts: &Opts) -> Result<PathBuf> {
    fetch_with_pin(opts, APPLE_ACCOUNT_SIZE, APPLE_ACCOUNT_SHA256)
}

pub(crate) fn fetch_with_pin(opts: &Opts, expected_size: u64, expected_sha256: &str) -> Result<PathBuf> {
    let dest = opts.out.join(APPLE_ACCOUNT_CACHE_NAME);
    match check_cached_pin(&dest, expected_size, expected_sha256) {
        Ok(true) => {
            eprintln!("nac-fetch: verified cache hit at {}", dest.display());
            return Ok(dest);
        }
        Ok(false) => {}
        Err(err) => {
            let meta = fs::symlink_metadata(&dest);
            if meta.is_ok_and(|m| !m.file_type().is_file()) {
                return Err(err);
            }
            eprintln!("nac-fetch: existing {} failed verification ({err:#}); refusing cached copy", dest.display());
            return Err(err.context("cached AppleAccount failed integrity check"));
        }
    }

    let spec = opts.ipsw.as_deref().unwrap_or(IPSW_URL);
    eprintln!("nac-fetch: opening restore image {spec}");
    let zip = RemoteZip::open(spec).map_err(|e| anyhow!("open IPSW {spec}: {e}"))?;
    let entry = locate_pinned_entry(&zip, SYSTEM_OS_MEMBER, SYSTEM_OS_ENCRYPTED_SIZE)?;
    let remote: Arc<dyn RandomAccess> = Arc::new(WindowedSource::new(zip.source));

    eprintln!("nac-fetch: opening SystemOS AEA ({SYSTEM_OS_MEMBER}, {} bytes)", entry.size);
    let aea = AeaReader::open(remote, entry, opts.key_cache.as_deref())?;
    if aea.size() != SYSTEM_OS_PLAIN_SIZE {
        bail!("SystemOS plain size is {}, expected {SYSTEM_OS_PLAIN_SIZE}", aea.size());
    }

    eprintln!("nac-fetch: mounting SystemOS APFS and indexing arm64e dyld shared cache");
    let mut cache = SystemOsCache::open_apfs(aea)?;
    eprintln!("nac-fetch: exporting {APPLE_ACCOUNT_IMAGE_PATH}");
    let image = export_image(&mut cache, APPLE_ACCOUNT_IMAGE_PATH)?;

    verify_bytes_pin(&image, expected_size, expected_sha256)?;
    install_atomic_0600(&dest, &image)?;
    eprintln!("nac-fetch: installed verified {} ({} bytes)", dest.display(), image.len());
    Ok(dest)
}

/// `oneios-tool sapd nac-fetch ARGS...`; exit 0 on success, 1 on `@@NAC error:`, 3 on bad arguments.
pub fn main(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", usage());
        return 0;
    }
    let opts = match parse(args) {
        Ok(opts) => opts,
        Err(msg) => {
            eprintln!("oneios-tool sapd nac-fetch: {msg}");
            eprintln!("{}", usage());
            return 3;
        }
    };
    match fetch(&opts) {
        Ok(path) => {
            println!("@@NAC file: {} {} {}", path.display(), APPLE_ACCOUNT_SHA256, APPLE_ACCOUNT_SIZE);
            0
        }
        Err(err) => {
            println!("@@NAC error: {err:#}");
            1
        }
    }
}

// ---------------------------------------------------------------------------
// RandomAccess abstraction + windowed HTTP Range adapter + ZIP entry locator
// ---------------------------------------------------------------------------

pub(crate) trait RandomAccess: Send + Sync {
    fn size(&self) -> u64;
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize>;

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let n = self.read_at(offset + done as u64, &mut buf[done..])?;
            if n == 0 {
                bail!("unexpected EOF at offset {} (wanted {} bytes, got {done})", offset + done as u64, buf.len());
            }
            done += n;
        }
        Ok(())
    }

    fn read_bytes_at(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let mut out = vec![0u8; len];
        self.read_exact_at(offset, &mut out)?;
        Ok(out)
    }
}

/// In-memory `RandomAccess` source (used by inline decmpfs files and tests).
pub(crate) struct MemorySource(pub(crate) Vec<u8>);

impl RandomAccess for MemorySource {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() || offset >= self.0.len() as u64 {
            return Ok(0);
        }
        let start = offset as usize;
        let n = buf.len().min(self.0.len() - start);
        buf[..n].copy_from_slice(&self.0[start..start + n]);
        Ok(n)
    }
}

/// Windowed slice over a backing `RandomAccess` (e.g., an APFS partition inside a GPT disk image).
pub(crate) struct OffsetSource {
    inner: Arc<dyn RandomAccess>,
    base: u64,
    size: u64,
}

impl OffsetSource {
    pub(crate) fn new(inner: Arc<dyn RandomAccess>, base: u64, size: u64) -> Result<Self> {
        let end = base.checked_add(size).ok_or_else(|| anyhow!("offset source range overflow"))?;
        if end > inner.size() {
            bail!("offset source {base}+{size} exceeds backing size {}", inner.size());
        }
        Ok(Self { inner, base, size })
    }
}

impl RandomAccess for OffsetSource {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() || offset >= self.size {
            return Ok(0);
        }
        let n = buf.len().min((self.size - offset) as usize);
        self.inner.read_at(self.base + offset, &mut buf[..n])
    }
}

/// Byte span of a stored member inside an IPSW ZIP archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ArchiveEntry {
    pub(crate) offset: u64,
    pub(crate) size: u64,
}

/// Locate a stored ZIP member matching exact name and size, returning its data offset.
pub(crate) fn locate_pinned_entry(zip: &RemoteZip, name: &str, expected_size: u64) -> Result<ArchiveEntry> {
    let info = zip.find(name).map_err(|e| anyhow!("restore image does not contain {name}: {e}"))?;
    if info.compress_type != 0 || info.compress_size != expected_size || info.file_size != expected_size {
        bail!(
            "restore member {name} does not match pinned layout (method={}, packed={}, plain={}, expected={expected_size})",
            info.compress_type,
            info.compress_size,
            info.file_size
        );
    }
    let head_end = info.header_offset.checked_add(29).ok_or_else(|| anyhow!("local header offset overflow"))?;
    let head =
        zip.source.read(info.header_offset, head_end).map_err(|e| anyhow!("read local header for {name}: {e}"))?;
    if head.len() < 30 || &head[..4] != b"PK\x03\x04" {
        bail!("restore member {name} has no valid local ZIP header");
    }
    let name_len = u16_le(&head, 26).ok_or_else(|| anyhow!("truncated local header"))? as u64;
    let extra_len = u16_le(&head, 28).ok_or_else(|| anyhow!("truncated local header"))? as u64;
    let data_offset = info
        .header_offset
        .checked_add(30)
        .and_then(|v| v.checked_add(name_len))
        .and_then(|v| v.checked_add(extra_len))
        .ok_or_else(|| anyhow!("restore member {name} data offset overflow"))?;
    let end = data_offset.checked_add(expected_size).ok_or_else(|| anyhow!("restore member {name} size overflow"))?;
    if end > zip.source.size {
        bail!("restore member {name} exceeds remote archive size");
    }
    Ok(ArchiveEntry { offset: data_offset, size: expected_size })
}

struct Window {
    offset: u64,
    data: Vec<u8>,
    last_use: u64,
}

/// Windowed HTTP-Range / local-file reader over `oneios_image::transfer::Source`.
/// Coalesces small metadata reads (`<= 8 KiB`) into 8 × 64 KiB aligned LRU windows.
pub(crate) struct WindowedSource {
    source: Source,
    state: Mutex<(Vec<Window>, u64)>,
}

impl WindowedSource {
    const WINDOW_SIZE: u64 = 64 * 1024;
    const SMALL_READ_LIMIT: usize = 8 * 1024;
    const WINDOW_COUNT: usize = 8;

    pub(crate) fn new(source: Source) -> Self {
        Self { source, state: Mutex::new((Vec::new(), 0)) }
    }

    fn fetch_exact(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = offset.checked_add(len as u64 - 1).ok_or_else(|| anyhow!("range overflow"))?;
        let data = self.source.read(offset, end).map_err(|e| anyhow!("{e}"))?;
        if data.len() != len {
            bail!("short range read at {offset}: got {} bytes, wanted {len}", data.len());
        }
        Ok(data)
    }
}

impl RandomAccess for WindowedSource {
    fn size(&self) -> u64 {
        self.source.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() || offset >= self.source.size {
            return Ok(0);
        }
        let wanted = buf.len().min((self.source.size - offset) as usize);
        if wanted > Self::SMALL_READ_LIMIT {
            let data = self.fetch_exact(offset, wanted)?;
            buf[..wanted].copy_from_slice(&data);
            return Ok(wanted);
        }
        let mut guard = self.state.lock().unwrap();
        let (windows, counter) = &mut *guard;
        let mut done = 0usize;
        while done < wanted {
            let pos = offset + done as u64;
            let win_off = pos - (pos % Self::WINDOW_SIZE);
            let idx = if let Some(i) = windows.iter().position(|w| w.offset == win_off) {
                i
            } else {
                let win_len = Self::WINDOW_SIZE.min(self.source.size - win_off) as usize;
                let data = self.fetch_exact(win_off, win_len)?;
                if windows.len() < Self::WINDOW_COUNT {
                    windows.push(Window { offset: win_off, data, last_use: 0 });
                    windows.len() - 1
                } else {
                    let victim =
                        windows.iter().enumerate().min_by_key(|(_, w)| w.last_use).map(|(i, _)| i).unwrap_or(0);
                    windows[victim] = Window { offset: win_off, data, last_use: 0 };
                    victim
                }
            };
            *counter += 1;
            windows[idx].last_use = *counter;
            let inside = (pos - win_off) as usize;
            let count = (wanted - done).min(windows[idx].data.len() - inside);
            buf[done..done + count].copy_from_slice(&windows[idx].data[inside..inside + count]);
            done += count;
        }
        Ok(done)
    }
}

// ---------------------------------------------------------------------------
// Crypto primitives (hardware-backed SHA-256 via oneios_common, HMAC, HKDF, AES-256-CTR)
// ---------------------------------------------------------------------------

pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let hex = sha256_hex(data);
    let b = hex.as_bytes();
    let mut out = [0u8; 32];
    let nibble = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    };
    for i in 0..32 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
    }
    out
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

pub(crate) fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256_bytes(key);
        block[..32].copy_from_slice(&hashed);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let msg_len: usize = parts.iter().map(|p| p.len()).sum();
    let mut inner = Vec::with_capacity(64 + msg_len);
    for &b in &block {
        inner.push(b ^ 0x36);
    }
    for part in parts {
        inner.extend_from_slice(part);
    }
    let inner_hash = sha256_bytes(&inner);
    let mut outer = [0u8; 96];
    for i in 0..64 {
        outer[i] = block[i] ^ 0x5c;
    }
    outer[64..96].copy_from_slice(&inner_hash);
    sha256_bytes(&outer)
}

pub(crate) fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[&[u8]], out: &mut [u8]) {
    let zero_salt = [0u8; 32];
    let effective_salt = if salt.is_empty() { &zero_salt[..] } else { salt };
    let prk = hmac_sha256_parts(effective_salt, &[ikm]);
    let mut prev = [0u8; 32];
    let mut has_prev = false;
    let mut written = 0usize;
    let mut counter = 1u8;
    while written < out.len() {
        let mut parts: Vec<&[u8]> = Vec::with_capacity(info.len() + 2);
        if has_prev {
            parts.push(&prev);
        }
        parts.extend_from_slice(info);
        let ctr_byte = [counter];
        parts.push(&ctr_byte);
        prev = hmac_sha256_parts(&prk, &parts);
        has_prev = true;
        let take = (out.len() - written).min(32);
        out[written..written + take].copy_from_slice(&prev[..take]);
        written += take;
        counter = counter.wrapping_add(1);
    }
}

/// FIPS 197 AES S-box.
const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9,
    0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f,
    0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07,
    0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3,
    0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58,
    0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3,
    0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f,
    0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac,
    0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a,
    0xae, 0x08, 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70,
    0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42,
    0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

fn aes_sub_word(w: u32) -> u32 {
    u32::from_be_bytes([
        AES_SBOX[((w >> 24) & 0xff) as usize],
        AES_SBOX[((w >> 16) & 0xff) as usize],
        AES_SBOX[((w >> 8) & 0xff) as usize],
        AES_SBOX[(w & 0xff) as usize],
    ])
}

fn aes256_expand_key(key: &[u8; 32]) -> [u32; 60] {
    const RCON: [u32; 8] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];
    let mut w = [0u32; 60];
    for i in 0..8 {
        w[i] = u32::from_be_bytes(key[4 * i..4 * i + 4].try_into().unwrap());
    }
    for i in 8..60 {
        let mut temp = w[i - 1];
        if i % 8 == 0 {
            temp = aes_sub_word(temp.rotate_left(8)) ^ (RCON[i / 8] << 24);
        } else if i % 8 == 4 {
            temp = aes_sub_word(temp);
        }
        w[i] = w[i - 8] ^ temp;
    }
    w
}

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 }
}

pub(crate) fn aes256_encrypt_block(rk: &[u32; 60], input: &[u8; 16]) -> [u8; 16] {
    let mut s = *input;
    let add_round_key = |state: &mut [u8; 16], round: usize| {
        for c in 0..4 {
            let word = rk[round * 4 + c].to_be_bytes();
            for r in 0..4 {
                state[c * 4 + r] ^= word[r];
            }
        }
    };
    add_round_key(&mut s, 0);
    for round in 1..14 {
        for b in &mut s {
            *b = AES_SBOX[*b as usize];
        }
        s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]];
        for c in 0..4 {
            let i = c * 4;
            let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
            let t = a0 ^ a1 ^ a2 ^ a3;
            s[i] = a0 ^ t ^ xtime(a0 ^ a1);
            s[i + 1] = a1 ^ t ^ xtime(a1 ^ a2);
            s[i + 2] = a2 ^ t ^ xtime(a2 ^ a3);
            s[i + 3] = a3 ^ t ^ xtime(a3 ^ a0);
        }
        add_round_key(&mut s, round);
    }
    for b in &mut s {
        *b = AES_SBOX[*b as usize];
    }
    s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]];
    add_round_key(&mut s, 14);
    s
}

pub(crate) fn aes256_ctr_apply(key: &[u8; 32], iv: &[u8; 16], data: &mut [u8]) {
    let rk = aes256_expand_key(key);
    let mut counter = u128::from_be_bytes(*iv);
    for chunk in data.chunks_mut(16) {
        let stream = aes256_encrypt_block(&rk, &counter.to_be_bytes());
        for (b, k) in chunk.iter_mut().zip(stream.iter()) {
            *b ^= *k;
        }
        counter = counter.wrapping_add(1);
    }
}

// ---------------------------------------------------------------------------
// LZFSE decoder (bvx1 / bvx2 / bvxn / bvx- / bvx$, ported from iOSStore lzfse.cpp)
// ---------------------------------------------------------------------------

pub(crate) fn lzfse_decode(input: &[u8], max_output: usize) -> Result<Vec<u8>> {
    const MAGIC_EOS: u32 = 0x2478_7662; // bvx$
    const MAGIC_RAW: u32 = 0x2d78_7662; // bvx-
    const MAGIC_V1: u32 = 0x3178_7662; // bvx1
    const MAGIC_V2: u32 = 0x3278_7662; // bvx2
    const MAGIC_VN: u32 = 0x6e78_7662; // bvxn

    let mut out = Vec::with_capacity(max_output.min(1 << 20));
    let mut pos = 0usize;
    let mut tables: Option<Box<FseTables>> = None;
    let mut literals: Vec<u8> = Vec::new();
    loop {
        if input.len() - pos < 4 {
            bail!("lzfse: payload underflow");
        }
        let magic = u32_le(input, pos).unwrap();
        let rest = &input[pos..];
        let consumed = match magic {
            MAGIC_EOS => {
                if rest.len() != 4 {
                    bail!("lzfse: trailing bytes after end-of-stream");
                }
                return Ok(out);
            }
            MAGIC_RAW => {
                if rest.len() < 8 {
                    bail!("lzfse: truncated raw block header");
                }
                let n_raw = u32_le(rest, 4).unwrap() as usize;
                if rest.len() - 8 < n_raw {
                    bail!("lzfse: truncated raw block payload");
                }
                if n_raw > max_output || out.len() > max_output - n_raw {
                    bail!("lzfse: decoded output exceeds expected size");
                }
                out.extend_from_slice(&rest[8..8 + n_raw]);
                8 + n_raw
            }
            MAGIC_V1 | MAGIC_V2 => {
                let tbl = tables.get_or_insert_with(|| Box::new(FseTables::new()));
                decode_fse_block(rest, magic == MAGIC_V2, &mut out, max_output, tbl, &mut literals)?
            }
            MAGIC_VN => {
                if rest.len() < 12 {
                    bail!("lzfse: truncated lzvn block header");
                }
                let n_raw = u32_le(rest, 4).unwrap() as usize;
                let n_payload = u32_le(rest, 8).unwrap() as usize;
                if rest.len() - 12 < n_payload {
                    bail!("lzfse: truncated lzvn block payload");
                }
                if n_raw > max_output || out.len() > max_output - n_raw {
                    bail!("lzfse: decoded output exceeds expected size");
                }
                let block_start = out.len();
                out.resize(block_start + n_raw, 0);
                let (used, written_end) =
                    lzvn_run_lzfse(&rest[12..12 + n_payload], &mut out, block_start, block_start + n_raw)?;
                if used != n_payload || written_end != block_start + n_raw {
                    bail!("lzfse: invalid lzvn block accounting");
                }
                12 + n_payload
            }
            _ => bail!("lzfse: bad block magic {magic:#010x}"),
        };
        pos += consumed;
    }
}

const L_SYMBOLS: usize = 20;
const M_SYMBOLS: usize = 20;
const D_SYMBOLS: usize = 64;
const U_SYMBOLS: usize = 256;
const L_STATES: usize = 64;
const M_STATES: usize = 64;
const D_STATES: usize = 256;
const U_STATES: usize = 1024;
const N_WEIGHTS: usize = L_SYMBOLS + M_SYMBOLS + D_SYMBOLS + U_SYMBOLS;

const L_EXTRA_BITS: [u8; L_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
const L_BASE_VALUE: [i32; L_SYMBOLS] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60];
const M_EXTRA_BITS: [u8; M_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];
const M_BASE_VALUE: [i32; M_SYMBOLS] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312];
const D_EXTRA_BITS: [u8; D_SYMBOLS] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7, 8, 8, 8, 8, 9, 9,
    9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 14, 14, 14, 14, 15, 15, 15, 15,
];
const D_BASE_VALUE: [i32; D_SYMBOLS] = [
    0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52, 60, 76, 92, 108, 124, 156, 188, 220, 252, 316, 380, 444,
    508, 636, 764, 892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580, 4092, 5116, 6140, 7164, 8188, 10236, 12284,
    14332, 16380, 20476, 24572, 28668, 32764, 40956, 49148, 57340, 65532, 81916, 98300, 114684, 131068, 163836, 196604,
    229372,
];

#[derive(Clone, Copy, Default)]
struct LiteralEntry {
    k: u8,
    symbol: u8,
    delta: i16,
}

#[derive(Clone, Copy, Default)]
struct ValueEntry {
    total_bits: u8,
    value_bits: u8,
    delta: i16,
    base: i32,
}

struct FseTables {
    l: [ValueEntry; L_STATES],
    m: [ValueEntry; M_STATES],
    d: [ValueEntry; D_STATES],
    u: [LiteralEntry; U_STATES],
}

impl FseTables {
    fn new() -> Self {
        Self {
            l: [ValueEntry::default(); L_STATES],
            m: [ValueEntry::default(); M_STATES],
            d: [ValueEntry::default(); D_STATES],
            u: [LiteralEntry::default(); U_STATES],
        }
    }
}

struct BitReader<'a> {
    view: &'a [u8],
    position: u64,
}

impl<'a> BitReader<'a> {
    fn new(view: &'a [u8], off: u32) -> Result<Self> {
        if view.len() < 8 {
            bail!("lzfse: bit stream shorter than 8 bytes");
        }
        if off > 7 || (off != 0 && (view[view.len() - 1] >> (8 - off)) != 0) {
            bail!("lzfse: bad bit stream");
        }
        Ok(Self { view, position: (view.len() as u64) * 8 - off as u64 })
    }

    #[inline]
    fn pull(&mut self, count: u32) -> Result<u32> {
        if (count as u64) + 64 > self.position {
            bail!("lzfse: bit stream underflow");
        }
        self.position -= count as u64;
        let byte = (self.position >> 3) as usize;
        let word = if byte + 8 <= self.view.len() {
            u64_le(self.view, byte).unwrap()
        } else {
            let mut w = 0u64;
            for i in byte..self.view.len() {
                w |= (self.view[i] as u64) << (8 * (i - byte));
            }
            w
        };
        let mask = if count == 32 { u32::MAX as u64 } else { (1u64 << count) - 1 };
        Ok(((word >> (self.position & 7)) & mask) as u32)
    }
}

fn build_literal_table(weights: &[u16], table: &mut [LiteralEntry; U_STATES]) {
    let n_states = U_STATES as u32;
    let n_clz = n_states.leading_zeros() as i32;
    let mut total = 0usize;
    for (i, &w_u16) in weights.iter().take(U_SYMBOLS).enumerate() {
        let w = w_u16 as u32;
        if w == 0 {
            continue;
        }
        let k = (w.leading_zeros() as i32) - n_clz;
        let x = ((n_states << 1) >> k) - w;
        for j in 0..w {
            let entry = &mut table[total + j as usize];
            entry.symbol = i as u8;
            if j < x {
                entry.k = k as u8;
                entry.delta = (((w + j) << k) as i32 - n_states as i32) as i16;
            } else {
                entry.k = (k - 1) as u8;
                entry.delta = ((j - x) << (k - 1)) as i16;
            }
        }
        total += w as usize;
    }
    for (i, slot) in table.iter_mut().enumerate().skip(total) {
        *slot = LiteralEntry { k: 0, symbol: 0, delta: i as i16 };
    }
}

fn build_value_table<const N: usize>(
    weights: &[u16],
    extra_bits: &[u8],
    base_values: &[i32],
    table: &mut [ValueEntry; N],
) {
    let n_states = N as u32;
    let n_clz = n_states.leading_zeros() as i32;
    let mut total = 0usize;
    for i in 0..extra_bits.len() {
        let w = weights[i] as u32;
        if w == 0 {
            continue;
        }
        let k = (w.leading_zeros() as i32) - n_clz;
        let x = ((n_states << 1) >> k) - w;
        for j in 0..w {
            let entry = &mut table[total + j as usize];
            entry.value_bits = extra_bits[i];
            entry.base = base_values[i];
            if j < x {
                entry.total_bits = (k as u8) + extra_bits[i];
                entry.delta = (((w + j) << k) as i32 - n_states as i32) as i16;
            } else {
                entry.total_bits = ((k - 1) as u8) + extra_bits[i];
                entry.delta = ((j - x) << (k - 1)) as i16;
            }
        }
        total += w as usize;
    }
    for (i, slot) in table.iter_mut().enumerate().skip(total) {
        *slot = ValueEntry { total_bits: 0, value_bits: 0, delta: i as i16, base: 0 };
    }
}

struct FseHeader {
    n_raw_bytes: u32,
    lit_num: u32,
    lit_payload: u32,
    lit_bits: u32,
    lit_state: [u16; 4],
    lmd_num: u32,
    lmd_payload: u32,
    lmd_bits: u32,
    lmd_state: [u16; 3],
    header_size: usize,
    weights: [u16; N_WEIGHTS],
}

fn validate_fse_header(h: &FseHeader) -> Result<()> {
    if h.lmd_num > 10_000
        || h.lmd_payload < 8
        || (h.lmd_payload as u64) > 1024 + 8 + ((h.lmd_num as u64) * (14 + 17 + 23) + 7) / 8
    {
        bail!("lzfse: bad LMD count");
    }
    if h.lmd_bits > 7
        || h.lmd_state[0] as usize >= L_STATES
        || h.lmd_state[1] as usize >= M_STATES
        || h.lmd_state[2] as usize >= D_STATES
    {
        bail!("lzfse: bad LMD state");
    }
    if h.lit_num % 4 != 0 || h.lit_num > 40_000 || (h.lit_payload as u64) > 1024 + ((h.lit_num as u64) * 10 + 7) / 8 {
        bail!("lzfse: bad literal count");
    }
    if h.lit_bits > 7 || h.lit_state.iter().any(|&s| s as usize >= U_STATES) {
        bail!("lzfse: bad literal state");
    }
    if (h.n_raw_bytes as u64) > (h.lit_num as u64) + (h.lmd_num as u64) * 2359 {
        bail!("lzfse: bad raw byte count");
    }
    Ok(())
}

fn check_weight_totals(w: &[u16; N_WEIGHTS]) -> Result<()> {
    let sum = |off: usize, count: usize| -> u32 { w[off..off + count].iter().map(|&v| v as u32).sum() };
    if sum(0, L_SYMBOLS) > L_STATES as u32
        || sum(L_SYMBOLS, M_SYMBOLS) > M_STATES as u32
        || sum(L_SYMBOLS + M_SYMBOLS, D_SYMBOLS) > D_STATES as u32
        || sum(L_SYMBOLS + M_SYMBOLS + D_SYMBOLS, U_SYMBOLS) > U_STATES as u32
    {
        bail!("lzfse: bad weight totals");
    }
    Ok(())
}

fn parse_v1(p: &[u8]) -> Result<FseHeader> {
    const V1_HEADER: usize = 0x32;
    const V1_WEIGHTS: usize = N_WEIGHTS * 2 + 2;
    if p.len() < V1_HEADER + V1_WEIGHTS {
        bail!("lzfse: truncated v1 block header");
    }
    let n_payload_bytes = u32_le(p, 8).unwrap();
    let mut h = FseHeader {
        n_raw_bytes: u32_le(p, 4).unwrap(),
        lit_num: u32_le(p, 12).unwrap(),
        lmd_num: u32_le(p, 16).unwrap(),
        lit_payload: u32_le(p, 20).unwrap(),
        lmd_payload: u32_le(p, 24).unwrap(),
        lit_bits: 0u32.wrapping_sub(u32_le(p, 28).unwrap()),
        lit_state: [u16_le(p, 32).unwrap(), u16_le(p, 34).unwrap(), u16_le(p, 36).unwrap(), u16_le(p, 38).unwrap()],
        lmd_bits: 0u32.wrapping_sub(u32_le(p, 40).unwrap()),
        lmd_state: [u16_le(p, 44).unwrap(), u16_le(p, 46).unwrap(), u16_le(p, 48).unwrap()],
        header_size: V1_HEADER + V1_WEIGHTS,
        weights: [0; N_WEIGHTS],
    };
    if n_payload_bytes < h.lit_payload.saturating_add(h.lmd_payload) {
        bail!("lzfse: bad v1 payload count");
    }
    validate_fse_header(&h)?;
    for i in 0..N_WEIGHTS {
        h.weights[i] = u16_le(p, V1_HEADER + 2 * i).unwrap();
    }
    check_weight_totals(&h.weights)?;
    Ok(h)
}

fn parse_v2(p: &[u8]) -> Result<FseHeader> {
    const V2_HEADER: usize = 0x20;
    const V2_WEIGHTS_MAX: usize = (N_WEIGHTS * 14).div_ceil(8);
    const WEIGHT_BITS: [u8; 32] =
        [2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14];
    const WEIGHT_VALUES: [i8; 32] =
        [0, 2, 1, 4, 0, 3, 1, -1, 0, 2, 1, 5, 0, 3, 1, -1, 0, 2, 1, 6, 0, 3, 1, -1, 0, 2, 1, 7, 0, 3, 1, -1];
    if p.len() < V2_HEADER {
        bail!("lzfse: truncated v2 block header");
    }
    let get_bits = |val: u64, off: u32, count: u32| -> u32 { ((val >> off) & ((1u64 << count) - 1)) as u32 };
    let v0 = u64_le(p, 8).unwrap();
    let v1 = u64_le(p, 16).unwrap();
    let v2 = u64_le(p, 24).unwrap();
    let header_size = get_bits(v2, 0, 32) as usize;
    if header_size < V2_HEADER {
        bail!("lzfse: bad v2 header size");
    }
    let n_weight_bytes = header_size - V2_HEADER;
    if n_weight_bytes > V2_WEIGHTS_MAX || p.len() < header_size {
        bail!("lzfse: bad v2 weight payload");
    }
    let mut h = FseHeader {
        n_raw_bytes: u32_le(p, 4).unwrap(),
        lit_num: get_bits(v0, 0, 20),
        lit_payload: get_bits(v0, 20, 20),
        lmd_num: get_bits(v0, 40, 20),
        lit_bits: 7 - get_bits(v0, 60, 3),
        lit_state: [
            get_bits(v1, 0, 10) as u16,
            get_bits(v1, 10, 10) as u16,
            get_bits(v1, 20, 10) as u16,
            get_bits(v1, 30, 10) as u16,
        ],
        lmd_payload: get_bits(v1, 40, 20),
        lmd_bits: 7 - get_bits(v1, 60, 3),
        lmd_state: [get_bits(v2, 32, 10) as u16, get_bits(v2, 42, 10) as u16, get_bits(v2, 52, 10) as u16],
        header_size,
        weights: [0; N_WEIGHTS],
    };
    validate_fse_header(&h)?;
    let src = &p[V2_HEADER..header_size];
    let mut accum = 0u64;
    let mut accum_bits = 0i32;
    let mut idx = 0usize;
    for slot in &mut h.weights {
        while idx != n_weight_bytes && accum_bits <= 24 {
            accum |= (src[idx] as u64) << accum_bits;
            accum_bits += 8;
            idx += 1;
        }
        let code = (accum & 0x1f) as usize;
        let n_bits = WEIGHT_BITS[code] as i32;
        let w = if n_bits == 8 {
            8 + ((accum >> 4) & 0xf) as u32
        } else if n_bits == 14 {
            24 + ((accum >> 4) & 0x3ff) as u32
        } else {
            WEIGHT_VALUES[code] as u32
        };
        *slot = w as u16;
        accum >>= n_bits;
        accum_bits -= n_bits;
    }
    if accum_bits < 0 || accum_bits >= 8 || idx != n_weight_bytes {
        bail!("lzfse: weight payload accounting error");
    }
    check_weight_totals(&h.weights)?;
    Ok(h)
}

#[inline]
fn copy_match_slice(out: &mut [u8], pos: usize, distance: usize, length: usize) {
    if distance == 1 {
        let byte = out[pos - 1];
        out[pos..pos + length].fill(byte);
        return;
    }
    let mut dst = pos;
    let mut src = pos - distance;
    let mut rem = length;
    while rem > 0 {
        let chunk = distance.min(rem);
        out.copy_within(src..src + chunk, dst);
        dst += chunk;
        src += chunk;
        rem -= chunk;
    }
}

fn decode_fse_block(
    p: &[u8],
    v2: bool,
    out: &mut Vec<u8>,
    max_output: usize,
    tables: &mut FseTables,
    literals: &mut Vec<u8>,
) -> Result<usize> {
    let h = if v2 { parse_v2(p)? } else { parse_v1(p)? };
    let lit_start = h.header_size;
    if lit_start < 8 {
        bail!("lzfse: bad header size");
    }
    let lmd_start = lit_start + h.lit_payload as usize;
    let block_end = lmd_start + h.lmd_payload as usize;
    if block_end > p.len() {
        bail!("lzfse: truncated block payload");
    }
    build_value_table(&h.weights[0..], &L_EXTRA_BITS, &L_BASE_VALUE, &mut tables.l);
    build_value_table(&h.weights[L_SYMBOLS..], &M_EXTRA_BITS, &M_BASE_VALUE, &mut tables.m);
    build_value_table(&h.weights[L_SYMBOLS + M_SYMBOLS..], &D_EXTRA_BITS, &D_BASE_VALUE, &mut tables.d);
    build_literal_table(&h.weights[L_SYMBOLS + M_SYMBOLS + D_SYMBOLS..], &mut tables.u);

    let need_lit = (h.lit_num as usize) + 4;
    if literals.len() < need_lit {
        literals.resize(need_lit, 0);
    }
    {
        let mut bits = BitReader::new(&p[lit_start - 8..lmd_start], h.lit_bits)?;
        let (mut s0, mut s1, mut s2, mut s3) =
            (h.lit_state[0] as usize, h.lit_state[1] as usize, h.lit_state[2] as usize, h.lit_state[3] as usize);
        let decode_lit = |state: &mut usize, bits: &mut BitReader| -> Result<u8> {
            let e = tables.u[*state];
            let next = bits.pull(e.k as u32)? as i32 + e.delta as i32;
            if next < 0 || next as usize >= U_STATES {
                bail!("lzfse: literal FSE state out of range");
            }
            *state = next as usize;
            Ok(e.symbol)
        };
        let mut i = 0usize;
        while i < h.lit_num as usize {
            literals[i] = decode_lit(&mut s0, &mut bits)?;
            literals[i + 1] = decode_lit(&mut s1, &mut bits)?;
            literals[i + 2] = decode_lit(&mut s2, &mut bits)?;
            literals[i + 3] = decode_lit(&mut s3, &mut bits)?;
            i += 4;
        }
        if s0 != 0 || s1 != 0 || s2 != 0 || s3 != 0 {
            bail!("lzfse: bad literal FSE final state");
        }
    }

    let n_raw = h.n_raw_bytes as usize;
    let block_start = out.len();
    if n_raw > max_output || block_start > max_output - n_raw {
        bail!("lzfse: decoded output exceeds expected size");
    }
    out.resize(block_start + n_raw, 0);
    let mut pos = block_start;
    let end = block_start + n_raw;

    let mut bits = BitReader::new(&p[lmd_start..block_end], h.lmd_bits)?;
    let (mut ls, mut ms, mut ds) = (h.lmd_state[0] as usize, h.lmd_state[1] as usize, h.lmd_state[2] as usize);
    let mut lit_idx = 0usize;
    let mut distance = 0usize;
    for _ in 0..h.lmd_num {
        let decode_val =
            |entry: ValueEntry, state: &mut usize, max_state: usize, bits: &mut BitReader| -> Result<usize> {
                let sv = bits.pull(entry.total_bits as u32)?;
                let next = (sv >> entry.value_bits) as i32 + entry.delta as i32;
                if next < 0 || next as usize >= max_state {
                    bail!("lzfse: LMD FSE state out of range");
                }
                *state = next as usize;
                let mask = (1u32 << entry.value_bits) - 1;
                Ok((entry.base as u32 + (sv & mask)) as usize)
            };
        let lit_len = decode_val(tables.l[ls], &mut ls, L_STATES, &mut bits)?;
        let match_len = decode_val(tables.m[ms], &mut ms, M_STATES, &mut bits)?;
        let new_dist = decode_val(tables.d[ds], &mut ds, D_STATES, &mut bits)?;
        if new_dist != 0 {
            distance = new_dist;
        }
        if lit_len > (h.lit_num as usize) - lit_idx || lit_len > end - pos {
            bail!("lzfse: bad LMD literal length");
        }
        out[pos..pos + lit_len].copy_from_slice(&literals[lit_idx..lit_idx + lit_len]);
        lit_idx += lit_len;
        pos += lit_len;
        if match_len != 0 {
            if distance == 0 || distance > pos || match_len > end - pos {
                bail!("lzfse: bad LMD match");
            }
            copy_match_slice(out, pos, distance, match_len);
            pos += match_len;
        }
    }
    if ls != 0 || ms != 0 || ds != 0 || pos != end {
        bail!("lzfse: bad LMD final state");
    }
    Ok(block_end)
}

/// Decode a single APFS decmpfs LZVN block (raw `0x06` prefix or LZVN stream).
pub(crate) fn lzvn_decode_block(src: &[u8], expected: usize) -> Result<Vec<u8>> {
    if src.first() == Some(&0x06) && src.len() == expected + 1 {
        return Ok(src[1..].to_vec());
    }
    let mut out = vec![0u8; expected];
    let res = lzvn_run_lzfse(src, &mut out, 0, expected);
    let written = match res {
        Ok((_, w)) => w,
        Err(_) => {
            // Some decmpfs LZVN encoders omit trailing zero padding after the `0x06` EOS opcode.
            let mut padded = Vec::with_capacity(src.len() + 8);
            padded.extend_from_slice(src);
            padded.extend_from_slice(&[0u8; 8]);
            out.fill(0);
            lzvn_run_lzfse(&padded, &mut out, 0, expected)?.1
        }
    };
    if written != expected {
        bail!("invalid LZVN block length {written}, expected {expected}");
    }
    Ok(out)
}

fn lzvn_run_lzfse(src: &[u8], out: &mut [u8], mut pos: usize, end: usize) -> Result<(usize, usize)> {
    let mut ip = 0usize;
    let mut distance = 0usize;
    let need = |ip: usize, count: usize| -> Result<()> {
        if src.len().saturating_sub(ip) < count + 8 {
            bail!("lzfse: lzvn input truncated");
        }
        Ok(())
    };
    let byte_at = |ip: usize, off: usize| -> Result<usize> {
        src.get(ip + off).copied().map(|b| b as usize).ok_or_else(|| anyhow!("lzfse: lzvn truncated"))
    };
    loop {
        if ip >= src.len() {
            bail!("lzfse: lzvn input truncated");
        }
        let op = src[ip];
        if op >= 0xf0 {
            if op == 0xf0 {
                let length = byte_at(ip, 1)? + 16;
                need(ip, 2)?;
                ip += 2;
                if distance == 0 || distance > pos || length > end - pos {
                    bail!("lzfse: invalid lzvn match");
                }
                copy_match_slice(out, pos, distance, length);
                pos += length;
            } else {
                let length = (op & 0x0f) as usize;
                need(ip, 1)?;
                ip += 1;
                if distance == 0 || distance > pos || length > end - pos {
                    bail!("lzfse: invalid lzvn match");
                }
                copy_match_slice(out, pos, distance, length);
                pos += length;
            }
        } else if op >= 0xe0 {
            let (hdr, length) = if op == 0xe0 { (2, byte_at(ip, 1)? + 16) } else { (1, (op & 0x0f) as usize) };
            need(ip, hdr + length)?;
            if length > end - pos {
                bail!("lzfse: lzvn literal overflow");
            }
            out[pos..pos + length].copy_from_slice(&src[ip + hdr..ip + hdr + length]);
            pos += length;
            ip += hdr + length;
        } else if op >= 0xd0 || (0x70..0x80).contains(&op) {
            bail!("lzfse: invalid lzvn opcode {op:#04x}");
        } else if (0xa0..0xc0).contains(&op) {
            let b1 = byte_at(ip, 1)?;
            let b2 = byte_at(ip, 2)?;
            let lit = ((op >> 3) & 0x03) as usize;
            let length = (((op & 0x07) as usize) << 2 | (b1 & 0x03)) + 3;
            let d = (b1 >> 2) | (b2 << 6);
            need(ip, 3 + lit)?;
            if lit > end - pos {
                bail!("lzfse: lzvn literal overflow");
            }
            out[pos..pos + lit].copy_from_slice(&src[ip + 3..ip + 3 + lit]);
            pos += lit;
            ip += 3 + lit;
            if d == 0 || d > pos || length > end - pos {
                bail!("lzfse: invalid lzvn match");
            }
            copy_match_slice(out, pos, d, length);
            pos += length;
            distance = d;
        } else if (op & 7) == 7 {
            let lit = (op >> 6) as usize;
            let length = (((op >> 3) & 0x07) as usize) + 3;
            let d = byte_at(ip, 1)? | (byte_at(ip, 2)? << 8);
            need(ip, 3 + lit)?;
            if lit > end - pos {
                bail!("lzfse: lzvn literal overflow");
            }
            out[pos..pos + lit].copy_from_slice(&src[ip + 3..ip + 3 + lit]);
            pos += lit;
            ip += 3 + lit;
            if d == 0 || d > pos || length > end - pos {
                bail!("lzfse: invalid lzvn match");
            }
            copy_match_slice(out, pos, d, length);
            pos += length;
            distance = d;
        } else if (op & 7) == 6 {
            if op == 0x06 {
                if src.len() - ip < 8 || src[ip + 1..ip + 8].iter().any(|&b| b != 0) {
                    bail!("lzfse: bad lzvn eos");
                }
                return Ok((ip + 8, pos));
            } else if op == 0x0e || op == 0x16 {
                need(ip, 1)?;
                ip += 1;
            } else if op < 0x40 {
                bail!("lzfse: invalid lzvn opcode {op:#04x}");
            } else {
                let lit = (op >> 6) as usize;
                let length = (((op >> 3) & 0x07) as usize) + 3;
                need(ip, 1 + lit)?;
                if lit > end - pos {
                    bail!("lzfse: lzvn literal overflow");
                }
                out[pos..pos + lit].copy_from_slice(&src[ip + 1..ip + 1 + lit]);
                pos += lit;
                ip += 1 + lit;
                if distance == 0 || distance > pos || length > end - pos {
                    bail!("lzfse: invalid lzvn match");
                }
                copy_match_slice(out, pos, distance, length);
                pos += length;
            }
        } else {
            let lit = (op >> 6) as usize;
            let length = (((op >> 3) & 0x07) as usize) + 3;
            let d = (((op & 0x07) as usize) << 8) | byte_at(ip, 1)?;
            need(ip, 2 + lit)?;
            if lit > end - pos {
                bail!("lzfse: lzvn literal overflow");
            }
            out[pos..pos + lit].copy_from_slice(&src[ip + 2..ip + 2 + lit]);
            pos += lit;
            ip += 2 + lit;
            if d == 0 || d > pos || length > end - pos {
                bail!("lzfse: invalid lzvn match");
            }
            copy_match_slice(out, pos, d, length);
            pos += length;
            distance = d;
        }
    }
}

// ---------------------------------------------------------------------------
// LZBITMAP decoder ("ZBM\x09", ported from iOSStore lzbitmap.cpp)
// ---------------------------------------------------------------------------

pub(crate) fn lzbitmap_decompress(input: &[u8], maximum_size: usize) -> Result<Vec<u8>> {
    const MAX_CHUNK: usize = 0x8000;
    if input.get(..4) != Some(b"ZBM\x09") {
        bail!("invalid LZBITMAP magic");
    }
    let u24 = |at: usize| -> usize {
        (input[at] as usize) | ((input[at + 1] as usize) << 8) | ((input[at + 2] as usize) << 16)
    };
    let mut output = Vec::with_capacity(maximum_size.min(1 << 20));
    let mut pos = 4usize;
    loop {
        if pos + 6 > input.len() {
            bail!("truncated LZBITMAP chunk header");
        }
        let length = u24(pos);
        let decoded_size = u24(pos + 3);
        let end = pos.checked_add(length).ok_or_else(|| anyhow!("LZBITMAP chunk overflow"))?;
        if length < 6 || end > input.len() || decoded_size > MAX_CHUNK {
            bail!("invalid LZBITMAP chunk size");
        }
        if decoded_size > maximum_size || output.len() > maximum_size - decoded_size {
            bail!("LZBITMAP output exceeds expected size");
        }
        if length == decoded_size + 6 {
            output.extend_from_slice(&input[pos + 6..end]);
        } else {
            decode_lzbitmap_chunk(input, pos, end, decoded_size, &mut output)?;
        }
        pos = end;
        if decoded_size == 0 {
            return Ok(output);
        }
    }
}

fn decode_lzbitmap_chunk(
    input: &[u8],
    pos: usize,
    end: usize,
    decoded_size: usize,
    output: &mut Vec<u8>,
) -> Result<()> {
    let length = end - pos;
    if length < 32 {
        bail!("LZBITMAP compressed chunk is too short");
    }
    let u24 = |at: usize| -> usize {
        (input[at] as usize) | ((input[at + 1] as usize) << 8) | ((input[at + 2] as usize) << 16)
    };
    let offsets = [u24(pos + 6), u24(pos + 9), u24(pos + 12)];
    for &off in &offsets {
        if off >= length {
            bail!("LZBITMAP metadata offset exceeds chunk");
        }
    }
    let mut bitmaps = [(0u8, 0u8); 12];
    {
        let mut at = end - 17;
        let mut bit = 0u32;
        for slot in &mut bitmaps {
            let mut bits = 0u8;
            let mut period_bytes = 0u8;
            for idx in 0..10u32 {
                if at >= input.len() {
                    bail!("truncated LZBITMAP bitmap table");
                }
                let v = (input[at] >> bit) & 1;
                if idx < 8 {
                    bits |= v << idx;
                } else {
                    period_bytes |= v << (idx - 8);
                }
                bit += 1;
                if bit == 8 {
                    bit = 0;
                    at += 1;
                }
            }
            if period_bytes > 2 {
                bail!("invalid LZBITMAP repetition period width");
            }
            *slot = (bits, period_bytes);
        }
    }
    let mut remaining = decoded_size;
    let mut data = pos + 15;
    let mut meta1 = pos + offsets[0];
    let mut meta2 = pos + offsets[1];
    let mut meta3 = pos + offsets[2];
    let mut high_nibble = false;
    let mut period = 8usize;

    let read_nibble = |meta3: &mut usize, high: &mut bool| -> Result<u8> {
        if *meta3 >= end || *meta3 >= input.len() {
            bail!("truncated LZBITMAP bitmap numbers");
        }
        let byte = input[*meta3];
        if *high {
            *high = false;
            *meta3 += 1;
            Ok(byte >> 4)
        } else {
            *high = true;
            Ok(byte & 15)
        }
    };

    while remaining > 0 {
        let number = read_nibble(&mut meta3, &mut high_nibble)?;
        let repeat = if remaining <= 8 {
            1
        } else {
            let mut nib = read_nibble(&mut meta3, &mut high_nibble)?;
            if nib != 15 {
                if high_nibble {
                    high_nibble = false;
                } else {
                    high_nibble = true;
                    meta3 -= 1;
                }
                1
            } else {
                let mut count = 4usize;
                while nib == 15 {
                    nib = read_nibble(&mut meta3, &mut high_nibble)?;
                    count += nib as usize;
                    if count > 0x8000 {
                        bail!("LZBITMAP repetition count is too large");
                    }
                }
                count
            }
        };
        for _ in 0..repeat {
            if number == 15 {
                bail!("invalid LZBITMAP bitmap number");
            }
            let (bits, period_bytes) = if number <= 2 {
                if meta2 >= end || meta2 >= input.len() {
                    bail!("truncated LZBITMAP inline bitmap");
                }
                let b = (input[meta2], number);
                meta2 += 1;
                b
            } else {
                bitmaps[(number - 3) as usize]
            };
            if period_bytes != 0 {
                period = 0;
                for idx in 0..period_bytes as usize {
                    if meta1 >= end || meta1 >= input.len() {
                        bail!("truncated LZBITMAP repetition period");
                    }
                    period |= (input[meta1] as usize) << (8 * idx);
                    meta1 += 1;
                }
            }
            if period == 0 {
                bail!("zero LZBITMAP repetition period");
            }
            for bit in 0..8u32 {
                if remaining == 0 {
                    break;
                }
                let byte = if (bits & (1u8 << bit)) != 0 {
                    if data >= end || data >= input.len() {
                        bail!("truncated LZBITMAP literals");
                    }
                    let v = input[data];
                    data += 1;
                    v
                } else {
                    if output.len() < period {
                        bail!("LZBITMAP period precedes output");
                    }
                    output[output.len() - period]
                };
                output.push(byte);
                remaining -= 1;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Random-access AEA1 reader (profile 1, FCS HPKE unwrap via oneios_image, 64-seg LRU)
// ---------------------------------------------------------------------------

const AEA_HEADER_SIZE: usize = 12;
const AEA_MAIN_SALT_SIZE: usize = 32;
const AEA_ENCRYPTED_ROOT_SIZE: usize = 112;
const AEA_MAX_AUTH_DATA: usize = 1 << 20;
const AEA_CACHE_SEGMENTS: usize = 64;
const AEA_READ_AHEAD_SEGMENTS: usize = 4;
const AEA_MAX_SPAN_SEGMENTS: usize = 32;
const AEA_MAX_READ_AHEAD_GAP: u64 = 1 << 20;
const AEA_MAX_READ_AHEAD_BYTES: u64 = 16 << 20;

#[derive(Clone, Debug)]
pub(crate) struct AeaHeader {
    pub(crate) profile_word: u32,
    pub(crate) metadata: BTreeMap<String, Vec<u8>>,
    pub(crate) auth_data: Vec<u8>,
}

#[derive(Clone)]
pub(crate) struct AeaRoot {
    pub(crate) file_size: u64,
    pub(crate) segment_size: u32,
    pub(crate) segments_per_cluster: u32,
    pub(crate) compression: u8,
    pub(crate) cluster_offset: u64,
    pub(crate) cluster_mac: [u8; 32],
    pub(crate) main_key: [u8; 32],
}

#[derive(Clone, Default)]
pub(crate) struct AeaSegment {
    pub(crate) present: bool,
    pub(crate) input_offset: u64,
    pub(crate) output_offset: u64,
    pub(crate) compressed_size: u32,
    pub(crate) decompressed_size: u32,
    pub(crate) checksum: [u8; 32],
    pub(crate) mac: [u8; 32],
    pub(crate) cluster: u32,
    pub(crate) index: u32,
}

fn ok_fcs_url(url: &str) -> bool {
    let ok_scheme =
        url.starts_with("https://") || url.starts_with("http://127.0.0.1") || url.starts_with("http://localhost");
    if !ok_scheme {
        return false;
    }
    let after_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or("");
    let authority = after_scheme.split('/').next().unwrap_or("");
    !authority.contains('@')
}

fn fcs_cache_filename(url: &str) -> String {
    let last = url.trim_end_matches('/').rsplit('/').next().unwrap_or("key");
    let name: String =
        last.chars().map(|c| if c.is_ascii_alphanumeric() || "-_=.".contains(c) { c } else { '_' }).collect();
    format!("{}.pem", name.trim_start_matches('.'))
}

fn parse_aea_metadata(data: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut map = BTreeMap::new();
    let mut cursor = 0usize;
    while cursor < data.len() {
        if data.len() - cursor < 4 {
            bail!("truncated AEA metadata record length");
        }
        let length = u32_le(data, cursor).unwrap() as usize;
        if length < 5 || length > data.len() - cursor {
            bail!("invalid AEA metadata record length {length}");
        }
        let rec = &data[cursor + 4..cursor + length];
        let sep = rec.iter().position(|&b| b == 0).ok_or_else(|| anyhow!("unterminated AEA metadata key"))?;
        if sep == 0 {
            bail!("empty AEA metadata key");
        }
        let key = std::str::from_utf8(&rec[..sep]).context("invalid UTF-8 in AEA metadata key")?.to_string();
        map.insert(key, rec[sep + 1..].to_vec());
        cursor += length;
    }
    Ok(map)
}

pub(crate) fn read_aea_header(remote: &dyn RandomAccess, entry: ArchiveEntry) -> Result<AeaHeader> {
    if entry.size < AEA_HEADER_SIZE as u64 || entry.offset.checked_add(entry.size).is_none_or(|end| end > remote.size())
    {
        bail!("AEA entry exceeds backing archive");
    }
    let prefix = remote.read_bytes_at(entry.offset, AEA_HEADER_SIZE)?;
    if &prefix[..4] != b"AEA1" {
        bail!("invalid AEA magic");
    }
    let profile_word = u32_le(&prefix, 4).unwrap();
    if (profile_word & 0x00ff_ffff) != 1 {
        bail!("unsupported AEA profile {}", profile_word & 0x00ff_ffff);
    }
    let auth_size = u32_le(&prefix, 8).unwrap() as usize;
    if auth_size > AEA_MAX_AUTH_DATA || auth_size as u64 > entry.size - AEA_HEADER_SIZE as u64 {
        bail!("AEA authentication data size {auth_size} is out of bounds");
    }
    let auth_data =
        if auth_size > 0 { remote.read_bytes_at(entry.offset + AEA_HEADER_SIZE as u64, auth_size)? } else { vec![] };
    let metadata = parse_aea_metadata(&auth_data)?;
    Ok(AeaHeader { profile_word, metadata, auth_data })
}

fn resolve_aea_key(header: &AeaHeader, key_cache: Option<&Path>) -> Result<[u8; 32]> {
    let url_bytes = header
        .metadata
        .get("com.apple.wkms.fcs-key-url")
        .ok_or_else(|| anyhow!("AEA metadata does not contain com.apple.wkms.fcs-key-url"))?;
    let url = std::str::from_utf8(url_bytes).context("invalid UTF-8 in com.apple.wkms.fcs-key-url")?;
    if !ok_fcs_url(url) {
        bail!("invalid Apple FCS key URL {url:?}");
    }
    let response = header
        .metadata
        .get("com.apple.wkms.fcs-response")
        .ok_or_else(|| anyhow!("AEA metadata does not contain com.apple.wkms.fcs-response"))?;
    let cached_path = key_cache.map(|dir| dir.join(fcs_cache_filename(url)));
    if let Some(path) = cached_path.as_ref().filter(|p| p.is_file()) {
        if let Ok(pem) = fs::read_to_string(path) {
            if let Ok(key) = unwrap_key(&pem, response) {
                eprintln!("nac-fetch: unwrapped AEA key using cached PEM {}", path.display());
                return Ok(key);
            }
        }
    }
    eprintln!("nac-fetch: fetching Apple FCS key {url}");
    let pem_bytes =
        Source::get_whole(url, MAX_FCS_KEY_SIZE).map_err(|e| anyhow!("download Apple FCS key {url}: {e}"))?;
    let pem = String::from_utf8(pem_bytes).context("Apple FCS key is not UTF-8 PEM")?;
    let key = unwrap_key(&pem, response).map_err(|e| anyhow!("unwrap AEA FCS key: {e}"))?;
    if let Some(path) = cached_path {
        let _ = install_atomic_0600(&path, pem.as_bytes());
    }
    Ok(key)
}

fn verify_aea_mac(key: &[u8], data: &[u8], salt_parts: &[&[u8]], expected: &[u8]) -> Result<()> {
    let salt_len: u64 = salt_parts.iter().map(|s| s.len() as u64).sum();
    let salt_len_bytes = salt_len.to_le_bytes();
    let mut parts: Vec<&[u8]> = Vec::with_capacity(salt_parts.len() + 2);
    parts.extend_from_slice(salt_parts);
    parts.push(data);
    parts.push(&salt_len_bytes);
    let digest = hmac_sha256_parts(key, &parts);
    if !ct_eq(&digest, expected) {
        bail!("AEA MAC mismatch");
    }
    Ok(())
}

pub(crate) fn read_aea_root(
    remote: &dyn RandomAccess,
    entry: ArchiveEntry,
    header: &AeaHeader,
    symmetric_key: &[u8; 32],
) -> Result<AeaRoot> {
    let salt_off = AEA_HEADER_SIZE as u64 + header.auth_data.len() as u64;
    let cluster_rel = salt_off + AEA_MAIN_SALT_SIZE as u64 + AEA_ENCRYPTED_ROOT_SIZE as u64;
    if cluster_rel > entry.size {
        bail!("AEA root header exceeds archive entry");
    }
    let main_salt = remote.read_bytes_at(entry.offset + salt_off, AEA_MAIN_SALT_SIZE)?;
    let enc_root =
        remote.read_bytes_at(entry.offset + salt_off + AEA_MAIN_SALT_SIZE as u64, AEA_ENCRYPTED_ROOT_SIZE)?;
    let mut main_key = [0u8; 32];
    hkdf_sha256(symmetric_key, &main_salt, &[b"AEA_AMK", &header.profile_word.to_le_bytes()], &mut main_key);
    let mut root_key = [0u8; 80];
    hkdf_sha256(&main_key, &[], &[b"AEA_RHEK"], &mut root_key);

    let expected_mac = &enc_root[0..32];
    let ciphertext = &enc_root[32..80];
    let cluster_mac_slice = &enc_root[80..112];
    verify_aea_mac(&root_key[0..32], ciphertext, &[cluster_mac_slice, &header.auth_data], expected_mac)
        .context("AEA root header failed authentication")?;

    let mut plain = [0u8; 48];
    plain.copy_from_slice(ciphertext);
    aes256_ctr_apply(root_key[32..64].try_into().unwrap(), root_key[64..80].try_into().unwrap(), &mut plain);

    let file_size = u64_le(&plain, 0).unwrap();
    let actual_encrypted_size = u64_le(&plain, 8).unwrap();
    let segment_size = u32_le(&plain, 16).unwrap();
    let segments_per_cluster = u32_le(&plain, 20).unwrap();
    let compression = plain[24];
    let checksum = plain[25];
    if file_size == 0 || file_size > i64::MAX as u64 {
        bail!("invalid AEA output size {file_size}");
    }
    if actual_encrypted_size != entry.size {
        bail!("AEA encrypted size is {actual_encrypted_size}, expected {}", entry.size);
    }
    if segment_size == 0 || segments_per_cluster == 0 {
        bail!("AEA has invalid segment layout");
    }
    if (compression != b'e' && compression != b'-') || checksum != 2 {
        bail!("unsupported AEA encoding (compression={compression:#04x}, checksum={checksum})");
    }
    let mut cluster_mac = [0u8; 32];
    cluster_mac.copy_from_slice(cluster_mac_slice);
    Ok(AeaRoot {
        file_size,
        segment_size,
        segments_per_cluster,
        compression,
        cluster_offset: entry.offset + cluster_rel,
        cluster_mac,
        main_key,
    })
}

pub(crate) fn index_aea_clusters(
    remote: &dyn RandomAccess,
    entry: ArchiveEntry,
    root: &AeaRoot,
) -> Result<Vec<AeaSegment>> {
    let entry_end = entry.offset.checked_add(entry.size).ok_or_else(|| anyhow!("AEA entry end overflow"))?;
    let seg_count = root.file_size.div_ceil(root.segment_size as u64);
    if seg_count > 10_000_000 {
        bail!("AEA segment count {seg_count} exceeds limit");
    }
    let mut segments = vec![AeaSegment::default(); seg_count as usize];
    let cluster_segs = root.segments_per_cluster as u64;
    let enc_headers_size = (cluster_segs * 40) as usize;
    let header_size = (cluster_segs * 72 + 32) as usize;
    if header_size > (16 << 20) || header_size as u64 > entry.size {
        bail!("AEA cluster header is too large");
    }

    let mut cluster_mac = root.cluster_mac;
    let mut offset = root.cluster_offset;
    let mut output_size = 0u64;
    let mut cluster_index = 0u32;
    let mut header_data = vec![0u8; header_size];

    while output_size < root.file_size {
        if offset > entry_end || (header_size as u64) > entry_end - offset {
            bail!("AEA cluster {cluster_index} header extends beyond archive");
        }
        remote.read_exact_at(offset, &mut header_data)?;
        let mut cluster_key = [0u8; 32];
        hkdf_sha256(&root.main_key, &[], &[b"AEA_CK", &cluster_index.to_le_bytes()], &mut cluster_key);
        let mut header_key = [0u8; 80];
        hkdf_sha256(&cluster_key, &[], &[b"AEA_CHEK"], &mut header_key);

        let encrypted_headers = &header_data[..enc_headers_size];
        let next_cluster_mac = &header_data[enc_headers_size..enc_headers_size + 32];
        let segment_macs = &header_data[enc_headers_size + 32..];
        verify_aea_mac(&header_key[0..32], encrypted_headers, &[next_cluster_mac, segment_macs], &cluster_mac)
            .with_context(|| format!("AEA cluster {cluster_index} failed authentication"))?;

        let mut plain = encrypted_headers.to_vec();
        aes256_ctr_apply(header_key[32..64].try_into().unwrap(), header_key[64..80].try_into().unwrap(), &mut plain);

        let mut data_offset = offset + header_size as u64;
        for seg_idx in 0..cluster_segs {
            let rec = &plain[(seg_idx * 40) as usize..((seg_idx + 1) * 40) as usize];
            let decomp_size = u32_le(rec, 0).unwrap();
            let comp_size = u32_le(rec, 4).unwrap();
            if decomp_size == 0 {
                if comp_size != 0 {
                    bail!("AEA cluster {cluster_index} segment {seg_idx} has data without output");
                }
                continue;
            }
            if decomp_size > root.segment_size || comp_size == 0 {
                bail!("AEA cluster {cluster_index} segment {seg_idx} has invalid sizes");
            }
            if data_offset > entry_end || comp_size as u64 > entry_end - data_offset {
                bail!("AEA cluster {cluster_index} segment {seg_idx} exceeds encrypted image");
            }
            let global_index = (cluster_index as u64) * cluster_segs + seg_idx;
            if global_index >= segments.len() as u64 {
                bail!("AEA cluster {cluster_index} segment {seg_idx} exceeds segment count");
            }
            let out_off = global_index * (root.segment_size as u64);
            if out_off + decomp_size as u64 > root.file_size {
                bail!("AEA cluster {cluster_index} segment {seg_idx} exceeds declared output");
            }
            let seg = &mut segments[global_index as usize];
            seg.present = true;
            seg.input_offset = data_offset;
            seg.output_offset = out_off;
            seg.compressed_size = comp_size;
            seg.decompressed_size = decomp_size;
            seg.checksum.copy_from_slice(&rec[8..40]);
            seg.mac.copy_from_slice(&segment_macs[(seg_idx * 32) as usize..((seg_idx + 1) * 32) as usize]);
            seg.cluster = cluster_index;
            seg.index = seg_idx as u32;
            data_offset += comp_size as u64;
            output_size += decomp_size as u64;
            if output_size > root.file_size {
                bail!("AEA segment data exceeds declared output size");
            }
        }
        offset = data_offset;
        cluster_mac.copy_from_slice(next_cluster_mac);
        cluster_index = cluster_index.checked_add(1).ok_or_else(|| anyhow!("AEA cluster count overflow"))?;
    }
    Ok(segments)
}

fn decode_aea_segment(root: &AeaRoot, seg: &AeaSegment, encrypted: &[u8]) -> Result<Vec<u8>> {
    if encrypted.len() != seg.compressed_size as usize {
        bail!("AEA segment size mismatch");
    }
    let mut cluster_key = [0u8; 32];
    hkdf_sha256(&root.main_key, &[], &[b"AEA_CK", &seg.cluster.to_le_bytes()], &mut cluster_key);
    let mut seg_key = [0u8; 80];
    hkdf_sha256(&cluster_key, &[], &[b"AEA_SK", &seg.index.to_le_bytes()], &mut seg_key);
    verify_aea_mac(&seg_key[0..32], encrypted, &[], &seg.mac)
        .with_context(|| format!("AEA cluster {} segment {} failed authentication", seg.cluster, seg.index))?;
    let mut compressed = encrypted.to_vec();
    aes256_ctr_apply(seg_key[32..64].try_into().unwrap(), seg_key[64..80].try_into().unwrap(), &mut compressed);
    let decoded = if seg.compressed_size == seg.decompressed_size {
        compressed
    } else if root.compression == b'e' {
        lzfse_decode(&compressed, seg.decompressed_size as usize)
            .with_context(|| format!("decompress AEA cluster {} segment {}", seg.cluster, seg.index))?
    } else {
        bail!("unsupported AEA compression {:#04x}", root.compression);
    };
    if decoded.len() != seg.decompressed_size as usize {
        bail!("AEA cluster {} segment {} decoded size mismatch", seg.cluster, seg.index);
    }
    let digest = sha256_bytes(&decoded);
    if !ct_eq(&digest, &seg.checksum) {
        bail!("AEA cluster {} segment {} failed SHA-256 checksum", seg.cluster, seg.index);
    }
    Ok(decoded)
}

struct AeaCacheState {
    cache: HashMap<usize, (Vec<u8>, u64)>,
    tick: u64,
    prefetched: BTreeMap<usize, Vec<u8>>,
    last_access: Option<usize>,
    sequential_run: usize,
}

/// Random-access authenticated AEA1 reader with a 64-segment LRU cache and ascending read-ahead.
pub(crate) struct AeaReader {
    remote: Arc<dyn RandomAccess>,
    root: AeaRoot,
    segments: Vec<AeaSegment>,
    state: Mutex<AeaCacheState>,
}

impl AeaReader {
    pub(crate) fn open(
        remote: Arc<dyn RandomAccess>,
        entry: ArchiveEntry,
        key_cache: Option<&Path>,
    ) -> Result<Arc<Self>> {
        let header = read_aea_header(&*remote, entry)?;
        let key = resolve_aea_key(&header, key_cache)?;
        Self::open_with_key(remote, entry, &header, &key)
    }

    pub(crate) fn open_with_key(
        remote: Arc<dyn RandomAccess>,
        entry: ArchiveEntry,
        header: &AeaHeader,
        symmetric_key: &[u8; 32],
    ) -> Result<Arc<Self>> {
        let root = read_aea_root(&*remote, entry, header, symmetric_key)?;
        let segments = index_aea_clusters(&*remote, entry, &root)?;
        Ok(Arc::new(Self {
            remote,
            root,
            segments,
            state: Mutex::new(AeaCacheState {
                cache: HashMap::new(),
                tick: 0,
                prefetched: BTreeMap::new(),
                last_access: None,
                sequential_run: 0,
            }),
        }))
    }

    fn run_end(&self, first_idx: usize, limit: usize, bound: usize) -> usize {
        let first = &self.segments[first_idx];
        let mut end = first.input_offset + first.compressed_size as u64;
        let mut last = first_idx;
        while last + 1 - first_idx < limit && last + 1 <= bound {
            let next = &self.segments[last + 1];
            if !next.present
                || next.input_offset < end
                || next.input_offset - end > AEA_MAX_READ_AHEAD_GAP
                || next.input_offset + next.compressed_size as u64 - first.input_offset > AEA_MAX_READ_AHEAD_BYTES
            {
                break;
            }
            end = next.input_offset + next.compressed_size as u64;
            last += 1;
        }
        last
    }

    fn fetch_run(&self, state: &mut AeaCacheState, first_idx: usize, last_idx: usize) -> Result<()> {
        let first = &self.segments[first_idx];
        let last = &self.segments[last_idx];
        let total = (last.input_offset + last.compressed_size as u64 - first.input_offset) as usize;
        let run = self.remote.read_bytes_at(first.input_offset, total)?;
        for idx in first_idx..=last_idx {
            let item = &self.segments[idx];
            let at = (item.input_offset - first.input_offset) as usize;
            state.prefetched.insert(idx, run[at..at + item.compressed_size as usize].to_vec());
        }
        Ok(())
    }

    fn prefetch_span(&self, state: &mut AeaCacheState, first_idx: usize, last_idx: usize) -> Result<()> {
        let missing = (first_idx..=last_idx)
            .filter(|i| !state.cache.contains_key(i) && !state.prefetched.contains_key(i))
            .count();
        if missing < 2 {
            return Ok(());
        }
        state.prefetched.clear();
        let mut idx = first_idx;
        while idx <= last_idx {
            if state.cache.contains_key(&idx) || !self.segments[idx].present {
                idx += 1;
                continue;
            }
            let mut last = self.run_end(idx, usize::MAX, last_idx);
            while last > idx && state.cache.contains_key(&last) {
                last -= 1;
            }
            self.fetch_run(state, idx, last)?;
            idx = last + 1;
        }
        Ok(())
    }

    fn ensure_segment(&self, state: &mut AeaCacheState, seg_idx: usize) -> Result<()> {
        if state.last_access != Some(seg_idx) {
            let ascending = state.last_access.is_some_and(|prev| seg_idx == prev + 1);
            state.sequential_run = if ascending { state.sequential_run + 1 } else { 0 };
            state.last_access = Some(seg_idx);
        }
        if let Some((_, t)) = state.cache.get_mut(&seg_idx) {
            state.tick += 1;
            *t = state.tick;
            return Ok(());
        }
        if seg_idx >= self.segments.len() || !self.segments[seg_idx].present {
            bail!("AEA segment {seg_idx} is missing");
        }
        let encrypted = if let Some(bytes) = state.prefetched.remove(&seg_idx) {
            bytes
        } else {
            state.prefetched.clear();
            let limit = if state.sequential_run > 0 {
                AEA_READ_AHEAD_SEGMENTS.min(2usize << (state.sequential_run - 1).min(1))
            } else {
                1
            };
            let last = self.run_end(seg_idx, limit, self.segments.len() - 1);
            if last == seg_idx {
                let info = &self.segments[seg_idx];
                self.remote.read_bytes_at(info.input_offset, info.compressed_size as usize)?
            } else {
                self.fetch_run(state, seg_idx, last)?;
                state.prefetched.remove(&seg_idx).unwrap()
            }
        };
        let decoded = decode_aea_segment(&self.root, &self.segments[seg_idx], &encrypted)?;
        if state.cache.len() >= AEA_CACHE_SEGMENTS {
            let victim = state.cache.iter().min_by_key(|(_, (_, t))| *t).map(|(&k, _)| k);
            if let Some(victim) = victim {
                state.cache.remove(&victim);
            }
        }
        state.tick += 1;
        let tick = state.tick;
        state.cache.insert(seg_idx, (decoded, tick));
        Ok(())
    }
}

impl RandomAccess for AeaReader {
    fn size(&self) -> u64 {
        self.root.file_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() || offset >= self.root.file_size {
            return Ok(0);
        }
        let wanted = buf.len().min((self.root.file_size - offset) as usize);
        let seg_size = self.root.segment_size as u64;
        let first_seg = (offset / seg_size) as usize;
        let last_seg = ((offset + wanted as u64 - 1) / seg_size) as usize;

        let mut state = self.state.lock().unwrap();
        if last_seg > first_seg && last_seg < self.segments.len() && last_seg - first_seg < AEA_MAX_SPAN_SEGMENTS {
            self.prefetch_span(&mut state, first_seg, last_seg)?;
        }
        let mut written = 0usize;
        while written < wanted {
            let pos = offset + written as u64;
            let seg_idx = (pos / seg_size) as usize;
            self.ensure_segment(&mut state, seg_idx)?;
            let info = &self.segments[seg_idx];
            if pos < info.output_offset {
                bail!("AEA segment has invalid output offset");
            }
            let inside = (pos - info.output_offset) as usize;
            let decoded = &state.cache[&seg_idx].0;
            if inside >= decoded.len() {
                bail!("AEA segment {seg_idx} offset out of range");
            }
            let count = (wanted - written).min(decoded.len() - inside);
            buf[written..written + count].copy_from_slice(&decoded[inside..inside + count]);
            written += count;
        }
        Ok(written)
    }
}

// ---------------------------------------------------------------------------
// Random-access APFS reader + LZBITMAP resource-fork reader (ported from iOSStore)
// ---------------------------------------------------------------------------

const APFS_OBJ_TYPE_NXSB: u32 = 0x01;
const APFS_OBJ_TYPE_BTREE: u32 = 0x02;
const APFS_OBJ_TYPE_BTREE_NODE: u32 = 0x03;
const APFS_OBJ_TYPE_FSTREE: u32 = 0x0e;
const APFS_OBJ_NOHEADER: u32 = 0x2000_0000;
const APFS_OBJ_TYPE_MASK: u32 = 0x0000_ffff;
const APFS_BTNODE_ROOT: u16 = 0x0001;
const APFS_BTNODE_LEAF: u16 = 0x0002;
const APFS_BTNODE_FIXED_KV: u16 = 0x0004;
const APFS_BTNODE_NOHEADER: u16 = 0x0010;
const APFS_NX_MAGIC: u32 = 0x4253_584e; // NXSB
const APFS_APSB_MAGIC: u32 = 0x4253_5041; // APSB
const APFS_J_TYPE_INODE: u8 = 3;
const APFS_J_TYPE_XATTR: u8 = 4;
const APFS_J_TYPE_FILE_EXTENT: u8 = 8;
const APFS_J_TYPE_DIR_REC: u8 = 9;
const APFS_ROOT_DIR: u64 = 2;
const APFS_DT_DIR: u16 = 4;
const APFS_XATTR_DATA_STREAM: u16 = 0x0001;
const APFS_INO_EXT_TYPE_DSTREAM: u8 = 8;
const DECMPFS_MAGIC: u32 = 0x636d_7066; // "cmpf" LE ("fpmc" on disk)
const MAX_APFS_READ_FILE: u64 = 512 << 20;

pub(crate) fn apfs_fletcher64(data: &[u8]) -> u64 {
    const MOD: u64 = 0xffff_ffff;
    let (mut sum1, mut sum2) = (0u64, 0u64);
    for (i, chunk) in data.chunks_exact(4).enumerate() {
        sum1 += u32::from_le_bytes(chunk.try_into().unwrap()) as u64;
        sum2 += sum1;
        if i % 1024 == 1023 {
            sum1 %= MOD;
            sum2 %= MOD;
        }
    }
    sum1 %= MOD;
    sum2 %= MOD;
    let check1 = MOD - ((sum1 + sum2) % MOD);
    let check2 = MOD - ((sum1 + check1) % MOD);
    (check2 << 32) | check1
}

pub(crate) fn apfs_verify_object(block: &[u8]) -> bool {
    block.len() >= 8 && u64_le(block, 0) == Some(apfs_fletcher64(&block[8..]))
}

#[derive(Clone, Copy)]
struct ApfsObjHeader {
    xid: u64,
    type_and_flags: u32,
}

impl ApfsObjHeader {
    fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 32 {
            bail!("APFS object header too short");
        }
        Ok(Self { xid: u64_le(data, 16).unwrap(), type_and_flags: u32_le(data, 24).unwrap() })
    }

    fn object_type(self) -> u32 {
        self.type_and_flags & APFS_OBJ_TYPE_MASK
    }
}

fn apfs_read_block(reader: &dyn RandomAccess, block_num: u64, block_size: u32) -> Result<Vec<u8>> {
    let off = block_num.checked_mul(block_size as u64).ok_or_else(|| anyhow!("APFS block offset overflow"))?;
    reader.read_bytes_at(off, block_size as usize)
}

fn apfs_read_object(reader: &dyn RandomAccess, block_num: u64, block_size: u32) -> Result<(ApfsObjHeader, Vec<u8>)> {
    let mut block = apfs_read_block(reader, block_num, block_size)?;
    if block.len() < 34 {
        bail!("APFS object block too short");
    }
    if block_size == 4096
        && block[..32].iter().all(|&b| b == 0)
        && (u16_le(&block, 32).unwrap() & APFS_BTNODE_NOHEADER) != 0
    {
        let flags = u16_le(&block, 32).unwrap();
        let obj_type = if flags & APFS_BTNODE_ROOT != 0 { APFS_OBJ_TYPE_BTREE } else { APFS_OBJ_TYPE_BTREE_NODE };
        block[8..16].copy_from_slice(&block_num.to_le_bytes());
        block[24..28].copy_from_slice(&(APFS_OBJ_NOHEADER | obj_type).to_le_bytes());
        block[28..32].copy_from_slice(&APFS_OBJ_TYPE_FSTREE.to_le_bytes());
        let sum = apfs_fletcher64(&block[8..]);
        block[0..8].copy_from_slice(&sum.to_le_bytes());
    }
    if !apfs_verify_object(&block) {
        bail!("APFS block {block_num} failed Fletcher-64 checksum");
    }
    let header = ApfsObjHeader::parse(&block)?;
    Ok((header, block))
}

struct NxSuperblock {
    xid: u64,
    block_size: u32,
    xp_desc_blocks: u32,
    xp_desc_base: u64,
    omap_oid: u64,
    fs_oids: Vec<u64>,
}

impl NxSuperblock {
    fn parse(block: &[u8]) -> Result<Self> {
        let header = ApfsObjHeader::parse(block)?;
        if block.len() < 184 || u32_le(block, 32) != Some(APFS_NX_MAGIC) {
            bail!("not an APFS NXSB superblock");
        }
        let block_size = u32_le(block, 36).unwrap();
        let xp_desc_blocks = u32_le(block, 104).unwrap();
        let xp_desc_base = u64_le(block, 112).unwrap();
        let omap_oid = u64_le(block, 160).unwrap();
        let max_fs = (u32_le(block, 180).unwrap() as usize).min(100);
        let mut fs_oids = Vec::with_capacity(max_fs);
        for i in 0..max_fs {
            if let Some(oid) = u64_le(block, 184 + 8 * i) {
                fs_oids.push(oid);
            }
        }
        Ok(Self { xid: header.xid, block_size, xp_desc_blocks, xp_desc_base, omap_oid, fs_oids })
    }
}

struct BTreeNode {
    header: ApfsObjHeader,
    flags: u16,
    toc: Vec<(u16, u16, u16, u16)>,
    block: Vec<u8>,
    key_area_off: usize,
    val_area_end: usize,
    has_info: bool,
    info_key_size: u32,
    info_val_size: u32,
}

impl BTreeNode {
    fn is_leaf(&self) -> bool {
        (self.flags & APFS_BTNODE_LEAF) != 0
    }
    fn is_fixed_kv(&self) -> bool {
        (self.flags & APFS_BTNODE_FIXED_KV) != 0
    }

    fn parse(block: Vec<u8>) -> Result<Self> {
        let header = ApfsObjHeader::parse(&block)?;
        if block.len() < 56 {
            bail!("APFS B-tree node too short");
        }
        let flags = u16_le(&block, 32).unwrap();
        let nkeys = u32_le(&block, 36).unwrap() as usize;
        let table_space_off = u16_le(&block, 40).unwrap() as usize;
        let table_space_len = u16_le(&block, 42).unwrap() as usize;
        let toc_start = 56 + table_space_off;
        let key_area_off = toc_start + table_space_len;
        let is_root = (flags & APFS_BTNODE_ROOT) != 0;
        let (has_info, info_key_size, info_val_size, val_area_end) = if is_root {
            if block.len() < 40 {
                bail!("APFS B-tree root info too short");
            }
            let info = block.len() - 40;
            (true, u32_le(&block, info + 8).unwrap(), u32_le(&block, info + 12).unwrap(), info)
        } else {
            (false, 0, 0, block.len())
        };
        let fixed = (flags & APFS_BTNODE_FIXED_KV) != 0;
        let entry_size = if fixed { 4 } else { 8 };
        if toc_start > block.len() || nkeys.saturating_mul(entry_size) > block.len() - toc_start {
            bail!("APFS B-tree TOC out of bounds");
        }
        let mut toc = Vec::with_capacity(nkeys);
        for i in 0..nkeys {
            let at = toc_start + i * entry_size;
            if fixed {
                toc.push((u16_le(&block, at).unwrap(), 0, u16_le(&block, at + 2).unwrap(), 0));
            } else {
                toc.push((
                    u16_le(&block, at).unwrap(),
                    u16_le(&block, at + 2).unwrap(),
                    u16_le(&block, at + 4).unwrap(),
                    u16_le(&block, at + 6).unwrap(),
                ));
            }
        }
        Ok(Self { header, flags, toc, block, key_area_off, val_area_end, has_info, info_key_size, info_val_size })
    }

    fn key(&self, index: usize, fixed_key_size: u32) -> Result<&[u8]> {
        let (k_off, k_len, _, _) = self.toc[index];
        let start = self.key_area_off + k_off as usize;
        let len = if self.is_fixed_kv() { fixed_key_size as usize } else { k_len as usize };
        self.block.get(start..start + len).ok_or_else(|| anyhow!("APFS B-tree key out of bounds"))
    }

    fn value(&self, index: usize, fixed_val_size: u32) -> Result<&[u8]> {
        let (_, _, v_off, v_len) = self.toc[index];
        let len = if !self.is_leaf() {
            8
        } else if self.is_fixed_kv() {
            fixed_val_size as usize
        } else {
            v_len as usize
        };
        if v_off as usize > self.val_area_end {
            bail!("APFS B-tree value offset out of bounds");
        }
        let start = self.val_area_end - v_off as usize;
        if start < self.key_area_off || start + len > self.block.len() {
            bail!("APFS B-tree value out of bounds");
        }
        Ok(&self.block[start..start + len])
    }

    fn child_oid(&self, index: usize) -> Result<u64> {
        let v = self.value(index, 8)?;
        u64_le(v, 0).ok_or_else(|| anyhow!("APFS B-tree child pointer truncated"))
    }
}

struct BTreeCtx<'a> {
    reader: &'a dyn RandomAccess,
    block_size: u32,
    fixed_key_size: u32,
    fixed_val_size: u32,
    omap_root: Option<u64>,
    sealed_tree_base: Option<u64>,
}

fn apfs_read_child(node: &BTreeNode, index: usize, ctx: &BTreeCtx<'_>) -> Result<BTreeNode> {
    let raw_child = node.child_oid(index)?;
    let child_oid = if (node.header.type_and_flags & APFS_OBJ_NOHEADER) != 0 {
        let base = ctx.sealed_tree_base.ok_or_else(|| anyhow!("sealed APFS tree lacks root OID"))?;
        base.checked_add(raw_child).ok_or_else(|| anyhow!("sealed child OID overflow"))?
    } else {
        raw_child
    };
    let block_num = match ctx.omap_root {
        Some(omap) => apfs_omap_lookup(ctx.reader, omap, ctx.block_size, child_oid)?,
        None => child_oid,
    };
    let (_, data) = apfs_read_object(ctx.reader, block_num, ctx.block_size)?;
    BTreeNode::parse(data)
}

fn apfs_open_tree<'a>(
    reader: &'a dyn RandomAccess,
    root_block: u64,
    block_size: u32,
    fixed_key_size: u32,
    fixed_val_size: u32,
    omap_root: Option<u64>,
    sealed_tree_base: Option<u64>,
) -> Result<(BTreeNode, BTreeCtx<'a>)> {
    let (_, data) = apfs_read_object(reader, root_block, block_size)?;
    let node = BTreeNode::parse(data)?;
    let fks = if node.has_info && node.info_key_size > 0 { node.info_key_size } else { fixed_key_size };
    let fvs = if node.has_info && node.info_val_size > 0 { node.info_val_size } else { fixed_val_size };
    Ok((node, BTreeCtx { reader, block_size, fixed_key_size: fks, fixed_val_size: fvs, omap_root, sealed_tree_base }))
}

fn apfs_btree_lookup_node(
    node: &BTreeNode,
    ctx: &BTreeCtx<'_>,
    cmp: &dyn Fn(&[u8]) -> Result<std::cmp::Ordering>,
    depth: u32,
) -> Result<Option<Vec<u8>>> {
    if depth > 64 {
        bail!("APFS B-tree depth exceeded");
    }
    if node.is_leaf() {
        for i in 0..node.toc.len() {
            match cmp(node.key(i, ctx.fixed_key_size)?)? {
                std::cmp::Ordering::Equal => return Ok(Some(node.value(i, ctx.fixed_val_size)?.to_vec())),
                std::cmp::Ordering::Greater => return Ok(None),
                std::cmp::Ordering::Less => {}
            }
        }
        return Ok(None);
    }
    let mut child_idx = None;
    for i in 0..node.toc.len() {
        if cmp(node.key(i, ctx.fixed_key_size)?)? != std::cmp::Ordering::Greater {
            child_idx = Some(i);
        } else {
            break;
        }
    }
    let Some(idx) = child_idx else { return Ok(None) };
    let child = apfs_read_child(node, idx, ctx)?;
    apfs_btree_lookup_node(&child, ctx, cmp, depth + 1)
}

fn apfs_btree_scan_node(
    node: &BTreeNode,
    ctx: &BTreeCtx<'_>,
    cmp: &dyn Fn(&[u8]) -> Result<std::cmp::Ordering>,
    out: &mut Vec<(Vec<u8>, Vec<u8>)>,
    depth: u32,
) -> Result<bool> {
    if depth > 64 {
        bail!("APFS B-tree depth exceeded");
    }
    if node.is_leaf() {
        for i in 0..node.toc.len() {
            let k = node.key(i, ctx.fixed_key_size)?;
            match cmp(k)? {
                std::cmp::Ordering::Equal => out.push((k.to_vec(), node.value(i, ctx.fixed_val_size)?.to_vec())),
                std::cmp::Ordering::Greater => return Ok(false),
                std::cmp::Ordering::Less => {}
            }
        }
        return Ok(true);
    }
    let mut first_child = 0usize;
    let mut saw_less = false;
    for i in 0..node.toc.len() {
        match cmp(node.key(i, ctx.fixed_key_size)?)? {
            std::cmp::Ordering::Less => {
                first_child = i;
                saw_less = true;
            }
            std::cmp::Ordering::Equal => break,
            std::cmp::Ordering::Greater => {
                if !saw_less {
                    return Ok(false);
                }
                break;
            }
        }
    }
    for i in first_child..node.toc.len() {
        if i > first_child && cmp(node.key(i, ctx.fixed_key_size)?)? == std::cmp::Ordering::Greater {
            return Ok(false);
        }
        let child = apfs_read_child(node, i, ctx)?;
        if !apfs_btree_scan_node(&child, ctx, cmp, out, depth + 1)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn apfs_omap_lookup(reader: &dyn RandomAccess, omap_tree_root: u64, block_size: u32, target_oid: u64) -> Result<u64> {
    let cmp = |key: &[u8]| -> Result<std::cmp::Ordering> {
        let oid = u64_le(key, 0).ok_or_else(|| anyhow!("APFS OMAP key too short"))?;
        Ok(oid.cmp(&target_oid))
    };
    let (node, ctx) = apfs_open_tree(reader, omap_tree_root, block_size, 16, 16, None, None)?;
    if let Some(val) = apfs_btree_lookup_node(&node, &ctx, &cmp, 0)? {
        return u64_le(&val, 8).ok_or_else(|| anyhow!("APFS OMAP value too short"));
    }
    let mut entries = Vec::new();
    apfs_btree_scan_node(&node, &ctx, &cmp, &mut entries, 0)?;
    if entries.is_empty() {
        bail!("APFS OMAP lookup failed for OID {target_oid}");
    }
    let mut best_xid = 0u64;
    let mut best_paddr = 0u64;
    for (k, v) in entries {
        if let (Some(xid), Some(paddr)) = (u64_le(&k, 8), u64_le(&v, 8)) {
            if xid >= best_xid {
                best_xid = xid;
                best_paddr = paddr;
            }
        }
    }
    if best_paddr == 0 {
        bail!("APFS OMAP OID {target_oid} resolved to paddr 0");
    }
    Ok(best_paddr)
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ApfsFileExtent {
    pub(crate) logical_addr: u64,
    pub(crate) length: u64,
    pub(crate) phys_block_num: u64,
}

pub(crate) struct ApfsVolume {
    reader: Arc<dyn RandomAccess>,
    block_size: u32,
    vol_omap_root: u64,
    catalog_root: u64,
    sealed_tree_base: u64,
    fext_tree_oid: u64,
}

/// If `reader` is a GPT-partitioned disk image rather than a raw APFS container,
/// locate the first GPT partition starting with an `NXSB` container superblock
/// and return a sliced `OffsetSource` rooted at that partition.
fn unwrap_apfs_container(reader: Arc<dyn RandomAccess>) -> Result<Arc<dyn RandomAccess>> {
    if reader.size() < 4096 {
        bail!("APFS image is too small ({} bytes)", reader.size());
    }
    let head = reader.read_bytes_at(0, 36)?;
    if &head[32..36] == b"NXSB" {
        return Ok(reader);
    }
    for sector in [512u64, 4096u64] {
        if sector + 92 > reader.size() {
            continue;
        }
        let gpt = reader.read_bytes_at(sector, 92)?;
        if &gpt[..8] != b"EFI PART" {
            continue;
        }
        let entries_lba = u64_le(&gpt, 72).unwrap();
        let count = (u32_le(&gpt, 80).unwrap() as u64).min(128);
        let entry_size = u32_le(&gpt, 84).unwrap() as usize;
        if entry_size < 56 || entry_size > 4096 {
            continue;
        }
        let Some(table_off) = entries_lba.checked_mul(sector) else { continue };
        for i in 0..count {
            let Some(off) = table_off.checked_add(i * entry_size as u64) else { break };
            if off + entry_size as u64 > reader.size() {
                break;
            }
            let entry = reader.read_bytes_at(off, entry_size)?;
            if entry[..16].iter().all(|&b| b == 0) {
                continue;
            }
            let first_lba = u64_le(&entry, 32).unwrap();
            let last_lba = u64_le(&entry, 40).unwrap();
            let Some(part_off) = first_lba.checked_mul(sector) else { continue };
            if part_off + 36 > reader.size() {
                continue;
            }
            let probe = reader.read_bytes_at(part_off, 36)?;
            if &probe[32..36] == b"NXSB" {
                let part_size = if last_lba >= first_lba {
                    (last_lba - first_lba + 1).saturating_mul(sector).min(reader.size() - part_off)
                } else {
                    reader.size() - part_off
                };
                return Ok(Arc::new(OffsetSource::new(reader, part_off, part_size)?));
            }
        }
    }
    bail!("no APFS container (NXSB) found in image")
}

impl ApfsVolume {
    pub(crate) fn open(reader: Arc<dyn RandomAccess>) -> Result<Self> {
        let reader = unwrap_apfs_container(reader)?;
        let mut nxsb = {
            let block = reader.read_bytes_at(0, 4096)?;
            if !apfs_verify_object(&block) {
                bail!("APFS block 0 failed checksum");
            }
            let first = NxSuperblock::parse(&block)?;
            if first.block_size != 4096 {
                let full = reader.read_bytes_at(0, first.block_size as usize)?;
                if !apfs_verify_object(&full) {
                    bail!("APFS block 0 failed checksum");
                }
                NxSuperblock::parse(&full)?
            } else {
                first
            }
        };
        // Scan checkpoint descriptor area for newest valid NXSB.
        if nxsb.block_size == 0 {
            bail!("APFS NXSB has zero block size");
        }
        if reader.size() >= nxsb.block_size as u64 {
            let max_blocks = (nxsb.xp_desc_blocks as u64).min(65536);
            let max_block_idx = (reader.size() - nxsb.block_size as u64) / nxsb.block_size as u64;
            let mut best: Option<NxSuperblock> = None;
            let mut best_xid = nxsb.xid;
            for i in 0..max_blocks {
                let Some(block_num) = nxsb.xp_desc_base.checked_add(i) else { break };
                if block_num > max_block_idx {
                    continue;
                }
                let blk = apfs_read_block(&*reader, block_num, nxsb.block_size)?;
                if !apfs_verify_object(&blk) {
                    continue;
                }
                let Ok(hdr) = ApfsObjHeader::parse(&blk) else { continue };
                if hdr.object_type() != APFS_OBJ_TYPE_NXSB {
                    continue;
                }
                if let Ok(cand) = NxSuperblock::parse(&blk) {
                    if cand.xid > best_xid {
                        best_xid = cand.xid;
                        best = Some(cand);
                    }
                }
            }
            if let Some(newer) = best {
                nxsb = newer;
            }
        }

        let block_size = nxsb.block_size;
        let (_, omap_blk) = apfs_read_object(&*reader, nxsb.omap_oid, block_size)?;
        let container_omap_root = u64_le(&omap_blk, 48).ok_or_else(|| anyhow!("truncated container OMAP"))?;
        let vol_oid = *nxsb.fs_oids.iter().find(|&&o| o != 0).ok_or_else(|| anyhow!("no volume in APFS container"))?;
        let vol_block = apfs_omap_lookup(&*reader, container_omap_root, block_size, vol_oid)?;
        let (_, vol_data) = apfs_read_object(&*reader, vol_block, block_size)?;
        if vol_data.len() < 1040 || u32_le(&vol_data, 32) != Some(APFS_APSB_MAGIC) {
            bail!("not an APFS volume superblock");
        }
        let vol_omap_oid = u64_le(&vol_data, 128).unwrap();
        let root_tree_oid = u64_le(&vol_data, 136).unwrap();
        let fext_tree_oid = u64_le(&vol_data, 704 + 256 + 72).unwrap();
        let (_, vol_omap_blk) = apfs_read_object(&*reader, vol_omap_oid, block_size)?;
        let vol_omap_root = u64_le(&vol_omap_blk, 48).ok_or_else(|| anyhow!("truncated volume OMAP"))?;
        let catalog_root = apfs_omap_lookup(&*reader, vol_omap_root, block_size, root_tree_oid)?;
        Ok(Self { reader, block_size, vol_omap_root, catalog_root, sealed_tree_base: root_tree_oid, fext_tree_oid })
    }

    fn catalog_cmp(oid: u64, j_type: u8, key: &[u8]) -> Result<std::cmp::Ordering> {
        let raw = u64_le(key, 0).ok_or_else(|| anyhow!("APFS catalog key too short"))?;
        let k_oid = raw & 0x0fff_ffff_ffff_ffff;
        let k_type = ((raw >> 60) & 0xf) as u8;
        Ok(k_oid.cmp(&oid).then_with(|| k_type.cmp(&j_type)))
    }

    fn resolve_oid(&self, path: &str) -> Result<u64> {
        let trimmed = path.trim_matches('/');
        if trimmed.is_empty() {
            return Ok(APFS_ROOT_DIR);
        }
        let parts: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
        let mut parent = APFS_ROOT_DIR;
        let (root_node, ctx) = apfs_open_tree(
            &*self.reader,
            self.catalog_root,
            self.block_size,
            0,
            0,
            Some(self.vol_omap_root),
            Some(self.sealed_tree_base),
        )?;
        for (i, &component) in parts.iter().enumerate() {
            let mut entries = Vec::new();
            apfs_btree_scan_node(
                &root_node,
                &ctx,
                &|k| Self::catalog_cmp(parent, APFS_J_TYPE_DIR_REC, k),
                &mut entries,
                0,
            )?;
            let mut found = None;
            for (k, v) in entries {
                let name = decode_drec_name(&k);
                if name.as_deref() == Some(component) {
                    if v.len() < 18 {
                        bail!("APFS drec value too short");
                    }
                    found = Some((u64_le(&v, 0).unwrap(), u16_le(&v, 16).unwrap() & 0x000f));
                    break;
                }
            }
            let (file_id, file_type) = found.ok_or_else(|| anyhow!("APFS file not found: {path}"))?;
            if i + 1 == parts.len() {
                return Ok(file_id);
            }
            if file_type != APFS_DT_DIR {
                bail!("APFS path component {component} is not a directory");
            }
            parent = file_id;
        }
        bail!("APFS file not found: {path}")
    }

    fn lookup_xattr_raw(&self, oid: u64, name: &str) -> Result<Option<Vec<u8>>> {
        let mut search = name.as_bytes().to_vec();
        search.push(0);
        let (root_node, ctx) = apfs_open_tree(
            &*self.reader,
            self.catalog_root,
            self.block_size,
            0,
            0,
            Some(self.vol_omap_root),
            Some(self.sealed_tree_base),
        )?;
        apfs_btree_lookup_node(
            &root_node,
            &ctx,
            &|k| {
                let ord = Self::catalog_cmp(oid, APFS_J_TYPE_XATTR, k)?;
                if ord != std::cmp::Ordering::Equal {
                    return Ok(ord);
                }
                let tail = if k.len() > 10 { &k[10..] } else { &[] };
                Ok(tail.cmp(&search))
            },
            0,
        )
    }

    fn data_extents(&self, private_id: u64) -> Result<Vec<ApfsFileExtent>> {
        let mut extents = Vec::new();
        if self.fext_tree_oid != 0 {
            let (node, ctx) = apfs_open_tree(&*self.reader, self.fext_tree_oid, self.block_size, 16, 16, None, None)?;
            let mut entries = Vec::new();
            apfs_btree_scan_node(
                &node,
                &ctx,
                &|k| {
                    let id = u64_le(k, 0).ok_or_else(|| anyhow!("APFS fext key too short"))?;
                    Ok(id.cmp(&private_id))
                },
                &mut entries,
                0,
            )?;
            for (k, v) in entries {
                if k.len() < 16 || v.len() < 16 {
                    bail!("APFS fext record too short");
                }
                extents.push(ApfsFileExtent {
                    logical_addr: u64_le(&k, 8).unwrap(),
                    length: u64_le(&v, 0).unwrap() & 0x00ff_ffff_ffff_ffff,
                    phys_block_num: u64_le(&v, 8).unwrap(),
                });
            }
            extents.sort_by_key(|e| e.logical_addr);
            return Ok(extents);
        }
        let (node, ctx) = apfs_open_tree(
            &*self.reader,
            self.catalog_root,
            self.block_size,
            0,
            0,
            Some(self.vol_omap_root),
            Some(self.sealed_tree_base),
        )?;
        let mut entries = Vec::new();
        apfs_btree_scan_node(
            &node,
            &ctx,
            &|k| Self::catalog_cmp(private_id, APFS_J_TYPE_FILE_EXTENT, k),
            &mut entries,
            0,
        )?;
        for (k, v) in entries {
            if k.len() < 16 || v.len() < 24 {
                bail!("APFS extent record too short");
            }
            extents.push(ApfsFileExtent {
                logical_addr: u64_le(&k, 8).unwrap(),
                length: u64_le(&v, 0).unwrap() & 0x00ff_ffff_ffff_ffff,
                phys_block_num: u64_le(&v, 8).unwrap(),
            });
        }
        extents.sort_by_key(|e| e.logical_addr);
        Ok(extents)
    }

    fn lookup_inode(&self, oid: u64) -> Result<(u64, u64)> {
        let (root_node, ctx) = apfs_open_tree(
            &*self.reader,
            self.catalog_root,
            self.block_size,
            0,
            0,
            Some(self.vol_omap_root),
            Some(self.sealed_tree_base),
        )?;
        let val = apfs_btree_lookup_node(&root_node, &ctx, &|k| Self::catalog_cmp(oid, APFS_J_TYPE_INODE, k), 0)?
            .ok_or_else(|| anyhow!("APFS object {oid} has no inode record"))?;
        if val.len() < 92 {
            bail!("APFS inode record for {oid} is too short ({} bytes)", val.len());
        }
        let private_id = u64_le(&val, 8).unwrap();
        let mut size = u64_le(&val, 84).unwrap();
        if let Some(xf_count) = u16_le(&val, 92) {
            let count = xf_count as usize;
            let mut at = 96 + 4 * count;
            for i in 0..count {
                let desc = 96 + 4 * i;
                if desc + 4 > val.len() {
                    break;
                }
                let x_type = val[desc];
                let x_len = u16_le(&val, desc + 2).unwrap() as usize;
                if x_type == APFS_INO_EXT_TYPE_DSTREAM {
                    if let Some(ds_size) = u64_le(&val, at) {
                        size = ds_size;
                    }
                    break;
                }
                at = at.saturating_add((x_len + 7) & !7);
            }
        }
        Ok((private_id, size))
    }

    fn lookup_xattr_bytes(&self, oid: u64, name: &str) -> Result<Option<Vec<u8>>> {
        let Some(raw) = self.lookup_xattr_raw(oid, name)? else {
            return Ok(None);
        };
        if raw.len() < 4 {
            bail!("APFS xattr {name} truncated");
        }
        let flags = u16_le(&raw, 0).unwrap();
        if (flags & APFS_XATTR_DATA_STREAM) != 0 {
            if raw.len() < 4 + 16 {
                bail!("APFS stream xattr {name} truncated");
            }
            let obj_id = u64_le(&raw, 4).unwrap();
            let stream_size = u64_le(&raw, 12).unwrap();
            if stream_size > MAX_APFS_READ_FILE {
                bail!("APFS stream xattr {name} exceeds size limit ({stream_size} bytes)");
            }
            let extents = self.data_extents(obj_id)?;
            let fork = ApfsForkReader::new(Arc::clone(&self.reader), self.block_size, &extents, stream_size)?;
            Ok(Some(fork.read_bytes_at(0, stream_size as usize)?))
        } else {
            let data_len = u16_le(&raw, 2).unwrap() as usize;
            if 4 + data_len > raw.len() {
                bail!("APFS inline xattr {name} truncated");
            }
            Ok(Some(raw[4..4 + data_len].to_vec()))
        }
    }

    fn open_resource_fork(&self, oid: u64, path: &str) -> Result<Arc<dyn RandomAccess>> {
        let rsrc_val = self
            .lookup_xattr_raw(oid, "com.apple.ResourceFork")?
            .ok_or_else(|| anyhow!("{path} has no com.apple.ResourceFork xattr"))?;
        if rsrc_val.len() < 4 + 16 || (u16_le(&rsrc_val, 0).unwrap() & APFS_XATTR_DATA_STREAM) == 0 {
            bail!("{path}: com.apple.ResourceFork is not a data stream");
        }
        let obj_id = u64_le(&rsrc_val, 4).unwrap();
        let fork_size = u64_le(&rsrc_val, 12).unwrap();
        let extents = self.data_extents(obj_id)?;
        Ok(Arc::new(ApfsForkReader::new(Arc::clone(&self.reader), self.block_size, &extents, fork_size)?))
    }

    /// Open any APFS regular file as a `RandomAccess` stream, transparently handling
    /// regular extents as well as `com.apple.decmpfs` (LZBITMAP type 14, LZVN type 8,
    /// LZFSE type 12, and inline types 7 / 11 / 13).
    pub(crate) fn open_file(&self, path: &str) -> Result<Arc<dyn RandomAccess>> {
        let oid = self.resolve_oid(path)?;
        if let Some(hdr) = self.lookup_xattr_bytes(oid, "com.apple.decmpfs")? {
            if hdr.len() < 16 || u32_le(&hdr, 0) != Some(DECMPFS_MAGIC) {
                bail!("{path}: invalid com.apple.decmpfs header");
            }
            let comp_type = u32_le(&hdr, 4).unwrap();
            let uncompressed_size = u64_le(&hdr, 8).unwrap();
            let payload = &hdr[16..];
            match comp_type {
                7 => {
                    let expected = usize::try_from(uncompressed_size).map_err(|_| anyhow!("size overflow"))?;
                    let data = lzvn_decode_block(payload, expected)
                        .with_context(|| format!("{path}: decode inline LZVN decmpfs"))?;
                    return Ok(Arc::new(MemorySource(data)));
                }
                11 => {
                    let expected = usize::try_from(uncompressed_size).map_err(|_| anyhow!("size overflow"))?;
                    let data = if payload.first() != Some(&b'b') && payload.len() == expected + 1 {
                        payload[1..].to_vec()
                    } else {
                        lzfse_decode(payload, expected)
                            .with_context(|| format!("{path}: decode inline LZFSE decmpfs"))?
                    };
                    if data.len() != expected {
                        bail!("{path}: inline LZFSE decoded {} bytes, expected {expected}", data.len());
                    }
                    return Ok(Arc::new(MemorySource(data)));
                }
                13 => {
                    let expected = usize::try_from(uncompressed_size).map_err(|_| anyhow!("size overflow"))?;
                    let data = if payload.first() == Some(&0xff) && payload.len() == expected + 1 {
                        payload[1..].to_vec()
                    } else {
                        lzbitmap_decompress(payload, expected)
                            .with_context(|| format!("{path}: decode inline LZBITMAP decmpfs"))?
                    };
                    if data.len() != expected {
                        bail!("{path}: inline LZBITMAP decoded {} bytes, expected {expected}", data.len());
                    }
                    return Ok(Arc::new(MemorySource(data)));
                }
                8 => {
                    let fork = self.open_resource_fork(oid, path)?;
                    return Ok(Arc::new(DecmpfsForkReader::new(fork, uncompressed_size, DecmpfsMethod::Lzvn)?));
                }
                12 => {
                    let fork = self.open_resource_fork(oid, path)?;
                    return Ok(Arc::new(DecmpfsForkReader::new(fork, uncompressed_size, DecmpfsMethod::Lzfse)?));
                }
                14 => {
                    let fork = self.open_resource_fork(oid, path)?;
                    return Ok(Arc::new(DecmpfsForkReader::new(fork, uncompressed_size, DecmpfsMethod::LzBitmap)?));
                }
                other => bail!("{path}: unsupported com.apple.decmpfs compression type {other}"),
            }
        }
        let (private_id, file_size) = self.lookup_inode(oid)?;
        if file_size == 0 {
            return Ok(Arc::new(MemorySource(Vec::new())));
        }
        let extents = self.data_extents(private_id)?;
        Ok(Arc::new(ApfsForkReader::new(Arc::clone(&self.reader), self.block_size, &extents, file_size)?))
    }

    /// Read an entire APFS file into memory (extents, LZBITMAP, LZVN, LZFSE, or inline decmpfs).
    #[allow(dead_code)]
    pub(crate) fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let file = self.open_file(path)?;
        let size = file.size();
        if size > MAX_APFS_READ_FILE {
            bail!("{path}: file size {size} exceeds read_file limit");
        }
        file.read_bytes_at(0, size as usize)
    }

    /// Open a compressed (or regular) APFS file as a random-access stream (used by dyld shared cache).
    pub(crate) fn open_lzbitmap_file(&self, path: &str) -> Result<Arc<dyn RandomAccess>> {
        self.open_file(path)
    }
}

fn decode_drec_name(key: &[u8]) -> Option<String> {
    if key.len() >= 12 {
        let len = (u32_le(key, 8)? & 0x3ff) as usize;
        if 12 + len <= key.len() {
            let slice = &key[12..12 + len];
            let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            return std::str::from_utf8(&slice[..nul]).ok().map(str::to_string);
        }
    }
    if key.len() >= 10 {
        let len = u16_le(key, 8)? as usize;
        if 10 + len <= key.len() {
            let slice = &key[10..10 + len];
            let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            return std::str::from_utf8(&slice[..nul]).ok().map(str::to_string);
        }
    }
    None
}

struct ForkSpan {
    logical: u64,
    physical: u64,
    length: u64,
}

/// Presents an APFS file or xattr data stream's extents as a contiguous `RandomAccess` stream.
pub(crate) struct ApfsForkReader {
    reader: Arc<dyn RandomAccess>,
    logical_size: u64,
    spans: Vec<ForkSpan>,
}

impl ApfsForkReader {
    pub(crate) fn new(
        reader: Arc<dyn RandomAccess>,
        block_size: u32,
        extents: &[ApfsFileExtent],
        logical_size: u64,
    ) -> Result<Self> {
        if block_size == 0 && !extents.is_empty() {
            bail!("APFS fork has zero block size");
        }
        let mut spans = Vec::with_capacity(extents.len());
        for e in extents {
            if e.length == 0 {
                continue;
            }
            let phys = e
                .phys_block_num
                .checked_mul(block_size as u64)
                .ok_or_else(|| anyhow!("APFS extent physical offset overflow"))?;
            if e.logical_addr.checked_add(e.length).is_none() {
                bail!("APFS extent logical range overflow");
            }
            spans.push(ForkSpan { logical: e.logical_addr, physical: phys, length: e.length });
        }
        spans.sort_by_key(|s| s.logical);
        Ok(Self { reader, logical_size, spans })
    }
}

impl RandomAccess for ApfsForkReader {
    fn size(&self) -> u64 {
        self.logical_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() || offset >= self.logical_size {
            return Ok(0);
        }
        let to_read = buf.len().min((self.logical_size - offset) as usize);
        let mut total = 0usize;
        while total < to_read {
            let pos = offset + total as u64;
            let wanted = (to_read - total) as u64;
            if let Some(span) = self.spans.iter().find(|s| pos >= s.logical && pos < s.logical + s.length) {
                let avail = span.logical + span.length - pos;
                let chunk = wanted.min(avail) as usize;
                self.reader.read_exact_at(span.physical + (pos - span.logical), &mut buf[total..total + chunk])?;
                total += chunk;
            } else {
                let next_start =
                    self.spans.iter().filter(|s| s.logical > pos).map(|s| s.logical).min().unwrap_or(self.logical_size);
                let avail = next_start.saturating_sub(pos);
                let chunk = wanted.min(avail) as usize;
                if chunk == 0 {
                    break;
                }
                buf[total..total + chunk].fill(0);
                total += chunk;
            }
        }
        Ok(total)
    }
}

/// Resource-fork compression algorithms sharing Apple's 64 KiB block offset table layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecmpfsMethod {
    /// Type 8: LZVN resource fork.
    Lzvn,
    /// Type 12: LZFSE resource fork.
    Lzfse,
    /// Type 14: LZBITMAP resource fork.
    LzBitmap,
}

/// Random-access reader over an APFS decmpfs resource fork (LZVN / LZFSE / LZBITMAP; 64 KiB blocks, 128-block LRU).
pub(crate) struct DecmpfsForkReader {
    source: Arc<dyn RandomAccess>,
    size: u64,
    method: DecmpfsMethod,
    offsets: Vec<u32>,
    cache: Mutex<(HashMap<usize, (Vec<u8>, u64)>, u64)>,
}

impl DecmpfsForkReader {
    const BLOCK_SIZE: u64 = 65536;
    const MAX_CACHED_BLOCKS: usize = 128;

    pub(crate) fn new(source: Arc<dyn RandomAccess>, output_size: u64, method: DecmpfsMethod) -> Result<Self> {
        let source_size = source.size();
        if source_size < 8 || output_size == 0 {
            bail!("invalid decmpfs resource fork size");
        }
        let first = source.read_bytes_at(0, 4)?;
        let table_size = u32_le(&first, 0).unwrap() as u64;
        let block_count = output_size.div_ceil(Self::BLOCK_SIZE);
        let expected_table = block_count
            .checked_add(1)
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(|| anyhow!("decmpfs table overflow"))?;
        if table_size != expected_table || table_size > source_size {
            bail!("decmpfs index has size {table_size}, expected {expected_table}");
        }
        let table = source.read_bytes_at(0, table_size as usize)?;
        let mut offsets = Vec::with_capacity((table_size / 4) as usize);
        for chunk in table.chunks_exact(4) {
            offsets.push(u32::from_le_bytes(chunk.try_into().unwrap()));
        }
        for i in 0..offsets.len() - 1 {
            let start = offsets[i] as u64;
            let end = offsets[i + 1] as u64;
            if start < table_size || end <= start || end > source_size || end - start > Self::BLOCK_SIZE + 1 {
                bail!("decmpfs block {i} has invalid range {start}..{end}");
            }
        }
        if (*offsets.last().unwrap() as u64) != source_size {
            bail!("decmpfs index does not cover resource fork");
        }
        Ok(Self { source, size: output_size, method, offsets, cache: Mutex::new((HashMap::new(), 0)) })
    }
}

impl RandomAccess for DecmpfsForkReader {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() || offset >= self.size {
            return Ok(0);
        }
        let wanted = buf.len().min((self.size - offset) as usize);
        let mut guard = self.cache.lock().unwrap();
        let (cache, tick) = &mut *guard;
        let mut written = 0usize;
        while written < wanted {
            let pos = offset + written as u64;
            let idx = (pos / Self::BLOCK_SIZE) as usize;
            let inside = (pos % Self::BLOCK_SIZE) as usize;
            if !cache.contains_key(&idx) {
                let start = self.offsets[idx] as u64;
                let end = self.offsets[idx + 1] as u64;
                let compressed = self.source.read_bytes_at(start, (end - start) as usize)?;
                let expected = (self.size - (idx as u64) * Self::BLOCK_SIZE).min(Self::BLOCK_SIZE) as usize;
                let plain = match self.method {
                    DecmpfsMethod::LzBitmap => {
                        if compressed.first() == Some(&0xff) {
                            compressed[1..].to_vec()
                        } else {
                            lzbitmap_decompress(&compressed, expected)
                                .with_context(|| format!("decode LZBITMAP block {idx}"))?
                        }
                    }
                    DecmpfsMethod::Lzvn => {
                        lzvn_decode_block(&compressed, expected).with_context(|| format!("decode LZVN block {idx}"))?
                    }
                    DecmpfsMethod::Lzfse => {
                        if compressed.first() != Some(&b'b') && compressed.len() == expected + 1 {
                            compressed[1..].to_vec()
                        } else {
                            lzfse_decode(&compressed, expected).with_context(|| format!("decode LZFSE block {idx}"))?
                        }
                    }
                };
                if plain.len() != expected {
                    bail!("decmpfs block {idx} decoded {} bytes, expected {expected}", plain.len());
                }
                if cache.len() >= Self::MAX_CACHED_BLOCKS {
                    let victim = cache.iter().min_by_key(|(_, (_, t))| *t).map(|(&k, _)| k);
                    if let Some(victim) = victim {
                        cache.remove(&victim);
                    }
                }
                *tick += 1;
                cache.insert(idx, (plain, *tick));
            } else {
                *tick += 1;
                cache.get_mut(&idx).unwrap().1 = *tick;
            }
            let plain = &cache[&idx].0;
            let count = (wanted - written).min(plain.len() - inside);
            buf[written..written + count].copy_from_slice(&plain[inside..inside + count]);
            written += count;
        }
        Ok(written)
    }
}

/// Convenience wrapper for an APFS type-14 LZBITMAP resource fork reader.
#[cfg(test)]
pub(crate) struct LzBitmapForkReader;

#[cfg(test)]
impl LzBitmapForkReader {
    pub(crate) fn new(source: Arc<dyn RandomAccess>, output_size: u64) -> Result<DecmpfsForkReader> {
        DecmpfsForkReader::new(source, output_size, DecmpfsMethod::LzBitmap)
    }
}

// ---------------------------------------------------------------------------
// Split arm64e dyld shared cache v5 + Mach-O __LINKEDIT rebuild (ported from iOSStore)
// ---------------------------------------------------------------------------

const DYLD_HEADER_SIZE: usize = 568;
const DYLD_SUBCACHE_ENTRY_SIZE: usize = 56;
const DYLD_IMAGE_INFO_SIZE: usize = 32;
const DYLD_MAX_SUBCACHES: usize = 128;
const DYLD_MAX_IMAGES: usize = 100_000;
const DYLD_MAX_PRIMARY_SIZE: u64 = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SubcacheEntry {
    pub(crate) uuid: [u8; 16],
    pub(crate) vm_offset: u64,
    pub(crate) suffix: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DyldMapping {
    pub(crate) address: u64,
    pub(crate) size: u64,
    pub(crate) file_offset: u64,
    pub(crate) slide_info_offset: u64,
    pub(crate) slide_info_size: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct MemberHeader {
    pub(crate) uuid: [u8; 16],
    pub(crate) size: u64,
    pub(crate) mappings: Vec<DyldMapping>,
}

fn is_arm64e_magic(header: &[u8]) -> bool {
    let Some(magic) = header.get(..16) else { return false };
    let nul = magic.iter().position(|&b| b == 0).unwrap_or(magic.len());
    &magic[..nul] == b"dyld_v1  arm64e"
}

fn dyld_slice(bytes: &[u8], off: usize, len: usize) -> Result<&[u8]> {
    let end = off.checked_add(len).ok_or_else(|| anyhow!("dyld range overflow"))?;
    bytes.get(off..end).ok_or_else(|| anyhow!("dyld range {off}..{end} outside buffer"))
}

fn dyld_cstr(bytes: &[u8]) -> Result<String> {
    let nul = bytes.iter().position(|&b| b == 0).ok_or_else(|| anyhow!("unterminated dyld string"))?;
    Ok(std::str::from_utf8(&bytes[..nul]).context("invalid UTF-8 in dyld string")?.to_string())
}

impl MemberHeader {
    pub(crate) fn read(reader: &dyn RandomAccess) -> Result<Self> {
        let size = reader.size();
        if size < DYLD_HEADER_SIZE as u64 {
            bail!("dyld cache member is too small ({size} bytes)");
        }
        let header = reader.read_bytes_at(0, DYLD_HEADER_SIZE)?;
        if !is_arm64e_magic(&header) {
            bail!("unsupported dyld cache member format");
        }
        let offset = u32_le(&header, 312).unwrap() as u64;
        let count = u32_le(&header, 316).unwrap() as usize;
        if count == 0 || count > 64 || offset + (count as u64) * 56 > size {
            bail!("dyld cache member has invalid mappings");
        }
        let table = reader.read_bytes_at(offset, count * 56)?;
        let mut mappings = Vec::with_capacity(count);
        for i in 0..count {
            let rec = &table[i * 56..(i + 1) * 56];
            let m = DyldMapping {
                address: u64_le(rec, 0).unwrap(),
                size: u64_le(rec, 8).unwrap(),
                file_offset: u64_le(rec, 16).unwrap(),
                slide_info_offset: u64_le(rec, 24).unwrap(),
                slide_info_size: u64_le(rec, 32).unwrap(),
            };
            let invalid = m.size == 0
                || m.address.checked_add(m.size).is_none()
                || m.file_offset.checked_add(m.size).is_none_or(|e| e > size)
                || (m.slide_info_size != 0
                    && m.slide_info_offset.checked_add(m.slide_info_size).is_none_or(|e| e > size));
            if invalid {
                bail!("dyld cache member contains an invalid mapping");
            }
            mappings.push(m);
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&header[88..104]);
        Ok(Self { uuid, size, mappings })
    }

    pub(crate) fn mapping_for_address(&self, address: u64) -> Option<&DyldMapping> {
        self.mappings.iter().find(|m| m.address <= address && address < m.address + m.size)
    }
}

pub(crate) struct PrimaryIndex {
    pub(crate) uuid: [u8; 16],
    pub(crate) subcaches: Vec<SubcacheEntry>,
    bytes: Vec<u8>,
    images_offset: usize,
    images_count: usize,
}

impl PrimaryIndex {
    pub(crate) fn read(reader: &dyn RandomAccess) -> Result<Self> {
        let size = reader.size();
        if !(DYLD_HEADER_SIZE as u64..=DYLD_MAX_PRIMARY_SIZE).contains(&size) {
            bail!("dyld primary cache has invalid size {size}");
        }
        let bytes = reader.read_bytes_at(0, size as usize)?;
        if !is_arm64e_magic(&bytes) {
            bail!("unsupported dyld shared-cache format");
        }
        let sub_off = u32_le(&bytes, 392).unwrap() as usize;
        let sub_count = u32_le(&bytes, 396).unwrap() as usize;
        if sub_count > DYLD_MAX_SUBCACHES {
            bail!("dyld subcache count exceeds limit");
        }
        let table = dyld_slice(&bytes, sub_off, sub_count * DYLD_SUBCACHE_ENTRY_SIZE)?;
        let mut subcaches = Vec::with_capacity(sub_count);
        for i in 0..sub_count {
            let entry = &table[i * DYLD_SUBCACHE_ENTRY_SIZE..(i + 1) * DYLD_SUBCACHE_ENTRY_SIZE];
            let suffix = dyld_cstr(&entry[24..56])?;
            if suffix.is_empty() || suffix.contains('/') || suffix.contains('\\') {
                bail!("invalid dyld subcache suffix {suffix:?}");
            }
            let mut uuid = [0u8; 16];
            uuid.copy_from_slice(&entry[0..16]);
            subcaches.push(SubcacheEntry { uuid, vm_offset: u64_le(entry, 16).unwrap(), suffix });
        }
        let images_offset = u32_le(&bytes, 448).unwrap() as usize;
        let images_count = u32_le(&bytes, 452).unwrap() as usize;
        if images_count == 0 || images_count > DYLD_MAX_IMAGES {
            bail!("dyld image count {images_count} is invalid");
        }
        dyld_slice(&bytes, images_offset, images_count * DYLD_IMAGE_INFO_SIZE)?;
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&bytes[88..104]);
        Ok(Self { uuid, subcaches, bytes, images_offset, images_count })
    }

    pub(crate) fn image_address(&self, path: &str) -> Result<Option<u64>> {
        let table = dyld_slice(&self.bytes, self.images_offset, self.images_count * DYLD_IMAGE_INFO_SIZE)?;
        for i in 0..self.images_count {
            let image = &table[i * DYLD_IMAGE_INFO_SIZE..(i + 1) * DYLD_IMAGE_INFO_SIZE];
            let path_off = u32_le(image, 24).unwrap() as usize;
            let len = 4096usize.min(self.bytes.len().saturating_sub(path_off.min(self.bytes.len())));
            let slice = dyld_slice(&self.bytes, path_off, len)?;
            let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            if std::str::from_utf8(&slice[..nul]).ok() == Some(path) {
                return Ok(Some(u64_le(image, 0).unwrap()));
            }
        }
        Ok(None)
    }

    pub(crate) fn candidate_for_address(&self, base: u64, address: u64) -> Option<&SubcacheEntry> {
        if address < base {
            return None;
        }
        let relative = address - base;
        let mut best: Option<&SubcacheEntry> = None;
        for entry in &self.subcaches {
            if entry.vm_offset <= relative && best.is_none_or(|b| entry.vm_offset >= b.vm_offset) {
                best = Some(entry);
            }
        }
        best
    }
}

#[derive(Clone, Debug)]
struct MachSegment {
    name: String,
    address: u64,
    memory_size: u64,
    file_size: u64,
}

#[derive(Clone, Copy, Debug)]
struct LoadCommand {
    kind: u32,
    offset: usize,
    size: usize,
}

struct ImageLayout {
    header: [u8; 32],
    commands: Vec<u8>,
    segments: Vec<MachSegment>,
    load_commands: Vec<LoadCommand>,
}

impl ImageLayout {
    fn command_bytes(&self, cmd: LoadCommand) -> &[u8] {
        &self.commands[cmd.offset..cmd.offset + cmd.size]
    }

    fn first(&self, kind: u32) -> Option<LoadCommand> {
        self.load_commands.iter().copied().find(|c| c.kind == kind)
    }
}

fn read_image_layout(reader: &dyn RandomAccess, offset: u64) -> Result<ImageLayout> {
    let size = reader.size();
    if offset.checked_add(32).is_none_or(|e| e > size) {
        bail!("dyld image header is outside cache member");
    }
    let mut header = [0u8; 32];
    reader.read_exact_at(offset, &mut header)?;
    if u32_le(&header, 0) != Some(0xfeed_facf) {
        bail!("dyld image is not a 64-bit Mach-O");
    }
    let cmd_count = u32_le(&header, 16).unwrap() as usize;
    let cmd_size = u32_le(&header, 20).unwrap() as usize;
    if cmd_size > (16 << 20) || offset + 32 + cmd_size as u64 > size {
        bail!("dyld image has invalid load commands");
    }
    let commands = reader.read_bytes_at(offset + 32, cmd_size)?;
    let mut cursor = 0usize;
    let mut load_commands = Vec::with_capacity(cmd_count);
    let mut segments = Vec::new();
    for _ in 0..cmd_count {
        let kind = u32_le(&commands, cursor).ok_or_else(|| anyhow!("truncated load command"))?;
        let length = u32_le(&commands, cursor + 4).ok_or_else(|| anyhow!("truncated load command size"))? as usize;
        if length < 8 || cursor.checked_add(length).is_none_or(|e| e > cmd_size) {
            bail!("dyld image has invalid load command size");
        }
        load_commands.push(LoadCommand { kind, offset: cursor, size: length });
        if kind == 0x19 {
            let seg = dyld_slice(&commands, cursor, 72)?;
            let raw_name = &seg[8..24];
            let nul = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
            let name = std::str::from_utf8(&raw_name[..nul]).context("invalid UTF-8 in segment name")?.to_string();
            segments.push(MachSegment {
                name,
                address: u64_le(seg, 24).unwrap(),
                memory_size: u64_le(seg, 32).unwrap(),
                file_size: u64_le(seg, 48).unwrap(),
            });
        }
        cursor += length;
    }
    if segments.is_empty() {
        bail!("dyld image has no segments");
    }
    Ok(ImageLayout { header, commands, segments, load_commands })
}

struct CacheMember {
    reader: Arc<dyn RandomAccess>,
    header: MemberHeader,
}

enum CacheBackend {
    Apfs(ApfsVolume),
    #[cfg(test)]
    Memory(BTreeMap<String, Arc<dyn RandomAccess>>),
}

pub(crate) struct SystemOsCache {
    backend: CacheBackend,
    pub(crate) index: PrimaryIndex,
    pub(crate) base_address: u64,
    members: BTreeMap<String, CacheMember>,
}

impl SystemOsCache {
    pub(crate) fn open_apfs(shared: Arc<dyn RandomAccess>) -> Result<Self> {
        let volume = ApfsVolume::open(shared).context("mount SystemOS APFS volume")?;
        let primary_reader = volume.open_lzbitmap_file(ARM64E_CACHE_PATH)?;
        Self::init(CacheBackend::Apfs(volume), primary_reader)
    }

    #[cfg(test)]
    pub(crate) fn from_members(
        primary: Arc<dyn RandomAccess>,
        subcaches: BTreeMap<String, Arc<dyn RandomAccess>>,
    ) -> Result<Self> {
        Self::init(CacheBackend::Memory(subcaches), primary)
    }

    fn init(backend: CacheBackend, primary_reader: Arc<dyn RandomAccess>) -> Result<Self> {
        let primary_header = MemberHeader::read(&*primary_reader).context("parse dyld primary header")?;
        let index = PrimaryIndex::read(&*primary_reader).context("index dyld primary cache")?;
        let base_address =
            primary_header.mappings.first().ok_or_else(|| anyhow!("dyld cache primary has no mappings"))?.address;
        let mut members = BTreeMap::new();
        members.insert(String::new(), CacheMember { reader: primary_reader, header: primary_header });
        Ok(Self { backend, index, base_address, members })
    }

    fn open_member(&self, suffix: &str) -> Result<CacheMember> {
        if suffix.contains('/') || suffix.contains('\\') {
            bail!("invalid dyld cache suffix {suffix:?}");
        }
        let expected_uuid = if suffix.is_empty() {
            self.index.uuid
        } else {
            self.index
                .subcaches
                .iter()
                .find(|s| s.suffix == suffix)
                .ok_or_else(|| anyhow!("unknown dyld subcache {suffix}"))?
                .uuid
        };
        let reader = match &self.backend {
            CacheBackend::Apfs(vol) => vol.open_lzbitmap_file(&format!("{ARM64E_CACHE_PATH}{suffix}"))?,
            #[cfg(test)]
            CacheBackend::Memory(map) => {
                Arc::clone(map.get(suffix).ok_or_else(|| anyhow!("missing in-memory dyld subcache {suffix}"))?)
            }
        };
        let header = MemberHeader::read(&*reader).with_context(|| format!("parse dyld member {suffix}"))?;
        if header.uuid != expected_uuid {
            bail!("dyld subcache {suffix} UUID differs from primary index");
        }
        Ok(CacheMember { reader, header })
    }

    fn member_suffix_for_address(&self, address: u64) -> Result<String> {
        if let Some(primary) = self.members.get("") {
            if primary.header.mapping_for_address(address).is_some() {
                return Ok(String::new());
            }
        }
        let entry = self
            .index
            .candidate_for_address(self.base_address, address)
            .ok_or_else(|| anyhow!("dyld address {address:#x} is outside indexed subcaches"))?;
        Ok(entry.suffix.clone())
    }

    fn cached_member(&mut self, suffix: &str) -> Result<&CacheMember> {
        if !self.members.contains_key(suffix) {
            let member = self.open_member(suffix)?;
            self.members.insert(suffix.to_string(), member);
        }
        Ok(self.members.get(suffix).unwrap())
    }

    fn read_vm_region(&mut self, mut address: u64, output: &mut [u8]) -> Result<()> {
        let mut written = 0usize;
        while written < output.len() {
            let suffix = self.member_suffix_for_address(address)?;
            let member = self.cached_member(&suffix)?;
            let mapping = *member
                .header
                .mapping_for_address(address)
                .ok_or_else(|| anyhow!("dyld member {suffix} does not map {address:#x}"))?;
            let count = ((output.len() - written) as u64).min(mapping.address + mapping.size - address) as usize;
            let file_off = mapping.file_offset + (address - mapping.address);
            member.reader.read_exact_at(file_off, &mut output[written..written + count])?;
            written += count;
            address = address.checked_add(count as u64).ok_or_else(|| anyhow!("dyld VM address overflow"))?;
        }
        Ok(())
    }

    fn read_member_at(&mut self, suffix: &str, offset: u64, output: &mut [u8]) -> Result<()> {
        let member = self.cached_member(suffix)?;
        if offset.checked_add(output.len() as u64).is_none_or(|e| e > member.header.size) {
            bail!("dyld member {suffix} read exceeds file size");
        }
        member.reader.read_exact_at(offset, output)
    }

    fn image_layout(&mut self, path: &str) -> Result<(u64, ImageLayout)> {
        let address = self.index.image_address(path)?.ok_or_else(|| anyhow!("{path} is absent from dyld cache"))?;
        let suffix = self.member_suffix_for_address(address)?;
        let member = self.cached_member(&suffix)?;
        let mapping = member
            .header
            .mapping_for_address(address)
            .ok_or_else(|| anyhow!("dyld image header address {address:#x} is not mapped"))?;
        let offset = mapping.file_offset + (address - mapping.address);
        let layout = read_image_layout(&*member.reader, offset)?;
        Ok((address, layout))
    }

    fn mapping_for_address(&mut self, address: u64) -> Result<(String, DyldMapping)> {
        let suffix = self.member_suffix_for_address(address)?;
        let member = self.cached_member(&suffix)?;
        let mapping = *member
            .header
            .mapping_for_address(address)
            .ok_or_else(|| anyhow!("dyld address {address:#x} is not mapped"))?;
        Ok((suffix, mapping))
    }
}

// ---------------------------------------------------------------------------
// Mach-O export, slide v5 decoding, export-trie walk, and __LINKEDIT rebuild
// ---------------------------------------------------------------------------

const LC_SYMTAB: u32 = 2;
const LC_DYSYMTAB: u32 = 0xb;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_DATA_IN_CODE: u32 = 0x29;
const LC_FUNCTION_VARIANTS: u32 = 0x37;
const MAX_SYMBOLS: usize = 4 << 20;
const MACHO_PAGE_SIZE: u64 = 16384;
const MAX_EXPORTED_IMAGE: u64 = 128 << 20;

struct OutputSegment {
    original: MachSegment,
    offset: u64,
    file_size: u64,
    memory_size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExportSymbol {
    pub(crate) name: Vec<u8>,
    pub(crate) kind: u8,
    pub(crate) section: u8,
    pub(crate) description: u16,
    pub(crate) value: u64,
}

fn cmd_u32(bytes: &[u8], off: usize) -> Result<u32> {
    u32_le(bytes, off).ok_or_else(|| anyhow!("truncated Mach-O command"))
}

fn cmd_u64(bytes: &[u8], off: usize) -> Result<u64> {
    u64_le(bytes, off).ok_or_else(|| anyhow!("truncated Mach-O command"))
}

fn set_u32(bytes: &mut [u8], off: usize, val: u64) -> Result<()> {
    let v = u32::try_from(val).map_err(|_| anyhow!("Mach-O offset {val} exceeds u32"))?;
    let slot = bytes.get_mut(off..off + 4).ok_or_else(|| anyhow!("truncated Mach-O command"))?;
    slot.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

fn set_u64(bytes: &mut [u8], off: usize, val: u64) -> Result<()> {
    let slot = bytes.get_mut(off..off + 8).ok_or_else(|| anyhow!("truncated Mach-O command"))?;
    slot.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn page_align(val: u64) -> Result<u64> {
    val.checked_add(MACHO_PAGE_SIZE - 1)
        .map(|v| v & !(MACHO_PAGE_SIZE - 1))
        .ok_or_else(|| anyhow!("page alignment overflow"))
}

fn align_eight(buf: &mut Vec<u8>) {
    let aligned = buf.len().div_ceil(8) * 8;
    buf.resize(aligned, 0);
}

/// Decode a single dyld shared cache slide-info v5 pointer entry into `(rebased_target, next_delta_words)`.
pub(crate) fn decode_slide_v5_pointer(pointer: u64, value_add: u64) -> (u64, usize) {
    let target = if pointer == 0 {
        0
    } else {
        let mut t = pointer & ((1u64 << 34) - 1);
        if (pointer >> 63) == 0 {
            t |= ((pointer >> 34) & 0xff) << 56;
        }
        value_add.wrapping_add(t)
    };
    let next = ((pointer >> 52) & 0x7ff) as usize;
    (target, next)
}

pub(crate) fn read_uleb128(input: &[u8], cursor: &mut usize) -> Result<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while shift <= 63 {
        if *cursor >= input.len() {
            bail!("truncated dyld ULEB128");
        }
        let byte = input[*cursor];
        *cursor += 1;
        result |= ((byte & 0x7f) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    bail!("dyld ULEB128 is too long")
}

fn read_cstring<'a>(input: &'a [u8], cursor: &mut usize) -> Result<&'a [u8]> {
    if *cursor > input.len() {
        bail!("invalid dyld string offset");
    }
    let tail = &input[*cursor..];
    let nul = tail.iter().position(|&b| b == 0).ok_or_else(|| anyhow!("unterminated dyld string"))?;
    *cursor += nul + 1;
    Ok(&tail[..nul])
}

fn walk_export_node(
    input: &[u8],
    at: usize,
    name: &[u8],
    base: u64,
    visited: &mut BTreeSet<usize>,
    output: &mut Vec<ExportSymbol>,
    depth: usize,
) -> Result<()> {
    if depth > 4096 || output.len() > 100_000 || !visited.insert(at) {
        bail!("invalid dyld export trie graph");
    }
    let mut cursor = at;
    let terminal_size = read_uleb128(input, &mut cursor)? as usize;
    if terminal_size > input.len() || cursor.checked_add(terminal_size).is_none_or(|end| end >= input.len()) {
        bail!("invalid dyld export terminal");
    }
    let terminal_end = cursor + terminal_size;
    if terminal_size != 0 {
        let flags = read_uleb128(input, &mut cursor)?;
        let mut reexport_name = Vec::new();
        if flags == 8 {
            let _ordinal = read_uleb128(input, &mut cursor)?;
            let imported = read_cstring(input, &mut cursor)?;
            reexport_name.extend_from_slice(imported);
        } else if flags == 0x10 {
            let _resolver = read_uleb128(input, &mut cursor)?;
        }
        let mut value = read_uleb128(input, &mut cursor)?;
        if (flags & 0x3) <= 1 && flags != 8 {
            value = value.checked_add(base).ok_or_else(|| anyhow!("export address overflow"))?;
        }
        if (flags & 0x3) != 0 || flags == 8 {
            let mut full_name = Vec::with_capacity(name.len() + 1 + reexport_name.len());
            full_name.extend_from_slice(name);
            full_name.push(0);
            full_name.extend_from_slice(&reexport_name);
            output.push(ExportSymbol { name: full_name, kind: 0x0b, section: 0, description: 0, value });
        }
    }
    cursor = terminal_end;
    if cursor >= input.len() {
        bail!("missing dyld export child count");
    }
    let children = input[cursor] as usize;
    cursor += 1;
    for _ in 0..children {
        let edge = read_cstring(input, &mut cursor)?;
        let child = read_uleb128(input, &mut cursor)? as usize;
        let mut child_name = Vec::with_capacity(name.len() + edge.len());
        child_name.extend_from_slice(name);
        child_name.extend_from_slice(edge);
        walk_export_node(input, child, &child_name, base, visited, output, depth + 1)?;
    }
    visited.remove(&at);
    Ok(())
}

/// Extract re-export and non-regular exported symbols from an `LC_DYLD_EXPORTS_TRIE` payload.
pub(crate) fn read_reexports(input: &[u8], base: u64) -> Result<Vec<ExportSymbol>> {
    let mut output = Vec::new();
    if input.is_empty() {
        return Ok(output);
    }
    let mut visited = BTreeSet::new();
    walk_export_node(input, 0, &[], base, &mut visited, &mut output, 0)?;
    Ok(output)
}

fn first_section_offset(layout: &ImageLayout) -> Result<u64> {
    for &cmd in &layout.load_commands {
        if cmd.kind != 0x19 {
            continue;
        }
        let raw = layout.command_bytes(cmd);
        if raw.len() < 14 || &raw[8..14] != b"__TEXT" {
            continue;
        }
        let base = cmd_u64(raw, 24)?;
        let count = cmd_u32(raw, 64)? as usize;
        for index in 0..count {
            let sec = 72 + index * 80;
            if cmd_u32(raw, sec + 48)? != 0 {
                let addr = cmd_u64(raw, sec + 32)?;
                if addr < base {
                    bail!("__TEXT section precedes segment");
                }
                return Ok(addr - base);
            }
        }
    }
    Ok(0)
}

fn output_offset(segments: &[OutputSegment], address: u64) -> Option<usize> {
    for seg in segments {
        if address < seg.original.address {
            continue;
        }
        let rel = address - seg.original.address;
        if rel < seg.file_size {
            return Some((seg.offset + rel) as usize);
        }
    }
    None
}

fn apply_slide(cache: &mut SystemOsCache, segments: &[OutputSegment], output: &mut [u8]) -> Result<()> {
    for seg in segments {
        let (suffix, mapping) = cache.mapping_for_address(seg.original.address)?;
        if mapping.slide_info_size == 0 {
            continue;
        }
        if mapping.slide_info_size < 24 {
            bail!("truncated dyld slide info");
        }
        let mut hdr = [0u8; 24];
        cache.read_member_at(&suffix, mapping.slide_info_offset, &mut hdr)?;
        if u32_le(&hdr, 0).unwrap() != 5 {
            bail!("unsupported dyld slide version {}", u32_le(&hdr, 0).unwrap());
        }
        let page_size = u32_le(&hdr, 4).unwrap() as u64;
        let page_count = u32_le(&hdr, 8).unwrap() as u64;
        let value_add = u64_le(&hdr, 16).unwrap();
        if page_size == 0 || page_count > 1_000_000 || 24 + page_count * 2 > mapping.slide_info_size {
            bail!("invalid dyld slide table");
        }
        let mut starts = vec![0u8; (page_count * 2) as usize];
        cache.read_member_at(&suffix, mapping.slide_info_offset + 24, &mut starts)?;
        let first_page = (seg.original.address - mapping.address) / page_size;
        let end_page = (seg.original.address + seg.memory_size - mapping.address + page_size) / page_size;
        let mut page_data = vec![0u8; page_size as usize];
        for page in first_page..end_page.min(page_count) {
            let start = u16_le(&starts, (page * 2) as usize).unwrap();
            if start == 0xffff {
                continue;
            }
            let page_addr = mapping.address + page * page_size;
            let page_off = mapping.file_offset + page * page_size;
            cache.read_member_at(&suffix, page_off, &mut page_data)?;
            let mut offset = start as usize;
            for _ in 0..(1 << 16) {
                if offset + 8 > page_data.len() {
                    bail!("dyld slide chain escapes page");
                }
                let pointer = u64_le(&page_data, offset).unwrap();
                let (target, next) = decode_slide_v5_pointer(pointer, value_add);
                let addr = page_addr + offset as u64;
                if let Some(file_off) = output_offset(segments, addr) {
                    if file_off + 8 <= output.len() {
                        output[file_off..file_off + 8].copy_from_slice(&target.to_le_bytes());
                    }
                }
                if next == 0 {
                    break;
                }
                offset += next * 8;
            }
        }
    }
    Ok(())
}

fn read_symbol_name(
    cache: &mut SystemOsCache,
    suffix: &str,
    strings_offset: u64,
    strings_size: u64,
    name_offset: u64,
) -> Result<Vec<u8>> {
    if name_offset >= strings_size {
        return Ok(Vec::new());
    }
    let window = (strings_size - name_offset).min(4096) as usize;
    let probe = window.min(256);
    let mut data = vec![0u8; probe];
    cache.read_member_at(suffix, strings_offset + name_offset, &mut data)?;
    if let Some(end) = data.iter().position(|&b| b == 0) {
        data.truncate(end);
        return Ok(data);
    }
    if probe < window {
        data.resize(window, 0);
        cache.read_member_at(suffix, strings_offset + name_offset, &mut data)?;
        if let Some(end) = data.iter().position(|&b| b == 0) {
            data.truncate(end);
            return Ok(data);
        }
    }
    bail!("unterminated dyld symbol")
}

fn rebuild_linkedit(
    cache: &mut SystemOsCache,
    layout: &mut ImageLayout,
    linkedit_suffix: &str,
    linkedit_offset: u64,
    base_address: u64,
) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut exports = Vec::new();
    for kind in [LC_DYLD_EXPORTS_TRIE, LC_DATA_IN_CODE, LC_FUNCTION_STARTS, LC_FUNCTION_VARIANTS] {
        let Some(cmd) = layout.first(kind) else { continue };
        let (old_off, len) = {
            let raw = layout.command_bytes(cmd);
            (cmd_u32(raw, 8)? as u64, cmd_u32(raw, 12)? as usize)
        };
        if len > (16 << 20) {
            bail!("dyld linkedit payload exceeds limit");
        }
        let mut bytes = vec![0u8; len];
        if len != 0 {
            cache
                .read_member_at(linkedit_suffix, old_off, &mut bytes)
                .with_context(|| format!("read linkedit payload {kind:#x}"))?;
        }
        if kind == LC_DYLD_EXPORTS_TRIE {
            exports = read_reexports(&bytes, base_address)?;
        }
        let new_off = linkedit_offset + data.len() as u64;
        set_u32(&mut layout.commands, cmd.offset + 8, new_off)?;
        data.extend_from_slice(&bytes);
        align_eight(&mut data);
    }

    let symtab = layout.first(LC_SYMTAB).ok_or_else(|| anyhow!("dyld image lacks LC_SYMTAB"))?;
    let dysymtab = layout.first(LC_DYSYMTAB).ok_or_else(|| anyhow!("dyld image lacks LC_DYSYMTAB"))?;
    let (sym_off, sym_count, str_off, str_size) = {
        let raw = layout.command_bytes(symtab);
        (cmd_u32(raw, 8)? as u64, cmd_u32(raw, 12)? as usize, cmd_u32(raw, 16)? as u64, cmd_u32(raw, 20)? as u64)
    };
    if sym_count > MAX_SYMBOLS {
        bail!("dyld image has too many symbols ({sym_count})");
    }
    let mut raw_symbols = vec![0u8; sym_count * 16];
    if sym_count > 0 {
        cache.read_member_at(linkedit_suffix, sym_off, &mut raw_symbols)?;
    }

    let mut name_offsets: Vec<u64> = Vec::with_capacity(sym_count);
    for i in 0..sym_count {
        let off = u32_le(&raw_symbols, i * 16).unwrap() as u64;
        if off < str_size {
            name_offsets.push(off);
        }
    }
    name_offsets.sort_unstable();
    name_offsets.dedup();
    let mut names_by_offset: HashMap<u64, Vec<u8>> = HashMap::with_capacity(name_offsets.len());
    for off in name_offsets {
        let name = read_symbol_name(cache, linkedit_suffix, str_off, str_size, off)?;
        names_by_offset.insert(off, name);
    }

    let mut symbols: Vec<ExportSymbol> = Vec::with_capacity(sym_count + exports.len());
    for i in 0..sym_count {
        let entry = &raw_symbols[i * 16..(i + 1) * 16];
        let strx = u32_le(entry, 0).unwrap() as u64;
        let mut name = names_by_offset.get(&strx).cloned().unwrap_or_default();
        if name == b"<redacted>" {
            continue;
        }
        if name.first() == Some(&b'_') && name.contains(&b'.') {
            name.remove(0);
        }
        symbols.push(ExportSymbol {
            name,
            kind: entry[4],
            section: entry[5],
            description: u16_le(entry, 6).unwrap(),
            value: u64_le(entry, 8).unwrap(),
        });
    }
    symbols.extend(exports);

    let mut locals = Vec::new();
    let mut extdefs = Vec::new();
    let mut undefs = Vec::new();
    for (idx, sym) in symbols.iter().enumerate() {
        if (sym.kind & 1) == 0 {
            locals.push(idx);
        } else if (sym.kind & 0x0e) == 0 {
            undefs.push(idx);
        } else {
            extdefs.push(idx);
        }
    }
    let local_count = locals.len();
    let extdef_count = extdefs.len();
    let undef_count = undefs.len();
    let new_sym_offset = linkedit_offset + data.len() as u64;
    let mut names: Vec<u8> = vec![0];
    for group in [&locals, &extdefs, &undefs] {
        for &idx in group {
            let sym = &symbols[idx];
            let strx = u32::try_from(names.len()).map_err(|_| anyhow!("symbol string pool exceeds u32"))?;
            data.extend_from_slice(&strx.to_le_bytes());
            data.push(sym.kind);
            data.push(sym.section);
            data.extend_from_slice(&sym.description.to_le_bytes());
            data.extend_from_slice(&sym.value.to_le_bytes());
            names.extend_from_slice(&sym.name);
            names.push(0);
        }
    }
    align_eight(&mut data);

    let new_indirect_offset = linkedit_offset + data.len() as u64;
    let (indirect_off, indirect_count) = {
        let raw = layout.command_bytes(dysymtab);
        (cmd_u32(raw, 56)? as u64, cmd_u32(raw, 60)? as usize)
    };
    if indirect_count > MAX_SYMBOLS {
        bail!("dyld image has too many indirect symbols");
    }
    let mut indirect = vec![0u8; indirect_count * 4];
    if indirect_count > 0 {
        cache.read_member_at(linkedit_suffix, indirect_off, &mut indirect)?;
    }
    data.extend_from_slice(&indirect);
    align_eight(&mut data);

    let new_strings_offset = linkedit_offset + data.len() as u64;
    align_eight(&mut names);
    data.extend_from_slice(&names);

    set_u32(&mut layout.commands, symtab.offset + 8, new_sym_offset)?;
    set_u32(&mut layout.commands, symtab.offset + 12, (local_count + extdef_count + undef_count) as u64)?;
    set_u32(&mut layout.commands, symtab.offset + 16, new_strings_offset)?;
    set_u32(&mut layout.commands, symtab.offset + 20, names.len() as u64)?;

    let dysym_fields: [(usize, u64); 12] = [
        (8, 0),
        (12, local_count as u64),
        (16, local_count as u64),
        (20, extdef_count as u64),
        (24, (local_count + extdef_count) as u64),
        (28, undef_count as u64),
        (56, new_indirect_offset),
        (60, indirect_count as u64),
        (64, 0),
        (68, 0),
        (72, 0),
        (76, 0),
    ];
    for (field_off, value) in dysym_fields {
        set_u32(&mut layout.commands, dysymtab.offset + field_off, value)?;
    }
    if let Some(dic) = layout.first(LC_DATA_IN_CODE) {
        if cmd_u32(layout.command_bytes(dic), 12)? == 0 {
            set_u32(&mut layout.commands, dic.offset + 8, new_sym_offset)?;
        }
    }
    Ok(data)
}

/// Export a cached arm64e Mach-O dylib from a split dyld shared cache as a standalone image.
pub(crate) fn export_image(cache: &mut SystemOsCache, path: &str) -> Result<Vec<u8>> {
    let (image_address, mut layout) = cache.image_layout(path)?;
    let text_first_section = first_section_offset(&layout)?;
    let mut segments: Vec<OutputSegment> = Vec::with_capacity(layout.segments.len());
    let mut next_offset = 0u64;
    let mut seg_idx = 0usize;
    let cmds = layout.load_commands.clone();
    for cmd in cmds {
        if cmd.kind != 0x19 {
            continue;
        }
        if seg_idx >= layout.segments.len() {
            bail!("segment command count mismatch");
        }
        let original = layout.segments[seg_idx].clone();
        seg_idx += 1;
        let aligned_size = page_align(original.file_size)?;
        let new_memory_size = if original.memory_size > original.file_size {
            let extra = original.memory_size - original.file_size;
            aligned_size.checked_add(extra).ok_or_else(|| anyhow!("segment memory size overflow"))?
        } else {
            aligned_size
        };
        set_u64(&mut layout.commands, cmd.offset + 32, new_memory_size)?;
        set_u64(&mut layout.commands, cmd.offset + 40, next_offset)?;
        set_u64(&mut layout.commands, cmd.offset + 48, aligned_size)?;
        let sect_count = cmd_u32(&layout.commands, cmd.offset + 64)? as usize;
        for idx in 0..sect_count {
            let sect = cmd.offset + 72 + idx * 80;
            if cmd_u32(&layout.commands, sect + 48)? != 0 {
                let addr = cmd_u64(&layout.commands, sect + 32)?;
                if addr < original.address {
                    bail!("section precedes segment");
                }
                set_u32(&mut layout.commands, sect + 48, next_offset + (addr - original.address))?;
            }
        }
        segments.push(OutputSegment {
            original,
            offset: next_offset,
            file_size: aligned_size,
            memory_size: new_memory_size,
        });
        next_offset = next_offset.checked_add(aligned_size).ok_or_else(|| anyhow!("export image size overflow"))?;
    }

    let link_index = segments
        .iter()
        .position(|s| s.original.name == "__LINKEDIT")
        .ok_or_else(|| anyhow!("cached image has no __LINKEDIT"))?;
    if link_index + 1 != segments.len() {
        bail!("__LINKEDIT is not the final segment");
    }
    let linkedit_address = segments[link_index].original.address;
    let linkedit_suffix = cache.member_suffix_for_address(linkedit_address)?;
    let linkedit_start = segments[link_index].offset;
    let linkedit_bytes = rebuild_linkedit(cache, &mut layout, &linkedit_suffix, linkedit_start, image_address)?;
    let linkedit_size = linkedit_bytes.len() as u64;

    let linkedit_cmd = layout
        .load_commands
        .iter()
        .filter(|c| c.kind == 0x19)
        .nth(link_index)
        .copied()
        .ok_or_else(|| anyhow!("missing __LINKEDIT load command"))?;
    set_u64(&mut layout.commands, linkedit_cmd.offset + 32, page_align(linkedit_size)?)?;
    set_u64(&mut layout.commands, linkedit_cmd.offset + 48, linkedit_size)?;
    segments[link_index].file_size = linkedit_size;
    segments[link_index].memory_size = page_align(linkedit_size)?;

    let total = linkedit_start.checked_add(linkedit_size).ok_or_else(|| anyhow!("export size overflow"))?;
    if total > MAX_EXPORTED_IMAGE {
        bail!("exported image exceeds size limit ({total} bytes)");
    }
    let mut output = vec![0u8; total as usize];
    let load_end = 32 + layout.commands.len();
    if load_end > output.len() {
        bail!("Mach-O load commands exceed exported image");
    }
    let mut header = layout.header;
    let flags = u32_le(&header, 24).unwrap() & 0x7fff_ffff;
    header[24..28].copy_from_slice(&flags.to_le_bytes());
    output[..32].copy_from_slice(&header);
    output[32..load_end].copy_from_slice(&layout.commands);

    for seg in &segments {
        if seg.original.name == "__LINKEDIT" {
            let start = seg.offset as usize;
            output[start..start + linkedit_bytes.len()].copy_from_slice(&linkedit_bytes);
            continue;
        }
        if seg.original.file_size == 0 {
            continue;
        }
        let skip = if seg.original.name == "__TEXT" { text_first_section.max(load_end as u64) } else { 0 };
        if skip > seg.original.file_size {
            bail!("Mach-O load commands exceed __TEXT data");
        }
        let dst_start = (seg.offset + skip) as usize;
        let dst_len = (seg.original.file_size - skip) as usize;
        cache
            .read_vm_region(seg.original.address + skip, &mut output[dst_start..dst_start + dst_len])
            .with_context(|| format!("read {} from split dyld cache", seg.original.name))?;
    }
    apply_slide(cache, &segments, &mut output)?;
    Ok(output)
}
