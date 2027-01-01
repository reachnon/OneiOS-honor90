//! `oneios-tool sapd fairplay-fetch --out DIR [--ipsw URL|FILE] [--key-cache DIR]`:
//! extract and verify the two pinned macOS 27.0.1 (`26A434`) FairPlay binaries from
//! Apple's `UniversalMac_27.0.1_26A434_Restore.ipsw` over HTTP Range (or a local
//! IPSW file) without downloading the full multi-gigabyte archive:
//!
//! 1. `<out>/fairplayd_26A434` (mode 0600):
//!    - Extracted from stored ZIP member `043-70867-640.dmg.aea` (AEA -> APFS
//!      `/System/Library/PrivateFrameworks/CoreFP.framework/Versions/A/fairplayd`),
//!    - Thinned to its `arm64e` Mach-O slice,
//!    - Verified against exact pinned size `17,389,744` bytes and SHA-256
//!      `1e58d37e9602dd0ca5e24b14762063b6c310248b4d3a94272771d815e4ea1784`.
//!
//! 2. `<out>/FairPlayIOKit_26A434` (mode 0600):
//!    - Extracted from DEFLATE-compressed ZIP member `kernelcache.release.mac13j`,
//!    - Unwrapped from ASN.1 DER `IM4P` (`krnl`, payload `33,096,384` bytes),
//!    - Decompressed with LZFSE (`124,354,560` bytes),
//!    - Parsed as an `MH_FILESET` Mach-O, collecting external kernel symbols from
//!      every fileset member and exporting `com.apple.driver.FairPlayIOKit` as a
//!      standalone 64-bit `arm64e` Mach-O with resolved `N_ABS | N_EXT` kernel
//!      imports and intact kernel-cache chained pointers.
//!
//! No Apple binary is ever committed or shipped. When verified files already exist
//! in `--out`, this command succeeds immediately with zero network traffic.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use oneios_common::bytes::{u16_le, u32_le, u64_le};
use oneios_common::sha256_hex;
use oneios_image::remotezip::RemoteZip;

use crate::nac_fetch::{
    check_cached_pin, install_atomic_0600, locate_pinned_entry, lzfse_decode, AeaReader, ApfsVolume, RandomAccess,
    WindowedSource,
};

// ---------------------------------------------------------------------------
// Pinned macOS 27.0.1 (26A434) FairPlay coordinates
// ---------------------------------------------------------------------------

/// macOS build the FairPlay binaries are extracted from.
pub const FAIRPLAY_BUILD: &str = "26A434";
/// Default public Apple CDN URL for `UniversalMac_27.0.1_26A434_Restore.ipsw`.
pub const IPSW_URL: &str = crate::nac_fetch::IPSW_URL;

/// Installed cache file name for `fairplayd` inside `--out`.
pub const FAIRPLAYD_CACHE_NAME: &str = "fairplayd_26A434";
/// Pinned macOS root filesystem AEA member inside the restore IPSW.
pub const FILESYSTEM_MEMBER: &str = "043-70867-640.dmg.aea";
/// Pinned encrypted size of `043-70867-640.dmg.aea`.
pub const FILESYSTEM_ENCRYPTED_SIZE: u64 = 11_274_289_152;
/// Pinned decrypted APFS image size of `043-70867-640.dmg.aea`.
pub const FILESYSTEM_PLAIN_SIZE: u64 = 14_189_330_432;
/// Path of `fairplayd` inside the macOS filesystem APFS volume.
pub const FAIRPLAYD_APFS_PATH: &str = "/System/Library/PrivateFrameworks/CoreFP.framework/Versions/A/fairplayd";
/// Exact pinned size of the thinned `arm64e` `fairplayd` Mach-O (`17,389,744` B).
pub const FAIRPLAYD_SIZE: u64 = 17_389_744;
/// Exact pinned SHA-256 of the thinned `arm64e` `fairplayd` Mach-O.
pub const FAIRPLAYD_SHA256: &str = "1e58d37e9602dd0ca5e24b14762063b6c310248b4d3a94272771d815e4ea1784";

/// Installed cache file name for `FairPlayIOKit` inside `--out`.
pub const FAIRPLAY_KEXT_CACHE_NAME: &str = "FairPlayIOKit_26A434";
/// Pinned kernel collection ZIP member inside the restore IPSW (DEFLATE-compressed).
pub const KERNELCACHE_MEMBER: &str = "kernelcache.release.mac13j";
/// Pinned DEFLATE-compressed size of `kernelcache.release.mac13j` in the IPSW ZIP.
pub const KERNELCACHE_COMPRESSED_SIZE: u64 = 33_043_908;
/// Pinned uncompressed IM4P size of `kernelcache.release.mac13j`.
pub const KERNELCACHE_UNCOMPRESSED_SIZE: u64 = 33_096_787;
/// Pinned IM4P `krnl` OCTET STRING payload size.
pub const KERNELCACHE_PAYLOAD_SIZE: usize = 33_096_384;
/// Pinned LZFSE-decompressed `MH_FILESET` kernelcache image size.
pub const KERNELCACHE_IMAGE_SIZE: usize = 124_354_560;
/// Fileset entry ID of `FairPlayIOKit` inside the kernel collection.
pub const FAIRPLAY_KEXT_ENTRY_ID: &str = "com.apple.driver.FairPlayIOKit";
/// Reference `go-macho` exported `FairPlayIOKit` size (accepted directly as a cache hit).
pub const FAIRPLAY_KEXT_GO_MACHO_SIZE: u64 = 2_132_320;
/// Reference `go-macho` exported `FairPlayIOKit` SHA-256 (accepted directly as a cache hit).
pub const FAIRPLAY_KEXT_GO_MACHO_SHA256: &str = "47452960ec010d3a80b02cceec73a65f8a9758850fd0fb7b2fdac7a5d1b81025";

// Mach-O constants
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const CPU_SUBTYPE_MASK: u32 = 0x00ff_ffff;
const CPU_SUBTYPE_ARM64E: u32 = 2;
const MH_EXECUTE: u32 = 2;
const MH_KEXT_BUNDLE: u32 = 11;
const MH_FILESET: u32 = 12;
const MH_DYLIB_IN_CACHE: u32 = 0x8000_0000;
const LC_SYMTAB: u32 = 0x2;
const LC_SEGMENT_64: u32 = 0x19;
const LC_UUID: u32 = 0x1b;
const LC_FILESET_ENTRY: u32 = 0x8000_0035;
const N_STAB: u8 = 0xe0;
const N_TYPE: u8 = 0x0e;
const N_UNDF: u8 = 0x00;
const N_ABS: u8 = 0x02;
const N_EXT: u8 = 0x01;
const KEXT_PAGE_ALIGN: u64 = 0x1000;
const KEXT_VM_ALIGN: u64 = 0x4000;
const MAX_KERNEL_SYMBOLS: usize = 1 << 20;
const MAX_CACHED_KEXT_SIZE: u64 = 32 << 20;

// ---------------------------------------------------------------------------
// CLI options, usage, parsing, and top-level entry point
// ---------------------------------------------------------------------------

/// Parsed CLI options for `oneios-tool sapd fairplay-fetch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opts {
    /// Destination directory where `fairplayd_26A434` and `FairPlayIOKit_26A434` are installed.
    pub out: PathBuf,
    /// Optional IPSW URL or local file path overriding the default pinned Apple CDN URL.
    pub ipsw: Option<String>,
    /// Optional directory for caching Apple's FCS P-256 private key PEM (mode 0600).
    pub key_cache: Option<PathBuf>,
}

/// Verified output paths and digests returned by [`fetch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchResult {
    pub fairplayd_path: PathBuf,
    pub fairplayd_size: u64,
    pub fairplayd_sha256: String,
    pub kext_path: PathBuf,
    pub kext_size: u64,
    pub kext_sha256: String,
}

/// Usage text printed by `--help` or invalid command lines.
pub fn usage() -> &'static str {
    "usage: oneios-tool sapd fairplay-fetch --out DIR [--ipsw URL|FILE] [--key-cache DIR]\n\
     \x20 --out DIR         directory to install fairplayd_26A434 and FairPlayIOKit_26A434 (mode 0600)\n\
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

/// Verify in-memory bytes against the pinned `arm64e` `fairplayd` size and SHA-256.
pub fn verify_fairplayd(data: &[u8]) -> Result<String> {
    if data.len() as u64 != FAIRPLAYD_SIZE {
        bail!("fairplayd has size {}, expected {FAIRPLAYD_SIZE}", data.len());
    }
    let digest = sha256_hex(data);
    if digest != FAIRPLAYD_SHA256 {
        bail!("fairplayd SHA-256 mismatch: got {digest}, expected {FAIRPLAYD_SHA256}");
    }
    Ok(digest)
}

fn kext_sidecar_path(dest: &Path) -> PathBuf {
    let name = dest.file_name().and_then(|n| n.to_str()).unwrap_or(FAIRPLAY_KEXT_CACHE_NAME);
    dest.with_file_name(format!("{name}.sha256"))
}

fn read_kext_sidecar_digest(dest: &Path) -> Result<Option<(String, u64)>> {
    let sidecar = kext_sidecar_path(dest);
    let content = match fs::read_to_string(&sidecar) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read {}", sidecar.display())),
    };
    let mut parts = content.split_whitespace();
    let digest = parts.next().ok_or_else(|| anyhow!("{} is empty", sidecar.display()))?;
    let size: u64 = parts
        .next()
        .ok_or_else(|| anyhow!("{} is missing byte size", sidecar.display()))?
        .parse()
        .with_context(|| format!("invalid size in {}", sidecar.display()))?;
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("{} contains invalid SHA-256 digest", sidecar.display());
    }
    Ok(Some((digest.to_ascii_lowercase(), size)))
}

/// Validate that `data` is a well-formed standalone `arm64e` `FairPlayIOKit` Mach-O
/// (either matching the pinned `go-macho` digest or our deterministic fileset export).
pub fn verify_exported_fairplay_kext(data: &[u8]) -> Result<String> {
    if data.len() < 32 {
        bail!("FairPlayIOKit Mach-O is truncated ({} bytes)", data.len());
    }
    let digest = sha256_hex(data);
    if data.len() as u64 == FAIRPLAY_KEXT_GO_MACHO_SIZE && digest == FAIRPLAY_KEXT_GO_MACHO_SHA256 {
        return Ok(digest);
    }
    if u32_le(data, 0) != Some(MH_MAGIC_64) {
        bail!("FairPlayIOKit is not a 64-bit little-endian Mach-O");
    }
    let cputype = u32_le(data, 4).unwrap();
    let cpusubtype = u32_le(data, 8).unwrap();
    let filetype = u32_le(data, 12).unwrap();
    let ncmds = u32_le(data, 16).unwrap() as usize;
    let sizeofcmds = u32_le(data, 20).unwrap() as usize;
    if cputype != CPU_TYPE_ARM64 || (cpusubtype & CPU_SUBTYPE_MASK) != CPU_SUBTYPE_ARM64E {
        bail!("FairPlayIOKit is not arm64e (cputype={cputype:#x}, cpusubtype={cpusubtype:#x})");
    }
    if filetype != MH_KEXT_BUNDLE && filetype != MH_EXECUTE {
        bail!("FairPlayIOKit has unexpected Mach-O filetype {filetype}");
    }
    if 32usize.checked_add(sizeofcmds).is_none_or(|end| end > data.len()) {
        bail!("FairPlayIOKit load commands exceed file size");
    }

    let mut cursor = 32usize;
    let cmd_end = 32 + sizeofcmds;
    let mut text_base: Option<u64> = None;
    let mut seg_count = 0usize;
    let mut symtab: Option<(usize, usize, usize, usize)> = None;
    for _ in 0..ncmds {
        if cursor + 8 > cmd_end {
            bail!("FairPlayIOKit load command truncated");
        }
        let cmd = u32_le(data, cursor).unwrap();
        let cmdsize = u32_le(data, cursor + 4).unwrap() as usize;
        if cmdsize < 8 || cursor + cmdsize > cmd_end {
            bail!("FairPlayIOKit has invalid load command size {cmdsize}");
        }
        match cmd {
            LC_SEGMENT_64 => {
                if cmdsize < 72 {
                    bail!("FairPlayIOKit LC_SEGMENT_64 too short");
                }
                let raw_name = &data[cursor + 8..cursor + 24];
                let nul = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
                let name = std::str::from_utf8(&raw_name[..nul]).unwrap_or("");
                let vmaddr = u64_le(data, cursor + 24).unwrap();
                let vmsize = u64_le(data, cursor + 32).unwrap();
                let fileoff = u64_le(data, cursor + 40).unwrap();
                let filesize = u64_le(data, cursor + 48).unwrap();
                if filesize > vmsize || fileoff.checked_add(filesize).is_none_or(|end| end > data.len() as u64) {
                    bail!("FairPlayIOKit segment {name} has out-of-bounds file range");
                }
                if name == "__TEXT" {
                    text_base = Some(vmaddr);
                }
                seg_count += 1;
            }
            LC_SYMTAB => {
                if cmdsize < 24 {
                    bail!("FairPlayIOKit LC_SYMTAB too short");
                }
                let symoff = u32_le(data, cursor + 8).unwrap() as usize;
                let nsyms = u32_le(data, cursor + 12).unwrap() as usize;
                let stroff = u32_le(data, cursor + 16).unwrap() as usize;
                let strsize = u32_le(data, cursor + 20).unwrap() as usize;
                let syms_end = symoff
                    .checked_add(nsyms.checked_mul(16).ok_or_else(|| anyhow!("FairPlayIOKit symtab overflow"))?)
                    .ok_or_else(|| anyhow!("FairPlayIOKit symtab overflow"))?;
                let strs_end = stroff.checked_add(strsize).ok_or_else(|| anyhow!("FairPlayIOKit strtab overflow"))?;
                if syms_end > data.len() || strs_end > data.len() {
                    bail!("FairPlayIOKit LC_SYMTAB exceeds file size");
                }
                symtab = Some((symoff, nsyms, stroff, strsize));
            }
            _ => {}
        }
        cursor += cmdsize;
    }

    let base = text_base.ok_or_else(|| anyhow!("FairPlayIOKit is missing __TEXT segment"))?;
    if base == 0 || seg_count == 0 {
        bail!("FairPlayIOKit has invalid __TEXT base {base:#x}");
    }
    let (symoff, nsyms, stroff, strsize) = symtab.ok_or_else(|| anyhow!("FairPlayIOKit is missing LC_SYMTAB"))?;
    if nsyms == 0 || strsize == 0 {
        bail!("FairPlayIOKit LC_SYMTAB is empty");
    }
    let strtab = &data[stroff..stroff + strsize];
    let mut resolved_abs = 0usize;
    let mut has_fairplay_marker = false;
    for i in 0..nsyms {
        let entry = &data[symoff + i * 16..symoff + (i + 1) * 16];
        let strx = u32_le(entry, 0).unwrap() as usize;
        let n_type = entry[4];
        let n_value = u64_le(entry, 8).unwrap();
        if n_type == (N_ABS | N_EXT) && n_value != 0 {
            resolved_abs += 1;
        }
        if strx < strtab.len() {
            let tail = &strtab[strx..];
            let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            if let Ok(name) = std::str::from_utf8(&tail[..nul]) {
                if name.contains("FairPlay") || name.contains("fairplay") || name.contains("AppleFairplay") {
                    has_fairplay_marker = true;
                }
            }
        }
    }
    if resolved_abs == 0 && !has_fairplay_marker {
        bail!("FairPlayIOKit LC_SYMTAB has neither resolved kernel imports nor FairPlay symbols");
    }
    Ok(digest)
}

/// Check whether a cached `FairPlayIOKit_26A434` at `path` is valid and reusable.
/// Returns `Ok(Some((size, sha256)))` on a verified cache hit, `Ok(None)` if absent,
/// and `Err` if present but tampered, corrupted, or not a regular file.
pub(crate) fn check_cached_kext(path: &Path) -> Result<Option<(u64, String)>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
    };
    if !meta.file_type().is_file() {
        bail!("{} exists and is not a regular file", path.display());
    }
    if meta.len() == 0 || meta.len() > MAX_CACHED_KEXT_SIZE {
        bail!("{} has invalid size {}", path.display(), meta.len());
    }
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let digest = verify_exported_fairplay_kext(&bytes)
        .with_context(|| format!("cached {} failed verification", path.display()))?;
    if let Some((expected_sha, expected_size)) = read_kext_sidecar_digest(path)? {
        if bytes.len() as u64 != expected_size || digest != expected_sha {
            bail!(
                "{} failed sidecar SHA-256 verification (got {digest} / {} bytes, expected {expected_sha} / {expected_size} bytes)",
                path.display(),
                bytes.len()
            );
        }
    }
    Ok(Some((bytes.len() as u64, digest)))
}

/// Fetch, extract, verify, and atomically install both pinned `26A434` FairPlay binaries
/// (`fairplayd_26A434` and `FairPlayIOKit_26A434`) into `opts.out`.
pub fn fetch(opts: &Opts) -> Result<FetchResult> {
    let fairplayd_dest = opts.out.join(FAIRPLAYD_CACHE_NAME);
    let kext_dest = opts.out.join(FAIRPLAY_KEXT_CACHE_NAME);

    let fairplayd_cached = match check_cached_pin(&fairplayd_dest, FAIRPLAYD_SIZE, FAIRPLAYD_SHA256) {
        Ok(hit) => hit,
        Err(err) => {
            eprintln!("fairplay-fetch: existing {} failed verification ({err:#})", fairplayd_dest.display());
            return Err(err.context("cached fairplayd failed integrity check"));
        }
    };
    let kext_cached = match check_cached_kext(&kext_dest) {
        Ok(hit) => hit,
        Err(err) => {
            eprintln!("fairplay-fetch: existing {} failed verification ({err:#})", kext_dest.display());
            return Err(err.context("cached FairPlayIOKit failed integrity check"));
        }
    };

    if fairplayd_cached {
        eprintln!("fairplay-fetch: verified cache hit at {}", fairplayd_dest.display());
    }
    if kext_cached.is_some() {
        eprintln!("fairplay-fetch: verified cache hit at {}", kext_dest.display());
    }
    if let (true, Some((kext_size, kext_sha256))) = (fairplayd_cached, kext_cached.as_ref()) {
        return Ok(FetchResult {
            fairplayd_path: fairplayd_dest,
            fairplayd_size: FAIRPLAYD_SIZE,
            fairplayd_sha256: FAIRPLAYD_SHA256.to_string(),
            kext_path: kext_dest,
            kext_size: *kext_size,
            kext_sha256: kext_sha256.clone(),
        });
    }

    let spec = opts.ipsw.as_deref().unwrap_or(IPSW_URL);
    eprintln!("fairplay-fetch: opening restore image {spec}");
    let zip = RemoteZip::open(spec).map_err(|e| anyhow!("open IPSW {spec}: {e}"))?;

    // Extract FairPlayIOKit first while `zip` still owns `zip.source` (so `zip.read` can inflate DEFLATE).
    let (kext_size, kext_sha256) = if let Some((sz, sha)) = kext_cached {
        (sz, sha)
    } else {
        let info = zip
            .find(KERNELCACHE_MEMBER)
            .map_err(|e| anyhow!("restore image does not contain {KERNELCACHE_MEMBER}: {e}"))?;
        if info.compress_type != 8
            || info.compress_size != KERNELCACHE_COMPRESSED_SIZE
            || info.file_size != KERNELCACHE_UNCOMPRESSED_SIZE
        {
            bail!(
                "restore member {KERNELCACHE_MEMBER} does not match pinned layout (method={}, packed={}, plain={}, expected method=8, packed={KERNELCACHE_COMPRESSED_SIZE}, plain={KERNELCACHE_UNCOMPRESSED_SIZE})",
                info.compress_type,
                info.compress_size,
                info.file_size
            );
        }
        eprintln!(
            "fairplay-fetch: downloading & inflating {KERNELCACHE_MEMBER} ({} -> {} bytes)",
            info.compress_size, info.file_size
        );
        let im4p = zip.read(KERNELCACHE_MEMBER).map_err(|e| anyhow!("read {KERNELCACHE_MEMBER}: {e}"))?;
        if im4p.len() as u64 != KERNELCACHE_UNCOMPRESSED_SIZE {
            bail!("{KERNELCACHE_MEMBER} inflated to {} bytes, expected {KERNELCACHE_UNCOMPRESSED_SIZE}", im4p.len());
        }
        let payload = unwrap_im4p_kernel(&im4p)?;
        if payload.len() != KERNELCACHE_PAYLOAD_SIZE {
            bail!("IM4P kernel payload has size {}, expected {KERNELCACHE_PAYLOAD_SIZE}", payload.len());
        }
        eprintln!("fairplay-fetch: decompressing LZFSE kernelcache ({KERNELCACHE_IMAGE_SIZE} bytes)");
        let kc = lzfse_decode(&payload, KERNELCACHE_IMAGE_SIZE).context("decompress kernelcache LZFSE")?;
        if kc.len() != KERNELCACHE_IMAGE_SIZE {
            bail!("decompressed kernelcache has size {}, expected {KERNELCACHE_IMAGE_SIZE}", kc.len());
        }
        eprintln!("fairplay-fetch: exporting {FAIRPLAY_KEXT_ENTRY_ID} from MH_FILESET");
        let kext_bytes = export_fileset_member(&kc, FAIRPLAY_KEXT_ENTRY_ID)?;
        let digest = verify_exported_fairplay_kext(&kext_bytes)?;
        let size = kext_bytes.len() as u64;
        install_atomic_0600(&kext_dest, &kext_bytes)?;
        let sidecar = format!("{digest}  {size}\n");
        install_atomic_0600(&kext_sidecar_path(&kext_dest), sidecar.as_bytes())?;
        eprintln!("fairplay-fetch: installed verified {} ({size} bytes, sha256={digest})", kext_dest.display());
        (size, digest)
    };

    if !fairplayd_cached {
        let entry = locate_pinned_entry(&zip, FILESYSTEM_MEMBER, FILESYSTEM_ENCRYPTED_SIZE)?;
        let remote: Arc<dyn RandomAccess> = Arc::new(WindowedSource::new(zip.source));
        eprintln!("fairplay-fetch: opening root filesystem AEA ({FILESYSTEM_MEMBER}, {} bytes)", entry.size);
        let aea = AeaReader::open(remote, entry, opts.key_cache.as_deref())?;
        if aea.size() != FILESYSTEM_PLAIN_SIZE {
            bail!("root filesystem plain size is {}, expected {FILESYSTEM_PLAIN_SIZE}", aea.size());
        }
        eprintln!("fairplay-fetch: mounting root filesystem APFS and reading {FAIRPLAYD_APFS_PATH}");
        let volume = ApfsVolume::open(aea).context("mount root filesystem APFS volume")?;
        let file = volume.open_file(FAIRPLAYD_APFS_PATH).context("open fairplayd inside APFS")?;
        let arm64e = read_arm64e_slice(&*file).context("extract arm64e slice from fairplayd")?;
        verify_fairplayd(&arm64e)?;
        install_atomic_0600(&fairplayd_dest, &arm64e)?;
        eprintln!(
            "fairplay-fetch: installed verified {} ({} bytes, sha256={FAIRPLAYD_SHA256})",
            fairplayd_dest.display(),
            arm64e.len()
        );
    }

    Ok(FetchResult {
        fairplayd_path: fairplayd_dest,
        fairplayd_size: FAIRPLAYD_SIZE,
        fairplayd_sha256: FAIRPLAYD_SHA256.to_string(),
        kext_path: kext_dest,
        kext_size,
        kext_sha256,
    })
}

/// `oneios-tool sapd fairplay-fetch ARGS...`; exit 0 on success, 1 on `@@FAIRPLAY error:`, 3 on bad arguments.
pub fn main(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", usage());
        return 0;
    }
    let opts = match parse(args) {
        Ok(opts) => opts,
        Err(msg) => {
            eprintln!("oneios-tool sapd fairplay-fetch: {msg}");
            eprintln!("{}", usage());
            return 3;
        }
    };
    match fetch(&opts) {
        Ok(res) => {
            println!(
                "@@FAIRPLAY file: {} {} {}",
                res.fairplayd_path.display(),
                res.fairplayd_sha256,
                res.fairplayd_size
            );
            println!("@@FAIRPLAY file: {} {} {}", res.kext_path.display(), res.kext_sha256, res.kext_size);
            0
        }
        Err(err) => {
            println!("@@FAIRPLAY error: {err:#}");
            1
        }
    }
}

// ---------------------------------------------------------------------------
// Universal / fat Mach-O arm64e slice thinning
// ---------------------------------------------------------------------------

fn be_u32(bytes: &[u8], off: usize) -> Result<u32> {
    let slice = bytes.get(off..off + 4).ok_or_else(|| anyhow!("truncated fat Mach-O header"))?;
    Ok(u32::from_be_bytes(slice.try_into().unwrap()))
}

fn be_u64(bytes: &[u8], off: usize) -> Result<u64> {
    let slice = bytes.get(off..off + 8).ok_or_else(|| anyhow!("truncated fat64 Mach-O header"))?;
    Ok(u64::from_be_bytes(slice.try_into().unwrap()))
}

/// Locate the `(offset, size)` of the `arm64e` slice inside a `RandomAccess` Mach-O
/// (supports universal 32-bit fat `0xCAFEBABE`, 64-bit fat `0xCAFEBABF`, and already-thin `arm64e`).
pub(crate) fn locate_arm64e_slice(source: &dyn RandomAccess) -> Result<(u64, u64)> {
    let total = source.size();
    if total < 32 {
        bail!("Mach-O binary is too small ({total} bytes)");
    }
    let prefix = source.read_bytes_at(0, 12)?;
    let magic_be = be_u32(&prefix, 0)?;
    if magic_be == FAT_MAGIC || magic_be == FAT_MAGIC_64 {
        let is_64 = magic_be == FAT_MAGIC_64;
        let arch_size = if is_64 { 32u64 } else { 20u64 };
        let count = be_u32(&prefix, 4)? as u64;
        let table_end = 8u64
            .checked_add(count.checked_mul(arch_size).ok_or_else(|| anyhow!("fat header overflow"))?)
            .ok_or_else(|| anyhow!("fat header overflow"))?;
        if count == 0 || count > 64 || table_end > total {
            bail!("invalid universal Mach-O architecture count {count}");
        }
        let table = source.read_bytes_at(8, (count * arch_size) as usize)?;
        for i in 0..count as usize {
            let at = i * arch_size as usize;
            let cpu = be_u32(&table, at)?;
            let subtype = be_u32(&table, at + 4)?;
            if cpu != CPU_TYPE_ARM64 || (subtype & CPU_SUBTYPE_MASK) != CPU_SUBTYPE_ARM64E {
                continue;
            }
            let (offset, size) = if is_64 {
                (be_u64(&table, at + 8)?, be_u64(&table, at + 16)?)
            } else {
                (be_u32(&table, at + 8)? as u64, be_u32(&table, at + 12)? as u64)
            };
            let end = offset.checked_add(size).ok_or_else(|| anyhow!("fat arm64e slice overflow"))?;
            if size == 0 || offset < table_end || end > total {
                bail!("universal Mach-O arm64e slice {offset}+{size} is out of bounds (total={total})");
            }
            return Ok((offset, size));
        }
        bail!("universal Mach-O has no arm64e slice");
    }

    if u32_le(&prefix, 0) != Some(MH_MAGIC_64) {
        bail!("input is neither a universal Mach-O nor a 64-bit little-endian Mach-O");
    }
    let cpu = u32_le(&prefix, 4).unwrap();
    let subtype = u32_le(&prefix, 8).unwrap();
    if cpu != CPU_TYPE_ARM64 || (subtype & CPU_SUBTYPE_MASK) != CPU_SUBTYPE_ARM64E {
        bail!("thin Mach-O is not arm64e (cputype={cpu:#x}, cpusubtype={subtype:#x})");
    }
    Ok((0, total))
}

/// Read only the `arm64e` slice from a `RandomAccess` Mach-O (avoids fetching unused x86_64 bytes).
pub(crate) fn read_arm64e_slice(source: &dyn RandomAccess) -> Result<Vec<u8>> {
    let (offset, size) = locate_arm64e_slice(source)?;
    let len = usize::try_from(size).map_err(|_| anyhow!("arm64e slice size overflow"))?;
    source.read_bytes_at(offset, len)
}

/// Select the `arm64e` slice from an in-memory universal or thin Mach-O buffer.
pub fn thin_arm64e(input: &[u8]) -> Result<Vec<u8>> {
    let mem = crate::nac_fetch::MemorySource(input.to_vec());
    read_arm64e_slice(&mem)
}

// ---------------------------------------------------------------------------
// ASN.1 DER IM4P container unwrapping
// ---------------------------------------------------------------------------

const ASN1_TAG_OCTET_STRING: u8 = 0x04;
const ASN1_TAG_IA5_STRING: u8 = 0x16;
const ASN1_TAG_SEQUENCE: u8 = 0x30;

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        bail!("truncated ASN.1 DER TLV");
    }
    let tag = input[0];
    let len_byte = input[1];
    let (header_len, value_len) = if (len_byte & 0x80) == 0 {
        (2usize, len_byte as usize)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || 2 + num_octets > input.len() {
            bail!("invalid ASN.1 DER length encoding");
        }
        if input[2] == 0 {
            bail!("non-minimal ASN.1 DER length encoding");
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        if len < 128 {
            bail!("non-minimal ASN.1 DER length encoding");
        }
        (2 + num_octets, len)
    };
    let end = header_len.checked_add(value_len).ok_or_else(|| anyhow!("ASN.1 DER length overflow"))?;
    if end > input.len() {
        bail!("ASN.1 DER element extends past input ({end} > {})", input.len());
    }
    Ok((tag, &input[header_len..end], &input[end..]))
}

/// Unwrap an ASN.1 DER `IM4P` kernel container (`SEQUENCE { "IM4P", "krnl", <desc>, OCTET STRING(payload) }`).
pub fn unwrap_im4p_kernel(data: &[u8]) -> Result<Vec<u8>> {
    let (tag, mut contents, trailing) = read_der_tlv(data).context("parse IM4P outer SEQUENCE")?;
    if tag != ASN1_TAG_SEQUENCE || !trailing.is_empty() {
        bail!("invalid IM4P container (expected top-level SEQUENCE with no trailing bytes)");
    }
    let mut fields: Vec<(u8, &[u8])> = Vec::with_capacity(4);
    while !contents.is_empty() && fields.len() < 4 {
        let (ftag, fval, rest) = read_der_tlv(contents).context("parse IM4P field")?;
        fields.push((ftag, fval));
        contents = rest;
    }
    if fields.len() != 4
        || fields[0] != (ASN1_TAG_IA5_STRING, b"IM4P")
        || fields[1] != (ASN1_TAG_IA5_STRING, b"krnl")
        || fields[2].0 != ASN1_TAG_IA5_STRING
        || fields[3].0 != ASN1_TAG_OCTET_STRING
    {
        bail!("invalid IM4P kernel payload fields");
    }
    Ok(fields[3].1.to_vec())
}

// ---------------------------------------------------------------------------
// MH_FILESET parsing, kernel symbol collection, and standalone kext export
// ---------------------------------------------------------------------------

struct FilesetEntry {
    id: String,
    fileoff: u64,
}

struct ParsedSegmentCmd {
    name: String,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    raw_cmd: Vec<u8>,
}

struct NlistSymbol {
    name: String,
    n_type: u8,
    n_sect: u8,
    n_desc: u16,
    n_value: u64,
}

fn cstr_from_slice(bytes: &[u8]) -> Result<String> {
    let nul = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    Ok(std::str::from_utf8(&bytes[..nul]).context("invalid UTF-8 in Mach-O string")?.to_string())
}

fn parse_fileset_entries(kc: &[u8]) -> Result<Vec<FilesetEntry>> {
    if kc.len() < 32 || u32_le(kc, 0) != Some(MH_MAGIC_64) {
        bail!("kernel collection is not a 64-bit little-endian Mach-O");
    }
    let filetype = u32_le(kc, 12).unwrap();
    if filetype != MH_FILESET {
        bail!("kernel collection filetype is {filetype}, expected MH_FILESET ({MH_FILESET})");
    }
    let ncmds = u32_le(kc, 16).unwrap() as usize;
    let sizeofcmds = u32_le(kc, 20).unwrap() as usize;
    let cmd_end = 32usize.checked_add(sizeofcmds).ok_or_else(|| anyhow!("MH_FILESET sizeofcmds overflow"))?;
    if cmd_end > kc.len() {
        bail!("MH_FILESET load commands exceed image size");
    }
    let mut entries = Vec::new();
    let mut cursor = 32usize;
    for _ in 0..ncmds {
        if cursor + 8 > cmd_end {
            bail!("MH_FILESET load command truncated");
        }
        let cmd = u32_le(kc, cursor).unwrap();
        let cmdsize = u32_le(kc, cursor + 4).unwrap() as usize;
        if cmdsize < 8 || cursor + cmdsize > cmd_end {
            bail!("MH_FILESET invalid load command size {cmdsize}");
        }
        if cmd == LC_FILESET_ENTRY {
            if cmdsize < 32 {
                bail!("LC_FILESET_ENTRY too short ({cmdsize} bytes)");
            }
            let fileoff = u64_le(kc, cursor + 16).unwrap();
            let id_off = u32_le(kc, cursor + 24).unwrap() as usize;
            if id_off < 32 || id_off >= cmdsize {
                bail!("LC_FILESET_ENTRY entry_id offset {id_off} out of bounds");
            }
            let id = cstr_from_slice(&kc[cursor + id_off..cursor + cmdsize])?;
            entries.push(FilesetEntry { id, fileoff });
        }
        cursor += cmdsize;
    }
    Ok(entries)
}

/// Read all `nlist_64` symbols from the `LC_SYMTAB` of an embedded fileset member at `member_off`.
/// Note: in `MH_FILESET`, `symoff` and `stroff` are absolute file offsets from the start of `kc`.
fn read_member_symtab(kc: &[u8], member_off: u64) -> Result<Vec<NlistSymbol>> {
    let off = usize::try_from(member_off).map_err(|_| anyhow!("member offset overflow"))?;
    if off.checked_add(32).is_none_or(|e| e > kc.len()) {
        bail!("fileset member header at {member_off:#x} exceeds kernel collection");
    }
    if u32_le(kc, off) != Some(MH_MAGIC_64) {
        bail!("fileset member at {member_off:#x} is not a 64-bit Mach-O");
    }
    let ncmds = u32_le(kc, off + 16).unwrap() as usize;
    let sizeofcmds = u32_le(kc, off + 20).unwrap() as usize;
    let cmd_end = off.checked_add(32).and_then(|v| v.checked_add(sizeofcmds)).ok_or_else(|| anyhow!("cmd overflow"))?;
    if cmd_end > kc.len() {
        bail!("fileset member load commands at {member_off:#x} exceed kernel collection");
    }
    let mut cursor = off + 32;
    for _ in 0..ncmds {
        if cursor + 8 > cmd_end {
            bail!("fileset member load command truncated");
        }
        let cmd = u32_le(kc, cursor).unwrap();
        let cmdsize = u32_le(kc, cursor + 4).unwrap() as usize;
        if cmdsize < 8 || cursor + cmdsize > cmd_end {
            bail!("fileset member load command size {cmdsize} out of bounds");
        }
        if cmd == LC_SYMTAB {
            if cmdsize < 24 {
                bail!("fileset member LC_SYMTAB too short");
            }
            let symoff = u32_le(kc, cursor + 8).unwrap() as usize;
            let nsyms = u32_le(kc, cursor + 12).unwrap() as usize;
            let stroff = u32_le(kc, cursor + 16).unwrap() as usize;
            let strsize = u32_le(kc, cursor + 20).unwrap() as usize;
            let syms_end = symoff
                .checked_add(nsyms.checked_mul(16).ok_or_else(|| anyhow!("symtab size overflow"))?)
                .ok_or_else(|| anyhow!("symtab end overflow"))?;
            let strs_end = stroff.checked_add(strsize).ok_or_else(|| anyhow!("strtab end overflow"))?;
            if syms_end > kc.len() || strs_end > kc.len() {
                bail!(
                    "fileset member LC_SYMTAB ({symoff:#x}..{syms_end:#x}, {stroff:#x}..{strs_end:#x}) out of bounds"
                );
            }
            let strtab = &kc[stroff..strs_end];
            let mut syms = Vec::with_capacity(nsyms);
            for i in 0..nsyms {
                let entry = &kc[symoff + i * 16..symoff + (i + 1) * 16];
                let strx = u32_le(entry, 0).unwrap() as usize;
                let n_type = entry[4];
                let n_sect = entry[5];
                let n_desc = u16_le(entry, 6).unwrap();
                let n_value = u64_le(entry, 8).unwrap();
                let name = if strx < strtab.len() {
                    let tail = &strtab[strx..];
                    let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
                    String::from_utf8_lossy(&tail[..nul]).into_owned()
                } else {
                    String::new()
                };
                syms.push(NlistSymbol { name, n_type, n_sect, n_desc, n_value });
            }
            return Ok(syms);
        }
        cursor += cmdsize;
    }
    Ok(Vec::new())
}

fn align_up(val: u64, align: u64) -> Result<u64> {
    val.checked_add(align - 1).map(|v| v & !(align - 1)).ok_or_else(|| anyhow!("alignment overflow"))
}

fn build_linkedit_segment_cmd(vmaddr: u64, vmsize: u64, fileoff: u64, filesize: u64) -> [u8; 72] {
    let mut cmd = [0u8; 72];
    cmd[0..4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    cmd[4..8].copy_from_slice(&72u32.to_le_bytes());
    cmd[8..18].copy_from_slice(b"__LINKEDIT");
    cmd[24..32].copy_from_slice(&vmaddr.to_le_bytes());
    cmd[32..40].copy_from_slice(&vmsize.to_le_bytes());
    cmd[40..48].copy_from_slice(&fileoff.to_le_bytes());
    cmd[48..56].copy_from_slice(&filesize.to_le_bytes());
    cmd[56..60].copy_from_slice(&1u32.to_le_bytes()); // VM_PROT_READ
    cmd[60..64].copy_from_slice(&1u32.to_le_bytes()); // VM_PROT_READ
    cmd
}

/// Export a fileset member (e.g., `com.apple.driver.FairPlayIOKit`) from a decompressed
/// `MH_FILESET` kernel collection as a standalone 64-bit Mach-O with resolved kernel imports
/// (`N_ABS | N_EXT`) and preserved raw segment bytes (including kernel-cache chained pointers).
pub fn export_fileset_member(kc: &[u8], entry_id: &str) -> Result<Vec<u8>> {
    let entries = parse_fileset_entries(kc)?;
    let mut kernel_symbols: HashMap<String, u64> = HashMap::new();
    let mut target_off: Option<u64> = None;

    for entry in &entries {
        if entry.id == entry_id {
            target_off = Some(entry.fileoff);
        }
        let Ok(syms) = read_member_symtab(kc, entry.fileoff) else {
            continue;
        };
        for sym in syms {
            let is_stab = (sym.n_type & N_STAB) != 0;
            let is_ext = (sym.n_type & N_EXT) != 0;
            let is_def = (sym.n_type & N_TYPE) != N_UNDF;
            if !is_stab && is_ext && is_def && sym.n_value != 0 && !sym.name.is_empty() {
                kernel_symbols.insert(sym.name, sym.n_value);
                if kernel_symbols.len() > MAX_KERNEL_SYMBOLS {
                    bail!("kernel collection symbol table exceeds limit ({MAX_KERNEL_SYMBOLS})");
                }
            }
        }
    }

    let member_off = target_off.ok_or_else(|| anyhow!("fileset member {entry_id} not found in kernel collection"))?;
    let off = usize::try_from(member_off).map_err(|_| anyhow!("member offset overflow"))?;
    if off.checked_add(32).is_none_or(|e| e > kc.len()) || u32_le(kc, off) != Some(MH_MAGIC_64) {
        bail!("fileset member {entry_id} lacks a valid 64-bit Mach-O header");
    }

    let mut header = [0u8; 32];
    header.copy_from_slice(&kc[off..off + 32]);
    let orig_flags = u32_le(&header, 24).unwrap() & !MH_DYLIB_IN_CACHE;
    header[24..28].copy_from_slice(&orig_flags.to_le_bytes());

    let ncmds = u32_le(&header, 16).unwrap() as usize;
    let sizeofcmds = u32_le(&header, 20).unwrap() as usize;
    let cmd_end = off.checked_add(32).and_then(|v| v.checked_add(sizeofcmds)).ok_or_else(|| anyhow!("cmd overflow"))?;
    if cmd_end > kc.len() {
        bail!("fileset member {entry_id} load commands exceed kernel collection");
    }

    let mut segments: Vec<ParsedSegmentCmd> = Vec::new();
    let mut orig_linkedit_vmaddr: Option<u64> = None;
    let mut uuid_cmd: Option<Vec<u8>> = None;

    let mut cursor = off + 32;
    for _ in 0..ncmds {
        if cursor + 8 > cmd_end {
            bail!("fileset member {entry_id} load command truncated");
        }
        let cmd = u32_le(kc, cursor).unwrap();
        let cmdsize = u32_le(kc, cursor + 4).unwrap() as usize;
        if cmdsize < 8 || cursor + cmdsize > cmd_end {
            bail!("fileset member {entry_id} invalid load command size {cmdsize}");
        }
        match cmd {
            LC_SEGMENT_64 => {
                if cmdsize < 72 {
                    bail!("fileset member {entry_id} LC_SEGMENT_64 too short");
                }
                let name = cstr_from_slice(&kc[cursor + 8..cursor + 24])?;
                let vmaddr = u64_le(kc, cursor + 24).unwrap();
                let vmsize = u64_le(kc, cursor + 32).unwrap();
                let fileoff = u64_le(kc, cursor + 40).unwrap();
                let filesize = u64_le(kc, cursor + 48).unwrap();
                let nsects = u32_le(kc, cursor + 64).unwrap() as usize;
                if 72usize.checked_add(nsects.saturating_mul(80)).is_none_or(|need| need > cmdsize) {
                    bail!("fileset member {entry_id} segment {name} sections exceed cmdsize");
                }
                if name == "__LINKEDIT" {
                    orig_linkedit_vmaddr = Some(vmaddr);
                } else {
                    if filesize > 0 && fileoff.checked_add(filesize).is_none_or(|end| end > kc.len() as u64) {
                        bail!("fileset member {entry_id} segment {name} data exceeds kernel collection");
                    }
                    segments.push(ParsedSegmentCmd {
                        name,
                        vmaddr,
                        vmsize,
                        fileoff,
                        filesize,
                        raw_cmd: kc[cursor..cursor + cmdsize].to_vec(),
                    });
                }
            }
            LC_UUID if uuid_cmd.is_none() && cmdsize == 24 => {
                uuid_cmd = Some(kc[cursor..cursor + cmdsize].to_vec());
            }
            _ => {}
        }
        cursor += cmdsize;
    }
    if segments.is_empty() {
        bail!("fileset member {entry_id} has no loadable segments");
    }

    // Resolve undefined symbols of the target member against the collected kernel symbol table.
    let member_syms = read_member_symtab(kc, member_off)?;
    let mut linkedit_data: Vec<u8> = Vec::new();
    let mut strtab: Vec<u8> = vec![0u8];
    let nsyms = member_syms.len();
    for sym in &member_syms {
        let is_stab = (sym.n_type & N_STAB) != 0;
        let is_undef = (sym.n_type & N_TYPE) == N_UNDF;
        let (out_type, out_sect, out_value) = if !is_stab && is_undef && !sym.name.is_empty() {
            if let Some(&resolved_val) = kernel_symbols.get(&sym.name) {
                (N_ABS | N_EXT, 0u8, resolved_val)
            } else {
                (sym.n_type, sym.n_sect, sym.n_value)
            }
        } else {
            (sym.n_type, sym.n_sect, sym.n_value)
        };
        let strx = if sym.name.is_empty() {
            0u32
        } else {
            let idx = u32::try_from(strtab.len()).map_err(|_| anyhow!("exported string table exceeds u32"))?;
            strtab.extend_from_slice(sym.name.as_bytes());
            strtab.push(0);
            idx
        };
        linkedit_data.extend_from_slice(&strx.to_le_bytes());
        linkedit_data.push(out_type);
        linkedit_data.push(out_sect);
        linkedit_data.extend_from_slice(&sym.n_desc.to_le_bytes());
        linkedit_data.extend_from_slice(&out_value.to_le_bytes());
    }
    let strtab_rel_off = linkedit_data.len();
    let strtab_aligned = strtab.len().div_ceil(8) * 8;
    strtab.resize(strtab_aligned, 0);
    linkedit_data.extend_from_slice(&strtab);

    // Total size of our new load commands: non-__LINKEDIT segments + rebuilt __LINKEDIT + LC_SYMTAB + optional LC_UUID.
    let seg_cmds_len: usize = segments.iter().map(|s| s.raw_cmd.len()).sum();
    let new_ncmds = segments.len() + 1 + 1 + usize::from(uuid_cmd.is_some());
    let new_sizeofcmds = seg_cmds_len + 72 + 24 + uuid_cmd.as_ref().map_or(0, Vec::len);
    let header_and_cmds_end = 32usize.checked_add(new_sizeofcmds).ok_or_else(|| anyhow!("header size overflow"))?;

    // If the first segment is __TEXT starting right at `member_off` and its sections leave room for
    // our new header + load commands, keep __TEXT at fileoff = 0 (standard Mach-O layout).
    // Otherwise pack all segments sequentially starting at the first 4 KiB boundary after load commands.
    let text_at_zero = segments.first().is_some_and(|seg| {
        if seg.name != "__TEXT" || seg.fileoff != member_off || seg.filesize < header_and_cmds_end as u64 {
            return false;
        }
        let nsects = u32_le(&seg.raw_cmd, 64).unwrap() as usize;
        for i in 0..nsects {
            let sect_off = u32_le(&seg.raw_cmd, 72 + i * 80 + 48).unwrap() as u64;
            if sect_off != 0 && sect_off.checked_sub(seg.fileoff).is_none_or(|rel| rel < header_and_cmds_end as u64) {
                return false;
            }
        }
        true
    });

    let mut next_fileoff = if text_at_zero { 0u64 } else { align_up(header_and_cmds_end as u64, KEXT_PAGE_ALIGN)? };
    let mut new_fileoffs: Vec<u64> = Vec::with_capacity(segments.len());
    let mut max_vm_end = 0u64;

    for (idx, seg) in segments.iter_mut().enumerate() {
        let seg_vm_end = seg.vmaddr.checked_add(seg.vmsize).ok_or_else(|| anyhow!("segment vmaddr overflow"))?;
        max_vm_end = max_vm_end.max(seg_vm_end);

        let new_off = if seg.filesize == 0 {
            0
        } else if idx == 0 && text_at_zero {
            0
        } else {
            align_up(next_fileoff, KEXT_PAGE_ALIGN)?
        };
        if seg.filesize > 0 {
            next_fileoff = new_off.checked_add(seg.filesize).ok_or_else(|| anyhow!("output fileoff overflow"))?;
        }
        new_fileoffs.push(new_off);

        // Rewrite segment_command_64.fileoff and proportionally rewrite each non-zero section_64.offset.
        seg.raw_cmd[40..48].copy_from_slice(&new_off.to_le_bytes());
        let nsects = u32_le(&seg.raw_cmd, 64).unwrap() as usize;
        for i in 0..nsects {
            let sect = 72 + i * 80;
            let old_sect_off = u32_le(&seg.raw_cmd, sect + 48).unwrap() as u64;
            if old_sect_off != 0 {
                if old_sect_off < seg.fileoff {
                    bail!("segment {} section {i} offset {old_sect_off:#x} precedes segment fileoff", seg.name);
                }
                let updated = new_off
                    .checked_add(old_sect_off - seg.fileoff)
                    .ok_or_else(|| anyhow!("section offset overflow"))?;
                let updated_u32 = u32::try_from(updated).map_err(|_| anyhow!("section offset exceeds u32"))?;
                seg.raw_cmd[sect + 48..sect + 52].copy_from_slice(&updated_u32.to_le_bytes());
            }
            // Clear stale reloff / nreloc.
            seg.raw_cmd[sect + 56..sect + 64].fill(0);
        }
    }

    let linkedit_fileoff = align_up(next_fileoff.max(header_and_cmds_end as u64), KEXT_PAGE_ALIGN)?;
    let linkedit_filesize = linkedit_data.len() as u64;
    let linkedit_vmsize = align_up(linkedit_filesize.max(1), KEXT_VM_ALIGN)?;
    let linkedit_vmaddr = match orig_linkedit_vmaddr {
        Some(addr) if addr >= max_vm_end => addr,
        _ => align_up(max_vm_end, KEXT_VM_ALIGN)?,
    };
    let linkedit_seg_cmd =
        build_linkedit_segment_cmd(linkedit_vmaddr, linkedit_vmsize, linkedit_fileoff, linkedit_filesize);

    let symoff_u32 = u32::try_from(linkedit_fileoff).map_err(|_| anyhow!("symoff exceeds u32"))?;
    let nsyms_u32 = u32::try_from(nsyms).map_err(|_| anyhow!("nsyms exceeds u32"))?;
    let stroff_u32 =
        u32::try_from(linkedit_fileoff + strtab_rel_off as u64).map_err(|_| anyhow!("stroff exceeds u32"))?;
    let strsize_u32 = u32::try_from(strtab.len()).map_err(|_| anyhow!("strsize exceeds u32"))?;
    let mut symtab_cmd = [0u8; 24];
    symtab_cmd[0..4].copy_from_slice(&LC_SYMTAB.to_le_bytes());
    symtab_cmd[4..8].copy_from_slice(&24u32.to_le_bytes());
    symtab_cmd[8..12].copy_from_slice(&symoff_u32.to_le_bytes());
    symtab_cmd[12..16].copy_from_slice(&nsyms_u32.to_le_bytes());
    symtab_cmd[16..20].copy_from_slice(&stroff_u32.to_le_bytes());
    symtab_cmd[20..24].copy_from_slice(&strsize_u32.to_le_bytes());

    header[16..20].copy_from_slice(&(new_ncmds as u32).to_le_bytes());
    header[20..24].copy_from_slice(&(new_sizeofcmds as u32).to_le_bytes());

    let total_size =
        usize::try_from(linkedit_fileoff.checked_add(linkedit_filesize).ok_or_else(|| anyhow!("total size overflow"))?)
            .map_err(|_| anyhow!("total size exceeds usize"))?;
    let mut out = vec![0u8; total_size];

    // Copy raw segment bytes verbatim (preserving kernel-cache chained pointers).
    for (seg, &new_off) in segments.iter().zip(&new_fileoffs) {
        if seg.filesize == 0 {
            continue;
        }
        let src_start = seg.fileoff as usize;
        let dst_start = new_off as usize;
        let len = seg.filesize as usize;
        out[dst_start..dst_start + len].copy_from_slice(&kc[src_start..src_start + len]);
    }

    // Write rebuilt __LINKEDIT (symbol table + string table).
    let le_start = linkedit_fileoff as usize;
    out[le_start..le_start + linkedit_data.len()].copy_from_slice(&linkedit_data);

    // Write Mach-O header and rewritten load commands at file offset 0.
    out[..32].copy_from_slice(&header);
    let mut pos = 32usize;
    for seg in &segments {
        out[pos..pos + seg.raw_cmd.len()].copy_from_slice(&seg.raw_cmd);
        pos += seg.raw_cmd.len();
    }
    out[pos..pos + 72].copy_from_slice(&linkedit_seg_cmd);
    pos += 72;
    out[pos..pos + 24].copy_from_slice(&symtab_cmd);
    pos += 24;
    if let Some(uuid) = &uuid_cmd {
        out[pos..pos + uuid.len()].copy_from_slice(uuid);
        pos += uuid.len();
    }
    debug_assert_eq!(pos, header_and_cmds_end);

    Ok(out)
}

// ---------------------------------------------------------------------------
// Offline unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::nac_fetch::{lzvn_decode_block, DecmpfsForkReader, DecmpfsMethod, MemorySource};

    fn s(v: &str) -> String {
        v.to_string()
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("oneios-fairplay-fetch-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = value.len();
        if len < 128 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else if len <= 0xffff {
            out.push(0x82);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else if len <= 0xff_ffff {
            out.push(0x83);
            out.push(((len >> 16) & 0xff) as u8);
            out.push(((len >> 8) & 0xff) as u8);
            out.push((len & 0xff) as u8);
        } else {
            out.push(0x84);
            out.extend_from_slice(&(len as u32).to_be_bytes());
        }
        out.extend_from_slice(value);
        out
    }

    fn make_im4p(magic: &[u8], kind: &[u8], desc: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&der_tlv(ASN1_TAG_IA5_STRING, magic));
        body.extend_from_slice(&der_tlv(ASN1_TAG_IA5_STRING, kind));
        body.extend_from_slice(&der_tlv(ASN1_TAG_IA5_STRING, desc));
        body.extend_from_slice(&der_tlv(ASN1_TAG_OCTET_STRING, payload));
        der_tlv(ASN1_TAG_SEQUENCE, &body)
    }

    fn make_thin_macho(cpu: u32, subtype: u32, filetype: u32, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 32 + body.len()];
        out[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        out[4..8].copy_from_slice(&cpu.to_le_bytes());
        out[8..12].copy_from_slice(&subtype.to_le_bytes());
        out[12..16].copy_from_slice(&filetype.to_le_bytes());
        out[32..].copy_from_slice(body);
        out
    }

    #[test]
    fn cli_parse_and_usage() {
        assert!(usage().contains("oneios-tool sapd fairplay-fetch --out DIR"));
        assert_eq!(
            parse(&[s("--out"), s("/tmp/fp")]).unwrap(),
            Opts { out: PathBuf::from("/tmp/fp"), ipsw: None, key_cache: None }
        );
        assert_eq!(
            parse(&[s("--out"), s("/tmp/fp"), s("--ipsw"), s("/tmp/r.ipsw"), s("--key-cache"), s("/tmp/kc")]).unwrap(),
            Opts {
                out: PathBuf::from("/tmp/fp"),
                ipsw: Some(s("/tmp/r.ipsw")),
                key_cache: Some(PathBuf::from("/tmp/kc")),
            }
        );
        assert!(parse(&[]).is_err());
        assert!(parse(&[s("--out")]).is_err());
        assert!(parse(&[s("--out"), s("")]).is_err());
        assert!(parse(&[s("--out"), s("/tmp/fp"), s("--ipsw")]).is_err());
        assert!(parse(&[s("--out"), s("/tmp/fp"), s("--key-cache")]).is_err());
        assert!(parse(&[s("--out"), s("/tmp/fp"), s("--bogus")]).is_err());

        assert_eq!(main(&[s("--help")]), 0);
        assert_eq!(main(&[s("-h")]), 0);
        assert_eq!(main(&[]), 3);
        assert_eq!(main(&[s("--unknown")]), 3);
    }

    #[test]
    fn im4p_unwrap_valid_and_invalid() {
        // Short payload (<128 bytes)
        let small_payload = b"bvx2-small-kernel-payload";
        let im4p_small = make_im4p(b"IM4P", b"krnl", b"KernelCacheBuilder-1", small_payload);
        assert_eq!(unwrap_im4p_kernel(&im4p_small).unwrap(), small_payload);

        // Multi-byte DER length (>64 KiB)
        let big_payload: Vec<u8> = (0..70_000usize).map(|i| (i & 0xff) as u8).collect();
        let im4p_big = make_im4p(b"IM4P", b"krnl", b"KernelCacheBuilder-26A434", &big_payload);
        assert_eq!(unwrap_im4p_kernel(&im4p_big).unwrap(), big_payload);

        // Wrong magic ("IM4M" instead of "IM4P")
        assert!(unwrap_im4p_kernel(&make_im4p(b"IM4M", b"krnl", b"desc", b"abc")).is_err());
        // Wrong payload type ("rkrn" instead of "krnl")
        assert!(unwrap_im4p_kernel(&make_im4p(b"IM4P", b"rkrn", b"desc", b"abc")).is_err());
        // Trailing bytes after outer SEQUENCE
        let mut with_trailing = im4p_small.clone();
        with_trailing.push(0x00);
        assert!(unwrap_im4p_kernel(&with_trailing).is_err());
        // Truncated input
        assert!(unwrap_im4p_kernel(&im4p_small[..im4p_small.len() - 3]).is_err());
        // Non-minimal DER length (0x81 0x05 instead of 0x05)
        assert!(unwrap_im4p_kernel(&[0x30, 0x81, 0x05, 0, 0, 0, 0, 0]).is_err());
        // Indefinite DER length (0x80)
        assert!(unwrap_im4p_kernel(&[0x30, 0x80, 0x00, 0x00]).is_err());
    }

    #[test]
    fn fat_macho_arm64e_thinning() {
        let x86_slice = make_thin_macho(0x0100_0007, 3, MH_EXECUTE, b"X86_64-CODE");
        // arm64e with PAC ABI flag in high byte (0x8000_0002 -> subtype & 0x00ff_ffff == 2)
        let arm64e_slice = make_thin_macho(CPU_TYPE_ARM64, 0x8000_0002, MH_EXECUTE, b"ARM64E-FAIRPLAYD");

        // Build 32-bit universal fat binary: header (8) + 2 archs (40) + padding to 64.
        let x86_off = 64u32;
        let arm_off = 64 + x86_slice.len() as u32 + 16;
        let mut fat = vec![0u8; arm_off as usize + arm64e_slice.len()];
        fat[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
        fat[4..8].copy_from_slice(&2u32.to_be_bytes());
        // Arch 0: x86_64
        fat[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
        fat[12..16].copy_from_slice(&3u32.to_be_bytes());
        fat[16..20].copy_from_slice(&x86_off.to_be_bytes());
        fat[20..24].copy_from_slice(&(x86_slice.len() as u32).to_be_bytes());
        // Arch 1: arm64e
        fat[28..32].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        fat[32..36].copy_from_slice(&0x8000_0002u32.to_be_bytes());
        fat[36..40].copy_from_slice(&arm_off.to_be_bytes());
        fat[40..44].copy_from_slice(&(arm64e_slice.len() as u32).to_be_bytes());
        fat[x86_off as usize..x86_off as usize + x86_slice.len()].copy_from_slice(&x86_slice);
        fat[arm_off as usize..arm_off as usize + arm64e_slice.len()].copy_from_slice(&arm64e_slice);

        assert_eq!(thin_arm64e(&fat).unwrap(), arm64e_slice);
        assert_eq!(read_arm64e_slice(&MemorySource(fat.clone())).unwrap(), arm64e_slice);

        // Already-thin arm64e passes through unchanged.
        assert_eq!(thin_arm64e(&arm64e_slice).unwrap(), arm64e_slice);
        // Thin x86_64 is rejected.
        assert!(thin_arm64e(&x86_slice).is_err());

        // Fat binary without arm64e slice is rejected.
        let mut fat_no_arm = fat.clone();
        fat_no_arm[4..8].copy_from_slice(&1u32.to_be_bytes());
        assert!(thin_arm64e(&fat_no_arm).is_err());

        // Out-of-bounds arm64e slice is rejected.
        let mut fat_oob = fat.clone();
        fat_oob[40..44].copy_from_slice(&999_999u32.to_be_bytes());
        assert!(thin_arm64e(&fat_oob).is_err());

        // 64-bit fat binary (`0xCAFEBABF`) also works.
        let off64 = 64u64;
        let mut fat64 = vec![0u8; off64 as usize + arm64e_slice.len()];
        fat64[0..4].copy_from_slice(&FAT_MAGIC_64.to_be_bytes());
        fat64[4..8].copy_from_slice(&1u32.to_be_bytes());
        fat64[8..12].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        fat64[12..16].copy_from_slice(&CPU_SUBTYPE_ARM64E.to_be_bytes());
        fat64[16..24].copy_from_slice(&off64.to_be_bytes());
        fat64[24..32].copy_from_slice(&(arm64e_slice.len() as u64).to_be_bytes());
        fat64[off64 as usize..].copy_from_slice(&arm64e_slice);
        assert_eq!(thin_arm64e(&fat64).unwrap(), arm64e_slice);
    }

    fn build_synthetic_fileset() -> Vec<u8> {
        // Layout of synthetic MH_FILESET kernelcache:
        //   0x0000..0x1000 : outer MH_FILESET header + 2 LC_FILESET_ENTRY cmds
        //   0x1000..0x2000 : member 0 ("com.apple.kernel") header + LC_SYMTAB
        //   0x4000..0x5000 : member 1 ("com.apple.driver.FairPlayIOKit") __TEXT (header + __cstring at +0x800)
        //   0x6000..0x7000 : member 1 __TEXT_EXEC (__text code)
        //   0x8000..0x9000 : member 1 __DATA (contains kernel-cache chained pointer!)
        //   0xA000..0xC000 : shared __LINKEDIT (kernel symtab/strtab + FairPlayIOKit symtab/strtab)
        let mut kc = vec![0u8; 0xc000];
        let kc_base = 0xffff_fe00_0700_4000u64;
        let fp_text_vm = kc_base + 0x0100_0000;
        let fp_exec_vm = kc_base + 0x0200_0000;
        let fp_data_vm = kc_base + 0x0300_0000;
        let shared_le_vm = kc_base + 0x0800_0000;

        // --- Outer MH_FILESET ---
        let mut outer_cmds = Vec::new();
        let push_fileset_entry = |buf: &mut Vec<u8>, vmaddr: u64, fileoff: u64, name: &str| {
            let mut cmd = Vec::new();
            let raw_len = 32 + name.len() + 1;
            let cmdsize = raw_len.div_ceil(8) * 8;
            cmd.extend_from_slice(&LC_FILESET_ENTRY.to_le_bytes());
            cmd.extend_from_slice(&(cmdsize as u32).to_le_bytes());
            cmd.extend_from_slice(&vmaddr.to_le_bytes());
            cmd.extend_from_slice(&fileoff.to_le_bytes());
            cmd.extend_from_slice(&32u32.to_le_bytes());
            cmd.extend_from_slice(&0u32.to_le_bytes());
            cmd.extend_from_slice(name.as_bytes());
            cmd.push(0);
            cmd.resize(cmdsize, 0);
            buf.extend_from_slice(&cmd);
        };
        push_fileset_entry(&mut outer_cmds, kc_base, 0x1000, "com.apple.kernel");
        push_fileset_entry(&mut outer_cmds, fp_text_vm, 0x4000, FAIRPLAY_KEXT_ENTRY_ID);

        kc[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        kc[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        kc[8..12].copy_from_slice(&CPU_SUBTYPE_ARM64E.to_le_bytes());
        kc[12..16].copy_from_slice(&MH_FILESET.to_le_bytes());
        kc[16..20].copy_from_slice(&2u32.to_le_bytes());
        kc[20..24].copy_from_slice(&(outer_cmds.len() as u32).to_le_bytes());
        kc[32..32 + outer_cmds.len()].copy_from_slice(&outer_cmds);

        // --- Shared __LINKEDIT tables ---
        // Kernel symtab at 0xa000 (2 external defined symbols + 1 local symbol), strtab at 0xa100.
        let kern_strtab = b"\0_IOLog\0_kalloc_data\0_local_kern\0";
        kc[0xa100..0xa100 + kern_strtab.len()].copy_from_slice(kern_strtab);
        let write_nlist = |buf: &mut [u8], at: usize, strx: u32, n_type: u8, n_sect: u8, n_desc: u16, n_value: u64| {
            buf[at..at + 4].copy_from_slice(&strx.to_le_bytes());
            buf[at + 4] = n_type;
            buf[at + 5] = n_sect;
            buf[at + 6..at + 8].copy_from_slice(&n_desc.to_le_bytes());
            buf[at + 8..at + 16].copy_from_slice(&n_value.to_le_bytes());
        };
        write_nlist(&mut kc, 0xa000, 1, 0x0f, 1, 0, kc_base + 0x1110); // _IOLog (N_SECT|N_EXT)
        write_nlist(&mut kc, 0xa010, 8, 0x0f, 1, 0, kc_base + 0x2220); // _kalloc_data (N_SECT|N_EXT)
        write_nlist(&mut kc, 0xa020, 21, 0x0e, 1, 0, kc_base + 0x3330); // _local_kern (local, ignored)

        // Member 0 ("com.apple.kernel") at 0x1000
        kc[0x1000..0x1004].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        kc[0x1004..0x1008].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        kc[0x1008..0x100c].copy_from_slice(&CPU_SUBTYPE_ARM64E.to_le_bytes());
        kc[0x100c..0x1010].copy_from_slice(&MH_EXECUTE.to_le_bytes());
        kc[0x1010..0x1014].copy_from_slice(&1u32.to_le_bytes());
        kc[0x1014..0x1018].copy_from_slice(&24u32.to_le_bytes());
        kc[0x1020..0x1024].copy_from_slice(&LC_SYMTAB.to_le_bytes());
        kc[0x1024..0x1028].copy_from_slice(&24u32.to_le_bytes());
        kc[0x1028..0x102c].copy_from_slice(&0xa000u32.to_le_bytes());
        kc[0x102c..0x1030].copy_from_slice(&3u32.to_le_bytes());
        kc[0x1030..0x1034].copy_from_slice(&0xa100u32.to_le_bytes());
        kc[0x1034..0x1038].copy_from_slice(&(kern_strtab.len() as u32).to_le_bytes());

        // FairPlayIOKit symtab at 0xa400 (4 symbols), strtab at 0xa500.
        let fp_strtab = b"\0_FairPlayIOKit_start\0_IOLog\0_kalloc_data\0_missing_ext\0";
        kc[0xa500..0xa500 + fp_strtab.len()].copy_from_slice(fp_strtab);
        write_nlist(&mut kc, 0xa400, 1, 0x0f, 2, 0, fp_exec_vm + 0x100); // defined external
        write_nlist(&mut kc, 0xa410, 22, 0x01, 0, 0x0007, 0); // undefined -> resolves to _IOLog
        write_nlist(&mut kc, 0xa420, 29, 0x01, 0, 0x0000, 0); // undefined -> resolves to _kalloc_data
        write_nlist(&mut kc, 0xa430, 42, 0x01, 0, 0x0000, 0); // undefined -> unresolved

        // --- Member 1 ("com.apple.driver.FairPlayIOKit") at 0x4000 ---
        let mut fp_cmds = Vec::new();
        let push_seg = |buf: &mut Vec<u8>,
                        name: &str,
                        vmaddr: u64,
                        vmsize: u64,
                        foff: u64,
                        fsize: u64,
                        sect: Option<(&str, u64, u64, u32)>| {
            let cmdsize = 72u32 + if sect.is_some() { 80 } else { 0 };
            buf.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
            buf.extend_from_slice(&cmdsize.to_le_bytes());
            let mut nm = [0u8; 16];
            nm[..name.len()].copy_from_slice(name.as_bytes());
            buf.extend_from_slice(&nm);
            buf.extend_from_slice(&vmaddr.to_le_bytes());
            buf.extend_from_slice(&vmsize.to_le_bytes());
            buf.extend_from_slice(&foff.to_le_bytes());
            buf.extend_from_slice(&fsize.to_le_bytes());
            buf.extend_from_slice(&5u32.to_le_bytes());
            buf.extend_from_slice(&5u32.to_le_bytes());
            buf.extend_from_slice(&(if sect.is_some() { 1u32 } else { 0u32 }).to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            if let Some((sname, saddr, ssize, soff)) = sect {
                let mut sec = [0u8; 80];
                sec[..sname.len()].copy_from_slice(sname.as_bytes());
                sec[16..16 + name.len()].copy_from_slice(name.as_bytes());
                sec[32..40].copy_from_slice(&saddr.to_le_bytes());
                sec[40..48].copy_from_slice(&ssize.to_le_bytes());
                sec[48..52].copy_from_slice(&soff.to_le_bytes());
                buf.extend_from_slice(&sec);
            }
        };
        push_seg(
            &mut fp_cmds,
            "__TEXT",
            fp_text_vm,
            0x1000,
            0x4000,
            0x1000,
            Some(("__cstring", fp_text_vm + 0x800, 16, 0x4800)),
        );
        push_seg(
            &mut fp_cmds,
            "__TEXT_EXEC",
            fp_exec_vm,
            0x1000,
            0x6000,
            0x1000,
            Some(("__text", fp_exec_vm + 0x100, 16, 0x6100)),
        );
        push_seg(
            &mut fp_cmds,
            "__DATA",
            fp_data_vm,
            0x2000,
            0x8000,
            0x1000,
            Some(("__data", fp_data_vm + 0x10, 16, 0x8010)),
        );
        push_seg(&mut fp_cmds, "__LINKEDIT", shared_le_vm, 0x2000, 0xa000, 0x2000, None);
        // LC_UUID
        fp_cmds.extend_from_slice(&LC_UUID.to_le_bytes());
        fp_cmds.extend_from_slice(&24u32.to_le_bytes());
        fp_cmds.extend_from_slice(&[0xabu8; 16]);
        // LC_SYMTAB
        fp_cmds.extend_from_slice(&LC_SYMTAB.to_le_bytes());
        fp_cmds.extend_from_slice(&24u32.to_le_bytes());
        fp_cmds.extend_from_slice(&0xa400u32.to_le_bytes());
        fp_cmds.extend_from_slice(&4u32.to_le_bytes());
        fp_cmds.extend_from_slice(&0xa500u32.to_le_bytes());
        fp_cmds.extend_from_slice(&(fp_strtab.len() as u32).to_le_bytes());

        kc[0x4000..0x4004].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        kc[0x4004..0x4008].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        kc[0x4008..0x400c].copy_from_slice(&CPU_SUBTYPE_ARM64E.to_le_bytes());
        kc[0x400c..0x4010].copy_from_slice(&MH_KEXT_BUNDLE.to_le_bytes());
        kc[0x4010..0x4014].copy_from_slice(&6u32.to_le_bytes());
        kc[0x4014..0x4018].copy_from_slice(&(fp_cmds.len() as u32).to_le_bytes());
        kc[0x4018..0x401c].copy_from_slice(&(MH_DYLIB_IN_CACHE | 0x85).to_le_bytes());
        kc[0x4020..0x4020 + fp_cmds.len()].copy_from_slice(&fp_cmds);

        // Segment payload markers (including a kernel-cache chained pointer in __DATA)
        kc[0x4800..0x480d].copy_from_slice(b"FairPlayIOKit");
        kc[0x6100..0x6108].copy_from_slice(&[0xc0, 0x03, 0x5f, 0xd6, 0x1f, 0x20, 0x03, 0xd5]);
        let chained_ptr = 0x8000_0000_0000_1110u64;
        kc[0x8010..0x8018].copy_from_slice(&chained_ptr.to_le_bytes());

        kc
    }

    #[test]
    fn synthetic_mh_fileset_export_and_symbol_resolution() {
        let kc = build_synthetic_fileset();
        let kc_base = 0xffff_fe00_0700_4000u64;
        let exported = export_fileset_member(&kc, FAIRPLAY_KEXT_ENTRY_ID).unwrap();

        // Must pass our standalone FairPlayIOKit validator.
        verify_exported_fairplay_kext(&exported).unwrap();

        // Header checks: arm64e, MH_KEXT_BUNDLE, MH_DYLIB_IN_CACHE cleared.
        assert_eq!(u32_le(&exported, 0), Some(MH_MAGIC_64));
        assert_eq!(u32_le(&exported, 4), Some(CPU_TYPE_ARM64));
        assert_eq!(u32_le(&exported, 8), Some(CPU_SUBTYPE_ARM64E));
        assert_eq!(u32_le(&exported, 12), Some(MH_KEXT_BUNDLE));
        assert_eq!(u32_le(&exported, 24), Some(0x85));

        let ncmds = u32_le(&exported, 16).unwrap() as usize;
        let mut cursor = 32usize;
        let mut segs: HashMap<String, (u64, u64, u64, u64, Option<u32>)> = HashMap::new();
        let mut symtab = None;
        let mut has_uuid = false;
        for _ in 0..ncmds {
            let cmd = u32_le(&exported, cursor).unwrap();
            let cmdsize = u32_le(&exported, cursor + 4).unwrap() as usize;
            match cmd {
                LC_SEGMENT_64 => {
                    let name = cstr_from_slice(&exported[cursor + 8..cursor + 24]).unwrap();
                    let vmaddr = u64_le(&exported, cursor + 24).unwrap();
                    let vmsize = u64_le(&exported, cursor + 32).unwrap();
                    let fileoff = u64_le(&exported, cursor + 40).unwrap();
                    let filesize = u64_le(&exported, cursor + 48).unwrap();
                    let nsects = u32_le(&exported, cursor + 64).unwrap();
                    let first_sect_off = if nsects > 0 { u32_le(&exported, cursor + 72 + 48) } else { None };
                    segs.insert(name, (vmaddr, vmsize, fileoff, filesize, first_sect_off));
                }
                LC_SYMTAB => {
                    symtab = Some((
                        u32_le(&exported, cursor + 8).unwrap() as usize,
                        u32_le(&exported, cursor + 12).unwrap() as usize,
                        u32_le(&exported, cursor + 16).unwrap() as usize,
                        u32_le(&exported, cursor + 20).unwrap() as usize,
                    ));
                }
                LC_UUID => has_uuid = true,
                _ => {}
            }
            cursor += cmdsize;
        }
        assert!(has_uuid);

        // Verify __TEXT kept at fileoff 0 and __cstring at +0x800.
        let (t_vm, t_vsz, t_foff, t_fsz, t_soff) = segs["__TEXT"];
        assert_eq!((t_vm, t_vsz, t_foff, t_fsz, t_soff), (kc_base + 0x0100_0000, 0x1000, 0, 0x1000, Some(0x800)));
        assert_eq!(&exported[0x800..0x80d], b"FairPlayIOKit");

        // Verify __TEXT_EXEC packed at 0x1000 and __text at 0x1100.
        let (e_vm, e_vsz, e_foff, e_fsz, e_soff) = segs["__TEXT_EXEC"];
        assert_eq!((e_vm, e_vsz, e_foff, e_fsz, e_soff), (kc_base + 0x0200_0000, 0x1000, 0x1000, 0x1000, Some(0x1100)));
        assert_eq!(&exported[0x1100..0x1108], &[0xc0, 0x03, 0x5f, 0xd6, 0x1f, 0x20, 0x03, 0xd5]);

        // Verify __DATA packed at 0x2000, vmsize preserved (0x2000), raw chained pointer intact at 0x2010!
        let (d_vm, d_vsz, d_foff, d_fsz, d_soff) = segs["__DATA"];
        assert_eq!((d_vm, d_vsz, d_foff, d_fsz, d_soff), (kc_base + 0x0300_0000, 0x2000, 0x2000, 0x1000, Some(0x2010)));
        assert_eq!(u64_le(&exported, 0x2010), Some(0x8000_0000_0000_1110));

        // Verify __LINKEDIT is compact and preserves shared __LINKEDIT vmaddr above all kernel symbols.
        let (le_vm, _, le_foff, le_fsz, _) = segs["__LINKEDIT"];
        assert_eq!(le_vm, kc_base + 0x0800_0000);
        assert_eq!(le_foff, 0x3000);
        assert!(le_fsz < 0x1000);

        // Verify LC_SYMTAB symbol resolution!
        let (symoff, nsyms, stroff, strsize) = symtab.unwrap();
        assert_eq!(nsyms, 4);
        let strtab = &exported[stroff..stroff + strsize];
        let mut by_name: HashMap<String, (u8, u8, u16, u64)> = HashMap::new();
        for i in 0..nsyms {
            let e = &exported[symoff + i * 16..symoff + (i + 1) * 16];
            let strx = u32_le(e, 0).unwrap() as usize;
            let name = cstr_from_slice(&strtab[strx..]).unwrap();
            by_name.insert(name, (e[4], e[5], u16_le(e, 6).unwrap(), u64_le(e, 8).unwrap()));
        }
        assert_eq!(by_name["_FairPlayIOKit_start"], (0x0f, 2, 0, kc_base + 0x0200_0100));
        assert_eq!(by_name["_IOLog"], (N_ABS | N_EXT, 0, 0x0007, kc_base + 0x1110));
        assert_eq!(by_name["_kalloc_data"], (N_ABS | N_EXT, 0, 0, kc_base + 0x2220));
        assert_eq!(by_name["_missing_ext"], (0x01, 0, 0, 0));

        // Missing member fails cleanly.
        assert!(export_fileset_member(&kc, "com.apple.driver.DoesNotExist").is_err());
    }

    #[test]
    fn kext_cache_reuse_and_tamper_rejection() {
        let dir = temp_dir("kext-cache");
        let kext_dest = dir.join(FAIRPLAY_KEXT_CACHE_NAME);

        // Absent -> Ok(None)
        assert_eq!(check_cached_kext(&kext_dest).unwrap(), None);

        // Valid exported kext + sidecar -> cache hit
        let exported = export_fileset_member(&build_synthetic_fileset(), FAIRPLAY_KEXT_ENTRY_ID).unwrap();
        let digest = sha256_hex(&exported);
        install_atomic_0600(&kext_dest, &exported).unwrap();
        install_atomic_0600(&kext_sidecar_path(&kext_dest), format!("{digest}  {}\n", exported.len()).as_bytes())
            .unwrap();
        assert_eq!(fs::metadata(&kext_dest).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(check_cached_kext(&kext_dest).unwrap(), Some((exported.len() as u64, digest.clone())));

        // Even without sidecar, valid exported kext is still accepted!
        fs::remove_file(kext_sidecar_path(&kext_dest)).unwrap();
        assert_eq!(check_cached_kext(&kext_dest).unwrap(), Some((exported.len() as u64, digest.clone())));

        // With mismatched sidecar -> rejected!
        install_atomic_0600(&kext_sidecar_path(&kext_dest), format!("{:064x}  {}\n", 0, exported.len()).as_bytes())
            .unwrap();
        assert!(check_cached_kext(&kext_dest).is_err());

        // Corrupted Mach-O -> rejected!
        fs::remove_file(kext_sidecar_path(&kext_dest)).unwrap();
        fs::write(&kext_dest, b"not-a-macho").unwrap();
        assert!(check_cached_kext(&kext_dest).is_err());

        // Missing IPSW exits 1 via `main`.
        let empty_dir = temp_dir("missing-ipsw");
        let rc = main(&[
            s("--out"),
            empty_dir.to_string_lossy().into_owned(),
            s("--ipsw"),
            s("/nonexistent/UniversalMac_27.0.1_26A434_Restore.ipsw"),
        ]);
        assert_eq!(rc, 1);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&empty_dir);
    }

    #[test]
    fn promoted_lzvn_decmpfs_fork_reader() {
        // Raw 0x06 block + real LZVN-encoded block (literals + match + 0x06 EOS).
        let raw_payload = b"hello-lzvn-raw";
        let mut raw_blk = vec![0x06];
        raw_blk.extend_from_slice(raw_payload);
        assert_eq!(lzvn_decode_block(&raw_blk, raw_payload.len()).unwrap(), raw_payload);

        // LZVN stream: 0xe5 ("abcde") + 0xf3 (wait: distance not set yet -> use distance-setting opcode)
        // Small literal 4 bytes ("ABCD") + match len=4, dist=4 -> "ABCDABCD":
        // Op `0xe4` = 4 literals, then `0x09 0x04` -> lit=0, match=(1+3)=4, dist=4 (since (0x09>>3)&7=1, 0x09&7=1? Wait:
        // for op with (op & 7) < 6: lit = op>>6, len = ((op>>3)&7)+3, d = ((op&7)<<8) | b1.
        // So lit=0, len=4 -> (len-3)=1 -> op = (1<<3) = 0x08, b1 = 0x04 -> d = 4!
        // Followed by EOS `0x06` + 7 zero bytes.
        let lzvn_stream: &[u8] = &[0xe4, b'A', b'B', b'C', b'D', 0x08, 0x04, 0x06, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(lzvn_decode_block(lzvn_stream, 8).unwrap(), b"ABCDABCD");

        // Also works inside DecmpfsForkReader with DecmpfsMethod::Lzvn!
        let block0: Vec<u8> = (0..65536usize).map(|i| (i % 239) as u8).collect();
        let mut fork = Vec::new();
        let table_size = 12u32;
        let b0_end = table_size + 1 + block0.len() as u32;
        let b1_end = b0_end + lzvn_stream.len() as u32;
        fork.extend_from_slice(&table_size.to_le_bytes());
        fork.extend_from_slice(&b0_end.to_le_bytes());
        fork.extend_from_slice(&b1_end.to_le_bytes());
        fork.push(0x06);
        fork.extend_from_slice(&block0);
        fork.extend_from_slice(lzvn_stream);

        let reader = DecmpfsForkReader::new(Arc::new(MemorySource(fork)), 65536 + 8, DecmpfsMethod::Lzvn).unwrap();
        let cross = reader.read_bytes_at(65532, 12).unwrap();
        assert_eq!(&cross[..4], &block0[65532..65536]);
        assert_eq!(&cross[4..], b"ABCDABCD");
    }
}
