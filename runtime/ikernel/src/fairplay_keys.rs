// SPDX-License-Identifier: GPL-3.0-or-later

//! FairPlay `cryptid=1` per-page key registry and `/dev/oneios_fp` control device for native `iKernel`.
//!
//! The userspace `fpdec` (`userland/anisette/fpdec.c`, `ONEIOS_FP_USERSPACE`) derives the 16-byte SINF
//! `work16` key and the SUPF per-page records (`[wrapped16 | page_iv]`, 32 bytes per 4 KB page) and
//! registers them through `/dev/oneios_fp` ioctls whose ABI matches
//! `kernel/patches/oneios-hosted/fairplay-pager/FairPlayPagerCore.h`:
//! `ONEIOS_FP_IOC_{REGISTER,UNREGISTER,FLUSH_ALL,GET_STATS}` on a root-only character device.
//!
//! Native `iKernel` has no XNU `apple_protect_pager`; the native loader (`loader.rs`) and the private
//! executable file mappings (`bsd.rs` `do_mmap`) decrypt the registered pages in RAM before they execute.
//! The registry lives in the shared kernel arena (`shm::make`) so a registration made by a guest
//! process (e.g. `oneios-fairplayd` / `oneios-anisetted`) is visible to every later guest process.

use core::ffi::{c_int, c_void, CStr};
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicI32, AtomicPtr, AtomicU32, AtomicU64, Ordering};

use crate::darwin as d;
use crate::shm;
use crate::trap::Sys;
use crate::{bsd_fs, bsd_sysctl, proc};

pub const DEVICE_PATH: &CStr = c"/dev/oneios_fp";

/// UAPI magic `"UNFP"` and version (must match `FairPlayPagerCore.h` / `fpdec.c`).
pub const ABI_MAGIC: u32 = 0x554E_4650;
pub const ABI_VERSION: u32 = 1;

pub const FLAG_NONE: u32 = 0;
pub const FLAG_REPLACE: u32 = 1 << 0;
pub const FLAG_ZERO_IV: u32 = 1 << 1;
pub const VALID_FLAGS: u32 = FLAG_REPLACE | FLAG_ZERO_IV;
pub const ENTRY_FLAGS_MASK: u32 = FLAG_ZERO_IV;

pub const PAGE_SIZE: u32 = 4096;
pub const PAGE_MASK: u32 = PAGE_SIZE - 1;
pub const KEY_BYTES: usize = 16;
pub const IV_BYTES: usize = 16;
pub const RECORD_BYTES: usize = 32;
pub const MAX_ENTRIES: u32 = 512;
pub const MAX_PAGES_PER_ENTRY: u32 = 262_144;
pub const MAX_TOTAL_RECORD_BYTES: u64 = 64 * 1024 * 1024;

/// Darwin arm64 ioctl numbers for `struct oneios_fp_{reg_req,unreg_req,stats}`:
/// `_IOW('F', 1, 96B)`, `_IOW('F', 2, 32B)`, `_IO('F', 3)`, `_IOR('F', 4, 80B)`.
pub const IOC_REGISTER: u32 = 0x8060_4601;
pub const IOC_UNREGISTER: u32 = 0x8020_4602;
pub const IOC_FLUSH_ALL: u32 = 0x2000_4603;
pub const IOC_GET_STATS: u32 = 0x4050_4604;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct RegReq {
    pub magic: u32,
    pub version: u32,
    pub flags: u32,
    pub dev: u32,
    pub ino: u64,
    pub file_size: u64,
    pub slice_offset: u64,
    pub cpu_type: u32,
    pub cpu_subtype: u32,
    pub cryptoff: u32,
    pub cryptsize: u32,
    pub page_count: u32,
    pub reserved0: u32,
    pub work16: [u8; KEY_BYTES],
    pub records_user_addr: u64,
    pub records_bytes: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct UnregReq {
    pub magic: u32,
    pub version: u32,
    pub dev: u32,
    pub cpu_type: u32,
    pub ino: u64,
    pub cpu_subtype: u32,
    pub reserved0: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Stats {
    pub magic: u32,
    pub version: u32,
    pub reg_count: u32,
    pub max_entries: u32,
    pub total_pages: u64,
    pub total_rec_bytes: u64,
    pub hit_attach: u64,
    pub miss_attach: u64,
    pub pages_decrypted: u64,
    pub decrypt_errors: u64,
    pub idempotent_hits: u64,
    pub unreg_count: u64,
}

const _: () = {
    assert!(size_of::<RegReq>() == 96);
    assert!(size_of::<UnregReq>() == 32);
    assert!(size_of::<Stats>() == 80);
    assert!(offset_of!(RegReq, ino) == 16);
    assert!(offset_of!(RegReq, slice_offset) == 32);
    assert!(offset_of!(RegReq, cryptoff) == 48);
    assert!(offset_of!(RegReq, work16) == 64);
    assert!(offset_of!(RegReq, records_user_addr) == 80);
    assert!(offset_of!(RegReq, records_bytes) == 88);
    assert!(offset_of!(UnregReq, ino) == 16);
    assert!(offset_of!(Stats, total_pages) == 16);
    assert!(offset_of!(Stats, unreg_count) == 72);
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FpErr {
    Inval,
    Bounds,
    NotFound,
    Full,
    Nomem,
    Format,
    Busy,
    Exists,
}

impl FpErr {
    fn errno(self) -> c_int {
        match self {
            FpErr::Inval | FpErr::Format => d::EINVAL_,
            FpErr::Bounds => 7, // E2BIG (Darwin 7)
            FpErr::NotFound => d::ENOENT_,
            FpErr::Full => d::ENOSPC_,
            FpErr::Nomem => d::ENOMEM_,
            FpErr::Exists => d::EEXIST_,
            FpErr::Busy => d::EBUSY_,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FpEntry {
    in_use: u32,
    flags: u32, // ENTRY_FLAGS_MASK (ZERO_IV)
    dev: u32,
    cpu_type: u32,
    cpu_subtype: u32,
    cryptoff: u32,
    cryptsize: u32,
    page_count: u32,
    reserved: u32,
    ino: u64,
    file_size: u64,
    slice_offset: u64,
    work16: [u8; KEY_BYTES],
    records: *mut u8,
    records_bytes: u64,
    handle: u64,
}

impl Default for FpEntry {
    fn default() -> Self {
        Self {
            in_use: 0,
            flags: 0,
            dev: 0,
            cpu_type: 0,
            cpu_subtype: 0,
            cryptoff: 0,
            cryptsize: 0,
            page_count: 0,
            reserved: 0,
            ino: 0,
            file_size: 0,
            slice_offset: 0,
            work16: [0; KEY_BYTES],
            records: core::ptr::null_mut(),
            records_bytes: 0,
            handle: 0,
        }
    }
}

#[repr(C)]
struct SharedRegistry {
    lock: shm::Lock,
    reg_count: AtomicU32,
    next_generation: AtomicU64,
    max_entries: u32,
    total_pages: u64,
    total_rec_bytes: u64,
    hit_attach: u64,
    miss_attach: u64,
    pages_decrypted: AtomicU64,
    decrypt_errors: AtomicU64,
    idempotent_hits: u64,
    unreg_count: u64,
    entries: [FpEntry; MAX_ENTRIES as usize],
}

static REGISTRY: AtomicPtr<SharedRegistry> = AtomicPtr::new(core::ptr::null_mut());

/// Allocates the shared registry. Called once in `iokit::init` before the first guest fork.
pub fn init_shm() {
    let p = shm::make::<SharedRegistry>(1);
    // SAFETY: fresh zeroed shared arena allocation, published before any guest fork.
    unsafe {
        (*p).lock = shm::Lock::new();
        (*p).reg_count = AtomicU32::new(0);
        (*p).next_generation = AtomicU64::new(0);
        (*p).max_entries = MAX_ENTRIES;
        (*p).total_pages = 0;
        (*p).total_rec_bytes = 0;
        (*p).hit_attach = 0;
        (*p).miss_attach = 0;
        (*p).pages_decrypted = AtomicU64::new(0);
        (*p).decrypt_errors = AtomicU64::new(0);
        (*p).idempotent_hits = 0;
        (*p).unreg_count = 0;
        for e in (*p).entries.iter_mut() {
            *e = FpEntry::default();
        }
    }
    REGISTRY.store(p, Ordering::Release);
}

fn registry() -> *mut SharedRegistry {
    REGISTRY.load(Ordering::Acquire)
}

pub fn is_device_path(path: &CStr) -> bool {
    path.to_bytes() == DEVICE_PATH.to_bytes()
}

pub fn stat_device(host_path: &CStr, st: &mut libc::stat) -> bool {
    if !is_device_path(host_path) {
        return false;
    }
    // SAFETY: libc::stat is POD.
    *st = unsafe { core::mem::zeroed() };
    st.st_mode = libc::S_IFCHR | 0o600;
    st.st_nlink = 1;
    st.st_ino = 0x4f0;
    st.st_rdev = (0x13 << 8) | 1;
    st.st_blksize = 4096;
    true
}

// ---- Per-process open descriptor tracking (root-only device; atomic, fork safe) ----------------------------

const MAX_OPEN_FDS: usize = 64;
static OPEN_FDS: [AtomicI32; MAX_OPEN_FDS] = [const { AtomicI32::new(-1) }; MAX_OPEN_FDS];
static OPEN_WRITABLE: [AtomicU32; MAX_OPEN_FDS] = [const { AtomicU32::new(0) }; MAX_OPEN_FDS];

fn caller_is_root() -> bool {
    let cred = proc::cred_copy();
    cred.ruid == 0 && cred.euid == 0
}

fn is_device_fd(fd: c_int) -> bool {
    fd >= 0 && OPEN_FDS.iter().any(|slot| slot.load(Ordering::Acquire) == fd)
}

fn fd_slot(fd: c_int) -> Option<usize> {
    OPEN_FDS.iter().position(|slot| slot.load(Ordering::Acquire) == fd)
}

fn fd_is_writable(fd: c_int) -> bool {
    fd_slot(fd).is_some_and(|i| OPEN_WRITABLE[i].load(Ordering::Acquire) != 0)
}

fn track_fd(fd: c_int, writable: bool) -> bool {
    for (i, slot) in OPEN_FDS.iter().enumerate() {
        if slot.compare_exchange(-1, fd, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            OPEN_WRITABLE[i].store(u32::from(writable), Ordering::Release);
            return true;
        }
    }
    false
}

pub fn close_fd(fd: c_int) {
    if fd < 0 {
        return;
    }
    for (i, slot) in OPEN_FDS.iter().enumerate() {
        if slot.compare_exchange(fd, -1, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            OPEN_WRITABLE[i].store(0, Ordering::Release);
            break;
        }
    }
}

pub fn fd_duplicated(from: c_int, to: c_int) {
    if to < 0 {
        return;
    }
    let writable = fd_is_writable(from);
    let from_is_device = is_device_fd(from);
    close_fd(to);
    if from_is_device {
        let _ = track_fd(to, writable);
    }
}

/// Opens `/dev/oneios_fp`. Root only. Returns a Darwin errno on failure (negative value convention of do_open).
pub fn open_device(lflags: c_int) -> Result<c_int, c_int> {
    if registry().is_null() {
        return Err(d::ENXIO_);
    }
    if !caller_is_root() {
        return Err(d::EPERM_);
    }
    let accmode = lflags & d::O_ACCMODE_;
    // SAFETY: opening the host's /dev/null as an inert descriptor for the emulated character device.
    let fd = unsafe {
        libc::open(
            c"/dev/null".as_ptr(),
            accmode | libc::O_CLOEXEC | if lflags & d::O_NONBLOCK_ != 0 { libc::O_NONBLOCK } else { 0 },
        )
    };
    if fd < 0 {
        return Err(d::err(crate::sys::errno()));
    }
    if !track_fd(fd, accmode != d::O_RDONLY_) {
        // SAFETY: fd is fresh and ours.
        unsafe { libc::close(fd) };
        return Err(d::EMFILE_);
    }
    Ok(fd)
}

// ---- ioctl dispatch --------------------------------------------------------------------------------------

fn validate_reg_req(req: &RegReq) -> Result<(), FpErr> {
    if req.magic != ABI_MAGIC || req.version != ABI_VERSION {
        return Err(FpErr::Format);
    }
    if req.reserved0 != 0 || (req.flags & !VALID_FLAGS) != 0 {
        return Err(FpErr::Inval);
    }
    if req.ino == 0 || req.file_size == 0 || req.records_user_addr == 0 {
        return Err(FpErr::Inval);
    }
    if req.slice_offset & u64::from(PAGE_MASK) != 0
        || req.cryptoff & PAGE_MASK != 0
        || req.cryptsize == 0
        || req.cryptsize & PAGE_MASK != 0
    {
        return Err(FpErr::Inval);
    }
    let expected_pages = req.cryptsize >> 12;
    if req.page_count == 0 || req.page_count != expected_pages {
        return Err(FpErr::Inval);
    }
    if req.page_count > MAX_PAGES_PER_ENTRY {
        return Err(FpErr::Bounds);
    }
    let expected_rec_bytes = u64::from(req.page_count) << 5;
    if req.records_bytes != expected_rec_bytes || req.records_bytes > MAX_TOTAL_RECORD_BYTES {
        return Err(FpErr::Bounds);
    }
    let Some(crypt_start) = req.slice_offset.checked_add(u64::from(req.cryptoff)) else {
        return Err(FpErr::Bounds);
    };
    let Some(crypt_end) = crypt_start.checked_add(u64::from(req.cryptsize)) else {
        return Err(FpErr::Bounds);
    };
    if crypt_end > req.file_size {
        return Err(FpErr::Bounds);
    }
    Ok(())
}

fn validate_unreg_req(req: &UnregReq) -> Result<(), FpErr> {
    if req.magic != ABI_MAGIC || req.version != ABI_VERSION {
        return Err(FpErr::Format);
    }
    if req.reserved0 != 0 || req.ino == 0 {
        return Err(FpErr::Inval);
    }
    Ok(())
}

fn wipe_zero(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    // SAFETY: ptr came from shm::alloc(len), still owned by the registry entry.
    unsafe {
        for i in 0..len {
            core::ptr::write_volatile(ptr.add(i), 0);
        }
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

fn free_records(ptr: *mut u8, len: u64) {
    if ptr.is_null() {
        return;
    }
    wipe_zero(ptr, len as usize);
    shm::free(ptr.cast::<c_void>());
}

fn entry_key_equal(e: &FpEntry, dev: u32, ino: u64, slice_offset: u64) -> bool {
    e.in_use != 0 && e.dev == dev && e.ino == ino && e.slice_offset == slice_offset
}

fn entry_content_identical(e: &FpEntry, req: &RegReq, records: &[u8]) -> bool {
    e.file_size == req.file_size
        && e.cpu_type == req.cpu_type
        && e.cpu_subtype == req.cpu_subtype
        && e.cryptoff == req.cryptoff
        && e.cryptsize == req.cryptsize
        && e.page_count == req.page_count
        && e.flags == (req.flags & ENTRY_FLAGS_MASK)
        && e.records_bytes == req.records_bytes
        && e.work16 == req.work16
        && e.records_bytes as usize == records.len()
        && unsafe { core::slice::from_raw_parts(e.records, records.len()) == records }
}

pub(crate) fn register_req_for_test(req: &RegReq, records: &[u8]) -> Result<(), FpErr> {
    register_req(req, records)
}

/// Test helper: AES-128-CBC encrypts one 4 KB page (inverse of `decrypt_page`).
pub(crate) fn aes128_cbc_encrypt_page_for_test(
    key: &[u8; 16],
    iv: &[u8; 16],
    input: &[u8; PAGE_SIZE as usize],
) -> [u8; PAGE_SIZE as usize] {
    let rk = aes128_expand_key(key);
    let mut out = [0u8; PAGE_SIZE as usize];
    let mut prev = *iv;
    for off in (0..PAGE_SIZE as usize).step_by(16) {
        let mut x = [0u8; 16];
        for i in 0..16 {
            x[i] = input[off + i] ^ prev[i];
        }
        let e = aes_encrypt_block(&rk, &x);
        out[off..off + 16].copy_from_slice(&e);
        prev = e;
    }
    out
}

fn register_req(req: &RegReq, records: &[u8]) -> Result<(), FpErr> {
    validate_reg_req(req)?;
    if req.records_bytes as usize != records.len() {
        return Err(FpErr::Inval);
    }
    let reg = registry();
    if reg.is_null() {
        return Err(FpErr::Busy);
    }
    // SAFETY: registry pointer lives in the shared arena; all access under its process-shared lock.
    let reg = unsafe { &mut *reg };
    let rec_bytes = records.len();
    let mut replaced_old: Option<(usize, *mut u8, u64)> = None;
    {
        let _hold = shm::Hold::new(&reg.lock);
        let mut match_idx: Option<usize> = None;
        let mut free_idx: Option<usize> = None;
        for (i, e) in reg.entries.iter().enumerate() {
            if e.in_use != 0 {
                if match_idx.is_none() && entry_key_equal(e, req.dev, req.ino, req.slice_offset) {
                    match_idx = Some(i);
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        if let Some(idx) = match_idx {
            let identical = {
                let existing = &reg.entries[idx];
                entry_content_identical(existing, req, records)
            };
            if identical {
                reg.idempotent_hits = reg.idempotent_hits.wrapping_add(1);
                return Ok(());
            }
            if req.flags & FLAG_REPLACE == 0 {
                return Err(FpErr::Exists);
            }
            let (old_bytes, old_pages, old_ptr, old_len) = {
                let existing = &reg.entries[idx];
                (existing.records_bytes, existing.page_count, existing.records, existing.records_bytes)
            };
            let base_bytes = reg.total_rec_bytes.saturating_sub(old_bytes);
            if rec_bytes as u64 > MAX_TOTAL_RECORD_BYTES - base_bytes {
                return Err(FpErr::Bounds);
            }
            let base_pages = reg.total_pages.saturating_sub(u64::from(old_pages));
            let ptr = shm::alloc(rec_bytes).cast::<u8>();
            if ptr.is_null() {
                return Err(FpErr::Nomem);
            }
            // SAFETY: fresh arena allocation of rec_bytes; copy records into shared memory.
            unsafe { core::ptr::copy_nonoverlapping(records.as_ptr(), ptr, rec_bytes) };
            let gen = reg.next_generation.fetch_add(1, Ordering::AcqRel) + 1;
            replaced_old = Some((idx, old_ptr, old_len));
            let e = &mut reg.entries[idx];
            *e = FpEntry {
                in_use: 1,
                flags: req.flags & ENTRY_FLAGS_MASK,
                dev: req.dev,
                cpu_type: req.cpu_type,
                cpu_subtype: req.cpu_subtype,
                cryptoff: req.cryptoff,
                cryptsize: req.cryptsize,
                page_count: req.page_count,
                reserved: 0,
                ino: req.ino,
                file_size: req.file_size,
                slice_offset: req.slice_offset,
                work16: req.work16,
                records: ptr,
                records_bytes: req.records_bytes,
                handle: (gen << 16) | (idx as u64 + 1),
            };
            reg.total_rec_bytes = base_bytes + rec_bytes as u64;
            reg.total_pages = base_pages + u64::from(req.page_count);
        } else {
            let Some(idx) = free_idx else { return Err(FpErr::Full) };
            if rec_bytes as u64 > MAX_TOTAL_RECORD_BYTES - reg.total_rec_bytes {
                return Err(FpErr::Bounds);
            }
            let ptr = shm::alloc(rec_bytes).cast::<u8>();
            if ptr.is_null() {
                return Err(FpErr::Nomem);
            }
            // SAFETY: fresh arena allocation of rec_bytes; copy records into shared memory.
            unsafe { core::ptr::copy_nonoverlapping(records.as_ptr(), ptr, rec_bytes) };
            let gen = reg.next_generation.fetch_add(1, Ordering::AcqRel) + 1;
            reg.entries[idx] = FpEntry {
                in_use: 1,
                flags: req.flags & ENTRY_FLAGS_MASK,
                dev: req.dev,
                cpu_type: req.cpu_type,
                cpu_subtype: req.cpu_subtype,
                cryptoff: req.cryptoff,
                cryptsize: req.cryptsize,
                page_count: req.page_count,
                reserved: 0,
                ino: req.ino,
                file_size: req.file_size,
                slice_offset: req.slice_offset,
                work16: req.work16,
                records: ptr,
                records_bytes: req.records_bytes,
                handle: (gen << 16) | (idx as u64 + 1),
            };
            reg.total_rec_bytes += rec_bytes as u64;
            reg.total_pages += u64::from(req.page_count);
            reg.reg_count.fetch_add(1, Ordering::Release);
        }
    }
    if let Some((_, ptr, len)) = replaced_old {
        free_records(ptr, len);
    }
    Ok(())
}

/// Adds `delta` to a plain u64 counter in shared memory under the registry lock.
/// SAFETY: the pointer must point at a live plain u64 field guarded by the registry lock.
unsafe fn inc_u64(p: *mut u64, delta: u64) {
    *p = (*p).wrapping_add(delta);
}

fn remove_entry_locked(reg: &mut SharedRegistry, idx: usize) -> (*mut u8, u64) {
    let e = &reg.entries[idx];
    let ptr = e.records;
    let len = e.records_bytes;
    let pages = u64::from(e.page_count);
    let bytes = e.records_bytes;
    reg.entries[idx] = FpEntry::default();
    reg.total_rec_bytes = reg.total_rec_bytes.saturating_sub(bytes);
    reg.total_pages = reg.total_pages.saturating_sub(pages);
    reg.reg_count.fetch_sub(1, Ordering::Release);
    reg.unreg_count = reg.unreg_count.saturating_add(1);
    (ptr, len)
}

fn unregister_req(req: &UnregReq) -> Result<u32, FpErr> {
    validate_unreg_req(req)?;
    let reg = registry();
    if reg.is_null() {
        return Err(FpErr::Busy);
    }
    // SAFETY: shared registry; mutation under its lock. The lock is borrowed through the
    // raw registry pointer so the entries can be mutated while the guard is held.
    let reg_ptr = reg;
    let reg = unsafe { &mut *reg_ptr };
    let mut freed: Vec<(*mut u8, u64)> = Vec::new();
    let mut removed = 0u32;
    {
        let lock = unsafe { &(*reg_ptr).lock };
        let _hold = shm::Hold::new(lock);
        let reg = unsafe { &mut *reg_ptr };
        if req.cpu_type == 0 {
            for idx in 0..reg.entries.len() {
                let e = &reg.entries[idx];
                if e.in_use != 0 && e.dev == req.dev && e.ino == req.ino {
                    freed.push(remove_entry_locked(reg, idx));
                    removed += 1;
                }
            }
        } else {
            let masked_sub = req.cpu_subtype & 0x00ff_ffff;
            let mut exact: Option<usize> = None;
            let mut masked: Option<usize> = None;
            for (idx, e) in reg.entries.iter().enumerate() {
                if e.in_use == 0 || e.dev != req.dev || e.ino != req.ino || e.cpu_type != req.cpu_type {
                    continue;
                }
                if e.cpu_subtype == req.cpu_subtype {
                    exact = Some(idx);
                    break;
                }
                if masked.is_none() && (e.cpu_subtype & 0x00ff_ffff) == masked_sub {
                    masked = Some(idx);
                }
            }
            if let Some(idx) = exact.or(masked) {
                freed.push(remove_entry_locked(reg, idx));
                removed = 1;
            }
        }
    }
    let _ = &mut *reg;
    for (ptr, len) in freed {
        free_records(ptr, len);
    }
    if removed == 0 {
        Err(FpErr::NotFound)
    } else {
        Ok(removed)
    }
}

pub(crate) fn flush_all() -> u32 {
    let reg = registry();
    if reg.is_null() {
        return 0;
    }
    // SAFETY: shared registry; mutation under its lock.
    let reg_ptr = reg;
    let mut freed: Vec<(*mut u8, u64)> = Vec::new();
    {
        let lock = unsafe { &(*reg_ptr).lock };
        let _hold = shm::Hold::new(lock);
        let reg = unsafe { &mut *reg_ptr };
        for idx in 0..reg.entries.len() {
            if reg.entries[idx].in_use != 0 {
                freed.push(remove_entry_locked(reg, idx));
            }
        }
    }
    let n = freed.len() as u32;
    for (ptr, len) in freed {
        free_records(ptr, len);
    }
    n
}

fn export_stats() -> Stats {
    let mut st = Stats { magic: ABI_MAGIC, version: ABI_VERSION, max_entries: MAX_ENTRIES, ..Default::default() };
    let reg = registry();
    if reg.is_null() {
        return st;
    }
    // SAFETY: shared registry; snapshot under its lock.
    let reg = unsafe { &*reg };
    let _hold = shm::Hold::new(&reg.lock);
    st.reg_count = reg.reg_count.load(Ordering::Acquire);
    st.total_pages = reg.total_pages;
    st.total_rec_bytes = reg.total_rec_bytes;
    st.hit_attach = reg.hit_attach;
    st.miss_attach = reg.miss_attach;
    st.pages_decrypted = reg.pages_decrypted.load(Ordering::Relaxed);
    st.decrypt_errors = reg.decrypt_errors.load(Ordering::Relaxed);
    st.idempotent_hits = reg.idempotent_hits;
    st.unreg_count = reg.unreg_count;
    st
}

fn handle_ioctl(fd: c_int, req: u32, arg: u64) -> Sys {
    if !caller_is_root() {
        return Sys::fail(d::EPERM_);
    }
    if registry().is_null() {
        return Sys::fail(d::ENXIO_);
    }
    match req {
        IOC_REGISTER => {
            if !fd_is_writable(fd) {
                return Sys::fail(d::EPERM_);
            }
            if arg == 0 {
                return Sys::fail(d::EFAULT_);
            }
            let mut r = RegReq::default();
            if !bsd_sysctl::copy_in((&raw mut r).cast(), arg, size_of::<RegReq>()) {
                return Sys::fail(d::EFAULT_);
            }
            if let Err(e) = validate_reg_req(&r) {
                wipe_zero(r.work16.as_mut_ptr(), KEY_BYTES);
                return Sys::fail(e.errno());
            }
            let mut records = vec![0u8; r.records_bytes as usize];
            if !bsd_sysctl::copy_in(records.as_mut_ptr().cast(), r.records_user_addr, records.len()) {
                wipe_zero(r.work16.as_mut_ptr(), KEY_BYTES);
                return Sys::fail(d::EFAULT_);
            }
            let res = register_req(&r, &records);
            // Wipe the temporary work key from the stack after registration.
            wipe_zero(r.work16.as_mut_ptr(), KEY_BYTES);
            match res {
                Ok(()) => Sys::ok(0),
                Err(e) => Sys::fail(e.errno()),
            }
        }
        IOC_UNREGISTER => {
            if !fd_is_writable(fd) {
                return Sys::fail(d::EPERM_);
            }
            if arg == 0 {
                return Sys::fail(d::EFAULT_);
            }
            let mut r = UnregReq::default();
            if !bsd_sysctl::copy_in((&raw mut r).cast(), arg, size_of::<UnregReq>()) {
                return Sys::fail(d::EFAULT_);
            }
            match unregister_req(&r) {
                Ok(_) => Sys::ok(0),
                Err(e) => Sys::fail(e.errno()),
            }
        }
        IOC_FLUSH_ALL => {
            if !fd_is_writable(fd) {
                return Sys::fail(d::EPERM_);
            }
            let _ = flush_all();
            Sys::ok(0)
        }
        IOC_GET_STATS => {
            if arg == 0 {
                return Sys::fail(d::EFAULT_);
            }
            let st = export_stats();
            if !bsd_sysctl::copy_out(arg, (&raw const st).cast(), size_of::<Stats>()) {
                return Sys::fail(d::EFAULT_);
            }
            Sys::ok(0)
        }
        _ => Sys::fail(d::ENOTTY_),
    }
}

/// Handles Darwin ioctls on a `/dev/oneios_fp` descriptor. Returns `None` for other descriptors.
pub fn ioctl(fd: c_int, req: u32, arg: u64) -> Option<Sys> {
    if !is_device_fd(fd) {
        return None;
    }
    Some(handle_ioctl(fd, req, arg))
}

// ---- Registry lookup and per-page FairPlay decryption -----------------------------------------------------

/// A snapshot of one registered encrypted slice, copied out of shared memory for lock-free page decrypt.
pub struct KeySet {
    pub work16: [u8; KEY_BYTES],
    pub flags: u32,
    pub cryptoff: u32,
    pub cryptsize: u32,
    pub page_count: u32,
    pub slice_offset: u64,
    pub records: Vec<u8>,
}

impl KeySet {
    pub fn crypt_file_start(&self) -> u64 {
        self.slice_offset + u64::from(self.cryptoff)
    }

    pub fn crypt_file_end(&self) -> u64 {
        self.crypt_file_start() + u64::from(self.cryptsize)
    }

    /// Decrypts encrypted page `page_index` (its absolute file offset is derived from the slice geometry).
    pub fn decrypt_page(
        &self,
        page_index: u32,
        ciphertext: &[u8; PAGE_SIZE as usize],
    ) -> Option<[u8; PAGE_SIZE as usize]> {
        if page_index >= self.page_count {
            return None;
        }
        let off = page_index as usize * RECORD_BYTES;
        let rec = self.records.get(off..off + RECORD_BYTES)?;
        let wrapped: &[u8; KEY_BYTES] = rec[0..KEY_BYTES].try_into().unwrap();
        let page_off = self.crypt_file_start() + u64::from(page_index) * u64::from(PAGE_SIZE);
        let key = derive_page_key(wrapped, page_off, &self.work16);
        let mut iv = [0u8; IV_BYTES];
        if self.flags & FLAG_ZERO_IV == 0 {
            iv.copy_from_slice(&rec[KEY_BYTES..RECORD_BYTES]);
        }
        Some(aes128_cbc_decrypt_page(&key, &iv, ciphertext))
    }
}

/// Looks up a registered slice by its guest file identity `(dev, ino, file_size)`, slice offset and CPU
/// type/subtype (exact, then masked-subtype fallback). Updates `hit_attach`/`miss_attach`.
pub fn lookup_slice(
    dev: u32,
    ino: u64,
    file_size: u64,
    slice_offset: u64,
    cpu_type: u32,
    cpu_subtype: u32,
) -> Option<KeySet> {
    let p = registry();
    if p.is_null() || ino == 0 {
        return None;
    }
    // SAFETY: shared registry; lookup under its lock.
    let reg = unsafe { &*p };
    if reg.reg_count.load(Ordering::Acquire) == 0 {
        return None;
    }
    let _hold = shm::Hold::new(&reg.lock);
    let masked_sub = cpu_subtype & 0x00ff_ffff;
    let mut exact: Option<&FpEntry> = None;
    let mut masked: Option<&FpEntry> = None;
    let mut sole: Option<&FpEntry> = None;
    let mut inode_matches = 0u32;
    for e in reg.entries.iter() {
        if e.in_use == 0 || e.dev != dev || e.ino != ino || e.slice_offset != slice_offset {
            continue;
        }
        if file_size > 0 && e.file_size > 0 && e.file_size != file_size {
            continue;
        }
        inode_matches += 1;
        sole = Some(e);
        if cpu_type != 0 && e.cpu_type == cpu_type {
            if e.cpu_subtype == cpu_subtype {
                exact = Some(e);
                break;
            }
            if masked.is_none() && (e.cpu_subtype & 0x00ff_ffff) == masked_sub {
                masked = Some(e);
            }
        }
    }
    let chosen = exact.or(masked).or(if cpu_type == 0 && inode_matches == 1 { sole } else { None });
    let Some(e) = chosen else {
        // SAFETY: under the registry lock.
        unsafe { inc_u64(&reg.miss_attach as *const u64 as *mut u64, 1) };
        return None;
    };
    // SAFETY: records pointer and length are valid while the lock is held; copy out under the lock.
    let records = unsafe { core::slice::from_raw_parts(e.records, e.records_bytes as usize) }.to_vec();
    // SAFETY: under the registry lock.
    unsafe { inc_u64(&reg.hit_attach as *const u64 as *mut u64, 1) };
    Some(KeySet {
        work16: e.work16,
        flags: e.flags,
        cryptoff: e.cryptoff,
        cryptsize: e.cryptsize,
        page_count: e.page_count,
        slice_offset: e.slice_offset,
        records,
    })
}

fn note_decrypt(pages: u64, errors: u64) {
    let p = registry();
    if p.is_null() || (pages == 0 && errors == 0) {
        return;
    }
    // SAFETY: shared counters are atomics.
    let reg = unsafe { &*p };
    if pages != 0 {
        reg.pages_decrypted.fetch_add(pages, Ordering::Relaxed);
    }
    if errors != 0 {
        reg.decrypt_errors.fetch_add(errors, Ordering::Relaxed);
    }
}

/// Decrypts registered pages that lie wholly inside a private mapping of `fd` at file offset `mmap_off`.
///
/// `addr` is the host/guest address of the mapping and must be writable for `mmap_len` bytes, a mapping
/// of the regular file `fd` starting at page-aligned `mmap_off`. Used by `bsd.rs` `do_mmap` for dylibs
/// that dyld maps directly. Returns the number of pages decrypted.
///
/// SAFETY: `addr` must be a valid writable mapping of `mmap_len` bytes of `fd` at `mmap_off`.
pub unsafe fn decrypt_mapping_fd(fd: c_int, addr: *mut u8, mmap_off: u64, mmap_len: u64) -> u64 {
    let p = registry();
    if p.is_null() || mmap_len < u64::from(PAGE_SIZE) || addr.is_null() {
        return 0;
    }
    // SAFETY: caller holds a reference to the registry; count is atomic.
    if unsafe { &*p }.reg_count.load(Ordering::Acquire) == 0 {
        return 0;
    }
    let mut st = unsafe { core::mem::zeroed::<libc::stat>() };
    // SAFETY: plain fstat on the mapped descriptor.
    if unsafe { libc::fstat(fd, &mut st) } != 0 || st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return 0;
    }
    let vdev = bsd_fs::volume_dev_fd(fd);
    let dev = if vdev >= 0 { vdev as u32 } else { st.st_dev as u32 };
    let ino = st.st_ino as u64;
    let file_size = st.st_size.max(0) as u64;
    let mstart = mmap_off;
    let mend = mmap_off.saturating_add(mmap_len);
    let mut keysets: Vec<KeySet> = Vec::new();
    {
        // SAFETY: shared registry, snapshot under its lock.
        let reg = unsafe { &*p };
        let _hold = shm::Hold::new(&reg.lock);
        for e in reg.entries.iter() {
            if e.in_use == 0 || e.dev != dev || e.ino != ino {
                continue;
            }
            if e.file_size > 0 && e.file_size != file_size {
                continue;
            }
            let crypt_start = e.slice_offset + u64::from(e.cryptoff);
            let crypt_end = crypt_start + u64::from(e.cryptsize);
            if crypt_end <= mstart || crypt_start >= mend {
                continue;
            }
            // SAFETY: records pointer is valid while the lock is held.
            let records = unsafe { core::slice::from_raw_parts(e.records, e.records_bytes as usize) }.to_vec();
            // SAFETY: under the registry lock.
            unsafe { inc_u64(&reg.hit_attach as *const u64 as *mut u64, 1) };
            keysets.push(KeySet {
                work16: e.work16,
                flags: e.flags,
                cryptoff: e.cryptoff,
                cryptsize: e.cryptsize,
                page_count: e.page_count,
                slice_offset: e.slice_offset,
                records,
            });
        }
    }
    if keysets.is_empty() {
        return 0;
    }
    let mut pages = 0u64;
    let mut errors = 0u64;
    for keys in &keysets {
        let crypt_start = keys.crypt_file_start();
        let crypt_end = keys.crypt_file_end();
        let overlap_start = crypt_start.max(mstart);
        let overlap_end = crypt_end.min(mend);
        if overlap_end <= overlap_start {
            continue;
        }
        let first = ((overlap_start - crypt_start) >> 12) as u32;
        let last = ((overlap_end - crypt_start - 1) >> 12) as u32;
        for page in first..=last {
            let page_off = crypt_start + u64::from(page) * u64::from(PAGE_SIZE);
            if page_off < mstart || page_off + u64::from(PAGE_SIZE) > mend {
                continue;
            }
            let rel = (page_off - mstart) as usize;
            let mut ct = [0u8; PAGE_SIZE as usize];
            // SAFETY: rel..rel+4096 lies inside the caller's writable mapping.
            unsafe { core::ptr::copy_nonoverlapping(addr.add(rel), ct.as_mut_ptr(), ct.len()) };
            match keys.decrypt_page(page, &ct) {
                Some(plain) => {
                    // SAFETY: as above; writes decrypted plaintext into the private mapping.
                    unsafe { core::ptr::copy_nonoverlapping(plain.as_ptr(), addr.add(rel), plain.len()) };
                    pages += 1;
                }
                None => errors += 1,
            }
        }
    }
    note_decrypt(pages, errors);
    pages
}

// ---- Pure-integer AES-128 and FairPlay page-key derivation (matches fpdec.c / FairPlayPagerCore.h) ----

const SBOX: [u8; 256] = [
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

const RSBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb, 0x7c, 0xe3, 0x39,
    0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb, 0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2,
    0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e, 0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76,
    0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25, 0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc,
    0x5d, 0x65, 0xb6, 0x92, 0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d,
    0x84, 0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06, 0xd0, 0x2c,
    0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b, 0x3a, 0x91, 0x11, 0x41, 0x4f,
    0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73, 0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85,
    0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e, 0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62,
    0x0e, 0xaa, 0x18, 0xbe, 0x1b, 0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd,
    0x5a, 0xf4, 0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f, 0x60,
    0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef, 0xa0, 0xe0, 0x3b, 0x4d,
    0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61, 0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6,
    0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const RCON: [u8; 11] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

fn aes128_expand_key(key: &[u8; KEY_BYTES]) -> [u8; 176] {
    let mut rk = [0u8; 176];
    rk[..16].copy_from_slice(key);
    for i in 4..44usize {
        let mut t = [rk[(i - 1) * 4], rk[(i - 1) * 4 + 1], rk[(i - 1) * 4 + 2], rk[(i - 1) * 4 + 3]];
        if i % 4 == 0 {
            let tmp = t[0];
            t[0] = SBOX[t[1] as usize] ^ RCON[i / 4];
            t[1] = SBOX[t[2] as usize];
            t[2] = SBOX[t[3] as usize];
            t[3] = SBOX[tmp as usize];
        }
        for j in 0..4 {
            rk[i * 4 + j] = rk[(i - 4) * 4 + j] ^ t[j];
        }
    }
    rk
}

fn xtime(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 }
}

fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

fn aes_encrypt_block(rk: &[u8; 176], input: &[u8; 16]) -> [u8; 16] {
    let mut s = [0u8; 16];
    for i in 0..16 {
        s[i] = input[i] ^ rk[i];
    }
    for r in 1..=10usize {
        let mut t = [0u8; 16];
        // SubBytes + ShiftRows (state index = row + 4*column).
        for row in 0..4 {
            for col in 0..4 {
                let src_col = (col + row) % 4;
                t[row + 4 * col] = SBOX[s[row + 4 * src_col] as usize];
            }
        }
        if r < 10 {
            for col in 0..4 {
                let c = &t[col * 4..col * 4 + 4];
                let (a0, a1, a2, a3) = (c[0], c[1], c[2], c[3]);
                let xr = a0 ^ a1 ^ a2 ^ a3;
                let base = col * 4;
                s[base] = a0 ^ xr ^ xtime(a0 ^ a1);
                s[base + 1] = a1 ^ xr ^ xtime(a1 ^ a2);
                s[base + 2] = a2 ^ xr ^ xtime(a2 ^ a3);
                s[base + 3] = a3 ^ xr ^ xtime(a3 ^ a0);
            }
        } else {
            s = t;
        }
        for i in 0..16 {
            s[i] ^= rk[r * 16 + i];
        }
    }
    s
}

fn aes_decrypt_block(rk: &[u8; 176], input: &[u8; 16]) -> [u8; 16] {
    let mut s = [0u8; 16];
    for i in 0..16 {
        s[i] = input[i] ^ rk[160 + i];
    }
    for r in (0..10usize).rev() {
        // InvShiftRows + InvSubBytes.
        let mut t = [0u8; 16];
        for row in 0..4 {
            for col in 0..4 {
                let src_col = (col + 4 - row) % 4;
                t[row + 4 * col] = RSBOX[s[row + 4 * src_col] as usize];
            }
        }
        for i in 0..16 {
            t[i] ^= rk[r * 16 + i];
        }
        if r == 0 {
            s = t;
            break;
        }
        // InvMixColumns.
        for col in 0..4 {
            let base = col * 4;
            let a = [t[base], t[base + 1], t[base + 2], t[base + 3]];
            s[base] = gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9);
            s[base + 1] = gmul(a[0], 9) ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13);
            s[base + 2] = gmul(a[0], 13) ^ gmul(a[1], 9) ^ gmul(a[2], 14) ^ gmul(a[3], 11);
            s[base + 3] = gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9) ^ gmul(a[3], 14);
        }
    }
    s
}

fn page_fold(input: &[u8; 16]) -> [u8; 16] {
    const PERM: [[usize; 8]; 4] =
        [[0, 1, 2, 3, 4, 5, 6, 7], [2, 1, 0, 3, 4, 7, 6, 5], [2, 0, 4, 1, 6, 3, 7, 5], [1, 2, 4, 0, 7, 3, 5, 6]];
    const RCONST: [u32; 4] = [0x6854_7c2e, 0x7e05_e1de, 0xd495_038b, 0x0ab2_4add];
    const FQUAD: [[usize; 4]; 4] = [[0, 1, 2, 3], [0, 2, 4, 6], [0, 3, 5, 7], [4, 5, 6, 7]];
    const FCONST: [u32; 4] = [0x5b71_98c7, 0xeb5d_e22c, 0x0f8a_a8fa, 0xf6e1_bb3f];

    let mut init = [0u16; 8];
    for i in 0..8 {
        init[i] = u16::from_be_bytes([input[2 * i], input[2 * i + 1]]);
    }
    let mut st = init;
    for r in 0..4 {
        let mut nxt = [0u16; 8];
        for p in 0..4 {
            let sum = u32::from(st[PERM[r][p * 2]]) + u32::from(st[PERM[r][p * 2 + 1]]);
            let sq32 = sum.wrapping_mul(sum);
            let x = sq32 ^ (sum >> 16) ^ RCONST[p];
            nxt[p * 2] = (x & 0xffff) as u16;
            nxt[p * 2 + 1] = (x >> 16) as u16;
        }
        st = nxt;
    }
    let mut out = [0u8; 16];
    for p in 0..4 {
        let a = (u32::from(st[FQUAD[p][1]]) << 16) | u32::from(st[FQUAD[p][0]]);
        let b = (u32::from(st[FQUAD[p][3]]) << 16) | u32::from(st[FQUAD[p][2]]);
        let mixed = a.wrapping_add(b);
        let sq64 = u64::from(mixed) * u64::from(mixed);
        let x = (sq64 as u32) ^ ((sq64 >> 32) as u32) ^ FCONST[p];
        let lo = (init[p * 2] ^ (x & 0xffff) as u16).to_be_bytes();
        let hi = (init[p * 2 + 1] ^ (x >> 16) as u16).to_be_bytes();
        out[p * 4] = lo[0];
        out[p * 4 + 1] = lo[1];
        out[p * 4 + 2] = hi[0];
        out[p * 4 + 3] = hi[1];
    }
    out
}

/// Derives the 16-byte per-page AES-128 key: `work16` ECB-encrypts three wrapped-offset blocks,
/// then three `page_fold` rounds with XOR mixing (identical to `fpdec.c` `rw_fpdec_derive_page_key`).
pub fn derive_page_key(wrapped16: &[u8; 16], page_file_offset: u64, work16: &[u8; 16]) -> [u8; 16] {
    let rk = aes128_expand_key(work16);
    let off_be = page_file_offset.to_be_bytes();
    let mut src = [[0u8; 16]; 3];
    src[0][..8].copy_from_slice(&wrapped16[8..]);
    src[0][8..].copy_from_slice(&off_be);
    src[1] = *wrapped16;
    src[2][..8].copy_from_slice(&off_be);
    src[2][8..].copy_from_slice(&wrapped16[..8]);
    let mut enc = [[0u8; 16]; 3];
    for i in 0..3 {
        enc[i] = aes_encrypt_block(&rk, &src[i]);
    }
    let mut s = page_fold(&enc[0]);
    for i in 0..16 {
        s[i] ^= enc[1][i];
    }
    s = page_fold(&s);
    for i in 0..16 {
        s[i] ^= enc[2][i];
    }
    page_fold(&s)
}

fn aes128_cbc_decrypt_page(
    key: &[u8; 16],
    iv: &[u8; 16],
    input: &[u8; PAGE_SIZE as usize],
) -> [u8; PAGE_SIZE as usize] {
    let rk = aes128_expand_key(key);
    let mut out = [0u8; PAGE_SIZE as usize];
    let mut prev = *iv;
    for off in (0..PAGE_SIZE as usize).step_by(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(&input[off..off + 16]);
        let dec = aes_decrypt_block(&rk, &block);
        for i in 0..16 {
            out[off + i] = dec[i] ^ prev[i];
        }
        prev = block;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_numbers_match_darwin_arm64_headers() {
        // Computed with clang against the Darwin arm64 SDK from FairPlayPagerCore.h's structs.
        assert_eq!(IOC_REGISTER, 0x8060_4601);
        assert_eq!(IOC_UNREGISTER, 0x8020_4602);
        assert_eq!(IOC_FLUSH_ALL, 0x2000_4603);
        assert_eq!(IOC_GET_STATS, 0x4050_4604);
    }

    #[test]
    fn page_key_and_cbc_match_fpdec_vectors() {
        let mut work16 = [0u8; 16];
        let mut wrapped = [0u8; 16];
        for i in 0..16 {
            work16[i] = i as u8;
            wrapped[i] = 0x10 + i as u8;
        }
        let key = derive_page_key(&wrapped, 0x4000, &work16);
        let key_hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(key_hex, "10ff6c0661dce0deab9cc209bfb7aca8");

        let mut pt = [0u8; PAGE_SIZE as usize];
        for i in 0..pt.len() {
            pt[i] = (i * 7 + 3) as u8;
        }
        let mut iv = [0u8; 16];
        for i in 0..16 {
            iv[i] = 0x20 + i as u8;
        }
        // CBC encrypt the deterministic plaintext page with AES-128-ECB.
        let rk = aes128_expand_key(&key);
        let mut ct = [0u8; PAGE_SIZE as usize];
        let mut prev = iv;
        for off in (0..ct.len()).step_by(16) {
            let mut x = [0u8; 16];
            for i in 0..16 {
                x[i] = pt[off + i] ^ prev[i];
            }
            let e = aes_encrypt_block(&rk, &x);
            ct[off..off + 16].copy_from_slice(&e);
            prev = e;
        }
        // Parity with the C FairPlayPagerCore.h vector.
        let head: String = ct[..16].iter().map(|b| format!("{b:02x}")).collect();
        let tail: String = ct[4080..].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(head, "cbc7bed71b4f0344d193475f3b439f4d");
        assert_eq!(tail, "865d5bb439af4f6e47c77d0041eac853");

        let dec = aes128_cbc_decrypt_page(&key, &iv, &ct);
        assert_eq!(dec, pt);
    }

    #[test]
    fn register_lookup_unregister_and_stats() {
        let _gaurd = crate::shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::shm::init();
        init_shm();
        let records = vec![0x5au8; RECORD_BYTES * 2];
        let req = RegReq {
            magic: ABI_MAGIC,
            version: ABI_VERSION,
            flags: FLAG_REPLACE,
            dev: 0x1234,
            ino: 42,
            file_size: 0x4000,
            slice_offset: 0,
            cpu_type: 0x0100_000c,
            cpu_subtype: 2,
            cryptoff: 0x1000,
            cryptsize: 0x2000,
            page_count: 2,
            reserved0: 0,
            work16: [7; 16],
            records_user_addr: 0xdead_0000,
            records_bytes: (RECORD_BYTES * 2) as u64,
        };
        assert!(validate_reg_req(&req).is_ok());
        register_req(&req, &records).unwrap();
        // Idempotent re-registration keeps the entry.
        register_req(&req, &records).unwrap();
        let st = export_stats();
        assert_eq!((st.reg_count, st.total_pages, st.idempotent_hits), (1, 2, 1));

        let keys = lookup_slice(0x1234, 42, 0x4000, 0, 0x0100_000c, 2).expect("registered slice");
        assert_eq!(keys.page_count, 2);
        assert_eq!(keys.records, records);
        assert!(lookup_slice(0x1234, 42, 0x4001, 0, 0x0100_000c, 2).is_none(), "file size anti-reuse");

        // Different content without REPLACE fails with Exists; with REPLACE replaces.
        let mut changed = req;
        changed.work16 = [8; 16];
        changed.flags = 0;
        assert_eq!(register_req(&changed, &records), Err(FpErr::Exists));
        changed.flags = FLAG_REPLACE;
        register_req(&changed, &records).unwrap();
        assert_eq!(lookup_slice(0x1234, 42, 0x4000, 0, 0x0100_000c, 2).unwrap().work16, [8; 16]);

        let unreg = UnregReq {
            magic: ABI_MAGIC,
            version: ABI_VERSION,
            dev: 0x1234,
            cpu_type: 0,
            ino: 42,
            cpu_subtype: 0,
            reserved0: 0,
        };
        assert_eq!(unregister_req(&unreg), Ok(1));
        assert_eq!(unregister_req(&unreg), Err(FpErr::NotFound));
        let st = export_stats();
        assert_eq!((st.reg_count, st.total_pages, st.unreg_count), (0, 0, 1));

        // Invalid fields are rejected before allocation.
        let mut bad = req;
        bad.magic = 0;
        assert_eq!(validate_reg_req(&bad), Err(FpErr::Format));
        bad = req;
        bad.reserved0 = 1;
        assert_eq!(validate_reg_req(&bad), Err(FpErr::Inval));
        bad = req;
        bad.cryptsize = 0x1001;
        assert_eq!(validate_reg_req(&bad), Err(FpErr::Inval));
        bad = req;
        bad.flags = 1 << 9;
        assert_eq!(validate_reg_req(&bad), Err(FpErr::Inval));
        bad = req;
        bad.cryptsize = 0x5000;
        bad.page_count = 5;
        bad.records_bytes = 5 * 32;
        assert_eq!(validate_reg_req(&bad), Err(FpErr::Bounds));
        flush_all();
    }
}

// ---- AES-256 (one block) for the AppleKeyStore class keys and RFC 5649 key wrap --------------------------

fn aes256_expand_key(key: &[u8; 32]) -> [u8; 240] {
    const RCON8: [u8; 8] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];
    let mut rk = [0u8; 240];
    rk[..32].copy_from_slice(key);
    for i in 8..60usize {
        let mut t = [rk[(i - 1) * 4], rk[(i - 1) * 4 + 1], rk[(i - 1) * 4 + 2], rk[(i - 1) * 4 + 3]];
        if i % 8 == 0 {
            let tmp = t[0];
            t[0] = SBOX[t[1] as usize] ^ RCON8[i / 8];
            t[1] = SBOX[t[2] as usize];
            t[2] = SBOX[t[3] as usize];
            t[3] = SBOX[tmp as usize];
        } else if i % 8 == 4 {
            for b in &mut t {
                *b = SBOX[*b as usize];
            }
        }
        for j in 0..4 {
            rk[i * 4 + j] = rk[(i - 8) * 4 + j] ^ t[j];
        }
    }
    rk
}

pub(crate) fn aes256_encrypt_block(rk: &[u8; 240], input: &[u8; 16]) -> [u8; 16] {
    let mut s = [0u8; 16];
    for i in 0..16 {
        s[i] = input[i] ^ rk[i];
    }
    for r in 1..=14usize {
        let mut t = [0u8; 16];
        for row in 0..4 {
            for col in 0..4 {
                let src_col = (col + row) % 4;
                t[row + 4 * col] = SBOX[s[row + 4 * src_col] as usize];
            }
        }
        if r < 14 {
            for col in 0..4 {
                let c = &t[col * 4..col * 4 + 4];
                let (a0, a1, a2, a3) = (c[0], c[1], c[2], c[3]);
                let xr = a0 ^ a1 ^ a2 ^ a3;
                let base = col * 4;
                s[base] = a0 ^ xr ^ xtime(a0 ^ a1);
                s[base + 1] = a1 ^ xr ^ xtime(a1 ^ a2);
                s[base + 2] = a2 ^ xr ^ xtime(a2 ^ a3);
                s[base + 3] = a3 ^ xr ^ xtime(a3 ^ a0);
            }
        } else {
            s = t;
        }
        for i in 0..16 {
            s[i] ^= rk[r * 16 + i];
        }
    }
    s
}

pub(crate) fn aes256_decrypt_block(rk: &[u8; 240], input: &[u8; 16]) -> [u8; 16] {
    let mut s = [0u8; 16];
    for i in 0..16 {
        s[i] = input[i] ^ rk[224 + i];
    }
    for r in (0..14usize).rev() {
        let mut t = [0u8; 16];
        for row in 0..4 {
            for col in 0..4 {
                let src_col = (col + 4 - row) % 4;
                t[row + 4 * col] = RSBOX[s[row + 4 * src_col] as usize];
            }
        }
        for i in 0..16 {
            t[i] ^= rk[r * 16 + i];
        }
        if r == 0 {
            s = t;
            break;
        }
        for col in 0..4 {
            let base = col * 4;
            let a = [t[base], t[base + 1], t[base + 2], t[base + 3]];
            s[base] = gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9);
            s[base + 1] = gmul(a[0], 9) ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13);
            s[base + 2] = gmul(a[0], 13) ^ gmul(a[1], 9) ^ gmul(a[2], 14) ^ gmul(a[3], 11);
            s[base + 3] = gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9) ^ gmul(a[3], 14);
        }
    }
    s
}

/// AES-256 ECB of one block under a 32-byte key.
pub(crate) fn aes256_encrypt(key: &[u8; 32], input: &[u8; 16]) -> [u8; 16] {
    aes256_encrypt_block(&aes256_expand_key(key), input)
}

pub(crate) fn aes256_decrypt(key: &[u8; 32], input: &[u8; 16]) -> [u8; 16] {
    aes256_decrypt_block(&aes256_expand_key(key), input)
}

#[cfg(test)]
mod aes256_tests {
    use super::*;

    #[test]
    fn aes256_fips197_vector() {
        // FIPS-197 C.3: key 000102..1f, plaintext 00112233445566778899aabbccddeeff.
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let pt: [u8; 16] =
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let ct = aes256_encrypt(&key, &pt);
        let expect: [u8; 16] =
            [0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89];
        assert_eq!(ct, expect);
        assert_eq!(aes256_decrypt(&key, &ct), pt);
    }
}
