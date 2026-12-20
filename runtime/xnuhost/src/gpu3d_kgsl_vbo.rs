// SPDX-License-Identifier: MIT
//! Pure-Rust zero-copy virtio-gpu 3D DRM native context (`msm` protocol) renderer over KGSL VBO
//! (`KGSL_MEMFLAGS_VBO` + `IOCTL_KGSL_GPUMEM_BIND_RANGES`) and `KGSL_USER_MEM_TYPE_ADDR` (`get_user_pages`).
//!
//! Designed for Qualcomm Android 5.4/5.10 kernels (such as HONOR 90 SM7450-AB / Adreno 644) that support
//! `KGSL_MEMFLAGS_VBO` and `KGSL_MEMFLAGS_IOCOHERENT` but lack `/dev/udmabuf`:
//! - Reserves one process-wide VBO (`KGSL_MEMFLAGS_VBO`, zero-page backed) and carves variable-size 1 GiB-unit VA
//!   slices per context (8 GiB for `xnu:backboardd`, 2 GiB for clients).
//! - Imports each guest BO directly from xnuhost's guest RAM memfd via `IOCTL_KGSL_GPUOBJ_IMPORT`
//!   (`KGSL_USER_MEM_TYPE_ADDR`, `KGSL_MEMFLAGS_IOCOHERENT | KGSL_CACHEMODE_WRITEBACK`): contiguous guest blobs import
//!   directly from `ram_host + off` with zero `mmap` calls; scattered guest blobs build a temporary `MAP_FIXED` view
//!   over `ram_fd`, import once, and immediately `munmap` the temporary view.
//! - Always binds each imported object in full (`child_offset = 0`, `length == alloc_size`) into the VBO, avoiding
//!   Qualcomm Linux 5.10's partial-subrange `kgsl_iopgtbl_map_child` `for_each_sg_page` kernel bug.
//! - Zero copies, zero page-hash scans, zero duplicate KGSL RAM, and zero cache-sync ioctls on `GEM_SUBMIT` and
//!   fence retirement; cross-context shared BOs (`BLOB_GUEST` / IOSurfaces) reuse the same KGSL object ID across
//!   slices.
use std::collections::HashMap;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use xh_core::bytes::le;

use crate::gpu3d::{self, Entry, Errno, Gpu3d, LogFn, Pool, Retire, POOL_GUARD};
use crate::gpu3d_kgsl_svm::fences::{self, WaitJob, Waiter};
use crate::gpu3d_kgsl_svm::uapi::*;

const PAGE_SIZE: u64 = 4096;
const HDR: usize = 16; // sizeof(struct vdrm_ccmd_req)
const PENDING_MAX: usize = 1 << 16;
const MAX_PRIORITIES: u32 = 1;
const IOC_OUT: u32 = 2 << 30;
const MAX_IOCTL_PAYLOAD: usize = 128;
const MAX_QUERY_LEN: usize = 4096;
const MSM_PREP_NOSYNC: u32 = 0x04;
const VA_UNIT_SHIFT: u32 = 30; // 1 GiB slice granularity
const VA_UNIT_BYTES: u64 = 1u64 << VA_UNIT_SHIFT;
const VBO_LADDER_GB: [u64; 4] = [64, 32, 16, 4];

// ---- Interactive KGSL touch_wake + min_pwrlevel boost (zero-polling watchdog, guaranteed restore) --------------------
const MIN_PWRLEVEL_PATH: &str = "/sys/class/kgsl/kgsl-3d0/min_pwrlevel";
const TOUCH_WAKE_PATH: &str = "/sys/class/kgsl/kgsl-3d0/touch_wake";
const TOUCH_WAKE_COOLDOWN_NS: u64 = 50_000_000;
const DEFAULT_BOOST_HOLD_MS: u64 = 250;
const BOOST_THERMAL_LIMIT_MC: i32 = 43_000;
const BOOST_THERMAL_POLL_NS: u64 = 2_000_000_000;

struct BoostState {
    orig_min_pwrlevel: usize,
    boost_pwrlevel: usize,
    active: bool,
    deadline_ns: u64,
    skin_zone: Option<String>,
}

static BOOST_OPENED: AtomicBool = AtomicBool::new(false);
static BOOST_TOUCH_WAKE: AtomicBool = AtomicBool::new(false);
static BOOST_LAST_WAKE_NS: AtomicU64 = AtomicU64::new(0);
static BOOST_HOLD_NS: AtomicU64 = AtomicU64::new(DEFAULT_BOOST_HOLD_MS * 1_000_000);
static BOOST_LAST_THERMAL_NS: AtomicU64 = AtomicU64::new(0);
static BOOST_THERMAL_HOT: AtomicBool = AtomicBool::new(false);
static BOOST_WATCH_STARTED: AtomicBool = AtomicBool::new(false);
static BOOST_ST: Mutex<Option<BoostState>> = Mutex::new(None);
static BOOST_CV: Condvar = Condvar::new();

fn find_skin_zone() -> Option<String> {
    let dir = std::fs::read_dir("/sys/class/thermal").ok()?;
    let mut fallback = None;
    for entry in dir.flatten() {
        let path = entry.path();
        let Ok(kind) = std::fs::read_to_string(path.join("type")) else { continue };
        let k = kind.trim();
        let temp_path = path.join("temp").to_string_lossy().into_owned();
        if k == "shell_front" {
            return Some(temp_path);
        }
        if fallback.is_none() && (k == "shell_frame" || k == "shell_back" || k == "skin-msm-therm") {
            fallback = Some(temp_path);
        }
    }
    fallback
}

fn skin_over_limit(zone: Option<&str>, now_ns: u64) -> bool {
    let Some(path) = zone else { return false };
    let last = BOOST_LAST_THERMAL_NS.load(Ordering::Relaxed);
    if last != 0 && now_ns.saturating_sub(last) < BOOST_THERMAL_POLL_NS {
        return BOOST_THERMAL_HOT.load(Ordering::Relaxed);
    }
    BOOST_LAST_THERMAL_NS.store(now_ns, Ordering::Relaxed);
    let hot = std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .is_some_and(|mc| mc >= BOOST_THERMAL_LIMIT_MC);
    BOOST_THERMAL_HOT.store(hot, Ordering::Relaxed);
    hot
}

fn write_min_pwrlevel(level: usize) -> bool {
    std::fs::write(MIN_PWRLEVEL_PATH, format!("{level}\n")).is_ok()
}

fn boost_watchdog_main() {
    loop {
        let sleep_dur = {
            let mut g = BOOST_ST.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                match g.as_mut() {
                    Some(b) if b.active => {
                        let now = xh_core::time::monotonic_ns();
                        if now >= b.deadline_ns {
                            let orig = b.orig_min_pwrlevel;
                            b.active = false;
                            b.deadline_ns = 0;
                            drop(g);
                            let _ = write_min_pwrlevel(orig);
                            break None;
                        }
                        break Some(std::time::Duration::from_nanos(b.deadline_ns - now));
                    }
                    _ => {
                        g = BOOST_CV.wait(g).unwrap_or_else(|e| e.into_inner());
                    }
                }
            }
        };
        if let Some(dur) = sleep_dur {
            let g = BOOST_ST.lock().unwrap_or_else(|e| e.into_inner());
            if g.as_ref().is_some_and(|b| b.active) {
                let _ = BOOST_CV.wait_timeout(g, dur).unwrap_or_else(|e| e.into_inner());
            }
        }
    }
}

fn init_boost(log: LogFn) {
    let hold_ms = crate::gpu3d_kgsl::ANIM_HOLD_MS.load(Ordering::Relaxed);
    let hold_ms = if hold_ms > 0 { hold_ms.clamp(100, 1500) } else { DEFAULT_BOOST_HOLD_MS };
    BOOST_HOLD_NS.store(hold_ms * 1_000_000, Ordering::Relaxed);

    let tw_ok = std::fs::OpenOptions::new().write(true).open(TOUCH_WAKE_PATH).is_ok();
    BOOST_TOUCH_WAKE.store(tw_ok, Ordering::Relaxed);

    let skin_zone = find_skin_zone();
    let mut floor_desc = String::from("unavailable");
    if let Ok(raw) = std::fs::read_to_string(MIN_PWRLEVEL_PATH) {
        if let Ok(orig) = raw.trim().parse::<usize>() {
            if orig > 0 && write_min_pwrlevel(orig) {
                let thermal_note = if skin_zone.is_some() { ", thermal guard 43 C" } else { "" };
                *BOOST_ST.lock().unwrap_or_else(|e| e.into_inner()) = Some(BoostState {
                    orig_min_pwrlevel: orig,
                    boost_pwrlevel: 0,
                    active: false,
                    deadline_ns: 0,
                    skin_zone,
                });
                if !BOOST_WATCH_STARTED.swap(true, Ordering::AcqRel) {
                    let _ = std::thread::Builder::new().name("kgsl-vbo-boost".into()).spawn(boost_watchdog_main);
                }
                floor_desc = format!("pwrlevel 0 on touch (orig {orig}, hold {hold_ms} ms{thermal_note})");
            }
        }
    }
    BOOST_OPENED.store(true, Ordering::Release);
    log(
        1,
        &format!(
            "gpu: kgsl-vbo: interactive boost: touch_wake={}, clock floor {floor_desc}",
            if tw_ok { "on" } else { "off" }
        ),
    );
}

/// Called from `gpu3d_kgsl::touch_activity` on touch frames: wakes GMU via `touch_wake` and raises `min_pwrlevel` to
/// top clock for the gesture hold window (unless skin temperature is already >= 43 C), dropping back to
/// `orig_min_pwrlevel` automatically when idle.
pub fn touch_activity(gesture_start: bool) {
    if !BOOST_OPENED.load(Ordering::Acquire) {
        return;
    }
    if crate::gpu3d_kgsl::OFF_LEVEL.load(Ordering::Relaxed)
        && (!onebridges::brightness::display_on() || crate::display::is_headless())
    {
        return;
    }
    let now_ns = xh_core::time::monotonic_ns();
    if BOOST_TOUCH_WAKE.load(Ordering::Relaxed) {
        let last = BOOST_LAST_WAKE_NS.load(Ordering::Relaxed);
        if gesture_start || now_ns.saturating_sub(last) >= TOUCH_WAKE_COOLDOWN_NS {
            BOOST_LAST_WAKE_NS.store(now_ns, Ordering::Relaxed);
            let _ = std::fs::write(TOUCH_WAKE_PATH, b"1\n");
        }
    }
    let hold_ns = BOOST_HOLD_NS.load(Ordering::Relaxed);
    let mut need_write = None;
    if let Ok(mut g) = BOOST_ST.try_lock() {
        if let Some(b) = g.as_mut() {
            if skin_over_limit(b.skin_zone.as_deref(), now_ns) {
                if b.active {
                    b.active = false;
                    b.deadline_ns = 0;
                    need_write = Some(b.orig_min_pwrlevel);
                }
            } else {
                b.deadline_ns = now_ns.saturating_add(hold_ns);
                if !b.active {
                    b.active = true;
                    need_write = Some(b.boost_pwrlevel);
                }
                BOOST_CV.notify_one();
            }
        }
    }
    if let Some(lvl) = need_write {
        let _ = write_min_pwrlevel(lvl);
    }
}

/// Immediately restores KGSL `min_pwrlevel` to its saved original value (safe on teardown, display off, and drop).
pub fn quiesce() {
    if !BOOST_OPENED.load(Ordering::Acquire) {
        return;
    }
    let orig = {
        let mut g = BOOST_ST.lock().unwrap_or_else(|e| e.into_inner());
        g.as_mut().and_then(|b| {
            let was = b.active;
            b.active = false;
            b.deadline_ns = 0;
            was.then_some(b.orig_min_pwrlevel)
        })
    };
    if let Some(lvl) = orig {
        let _ = write_min_pwrlevel(lvl);
    }
    BOOST_CV.notify_one();
}

const CCMD_REQ_SIZE: [usize; 12] = [
    0,  // 0: invalid
    16, // 1: MSM_CCMD_NOP
    20, // 2: MSM_CCMD_IOCTL_SIMPLE
    40, // 3: MSM_CCMD_GEM_NEW
    32, // 4: MSM_CCMD_GEM_SET_IOVA
    24, // 5: MSM_CCMD_GEM_CPU_PREP
    24, // 6: MSM_CCMD_GEM_SET_NAME
    36, // 7: MSM_CCMD_GEM_SUBMIT
    32, // 8: MSM_CCMD_GEM_UPLOAD
    28, // 9: MSM_CCMD_SUBMITQUEUE_QUERY
    24, // 10: MSM_CCMD_WAIT_FENCE
    24, // 11: MSM_CCMD_SET_DEBUGINFO
];

const CCMD_NAMES: [&str; 12] = [
    "INVALID",
    "NOP",
    "IOCTL_SIMPLE",
    "GEM_NEW",
    "GEM_SET_IOVA",
    "GEM_CPU_PREP",
    "GEM_SET_NAME",
    "GEM_SUBMIT",
    "GEM_UPLOAD",
    "SUBMITQUEUE_QUERY",
    "WAIT_FENCE",
    "SET_DEBUGINFO",
];

fn now_us() -> u64 {
    xh_core::time::monotonic_ns() / 1000
}

fn align_up_page(size: u64) -> Option<u64> {
    Some(size.checked_add(PAGE_SIZE - 1)? & !(PAGE_SIZE - 1))
}

fn ranges_overlap(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    let a_end = a_start.saturating_add(a_len);
    let b_end = b_start.saturating_add(b_len);
    a_start < b_end && b_start < a_end
}

fn iova_in_range(base: u64, slice_size: u64, iova: u64, size: u64) -> bool {
    iova & (PAGE_SIZE - 1) == 0 && iova >= base && size <= slice_size && iova - base <= slice_size - size
}

macro_rules! err {
    ($s:expr, $($arg:tt)*) => {{
        let k = $s.errors.fetch_add(1, Ordering::Relaxed);
        if k < 64 || k % 1000 == 0 {
            ($s.log)(0, &format!($($arg)*));
        }
    }};
}

// ---- Guest entry validation & coalescing -----------------------------------------------------------------------------
/// Validates guest physical `Entry` segments against `[ram_phys, ram_phys + ram_size)`, coalesces adjacent runs, and
/// caps total length at `need_size`. Returns `(ram_fd_offset, length)` runs whose lengths sum to `need_size`.
fn coalesce_entries(ram_phys: u64, ram_size: u64, need_size: u64, entries: &[Entry]) -> Result<Vec<(u64, u64)>, Errno> {
    if entries.is_empty() || need_size == 0 || (need_size & (PAGE_SIZE - 1)) != 0 {
        return Err(Errno(libc::EINVAL));
    }
    let mut total = 0u64;
    for e in entries {
        let len = u64::from(e.length);
        if len == 0
            || (e.addr | len) & (PAGE_SIZE - 1) != 0
            || e.addr < ram_phys
            || e.addr - ram_phys > ram_size
            || len > ram_size - (e.addr - ram_phys)
        {
            return Err(Errno(libc::EINVAL));
        }
        total = total.checked_add(len).ok_or(Errno(libc::EINVAL))?;
    }
    if total < need_size {
        return Err(Errno(libc::EINVAL));
    }
    let mut runs: Vec<(u64, u64)> = Vec::with_capacity(entries.len().min(64));
    let mut left = need_size;
    for e in entries {
        if left == 0 {
            break;
        }
        let off = e.addr - ram_phys;
        let take = u64::from(e.length).min(left);
        match runs.last_mut() {
            Some(prev) if prev.0 + prev.1 == off => prev.1 += take,
            _ => runs.push((off, take)),
        }
        left -= take;
    }
    Ok(runs)
}

/// Copies `data` into guest RAM `entries` starting at logical byte offset `off`.
fn write_guest_entries(entries: &[Entry], ram_host: usize, ram_phys: u64, ram_size: u64, off: u64, data: &[u8]) {
    let mut cur = 0u64;
    let mut written = 0usize;
    let total = data.len();
    for e in entries {
        if written >= total {
            break;
        }
        let seg_len = u64::from(e.length);
        let seg_end = cur.saturating_add(seg_len);
        if seg_end <= off {
            cur = seg_end;
            continue;
        }
        let in_seg = off.saturating_sub(cur);
        let avail = (seg_len - in_seg) as usize;
        let take = (total - written).min(avail);
        if e.addr >= ram_phys && e.addr - ram_phys <= ram_size && in_seg + take as u64 <= ram_size - (e.addr - ram_phys)
        {
            let dst = (ram_host + (e.addr - ram_phys + in_seg) as usize) as *mut u8;
            // SAFETY: range validated within guest RAM mapping.
            unsafe { std::ptr::copy_nonoverlapping(data.as_ptr().add(written), dst, take) };
        }
        written += take;
        cur = seg_end;
    }
}

// ---- Owned KGSL imported guest object --------------------------------------------------------------------------------
/// Owned zero-copy KGSL GPU object imported via `KGSL_USER_MEM_TYPE_ADDR`.
/// Kept alive by `Arc<KgslObj>` in `Resource`, `CtxBo`, `Context::retired_objs`, and in-flight `WaitJob` closures so
/// KGSL never frees the object while any GPU submission may still reference it.
struct KgslObj {
    id: u32,
    size: u64,
    dev: Arc<dyn KgslDev>,
    live_bytes: Arc<AtomicU64>,
}

impl Drop for KgslObj {
    fn drop(&mut self) {
        if self.id != 0 {
            self.dev.free_gpuobj(self.id);
        }
        self.live_bytes.fetch_sub(self.size, Ordering::Relaxed);
    }
}

// ---- Per-resource & per-context state --------------------------------------------------------------------------------
enum ResKind {
    Shmem { off: u64, size: u64 },
    Guest { entries: Arc<[Entry]>, obj: Option<Arc<KgslObj>> },
}

struct Resource {
    kind: ResKind,
    size: u64,
    alloc_size: u64,
}

#[derive(Clone, Copy)]
struct PendingGem {
    iova: u64,
    size: u64,
    alloc_size: u64,
    flags: u32,
}

struct CtxBo {
    size: u64,
    alloc_size: u64,
    iova: u64,
    obj: Arc<KgslObj>,
}

struct PendingSubmit {
    drawctxt_id: u32,
    kgsl_ts: u32,
    keep_alive: Vec<Arc<KgslObj>>,
}

struct Context {
    name: String,
    is_render: bool,
    va_unit_start: usize,
    va_unit_count: usize,
    va_slice_base: u64,
    va_slice_size: u64,
    shmem: Option<(u32, u64, u64)>,
    pending_gems: HashMap<u32, PendingGem>,
    objects: HashMap<u32, CtxBo>,
    queues: HashMap<u32, u32>,
    retired_ts: HashMap<u32, u32>,
    pending_ring: HashMap<u32, PendingSubmit>,
    in_flight: u32,
    /// `(iova, alloc_size)` VBO ranges detached while work was in flight; batch-unbound when idle.
    retired_unbounds: Vec<(u64, u64)>,
    /// Detached `KgslObj`s held alive until in-flight GPU work finishes and `retired_unbounds` are unbound.
    retired_objs: Vec<Arc<KgslObj>>,
    report_resets: bool,
}

impl Context {
    fn has_busy_work(&self) -> bool {
        self.in_flight > 0 || !self.pending_ring.is_empty()
    }

    fn iova_in_slice(&self, iova: u64, size: u64) -> bool {
        iova_in_range(self.va_slice_base, self.va_slice_size, iova, size)
    }

    fn note_retired(&mut self, drawctxt_id: u32, kgsl_ts: u32) {
        self.retired_ts
            .entry(drawctxt_id)
            .and_modify(|prev| {
                if (kgsl_ts.wrapping_sub(*prev) as i32) > 0 {
                    *prev = kgsl_ts;
                }
            })
            .or_insert(kgsl_ts);
    }

    fn ts_retired(&self, drawctxt_id: u32, kgsl_ts: u32) -> bool {
        self.retired_ts.get(&drawctxt_id).is_some_and(|&r| (r.wrapping_sub(kgsl_ts) as i32) >= 0)
    }
}

struct State {
    ctx: HashMap<u32, Context>,
    res: HashMap<u32, Resource>,
    pool: Pool,
    units_used: Vec<bool>,
    units_live: usize,
    since: u64,
    render_retired_said: u64,
    client_retired_said: u64,
    submits_period: u64,
    context_lines: u32,
    /// Objects belonging to submits whose timestamps KGSL never proved retired.
    quarantine: HashMap<u32, Arc<KgslObj>>,
}

impl State {
    fn claim_units(&mut self, want: usize) -> Option<usize> {
        if want == 0 || want > self.units_used.len() {
            return None;
        }
        let mut run = 0usize;
        for i in 0..self.units_used.len() {
            if self.units_used[i] {
                run = 0;
            } else {
                run += 1;
                if run == want {
                    let start = i + 1 - want;
                    for u in &mut self.units_used[start..start + want] {
                        *u = true;
                    }
                    self.units_live += want;
                    return Some(start);
                }
            }
        }
        None
    }

    fn release_units(&mut self, start: usize, count: usize) {
        for u in self.units_used.iter_mut().skip(start).take(count) {
            if *u {
                *u = false;
                self.units_live = self.units_live.saturating_sub(1);
            }
        }
    }
}

struct Rsp(Vec<u8>);

impl Rsp {
    fn set_ret(&mut self, ret: i32) {
        le::put_u32(&mut self.0, 4, ret as u32);
    }
}

#[derive(Default)]
struct VboTelemetry {
    imports: AtomicU64,
    imports_scattered: AtomicU64,
    binds: AtomicU64,
    unbinds: AtomicU64,
}

fn is_render_context(name: &str) -> bool {
    name == "xnu:backboardd" || name == "backboardd"
}

fn units_for_context(name: &str, total_units: usize) -> usize {
    if is_render_context(name) {
        if total_units >= 32 {
            8
        } else if total_units >= 16 {
            4
        } else {
            1
        }
    } else if total_units >= 16 {
        2
    } else {
        1
    }
}

fn vbo_ladder_bytes() -> Vec<u64> {
    if let Ok(raw) = std::env::var("ONEIOS_KGSL_VBO_GB") {
        if let Ok(gb) = raw.trim().parse::<u64>() {
            if (1..=256).contains(&gb) {
                return vec![gb << 30];
            }
        }
    }
    VBO_LADDER_GB.iter().map(|&gb| gb << 30).collect()
}

// ---- KgslVbo renderer ------------------------------------------------------------------------------------------------
/// Pure-Rust zero-copy virtio-gpu 3D (`msm` native context) renderer backed by KGSL VBO + `USERADDR`.
pub struct KgslVbo {
    dev: Arc<dyn KgslDev>,
    probe: ProbeInfo,
    vbo_id: u32,
    vbo_base: u64,
    vbo_size: u64,
    capset: [u8; CAPSET_SIZE],
    ram_fd: RawFd,
    ram_host: usize,
    ram_phys: u64,
    ram_size: u64,
    pool_host: usize,
    pool_size: u64,
    log: LogFn,
    errors: AtomicU32,
    /// Serializes VBO `BIND_RANGES` ioctls across the main vGPU thread and background fence waiters so a late
    /// deferred `UNBIND` can never race with or clobber a newly bound BO at a reused IOVA.
    /// Lock order is strictly `bind_lock` -> `st` (never call `flush_ctx` while holding `bind_lock`).
    bind_lock: Arc<Mutex<()>>,
    st: Arc<Mutex<State>>,
    /// Dedicated fence waiter for `xnu:backboardd` so compositor frames never queue behind app submits.
    render_waiter: Waiter,
    /// Two concurrent client fence waiters (sharded by `ctx_id % 2` to preserve strict per-context FIFO order).
    client_waiters: [Waiter; 2],
    retire: Mutex<Option<Retire>>,
    live_bytes: Arc<AtomicU64>,
    telemetry: Arc<VboTelemetry>,
}

/// Opens `/dev/kgsl-3d0` and creates a zero-copy [`KgslVbo`] renderer implementing [`Gpu3d`].
/// Returns `Err(why)` if the kernel lacks `KGSL_MEMFLAGS_VBO`, `KGSL_USER_MEM_TYPE_ADDR`, or IO-coherent imports so
/// [`gpu3d::kgsl_open`] can cleanly fall back to [`crate::gpu3d_kgsl_svm`].
#[allow(clippy::too_many_arguments)]
pub fn open(
    ram_fd: RawFd,
    ram_phys: u64,
    ram_size: u64,
    pool_host: *mut u8,
    pool_pa: u64,
    pool_size: u64,
    log: LogFn,
) -> Result<Box<dyn Gpu3d>, String> {
    if std::env::var("ONEIOS_KGSL_VBO").ok().as_deref().map(str::trim) == Some("0") {
        return Err("disabled by ONEIOS_KGSL_VBO=0".into());
    }
    // Raise soft RLIMIT_NOFILE to hard limit (best effort).
    let mut files = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: reads and updates this process's own RLIMIT_NOFILE.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut files) == 0 && files.rlim_cur < files.rlim_max {
            files.rlim_cur = files.rlim_max;
            let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &files);
        }
    }
    let dev: Arc<dyn KgslDev> = Arc::new(RealKgsl::open()?);
    let renderer = open_with_dev(dev, ram_fd, ram_phys, ram_size, pool_host, pool_pa, pool_size, log)?;
    init_boost(log);
    Ok(Box::new(renderer))
}

/// Creates a [`KgslVbo`] renderer over an arbitrary [`KgslDev`] (used directly by unit tests).
#[allow(clippy::too_many_arguments)]
pub fn open_with_dev(
    dev: Arc<dyn KgslDev>,
    ram_fd: RawFd,
    ram_phys: u64,
    ram_size: u64,
    pool_host: *mut u8,
    pool_pa: u64,
    pool_size: u64,
    log: LogFn,
) -> Result<KgslVbo, String> {
    if ram_fd < 0 {
        return Err("invalid guest RAM fd".into());
    }
    if pool_host.is_null() || pool_size <= POOL_GUARD {
        return Err("the pool must be mapped and larger than 2 MiB".into());
    }
    if pool_pa < ram_phys || pool_size > ram_size || pool_pa - ram_phys > ram_size - pool_size {
        return Err("the pool must lie within guest RAM".into());
    }
    let pool_offset = usize::try_from(pool_pa - ram_phys).map_err(|_| "pool offset overflows usize".to_owned())?;
    let ram_host =
        (pool_host as usize).checked_sub(pool_offset).ok_or_else(|| "pool_host below guest RAM base".to_owned())?;

    let mut probe = dev.probe_devinfo()?;

    // Verify zero-copy USERADDR import keeps KGSL_MEMFLAGS_IOCOHERENT on this kernel before reserving a VBO.
    let want_flags = KGSL_MEMFLAGS_IOCOHERENT | u64::from(KGSL_CACHEMODE_WRITEBACK);
    let (test_id, eff_flags) = dev
        .import_useraddr(pool_host as usize as u64, PAGE_SIZE, want_flags)
        .map_err(|e| format!("KGSL USERADDR import probe failed: {e}"))?;
    if (eff_flags & KGSL_MEMFLAGS_IOCOHERENT) == 0 {
        dev.free_gpuobj(test_id);
        return Err(format!("KGSL dropped KGSL_MEMFLAGS_IOCOHERENT on USERADDR import (flags 0x{eff_flags:x})"));
    }

    // Reserve the VBO (plain KGSL_MEMFLAGS_VBO so unbound reads return the zero page instead of faulting).
    let mut vbo = None;
    let mut last_err = Errno(libc::ENOMEM);
    for size in vbo_ladder_bytes() {
        match dev.alloc_vbo(size, 0) {
            Ok((id, base)) if base != 0 => {
                vbo = Some((id, base, size));
                break;
            }
            Ok((id, _)) => {
                dev.free_gpuobj(id);
                last_err = Errno(libc::EINVAL);
            }
            Err(e) => last_err = e,
        }
    }
    let Some((vbo_id, vbo_base, vbo_size)) = vbo else {
        dev.free_gpuobj(test_id);
        return Err(format!("KGSL_MEMFLAGS_VBO allocation failed: {last_err}"));
    };

    // Smoke-test BIND + UNBIND of the full test import (child_offset=0, length=4096).
    let bind_test = [VboBindRange {
        child_offset: 0,
        target_offset: 0,
        length: PAGE_SIZE,
        child_id: test_id,
        op: KGSL_GPUMEM_RANGE_OP_BIND,
    }];
    if let Err(e) = dev.bind_ranges(vbo_id, &bind_test) {
        dev.free_gpuobj(test_id);
        dev.free_gpuobj(vbo_id);
        return Err(format!("KGSL VBO BIND_RANGES probe failed: {e}"));
    }
    let unbind_test = [VboBindRange {
        child_offset: 0,
        target_offset: 0,
        length: PAGE_SIZE,
        child_id: 0,
        op: KGSL_GPUMEM_RANGE_OP_UNBIND,
    }];
    let _ = dev.bind_ranges(vbo_id, &unbind_test);
    dev.free_gpuobj(test_id);

    probe.va_start = vbo_base;
    probe.va_size = vbo_size;
    probe.use_writeback = true;
    probe.use_iocoherent = true;

    let capset = probe.encode_capset(MAX_PRIORITIES);
    let render_waiter = Waiter::new(dev.clone()).inspect_err(|_| dev.free_gpuobj(vbo_id))?;
    let client0 = Waiter::new(dev.clone()).inspect_err(|_| dev.free_gpuobj(vbo_id))?;
    let client1 = Waiter::new(dev.clone()).inspect_err(|_| dev.free_gpuobj(vbo_id))?;
    let client_waiters = [client0, client1];
    let total_units = (vbo_size >> VA_UNIT_SHIFT) as usize;
    if total_units == 0 {
        dev.free_gpuobj(vbo_id);
        return Err(format!("KGSL VBO smaller than 1 GiB ({vbo_size} bytes)"));
    }

    log(
        1,
        &format!(
            "gpu: kgsl-vbo on {KGSL_DEVICE_NODE}: chip 0x{:x} (gpu id {}), zero-copy VBO 0x{vbo_base:x} + {} GiB \
             ({total_units} x 1 GiB units, iocoherent USERADDR, 0 copies); pool {} MiB",
            probe.capset_chip_id(),
            probe.gpu_id,
            vbo_size >> 30,
            pool_size >> 20,
        ),
    );

    Ok(KgslVbo {
        dev,
        probe,
        vbo_id,
        vbo_base,
        vbo_size,
        capset,
        ram_fd,
        ram_host,
        ram_phys,
        ram_size,
        pool_host: pool_host as usize,
        pool_size,
        log,
        errors: AtomicU32::new(0),
        bind_lock: Arc::new(Mutex::new(())),
        st: Arc::new(Mutex::new(State {
            ctx: HashMap::new(),
            res: HashMap::new(),
            pool: Pool::new(pool_size),
            units_used: vec![false; total_units],
            units_live: 0,
            since: 0,
            render_retired_said: 0,
            client_retired_said: 0,
            submits_period: 0,
            context_lines: 0,
            quarantine: HashMap::new(),
        })),
        render_waiter,
        client_waiters,
        retire: Mutex::new(None),
        live_bytes: Arc::new(AtomicU64::new(0)),
        telemetry: Arc::new(VboTelemetry::default()),
    })
}

impl KgslVbo {
    pub fn probe_info(&self) -> ProbeInfo {
        self.probe
    }

    pub fn fences_pending(&self) -> usize {
        self.render_waiter.pending() + self.client_waiters[0].pending() + self.client_waiters[1].pending()
    }

    fn waiter_for(&self, ctx_id: u32, is_render: bool) -> &Waiter {
        if is_render {
            &self.render_waiter
        } else {
            &self.client_waiters[(ctx_id as usize) & 1]
        }
    }

    fn st(&self) -> MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn retire_now(&self, ctx_id: u32, ring: u32, fence: u64) {
        let cb = self.retire.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        if let Some(cb) = cb {
            cb(ctx_id, ring, fence);
        }
    }

    // ---- drm-host-pool access ----------------------------------------------------------------------------------------
    fn pool_ptr(&self, off: u64, len: usize) -> Option<*mut u8> {
        (off <= self.pool_size && (len as u64) <= self.pool_size - off)
            .then(|| (self.pool_host + off as usize) as *mut u8)
    }

    fn pool_write(&self, off: u64, bytes: &[u8]) {
        if let Some(p) = self.pool_ptr(off, bytes.len()) {
            // SAFETY: range validated within `drm-host-pool`, which lives as long as the renderer.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len()) };
        }
    }

    fn pool_zero(&self, off: u64, len: usize) {
        if let Some(p) = self.pool_ptr(off, len) {
            // SAFETY: range validated within `drm-host-pool`.
            unsafe { std::ptr::write_bytes(p, 0, len) };
        }
    }

    fn pool_read32(&self, off: u64) -> u32 {
        match self.pool_ptr(off, 4) {
            // SAFETY: inside `drm-host-pool`; single volatile read because guest may mutate shmem.
            Some(p) => unsafe { std::ptr::read_volatile(p.cast::<u32>()) },
            None => 0,
        }
    }

    fn pool_word(&self, off: u64) -> Option<&AtomicU32> {
        let p = self.pool_ptr(off, 4).filter(|p| (*p as usize) & 3 == 0)?;
        // SAFETY: aligned 32-bit word inside `drm-host-pool` shared with guest; accessed atomically here.
        Some(unsafe { &*p.cast::<AtomicU32>() })
    }

    fn bump_async_error(&self, c: &Context) {
        if let Some(w) = c.shmem.and_then(|(_, off, _)| self.pool_word(off + SHMEM_ASYNC_ERROR as u64)) {
            w.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn bump_global_faults(&self, c: &Context) -> u32 {
        c.shmem
            .and_then(|(_, off, _)| self.pool_word(off + SHMEM_GLOBAL_FAULTS as u64))
            .map_or(0, |w| w.fetch_add(1, Ordering::SeqCst) + 1)
    }

    fn read_global_faults(&self, c: &Context) -> u32 {
        c.shmem
            .and_then(|(_, off, _)| self.pool_word(off + SHMEM_GLOBAL_FAULTS as u64))
            .map_or(0, |w| w.load(Ordering::SeqCst))
    }

    fn rsp(&self, c: &Context, req: &[u8], len: usize) -> Result<Rsp, Errno> {
        let Some((_, _, size)) = c.shmem else { return Err(Errno(libc::ENOMEM)) };
        let room = size.saturating_sub(SHMEM_HDR_SIZE as u64);
        let off = u64::from(le::u32(req, 12));
        if off > room || (len as u64) > room - off {
            err!(self, "gpu: kgsl-vbo: response at {off} of {len} bytes outside shmem ({room} bytes)");
            return Err(Errno(libc::ENOMEM));
        }
        let mut buf = vec![0u8; len];
        le::put_u32(&mut buf, 0, len as u32);
        Ok(Rsp(buf))
    }

    fn respond(&self, c: &Context, req: &[u8], rsp: Option<Rsp>) {
        let Some((_, base, _)) = c.shmem else { return };
        if let Some(mut r) = rsp {
            let at = base + SHMEM_HDR_SIZE as u64 + u64::from(le::u32(req, 12));
            let guest_len = self.pool_read32(at) as usize;
            let n = r.0.len().min(guest_len);
            if n >= 4 {
                le::put_u32(&mut r.0, 0, n as u32);
                self.pool_write(at, &r.0[..n]);
            }
        }
        if let Some(w) = self.pool_word(base + SHMEM_SEQNO as u64) {
            w.swap(le::u32(req, 8), Ordering::SeqCst);
        }
    }

    // ---- Zero-copy USERADDR import & VBO bind/unbind -----------------------------------------------------------------
    /// Imports guest physical `entries` zero-copy into KGSL via `KGSL_USER_MEM_TYPE_ADDR`.
    /// Contiguous blobs import straight from `ram_host + off`; scattered blobs build a temporary `MAP_FIXED` alias
    /// over `ram_fd`, import once, and immediately `munmap` the temporary alias.
    fn import_guest_entries(
        &self,
        entries: &[Entry],
        alloc_size: u64,
        gpu_readonly: bool,
    ) -> Result<Arc<KgslObj>, Errno> {
        let runs = coalesce_entries(self.ram_phys, self.ram_size, alloc_size, entries)?;
        let mut flags = KGSL_MEMFLAGS_IOCOHERENT | u64::from(KGSL_CACHEMODE_WRITEBACK);
        if gpu_readonly {
            flags |= u64::from(KGSL_MEMFLAGS_GPUREADONLY);
        }

        let (id, _eff) = if runs.len() == 1 {
            let virtaddr = (self.ram_host as u64).checked_add(runs[0].0).ok_or(Errno(libc::EINVAL))?;
            self.dev.import_useraddr(virtaddr, alloc_size, flags)?
        } else {
            self.telemetry.imports_scattered.fetch_add(1, Ordering::Relaxed);
            let span_len = usize::try_from(alloc_size).map_err(|_| Errno(libc::ENOMEM))?;
            // SAFETY: reserve an anonymous inaccessible VA span of `span_len` bytes to assemble scattered guest pages.
            let span = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    span_len,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if span == libc::MAP_FAILED {
                return Err(Errno::last());
            }
            let mut cur = 0usize;
            let mut map_err: Option<Errno> = None;
            for &(ram_off, seg_len) in &runs {
                let len = match usize::try_from(seg_len) {
                    Ok(v) => v,
                    Err(_) => {
                        map_err = Some(Errno(libc::ENOMEM));
                        break;
                    }
                };
                // SAFETY: maps a validated slice of `ram_fd` into our private `PROT_NONE` reservation.
                let mapped = unsafe {
                    libc::mmap(
                        span.cast::<u8>().add(cur).cast(),
                        len,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_SHARED | libc::MAP_FIXED,
                        self.ram_fd,
                        ram_off as libc::off_t,
                    )
                };
                if mapped == libc::MAP_FAILED {
                    map_err = Some(Errno::last());
                    break;
                }
                cur += len;
            }
            let imported = match map_err {
                Some(e) => Err(e),
                None => self.dev.import_useraddr(span as usize as u64, alloc_size, flags),
            };
            // SAFETY: `span` was allocated above with exact length `span_len`; `get_user_pages` already pinned pages.
            unsafe { libc::munmap(span, span_len) };
            imported?
        };

        self.telemetry.imports.fetch_add(1, Ordering::Relaxed);
        self.live_bytes.fetch_add(alloc_size, Ordering::Relaxed);
        Ok(Arc::new(KgslObj { id, size: alloc_size, dev: self.dev.clone(), live_bytes: self.live_bytes.clone() }))
    }

    /// Synchronously unbinds a batch of `(iova, len)` ranges back to the zero page (`child_id = 0`).
    fn unbind_iova_ranges(&self, ranges: &[(u64, u64)]) {
        if ranges.is_empty() {
            return;
        }
        let _bg = self.bind_lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        self.unbind_iova_ranges_locked(ranges);
    }

    fn unbind_iova_ranges_locked(&self, ranges: &[(u64, u64)]) {
        if ranges.is_empty() {
            return;
        }
        let mut reqs = Vec::with_capacity(ranges.len());
        for &(iova, len) in ranges {
            if len == 0 || iova < self.vbo_base || iova - self.vbo_base > self.vbo_size.saturating_sub(len) {
                continue;
            }
            reqs.push(VboBindRange {
                child_offset: 0,
                target_offset: iova - self.vbo_base,
                length: len,
                child_id: 0,
                op: KGSL_GPUMEM_RANGE_OP_UNBIND,
            });
        }
        if reqs.is_empty() {
            return;
        }
        if let Err(e) = self.dev.bind_ranges(self.vbo_id, &reqs) {
            err!(self, "gpu: kgsl-vbo: batch UNBIND ({} ranges) failed: {e}", reqs.len());
        } else {
            self.telemetry.unbinds.fetch_add(reqs.len() as u64, Ordering::Relaxed);
        }
    }

    /// Binds `obj` in full (`child_offset = 0`, `length = obj.size`) at `iova` inside the VBO.
    /// Evicts any stale overlapping BOs and flushes any overlapping deferred unbinds first so Turnip VA reuse never
    /// races an in-flight GPU submission or gets undone by a late unbind. Must be called WITHOUT holding `self.st` or
    /// `self.bind_lock`.
    fn bind_bo_at(&self, ctx_id: u32, skip_res: u32, iova: u64, obj: &Arc<KgslObj>) -> Result<(), Errno> {
        let len = obj.size;
        if iova < self.vbo_base || len > self.vbo_size || iova - self.vbo_base > self.vbo_size - len {
            return Err(Errno(libc::ERANGE));
        }

        // First check (without holding `bind_lock`) whether in-flight GPU work may still reference `[iova, iova+len)`.
        let need_flush = {
            let st = self.st();
            let Some(c) = st.ctx.get(&ctx_id) else { return Err(Errno(libc::EINVAL)) };
            c.has_busy_work()
                && (c.retired_unbounds.iter().any(|&(a, l)| ranges_overlap(a, l, iova, len))
                    || c.objects.iter().any(|(&rid, bo)| {
                        rid != skip_res && bo.iova != 0 && ranges_overlap(bo.iova, bo.alloc_size, iova, len)
                    }))
        };
        if need_flush {
            self.flush_ctx(ctx_id);
        }

        // Hold `bind_lock` across state update + `BIND_RANGES` so no waiter thread's deferred `UNBIND` can interleave
        // between draining `retired_unbounds` and issuing `BIND`.
        let _bg = self.bind_lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (unbind_now, drop_now) = {
            let mut st = self.st();
            let Some(c) = st.ctx.get_mut(&ctx_id) else { return Err(Errno(libc::EINVAL)) };
            let busy = c.has_busy_work();
            let mut unbind_now = Vec::new();
            let mut drop_now = Vec::new();
            // Prune any queued deferred unbinds that overlap the newly bound range (the BIND below overwrites them).
            if !busy {
                unbind_now.extend(c.retired_unbounds.drain(..).filter(|&(a, l)| !ranges_overlap(a, l, iova, len)));
                drop_now.append(&mut c.retired_objs);
            } else {
                c.retired_unbounds.retain(|&(a, l)| !ranges_overlap(a, l, iova, len));
            }
            for (&rid, bo) in c.objects.iter_mut() {
                if rid == skip_res || bo.iova == 0 {
                    continue;
                }
                if ranges_overlap(bo.iova, bo.alloc_size, iova, len) {
                    let old_iova = std::mem::take(&mut bo.iova);
                    if busy {
                        c.retired_objs.push(bo.obj.clone());
                    } else if old_iova != iova || bo.alloc_size != len {
                        unbind_now.push((old_iova, bo.alloc_size));
                    }
                }
            }
            (unbind_now, drop_now)
        };

        if !unbind_now.is_empty() {
            self.unbind_iova_ranges_locked(&unbind_now);
        }
        drop(drop_now);

        let bind = [VboBindRange {
            child_offset: 0,
            target_offset: iova - self.vbo_base,
            length: len,
            child_id: obj.id,
            op: KGSL_GPUMEM_RANGE_OP_BIND,
        }];
        self.dev.bind_ranges(self.vbo_id, &bind)?;
        self.telemetry.binds.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    // ---- Parked & in-flight submit flushing (NEVER called with `self.st` locked!) ------------------------------------
    fn finish_parked_submits(&self, parked: Vec<(u32, PendingSubmit)>) {
        for (ctx_id, p) in parked {
            if let Err(e) = fences::wait_retired(self.dev.as_ref(), p.drawctxt_id, p.kgsl_ts) {
                let mut st = self.st();
                let older = st.ctx.get_mut(&ctx_id).map(|c| {
                    c.retired_unbounds.clear();
                    std::mem::take(&mut c.retired_objs)
                });
                for o in p.keep_alive.into_iter().chain(older.into_iter().flatten()) {
                    st.quarantine.insert(o.id, o);
                }
                err!(
                    self,
                    "gpu: kgsl-vbo: context {ctx_id}: timestamp {} of draw context {} not retired ({e})",
                    p.kgsl_ts,
                    p.drawctxt_id
                );
                continue;
            }
            let (unbounds, objs) = {
                let mut st = self.st();
                if let Some(c) = st.ctx.get_mut(&ctx_id) {
                    c.note_retired(p.drawctxt_id, p.kgsl_ts);
                    if !c.has_busy_work() {
                        (std::mem::take(&mut c.retired_unbounds), std::mem::take(&mut c.retired_objs))
                    } else {
                        (Vec::new(), Vec::new())
                    }
                } else {
                    (Vec::new(), Vec::new())
                }
            };
            self.unbind_iova_ranges(&unbounds);
            drop(objs);
            drop(p.keep_alive);
        }
    }

    fn flush_ctx(&self, ctx_id: u32) {
        let (parked, is_render): (Vec<(u32, PendingSubmit)>, Option<bool>) = {
            let mut st = self.st();
            match st.ctx.get_mut(&ctx_id) {
                Some(c) => (c.pending_ring.drain().map(|(_, p)| (ctx_id, p)).collect(), Some(c.is_render)),
                None => (Vec::new(), None),
            }
        };
        self.finish_parked_submits(parked);
        match is_render {
            Some(r) => self.waiter_for(ctx_id, r).flush_context(ctx_id),
            None => {
                self.render_waiter.flush_context(ctx_id);
                self.client_waiters[(ctx_id as usize) & 1].flush_context(ctx_id);
            }
        }
        let (unbounds, objs) = {
            let mut st = self.st();
            st.ctx
                .get_mut(&ctx_id)
                .filter(|c| !c.has_busy_work())
                .map(|c| (std::mem::take(&mut c.retired_unbounds), std::mem::take(&mut c.retired_objs)))
                .unwrap_or_default()
        };
        self.unbind_iova_ranges(&unbounds);
        drop(objs);
    }

    fn flush_everything(&self) {
        let parked: Vec<(u32, PendingSubmit)> = {
            let mut st = self.st();
            let mut out = Vec::new();
            for (&cid, c) in st.ctx.iter_mut() {
                for (_, p) in c.pending_ring.drain() {
                    out.push((cid, p));
                }
            }
            out
        };
        self.finish_parked_submits(parked);
        self.render_waiter.flush_all();
        self.client_waiters[0].flush_all();
        self.client_waiters[1].flush_all();
        let (unbounds, objs) = {
            let mut st = self.st();
            let mut u = Vec::new();
            let mut o = Vec::new();
            for c in st.ctx.values_mut() {
                if !c.has_busy_work() {
                    u.append(&mut c.retired_unbounds);
                    o.append(&mut c.retired_objs);
                }
            }
            (u, o)
        };
        self.unbind_iova_ranges(&unbounds);
        drop(objs);
    }

    // ---- MSM CCMD handlers -------------------------------------------------------------------------------------------
    fn msm_param(&self, c: &mut Context, param: u32) -> u64 {
        match param {
            MSM_PARAM_GPU_ID => u64::from(self.probe.gpu_id),
            MSM_PARAM_CHIP_ID => self.probe.capset_chip_id(),
            MSM_PARAM_GMEM_SIZE => u64::from(self.probe.gmem_size),
            MSM_PARAM_GMEM_BASE => self.probe.gmem_base,
            MSM_PARAM_VA_START => c.va_slice_base,
            MSM_PARAM_VA_SIZE => c.va_slice_size,
            MSM_PARAM_PRIORITIES => u64::from(MAX_PRIORITIES),
            MSM_PARAM_HIGHEST_BANK_BIT => u64::from(self.probe.highest_bank_bit),
            MSM_PARAM_UCHE_TRAP_BASE => self.probe.uche_trap_base,
            MSM_PARAM_FAULTS => {
                c.report_resets = true;
                u64::from(self.read_global_faults(c))
            }
            _ => 0,
        }
    }

    fn ccmd_ioctl_simple(&self, ctx_id: u32, req: &[u8], len: usize) -> Result<Option<Rsp>, Errno> {
        let ioctl_cmd = le::u32(req, 16);
        let payload_len = ((ioctl_cmd >> 16) & 0x3fff) as usize;
        let req_len = 20usize.checked_add(payload_len).ok_or(Errno(libc::EINVAL))?;
        if len != req_len || payload_len > MAX_IOCTL_PAYLOAD {
            err!(self, "gpu: kgsl-vbo: context {ctx_id}: invalid IOCTL_SIMPLE len {len} != {req_len}");
            return Err(Errno(libc::EINVAL));
        }

        let has_out = (ioctl_cmd & IOC_OUT) != 0;
        let rsp_len = 8 + if has_out { payload_len } else { 0 };
        let mut payload = vec![0u8; payload_len];
        payload.copy_from_slice(&req[20..20 + payload_len]);

        let nr = ioctl_cmd & 0xff;
        let iocnr = nr.checked_sub(DRM_COMMAND_BASE);

        match iocnr {
            Some(DRM_MSM_GET_PARAM) => {
                let mut st = self.st();
                let c = st.ctx.get_mut(&ctx_id).ok_or(Errno(libc::EINVAL))?;
                let mut rsp = self.rsp(c, req, rsp_len)?;
                if payload_len < 24 {
                    rsp.set_ret(-libc::EINVAL);
                } else {
                    let param = le::u32(&payload, 4);
                    let val = self.msm_param(c, param);
                    le::put_u64(&mut payload, 8, val);
                    rsp.set_ret(0);
                    if has_out {
                        rsp.0[8..8 + payload_len].copy_from_slice(&payload);
                    }
                }
                Ok(Some(rsp))
            }
            Some(DRM_MSM_SET_PARAM) => {
                let st = self.st();
                let c = st.ctx.get(&ctx_id).ok_or(Errno(libc::EINVAL))?;
                let mut rsp = self.rsp(c, req, rsp_len)?;
                rsp.set_ret(0);
                if has_out {
                    rsp.0[8..8 + payload_len].copy_from_slice(&payload);
                }
                Ok(Some(rsp))
            }
            Some(DRM_MSM_SUBMITQUEUE_NEW) => {
                if payload_len < 12 {
                    let st = self.st();
                    let c = st.ctx.get(&ctx_id).ok_or(Errno(libc::EINVAL))?;
                    let mut rsp = self.rsp(c, req, rsp_len)?;
                    rsp.set_ret(-libc::EINVAL);
                    return Ok(Some(rsp));
                }
                let flags = KGSL_CONTEXT_SAVE_GMEM
                    | KGSL_CONTEXT_NO_GMEM_ALLOC
                    | KGSL_CONTEXT_PREAMBLE
                    | KGSL_CONTEXT_USER_GENERATED_TS;
                let created = self.dev.drawctxt_create(flags);

                let mut st = self.st();
                let c = st.ctx.get_mut(&ctx_id).ok_or(Errno(libc::EINVAL))?;
                let mut rsp = self.rsp(c, req, rsp_len)?;
                match created {
                    Ok(drawctxt_id) => {
                        c.queues.insert(drawctxt_id, MAX_PRIORITIES);
                        le::put_u32(&mut payload, 8, drawctxt_id);
                        rsp.set_ret(0);
                    }
                    Err(e) => {
                        err!(self, "gpu: kgsl-vbo: context {ctx_id}: DRAWCTXT_CREATE failed: {e}");
                        rsp.set_ret(-e.0);
                    }
                }
                if has_out {
                    rsp.0[8..8 + payload_len].copy_from_slice(&payload);
                }
                Ok(Some(rsp))
            }
            Some(DRM_MSM_SUBMITQUEUE_CLOSE) => {
                if payload_len < 4 {
                    let st = self.st();
                    let c = st.ctx.get(&ctx_id).ok_or(Errno(libc::EINVAL))?;
                    let mut rsp = self.rsp(c, req, rsp_len)?;
                    rsp.set_ret(-libc::EINVAL);
                    return Ok(Some(rsp));
                }
                let drawctxt_id = le::u32(&payload, 0);
                self.flush_ctx(ctx_id);
                let removed = {
                    let mut st = self.st();
                    let c = st.ctx.get_mut(&ctx_id).ok_or(Errno(libc::EINVAL))?;
                    c.retired_ts.remove(&drawctxt_id);
                    c.queues.remove(&drawctxt_id).is_some()
                };
                if removed {
                    self.dev.drawctxt_destroy(drawctxt_id);
                }
                let st = self.st();
                let c = st.ctx.get(&ctx_id).ok_or(Errno(libc::EINVAL))?;
                let mut rsp = self.rsp(c, req, rsp_len)?;
                rsp.set_ret(0);
                if has_out {
                    rsp.0[8..8 + payload_len].copy_from_slice(&payload);
                }
                Ok(Some(rsp))
            }
            _ => {
                err!(self, "gpu: kgsl-vbo: context {ctx_id}: unsupported IOCTL_SIMPLE 0x{ioctl_cmd:08x}");
                let st = self.st();
                let c = st.ctx.get(&ctx_id).ok_or(Errno(libc::EINVAL))?;
                let mut rsp = self.rsp(c, req, rsp_len)?;
                rsp.set_ret(-libc::EINVAL);
                Ok(Some(rsp))
            }
        }
    }

    fn ccmd_gem_new(&self, ctx_id: u32, req: &[u8]) -> Result<Option<Rsp>, Errno> {
        let iova = le::u64(req, 16);
        let size = le::u64(req, 24);
        let flags = le::u32(req, 32);
        let blob_id = le::u32(req, 36);

        let mut st = self.st();
        let c = st.ctx.get_mut(&ctx_id).ok_or(Errno(libc::EINVAL))?;
        let Some(alloc_size) = align_up_page(size).filter(|&s| s > 0) else {
            self.bump_async_error(c);
            return Err(Errno(libc::EINVAL));
        };
        if blob_id == 0 || c.pending_gems.contains_key(&blob_id) || c.pending_gems.len() >= PENDING_MAX {
            err!(self, "gpu: kgsl-vbo: context {ctx_id}: invalid GEM_NEW blob_id={blob_id}");
            self.bump_async_error(c);
            return Err(Errno(libc::EINVAL));
        }
        c.pending_gems.insert(blob_id, PendingGem { iova, size, alloc_size, flags: flags & !MSM_BO_GUEST_ALLOC });
        Ok(None)
    }

    fn ccmd_gem_set_iova(&self, ctx_id: u32, req: &[u8]) -> Result<Option<Rsp>, Errno> {
        let iova = le::u64(req, 16);
        let res_id = le::u32(req, 24);

        enum Plan {
            Noop,
            Unbind(Vec<(u64, u64)>),
            Bind { obj: Arc<KgslObj>, unbind_old: Vec<(u64, u64)> },
        }

        let plan = {
            let mut st = self.st();
            let c = st.ctx.get_mut(&ctx_id).ok_or(Errno(libc::EINVAL))?;
            let busy = c.has_busy_work();
            let (slice_base, slice_size) = (c.va_slice_base, c.va_slice_size);
            let Some(bo) = c.objects.get_mut(&res_id) else {
                err!(
                    self,
                    "gpu: kgsl-vbo: context {ctx_id} ({}): GEM_SET_IOVA unknown res_id={res_id} (ignored)",
                    c.name
                );
                return Ok(None);
            };
            if iova == 0 {
                let old_iova = std::mem::take(&mut bo.iova);
                if old_iova == 0 {
                    Plan::Noop
                } else if busy {
                    c.retired_unbounds.push((old_iova, bo.alloc_size));
                    c.retired_objs.push(bo.obj.clone());
                    Plan::Noop
                } else {
                    Plan::Unbind(vec![(old_iova, bo.alloc_size)])
                }
            } else if bo.iova == iova {
                Plan::Noop
            } else if !iova_in_range(slice_base, slice_size, iova, bo.alloc_size) {
                err!(
                    self,
                    "gpu: kgsl-vbo: context {ctx_id}: GEM_SET_IOVA res_id={res_id} iova=0x{iova:x}+0x{:x} outside slice [0x{slice_base:x}, +0x{slice_size:x})",
                    bo.alloc_size
                );
                self.bump_async_error(c);
                return Ok(None);
            } else {
                let old_iova = std::mem::take(&mut bo.iova);
                let mut unbind_old = Vec::new();
                if old_iova != 0 {
                    if busy {
                        c.retired_unbounds.push((old_iova, bo.alloc_size));
                        c.retired_objs.push(bo.obj.clone());
                    } else {
                        unbind_old.push((old_iova, bo.alloc_size));
                    }
                }
                Plan::Bind { obj: bo.obj.clone(), unbind_old }
            }
        };

        match plan {
            Plan::Noop => Ok(None),
            Plan::Unbind(u) => {
                self.unbind_iova_ranges(&u);
                Ok(None)
            }
            Plan::Bind { obj, unbind_old } => {
                self.unbind_iova_ranges(&unbind_old);
                match self.bind_bo_at(ctx_id, res_id, iova, &obj) {
                    Ok(()) => {
                        let mut st = self.st();
                        if let Some(bo) = st.ctx.get_mut(&ctx_id).and_then(|c| c.objects.get_mut(&res_id)) {
                            bo.iova = iova;
                        }
                    }
                    Err(e) => {
                        err!(
                            self,
                            "gpu: kgsl-vbo: context {ctx_id}: GEM_SET_IOVA res_id={res_id} iova=0x{iova:x} bind failed: {e}"
                        );
                        let st = self.st();
                        if let Some(c) = st.ctx.get(&ctx_id) {
                            self.bump_async_error(c);
                        }
                    }
                }
                Ok(None)
            }
        }
    }

    fn ccmd_gem_cpu_prep(&self, ctx_id: u32, req: &[u8]) -> Result<Option<Rsp>, Errno> {
        let op = le::u32(req, 20);
        let st = self.st();
        let c = st.ctx.get(&ctx_id).ok_or(Errno(libc::EINVAL))?;
        let mut rsp = self.rsp(c, req, 8)?;
        if (op & MSM_PREP_NOSYNC) == 0 && c.has_busy_work() {
            rsp.set_ret(-libc::EBUSY);
        } else {
            rsp.set_ret(0);
        }
        Ok(Some(rsp))
    }

    fn ccmd_gem_upload(&self, ctx_id: u32, req: &[u8], len: usize) -> Result<Option<Rsp>, Errno> {
        let res_id = le::u32(req, 16);
        let pad = le::u32(req, 20);
        let off = u64::from(le::u32(req, 24));
        let upload_len = le::u32(req, 28) as usize;
        if pad != 0 || upload_len > len.saturating_sub(32) {
            return Err(Errno(libc::EINVAL));
        }

        let entries = {
            let st = self.st();
            let c = st.ctx.get(&ctx_id).ok_or(Errno(libc::EINVAL))?;
            let bo = c.objects.get(&res_id).ok_or(Errno(libc::ENOENT))?;
            if off.checked_add(upload_len as u64).is_none_or(|end| end > bo.size.max(bo.alloc_size)) {
                return Err(Errno(libc::EFAULT));
            }
            match st.res.get(&res_id).map(|r| &r.kind) {
                Some(ResKind::Guest { entries, .. }) => Some(entries.clone()),
                _ => None,
            }
        };

        // Zero-copy IO-coherent backing: writing directly to guest RAM is immediately visible to the GPU.
        if let Some(entries) = entries {
            write_guest_entries(&entries, self.ram_host, self.ram_phys, self.ram_size, off, &req[32..32 + upload_len]);
        }
        Ok(None)
    }

    fn ccmd_gem_submit(&self, ctx_id: u32, req: &[u8], len: usize) -> Result<Option<Rsp>, Errno> {
        let queue_id = le::u32(req, 20);
        let nr_bos = le::u32(req, 24) as usize;
        let nr_cmds = le::u32(req, 28) as usize;
        let fence = le::u32(req, 32);

        let bos_bytes = nr_bos.checked_mul(16).ok_or(Errno(libc::ENOSPC))?;
        let cmds_bytes = nr_cmds.checked_mul(32).ok_or(Errno(libc::ENOSPC))?;
        let need = 36usize.checked_add(bos_bytes).and_then(|v| v.checked_add(cmds_bytes)).ok_or(Errno(libc::ENOSPC))?;
        if need > len {
            err!(self, "gpu: kgsl-vbo: context {ctx_id}: GEM_SUBMIT out of bounds (bos={nr_bos}, cmds={nr_cmds})");
            return Err(Errno(libc::ENOSPC));
        }
        if nr_cmds == 0 {
            return Ok(None);
        }

        let bos_off = 36;
        let cmds_off = 36 + bos_bytes;

        let (ring_idx, report_resets, kcmds, keep_alive) = {
            let st = self.st();
            let c = st.ctx.get(&ctx_id).ok_or(Errno(libc::EINVAL))?;
            let Some(&ring_idx) = c.queues.get(&queue_id) else {
                err!(self, "gpu: kgsl-vbo: context {ctx_id}: unknown submitqueue {queue_id}");
                return Err(Errno(libc::EINVAL));
            };

            let mut kcmds = Vec::with_capacity(nr_cmds);
            for i in 0..nr_cmds {
                let off = cmds_off + i * 32;
                let cmd_type = le::u32(req, off);
                if cmd_type != MSM_SUBMIT_CMD_BUF && cmd_type != MSM_SUBMIT_CMD_IB_TARGET_BUF {
                    continue;
                }
                let submit_idx = le::u32(req, off + 4) as usize;
                let submit_offset = le::u32(req, off + 8);
                let cmd_size = le::u32(req, off + 12);
                if submit_idx >= nr_bos {
                    err!(self, "gpu: kgsl-vbo: context {ctx_id}: submit_idx {submit_idx} >= nr_bos {nr_bos}");
                    return Err(Errno(libc::EINVAL));
                }
                let res_id = le::u32(req, bos_off + submit_idx * 16 + 4);
                let Some(bo) = c.objects.get(&res_id) else {
                    err!(self, "gpu: kgsl-vbo: context {ctx_id}: cmd bo res_id={res_id} missing");
                    return Err(Errno(libc::EINVAL));
                };
                if bo.iova == 0 {
                    err!(self, "gpu: kgsl-vbo: context {ctx_id}: cmd bo res_id={res_id} unbound");
                    return Err(Errno(libc::EINVAL));
                }
                if u64::from(submit_offset) > bo.alloc_size
                    || u64::from(cmd_size) > bo.alloc_size - u64::from(submit_offset)
                {
                    err!(
                        self,
                        "gpu: kgsl-vbo: context {ctx_id}: submit range out of bounds res_id={res_id} off=0x{submit_offset:x} sz=0x{cmd_size:x}"
                    );
                    return Err(Errno(libc::EINVAL));
                }
                let gpuaddr = bo.iova + u64::from(submit_offset);
                kcmds.push(CmdIb {
                    id: self.vbo_id,
                    gpuaddr,
                    size: u64::from(cmd_size),
                    offset: gpuaddr - self.vbo_base,
                    flags: KGSL_CMDLIST_IB,
                });
            }
            if kcmds.is_empty() {
                return Ok(None);
            }
            let keep_alive: Vec<Arc<KgslObj>> =
                c.objects.values().filter(|bo| bo.iova != 0).map(|bo| bo.obj.clone()).collect();
            (ring_idx, c.report_resets, kcmds, keep_alive)
        };

        if report_resets {
            if let Ok(status) = self.dev.reset_stat(queue_id) {
                if status != KGSL_CTX_STAT_NO_ERROR && status != KGSL_CTX_STAT_INNOCENT_CONTEXT_RESET_EXT {
                    let st = self.st();
                    if let Some(c) = st.ctx.get(&ctx_id) {
                        let count = self.bump_global_faults(c);
                        let blame =
                            if status == KGSL_CTX_STAT_GUILTY_CONTEXT_RESET_EXT { "guilty" } else { "involved" };
                        err!(
                            self,
                            "gpu: kgsl-vbo: queue {queue_id}: GPU reset with context {ctx_id} {blame} (fault {count})"
                        );
                    }
                }
            }
        }

        // Hardware IO-coherent zero-copy: flush CPU store buffer visibility via release fence and submit straight to KGSL.
        std::sync::atomic::fence(Ordering::SeqCst);
        let kgsl_ts = fence.wrapping_add(1);
        if let Err(e) = self.dev.gpu_command(queue_id, kgsl_ts, &kcmds) {
            err!(self, "gpu: kgsl-vbo: context {ctx_id}: GPU_COMMAND failed: {e}");
            let st = self.st();
            if let Some(c) = st.ctx.get(&ctx_id) {
                self.bump_async_error(c);
            }
            return Ok(None);
        }

        let mut st = self.st();
        st.submits_period += 1;
        if let Some(c) = st.ctx.get_mut(&ctx_id) {
            c.pending_ring.insert(ring_idx, PendingSubmit { drawctxt_id: queue_id, kgsl_ts, keep_alive });
        }
        Ok(None)
    }

    fn ccmd_submitqueue_query(&self, ctx_id: u32, req: &[u8]) -> Result<Option<Rsp>, Errno> {
        let param = le::u32(req, 20);
        let req_len = (le::u32(req, 24) as usize).min(MAX_QUERY_LEN);

        let st = self.st();
        let c = st.ctx.get(&ctx_id).ok_or(Errno(libc::EINVAL))?;
        let mut rsp = self.rsp(c, req, 12 + req_len)?;
        rsp.set_ret(0);
        if param == MSM_SUBMITQUEUE_PARAM_FAULTS && req_len >= 4 {
            let faults = self.read_global_faults(c);
            le::put_u32(&mut rsp.0, 8, 4);
            le::put_u32(&mut rsp.0, 12, faults);
        } else {
            le::put_u32(&mut rsp.0, 8, 0);
        }
        Ok(Some(rsp))
    }

    fn ccmd_wait_fence(&self, ctx_id: u32, req: &[u8]) -> Result<Option<Rsp>, Errno> {
        let queue_id = le::u32(req, 16);
        let fence = le::u32(req, 20);
        let kgsl_ts = fence.wrapping_add(1);

        let already_retired = {
            let st = self.st();
            let c = st.ctx.get(&ctx_id).ok_or(Errno(libc::EINVAL))?;
            c.ts_retired(queue_id, kgsl_ts)
        };

        let ret = if already_retired {
            0
        } else {
            match self.dev.wait_timestamp(queue_id, kgsl_ts, 0) {
                Ok(()) => 0,
                Err(e) => -e.0,
            }
        };

        let st = self.st();
        let c = st.ctx.get(&ctx_id).ok_or(Errno(libc::EINVAL))?;
        let mut rsp = self.rsp(c, req, 8)?;
        rsp.set_ret(ret);
        Ok(Some(rsp))
    }

    fn dispatch(&self, ctx_id: u32, cmd: u32, req: &[u8], len: usize) -> Result<Option<Rsp>, Errno> {
        match cmd {
            MSM_CCMD_NOP | MSM_CCMD_SET_DEBUGINFO | MSM_CCMD_GEM_SET_NAME => Ok(None),
            MSM_CCMD_IOCTL_SIMPLE => self.ccmd_ioctl_simple(ctx_id, req, len),
            MSM_CCMD_GEM_NEW => self.ccmd_gem_new(ctx_id, req),
            MSM_CCMD_GEM_SET_IOVA => self.ccmd_gem_set_iova(ctx_id, req),
            MSM_CCMD_GEM_CPU_PREP => self.ccmd_gem_cpu_prep(ctx_id, req),
            MSM_CCMD_GEM_SUBMIT => self.ccmd_gem_submit(ctx_id, req, len),
            MSM_CCMD_GEM_UPLOAD => self.ccmd_gem_upload(ctx_id, req, len),
            MSM_CCMD_SUBMITQUEUE_QUERY => self.ccmd_submitqueue_query(ctx_id, req),
            MSM_CCMD_WAIT_FENCE => self.ccmd_wait_fence(ctx_id, req),
            _ => Err(Errno(libc::EINVAL)),
        }
    }

    fn report(&self, now: u64) {
        let mut st = self.st();
        if st.since == 0 {
            st.since = now;
            return;
        }
        if now.saturating_sub(st.since) < 10_000_000 {
            return;
        }
        let secs = (now - st.since) / 1_000_000;
        let rf = self.render_waiter.figures();
        let r_retired = rf.retired.load(Ordering::Relaxed);
        let r_sum = rf.sum_us.swap(0, Ordering::Relaxed);
        let r_max = rf.max_us.swap(0, Ordering::Relaxed);
        let r_gpu = rf.gpu_us.swap(0, Ordering::Relaxed);
        let r_n = r_retired.saturating_sub(st.render_retired_said);

        let mut c_retired = 0u64;
        let mut c_sum = 0u64;
        let mut c_max = 0u64;
        let mut c_gpu = 0u64;
        let mut not_retired = rf.not_retired.load(Ordering::Relaxed);
        for w in &self.client_waiters {
            let f = w.figures();
            c_retired += f.retired.load(Ordering::Relaxed);
            c_sum += f.sum_us.swap(0, Ordering::Relaxed);
            c_max = c_max.max(f.max_us.swap(0, Ordering::Relaxed));
            c_gpu += f.gpu_us.swap(0, Ordering::Relaxed);
            not_retired += f.not_retired.load(Ordering::Relaxed);
        }
        let c_n = c_retired.saturating_sub(st.client_retired_said);
        let fences_n = r_n + c_n;
        let sum_us = r_sum + c_sum;
        let max_us = r_max.max(c_max);
        let gpu_us = r_gpu + c_gpu;

        let submits = std::mem::take(&mut st.submits_period);
        let imports = self.telemetry.imports.swap(0, Ordering::Relaxed);
        let scattered = self.telemetry.imports_scattered.swap(0, Ordering::Relaxed);
        let binds = self.telemetry.binds.swap(0, Ordering::Relaxed);
        let unbinds = self.telemetry.unbinds.swap(0, Ordering::Relaxed);
        let live_mib = self.live_bytes.load(Ordering::Relaxed) >> 20;
        let errors = self.errors.load(Ordering::Relaxed);
        let units_live = st.units_live;
        let units_total = st.units_used.len();
        st.render_retired_said = r_retired;
        st.client_retired_said = c_retired;
        st.since = now;
        drop(st);

        if fences_n != 0 || submits != 0 {
            let mean_us = sum_us.checked_div(fences_n).unwrap_or(0);
            let gpu_mean = gpu_us.checked_div(fences_n).unwrap_or(0);
            let r_mean = r_sum.checked_div(r_n).unwrap_or(0);
            let r_gpu_mean = r_gpu.checked_div(r_n).unwrap_or(0);
            (self.log)(
                1,
                &format!(
                    "gpu: {secs} s host: kgsl-vbo fences {fences_n} (render {r_n} mean {r_mean} us / gpu {r_gpu_mean} us, client {c_n}), \
                     all mean {mean_us} us max {max_us} us (gpu {gpu_mean} us); \
                     submits {submits}, zero-copy (imports {imports} ({scattered} scattered), binds {binds}, unbinds {unbinds}, \
                     imported {live_mib} MiB guest RAM, VA {units_live}/{units_total} GiB, not retired {not_retired}, errors {errors})"
                ),
            );
        }
    }
}

impl Gpu3d for KgslVbo {
    fn capset_count(&self) -> u32 {
        1
    }

    fn capset_info(&self, index: u32) -> Option<(u32, u32, u32)> {
        (index == 0).then_some((gpu3d::CAPSET_DRM, 0, CAPSET_SIZE as u32))
    }

    fn capset(&self, id: u32, _version: u32, out: &mut [u8]) -> usize {
        if id != gpu3d::CAPSET_DRM || out.len() < self.capset.len() {
            return 0;
        }
        out[..self.capset.len()].copy_from_slice(&self.capset);
        self.capset.len()
    }

    fn ctx_create(&self, ctx_id: u32, capset: u32, name: &[u8]) -> Result<(), Errno> {
        if capset != gpu3d::CAPSET_DRM {
            return Err(Errno(libc::EINVAL));
        }
        let name = String::from_utf8_lossy(name).into_owned();
        let mut st = self.st();
        if st.ctx.contains_key(&ctx_id) {
            return Err(Errno(libc::EEXIST));
        }
        let want = units_for_context(&name, st.units_used.len());
        let (start, actual_units) = match st.claim_units(want) {
            Some(s) => (s, want),
            None if want > 1 => match st.claim_units(1) {
                Some(s) => (s, 1),
                None => {
                    err!(
                        self,
                        "gpu: kgsl-vbo: context {ctx_id} ({name}): out of VBO VA space ({}/{} GiB used)",
                        st.units_live,
                        st.units_used.len()
                    );
                    return Err(Errno(libc::ENOMEM));
                }
            },
            None => {
                err!(
                    self,
                    "gpu: kgsl-vbo: context {ctx_id} ({name}): out of VBO VA space ({}/{} GiB used)",
                    st.units_live,
                    st.units_used.len()
                );
                return Err(Errno(libc::ENOMEM));
            }
        };
        let va_slice_base = self.vbo_base + (start as u64) * VA_UNIT_BYTES;
        let va_slice_size = (actual_units as u64) * VA_UNIT_BYTES;

        st.context_lines += 1;
        let k = st.context_lines;
        if k <= 400 || k.is_multiple_of(100) {
            (self.log)(
                1,
                &format!(
                    "gpu: context {ctx_id} {name}: kgsl-vbo [0x{va_slice_base:x}, +{} GiB) ({}/{} GiB used)",
                    actual_units,
                    st.units_live,
                    st.units_used.len()
                ),
            );
        }

        let is_render = is_render_context(&name);
        st.ctx.insert(
            ctx_id,
            Context {
                name,
                is_render,
                va_unit_start: start,
                va_unit_count: actual_units,
                va_slice_base,
                va_slice_size,
                shmem: None,
                pending_gems: HashMap::new(),
                objects: HashMap::new(),
                queues: HashMap::new(),
                retired_ts: HashMap::new(),
                pending_ring: HashMap::new(),
                in_flight: 0,
                retired_unbounds: Vec::new(),
                retired_objs: Vec::new(),
                report_resets: false,
            },
        );
        Ok(())
    }

    fn ctx_destroy(&self, ctx_id: u32) {
        self.flush_ctx(ctx_id);

        let (gone, queues) = {
            let mut st = self.st();
            let Some(mut c) = st.ctx.remove(&ctx_id) else { return };
            let queues: Vec<u32> = c.queues.keys().copied().collect();
            c.queues.clear();
            (c, queues)
        };

        // Destroy draw contexts BEFORE unbinding the slice (matches drm2kgsl patch 0012).
        for drawctxt_id in queues {
            self.dev.drawctxt_destroy(drawctxt_id);
        }
        // Clear the entire context slice back to the zero page in one BIND_RANGES ioctl.
        self.unbind_iova_ranges(&[(gone.va_slice_base, gone.va_slice_size)]);
        let (start, count) = (gone.va_unit_start, gone.va_unit_count);
        drop(gone);
        self.st().release_units(start, count);
    }

    fn submit(&self, ctx_id: u32, commands: &[u8]) -> Result<(), Errno> {
        if !self.st().ctx.contains_key(&ctx_id) {
            return Err(Errno(libc::EINVAL));
        }
        let size = commands.len();
        let mut at = 0usize;
        while size - at >= HDR {
            let h = &commands[at..];
            let cmd = le::u32(h, 0);
            let len = le::u32(h, 4) as usize;
            let rsp_off = le::u32(h, 12);
            if len > size - at || len < HDR || !len.is_multiple_of(4) || !rsp_off.is_multiple_of(4) {
                err!(
                    self,
                    "gpu: kgsl-vbo: context {ctx_id}: invalid ccmd len {len} (rsp_off {rsp_off}) in {} left",
                    size - at
                );
                return Err(Errno(libc::EINVAL));
            }
            let Some(&need) = CCMD_REQ_SIZE.get(cmd as usize).filter(|&&n| n != 0) else {
                err!(self, "gpu: kgsl-vbo: context {ctx_id}: unknown ccmd {cmd}");
                return Err(Errno(libc::EINVAL));
            };
            let mut req = vec![0u8; len.max(need)];
            req[..len].copy_from_slice(&h[..len]);

            match self.dispatch(ctx_id, cmd, &req, len) {
                Ok(rsp) => {
                    let st = self.st();
                    if let Some(c) = st.ctx.get(&ctx_id) {
                        self.respond(c, &req, rsp);
                    }
                }
                Err(e) => {
                    (self.log)(
                        2,
                        &format!("gpu: kgsl-vbo: context {ctx_id}: {} failed: {e}", CCMD_NAMES[cmd as usize]),
                    );
                    return Err(e);
                }
            }
            at += len;
        }
        if at != size {
            err!(self, "gpu: kgsl-vbo: context {ctx_id}: {} trailing bytes after last ccmd", size - at);
            return Err(Errno(libc::EINVAL));
        }
        self.report(now_us());
        Ok(())
    }

    fn submit_fence(&self, ctx_id: u32, ring: u32, fence: u64) -> Result<(), Errno> {
        if ring > MAX_PRIORITIES {
            return Err(Errno(libc::EINVAL));
        }
        let (action, is_render) = {
            let mut st = self.st();
            let c = st.ctx.get_mut(&ctx_id).ok_or(Errno(libc::EINVAL))?;
            let is_render = c.is_render;
            let action = if ring == 0 {
                None
            } else if let Some(pending) = c.pending_ring.remove(&ring) {
                c.in_flight += 1;
                Some(Some(pending))
            } else if c.in_flight > 0 {
                Some(None)
            } else {
                None
            };
            (action, is_render)
        };

        match action {
            None => {
                self.retire_now(ctx_id, ring, fence);
                Ok(())
            }
            Some(None) => {
                self.waiter_for(ctx_id, is_render).enqueue(WaitJob {
                    ctx_id,
                    ring_idx: ring,
                    virtio_fence: fence,
                    drawctxt_id: 0,
                    kgsl_ts: 0,
                    on_done: Box::new(|_| {}),
                });
                Ok(())
            }
            Some(Some(pending)) => {
                let st = self.st.clone();
                let bind_lock = self.bind_lock.clone();
                let dev = self.dev.clone();
                let vbo_id = self.vbo_id;
                let vbo_base = self.vbo_base;
                let vbo_size = self.vbo_size;
                let telemetry = self.telemetry.clone();
                let log = self.log;
                let PendingSubmit { drawctxt_id, kgsl_ts, keep_alive } = pending;

                let on_done = Box::new(move |retired: bool| {
                    if !retired {
                        let mut g = st.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        let older = g.ctx.get_mut(&ctx_id).map(|c| {
                            c.in_flight = c.in_flight.saturating_sub(1);
                            c.retired_unbounds.clear();
                            std::mem::take(&mut c.retired_objs)
                        });
                        for o in keep_alive.into_iter().chain(older.into_iter().flatten()) {
                            g.quarantine.insert(o.id, o);
                        }
                        let n = g.quarantine.len();
                        drop(g);
                        log(
                            0,
                            &format!(
                                "gpu: kgsl-vbo: context {ctx_id}: timestamp {kgsl_ts} of draw context {drawctxt_id} not retired ({n} objects quarantined)"
                            ),
                        );
                        return;
                    }
                    // Hold `bind_lock` across taking `retired_unbounds` and issuing `UNBIND` so a concurrent
                    // `bind_bo_at` cannot bind a new BO at the same VA before our `UNBIND` completes.
                    let _bg = bind_lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    let (unbounds, retired_objs) = {
                        let mut g = st.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        if let Some(c) = g.ctx.get_mut(&ctx_id) {
                            c.note_retired(drawctxt_id, kgsl_ts);
                            c.in_flight = c.in_flight.saturating_sub(1);
                            if !c.has_busy_work() {
                                let raw = std::mem::take(&mut c.retired_unbounds);
                                // Never unbind a VA range that is currently occupied by a live BO.
                                let safe: Vec<(u64, u64)> = raw
                                    .into_iter()
                                    .filter(|&(iova, len)| {
                                        !c.objects
                                            .values()
                                            .any(|bo| bo.iova != 0 && ranges_overlap(bo.iova, bo.alloc_size, iova, len))
                                    })
                                    .collect();
                                (safe, std::mem::take(&mut c.retired_objs))
                            } else {
                                (Vec::new(), Vec::new())
                            }
                        } else {
                            (Vec::new(), Vec::new())
                        }
                    };
                    if !unbounds.is_empty() {
                        let reqs: Vec<VboBindRange> = unbounds
                            .iter()
                            .filter(|&&(iova, len)| {
                                len > 0 && iova >= vbo_base && iova - vbo_base <= vbo_size.saturating_sub(len)
                            })
                            .map(|&(iova, len)| VboBindRange {
                                child_offset: 0,
                                target_offset: iova - vbo_base,
                                length: len,
                                child_id: 0,
                                op: KGSL_GPUMEM_RANGE_OP_UNBIND,
                            })
                            .collect();
                        if !reqs.is_empty() && dev.bind_ranges(vbo_id, &reqs).is_ok() {
                            telemetry.unbinds.fetch_add(reqs.len() as u64, Ordering::Relaxed);
                        }
                    }
                    drop(_bg);
                    drop(retired_objs);
                    drop(keep_alive);
                });

                self.waiter_for(ctx_id, is_render).enqueue(WaitJob {
                    ctx_id,
                    ring_idx: ring,
                    virtio_fence: fence,
                    drawctxt_id,
                    kgsl_ts,
                    on_done,
                });
                Ok(())
            }
        }
    }

    fn create_blob(
        &self,
        ctx_id: u32,
        res: u32,
        blob_mem: u32,
        flags: u32,
        blob_id: u64,
        size: u64,
        entries: &[Entry],
    ) -> Result<(), Errno> {
        if res == 0 {
            return Err(Errno(libc::EINVAL));
        }

        match blob_mem {
            gpu3d::BLOB_HOST3D => {
                let mut st = self.st();
                if st.res.contains_key(&res) {
                    return Err(Errno(libc::EINVAL));
                }
                let State { ctx, res: res_map, pool, .. } = &mut *st;
                let c = ctx.get_mut(&ctx_id).ok_or(Errno(libc::EINVAL))?;
                if blob_id != 0
                    || flags != gpu3d::BLOB_FLAG_MAPPABLE
                    || c.shmem.is_some()
                    || size < SHMEM_HDR_SIZE as u64
                    || size > u32::MAX as u64
                {
                    err!(
                        self,
                        "gpu: kgsl-vbo: context {ctx_id}: shmem blob {res} refused (blob_id={blob_id}, flags=0x{flags:x}, size={size})"
                    );
                    return Err(Errno(libc::EINVAL));
                }
                let Some(off) = pool.alloc(size) else { return Err(Errno(libc::ENOMEM)) };
                self.pool_zero(off, size as usize);
                let mut hdr = [0u8; SHMEM_HDR_SIZE];
                le::put_u32(&mut hdr, SHMEM_RSP_MEM_OFFSET, SHMEM_HDR_SIZE as u32);
                self.pool_write(off, &hdr);
                c.shmem = Some((res, off, size));
                res_map.insert(res, Resource { kind: ResKind::Shmem { off, size }, size, alloc_size: size });
                Ok(())
            }
            gpu3d::BLOB_HOST3D_GUEST => {
                if blob_id == 0 || blob_id > u32::MAX as u64 {
                    return Err(Errno(libc::EINVAL));
                }
                let alloc_size = align_up_page(size).ok_or(Errno(libc::EINVAL))?;
                let gem = {
                    let mut st = self.st();
                    if st.res.contains_key(&res) {
                        return Err(Errno(libc::EINVAL));
                    }
                    let c = st.ctx.get_mut(&ctx_id).ok_or(Errno(libc::EINVAL))?;
                    let Some(g) = c.pending_gems.get(&(blob_id as u32)).copied() else {
                        err!(self, "gpu: kgsl-vbo: context {ctx_id}: blob {res} has no GEM_NEW for blob_id={blob_id}");
                        return Err(Errno(libc::ENOENT));
                    };
                    if g.alloc_size != alloc_size {
                        err!(
                            self,
                            "gpu: kgsl-vbo: context {ctx_id}: blob {res} size 0x{alloc_size:x} != GEM_NEW 0x{:x}",
                            g.alloc_size
                        );
                        return Err(Errno(libc::EINVAL));
                    }
                    if g.iova != 0 && !c.iova_in_slice(g.iova, alloc_size) {
                        err!(
                            self,
                            "gpu: kgsl-vbo: context {ctx_id}: blob {res} iova 0x{:x}+0x{alloc_size:x} outside slice [0x{:x}, +0x{:x})",
                            g.iova,
                            c.va_slice_base,
                            c.va_slice_size
                        );
                        self.bump_async_error(c);
                        return Err(Errno(libc::EINVAL));
                    }
                    c.pending_gems.remove(&(blob_id as u32));
                    g
                };

                let gpu_readonly = (gem.flags & MSM_BO_GPU_READONLY) != 0;
                let obj = self.import_guest_entries(entries, alloc_size, gpu_readonly)?;
                if gem.iova != 0 {
                    if let Err(e) = self.bind_bo_at(ctx_id, res, gem.iova, &obj) {
                        err!(self, "gpu: kgsl-vbo: context {ctx_id}: blob {res} bind at 0x{:x} failed: {e}", gem.iova);
                        let st = self.st();
                        if let Some(c) = st.ctx.get(&ctx_id) {
                            self.bump_async_error(c);
                        }
                        return Err(e);
                    }
                }

                let mut st = self.st();
                if st.res.contains_key(&res) || !st.ctx.contains_key(&ctx_id) {
                    drop(st);
                    if gem.iova != 0 {
                        self.unbind_iova_ranges(&[(gem.iova, alloc_size)]);
                    }
                    return Err(Errno(libc::EINVAL));
                }
                st.res.insert(
                    res,
                    Resource {
                        kind: ResKind::Guest { entries: Arc::from(entries), obj: Some(obj.clone()) },
                        size: gem.size,
                        alloc_size,
                    },
                );
                if let Some(c) = st.ctx.get_mut(&ctx_id) {
                    c.objects.insert(res, CtxBo { size: gem.size, alloc_size, iova: gem.iova, obj });
                }
                Ok(())
            }
            gpu3d::BLOB_GUEST => {
                // Validate entries now; import lazily on first 3D attach so 2D-only scanouts don't touch KGSL.
                let total_bytes: u64 = entries
                    .iter()
                    .try_fold(0u64, |acc, e| acc.checked_add(u64::from(e.length)))
                    .ok_or(Errno(libc::EINVAL))?;
                let alloc_size = align_up_page(size.max(total_bytes)).ok_or(Errno(libc::EINVAL))?;
                coalesce_entries(self.ram_phys, self.ram_size, alloc_size, entries)?;
                let mut st = self.st();
                if st.res.contains_key(&res) {
                    return Err(Errno(libc::EINVAL));
                }
                st.res.insert(
                    res,
                    Resource { kind: ResKind::Guest { entries: Arc::from(entries), obj: None }, size, alloc_size },
                );
                Ok(())
            }
            _ => Err(Errno(libc::EINVAL)),
        }
    }

    fn map_blob(&self, res: u32) -> Result<(u64, u32), Errno> {
        match self.st().res.get(&res).map(|r| &r.kind) {
            Some(ResKind::Shmem { off, .. }) => Ok((*off, gpu3d::MAP_CACHE_CACHED)),
            _ => Err(Errno(libc::EINVAL)),
        }
    }

    fn attach(&self, ctx_id: u32, res: u32, on: bool) -> Result<(), Errno> {
        if !on {
            let (unbind_now, drop_obj) = {
                let mut st = self.st();
                let Some(c) = st.ctx.get_mut(&ctx_id) else { return Err(Errno(libc::EINVAL)) };
                if let Some(bo) = c.objects.remove(&res) {
                    if bo.iova != 0 {
                        if c.has_busy_work() {
                            c.retired_unbounds.push((bo.iova, bo.alloc_size));
                            c.retired_objs.push(bo.obj);
                            (Vec::new(), None)
                        } else {
                            (vec![(bo.iova, bo.alloc_size)], Some(bo.obj))
                        }
                    } else {
                        (Vec::new(), Some(bo.obj))
                    }
                } else {
                    (Vec::new(), None)
                }
            };
            self.unbind_iova_ranges(&unbind_now);
            drop(drop_obj);
            return Ok(());
        }

        // Attach: reuse cached `KgslObj` if already imported, else import outside `self.st`.
        let need_import = {
            let mut st = self.st();
            let State { ctx, res: res_map, .. } = &mut *st;
            let (Some(c), Some(r)) = (ctx.get_mut(&ctx_id), res_map.get(&res)) else {
                return Err(Errno(libc::EINVAL));
            };
            let ResKind::Guest { entries, obj } = &r.kind else {
                return Ok(());
            };
            if c.objects.contains_key(&res) {
                return Ok(());
            }
            match obj {
                Some(existing) => {
                    c.objects
                        .insert(res, CtxBo { size: r.size, alloc_size: r.alloc_size, iova: 0, obj: existing.clone() });
                    None
                }
                None => Some((entries.clone(), r.size, r.alloc_size)),
            }
        };

        if let Some((entries, size, alloc_size)) = need_import {
            let imported = self.import_guest_entries(&entries, alloc_size, false)?;
            let mut st = self.st();
            let State { ctx, res: res_map, .. } = &mut *st;
            let (Some(c), Some(r)) = (ctx.get_mut(&ctx_id), res_map.get_mut(&res)) else {
                return Err(Errno(libc::EINVAL));
            };
            let shared = match &mut r.kind {
                ResKind::Guest { obj, .. } => obj.get_or_insert(imported).clone(),
                ResKind::Shmem { .. } => return Ok(()),
            };
            c.objects.entry(res).or_insert(CtxBo { size, alloc_size, iova: 0, obj: shared });
        }
        Ok(())
    }

    fn unref(&self, res: u32) {
        let (unbind_now, drop_objs) = {
            let mut st = self.st();
            let Some(r) = st.res.remove(&res) else { return };
            let mut unbind_now = Vec::new();
            let mut drop_objs = Vec::new();
            for c in st.ctx.values_mut() {
                if let Some(bo) = c.objects.remove(&res) {
                    if bo.iova != 0 {
                        if c.has_busy_work() {
                            c.retired_unbounds.push((bo.iova, bo.alloc_size));
                            c.retired_objs.push(bo.obj);
                        } else {
                            unbind_now.push((bo.iova, bo.alloc_size));
                            drop_objs.push(bo.obj);
                        }
                    } else {
                        drop_objs.push(bo.obj);
                    }
                }
                if c.shmem.is_some_and(|(s, _, _)| s == res) {
                    c.shmem = None;
                }
            }
            if let ResKind::Shmem { off, size } = r.kind {
                st.pool.release(off, size);
            } else if let ResKind::Guest { obj: Some(o), .. } = r.kind {
                drop_objs.push(o);
            }
            (unbind_now, drop_objs)
        };
        self.unbind_iova_ranges(&unbind_now);
        drop(drop_objs);
    }

    fn set_retire(&self, retire: Retire) {
        *self.retire.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(retire.clone());
        self.render_waiter.set_retire(retire.clone());
        self.client_waiters[0].set_retire(retire.clone());
        self.client_waiters[1].set_retire(retire);
    }

    fn shutdown(&self) {
        quiesce();
    }
}

impl Drop for KgslVbo {
    fn drop(&mut self) {
        quiesce();
        self.flush_everything();
        let (ctxs, queues): (Vec<Context>, Vec<u32>) = {
            let mut st = self.st();
            let mut ctxs = Vec::new();
            let mut queues = Vec::new();
            for (_, mut c) in st.ctx.drain() {
                queues.extend(c.queues.keys().copied());
                c.queues.clear();
                ctxs.push(c);
            }
            (ctxs, queues)
        };
        for drawctxt_id in queues {
            self.dev.drawctxt_destroy(drawctxt_id);
        }
        self.unbind_iova_ranges(&[(self.vbo_base, self.vbo_size)]);
        drop(ctxs);
        self.st().res.clear();
        self.st().quarantine.clear();
        if self.vbo_id != 0 {
            self.dev.free_gpuobj(self.vbo_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::AtomicU32 as StdAtomicU32;
    use std::sync::Condvar;

    const TEST_RAM_PHYS: u64 = 0x8000_0000;
    const TEST_RAM_SIZE: u64 = 16 << 20;
    const TEST_POOL_OFF: u64 = 8 << 20;
    const TEST_POOL_SIZE: u64 = 4 << 20;
    const TEST_VBO_BASE: u64 = 0x40_0000_0000;

    fn silent_log(_level: u8, _line: &str) {}

    struct MockVboKgsl {
        probe: ProbeInfo,
        keep_iocoherent: bool,
        next_id: StdAtomicU32,
        next_ctxt: StdAtomicU32,
        inner: Mutex<MockVboInner>,
        gate: Option<Arc<(Mutex<bool>, Condvar)>>,
        gate_ctxt: StdAtomicU32,
    }

    #[derive(Default)]
    struct MockVboInner {
        vbo_id: u32,
        vbo_size: u64,
        /// Imported objects: `id -> (virtaddr_snapshot_len, pages_len)`.
        imports: HashMap<u32, u64>,
        /// Bound ranges in VBO: `(target_offset, length, child_id)`.
        bindings: Vec<(u64, u64, u32)>,
        bind_calls: Vec<VboBindRange>,
        submits: Vec<(u32, u32, Vec<CmdIb>)>,
        drawctxts: Vec<u32>,
    }

    impl MockVboKgsl {
        fn new(keep_iocoherent: bool) -> Arc<Self> {
            Arc::new(Self {
                probe: ProbeInfo {
                    chip_id: 0x0606_0200,
                    raw_chip_id: 0x0606_0201,
                    gpu_id: 662,
                    gmem_size: 1024 << 10,
                    gmem_base: 0x0010_0000,
                    highest_bank_bit: 15,
                    uche_trap_base: 0x0001_ffff_ffff_f000,
                    va_start: 0,
                    va_size: 0,
                    use_writeback: true,
                    use_iocoherent: keep_iocoherent,
                },
                keep_iocoherent,
                next_id: StdAtomicU32::new(10),
                next_ctxt: StdAtomicU32::new(1),
                inner: Mutex::new(MockVboInner::default()),
                gate: None,
                gate_ctxt: StdAtomicU32::new(0),
            })
        }

        fn gated(gate: Arc<(Mutex<bool>, Condvar)>) -> Arc<Self> {
            let mut m = Self::new(true);
            Arc::get_mut(&mut m).unwrap().gate = Some(gate);
            m
        }
    }

    impl KgslDev for MockVboKgsl {
        fn probe(&self) -> Result<ProbeInfo, String> {
            Ok(self.probe)
        }
        fn probe_devinfo(&self) -> Result<ProbeInfo, String> {
            Ok(self.probe)
        }
        fn alloc_svm(&self, _size: u64, _flags: u32) -> Result<AllocResult, Errno> {
            Err(Errno(libc::ENOTSUP))
        }
        fn mmap_svm(&self, _id: u32, _iova: u64, _mmapsize: u64) -> Result<*mut u8, Errno> {
            Err(Errno(libc::ENOTSUP))
        }
        fn munmap_svm(&self, _ptr: *mut u8, _mmapsize: u64) {}
        fn gpuobj_gpuaddr(&self, _id: u32) -> Result<u64, Errno> {
            Err(Errno(libc::ENOTSUP))
        }
        fn free_id(&self, id: u32) {
            self.free_gpuobj(id);
        }
        fn sync_cache(&self, _id: u32, _offset: u64, _length: u64, _op: u32) -> Result<(), Errno> {
            Ok(())
        }
        fn drawctxt_create(&self, _flags: u32) -> Result<u32, Errno> {
            let id = self.next_ctxt.fetch_add(1, Ordering::Relaxed);
            self.inner.lock().unwrap().drawctxts.push(id);
            Ok(id)
        }
        fn drawctxt_destroy(&self, drawctxt_id: u32) {
            self.inner.lock().unwrap().drawctxts.retain(|&id| id != drawctxt_id);
        }
        fn gpu_command(&self, drawctxt_id: u32, timestamp: u32, cmds: &[CmdIb]) -> Result<(), Errno> {
            self.inner.lock().unwrap().submits.push((drawctxt_id, timestamp, cmds.to_vec()));
            Ok(())
        }
        fn wait_timestamp(&self, drawctxt_id: u32, _timestamp: u32, _timeout_ms: u32) -> Result<(), Errno> {
            let target = self.gate_ctxt.load(Ordering::Relaxed);
            if target == 0 || target == drawctxt_id {
                if let Some(gate) = &self.gate {
                    let (m, cv) = &**gate;
                    let mut g = m.lock().unwrap();
                    while !*g {
                        g = cv.wait(g).unwrap();
                    }
                }
            }
            Ok(())
        }
        fn reset_stat(&self, _drawctxt_id: u32) -> Result<u32, Errno> {
            Ok(KGSL_CTX_STAT_NO_ERROR)
        }
        fn alloc_vbo(&self, size: u64, _flags: u64) -> Result<(u32, u64), Errno> {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let mut g = self.inner.lock().unwrap();
            g.vbo_id = id;
            g.vbo_size = size;
            Ok((id, TEST_VBO_BASE))
        }
        fn free_gpuobj(&self, id: u32) {
            self.inner.lock().unwrap().imports.remove(&id);
        }
        fn import_useraddr(&self, virtaddr: u64, len: u64, flags: u64) -> Result<(u32, u64), Errno> {
            assert_eq!(virtaddr & 0xfff, 0, "virtaddr must be page-aligned");
            assert_eq!(len & 0xfff, 0, "len must be page-aligned");
            assert!(len > 0);
            // Verify the caller's VA is actually readable right now (catches bad MAP_FIXED spans).
            let first = unsafe { std::ptr::read_volatile(virtaddr as *const u8) };
            let last = unsafe { std::ptr::read_volatile((virtaddr + len - 1) as *const u8) };
            let _ = (first, last);
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            self.inner.lock().unwrap().imports.insert(id, len);
            let eff = if self.keep_iocoherent { flags } else { flags & !KGSL_MEMFLAGS_IOCOHERENT };
            Ok((id, eff))
        }
        fn bind_ranges(&self, vbo_id: u32, ranges: &[VboBindRange]) -> Result<(), Errno> {
            let mut g = self.inner.lock().unwrap();
            assert_eq!(vbo_id, g.vbo_id);
            for &r in ranges {
                g.bind_calls.push(r);
                if r.op == KGSL_GPUMEM_RANGE_OP_BIND {
                    // Enforce Qualcomm 5.10 safety invariant: always full-object bind!
                    assert_eq!(r.child_offset, 0, "must bind full child object (child_offset=0)");
                    let child_len = *g.imports.get(&r.child_id).expect("child_id must be live");
                    assert_eq!(r.length, child_len, "must bind full child object (length == child_size)");
                    g.bindings.retain(|&(o, l, _)| !ranges_overlap(o, l, r.target_offset, r.length));
                    g.bindings.push((r.target_offset, r.length, r.child_id));
                } else if r.op == KGSL_GPUMEM_RANGE_OP_UNBIND {
                    g.bindings.retain(|&(o, l, _)| !ranges_overlap(o, l, r.target_offset, r.length));
                }
            }
            Ok(())
        }
    }

    struct TestRam {
        fd: std::os::fd::OwnedFd,
        ptr: *mut u8,
        size: usize,
    }

    impl TestRam {
        fn new() -> Self {
            let fd = xh_core::fd::memfd(c"test-vbo-ram", 0).expect("memfd");
            assert_eq!(unsafe { libc::ftruncate(fd.as_raw_fd(), TEST_RAM_SIZE as libc::off_t) }, 0);
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    TEST_RAM_SIZE as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd.as_raw_fd(),
                    0,
                )
            };
            assert_ne!(ptr, libc::MAP_FAILED);
            Self { fd, ptr: ptr.cast(), size: TEST_RAM_SIZE as usize }
        }
        fn pool_host(&self) -> *mut u8 {
            unsafe { self.ptr.add(TEST_POOL_OFF as usize) }
        }
    }

    impl Drop for TestRam {
        fn drop(&mut self) {
            unsafe { libc::munmap(self.ptr.cast(), self.size) };
        }
    }

    fn ccmd_hdr(cmd: u32, len: u32, seqno: u32, rsp_off: u32) -> Vec<u8> {
        let mut b = vec![0u8; len as usize];
        le::put_u32(&mut b, 0, cmd);
        le::put_u32(&mut b, 4, len);
        le::put_u32(&mut b, 8, seqno);
        le::put_u32(&mut b, 12, rsp_off);
        b
    }

    fn gem_new_cmd(iova: u64, size: u64, flags: u32, blob_id: u32) -> Vec<u8> {
        let mut b = ccmd_hdr(MSM_CCMD_GEM_NEW, 40, 1, 0);
        le::put_u64(&mut b, 16, iova);
        le::put_u64(&mut b, 24, size);
        le::put_u32(&mut b, 32, flags);
        le::put_u32(&mut b, 36, blob_id);
        b
    }

    fn gem_set_iova_cmd(iova: u64, res_id: u32) -> Vec<u8> {
        let mut b = ccmd_hdr(MSM_CCMD_GEM_SET_IOVA, 32, 2, 0);
        le::put_u64(&mut b, 16, iova);
        le::put_u32(&mut b, 24, res_id);
        b
    }

    fn submitqueue_new_cmd(rsp_off: u32) -> Vec<u8> {
        let ioc = xh_core::ioctl::iowr(b'd', (DRM_COMMAND_BASE + DRM_MSM_SUBMITQUEUE_NEW) as u8, 12);
        let mut b = ccmd_hdr(MSM_CCMD_IOCTL_SIMPLE, 32, 3, rsp_off);
        le::put_u32(&mut b, 16, ioc);
        b
    }

    fn gem_submit_cmd(queue_id: u32, res_id: u32, submit_offset: u32, cmd_size: u32, fence: u32) -> Vec<u8> {
        let mut b = ccmd_hdr(MSM_CCMD_GEM_SUBMIT, 36 + 16 + 32, 4, 0);
        le::put_u32(&mut b, 20, queue_id);
        le::put_u32(&mut b, 24, 1); // nr_bos
        le::put_u32(&mut b, 28, 1); // nr_cmds
        le::put_u32(&mut b, 32, fence);
        // bo[0]: flags, res_id, pad, pad
        le::put_u32(&mut b, 36 + 4, res_id);
        // cmd[0]: type, submit_idx, submit_offset, size
        le::put_u32(&mut b, 36 + 16, MSM_SUBMIT_CMD_BUF);
        le::put_u32(&mut b, 36 + 16 + 4, 0);
        le::put_u32(&mut b, 36 + 16 + 8, submit_offset);
        le::put_u32(&mut b, 36 + 16 + 12, cmd_size);
        b
    }

    #[test]
    fn refuses_non_iocoherent_kernel_so_svm_fallback_runs() {
        let ram = TestRam::new();
        let dev = MockVboKgsl::new(false);
        let err = open_with_dev(
            dev,
            ram.fd.as_raw_fd(),
            TEST_RAM_PHYS,
            TEST_RAM_SIZE,
            ram.pool_host(),
            TEST_RAM_PHYS + TEST_POOL_OFF,
            TEST_POOL_SIZE,
            silent_log,
        )
        .err()
        .expect("must refuse when KGSL drops IOCOHERENT");
        assert!(err.contains("IOCOHERENT"), "unexpected error: {err}");
    }

    #[test]
    fn contiguous_and_scattered_zero_copy_bind_submit_and_shared_attach() {
        let ram = TestRam::new();
        let dev = MockVboKgsl::new(true);
        let r = open_with_dev(
            dev.clone(),
            ram.fd.as_raw_fd(),
            TEST_RAM_PHYS,
            TEST_RAM_SIZE,
            ram.pool_host(),
            TEST_RAM_PHYS + TEST_POOL_OFF,
            TEST_POOL_SIZE,
            silent_log,
        )
        .expect("open kgsl-vbo");

        // Capset preserves exact Adreno 644 chip_id 0x0606_0201 and reports VBO base/size.
        let mut cap = [0u8; CAPSET_SIZE];
        assert_eq!(r.capset(gpu3d::CAPSET_DRM, 0, &mut cap), CAPSET_SIZE);
        assert_eq!(le::u64(&cap, cap::CHIP_ID), 0x0606_0201);
        assert_eq!(le::u64(&cap, cap::VA_START), TEST_VBO_BASE);
        assert_eq!(le::u64(&cap, cap::VA_SIZE), 64 << 30);

        // Create backboardd (8 GiB slice) and an app client (2 GiB slice).
        r.ctx_create(1, gpu3d::CAPSET_DRM, b"xnu:backboardd").unwrap();
        r.ctx_create(2, gpu3d::CAPSET_DRM, b"xnu:Preferences").unwrap();
        r.create_blob(1, 100, gpu3d::BLOB_HOST3D, gpu3d::BLOB_FLAG_MAPPABLE, 0, 16384, &[]).unwrap();
        r.create_blob(2, 101, gpu3d::BLOB_HOST3D, gpu3d::BLOB_FLAG_MAPPABLE, 0, 16384, &[]).unwrap();
        let (shm1_off, _) = r.map_blob(100).unwrap();
        // Prepare response slot length in shmem so SUBMITQUEUE_NEW can write drawctxt_id.
        r.pool_write(shm1_off + SHMEM_HDR_SIZE as u64, &20u32.to_le_bytes());
        r.submit(1, &submitqueue_new_cmd(0)).unwrap();
        let queue_id = r.pool_read32(shm1_off + SHMEM_HDR_SIZE as u64 + 16);
        assert_ne!(queue_id, 0);

        // Scattered 8 KiB BO (two non-adjacent 4 KiB pages) in backboardd at TEST_VBO_BASE + 0x10000.
        let iova1 = TEST_VBO_BASE + 0x10000;
        r.submit(1, &gem_new_cmd(iova1, 8192, MSM_BO_CACHED_COHERENT, 1)).unwrap();
        let entries = [Entry::new(TEST_RAM_PHYS + 0x20000, 4096), Entry::new(TEST_RAM_PHYS + 0x50000, 4096)];
        r.create_blob(1, 200, gpu3d::BLOB_HOST3D_GUEST, gpu3d::BLOB_FLAG_MAPPABLE, 1, 8192, &entries).unwrap();
        assert_eq!(r.telemetry.imports_scattered.load(Ordering::Relaxed), 1);

        // Submit IB from VBO and verify CmdIb uses vbo_id + vbo-relative offset.
        r.submit(1, &gem_submit_cmd(queue_id, 200, 0x100, 64, 1)).unwrap();
        {
            let g = dev.inner.lock().unwrap();
            assert_eq!(g.submits.len(), 1);
            let ib = g.submits[0].2[0];
            assert_eq!(ib.id, g.vbo_id);
            assert_eq!(ib.gpuaddr, iova1 + 0x100);
            assert_eq!(ib.offset, 0x10100);
            assert_eq!(ib.size, 64);
        }

        // Shared BLOB_GUEST IOSurface attached to BOTH contexts reuses the exact same KGSL object id!
        let surf_entries = [Entry::new(TEST_RAM_PHYS + 0x100000, 16384)];
        r.create_blob(0, 300, gpu3d::BLOB_GUEST, gpu3d::BLOB_FLAG_GUEST_HANDLE, 0, 16384, &surf_entries).unwrap();
        r.attach(1, 300, true).unwrap();
        r.attach(2, 300, true).unwrap();
        let imports_before = r.telemetry.imports.load(Ordering::Relaxed);
        let iova_bb = TEST_VBO_BASE + 0x200000;
        let iova_app = TEST_VBO_BASE + (8 << 30) + 0x10000;
        r.submit(1, &gem_set_iova_cmd(iova_bb, 300)).unwrap();
        r.submit(2, &gem_set_iova_cmd(iova_app, 300)).unwrap();
        assert_eq!(r.telemetry.imports.load(Ordering::Relaxed), imports_before, "shared attach must reuse KGSL object");
        {
            let g = dev.inner.lock().unwrap();
            let id_bb = g.bindings.iter().find(|b| b.0 == 0x200000).unwrap().2;
            let id_app = g.bindings.iter().find(|b| b.0 == (8 << 30) + 0x10000).unwrap().2;
            assert_eq!(id_bb, id_app, "both slices must bind the identical zero-copy KGSL object");
        }

        // Destroy contexts cleanly and verify slice unbinds ran.
        r.ctx_destroy(2);
        r.ctx_destroy(1);
        assert!(dev.inner.lock().unwrap().bindings.is_empty());
    }

    #[test]
    fn stale_va_reuse_while_busy_flushes_before_rebind() {
        let ram = TestRam::new();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let dev = MockVboKgsl::gated(gate.clone());
        let r = open_with_dev(
            dev.clone(),
            ram.fd.as_raw_fd(),
            TEST_RAM_PHYS,
            TEST_RAM_SIZE,
            ram.pool_host(),
            TEST_RAM_PHYS + TEST_POOL_OFF,
            TEST_POOL_SIZE,
            silent_log,
        )
        .expect("open kgsl-vbo");

        r.ctx_create(1, gpu3d::CAPSET_DRM, b"xnu:backboardd").unwrap();
        r.create_blob(1, 100, gpu3d::BLOB_HOST3D, gpu3d::BLOB_FLAG_MAPPABLE, 0, 16384, &[]).unwrap();
        let (shm_off, _) = r.map_blob(100).unwrap();
        r.pool_write(shm_off + SHMEM_HDR_SIZE as u64, &20u32.to_le_bytes());
        r.submit(1, &submitqueue_new_cmd(0)).unwrap();
        let queue_id = r.pool_read32(shm_off + SHMEM_HDR_SIZE as u64 + 16);

        let iova = TEST_VBO_BASE + 0x40000;
        r.submit(1, &gem_new_cmd(iova, 4096, 0, 1)).unwrap();
        r.create_blob(1, 201, gpu3d::BLOB_HOST3D_GUEST, 0, 1, 4096, &[Entry::new(TEST_RAM_PHYS + 0x10000, 4096)])
            .unwrap();
        r.submit(1, &gem_submit_cmd(queue_id, 201, 0, 16, 1)).unwrap();
        r.submit_fence(1, 1, 1).unwrap();

        // Release the fence from a helper thread right after Turnip tries to reuse `iova` while busy.
        let gate2 = gate.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(20));
            *gate2.0.lock().unwrap() = true;
            gate2.1.notify_all();
        });

        // Turnip reuses `iova` for res 202 BEFORE res 201's detach/unref arrives!
        r.submit(1, &gem_new_cmd(iova, 4096, 0, 2)).unwrap();
        r.create_blob(1, 202, gpu3d::BLOB_HOST3D_GUEST, 0, 2, 4096, &[Entry::new(TEST_RAM_PHYS + 0x12000, 4096)])
            .unwrap();
        t.join().unwrap();

        // New BO 202 must remain bound at `iova` (never unbound by res 201's deferred unbind!).
        let g = dev.inner.lock().unwrap();
        assert_eq!(g.bindings.iter().filter(|b| b.0 == 0x40000).count(), 1);
    }

    #[test]
    fn backboardd_fence_retires_without_blocking_behind_client_lane() {
        let ram = TestRam::new();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let dev = MockVboKgsl::gated(gate.clone());
        let r = open_with_dev(
            dev.clone(),
            ram.fd.as_raw_fd(),
            TEST_RAM_PHYS,
            TEST_RAM_SIZE,
            ram.pool_host(),
            TEST_RAM_PHYS + TEST_POOL_OFF,
            TEST_POOL_SIZE,
            silent_log,
        )
        .expect("open kgsl-vbo");

        let retired = Arc::new((Mutex::new(Vec::<(u32, u64)>::new()), Condvar::new()));
        let retired_cb = retired.clone();
        r.set_retire(Arc::new(move |ctx, _ring, fence| {
            let mut g = retired_cb.0.lock().unwrap();
            g.push((ctx, fence));
            retired_cb.1.notify_all();
        }));

        // Client app (ctx 2) + backboardd (ctx 1).
        r.ctx_create(1, gpu3d::CAPSET_DRM, b"xnu:backboardd").unwrap();
        r.ctx_create(2, gpu3d::CAPSET_DRM, b"xnu:Preferences").unwrap();
        r.create_blob(1, 100, gpu3d::BLOB_HOST3D, gpu3d::BLOB_FLAG_MAPPABLE, 0, 16384, &[]).unwrap();
        r.create_blob(2, 101, gpu3d::BLOB_HOST3D, gpu3d::BLOB_FLAG_MAPPABLE, 0, 16384, &[]).unwrap();
        let (shm1, _) = r.map_blob(100).unwrap();
        let (shm2, _) = r.map_blob(101).unwrap();
        r.pool_write(shm1 + SHMEM_HDR_SIZE as u64, &20u32.to_le_bytes());
        r.pool_write(shm2 + SHMEM_HDR_SIZE as u64, &20u32.to_le_bytes());
        r.submit(1, &submitqueue_new_cmd(0)).unwrap();
        r.submit(2, &submitqueue_new_cmd(0)).unwrap();
        let q_bb = r.pool_read32(shm1 + SHMEM_HDR_SIZE as u64 + 16);
        let q_app = r.pool_read32(shm2 + SHMEM_HDR_SIZE as u64 + 16);

        // Gate ONLY the client app's drawctxt so its fence stays blocked.
        dev.gate_ctxt.store(q_app, Ordering::Relaxed);

        let iova_bb = TEST_VBO_BASE + 0x10000;
        let iova_app = TEST_VBO_BASE + (8 << 30) + 0x10000;
        r.submit(1, &gem_new_cmd(iova_bb, 4096, 0, 1)).unwrap();
        r.create_blob(1, 201, gpu3d::BLOB_HOST3D_GUEST, 0, 1, 4096, &[Entry::new(TEST_RAM_PHYS + 0x10000, 4096)])
            .unwrap();
        r.submit(2, &gem_new_cmd(iova_app, 4096, 0, 1)).unwrap();
        r.create_blob(2, 202, gpu3d::BLOB_HOST3D_GUEST, 0, 1, 4096, &[Entry::new(TEST_RAM_PHYS + 0x20000, 4096)])
            .unwrap();

        // Submit blocked app fence FIRST, then backboardd fence SECOND.
        r.submit(2, &gem_submit_cmd(q_app, 202, 0, 16, 1)).unwrap();
        r.submit_fence(2, 1, 100).unwrap();
        r.submit(1, &gem_submit_cmd(q_bb, 201, 0, 16, 1)).unwrap();
        r.submit_fence(1, 1, 200).unwrap();

        // backboardd's fence (1, 200) MUST retire promptly even while app's fence (2, 100) is blocked!
        let mut g = retired.0.lock().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !g.contains(&(1, 200)) {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(!left.is_zero(), "backboardd fence blocked behind client lane! retired={g:?}");
            g = retired.1.wait_timeout(g, left).unwrap().0;
        }
        assert!(!g.contains(&(2, 100)), "client fence should still be gated");
        drop(g);

        // Unblock client lane so Drop exits cleanly.
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
    }

    #[test]
    fn deferred_unbind_does_not_clobber_reused_iova() {
        let ram = TestRam::new();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let dev = MockVboKgsl::gated(gate.clone());
        let r = open_with_dev(
            dev.clone(),
            ram.fd.as_raw_fd(),
            TEST_RAM_PHYS,
            TEST_RAM_SIZE,
            ram.pool_host(),
            TEST_RAM_PHYS + TEST_POOL_OFF,
            TEST_POOL_SIZE,
            silent_log,
        )
        .expect("open kgsl-vbo");

        r.ctx_create(1, gpu3d::CAPSET_DRM, b"xnu:backboardd").unwrap();
        r.create_blob(1, 100, gpu3d::BLOB_HOST3D, gpu3d::BLOB_FLAG_MAPPABLE, 0, 16384, &[]).unwrap();
        let (shm, _) = r.map_blob(100).unwrap();
        r.pool_write(shm + SHMEM_HDR_SIZE as u64, &20u32.to_le_bytes());
        r.submit(1, &submitqueue_new_cmd(0)).unwrap();
        let q = r.pool_read32(shm + SHMEM_HDR_SIZE as u64 + 16);
        dev.gate_ctxt.store(q, Ordering::Relaxed);

        let iova = TEST_VBO_BASE + 0x20000;
        r.submit(1, &gem_new_cmd(iova, 4096, 0, 1)).unwrap();
        r.create_blob(1, 201, gpu3d::BLOB_HOST3D_GUEST, 0, 1, 4096, &[Entry::new(TEST_RAM_PHYS + 0x10000, 4096)])
            .unwrap();
        r.submit(1, &gem_submit_cmd(q, 201, 0, 16, 1)).unwrap();
        r.submit_fence(1, 1, 10).unwrap();

        // Detach BO 201 while fence 10 is in flight (queues deferred UNBIND at `iova`).
        r.attach(1, 201, false).unwrap();

        // Unblock fence 10 asynchronously while Turnip immediately creates a new BO 202 at the exact same `iova`.
        let gate_rel = gate.clone();
        let unblocker = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(15));
            *gate_rel.0.lock().unwrap() = true;
            gate_rel.1.notify_all();
        });
        r.submit(1, &gem_new_cmd(iova, 4096, 0, 2)).unwrap();
        r.create_blob(1, 202, gpu3d::BLOB_HOST3D_GUEST, 0, 2, 4096, &[Entry::new(TEST_RAM_PHYS + 0x20000, 4096)])
            .unwrap();
        unblocker.join().unwrap();

        // Wait for any background waiter work to settle and verify `iova` is STILL bound to BO 202 (not unbound!).
        r.flush_ctx(1);
        let inner = dev.inner.lock().unwrap();
        let last_for_iova = inner
            .bind_calls
            .iter()
            .rev()
            .find(|b| TEST_VBO_BASE + b.target_offset == iova)
            .expect("expected bind op for iova");
        assert_eq!(last_for_iova.op, KGSL_GPUMEM_RANGE_OP_BIND, "reused iova was clobbered by deferred UNBIND!");
        assert_ne!(last_for_iova.child_id, 0);
    }
}
