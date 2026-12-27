// SPDX-License-Identifier: GPL-3.0-or-later

//! Advisory host reads for Darwin hints and cold iOS launches (iDroid 7a8085ed).
//! Every hint can be dropped. No guest error or mapping depends on its success.

use core::ffi::{c_int, c_void, CStr};
use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::collections::HashMap;

use super::{rd_u32, rd_u64};
use crate::global::{find, Global};
use crate::{identity, macho, shm, signals, trap, vm};

const MIB: u64 = 1 << 20;
const GUEST_LIMIT: u64 = 16 * MIB;
const WINDOW_NS: u64 = 1_500_000_000;
const FILE_BUDGET: u64 = 24 * MIB;
pub(super) const EXE_BUDGET: u64 = 24 * MIB;
const CACHE_BUDGET: u64 = 24 * MIB;
const MAX_IMAGES: usize = 256;

fn aligned(addr: u64, len: u64, page: u64) -> Option<(u64, u64)> {
    if len == 0 || !page.is_power_of_two() || !vm::range_in_guest(addr, len) {
        return None;
    }
    let lo = addr & !(page - 1);
    let hi = (addr + len).checked_next_multiple_of(page)?;
    vm::range_in_guest(lo, hi - lo).then_some((lo, hi - lo))
}

fn advise(addr: u64, len: u64, advice: c_int) {
    // SAFETY: madvise only hints to the host about the given mapped interval.
    unsafe { libc::madvise(addr as *mut c_void, len as usize, advice) };
}

fn chunks(addr: u64, len: u64, mut issue: impl FnMut(u64, u64)) {
    for off in (0..len).step_by(MIB as usize) {
        issue(addr + off, (len - off).min(MIB));
    }
}

pub(super) fn willneed(addr: u64, len: u64) {
    chunks(addr, len, |p, n| advise(p, n, libc::MADV_WILLNEED));
}

pub(crate) fn guest_madvise(addr: u64, len: u64, advice: u64) {
    // Only these four Darwin constants have the same semantics and values on Linux.
    if advice > 3 {
        return;
    }
    if let Some((start, bytes)) = aligned(addr, len, vm::host_page()) {
        if advice == 3 {
            willneed(start, bytes.min(GUEST_LIMIT));
        } else {
            advise(start, bytes, advice as c_int);
        }
    }
}

// Scope sequential access to full instruction scans. Indexed dyld only visits a few sites.
pub(super) fn scan(addr: u64, len: u64, read: impl FnOnce()) {
    if len < 64 << 10 {
        return read();
    }
    advise(addr, len, libc::MADV_SEQUENTIAL);
    read();
    advise(addr, len, libc::MADV_NORMAL);
}

fn file_range(cmd: c_int, bytes: &[u8]) -> Option<(i64, i64)> {
    let (off, len) = match cmd {
        44 if bytes.len() >= 16 => (rd_u64(bytes), i64::from(rd_u32(&bytes[8..]) as i32)),
        101 if bytes.len() >= 24 => (rd_u64(&bytes[8..]), rd_u64(&bytes[16..]) as i64),
        _ => return None,
    };
    let off = i64::try_from(off).ok()?;
    let count = len.min(GUEST_LIMIT as i64);
    off.checked_add(count)?;
    (count > 0).then_some((off, count))
}

/// The BSD layer has already checked the descriptor and file type.
pub(crate) fn fcntl_hint(fd: c_int, cmd: c_int, arg: u64) {
    let (off, len, advice) = if cmd == 45 {
        // F_RDAHEAD controls automatic sequential reads on the open file.
        (0, 0, if arg == 0 { libc::POSIX_FADV_RANDOM } else { libc::POSIX_FADV_NORMAL })
    } else {
        let size = match cmd {
            44 => 16,  // F_RDADVISE
            101 => 24, // F_SPECULATIVE_READ
            _ => return,
        };
        let mut buf = [0; 24];
        if !trap::copy_in(buf.as_mut_ptr().cast(), arg, size) {
            return;
        }
        let Some((off, len)) = file_range(cmd, &buf[..size]) else { return };
        (off, len, libc::POSIX_FADV_WILLNEED)
    };
    // SAFETY: posix_fadvise has no pointers and never changes the file offset.
    unsafe { libc::posix_fadvise(fd, off, len, advice) };
}

pub(crate) fn launch_app(path: &[u8], app: bool) -> bool {
    if !app
        || find(path, b".app/").is_none()
        || find(path, b".appex/").is_some()
        || find(path, b".xpc/").is_some()
        || path.starts_with(b"/System/Library/CoreServices/")
        || path.starts_with(b"/System/Library/PrivateFrameworks/")
        || path.starts_with(b"/System/Library/Frameworks/")
    {
        return false;
    }
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or_default();
    !name.starts_with(b"WidgetRenderer_")
        && !name.ends_with(b"UIService")
        && !name.ends_with(b"ViewService")
        && !matches!(
            name,
            b"" | b"SpringBoard"
                | b"PosterBoard"
                | b"InputUI"
                | b"Spotlight"
                | b"Carousel"
                | b"PineBoard"
                | b"SystemVoiceAssistant"
        )
}

fn now() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: writes a local timespec. A failed read expires an existing window.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_COARSE, &mut ts) } != 0 {
        return u64::MAX;
    }
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

struct Window {
    deadline: AtomicU64,
    remaining: AtomicU64,
}

impl Window {
    const fn new() -> Self {
        Self { deadline: AtomicU64::new(0), remaining: AtomicU64::new(0) }
    }

    fn reset(&self) {
        self.deadline.store(0, Ordering::Relaxed);
        self.remaining.store(0, Ordering::Relaxed);
    }

    fn begin(&self, time: u64) {
        self.remaining.store(FILE_BUDGET, Ordering::Relaxed);
        self.deadline.store(time.saturating_add(WINDOW_NS), Ordering::Release);
    }

    fn claim(&self, bytes: u64, clock: impl FnOnce() -> u64) -> u64 {
        let deadline = self.deadline.load(Ordering::Acquire);
        if deadline == 0 || !(64 << 10..=32 * MIB).contains(&bytes) {
            return 0;
        }
        if clock() >= deadline {
            self.reset();
            return 0;
        }
        let mut left = self.remaining.load(Ordering::Relaxed);
        while left > 0 {
            let take = bytes.min(8 * MIB).min(left);
            match self.remaining.compare_exchange_weak(left, left - take, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => {
                    if take == left {
                        self.deadline.store(0, Ordering::Relaxed);
                    }
                    return take;
                }
                Err(new) => left = new,
            }
        }
        0
    }
}

static WINDOW: Window = Window::new();

pub(crate) fn prefetch_file(addr: u64, bytes: u64) {
    if WINDOW.deadline.load(Ordering::Relaxed) == 0 || bytes < 64 << 10 {
        return;
    }
    if let Some((lo, len)) = aligned(addr, bytes, vm::host_page()) {
        willneed(lo, WINDOW.claim(len, now));
    }
}

// Owned keys survive fork and exec without retaining references into guest mappings.
// Only the single-threaded loader mutates the index or the list of direct dependencies.
type Index = HashMap<Box<[u8]>, u64>;
static INDEX: Global<Option<Index>> = Global::new(None);
static DIRECT: Global<Vec<u64>> = Global::new(Vec::new());

fn in_ro(addr: u64, bytes: u64) -> bool {
    // SAFETY: the cache layout is fixed until reset_for_exec has stopped the last reader.
    let ranges = unsafe { &(&*super::g_ro_ranges.get())[..*super::g_nro_ranges.get()] };
    ranges.iter().any(|r| addr >= r.lo && addr < r.hi && bytes <= r.hi - addr)
}

fn in_data(addr: u64, bytes: u64) -> bool {
    // SAFETY: as for in_ro. Writable cache files have guest page aligned sizes.
    let maps = unsafe { &(&*super::g_wr_maps.get())[..*super::g_nwr_maps.get()] };
    maps.iter().any(|m| addr >= m.addr && bytes <= m.size && addr - m.addr <= m.size - bytes)
}

pub(super) fn index_cache(images: &[(u64, &[u8])]) {
    // SAFETY: called just after single-threaded cache finalization. Drop the old
    // index even on failure so a full remap cannot use obsolete addresses.
    unsafe {
        *INDEX.get() = (*super::g_cache_ready.get() && identity::ios()).then(|| {
            images
                .iter()
                .filter(|(addr, name)| name.len() < 512 && in_ro(*addr, u64::from(macho::kHeaderSize)))
                .map(|&(addr, name)| (Box::from(name), addr))
                .collect()
        });
    }
}

fn dylib_name(cmd: u32, command: &[u8]) -> Option<&[u8]> {
    // LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB.
    if !matches!(cmd, 0x0c | 0x80000018 | 0x8000001f | 0x80000023) || command.len() < 24 {
        return None;
    }
    let offset = rd_u32(&command[8..]) as usize;
    if offset < 24 {
        return None;
    }
    let name = CStr::from_bytes_until_nul(command.get(offset..)?).ok()?.to_bytes();
    (!name.is_empty()).then_some(name)
}

// Called in the existing validated MH_EXECUTE command walk, including weak loads.
pub(super) fn dependency(cmd: u32, command: &[u8]) {
    let Some(name) = dylib_name(cmd, command) else { return };
    // SAFETY: no other thread sees this plan until begin_launch starts the worker.
    unsafe {
        let Some(&mh) = (&*INDEX.get()).as_ref().and_then(|idx| idx.get(name)) else { return };
        let direct = &mut *DIRECT.get();
        if direct.len() < MAX_IMAGES && !direct.contains(&mh) {
            direct.push(mh);
        }
    }
}

const IDLE: u32 = 0;
const RUNNING: u32 = 1;
const CANCEL: u32 = 2;
static STATE: AtomicU32 = AtomicU32::new(IDLE);

fn finish() {
    STATE.store(IDLE, Ordering::Release);
    shm::futex_wake_all(&STATE);
}

pub(crate) fn before_fork() {
    if STATE.compare_exchange(RUNNING, CANCEL, Ordering::AcqRel, Ordering::Acquire) == Err(IDLE) {
        return;
    }
    // Block on the futex even when another fork has already requested cancellation.
    while STATE.load(Ordering::Acquire) == CANCEL {
        shm::wait(&STATE, CANCEL, -1, None);
    }
}

pub(crate) fn after_fork_child() {
    WINDOW.reset();
}

pub(super) fn reset_for_exec() {
    before_fork();
    WINDOW.reset();
    // SAFETY: no worker or guest threads can still reference the previous executable.
    unsafe { (*DIRECT.get()).clear() };
}

pub(crate) fn begin_launch(path: &CStr, app: bool) {
    if !identity::ios() || !launch_app(path.to_bytes(), app) {
        return;
    }
    WINDOW.begin(now());
    // SAFETY: this runs before guest entry with a completely populated launch plan.
    if unsafe { (&*DIRECT.get()).is_empty() }
        || STATE.compare_exchange(IDLE, RUNNING, Ordering::AcqRel, Ordering::Acquire).is_err()
    {
        return;
    }
    let mut tid = 0;
    if signals::create_host_thread(&mut tid, ptr::null(), worker, ptr::null_mut()) == 0 {
        // SAFETY: create_host_thread initialized tid. Cancellation waits on STATE.
        unsafe { libc::pthread_detach(tid) };
    } else {
        finish();
    }
}

fn cancelled() -> bool {
    STATE.load(Ordering::Acquire) != RUNNING
}

// Count just the cold pages against the budget. Bridge short warm gaps to issue fewer reads.
fn cold_runs(bits: &[u8], page: u64, cap: u64, mut issue: impl FnMut(u64, u64)) -> u64 {
    let mut used = 0;
    let mut start = 0;
    let mut end = 0;
    for (i, &bit) in bits.iter().enumerate() {
        if cap - used < page {
            break;
        }
        if bit & 1 == 0 {
            let off = i as u64 * page;
            if end == 0 || off - end > 16 << 10 {
                if end != 0 {
                    issue(start, end - start);
                }
                start = off;
            }
            end = off + page;
            used += page;
        }
    }
    if end != 0 {
        issue(start, end - start);
    }
    used
}

fn warm(addr: u64, len: u64, page: u64, cap: u64) -> u64 {
    let mut bits = [0u8; 1024];
    let window = bits.len() as u64 * page;
    let mut used = 0;
    for off in (0..len).step_by(window as usize) {
        if used >= cap || cancelled() {
            break;
        }
        let n = window.min(len - off);
        let base = addr + off;
        // SAFETY: the range is host-page aligned and the vector has one byte per page.
        if unsafe { libc::mincore(base as *mut _, n as usize, bits.as_mut_ptr().cast()) } != 0 {
            break;
        }
        used += cold_runs(&bits[..(n / page) as usize], page, cap - used, |p, bytes| {
            if !cancelled() {
                willneed(base + p, bytes);
            }
        });
    }
    used
}

#[derive(Default)]
struct Segments {
    data: [Option<(u64, u64)>; 3],
    text: Option<(u64, u64)>,
}

fn segments(cmds: &[u8], ncmds: u32) -> Option<Segments> {
    let mut result = Segments::default();
    let mut off = 0;
    for _ in 0..ncmds {
        let mut cmd = 0;
        let size = macho::command_at(cmds, cmds.len() as u32, off, &mut cmd);
        if size == 0 {
            return None;
        }
        let c = &cmds[off as usize..(off + size) as usize];
        off += size;
        if cmd != 0x19 || size < 72 {
            continue;
        }
        let range = aligned(rd_u64(&c[24..]), rd_u64(&c[32..]), vm::host_page());
        match crate::global::cbuf(&c[8..24]).to_bytes() {
            b"__DATA_CONST" => result.data[0] = range,
            b"__AUTH_CONST" => result.data[1] = range,
            b"__DATA" => result.data[2] = range,
            b"__TEXT" => result.text = range,
            _ => (),
        }
    }
    Some(result)
}

fn cache_segments(mh: u64, scratch: &mut [u8]) -> Option<Segments> {
    // A guest can replace a cache page while this thread is running. Copy through
    // the fault-safe guest interface and only parse the local, bounded snapshot.
    let mut header = [0; macho::kHeaderSize as usize];
    if !trap::copy_in(header.as_mut_ptr().cast(), mh, header.len()) {
        return None;
    }
    let h = macho::parse_header(&header);
    let table = scratch.get_mut(..h.sizeofcmds as usize)?;
    if h.magic != macho::kMagic64
        || !in_ro(mh, header.len() as u64 + table.len() as u64)
        || !trap::copy_in(table.as_mut_ptr().cast(), mh + header.len() as u64, table.len())
    {
        return None;
    }
    segments(table, h.ncmds)
}

fn prefetch(direct: &[u64]) {
    let page = vm::host_page();
    let mut budget = CACHE_BUDGET;
    // Start the header reads together before dyld needs the initializers.
    for &mh in direct {
        if cancelled() || budget == 0 {
            return;
        }
        let base = mh & !(page - 1);
        let len = if in_ro(base, vm::kPage) { vm::kPage } else { page };
        if in_ro(base, len) {
            budget -= warm(base, len, page, budget);
        }
    }
    // Read each header once. Give every direct dependency a chance to warm its
    // data before spending the remaining budget on large text segments.
    let mut scratch = vec![0; 65536];
    let mut text = Vec::with_capacity(direct.len());
    for &mh in direct {
        if cancelled() || budget == 0 {
            return;
        }
        let Some(image) = cache_segments(mh, &mut scratch) else { continue };
        let mut left = budget.min(2 * MIB);
        for (addr, len) in image.data.into_iter().flatten() {
            if in_data(addr, len) || in_ro(addr, len) {
                let used = warm(addr, len, page, left);
                left -= used;
                budget -= used;
            }
        }
        if let Some(range) = image.text {
            text.push(range);
        }
    }
    for (addr, len) in text {
        if cancelled() || budget == 0 {
            return;
        }
        if in_ro(addr, len) {
            budget -= warm(addr, len, page, budget.min(2 * MIB));
        }
    }
}

extern "C" fn worker(_: *mut c_void) -> *mut c_void {
    // SAFETY: before_fork and reset_for_exec wait for finish before reusing DIRECT.
    prefetch(unsafe { &*DIRECT.get() });
    finish();
    ptr::null_mut()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advice_stays_in_guest_memory_and_splits_large_reads() {
        let lo = vm::kGuestLo;
        let hi = vm::guest_hi();
        assert_eq!(aligned(lo + 123, 5000, 4096), Some((lo, 8192)));
        assert_eq!(aligned(hi - 1, 1, 16384), Some((hi - 16384, 16384)));
        for (addr, len) in [(lo, 0), (lo - 1, 1024), (hi - 1, 2), (lo + 1, u64::MAX)] {
            assert_eq!(aligned(addr, len, 4096), None);
        }
        assert_eq!(aligned(lo, 1, 0), None);
        assert_eq!(aligned(lo, 1, 123), None);
        let mut calls = Vec::new();
        chunks(lo, 2 * MIB + 4096, |p, n| calls.push((p, n)));
        assert_eq!(calls, [(lo, MIB), (lo + MIB, MIB), (lo + 2 * MIB, 4096)]);
        let page = vm::test_guest_page();
        // An unknown Darwin advice must never reach Linux as MADV_DONTNEED (4).
        unsafe { (page as *mut u32).write(42) };
        for hint in [0, 1, 2, 3, 4, 5, 7, 11, u64::MAX] {
            guest_madvise(page + 1, 10, hint);
        }
        assert_eq!(unsafe { (page as *const u32).read() }, 42);
    }

    #[test]
    fn file_read_hints_check_signed_fields_and_cap_ranges() {
        let mut buf = [0; 24];
        buf[..8].copy_from_slice(&123i64.to_le_bytes());
        buf[8..12].copy_from_slice(&4096i32.to_le_bytes());
        assert_eq!(file_range(44, &buf[..16]), Some((123, 4096)));
        assert_eq!(file_range(44, &buf[..12]), None);
        buf[8..12].copy_from_slice(&(-1i32).to_le_bytes());
        assert_eq!(file_range(44, &buf), None);
        buf[8..16].copy_from_slice(&11i64.to_le_bytes());
        buf[16..].copy_from_slice(&i64::MAX.to_le_bytes());
        assert_eq!(file_range(101, &buf), Some((11, GUEST_LIMIT as i64)));
        for off in [-1, i64::MAX] {
            buf[8..16].copy_from_slice(&off.to_le_bytes());
            assert_eq!(file_range(101, &buf), None);
        }
        assert_eq!(file_range(45, &buf), None);
    }

    #[test]
    fn foreground_launch_excludes_shells_extensions_and_services() {
        let app = b"/Applications/Camera.app/Camera";
        assert!(launch_app(app, true));
        assert!(!launch_app(app, false));
        for path in [
            b"/usr/bin/tool" as &[u8],
            b"/Applications/Camera.app/Foo.appex/Foo",
            b"/Applications/Camera.app/Foo.xpc/Foo",
            b"/System/Library/CoreServices/Foo.app/Foo",
            b"/System/Library/PrivateFrameworks/Kit/Foo.app/Foo",
            b"/System/Library/Frameworks/Kit/Foo.app/Foo",
            b"/Applications/SpringBoard.app/SpringBoard",
            b"/Applications/Widget.app/WidgetRenderer_123",
            b"/Applications/Foo.app/FooUIService",
            b"/Applications/Foo.app/FooViewService",
        ] {
            assert!(!launch_app(path, true));
        }
    }

    #[test]
    fn launch_budget_is_shared_expires_and_skips_the_clock_when_idle() {
        let w = Window::new();
        assert_eq!(w.claim(MIB, || unreachable!()), 0);
        w.begin(100);
        assert_eq!(w.claim((64 << 10) - 1, || unreachable!()), 0);
        assert_eq!(w.claim(32 * MIB + 1, || unreachable!()), 0);
        assert_eq!(w.claim(32 * MIB, || 100), 8 * MIB);
        let total = std::thread::scope(|s| {
            let readers: Vec<_> = (0..8).map(|_| s.spawn(|| w.claim(3 * MIB, || 101))).collect();
            readers.into_iter().map(|h| h.join().unwrap()).sum::<u64>()
        });
        assert_eq!(total, FILE_BUDGET - 8 * MIB);
        assert_eq!(w.claim(MIB, || unreachable!()), 0);
        w.begin(200);
        assert_eq!(w.claim(MIB, || 200 + WINDOW_NS - 1), MIB);
        assert_eq!(w.claim(MIB, || 200 + WINDOW_NS), 0);
        assert_eq!(w.claim(MIB, || unreachable!()), 0);
    }

    #[test]
    fn mincore_coalesces_small_warm_gaps_and_only_charges_cold_pages() {
        let page = 4096;
        let mut bits = [1; 20];
        bits[2..4].fill(0);
        bits[8..10].fill(2);
        bits[15..19].fill(0);
        let collect = |cap| {
            let mut runs = Vec::new();
            let used = cold_runs(&bits, page, cap, |p, len| runs.push((p / page, len / page)));
            (used / page, runs)
        };
        assert_eq!(collect(20 * page), (8, vec![(2, 8), (15, 4)]));
        assert_eq!(collect(5 * page), (5, vec![(2, 8), (15, 1)]));
        assert_eq!(collect(page - 1), (0, vec![]));
        assert_eq!(cold_runs(&[1; 100], page, MIB, |_, _| unreachable!()), 0);
    }

    fn dylib(path: &[u8]) -> Vec<u8> {
        let mut c = vec![0; 24];
        c[8] = 24;
        c.extend_from_slice(path);
        c
    }

    #[test]
    fn dylib_names_must_be_terminated_inside_their_command() {
        let cmd = dylib(b"/libA\0");
        for id in [0xc, 0x80000018, 0x8000001f, 0x80000023] {
            assert_eq!(dylib_name(id, &cmd), Some(&b"/libA"[..]));
        }
        assert_eq!(dylib_name(0xd, &cmd), None);
        assert_eq!(dylib_name(0xc, &cmd[..cmd.len() - 1]), None);
        for offset in [0, 23, 29, 30, 255] {
            let mut bad = cmd.clone();
            bad[8] = offset;
            assert_eq!(dylib_name(0xc, &bad), None);
        }
    }

    fn segment(name: &[u8], addr: u64, size: u64) -> [u8; 72] {
        let mut c = [0; 72];
        c[0] = 0x19;
        c[4] = 72;
        c[8..8 + name.len()].copy_from_slice(name);
        c[24..32].copy_from_slice(&addr.to_le_bytes());
        c[32..40].copy_from_slice(&size.to_le_bytes());
        c
    }

    #[test]
    fn framework_segments_exclude_linkedit_and_reject_truncated_commands() {
        let lo = vm::kGuestLo;
        let p = vm::kPage;
        let cmds = [
            segment(b"__TEXT", lo, p),
            segment(b"__DATA_CONST", lo + p, p),
            segment(b"__AUTH_CONST", lo + 2 * p, p),
            segment(b"__DATA", lo + 3 * p, p),
            segment(b"__LINKEDIT", lo + 4 * p, p),
        ]
        .concat();
        let image = segments(&cmds, 5).unwrap();
        assert_eq!(image.text, Some((lo, p)));
        assert_eq!(image.data, [Some((lo + p, p)), Some((lo + 2 * p, p)), Some((lo + 3 * p, p))]);
        assert!(segments(&cmds[..cmds.len() - 1], 5).is_none());
        assert!(segments(&cmds, 6).is_none());
        assert_eq!(segments(&segment(b"__TEXT", lo, u64::MAX), 1).unwrap().text, None);
    }

    #[test]
    fn cache_image_table_and_paths_are_bounded_by_their_mappings() {
        let mut data = [0; 1024];
        let base = data.as_ptr() as u64;
        let mut ranges = [vm::Range { lo: base, hi: base + 1024 }];
        data[0x1c0..0x1c4].copy_from_slice(&512u32.to_le_bytes());
        data[0x1c4] = 1;
        data[512..520].copy_from_slice(&(base + 640).to_le_bytes());
        data[536..540].copy_from_slice(&900u32.to_le_bytes());
        data[900..906].copy_from_slice(b"/libA\0");
        // SAFETY: the only range is inside data and stays alive throughout this test.
        let read = |ranges: &[vm::Range]| {
            unsafe { super::super::cache_images(base, ranges) }
                .into_iter()
                .map(|(a, s)| (a, s.to_vec()))
                .collect::<Vec<_>>()
        };
        assert_eq!(read(&ranges), [(base + 640, b"/libA".to_vec())]);
        for end in [100, 543, 671, 900, 905] {
            ranges[0].hi = base + end;
            assert!(read(&ranges).is_empty());
        }
        ranges[0].hi = base + 1024;
        data[0x1c4..0x1c8].copy_from_slice(&20001u32.to_le_bytes());
        assert!(read(&ranges).is_empty());
    }

    #[test]
    fn launch_plan_deduplicates_and_cancels_before_fork_or_exec() {
        if !crate::kevent::tests::isolated_kevent_test() {
            return;
        }
        use crate::loader::{g_cache_ready, g_nro_ranges, g_ro_ranges};
        let mh = vm::test_guest_page();
        // SAFETY: an isolated process owns the guest page and the test's cache globals.
        unsafe {
            let data = core::slice::from_raw_parts_mut(mh as *mut u8, vm::kPage as usize);
            data[..4].copy_from_slice(&macho::kMagic64.to_le_bytes());
            data[16] = 1;
            data[20] = 72;
            data[32..104].copy_from_slice(&segment(b"__TEXT", mh, vm::kPage));
            (&mut *g_ro_ranges.get())[0] = vm::Range { lo: mh, hi: mh + vm::kPage };
            *g_nro_ranges.get() = 1;
            *g_cache_ready.get() = true;
        }
        index_cache(&[(mh, b"/libA"), (mh, b"/alias"), (mh + vm::kPage, b"/out")]);
        for name in [c"/libA", c"/alias", c"/out", c"/unlisted"] {
            dependency(0xc, &dylib(name.to_bytes_with_nul()));
        }
        assert_eq!(unsafe { &*DIRECT.get() }, &[mh]);
        assert_eq!(cache_segments(mh, &mut [0; 72]).unwrap().text, Some((mh, vm::kPage)));
        assert!(cache_segments(mh, &mut [0; 71]).is_none());
        // Exercise a complete pass as well as cancellation. An idle or
        // cancelled worker must not issue more reads against an old cache.
        STATE.store(RUNNING, Ordering::Release);
        prefetch(&[mh]);
        finish();
        assert_eq!(warm(mh, vm::kPage, vm::host_page(), MIB), 0);
        begin_launch(c"/Applications/A.app/A", true);
        assert_ne!(WINDOW.deadline.load(Ordering::Acquire), 0);
        before_fork();
        assert_eq!(STATE.load(Ordering::Acquire), IDLE);
        after_fork_child();
        assert_eq!(WINDOW.claim(MIB, || unreachable!()), 0);
        begin_launch(c"/Applications/A.app/A", true);
        reset_for_exec();
        assert_eq!(STATE.load(Ordering::Acquire), IDLE);
        assert!(unsafe { (&*DIRECT.get()).is_empty() });
        assert_eq!(WINDOW.claim(MIB, || unreachable!()), 0);
    }
}
