// SPDX-License-Identifier: GPL-3.0-or-later

//! The FairPlayIOKit user-space relay (owner, 2026-12-10): a call this bridge does not implement in
//! software is handed to the registered handler (`tools/sapd/fairplay_serve.c`, liboneios-fairplay.dylib
//! in `fairplayd.H2`) and its answer is returned.
//!
//! Same wire as the hosted `OneiOSFairPlay.cpp` and the companion:
//! - a relay connection is opened with IOServiceOpen type `0x4f4e45` ("ONE");
//! - selector 0 registers it with the service; the registering task must hold
//!   `com.apple.private.FairPlayIOKitUserClient.access`;
//! - selector 1 ("next") writes `[u32 id][u32 selector][u32 len][bytes]` and sleeps up to a second;
//! - selector 2 ("answer") reads `[u32 id][u32 status][u32 len][bytes]`.
//!
//! Native iKernel runs every guest process as its own forked host process, so the relay slots and their
//! futex words live in the shared arena (`shm::make`), which every process shares at the same address.
//! No host threads or process-private locks are involved: a wait is a shared futex on the request's word.

use core::sync::atomic::{AtomicU32, Ordering};

// IOReturn codes (the iokit.rs constants are private to the iokit module).
const kIOReturnSuccess: i32 = 0;
const kIOReturnBadArgument: i32 = 0xe000_02c2_u32 as i32;
const kIOReturnBusy: i32 = 0xe000_02d5_u32 as i32;
const kIOReturnTimeout: i32 = 0xe000_02d6_u32 as i32;
const kIOReturnNotPermitted: i32 = 0xe000_02e2_u32 as i32;
const kIOReturnNotAttached: i32 = 0xe000_02d9_u32 as i32;
const kIOReturnNotFound: i32 = 0xe000_02f0_u32 as i32;
const kIOReturnNoSpace: i32 = 0xe000_02db_u32 as i32;
use crate::global::Global;
use crate::shm;

pub(super) const TYPE: u32 = 0x4f4e45;
const SLOTS: usize = 4;
const MAX_INPUT: usize = 552;
const HEAD: usize = 12;
const WAIT_MS: i64 = 5000;
const NEXT_MS: i64 = 1000;
const ENTITLEMENT: &[u8] = b"com.apple.private.FairPlayIOKitUserClient.access";
const LOGS: u32 = 16;

#[repr(C)]
struct Slot {
    /// bumped on answer: a shared futex word (`shm::wait`)
    word: AtomicU32,
    state: AtomicU32, // 0 free, 1 queued, 2 taken, 3 answered
    id: AtomicU32,
    selector: AtomicU32,
    len: AtomicU32,
    out_len: AtomicU32,
    status: AtomicU32,
    input: core::cell::UnsafeCell<[u8; MAX_INPUT]>,
    output: core::cell::UnsafeCell<[u8; MAX_INPUT]>,
}

impl Slot {
    const fn new() -> Self {
        Self {
            word: AtomicU32::new(0),
            state: AtomicU32::new(0),
            id: AtomicU32::new(0),
            selector: AtomicU32::new(0),
            len: AtomicU32::new(0),
            out_len: AtomicU32::new(0),
            status: AtomicU32::new(0),
            input: core::cell::UnsafeCell::new([0; MAX_INPUT]),
            output: core::cell::UnsafeCell::new([0; MAX_INPUT]),
        }
    }
}

#[repr(C)]
struct Relay {
    /// shared futex word bumped when a request is queued (a waiting "next" wakes)
    queued: AtomicU32,
    /// the pid of the registering connection's process (0: no handler)
    owner: AtomicU32,
    next_id: AtomicU32,
    logged: AtomicU32,
    slots: [Slot; SLOTS],
}

impl Relay {
    const fn new() -> Self {
        Self {
            queued: AtomicU32::new(0),
            owner: AtomicU32::new(0),
            next_id: AtomicU32::new(1),
            logged: AtomicU32::new(0),
            slots: [const { Slot::new() }; SLOTS],
        }
    }
}

static RELAY: Global<*mut Relay> = Global::new(core::ptr::null_mut());

pub(super) fn init_shm() {
    // SAFETY: startup, before guest processes fork.
    unsafe { *RELAY.get() = shm::make::<Relay>(1) };
}

/// A process-local relay for host tests that never called init_shm.
#[repr(transparent)]
struct SyncRelay(Relay);
unsafe impl Sync for SyncRelay {}
static FALLBACK_RELAY: SyncRelay = SyncRelay(Relay::new());

fn relay() -> &'static Relay {
    // SAFETY: allocated once in init_shm before any guest forks (the arena address is shared by every process);
    // a host test that never called init_shm uses a process-local fallback.
    let p = unsafe { *RELAY.get() };
    if p.is_null() {
        &FALLBACK_RELAY.0
    } else {
        unsafe { &*p }
    }
}

fn who() -> Vec<u8> {
    // SAFETY: written only by exec_image before any thread of the new image runs.
    let exe = unsafe { &*crate::g_exe_path.get() };
    let len = exe.iter().position(|&b| b == 0).unwrap_or(exe.len());
    let base = exe[..len].iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
    let mut v = exe[base..len].to_vec();
    v.push(0);
    v
}

fn now_ms() -> i64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes a local timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as i64 * 1000 + ts.tv_nsec as i64 / 1_000_000
}

fn log_relay(what: &[u8], selector: u32, id: u32, len: usize) {
    let n = relay().logged.fetch_add(1, Ordering::Relaxed);
    if n >= LOGS {
        return;
    }
    let who = who();
    logf!(
        "ikernel: oneios-fairplay: relay %s: selector %u (id %u, %u bytes) from %s",
        what.as_ptr() as *const core::ffi::c_char,
        selector as core::ffi::c_uint,
        id as core::ffi::c_uint,
        len as core::ffi::c_uint,
        who.as_ptr() as *const core::ffi::c_char
    );
}

/// True when the calling task's executable holds the relay entitlement (ABI-fairplayd.md section 2).
fn caller_entitled() -> bool {
    let exe = unsafe { crate::global::cbuf(&*crate::g_exe_path.get()) };
    let key = core::ffi::CStr::from_bytes_with_nul(b"com.apple.private.FairPlayIOKitUserClient.access\0").unwrap();
    let mut value = [0u8; 32];
    crate::trap::entitlement(exe, key, &mut value) && value[0] != 0
}

fn owner_pid() -> u32 {
    relay().owner.load(Ordering::Acquire)
}

fn pid_alive(pid: i32) -> bool {
    pid > 0 && crate::proc::task_of_pid(pid) >= 0
}

/// selector 0 on a relay connection: register. Only a task with the entitlement may register; a second
/// registering process gets kIOReturnBusy while the first is registered.
pub(super) fn register() -> i32 {
    if !caller_entitled() {
        let who = who();
        logf!(
            "ikernel: oneios-fairplay: relay registration refused: %s has no com.apple.private.FairPlayIOKitUserClient.access entitlement",
            who.as_ptr() as *const core::ffi::c_char
        );
        return kIOReturnNotPermitted;
    }
    let me = crate::proc::self_pid() as u32;
    let mut prev = relay().owner.load(Ordering::Acquire);
    if prev != 0 && !pid_alive(prev as i32) {
        relay().owner.compare_exchange(prev, 0, Ordering::AcqRel, Ordering::Acquire).ok();
        prev = relay().owner.load(Ordering::Acquire);
    }
    match prev {
        0 => {
            relay().owner.compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire).is_ok();
        }
        p if p == me => {}
        _ => return kIOReturnBusy,
    }
    if owner_pid() == me {
        kIOReturnSuccess
    } else {
        kIOReturnBusy
    }
}

fn owns_relay() -> bool {
    let me = crate::proc::self_pid() as u32;
    owner_pid() == me && me != 0
}

/// selector 1: the oldest request nobody has taken, or kIOReturnTimeout after a second. The whole frame
/// must fit the caller's output, or the request stays queued for a larger buffer.
pub(super) fn next(cap: usize) -> Result<Vec<u8>, i32> {
    if !owns_relay() {
        return Err(kIOReturnNotAttached);
    }
    if cap < HEAD {
        return Err(kIOReturnBadArgument);
    }
    let deadline = now_ms() + NEXT_MS;
    loop {
        for slot in &relay().slots {
            if slot.state.load(Ordering::Acquire) != 1 {
                continue;
            }
            let len = slot.len.load(Ordering::Acquire) as usize;
            let need = HEAD + len;
            if need > cap {
                return Err(kIOReturnNoSpace);
            }
            if slot.state.compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire).is_err() {
                continue;
            }
            let mut buf = vec![0u8; need];
            buf[0..4].copy_from_slice(&slot.id.load(Ordering::Acquire).to_le_bytes());
            buf[4..8].copy_from_slice(&slot.selector.load(Ordering::Acquire).to_le_bytes());
            buf[8..12].copy_from_slice(&(len as u32).to_le_bytes());
            // SAFETY: the slot is ours (state 2) and lives in shared memory.
            unsafe { core::ptr::copy_nonoverlapping(slot.input.get().cast::<u8>(), buf.as_mut_ptr().add(HEAD), len) };
            return Ok(buf);
        }
        let left = deadline - now_ms();
        if left <= 0 {
            return Err(kIOReturnTimeout);
        }
        let seen = relay().queued.load(Ordering::Acquire);
        shm::wait(&relay().queued, seen, left * 1_000_000, None);
    }
}

/// selector 2: [u32 id][u32 status][u32 len][bytes] answers the queued request.
pub(super) fn answer(input: &[u8]) -> Result<Vec<u8>, i32> {
    if !owns_relay() {
        return Err(kIOReturnNotAttached);
    }
    if input.len() < HEAD {
        return Err(kIOReturnBadArgument);
    }
    let id = u32::from_le_bytes(input[0..4].try_into().unwrap());
    let status = u32::from_le_bytes(input[4..8].try_into().unwrap());
    let out_len = u32::from_le_bytes(input[8..12].try_into().unwrap()) as usize;
    if out_len > input.len() - HEAD || out_len > MAX_INPUT {
        return Err(kIOReturnBadArgument);
    }
    for slot in &relay().slots {
        if slot.state.load(Ordering::Acquire) == 2 && slot.id.load(Ordering::Acquire) == id {
            slot.status.store(status, Ordering::Release);
            slot.out_len.store(out_len as u32, Ordering::Release);
            // SAFETY: the slot is taken (state 2) and lives in shared memory.
            unsafe {
                core::ptr::copy_nonoverlapping(input.as_ptr().add(HEAD), slot.output.get().cast::<u8>(), out_len)
            };
            slot.state.store(3, Ordering::Release);
            slot.word.fetch_add(1, Ordering::Release);
            shm::futex_wake_all(&slot.word);
            return Ok(Vec::new());
        }
    }
    Err(kIOReturnNotFound)
}

/// The caller's side: queue the frame, wait for the handler's answer, return it. A handler that is not
/// registered or does not answer within 5 s gives None so the caller falls back to the software answer
/// (selector 21 answered in place, any other selector with the 4-byte word).
pub(super) fn call(selector: u32, input: &[u8], out_cap: usize) -> Option<Vec<u8>> {
    if input.len() > MAX_INPUT || owner_pid() == 0 {
        return None;
    }
    if !pid_alive(owner_pid() as i32) {
        relay().owner.store(0, Ordering::Release);
        return None;
    }
    let mut slot = None;
    for s in &relay().slots {
        if s.state.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            slot = Some(s);
            break;
        }
    }
    let slot = match slot {
        Some(s) => s,
        None => return None,
    };
    let id = relay().next_id.fetch_add(1, Ordering::Relaxed);
    slot.id.store(id, Ordering::Release);
    slot.selector.store(selector, Ordering::Release);
    slot.len.store(input.len() as u32, Ordering::Release);
    slot.out_len.store(0, Ordering::Release);
    slot.status.store(kIOReturnTimeout as u32, Ordering::Release);
    // SAFETY: the slot is ours (state 1) and lives in shared memory.
    unsafe { core::ptr::copy_nonoverlapping(input.as_ptr(), slot.input.get().cast::<u8>(), input.len()) };
    relay().queued.fetch_add(1, Ordering::Release);
    shm::futex_wake_all(&relay().queued);

    let deadline = now_ms() + WAIT_MS;
    loop {
        if slot.state.load(Ordering::Acquire) == 3 {
            break;
        }
        let left = deadline - now_ms();
        if left <= 0 {
            break;
        }
        let seen = slot.word.load(Ordering::Acquire);
        shm::wait(&slot.word, seen, left * 1_000_000, None);
    }
    let answered = slot.state.load(Ordering::Acquire) == 3;
    let status = slot.status.load(Ordering::Acquire);
    let out_len = slot.out_len.load(Ordering::Acquire) as usize;
    let result = if answered && status == kIOReturnSuccess as u32 && out_len <= out_cap {
        let mut out = vec![0u8; out_len];
        // SAFETY: the slot is answered (state 3) and lives in shared memory.
        unsafe { core::ptr::copy_nonoverlapping(slot.output.get().cast::<u8>(), out.as_mut_ptr(), out_len) };
        Some(out)
    } else {
        None
    };
    slot.state.store(0, Ordering::Release);
    log_relay(
        if result.is_some() {
            b"answered\0"
        } else if !answered {
            b"no answer\0"
        } else {
            b"not answered by the handler\0"
        },
        selector,
        id,
        if result.is_some() { out_len } else { input.len() },
    );
    result
}
