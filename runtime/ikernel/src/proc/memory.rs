// SPDX-License-Identifier: GPL-3.0-or-later

//! Guest dirty tracking and idle priority. State belongs to a process slot under the table lock.

use super::*;

const TRACKED: u32 = 1;
const IDLE_EXIT: u32 = 2;
const DEFER: u32 = 4;
const LAUNCHING: u32 = 8;
const DEFER_ALWAYS: u32 = 16;
const SECOND: i64 = 1_000_000_000;
const CONTROL_BUFFER_MAX: u64 = 65_536;
pub(crate) const GET_PRIORITY_LIST: u32 = 1;

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub(super) struct Dirty {
    flags: u32,
    own: bool,
    other: bool,
    clean_at: i64,
}

impl Dirty {
    fn dirty(&self) -> bool {
        self.own || self.other
    }
    pub(super) fn busy(&self, now: i64) -> bool {
        self.flags & TRACKED != 0 && (self.dirty() || now.saturating_sub(self.clean_at) < 10 * SECOND)
    }
    fn update(&mut self, flavor: c_int, value: u32, own: bool, now: i64) -> Sys {
        match flavor {
            1 => {
                let defer = value & (DEFER | DEFER_ALWAYS);
                if (value & TRACKED == 0 && value & (IDLE_EXIT | LAUNCHING) != 0)
                    || defer == (DEFER | DEFER_ALWAYS)
                    || (defer != 0 && value & IDLE_EXIT == 0)
                {
                    return Sys::fail(d::EINVAL_);
                }
                if value & TRACKED != 0 && self.flags & TRACKED == 0 {
                    self.clean_at = now;
                }
                self.flags |= value;
            }
            2 => {
                if self.flags & TRACKED == 0 {
                    return Sys::fail(d::EINVAL_);
                }
                let mark = if own { &mut self.own } else { &mut self.other };
                if *mark == (value != 0) {
                    return Sys::fail(d::EALREADY_);
                }
                *mark = value != 0;
                if !self.dirty() {
                    self.clean_at = now;
                }
            }
            3 => {
                // libproc reports only the target's own mark. Both marks protect busy work.
                let visible = self.flags & (TRACKED | IDLE_EXIT | LAUNCHING) | if self.own { 4 } else { 0 };
                return Sys::ok(visible as u64);
            }
            4 => {
                if self.flags & TRACKED == 0 || value & (LAUNCHING | DEFER | DEFER_ALWAYS) == 0 {
                    return Sys::fail(d::EINVAL_);
                }
                self.flags &= !(value & LAUNCHING);
                if value & (DEFER | DEFER_ALWAYS) != 0 {
                    self.flags &= !(DEFER | DEFER_ALWAYS);
                }
            }
            _ => {}
        }
        Sys::ok(0)
    }
}

pub(crate) fn dirty_control(pid: i32, flavor: c_int, value: u32) -> Sys {
    let now = steady_now_ns();
    let t = table_ptr();
    let mut oom_update: Option<(libc::pid_t, i32)> = None;
    // SAFETY: the table lock covers the caller's identity, lookup and dirty transition.
    let result = unsafe {
        let _hold = shm::Hold::new(&(*t).lock);
        let me = self_ptr();
        let p = by_pid(t, pid);
        if p.is_null() || ((*p).exited && flavor != 3) {
            return Sys::fail(d::ESRCH_);
        }
        if flavor == 1 && p != me && (*p).ppid != (*me).pid && (*cred()).euid != 0 {
            return Sys::fail(d::EPERM_);
        }
        if matches!(flavor, 2 | 4) && !may_signal(&*me, &*cred(), &*p, libc::SIGKILL) {
            return Sys::fail(d::EPERM_);
        }
        let result = (*p).dirty.update(flavor, value, p == me, now);
        if result.err == 0 && matches!(flavor, 1 | 2) {
            (*p).memstat.transition((*p).dirty, now);
            oom_update = record_oom_update(&mut *p);
        }
        result
    };
    if let Some((host, adj)) = oom_update {
        sync_host_oom_adj(host, adj);
    }
    result
}

/// Minimum Linux `oom_score_adj` for any guest process (matches xnuhost's `GUEST_OOM_SCORE_ADJ`).
/// Keeps every iOS process +300 ahead of `xnuhost` and `ikernel-gpuhost` (500) so the Linux OOM
/// killer reclaims a guest process instead of terminating the GPU host or panicking the device.
pub(super) const GUEST_OOM_FLOOR: i32 = 800;

/// Maps XNU process jetsam state into a Linux `oom_score_adj` within `[800, 950]`:
/// - `800`: `launchd` and core protected daemons (`SpringBoard`, `backboardd`, `runningboardd`, …)
/// - `840`: foreground / user-initiated apps (`band >= 90`)
/// - `890`: active background apps and regular daemons
/// - `940`: active non-WebKit `.appex/` extensions
/// - `950`: idle, clean-idle, or suspended processes (evicted first under Linux OOM)
pub(super) fn linux_oom_score_adj(pid: i32, path: &[u8], band: i16, suspended: bool, clean_idle: bool) -> i32 {
    if pid <= 1 || protected_daemon(path) {
        return GUEST_OOM_FLOOR;
    }
    if suspended || clean_idle || band <= 20 {
        return 950;
    }
    if band >= 90 {
        return 840;
    }
    if is_dup_capped_appex(path) && band <= 30 {
        return 940;
    }
    890
}

/// Updates `p.memstat.oom_adj` under the table lock and returns `(host_pid, adj)` when the
/// Linux `/proc/<host_pid>/oom_score_adj` rank changed and should be synced after dropping the lock.
pub(super) fn record_oom_update(p: &mut Proc) -> Option<(libc::pid_t, i32)> {
    if p.exited || p.host_pid <= 0 {
        return None;
    }
    let path = cbuf(&p.path).to_bytes();
    let suspended = p.suspend_count.load(Ordering::Acquire) > 0 || p.held_since.load(Ordering::Acquire) > 0;
    let band = reclaim_band(p);
    let adj = linux_oom_score_adj(p.pid, path, band, suspended, p.dirty.clean_idle());
    if p.memstat.oom_adj == adj as i16 {
        return None;
    }
    p.memstat.oom_adj = adj as i16;
    Some((p.host_pid, adj))
}

/// Best-effort write of `/proc/<host_pid>/oom_score_adj` outside the shared process lock.
pub(super) fn sync_host_oom_adj(host_pid: libc::pid_t, adj: i32) {
    if host_pid <= 0 {
        return;
    }
    let adj = adj.clamp(GUEST_OOM_FLOOR, 1000);
    let mut path = [0u8; 40];
    let mut len = 0usize;
    let push = |dst: &mut [u8; 40], pos: &mut usize, src: &[u8]| {
        let n = src.len().min(dst.len().saturating_sub(*pos + 1));
        dst[*pos..*pos + n].copy_from_slice(&src[..n]);
        *pos += n;
    };
    push(&mut path, &mut len, b"/proc/");
    let mut num = [0u8; 12];
    let mut v = host_pid as u32;
    let mut i = num.len();
    loop {
        i -= 1;
        num[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    push(&mut path, &mut len, &num[i..]);
    push(&mut path, &mut len, b"/oom_score_adj");
    path[len] = 0;

    let mut val = [0u8; 12];
    let mut a = adj as u32;
    let mut j = val.len();
    loop {
        j -= 1;
        val[j] = b'0' + (a % 10) as u8;
        a /= 10;
        if a == 0 {
            break;
        }
    }
    let bytes = &val[j..];
    // SAFETY: NUL-terminated stack path and valid stack buffer; best-effort write on Linux procfs.
    unsafe {
        let fd = libc::open(path.as_ptr().cast(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd >= 0 {
            let _ = libc::write(fd, bytes.as_ptr().cast(), bytes.len());
            libc::close(fd);
        }
    }
}

#[derive(Default, Clone, Copy)]
#[repr(C)]
pub(super) struct Status {
    user_data: u64,
    idle_since: i64,
    priority_started: u64,
    requested: i16,
    effective: i16,
    assertion: i16,
    oom_adj: i16,
    assigned: bool,
    updated: bool,
    head: bool,
    managed: bool,
    elevated: bool,
    relaunch: u8,
}

impl Dirty {
    fn clean_idle(self) -> bool {
        self.flags & (TRACKED | IDLE_EXIT) == TRACKED | IDLE_EXIT && !self.dirty()
    }
}

impl Status {
    pub(super) fn begin_priority_band(&mut self) {
        self.priority_started = crate::commpage::absolute_time();
    }

    fn normalize(priority: i32) -> Result<i16, c_int> {
        match priority {
            -2 | 0..=20 => Ok(0),
            -1 => Ok(180),
            21..=210 => Ok(priority as i16),
            _ => Err(d::EINVAL_),
        }
    }
    fn requested(self) -> i16 {
        if self.updated {
            self.requested
        } else {
            180
        }
    }
    pub(super) fn band(self) -> Option<i16> {
        self.assigned.then_some(if self.head && self.effective == 0 { -2 } else { self.effective })
    }
    fn apply(&mut self, mut target: i16, dirty: Dirty, now: i64, raw: i32) {
        if target == 0 && !(dirty.clean_idle() || (self.managed && self.assertion == 0)) {
            target = 30
        }
        self.head = raw == -2;
        if self.elevated && !matches!(raw, -2 | 1..=20) {
            target = target.max(40)
        }
        if target == 0 && (!self.assigned || self.effective != 0) {
            self.idle_since = now
        }
        if !self.assigned || self.effective != target || self.head && target == 0 {
            self.begin_priority_band();
        }
        self.effective = target;
        self.assigned = true;
    }
    fn priority(&mut self, raw: i32, data: u64, assertion: bool, dirty: Dirty, now: i64) -> Result<(), c_int> {
        let norm = Self::normalize(raw)?;
        self.updated = true;
        self.user_data = data;
        let target = if assertion {
            self.assertion = norm;
            if dirty.flags & TRACKED != 0 && !dirty.clean_idle() {
                norm.max(self.requested())
            } else {
                norm
            }
        } else {
            self.requested = norm;
            norm.max(self.assertion)
        };
        self.apply(target, dirty, now, raw);
        Ok(())
    }
    fn transition(&mut self, dirty: Dirty, now: i64) {
        let target = if dirty.clean_idle() { 0 } else { self.requested() };
        self.apply(target.max(self.assertion), dirty, now, 0);
    }
    fn elevate(&mut self, on: bool, immediate: bool, dirty: Dirty, now: i64) {
        if on == self.elevated {
            return;
        }
        self.elevated = on;
        if !immediate {
            return;
        }
        let current = if self.assigned {
            self.effective
        } else if dirty.clean_idle() {
            0
        } else {
            180
        };
        if on && current < 40 {
            self.apply(40, dirty, now, 0)
        }
        if !on && current == 40 {
            self.apply(self.assertion, dirty, now, 0)
        }
    }
    pub(super) fn apply_spawn(&mut self, proc_type: u32, jetsam_flags: u16, priority: i32, dirty: Dirty, now: i64) {
        if jetsam_flags & 0x8000 != 0 && (jetsam_flags & 1 == 0 || !self.updated) {
            let p = if proc_type == 0x700 { 150 } else { priority };
            let _ = self.priority(p, 0, false, dirty, now);
        }
        let relaunch = ((jetsam_flags >> 4) & 3) as u8;
        if relaunch != 0 {
            self.relaunch = relaunch
        }
    }
}

fn i32_at(blob: &[u8], off: usize) -> i32 {
    i32::from_ne_bytes(blob[off..off + 4].try_into().unwrap())
}
fn cookie(blob: &[u8], off: usize) -> u64 {
    u64::from_ne_bytes(blob[off..off + 8].try_into().unwrap())
}

const PRIORITY_ENTRY_SIZE: usize = 24;
const PRIORITY_ENTRY_V2_SIZE: usize = 128;

struct PriorityEntry {
    pid: i32,
    priority: i32,
    user_data: u64,
    limit: i32,
    state: u32,
    started: u64,
    idle_head: bool,
}

impl PriorityEntry {
    fn new(p: &Proc, limit: i32) -> Self {
        let (status, dirty) = (p.memstat, p.dirty);
        let priority = match p.pid {
            1 => 999, // XNU's internal priority for launchd.
            _ if status.assigned => i32::from(status.effective),
            _ => i32::from(status.requested()),
        };
        let tracked = dirty.flags & TRACKED != 0;
        let idle_exit = dirty.flags & IDLE_EXIT != 0;
        let asserted = status.assertion != 0;
        let suspended = p.suspend_count.load(Ordering::Acquire) > 0 || p.held_since.load(Ordering::Acquire) > 0;
        let active = if status.elevated && priority == 40 {
            true
        } else if tracked {
            dirty.dirty() || (idle_exit && priority > 0)
        } else if status.managed {
            asserted
        } else {
            priority > 0
        };
        let flags = [
            (suspended, 0x001),
            (tracked, 0x008),
            (idle_exit, 0x010),
            (dirty.dirty(), 0x020),
            (asserted, 0x040),
            (active, 0x080),
        ];
        let mut state = flags.into_iter().filter(|&(set, _)| set).map(|(_, flag)| flag).fold(0, |a, b| a | b);
        if status.relaunch != 0 {
            state |= 0x100 << (status.relaunch - 1);
        }
        Self {
            pid: p.pid,
            priority,
            user_data: status.user_data,
            limit,
            state,
            started: status.priority_started,
            idle_head: status.head && priority == 0,
        }
    }

    fn legacy_bytes(&self) -> [u8; PRIORITY_ENTRY_SIZE] {
        let mut bytes = [0; PRIORITY_ENTRY_SIZE];
        bytes[..4].copy_from_slice(&self.pid.to_ne_bytes());
        bytes[4..8].copy_from_slice(&self.priority.to_ne_bytes());
        bytes[8..16].copy_from_slice(&self.user_data.to_ne_bytes());
        bytes[16..20].copy_from_slice(&self.limit.to_ne_bytes());
        bytes[20..24].copy_from_slice(&self.state.to_ne_bytes());
        bytes
    }
}

fn priority_list(t: *mut Table, pid: i32, addr: u64, len: u64) -> Sys {
    if len > CONTROL_BUFFER_MAX {
        return Sys::fail(d::EINVAL_);
    }
    let len = len as usize;
    if pid != 0 {
        if addr == 0 {
            return Sys::ok(PRIORITY_ENTRY_SIZE as u64);
        }
        if !matches!(len, PRIORITY_ENTRY_SIZE | PRIORITY_ENTRY_V2_SIZE) {
            return Sys::fail(d::EINVAL_);
        }
        let limit = crate::mig::default_task_limit_mb() as i32;
        // SAFETY: the lock protects the lookup and snapshot, including unreaped zombies.
        let entry = unsafe {
            let _hold = shm::Hold::new(&(*t).lock);
            let p = by_pid(t, pid);
            if p.is_null() {
                return Sys::fail(d::ESRCH_);
            }
            PriorityEntry::new(&*p, limit)
        };
        // XNU accepts either layout for a single PID and returns the legacy size for command 1.
        let mut bytes = [0; PRIORITY_ENTRY_V2_SIZE];
        bytes[..PRIORITY_ENTRY_SIZE].copy_from_slice(&entry.legacy_bytes());
        bytes[PRIORITY_ENTRY_SIZE..32].copy_from_slice(&entry.started.to_ne_bytes());
        if !trap::copy_out(addr, bytes.as_ptr().cast(), len) {
            return Sys::fail(d::EFAULT_);
        }
        return Sys::ok(PRIORITY_ENTRY_SIZE as u64);
    }

    let limit = crate::mig::default_task_limit_mb() as i32;
    let mut entries = Vec::new();
    if addr != 0 {
        entries.reserve_exact(kMaxProcs);
    }
    // SAFETY: walk the guest table under its lock. The snapshot is owned before copyout.
    unsafe {
        let _hold = shm::Hold::new(&(*t).lock);
        let processes = (&(*t).procs).iter().filter(|p| p.used && !p.exited && p.pid > 1);
        if addr == 0 {
            return Sys::ok((processes.count() * PRIORITY_ENTRY_SIZE) as u64);
        }
        entries.extend(processes.map(|p| PriorityEntry::new(p, limit)));
    }
    let size = entries.len() * PRIORITY_ENTRY_SIZE;
    if len < size {
        return Sys::fail(d::EINVAL_);
    }
    entries.sort_unstable_by_key(|e| {
        let (band, entered) = if e.idle_head { (-1, u64::MAX - e.started) } else { (e.priority, e.started) };
        (band, entered, e.pid)
    });
    let mut bytes = Vec::with_capacity(size);
    for entry in entries {
        bytes.extend_from_slice(&entry.legacy_bytes());
    }
    if size != 0 && !trap::copy_out(addr, bytes.as_ptr().cast(), size) {
        return Sys::fail(d::EFAULT_);
    }
    Sys::ok(size as u64)
}

pub(crate) fn control(cmd: u32, pid: i32, flags: u32, addr: u64, len: u64) -> Sys {
    let t = table_ptr();
    // SAFETY: inspect the caller under the process lock, copy guest buffers outside it.
    unsafe {
        let _hold = shm::Hold::new(&(*t).lock);
        if (*cred()).euid != 0 && !(*self_ptr()).memorystatus_entitled {
            return Sys::fail(d::EPERM_);
        }
    }
    if cmd == GET_PRIORITY_LIST {
        return priority_list(t, pid, addr, len);
    }
    let mut single = [0; 16];
    let mut group = Vec::new();
    if cmd == 100 {
        if flags & 8 == 0 {
            return Sys::ok(0);
        }
        if addr == 0 || !(1..=CONTROL_BUFFER_MAX).contains(&len) || len % 56 != 0 {
            return Sys::fail(d::EINVAL_);
        }
        group.resize(len as usize, 0u8);
        if !trap::copy_in(group.as_mut_ptr().cast(), addr, group.len()) {
            return Sys::fail(d::EFAULT_);
        }
        if i32_at(&group, 0) != 1 || group.chunks_exact(56).any(|e| Status::normalize(i32_at(e, 8)).is_err()) {
            return Sys::fail(d::EINVAL_);
        }
    } else if pid == 0 {
        return Sys::fail(d::EINVAL_);
    }
    if cmd == 2 {
        if flags & !1 != 0 || addr == 0 || len != 16 {
            return Sys::fail(d::EINVAL_);
        }
        if !trap::copy_in(single.as_mut_ptr().cast(), addr, 16) {
            return Sys::fail(d::EFAULT_);
        }
    }
    let now = steady_now_ns();
    let mut oom_updates: Vec<(libc::pid_t, i32)> = Vec::new();
    // SAFETY: lookup and updates share one lock. Group validation precedes all mutation.
    let res = unsafe {
        let _hold = shm::Hold::new(&(*t).lock);
        if cmd == 100 {
            for e in group.chunks_exact(56) {
                let id = i32_at(e, 4);
                if id <= 1 {
                    continue;
                }
                let p = by_pid(t, id);
                if !p.is_null() && !(*p).exited {
                    let _ = (*p).memstat.priority(i32_at(e, 8), cookie(e, 16), false, (*p).dirty, now);
                    if let Some(u) = record_oom_update(&mut *p) {
                        oom_updates.push(u);
                    }
                }
            }
            Sys::ok(0)
        } else {
            let p = by_pid(t, pid);
            if p.is_null() || (*p).exited {
                return Sys::fail(d::ESRCH_);
            }
            let status = &mut (*p).memstat;
            match cmd {
                16 => {
                    status.managed = flags != 0;
                    Sys::ok(0)
                }
                17 => return Sys::ok(status.managed as u64),
                _ if pid == 1 => return Sys::fail(d::EPERM_),
                14 | 15 => {
                    status.elevate(cmd == 14, flags != 0, (*p).dirty, now);
                    if let Some(u) = record_oom_update(&mut *p) {
                        oom_updates.push(u);
                    }
                    Sys::ok(0)
                }
                2 => {
                    if flags == 1 && !status.managed {
                        return Sys::fail(d::EPERM_);
                    }
                    if let Err(e) = status.priority(i32_at(&single, 0), cookie(&single, 8), flags == 1, (*p).dirty, now)
                    {
                        return Sys::fail(e);
                    }
                    if let Some(u) = record_oom_update(&mut *p) {
                        oom_updates.push(u);
                    }
                    Sys::ok(0)
                }
                _ => Sys::ok(0),
            }
        }
    };
    for (host, adj) in oom_updates {
        sync_host_oom_adj(host, adj);
    }
    res
}

static SESSION_START: AtomicI64 = AtomicI64::new(0);

pub(super) fn begin_session() {
    SESSION_START.store(steady_now_ns(), Ordering::Release);
}

#[derive(Clone, Copy)]
struct Reap {
    key: u64,
    at: i64,
    pinned: bool,
}

#[derive(Default)]
struct IdleHistory(Vec<Reap>);

impl IdleHistory {
    fn allow(&mut self, key: u64, since: i64) -> bool {
        let Some(record) = self.0.iter_mut().find(|r| r.key == key) else { return true };
        // A sibling that went idle before delivery is not a restart.
        if since > record.at && since - record.at < 300 * SECOND {
            record.pinned = true
        }
        !record.pinned
    }
    fn record(&mut self, key: u64, now: i64) {
        let record = Reap { key, at: now, pinned: false };
        if let Some(old) = self.0.iter_mut().find(|r| r.key == key) {
            *old = record
        } else if self.0.len() < kMaxProcs {
            self.0.push(record)
        } else if let Some(old) = self.0.iter_mut().min_by_key(|r| (r.pinned, r.at)) {
            *old = record
        }
    }
}

fn idle_since(path: &[u8], dirty: Dirty, s: Status, held: i64, now: i64) -> Option<i64> {
    if s.effective != 0
        || s.assertion > 0
        || s.elevated
        || s.relaunch > 1
        || dirty.flags & LAUNCHING != 0
        || dirty.dirty()
    {
        return None;
    }
    let tracked = dirty.flags & TRACKED != 0;
    if tracked && dirty.clean_at <= 0 {
        return None;
    }
    let managed = held > 0
        && s.managed
        && s.assigned
        && s.idle_since > 0
        && find(path, b".appex/").is_some()
        && pressure_tier_for(path, false, false, false) == Some(0);
    if !managed && !dirty.clean_idle() {
        return None;
    }
    let mut since = dirty.clean_at.max(s.idle_since);
    if managed {
        since = since.max(held)
    }
    let age = if dirty.flags & (DEFER | DEFER_ALWAYS) != 0 { 240 } else { 120 };
    if now.saturating_sub(since) < age * SECOND || protected_daemon(path) {
        return None;
    }
    let allowed = if find(path, b".appex/").is_some() {
        // The restrictive tier admits restartable widgets, posters and complications only.
        managed || pressure_tier_for(path, false, false, true) == Some(0)
    } else {
        find(path, b".app/").is_none() && (path.starts_with(b"/usr/libexec/") || path.starts_with(b"/System/Library/"))
    };
    allowed.then_some(since)
}

#[derive(PartialEq, Eq)]
struct Candidate {
    pid: i32,
    host: libc::pid_t,
    key: u64,
    since: i64,
}

impl Candidate {
    fn idle(p: &Proc, now: i64) -> Option<Self> {
        if p.pid <= 1 || p.kill_request.sender != 0 {
            return None;
        }
        let path = cbuf(&p.path).to_bytes();
        let since = idle_since(path, p.dirty, p.memstat, p.held_since.load(Ordering::Acquire), now)?;
        Some(Self { pid: p.pid, host: p.host_pid, key: ShedHistory::key(path), since })
    }
}

// Only launchd calls this, from the existing once-per-second memory pass.
pub(super) fn reap_idle(now: i64) {
    static HISTORY: std::sync::Mutex<IdleHistory> = std::sync::Mutex::new(IdleHistory(Vec::new()));
    if now.saturating_sub(SESSION_START.load(Ordering::Acquire)) < 90 * SECOND {
        return;
    }
    let mut candidates = Vec::with_capacity(kMaxProcs);
    let t = table_ptr();
    let mut live = 0;
    // SAFETY: copy only scalar identities under the table lock.
    unsafe {
        let _hold = shm::Hold::new(&(*t).lock);
        for p in &(*t).procs {
            if !p.used || p.exited || p.host_pid <= 0 {
                continue;
            }
            live += 1;
            if let Some(c) = Candidate::idle(p, now) {
                candidates.push(c)
            }
        }
    }
    if live <= 80 || candidates.is_empty() {
        return;
    }
    candidates.sort_unstable_by_key(|c| (c.since, c.pid));
    let mut history = HISTORY.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut count = 0;
    for c in candidates {
        if !history.allow(c.key, c.since) {
            continue;
        }
        if send_kill_if(c.pid, Some(c.host), KillRequest::jetsam(), |p| Candidate::idle(p, now).as_ref() == Some(&c))
            .is_ok()
        {
            history.record(c.key, now);
            count += 1;
            if count == 2 {
                break;
            }
        }
    }
}

#[cfg(test)]
mod idle_tests {
    use super::*;
    #[test]
    fn managed_extensions_require_both_idle_and_suspension() {
        let p = b"/A/Share.appex/Share";
        let s = Status { assigned: true, managed: true, idle_since: SECOND, ..Status::default() };
        let d = Dirty::default();
        let now = 124 * SECOND;
        assert_eq!(idle_since(p, d, s, 4 * SECOND, now), Some(4 * SECOND));
        assert_eq!(idle_since(p, d, s, 4 * SECOND, now - 1), None);
        assert_eq!(idle_since(p, d, s, 0, now), None);
        assert_eq!(idle_since(p, d, Status { managed: false, ..s }, SECOND, now), None);
        assert_eq!(idle_since(p, d, Status { idle_since: 5 * SECOND, ..s }, SECOND, now), None);
        assert_eq!(idle_since(b"/A/Content.appex/com.apple.WebKit.WebContent", d, s, SECOND, now), None);
        assert_eq!(idle_since(b"/A/Foo.app/Foo", d, s, SECOND, now), None);
    }
    #[test]
    fn idle_exit_limits_age_path_assertion_and_relaunch() {
        let idle_since = |path: &[u8], d, s, now| super::idle_since(path, d, s, 0, now);
        let mut dirty = Dirty { flags: TRACKED | IDLE_EXIT, clean_at: SECOND, ..Dirty::default() };
        let mut s = Status::default();
        let bin = b"/usr/libexec/example";
        let now = 121 * SECOND;
        assert_eq!(idle_since(bin, dirty, s, now), Some(SECOND));
        assert_eq!(idle_since(bin, dirty, s, now - 1), None);
        for path in [
            b"/usr/libexec/runningboardd".as_slice(),
            b"/System/Library/Foo.app/Foo",
            b"/A/Share.appex/Share",
            b"/System/Library/ExtensionKit/Extensions/PhotosPosterProvider.appex/PhotosPosterProvider",
        ] {
            assert_eq!(idle_since(path, dirty, s, now), None);
        }
        assert_eq!(idle_since(b"/A/ClockWidget.appex/ClockWidget", dirty, s, now), Some(SECOND));
        dirty.flags |= DEFER;
        assert_eq!(idle_since(bin, dirty, s, now), None);
        assert_eq!(idle_since(bin, dirty, s, 241 * SECOND), Some(SECOND));
        dirty.flags &= !DEFER;
        dirty.other = true;
        assert_eq!(idle_since(bin, dirty, s, now), None);
        dirty.other = false;
        for status in [Status { assertion: 30, ..s }, Status { elevated: true, ..s }, Status { relaunch: 2, ..s }] {
            assert_eq!(idle_since(bin, dirty, status, now), None)
        }
        s.idle_since = SECOND + 1;
        assert_eq!(idle_since(bin, dirty, s, now), None)
    }
    #[test]
    fn idle_exit_pins_respawns_but_allows_older_siblings() {
        let mut h = IdleHistory::default();
        h.record(1, 20 * SECOND);
        assert!(h.allow(1, 10 * SECOND));
        assert!(!h.allow(1, 21 * SECOND));
        assert!(!h.allow(1, 400 * SECOND));
        assert!(h.allow(2, 21 * SECOND));
        h.record(2, 30 * SECOND);
        assert!(h.allow(2, 330 * SECOND));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priority_list_copies_complete_entries_in_band_order() {
        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init_first(27);
        let page = vm::test_guest_page();
        let request = |pid, addr, len| {
            let mut ctx = Ctx { uc: null_mut(), th: null_mut() };
            crate::bsd::bsd(&mut ctx, crate::gen::B_memorystatus_control, &[1, pid, 0, addr, len])
        };

        // SAFETY: the test owns its guest page and synthetic process table.
        unsafe {
            let addr = page + 1;
            let bytes = addr as *mut u8;
            let read_i32 = |i| bytes.add(i).cast::<i32>().read_unaligned();
            let read_u64 = |i| bytes.add(i).cast::<u64>().read_unaligned();
            let processes = &mut (*table_ptr()).procs;
            for (slot, pid, priority, head) in
                [(1, 31, 0, false), (2, 33, 0, true), (3, 30, 60, false), (4, 34, 40, false), (5, 1, 0, false)]
            {
                let p = &mut processes[slot];
                p.used = true;
                p.pid = pid;
                p.memstat = Status { assigned: true, effective: priority, head, ..Status::default() };
            }
            processes[4].exited = true;
            processes[3].memstat.user_data = 0x5432_10ab_cdef_9876;
            processes[3].memstat.priority_started = 1234;
            processes[3].dirty = Dirty { flags: TRACKED | IDLE_EXIT, own: true, ..Dirty::default() };
            processes[3].suspend_count.store(1, Ordering::Relaxed);

            assert_eq!(request(99, 0, 0), Sys::ok(24));
            assert_eq!(request(99, addr, 24), Sys::fail(d::ESRCH_));
            assert_eq!(request(30, addr, 23), Sys::fail(d::EINVAL_));
            assert_eq!(request(30, 0, 65_537), Sys::fail(d::EINVAL_));
            assert_eq!(request(30, u64::MAX, 24), Sys::fail(d::EFAULT_));
            assert_eq!(request(34, addr, 24), Sys::ok(24)); // Unreaped PID remains queryable.
            assert_eq!(read_i32(0), 34);
            assert_eq!(request(1, addr, 24), Sys::ok(24));
            assert_eq!(read_i32(4), 999);

            bytes.write_bytes(0xa5, 129);
            assert_eq!(request(30, addr, 24), Sys::ok(24));
            assert_eq!((read_i32(0), read_i32(4)), (30, 60));
            assert_eq!(read_u64(8), 0x5432_10ab_cdef_9876);
            assert_eq!(read_i32(16), crate::mig::default_task_limit_mb() as i32);
            assert_eq!(read_i32(20), 0x0b9);
            assert_eq!(bytes.add(24).read(), 0xa5);
            assert_eq!(request(30, addr, 128), Sys::ok(24));
            assert_eq!(read_u64(24), 1234);
            assert!((32..128).all(|i| bytes.add(i).read() == 0));
            assert_eq!(bytes.add(128).read(), 0xa5);

            assert_eq!(request(0, 0, 0), Sys::ok(96));
            assert_eq!(request(0, addr, 95), Sys::fail(d::EINVAL_));
            assert_eq!(read_i32(0), 30);
            assert_eq!(request(0, addr, 97), Sys::ok(96));
            assert_eq!([0, 24, 48, 72].map(read_i32), [33, 31, 30, 27]);
            assert_eq!(read_i32(4), 0); // Idle-head placement is separate from reported priority.

            (*self_ptr()).cred.euid = 501;
            assert_eq!(request(0, 0, 0), Sys::fail(d::EPERM_));
            (*self_ptr()).memorystatus_entitled = true;
            assert_eq!(request(30, addr, 24), Sys::ok(24));
            libc::munmap(page as *mut c_void, vm::kPage as usize);
        }
    }

    #[test]
    fn jetsam_launch_dirty_and_inactive_transitions() {
        let mut s = Status::default();
        let mut dirty = Dirty::default();
        s.apply_spawn(0x700, 0x8030, 30, dirty, 1);
        assert_eq!((s.band(), s.relaunch), (Some(150), 3));
        s.apply_spawn(0, 0x8001, 30, dirty, 2);
        assert_eq!(s.band(), Some(150));
        s.priority(0, 7, false, dirty, 3).unwrap();
        assert_eq!((s.band(), s.user_data), (Some(30), 7));
        dirty.flags = TRACKED | IDLE_EXIT;
        s.transition(dirty, 4);
        assert_eq!((s.band(), s.idle_since), (Some(0), 4));
        s.elevate(true, true, dirty, 5);
        assert_eq!(s.band(), Some(40));
        s.elevate(false, true, dirty, 6);
        assert_eq!((s.band(), s.idle_since), (Some(0), 6));
        dirty.own = true;
        s.transition(dirty, 7);
        assert_eq!(s.band(), Some(30));
    }

    #[test]
    fn jetsam_group_validates_before_updating() {
        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init_first(27);
        let page = vm::test_guest_page();
        // SAFETY: this test owns both guest entries and the shared table.
        unsafe {
            let group = core::slice::from_raw_parts_mut(page as *mut i32, 28);
            group[..5].copy_from_slice(&[1, 27, 30, 0, 15]);
            group[14..17].copy_from_slice(&[1, 28, 211]);
            assert_eq!(control(100, 0, 8, page, 112), Sys::fail(d::EINVAL_));
            assert_eq!((*self_ptr()).memstat.band(), None);
            group[16] = 50;
            assert_eq!(control(100, 0, 9, page, 112), Sys::ok(0));
            assert_eq!((*self_ptr()).memstat.band(), Some(30));
            assert_eq!((*self_ptr()).memstat.user_data, 15);
            assert_eq!(control(100, 0, 8, page, 111), Sys::fail(d::EINVAL_));
            assert_eq!(control(100, 0, 8, u64::MAX, 56), Sys::fail(d::EFAULT_));
        }
    }

    #[test]
    fn linux_oom_score_adj_ranks_guest_jetsam_tiers_above_floor() {
        assert_eq!(linux_oom_score_adj(1, b"/sbin/launchd", 0, true, true), GUEST_OOM_FLOOR);
        assert_eq!(
            linux_oom_score_adj(42, b"/System/Library/CoreServices/SpringBoard.app/SpringBoard", 0, true, true),
            GUEST_OOM_FLOOR
        );
        assert_eq!(linux_oom_score_adj(43, b"/usr/libexec/backboardd", 0, false, true), GUEST_OOM_FLOOR);
        assert_eq!(linux_oom_score_adj(100, b"/var/containers/Bundle/YouTube.app/YouTube", 100, false, false), 840);
        assert_eq!(linux_oom_score_adj(100, b"/var/containers/Bundle/YouTube.app/YouTube", 50, false, false), 890);
        assert_eq!(linux_oom_score_adj(100, b"/var/containers/Bundle/YouTube.app/YouTube", 0, false, false), 950);
        assert_eq!(linux_oom_score_adj(100, b"/var/containers/Bundle/YouTube.app/YouTube", 100, true, false), 950);
        assert_eq!(linux_oom_score_adj(101, b"/usr/libexec/some-bg-daemon", 30, false, true), 950);
        assert_eq!(linux_oom_score_adj(102, b"/A/ClockWidget.appex/ClockWidget", 30, false, false), 940);
        assert_eq!(
            linux_oom_score_adj(103, b"/A/Content.appex/com.apple.WebKit.WebContent", 30, false, false),
            890
        );
        for band in [-2, 0, 10, 30, 50, 90, 100, 180] {
            let adj = linux_oom_score_adj(200, b"/usr/libexec/example", band, false, false);
            assert!((GUEST_OOM_FLOOR..=950).contains(&adj));
        }
    }

    #[test]
    fn dirty_marks_observe_ownership_and_clean_grace() {
        let mut d = Dirty::default();
        for flags in [IDLE_EXIT, LAUNCHING, TRACKED | DEFER, TRACKED | IDLE_EXIT | DEFER | DEFER_ALWAYS] {
            assert_eq!(d.update(1, flags, true, 1), Sys::fail(d::EINVAL_));
        }
        assert_eq!(d.update(1, TRACKED | IDLE_EXIT | LAUNCHING, true, 1), Sys::ok(0));
        assert_eq!(d.update(4, LAUNCHING, true, 2), Sys::ok(0));
        assert_eq!(d.update(2, 1, false, 3), Sys::ok(0));
        assert_eq!(d.update(2, 1, false, 4), Sys::fail(d::EALREADY_));
        assert_eq!(d.update(3, 0, true, 5), Sys::ok(3));
        assert_eq!(d.update(2, 1, true, 6), Sys::ok(0));
        assert_eq!(d.update(3, 0, true, 7), Sys::ok(7));
        assert_eq!(d.update(2, 0, false, 8), Sys::ok(0));
        assert!(d.busy(30 * SECOND));
        assert_eq!(d.update(2, 0, true, 31 * SECOND), Sys::ok(0));
        assert!(d.busy(41 * SECOND - 1));
        assert!(!d.busy(41 * SECOND));
    }
}
