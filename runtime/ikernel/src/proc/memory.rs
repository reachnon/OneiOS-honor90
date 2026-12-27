// SPDX-License-Identifier: GPL-3.0-or-later

//! Guest dirty tracking and idle priority. State belongs to a process slot under the table lock.

use super::*;

const TRACKED: u32 = 1;
const IDLE_EXIT: u32 = 2;
const DEFER: u32 = 4;
const LAUNCHING: u32 = 8;
const DEFER_ALWAYS: u32 = 16;
const SECOND: i64 = 1_000_000_000;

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
    // SAFETY: the table lock covers the caller's identity, lookup and dirty transition.
    unsafe {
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
        (*p).dirty.update(flavor, value, p == me, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
