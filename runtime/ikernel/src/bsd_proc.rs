// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_proc.cpp (G1): proc_info (namespace idroid::trap). The queries about this process that libSystem,
//! libdispatch and Foundation make about themselves.

use core::ffi::c_int;
use core::sync::atomic::{AtomicI64, Ordering};

use crate::darwin as d;
use crate::global::cbuf;
use crate::loader;
use crate::path;
use crate::proc;
use crate::trap::{Ctx, Sys};
use crate::{bsd_fs, memobj, vm};

fn exe_name(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/') {
        Some(s) => &path[s + 1..],
        None => path,
    }
}

/// time_t g_start = time(nullptr): C++ dynamic initialization, so set by a constructor at load.
static g_start: AtomicI64 = AtomicI64::new(0);

extern "C" fn init_g_start() {
    // SAFETY: time(NULL) has no precondition.
    g_start.store(unsafe { libc::time(core::ptr::null_mut()) } as i64, Ordering::Relaxed);
}

#[used]
#[link_section = ".init_array"]
static INIT_G_START: extern "C" fn() = init_g_start;

/// copy_out(buf, cap, src, len) of bsd_proc.cpp's anonymous namespace.
fn copy_out(buf: u64, cap: u64, src: &[u8]) -> Sys {
    let len = src.len();
    if cap < len as u64 {
        return Sys::fail(d::ENOMEM_);
    }
    if buf == 0 {
        return Sys::fail(d::EFAULT_);
    }
    // SAFETY: as the C++: buf is the guest's buffer of cap bytes.
    unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), buf as usize as *mut u8, len) };
    Sys::ok(len as u64)
}

/// strncpy(dst, src, n) into a zeroed buffer.
fn strncpy(dst: &mut [u8], src: &[u8]) {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
}

fn put_u32s(b: &mut [u8], v: &[u32]) {
    for (i, x) in v.iter().enumerate() {
        b[i * 4..i * 4 + 4].copy_from_slice(&x.to_ne_bytes());
    }
}

/// Darwin proc_uniqidentifierinfo, also the tail of proc_bsdinfowithuniqid.
fn unique_info(pid: i32, info: &proc::Info) -> [u8; 56] {
    let mut b = [0; 56];
    b[..16].copy_from_slice(&info.uuid);
    b[16..24].copy_from_slice(&(pid as u64).to_ne_bytes());
    b[24..32].copy_from_slice(&(info.ppid as u64).to_ne_bytes());
    b[32..36].copy_from_slice(&1i32.to_ne_bytes()); // idversion, as in proc_info_extended_id
    b
}

/// proc_info_extended_id(callnum, pid, flavor, flags, ext_id, arg, buffer, buffersize): the
/// same queries, answered only if the pid still names the process the caller means
/// (PIF_COMPARE_IDVERSION 1: ext_id is its idversion; PIF_COMPARE_UNIQUEID 2: its unique
/// id). Here every process has idversion 1 and its pid as unique id.
pub fn proc_info_extended_id(c: &mut Ctx, a: &[u64]) -> Sys {
    let flags = a[3] as u32;
    if (flags & 3) == 3 {
        return Sys::fail(d::EINVAL_);
    }
    if a[0] as c_int == 2 {
        let pid = if a[1] as i32 != 0 { a[1] as i32 } else { proc::self_pid() };
        if ((flags & 1) != 0 && a[4] != 1) || ((flags & 2) != 0 && a[4] != pid as u64) {
            return Sys::fail(d::ESRCH_);
        }
    }
    let b: [u64; 6] = [a[0], a[1], a[2], a[5], a[6], a[7]];
    proc_info(c, &b)
}

/// Whether the caller may look into another process: itself, or root.
fn can_inspect(pid: i32) -> bool {
    pid == proc::self_pid() || proc::cred_copy().euid == 0
}

/// A host path as the guest names it, into a field of MAXPATHLEN bytes; "/" for one outside its root.
fn guest_path_field(host: &[u8], out: &mut [u8]) {
    let guest = match host.strip_prefix(path::root().to_bytes()) {
        Some([]) | None => b"/".as_slice(),
        Some(rest) if rest[0] == b'/' => rest,
        Some(_) => b"/",
    };
    let n = guest.len().min(out.len() - 1);
    out[..n].copy_from_slice(&guest[..n]);
}

/// PROC_PIDREGIONPATHINFO, its 2 and 3, and PROC_PIDREGIONPATH (flavors 8, 22, 23 and 31): the first mapping that
/// ends past the address `arg`, only a file's for all but flavor 8; for flavor 23 the first of a file on the volume
/// `arg`. The answer is a proc_regioninfo (96 bytes) and a vnode_info_path (1176), or for 31 a proc_regionpath: the
/// start, the length and the path.
fn region_path(pid: i32, flavor: c_int, arg: u64, buf: u64, cap: u64) -> Sys {
    let host = proc::host_pid_of(pid);
    if host <= 0 {
        return Sys::fail(d::ESRCH_);
    }
    if !can_inspect(pid) {
        return Sys::fail(d::EPERM_);
    }
    let maps = std::ffi::CString::new(format!("/proc/{host}/maps")).unwrap();
    let start = if flavor == 23 { vm::kGuestLo } else { arg.max(vm::kGuestLo) };
    let mut b = [0u8; 96 + 1176];
    let mut found = false;
    let opened = memobj::visit_maps_in(&maps, start, |lo, hi, off, prot, shared, name| {
        if lo >= vm::kGuestHi {
            return false;
        }
        let name = memobj::trim_spaces(name);
        let file = if name.starts_with(b"/") { name } else { b"" };
        if prot == 0 || (file.is_empty() && flavor != 8) {
            return true;
        }
        let Ok(host_path) = std::ffi::CString::new(file) else { return true };
        if flavor == 23 && bsd_fs::volume_dev(&host_path) as u32 as u64 != arg {
            return true;
        }
        found = true;
        let size = hi - lo;
        if flavor == 31 {
            b[..8].copy_from_slice(&lo.to_ne_bytes());
            b[8..16].copy_from_slice(&size.to_ne_bytes());
            guest_path_field(file, &mut b[16..16 + 1024]);
            return false;
        }
        // Protection, maximum protection, inheritance (copy), flags (PROC_REGION_SHARED) and offset.
        put_u32s(&mut b[..16], &[prot as u32, 7, 1, u32::from(shared)]);
        b[16..24].copy_from_slice(&off.to_ne_bytes());
        let share_mode: u32 = if shared { 4 } else { 2 }; // SM_TRUESHARED, SM_PRIVATE
        b[60..64].copy_from_slice(&share_mode.to_ne_bytes());
        b[80..88].copy_from_slice(&lo.to_ne_bytes());
        b[88..96].copy_from_slice(&size.to_ne_bytes());
        if !file.is_empty() {
            // SAFETY: zero is a valid stat, which stat(2) fills.
            let mut st: libc::stat = unsafe { core::mem::zeroed() };
            if unsafe { libc::stat(host_path.as_ptr(), &mut st) } == 0 {
                put_vinfo_stat(&mut b[96..96 + 136], &st);
                b[232..236].copy_from_slice(&bsd_fs::vnode_type(st.st_mode).to_ne_bytes());
            }
            guest_path_field(file, &mut b[248..]);
        }
        false
    });
    match (opened, found) {
        (false, _) => Sys::fail(d::ESRCH_),
        (_, false) => Sys::fail(d::EINVAL_),
        _ => copy_out(buf, cap, if flavor == 31 { &b[..16 + 1024] } else { &b }),
    }
}

/// struct vinfo_stat, the first 136 bytes of a vnode_info.
fn put_vinfo_stat(b: &mut [u8], st: &libc::stat) {
    put_u32s(&mut b[..4], &[st.st_dev as u32]);
    b[4..6].copy_from_slice(&(st.st_mode as u16).to_ne_bytes());
    b[6..8].copy_from_slice(&(st.st_nlink as u16).to_ne_bytes());
    b[8..16].copy_from_slice(&(st.st_ino as u64).to_ne_bytes());
    put_u32s(&mut b[16..24], &[st.st_uid, st.st_gid]);
    let times = [
        st.st_atime as i64,
        st.st_atime_nsec as i64,
        st.st_mtime as i64,
        st.st_mtime_nsec as i64,
        st.st_ctime as i64,
        st.st_ctime_nsec as i64,
        st.st_ctime as i64, // the birth time
        st.st_ctime_nsec as i64,
        st.st_size as i64,
        st.st_blocks as i64,
    ];
    for (field, v) in b[24..104].chunks_exact_mut(8).zip(times) {
        field.copy_from_slice(&v.to_ne_bytes());
    }
    put_u32s(&mut b[104..108], &[st.st_blksize as u32]);
    put_u32s(&mut b[116..120], &[st.st_rdev as u32]);
}

/// proc_info(callnum, pid, flavor, arg, buffer, buffersize)
pub fn proc_info(_c: &mut Ctx, a: &[u64]) -> Sys {
    let call = a[0] as c_int;
    let pid = a[1] as c_int;
    let flavor = a[2] as c_int;
    let buf = a[4];
    let cap = a[5];
    match call {
        1 => {
            // LISTPIDS
            if buf == 0 {
                return Sys::ok(4 * 64);
            }
            let p = proc::self_pid();
            copy_out(buf, cap, &p.to_ne_bytes())
        }
        2 => {
            // PIDINFO
            let pid = if pid == 0 { proc::self_pid() } else { pid };
            let mut target_path = [0u8; 512];
            let Some(info) = proc::info_with_path(pid, &mut target_path) else {
                return Sys::fail(d::ESRCH_);
            };
            let tpath = cbuf(&target_path).to_bytes();
            let cr = info.cred;
            match flavor {
                3 | 18 => {
                    // PROC_PIDTBSDINFO or PROC_PIDT_BSDINFOWITHUNIQID
                    let mut b = [0u8; 136 + 56];
                    let v: [u32; 12] = [
                        0x10, /*LP64*/
                        2,    /*SRUN*/
                        0,
                        pid as u32,
                        info.ppid as u32,
                        cr.euid,
                        cr.egid,
                        cr.ruid,
                        cr.rgid,
                        cr.svuid,
                        cr.svgid,
                        0,
                    ];
                    put_u32s(&mut b[..48], &v);
                    strncpy(&mut b[48..64], exe_name(tpath));
                    strncpy(&mut b[64..96], exe_name(tpath));
                    let pgid = pid as u32;
                    b[100..104].copy_from_slice(&pgid.to_ne_bytes());
                    let start = g_start.load(Ordering::Relaxed) as u64;
                    b[120..128].copy_from_slice(&start.to_ne_bytes());
                    if flavor == 3 {
                        return copy_out(buf, cap, &b[..136]);
                    }
                    b[136..].copy_from_slice(&unique_info(pid, &info));
                    copy_out(buf, cap, &b)
                }
                13 => {
                    // PROC_PIDT_SHORTBSDINFO
                    let mut b = [0u8; 64];
                    let v: [u32; 4] = [pid as u32, info.ppid as u32, pid as u32, 2];
                    put_u32s(&mut b[..16], &v);
                    strncpy(&mut b[16..32], exe_name(tpath));
                    let tail: [u32; 7] = [0x10 /*LP64*/, cr.euid, cr.egid, cr.ruid, cr.rgid, cr.svuid, cr.svgid];
                    put_u32s(&mut b[32..60], &tail);
                    copy_out(buf, cap, &b)
                }
                11 => {
                    // PROC_PIDPATHINFO: copies the NUL-terminated path and returns 0
                    let len = tpath.len() + 1;
                    if cap < len as u64 {
                        return Sys::fail(d::ENOMEM_);
                    }
                    // SAFETY: the guest's buffer of cap bytes; target_path holds the NUL at tpath.len().
                    unsafe { core::ptr::copy_nonoverlapping(target_path.as_ptr(), buf as usize as *mut u8, len) };
                    Sys::ok(0)
                }
                17 => copy_out(buf, cap, &unique_info(pid, &info)), // PROC_PIDUNIQIDENTIFIERINFO
                4 => {
                    // PROC_PIDTASKINFO: virtual/resident size, times, counts
                    let mut b = [0u8; 96];
                    let vsz: u64 = 1 << 32;
                    let rsz: u64 = 64 << 20;
                    b[0..8].copy_from_slice(&vsz.to_ne_bytes());
                    b[8..16].copy_from_slice(&rsz.to_ne_bytes());
                    copy_out(buf, cap, &b)
                }
                30 => {
                    // PROC_PIDPLATFORMINFO: the platform the binary was built for
                    let platform: u32 = loader::g_platform.load(Ordering::Relaxed);
                    copy_out(buf, cap, &platform.to_ne_bytes())
                }
                20 => {
                    // PROC_PIDCOALITIONINFO: resource and jetsam coalition ids, then reserved
                    let v: [u64; 5] = [1, 2, 0, 0, 0];
                    let mut b = [0u8; 40];
                    for (i, x) in v.iter().enumerate() {
                        b[i * 8..i * 8 + 8].copy_from_slice(&x.to_ne_bytes());
                    }
                    copy_out(buf, cap, &b)
                }
                24 | 25 => {
                    // PROC_PIDEXITREASONINFO / BASICINFO: packed, with an optional
                    // caller-owned kcdata address. No variable data is retained.
                    let mut b = [0u8; 32];
                    let len = if flavor == 24 { 32 } else { 24 };
                    if cap < len as u64 {
                        return Sys::fail(d::ENOMEM_);
                    }
                    let reason = match proc::child_exit_reason(pid) {
                        Ok(r) => r,
                        Err(e) => return Sys::fail(e),
                    };
                    if flavor == 24 {
                        if !crate::trap::copy_in(b.as_mut_ptr().cast(), buf, len) {
                            return Sys::fail(d::EFAULT_);
                        }
                        if b[24..] == [0; 8] {
                            return Sys::fail(d::ENOMEM_);
                        }
                    }
                    b[..4].copy_from_slice(&reason.namespace.to_ne_bytes());
                    b[4..12].copy_from_slice(&reason.code.to_ne_bytes());
                    b[12..20].copy_from_slice(&reason.flags.to_ne_bytes());
                    b[20..24].fill(0);
                    if !crate::trap::copy_out(buf, b.as_ptr().cast(), len) {
                        return Sys::fail(d::EFAULT_);
                    }
                    Sys::ok(len as u64)
                }
                8 | 22 | 23 | 31 => region_path(pid, flavor, a[3], buf, cap),
                _ => {
                    ilog!(kMissing, "proc_info pidinfo flavor %d", flavor);
                    Sys::fail(d::ENOTSUP_)
                }
            }
        }
        9 => {
            // PIDRUSAGE (proc_pid_rusage): rusage_info_v0..v6, all zero
            const kSizes: [u32; 7] = [96, 144, 160, 248, 296, 304, 464];
            if !(0..=6).contains(&flavor) {
                return Sys::fail(d::EINVAL_);
            }
            if !proc::path_of(pid, &mut []) {
                return Sys::fail(d::ESRCH_);
            }
            // SAFETY: as the C++: the guest's buffer.
            unsafe { core::ptr::write_bytes(buf as usize as *mut u8, 0, kSizes[flavor as usize] as usize) };
            Sys::ok(0)
        }
        // SETCONTROL, DIRTYCONTROL, SET_DYLD_IMAGES, UDATA_INFO
        5 | 8 | 0xf | 0xe => Sys::ok(0),
        _ => {
            ilog!(kMissing, "proc_info call %d flavor %d", call, flavor);
            Sys::fail(d::ENOTSUP_)
        }
    }
}
