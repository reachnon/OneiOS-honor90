// SPDX-License-Identifier: MIT
//! The helper's own copy of the guest's frame (B,G,R,X): the picture the layer is to show, which every post fills its
//! buffer from. [`Snapshot::scan`] reads each guest row directly from shared guest RAM, skips byte-equal rows via
//! NEON/word `memcmp`, compares changed rows tile-by-tile with an RGB-masked 64-bit diff (ignoring X, zero hashing),
//! and copies only changed tiles into `pixels`. Large frames (>= 256 rows) scan 4 horizontal strips in parallel on a
//! persistent 3-worker pool so 1200x2664 @ 120 Hz frames finish in ~1-2 ms instead of ~10 ms. Wide frames use up to
//! 24 horizontal tiles (60 pixels at 1440 px width); small frames keep the original four-tile layout.
//! `full`: every pixel is the newest picture's (the first update or put of the whole frame makes it so).
use super::direct::{Direct, Walk};
use super::protocol::FrameRef;
use super::{Rect, FORMAT_BGRX};
use crate::sys::{Errno, Result};
use std::sync::{Arc, Condvar, Mutex};
use xh_core::bytes::le;

pub const TILES: u32 = 4;
const WIDE_TILES: u32 = 24;
const WIDE_WIDTH: u32 = 256;
const PARALLEL_MIN_ROWS: u32 = 256;
const STRIPS: usize = 4;

/// Per-frame byte accounting for actual direct reads, not just the rectangle a producer supplied.
#[derive(Default)]
pub(super) struct ScanStats {
    pub reported_bytes: u64,
    pub scanned_bytes: u64,
    pub snapshot_bytes: u64,
    pub equal_rows: u64,
}

#[derive(Default)]
struct StripOut {
    x0: u32,
    x1: u32,
    y0: u32,
    y1: u32,
    scanned_bytes: u64,
    snapshot_bytes: u64,
    equal_rows: u64,
    err: Option<Errno>,
}

impl StripOut {
    fn empty() -> Self {
        Self { x0: u32::MAX, y0: u32::MAX, ..Self::default() }
    }
}

/// Raw job descriptor dispatched to one worker of [`ScanPool`]; all pointers remain valid and disjoint until the
/// calling thread joins the generation barrier before `Snapshot::scan` returns.
struct StripTask {
    walk_ram_ptr: *const u8,
    walk_ram_len: usize,
    walk_segs_ptr: *const u8,
    walk_segs_len: usize,
    slot: super::direct::Slot,
    pixels_ptr: *mut u8,
    valid_ptr: *mut u8,
    stride: usize,
    tiles_x: u32,
    tile: u32,
    width: u32,
    y_start: u32,
    y_end: u32,
    full: bool,
}

// SAFETY: Every worker receives disjoint row ranges `[y_start..y_end)` of `pixels` and `valid` and read-only views of
// `walk_ram`/`walk_segs`, and the dispatcher waits for completion before `scan()` returns.
unsafe impl Send for StripTask {}

struct WorkerSlot {
    gen: u64,
    stop: bool,
    task: Option<StripTask>,
    done_gen: u64,
    out: StripOut,
}

struct Worker {
    slot: Arc<(Mutex<WorkerSlot>, Condvar)>,
    handle: Option<std::thread::JoinHandle<()>>,
}

struct ScanPool {
    workers: Vec<Worker>,
    gen: u64,
}

impl ScanPool {
    fn new(count: usize, row_bytes: usize) -> Self {
        let mut workers = Vec::with_capacity(count);
        for i in 0..count {
            let slot = Arc::new((
                Mutex::new(WorkerSlot { gen: 0, stop: false, task: None, done_gen: 0, out: StripOut::empty() }),
                Condvar::new(),
            ));
            let s = slot.clone();
            let handle = std::thread::Builder::new()
                .name(format!("oneios-scan-{i}"))
                .spawn(move || {
                    let mut scratch = vec![0u8; row_bytes];
                    let mut seen = 0u64;
                    loop {
                        let task = {
                            let (lock, cv) = &*s;
                            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
                            while g.gen == seen && !g.stop {
                                g = cv.wait(g).unwrap_or_else(|e| e.into_inner());
                            }
                            if g.stop {
                                return;
                            }
                            seen = g.gen;
                            g.task.take()
                        };
                        let out = if let Some(t) = task {
                            // SAFETY: pointers and lengths originate from live slices in `Snapshot::scan`, which waits
                            // on `done_gen == seen` before releasing borrows.
                            unsafe { run_strip_task(t, &mut scratch) }
                        } else {
                            StripOut::empty()
                        };
                        let (lock, cv) = &*s;
                        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
                        g.out = out;
                        g.done_gen = seen;
                        cv.notify_one();
                    }
                })
                .ok();
            if handle.is_some() {
                workers.push(Worker { slot, handle });
            }
        }
        Self { workers, gen: 0 }
    }
}

impl Drop for ScanPool {
    fn drop(&mut self) {
        for w in &mut self.workers {
            {
                let (lock, cv) = &*w.slot;
                let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
                g.stop = true;
                cv.notify_one();
            }
            if let Some(h) = w.handle.take() {
                let _ = h.join();
            }
        }
    }
}

pub struct Snapshot {
    pixels: Vec<u8>,
    row: Vec<u8>,
    /// 1 = tile pixels in `self.pixels` are valid and can be RGB-diffed; 0 = invalid (e.g. initial or overwritten by `put`).
    valid: Vec<u8>,
    pool: Option<ScanPool>,
    pub stride: usize,
    pub width: u32,
    pub height: u32,
    pub tile: u32,
    tiles_x: u32,
    pub full: bool,
}

/// A zeroed vector of n items, or ENOMEM (the snapshot is 18 MB at 1440x3120: no memory is a case the helper handles).
fn zeroed<T: Copy + Default>(n: usize) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).map_err(|_| Errno(libc::ENOMEM))?;
    v.resize(n, T::default());
    Ok(v)
}

/// True iff any B, G, or R byte differs between `a` and `b` (same length, multiple of 4 bytes; X byte ignored).
#[inline]
fn rgb_differs(a: &[u8], b: &[u8]) -> bool {
    const MASK: u64 = 0x00ff_ffff_00ff_ffff;
    let n = a.len();
    let mut i = 0usize;
    while i + 32 <= n {
        let d0 = (le::u64(a, i) ^ le::u64(b, i)) & MASK;
        let d1 = (le::u64(a, i + 8) ^ le::u64(b, i + 8)) & MASK;
        let d2 = (le::u64(a, i + 16) ^ le::u64(b, i + 16)) & MASK;
        let d3 = (le::u64(a, i + 24) ^ le::u64(b, i + 24)) & MASK;
        if (d0 | d1 | d2 | d3) != 0 {
            return true;
        }
        i += 32;
    }
    while i + 8 <= n {
        if ((le::u64(a, i) ^ le::u64(b, i)) & MASK) != 0 {
            return true;
        }
        i += 8;
    }
    while i + 4 <= n {
        if ((le::u32(a, i) ^ le::u32(b, i)) & 0x00ff_ffff) != 0 {
            return true;
        }
        i += 4;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn scan_strip(
    k: &mut Walk<'_>,
    pixels: &mut [u8],
    valid: &mut [u8],
    scratch: &mut [u8],
    stride: usize,
    tiles_x: u32,
    tile: u32,
    width: u32,
    y_start: u32,
    y_end: u32,
    full: bool,
) -> StripOut {
    let mut out = StripOut::empty();
    let row_bytes = width as usize * 4;
    let tx = tiles_x as usize;
    for row in y_start..y_end {
        let local_row = (row - y_start) as usize;
        let read: &[u8] = match k.row_view(row, 0, row_bytes) {
            Ok(Some(view)) => view,
            Ok(None) => {
                let buf = &mut scratch[..row_bytes];
                if let Err(e) = k.row_into(row, 0, buf) {
                    out.err = Some(e);
                    break;
                }
                buf
            }
            Err(e) => {
                out.err = Some(e);
                break;
            }
        };
        out.scanned_bytes += row_bytes as u64;
        let row_start = local_row * stride;
        let v_start = local_row * tx;
        // Exact byte-for-byte match against a complete snapshot is a fast NEON memcmp no-op (only when every tile
        // of this row is valid; `put()` clears valid bits on touched tiles).
        let row_valid = full && valid[v_start..v_start + tx].iter().all(|&v| v != 0);
        if row_valid && read == &pixels[row_start..row_start + row_bytes] {
            out.equal_rows += 1;
            continue;
        }
        for t in 0..tiles_x {
            let x = t * tile;
            let w = if x >= width { 0 } else { (width - x).min(tile) };
            if w == 0 {
                continue;
            }
            let at = x as usize * 4;
            let len = w as usize * 4;
            let tile_bytes = &read[at..at + len];
            let to = row_start + at;
            let dst = &mut pixels[to..to + len];
            let vslot = &mut valid[v_start + t as usize];
            if *vslot != 0 && !rgb_differs(tile_bytes, dst) {
                continue;
            }
            dst.copy_from_slice(tile_bytes);
            *vslot = 1;
            out.snapshot_bytes += len as u64;
            out.x0 = out.x0.min(x);
            out.x1 = out.x1.max(x + w);
            out.y0 = out.y0.min(row);
            out.y1 = row + 1;
        }
    }
    out
}

/// SAFETY: All raw pointers in `t` must refer to disjoint valid memory alive for the entire call.
unsafe fn run_strip_task(t: StripTask, scratch: &mut [u8]) -> StripOut {
    let rows = (t.y_end - t.y_start) as usize;
    // SAFETY: Caller guarantees all pointers are valid and disjoint for the duration of this strip task.
    let (ram, segs, pixels, valid) = unsafe {
        (
            std::slice::from_raw_parts(t.walk_ram_ptr, t.walk_ram_len),
            std::slice::from_raw_parts(t.walk_segs_ptr, t.walk_segs_len),
            std::slice::from_raw_parts_mut(t.pixels_ptr, rows * t.stride),
            std::slice::from_raw_parts_mut(t.valid_ptr, rows * t.tiles_x as usize),
        )
    };
    let mut k = Walk::from_parts(ram, segs, t.slot);
    scan_strip(&mut k, pixels, valid, scratch, t.stride, t.tiles_x, t.tile, t.width, t.y_start, t.y_end, t.full)
}

impl Snapshot {
    /// ENOMEM for a size of 0 or no memory.
    pub fn new(width: u32, height: u32) -> Result<Snapshot> {
        if width == 0 || height == 0 {
            return Err(Errno(libc::ENOMEM));
        }
        let stride = width as usize * 4;
        let tile = if width >= WIDE_WIDTH { width.div_ceil(WIDE_TILES) } else { width.div_ceil(TILES) };
        let tiles_x = width.div_ceil(tile);
        let pool = if height >= PARALLEL_MIN_ROWS { Some(ScanPool::new(STRIPS - 1, stride)) } else { None };
        Ok(Snapshot {
            pixels: zeroed(height as usize * stride)?,
            row: zeroed(stride)?,
            valid: zeroed(height as usize * tiles_x as usize)?,
            pool,
            stride,
            width,
            height,
            tile,
            tiles_x,
            full: false,
        })
    }

    pub fn pixels(&self) -> &[u8] {
        &self.pixels
    }

    /// Reads each complete row of the pending direct frame once, then diffs and copies its changed tiles.
    /// Returns the bounding rectangle of changed tiles (empty: the snapshot already holds the frame) and
    /// an error of Direct::copy_direct's kind. Rows completed before a fault are in the snapshot; the incomplete row
    /// is ignored.
    #[cfg(test)]
    pub(super) fn update(&mut self, d: &Direct) -> (Rect, Result<()>) {
        let (r, result, _) = self.scan(d);
        (r, result)
    }

    pub(super) fn scan(&mut self, d: &Direct) -> (Rect, Result<()>, ScanStats) {
        let mut stats = ScanStats::default();
        let mut k = match d.walk() {
            Ok(k) => k,
            Err(e) => return (Rect::EMPTY, Err(e), stats),
        };
        let width = k.s.width.min(self.width);
        let height = k.s.height.min(self.height);
        let mut reported = k.s.changed();
        if reported.clip(width, height) {
            stats.reported_bytes = u64::from(reported.w) * u64::from(reported.h) * 4;
        }

        let (mut x0, mut x1, mut y0, mut y1) = (u32::MAX, 0, u32::MAX, 0);
        let mut result = Ok(());

        let n_workers = self.pool.as_ref().map_or(0, |p| p.workers.len());
        if height >= PARALLEL_MIN_ROWS && n_workers > 0 {
            let n_strips = n_workers + 1;
            let (ram, segs, slot) = k.parts();
            let stride = self.stride;
            let tiles_x = self.tiles_x;
            let tile = self.tile;
            let full = self.full;
            let pixels_base = self.pixels.as_mut_ptr();
            let valid_base = self.valid.as_mut_ptr();
            let pool = self.pool.as_mut().unwrap();
            pool.gen = pool.gen.wrapping_add(1).max(1);
            let gen = pool.gen;

            // Dispatch strips 1..n_strips to persistent workers.
            for (wi, w) in pool.workers.iter().enumerate() {
                let s_idx = wi + 1;
                let ys = (height as usize * s_idx / n_strips) as u32;
                let ye = (height as usize * (s_idx + 1) / n_strips) as u32;
                // SAFETY: each strip owns disjoint row range [ys..ye) within `self.pixels` and `self.valid`.
                let task = StripTask {
                    walk_ram_ptr: ram.as_ptr(),
                    walk_ram_len: ram.len(),
                    walk_segs_ptr: segs.as_ptr(),
                    walk_segs_len: segs.len(),
                    slot,
                    pixels_ptr: unsafe { pixels_base.add(ys as usize * stride) },
                    valid_ptr: unsafe { valid_base.add(ys as usize * tiles_x as usize) },
                    stride,
                    tiles_x,
                    tile,
                    width,
                    y_start: ys,
                    y_end: ye,
                    full,
                };
                let (lock, cv) = &*w.slot;
                let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
                g.task = Some(task);
                g.gen = gen;
                cv.notify_one();
            }

            // Calling thread runs strip 0 concurrently.
            let y0_end = (height as usize / n_strips) as u32;
            let mut k0 = k;
            let mut outs = Vec::with_capacity(n_strips);
            outs.push(scan_strip(
                &mut k0,
                &mut self.pixels[..y0_end as usize * stride],
                &mut self.valid[..y0_end as usize * tiles_x as usize],
                &mut self.row,
                stride,
                tiles_x,
                tile,
                width,
                0,
                y0_end,
                full,
            ));

            // Collect worker strips before releasing borrows of `self.pixels`, `self.valid`, `ram`, and `segs`.
            for w in &pool.workers {
                let (lock, cv) = &*w.slot;
                let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
                while g.done_gen != gen {
                    g = cv.wait(g).unwrap_or_else(|e| e.into_inner());
                }
                outs.push(std::mem::replace(&mut g.out, StripOut::empty()));
            }

            for o in outs {
                stats.scanned_bytes += o.scanned_bytes;
                stats.snapshot_bytes += o.snapshot_bytes;
                stats.equal_rows += o.equal_rows;
                if o.y0 != u32::MAX {
                    x0 = x0.min(o.x0);
                    x1 = x1.max(o.x1);
                    y0 = y0.min(o.y0);
                    y1 = y1.max(o.y1);
                }
                if result.is_ok() {
                    if let Some(e) = o.err {
                        result = Err(e);
                    }
                }
            }
        } else {
            let o = scan_strip(
                &mut k,
                &mut self.pixels,
                &mut self.valid,
                &mut self.row,
                self.stride,
                self.tiles_x,
                self.tile,
                width,
                0,
                height,
                self.full,
            );
            stats.scanned_bytes += o.scanned_bytes;
            stats.snapshot_bytes += o.snapshot_bytes;
            stats.equal_rows += o.equal_rows;
            x0 = o.x0;
            x1 = o.x1;
            y0 = o.y0;
            y1 = o.y1;
            if let Some(e) = o.err {
                result = Err(e);
            }
        }

        let changed = if y0 != u32::MAX { Rect::new(x0, y0, x1 - x0, y1 - y0) } else { Rect::EMPTY };
        // Whole only when the guest's frame covers the snapshot: a smaller frame leaves the rest unknown.
        if result.is_ok() && !self.full {
            self.full = width == self.width && height == self.height;
        }
        (changed, result, stats)
    }

    /// xnuhost's own pixels (the memfd, B,G,R,X) over rectangle r of the snapshot; those tiles' valid marks are
    /// dropped, so the next direct frame copies them again. EINVAL for another format.
    pub fn put(&mut self, f: &FrameRef<'_>, mut r: Rect) -> Result<()> {
        if f.pixels.is_empty() || f.format != FORMAT_BGRX {
            return Err(Errno(libc::EINVAL));
        }
        if !r.clip(self.width.min(f.width), self.height.min(f.height)) {
            return Ok(());
        }
        let bytes = r.w as usize * 4;
        for row in r.y..r.y + r.h {
            let to = row as usize * self.stride + r.x as usize * 4;
            let from = row as usize * f.stride as usize + r.x as usize * 4;
            self.pixels[to..to + bytes].copy_from_slice(&f.pixels[from..from + bytes]);
            let last = ((r.x + r.w - 1) / self.tile).min(self.tiles_x - 1);
            for t in r.x / self.tile..=last {
                self.valid[row as usize * self.tiles_x as usize + t as usize] = 0;
            }
        }
        if r == Rect::whole(self.width, self.height) {
            self.full = true;
        }
        Ok(())
    }
}

/// Four lanes of two pixels each (one 64-bit word, the X bytes masked off), a rotate and a multiply a step: the four
/// chains run side by side, and the rotate brings every bit of a change into the low bits the next multiply spreads
/// up (a multiply alone only carries a change upwards: two pixels' high bytes could then cancel in 16 bits).
#[inline]
fn hash_step(lane: u64, w: u64) -> u64 {
    let lane = lane.wrapping_add((w & 0x00ff_ffff_00ff_ffff).wrapping_add(1));
    lane.rotate_left(23).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// The hash of a tile of `pixels` B,G,R,X pixels at the start of p. Never 0 (0: no hash, a tile xnuhost drew or not
/// read yet).
pub fn hash_tile(p: &[u8], pixels: u32) -> u64 {
    let (mut a, mut b, mut c, mut e) = (1u64, 2u64, 3u64, 4u64);
    let pixels = pixels as usize;
    let mut i = 0;
    while i + 8 <= pixels {
        let at = i * 4;
        a = hash_step(a, le::u64(p, at));
        b = hash_step(b, le::u64(p, at + 8));
        c = hash_step(c, le::u64(p, at + 16));
        e = hash_step(e, le::u64(p, at + 24));
        i += 8;
    }
    while i + 2 <= pixels {
        a = hash_step(a, le::u64(p, i * 4));
        i += 2;
    }
    if i < pixels {
        b = hash_step(b, le::u32(p, i * 4) as u64);
    }
    let mut h = a ^ b.wrapping_mul(3) ^ c.wrapping_mul(5) ^ e.wrapping_mul(7) ^ ((pixels as u64) << 48);
    h ^= h >> 31;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 29;
    h | 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{self, Map};
    use crate::xhd::direct::{Seg, Slot};
    use crate::xhd::protocol::{drain_direct, memfd, Kind, Message};
    use std::hint::black_box;
    use std::os::fd::AsFd;
    use std::time::{Duration, Instant};

    #[test]
    fn row_view_zero_copy_and_non_contiguous_fallback() {
        const W: u32 = 16;
        const H: u32 = 4;
        const STRIDE: usize = W as usize * 4; // 64 bytes/row
        const RAM: usize = 4096;
        const SLOT_BYTES: usize = 4096;

        let ram_fd = memfd("test-rv-ram", RAM).unwrap();
        let tab_fd = memfd("test-rv-tab", SLOT_BYTES).unwrap();
        let mut ram_map = Map::new(ram_fd.as_fd(), RAM, true).unwrap();
        let mut tab_map = Map::new(tab_fd.as_fd(), SLOT_BYTES, true).unwrap();

        // Populate two non-contiguous regions in RAM:
        // seg 0: [0..96) (row 0 = 0..64 fits in 1 seg; row 1 = 64..128 crosses non-contiguous seg 0 -> seg 1)
        // seg 1: [512..672) (160 bytes: second half of row 1 + row 2 + row 3)
        for i in 0..RAM {
            ram_map.bytes_mut()[i] = ((i * 7 + 3) & 0xff) as u8;
        }
        let slot = Slot {
            seq: 1,
            offset: 0,
            stride: STRIDE as u32,
            width: W,
            height: H,
            nsegs: 2,
            x: 0,
            y: 0,
            w: W,
            h: H,
            format: 1,
        };
        tab_map.bytes_mut()[..Slot::BYTES].copy_from_slice(&slot.encode());
        let segs = [Seg { offset: 0, length: 96 }, Seg { offset: 512, length: 160 }];
        for (i, seg) in segs.iter().enumerate() {
            let at = Slot::BYTES + i * Seg::BYTES;
            tab_map.bytes_mut()[at..at + Seg::BYTES].copy_from_slice(&seg.encode());
        }

        let (x, helper) = sys::seqpacket_pair().unwrap();
        Message::new(Kind::Memory, RAM as u32, 0, 1, SLOT_BYTES as u32)
            .send(x.as_fd(), &[ram_fd.as_fd(), tab_fd.as_fd()], 0)
            .unwrap();
        Message::new(Kind::Frame, 0, 1, 0, 0).send(x.as_fd(), &[], 0).unwrap();

        let mut direct = Direct::new();
        let mut damage = Rect::EMPTY;
        assert!(drain_direct(helper.as_fd(), W, H, &mut damage, Some(&mut direct)));

        let mut walk = direct.walk().unwrap();
        // Row 0 fits inside seg 0 -> Some zero-copy view.
        assert_eq!(walk.row_view(0, 0, STRIDE).unwrap().unwrap(), &ram_map.bytes()[0..64]);
        // Row 1 crosses non-contiguous seg 0 -> seg 1 -> None (fallback required).
        assert!(walk.row_view(1, 0, STRIDE).unwrap().is_none());
        // Row 2 fits inside seg 1 -> Some zero-copy view at 512 + 32..512 + 96.
        assert_eq!(walk.row_view(2, 0, STRIDE).unwrap().unwrap(), &ram_map.bytes()[544..608]);

        // Verify Snapshot::update matches Direct::copy_direct byte-for-byte.
        let mut snap = Snapshot::new(W, H).unwrap();
        let (r, res) = snap.update(&direct);
        assert!(res.is_ok() && r == Rect::whole(W, H));
        let mut expected = vec![0u8; H as usize * STRIDE];
        direct.copy_direct(&mut expected, STRIDE, W, H, false, None).unwrap();
        assert_eq!(snap.pixels(), &expected);
        // Both contiguous and non-contiguous equal rows avoid tile hashing, not source validation.
        let (r2, res2, stats) = snap.scan(&direct);
        assert!(res2.is_ok() && r2.is_empty());
        assert_eq!((stats.equal_rows, stats.scanned_bytes, stats.snapshot_bytes), (4, 256, 0));

        // A lying/stale tiny producer hint cannot hide a disjoint real mutation in the later segment.
        let tiny = Slot { w: 1, h: 1, ..slot };
        tab_map.bytes_mut()[..Slot::BYTES].copy_from_slice(&tiny.encode());
        ram_map.bytes_mut()[544 + 4 * 12] ^= 0xfe;
        let (r3, res3, stats) = snap.scan(&direct);
        assert!(res3.is_ok());
        assert_eq!(r3, Rect::new(12, 2, 4, 1));
        assert_eq!(
            (stats.equal_rows, stats.reported_bytes, stats.scanned_bytes, stats.snapshot_bytes),
            (3, 4, 256, 16)
        );
        direct.copy_direct(&mut expected, STRIDE, W, H, false, Some(Rect::whole(W, H))).unwrap();
        assert_eq!(snap.pixels(), &expected);
    }

    #[test]
    #[ignore]
    fn bench_snapshot_update_1440x3120() {
        const W: u32 = 1440;
        const H: u32 = 3120;
        const STRIDE: usize = W as usize * 4;
        const FRAME_BYTES: usize = STRIDE * H as usize;
        const RAM: usize = 18 << 20;
        const SEG_LEN: usize = 16 << 10; // realistic 16 KiB guest pages
        const NSEGS: usize = FRAME_BYTES.div_ceil(SEG_LEN);
        const SLOTS: usize = 2;
        const SLOT_BYTES: usize = 32 << 10;
        const FRAMES: usize = 30;
        const CHANGED_ROWS: usize = (H as usize) / 20; // 5% of rows (156 rows)

        const { assert!(FRAME_BYTES <= RAM) };
        const { assert!(Slot::BYTES + NSEGS * Seg::BYTES <= SLOT_BYTES) };

        let ram_fd = memfd("bench-snap-ram", RAM).unwrap();
        let tab_fd = memfd("bench-snap-tab", SLOTS * SLOT_BYTES).unwrap();
        let mut ram_map = Map::new(ram_fd.as_fd(), RAM, true).unwrap();
        let mut tab_map = Map::new(tab_fd.as_fd(), SLOTS * SLOT_BYTES, true).unwrap();

        // Populate synthetic 18 MiB BGRX frame deterministically.
        for (i, b) in ram_map.bytes_mut()[..FRAME_BYTES].iter_mut().enumerate() {
            *b = ((i as u32).wrapping_mul(2654435761) >> 24) as u8;
        }

        // Write slot 0 + 16 KiB segment table.
        let slot = Slot {
            seq: 1,
            offset: 0,
            stride: STRIDE as u32,
            width: W,
            height: H,
            nsegs: NSEGS as u32,
            x: 0,
            y: 0,
            w: W,
            h: H,
            format: 1,
        };
        tab_map.bytes_mut()[..Slot::BYTES].copy_from_slice(&slot.encode());
        for i in 0..NSEGS {
            let off = i * SEG_LEN;
            let len = SEG_LEN.min(RAM - off);
            let seg = Seg { offset: off as u64, length: len as u64 };
            let at = Slot::BYTES + i * Seg::BYTES;
            tab_map.bytes_mut()[at..at + Seg::BYTES].copy_from_slice(&seg.encode());
        }

        let (x, helper) = sys::seqpacket_pair().unwrap();
        let mem_msg = Message::new(Kind::Memory, RAM as u32, 0, SLOTS as u32, SLOT_BYTES as u32);
        let frame_msg = Message::new(Kind::Frame, 0, 1, 0, 0);
        mem_msg.send(x.as_fd(), &[ram_fd.as_fd(), tab_fd.as_fd()], 0).unwrap();
        frame_msg.send(x.as_fd(), &[], 0).unwrap();

        let mut direct = Direct::new();
        let mut damage = Rect::EMPTY;
        assert!(drain_direct(helper.as_fd(), W, H, &mut damage, Some(&mut direct)));

        let mut snap = Snapshot::new(W, H).unwrap();
        let tile_bytes = snap.tile as usize * 4;
        let tiles_x = snap.tiles_x as usize;

        // Prime 1 full frame.
        let (r0, e0) = snap.update(&direct);
        assert!(e0.is_ok() && snap.full && r0 == Rect::whole(W, H));

        let mutate_5pct = |ram: &mut [u8], step: usize| {
            for r in 0..CHANGED_ROWS {
                let row = (step * CHANGED_ROWS + r) % H as usize;
                let row_off = row * STRIDE;
                for t in 0..tiles_x {
                    // Flip a B byte in every tile of this row so the whole row is dirty.
                    ram[row_off + t * tile_bytes] ^= 0x5a;
                }
            }
        };

        // Warmup (2 frames)
        for w in 0..2 {
            mutate_5pct(ram_map.bytes_mut(), w);
            let (rect, res) = snap.update(black_box(&direct));
            assert!(res.is_ok() && !rect.is_empty());
            black_box(rect);
        }

        // Timed: 30 frames with 5% rows changed each frame.
        let mut total = Duration::ZERO;
        let mut changed_rows_sum = 0u64;
        for f in 0..FRAMES {
            mutate_5pct(ram_map.bytes_mut(), f + 2);
            let t0 = Instant::now();
            let (rect, res) = snap.update(black_box(&direct));
            total += t0.elapsed();
            assert!(res.is_ok() && !rect.is_empty());
            changed_rows_sum += u64::from(rect.h);
            black_box(rect);
        }
        black_box(changed_rows_sum);

        let ms = total.as_secs_f64() * 1e3;
        let ms_per_frame = ms / FRAMES as f64;
        let mb_s = (FRAMES * FRAME_BYTES) as f64 / total.as_secs_f64() / 1e6;
        println!(
            "BENCH bench_snapshot_update_1440x3120: {FRAMES} frames (1440x3120, 5% dirty) in {ms:.2} ms \
             ({ms_per_frame:.2} ms/frame, {mb_s:.1} MB/s)"
        );
    }
}
