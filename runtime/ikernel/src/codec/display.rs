// SPDX-License-Identifier: GPL-3.0-or-later
//! iDroid 9960640c + 0406b499: airplayd also asks for ftvc when mirroring without
//! CarPlay, using a dedicated low-latency H.264 display profile (mode 11). Only
//! the codec belongs on the always-present VideoToolbox link.

use super::{cc, strip_pool, EncoderControls, SurfaceLayout, STRIP_POOL_LOCK};
use core::ffi::CStr;
use std::sync::PoisonError;

pub(super) const FTVC: u32 = cc(b"ftvc");
pub(super) const FPS: u32 = 30;
// Matches `oneencoder::backend::AIRPLAY_DISPLAY_AVC_GOP` over OCDC v1.
pub(super) const GOP_HINT: u32 = u32::MAX - 2;

pub(super) fn allowed(sender: &CStr, phone: bool, encoders: u32) -> bool {
    phone && sender == c"/usr/libexec/airplayd" && encoders & 1 != 0
}

// iDroid 0406b499 AvcProtocol.carPlayBitrate: w * h * 4 clamped to [2.5, 5.5] Mbps.
pub(super) fn bitrate(width: u32, height: u32) -> u32 {
    (u64::from(width) * u64::from(height) * 4).clamp(2_500_000, 5_500_000) as u32
}

// iDroid 0406b499 mode 11: BT.709, CBR with VBR fallback, 2.5-5.5 Mbps,
// 30 fps operating rate, and 5 s fallback IDR via the private GOP hint.
pub(super) fn controls(width: u32, height: u32) -> EncoderControls {
    EncoderControls { bitrate: bitrate(width, height), fps: FPS, gop: GOP_HINT, mode: 2 }
}

// iDroid 0406b499 AvcProtocol.nextCarPlayPtsUs: monotonic real-time microsecond
// cadence clamped to [1 ms, 250 ms] so idle pauses do not inflate rate control.
pub(super) fn next_pts_us(last_pts_us: i64, elapsed_us: i64) -> Option<i64> {
    last_pts_us.checked_add(elapsed_us.clamp(1_000, 250_000))
}

struct Planes<'a> {
    y: &'a [u8],
    uv: &'a [u8],
    y_stride: usize,
    uv_stride: usize,
    width: usize,
    height: usize,
    full: bool,
    dst: *mut u8,
}

// Convert full-range NV12 to video levels as part of the row copy. Video-range
// NV12 needs only a copy of the visible bytes. Each worker owns whole UV pairs
// and both corresponding luma rows, with one shared barrier per frame.
fn pack_rows(ctx: usize, start: usize, end: usize) {
    // SAFETY: pack holds the slices and context through the strip pool barrier.
    let planes = unsafe { &*(ctx as *const Planes<'_>) };
    let w = planes.width;
    let row = |src: &[u8], out: usize, scale: u16| {
        // SAFETY: the caller checked the destination size and the workers
        // own disjoint rows of both tightly packed planes.
        let dst = unsafe { std::slice::from_raw_parts_mut(planes.dst.add(out), w) };
        if planes.full {
            for (to, &from) in dst.iter_mut().zip(src) {
                *to = (16 + (u16::from(from) * scale + 127) / 255) as u8;
            }
        } else {
            dst.copy_from_slice(&src[..w]);
        }
    };
    for pair in start..end {
        let y = pair * 2;
        row(&planes.y[y * planes.y_stride..], y * w, 219);
        row(&planes.y[(y + 1) * planes.y_stride..], (y + 1) * w, 219);
        row(&planes.uv[pair * planes.uv_stride..], (planes.height + pair) * w, 224);
    }
}

fn pack(dst: &mut [u8], width: usize, height: usize, y: (&[u8], usize), uv: (&[u8], usize), full: bool) -> bool {
    let fits = |(bytes, stride): (&[u8], usize), rows: usize| {
        stride >= width
            && (rows - 1).checked_mul(stride).and_then(|n| n.checked_add(width)).is_some_and(|n| n <= bytes.len())
    };
    if !(2..=4096).contains(&width)
        || !(2..=4096).contains(&height)
        || (width | height) & 1 != 0
        || dst.len() < width * height * 3 / 2
        || !fits(y, height)
        || !fits(uv, height / 2)
    {
        return false;
    }
    let planes =
        Planes { y: y.0, uv: uv.0, y_stride: y.1, uv_stride: uv.1, width, height, full, dst: dst.as_mut_ptr() };
    let _serial = STRIP_POOL_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let pool = strip_pool();
    if pool.threads.is_empty() {
        return false;
    }
    pool.parallel_rows(height / 2, (&planes as *const Planes<'_>) as usize, pack_rows);
    true
}

/// # Safety
/// `base` must point to the held, locked surface for its allocation size.
pub(super) unsafe fn pack_surface(
    dst: &mut [u8],
    width: u32,
    height: u32,
    surface: &SurfaceLayout,
    base: *const u8,
) -> bool {
    let full = surface.pixel_format == cc(b"420f");
    if (!full && surface.pixel_format != cc(b"420v"))
        || surface.plane_count != 2
        || base.is_null()
        || surface.alloc_size > isize::MAX as u64
        || surface.planes[0].width != u64::from(width)
        || surface.planes[0].height != u64::from(height)
        || surface.planes[1].width < u64::from(width / 2)
        || surface.planes[1].height < u64::from(height / 2)
    {
        return false;
    }
    let plane = |i: usize, rows: u32| {
        let p = surface.planes[i];
        let len = p.bytes_per_row.checked_mul(u64::from(rows.checked_sub(1)?))?.checked_add(u64::from(width))?;
        if p.offset.checked_add(len)? > surface.alloc_size {
            return None;
        }
        // SAFETY: both the start and last visible byte fit in the locked
        // allocation, and no references to the input survive this call.
        let bytes = unsafe { std::slice::from_raw_parts(base.add(p.offset as usize), len as usize) };
        Some((bytes, p.bytes_per_row as usize))
    };
    let (Some(y), Some(uv)) = (plane(0, height), plane(1, height / 2)) else { return false };
    pack(dst, width as usize, height as usize, y, uv, full)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_phone_airplayd_with_host_avc_gets_display_video() {
        let sender = c"/usr/libexec/airplayd";
        assert!(allowed(sender, true, 1));
        assert!(!allowed(sender, true, 2));
        assert!(!allowed(sender, false, 3));
        for other in
            [c"/usr/libexec/backboardd", c"/usr/sbin/airplayd", c"/usr/libexec/avconferenced", c"/tmp/airplayd"]
        {
            assert!(!allowed(other, true, 3));
        }
    }

    #[test]
    fn display_pack_checks_both_planes_and_scales_only_full_range() {
        let y = [0u8, 255, 128, 64, 9, 9].repeat(32);
        let uv = [0u8, 255, 128, 64, 9].repeat(16);
        let mut bytes = vec![0; 4 * 48];
        assert!(pack(&mut bytes, 4, 32, (&y, 6), (&uv, 5), true));
        assert_eq!(&bytes[..128], [16, 235, 126, 71].repeat(32));
        assert_eq!(&bytes[128..], [16, 240, 128, 72].repeat(16));
        assert!(pack(&mut bytes, 4, 32, (&y, 6), (&uv, 5), false));
        assert_eq!(&bytes[..128], [0, 255, 128, 64].repeat(32));
        assert_eq!(&bytes[128..], [0, 255, 128, 64].repeat(16));
        assert!(!pack(&mut bytes, 4, 32, (&y, usize::MAX), (&uv, 5), true));
        assert!(!pack(&mut bytes, 4, 32, (&y, 6), (&uv[..78], 5), true));
        assert!(!pack(&mut bytes, 4, 32, (&y, 6), (&uv, 3), true));
        assert!(!pack(&mut bytes[..191], 4, 32, (&y, 6), (&uv, 5), true));
    }

    #[test]
    fn mode11_bitrate_pts_and_controls_match_upstream_bounds() {
        assert_eq!(bitrate(800, 480), 2_500_000);
        assert_eq!(bitrate(1280, 720), 3_686_400);
        assert_eq!(bitrate(1440, 540), 3_110_400);
        assert_eq!(bitrate(1920, 720), 5_500_000);
        assert_eq!(bitrate(2560, 1440), 5_500_000);
        assert_eq!(next_pts_us(0, 0), Some(1_000));
        assert_eq!(next_pts_us(1_000, -5_000), Some(2_000));
        assert_eq!(next_pts_us(2_000, 33_333), Some(35_333));
        assert_eq!(next_pts_us(35_333, 2_000_000), Some(285_333));
        assert_eq!(next_pts_us(i64::MAX, 33_333), None);
        let c = controls(1280, 720);
        assert_eq!(c, EncoderControls { bitrate: 3_686_400, fps: 30, gop: GOP_HINT, mode: 2 });
        assert_ne!(c.gop, super::super::AIRPLAY_SCREEN_GOP);
        assert_ne!(c.gop, u32::MAX);
    }
}
