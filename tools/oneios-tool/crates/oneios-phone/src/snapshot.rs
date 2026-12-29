//! Read one SDR frame from the active iKernel compositor and save a host-side PNG.

use crate::adb::{Adb, STAGE};
use crate::screenshot;
use anyhow::{ensure, Context, Result};
use std::io::Read;
use std::path::Path;

const HEADER_LEN: usize = 24;
const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_DIMENSION: u32 = 8192;
const BGRA8: u32 = 2;
const SRGB: u32 = 0;

struct Frame {
    #[cfg(target_os = "android")]
    header: [u8; HEADER_LEN],
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

impl Frame {
    fn read(mut input: impl Read) -> Result<Self> {
        let mut header = [0; HEADER_LEN];
        input.read_exact(&mut header).context("no complete snapshot header")?;
        ensure!(&header[..4] == b"OSSP", "unexpected screen snapshot reply");
        let word = |offset| u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap());
        let (width, height) = (word(4), word(8));
        ensure!(
            (1..=MAX_DIMENSION).contains(&width) && (1..=MAX_DIMENSION).contains(&height),
            "invalid screen snapshot dimensions"
        );
        ensure!(word(12) == BGRA8 && word(16) == SRGB, "unsupported screen snapshot color format");
        let size = width as usize * height as usize * 4;
        ensure!(size <= MAX_BYTES && word(20) as usize == size, "invalid screen snapshot payload size");
        let mut pixels = vec![0; size];
        input.read_exact(&mut pixels).context("screen snapshot transfer was interrupted")?;
        Ok(Self {
            #[cfg(target_os = "android")]
            header,
            width,
            height,
            pixels,
        })
    }

    fn png(&self) -> Result<Vec<u8>> {
        // The readback's first channel is blue. Desktop PNG readers expect red first.
        // Scanout is opaque, including composited pixels whose unused fourth byte is zero.
        let mut rgb = Vec::with_capacity(self.pixels.len() / 4 * 3);
        for pixel in self.pixels.chunks_exact(4) {
            rgb.extend_from_slice(&[pixel[2], pixel[1], pixel[0]]);
        }
        let mut out = Vec::new();
        let mut encoder = png::Encoder::new(&mut out, self.width, self.height);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_source_srgb(png::SrgbRenderingIntent::RelativeColorimetric);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder.write_header()?;
        writer.write_image_data(&rgb)?;
        writer.finish()?;
        Ok(out)
    }
}

pub(super) fn run(adb: &Adb, out: &Path) -> Result<()> {
    adb.need_root()?;
    let cmd = format!("{STAGE}/runtime/bin/oneios-tool phone screenshot --local");
    let mut child = adb.exec_out(&adb.root_cmd(&cmd))?;
    let frame = (|| -> Result<Frame> {
        let mut output = child.stdout.take().context("no snapshot stream from ADB")?;
        let frame = Frame::read(&mut output)?;
        let mut extra = [0; 1];
        ensure!(output.read(&mut extra)? == 0, "unexpected bytes after screen snapshot");
        Ok(frame)
    })();
    if frame.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let frame = frame.context("fast capture requires an awake iKernel SDR session and an updated phone runtime")?;
    ensure!(status.success(), "ADB screen snapshot failed ({status})");
    screenshot::save_new(out, &frame.png()?)?;
    println!("Screen snapshot saved to {} ({}x{} sRGB).", out.display(), frame.width, frame.height);
    Ok(())
}

#[cfg(target_os = "android")]
pub(super) fn local() -> Result<()> {
    use std::io::{self, Write};
    use std::os::android::net::SocketAddrExt;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::{SocketAddr, UnixStream};
    use std::time::Duration;

    // SAFETY: geteuid has no preconditions.
    ensure!(unsafe { libc::geteuid() } == 0, "root is required for native iKernel snapshots");
    let pid = live_native_pid()?;
    let addr = SocketAddr::from_abstract_name(b"oneios-screen-snapshot")?;
    let mut stream = UnixStream::connect_addr(&addr).context("the active GPU host has no snapshot listener")?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut peer = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of_val(&peer) as libc::socklen_t;
    // SAFETY: peer and len are writable buffers of the sizes expected by SO_PEERCRED.
    let rc = unsafe {
        libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut peer).cast(), &mut len)
    };
    ensure!(
        rc == 0 && len as usize == std::mem::size_of_val(&peer) && peer.uid == 0 && peer.pid > 0,
        "snapshot socket is not owned by a root process"
    );
    let exe = std::fs::read_link(format!("/proc/{}/exe", peer.pid)).context("snapshot GPU host exited")?;
    ensure!(
        exe.file_name().is_some_and(|name| name == "ikernel-gpuhost"),
        "snapshot socket is not owned by ikernel-gpuhost"
    );
    let frame = Frame::read(&mut stream).context("the GPU host did not return a native SDR snapshot")?;
    ensure!(live_native_pid()? == pid, "the iKernel session changed during capture");
    let mut out = io::stdout().lock();
    out.write_all(&frame.header)?;
    out.write_all(&frame.pixels)?;
    Ok(())
}

#[cfg(target_os = "android")]
fn live_native_pid() -> Result<u32> {
    use std::fs;

    let session = Path::new(STAGE).join("session");
    ensure!(!session.join("return.request").try_exists()?, "the iKernel session is returning to Android");
    let pid: u32 =
        fs::read_to_string(session.join("xnuhost.pid")).context("no active iKernel session")?.trim().parse()?;
    let command = fs::read(format!("/proc/{pid}/cmdline")).context("the iKernel session is no longer running")?;
    let mut args = command.split(|&byte| byte == 0);
    ensure!(
        args.next().is_some_and(|arg| arg == b"xnuhost" || arg.ends_with(b"/xnuhost"))
            && command.windows(b"\0--mode\0ikernel\0".len()).any(|part| part == b"\0--mode\0ikernel\0"),
        "native iKernel takeover is required"
    );
    Ok(pid)
}

#[cfg(not(target_os = "android"))]
pub(super) fn local() -> Result<()> {
    anyhow::bail!("--local is available only on the Android host")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn two_pixels() -> Vec<u8> {
        let mut wire = b"OSSP".to_vec();
        for value in [2, 1, BGRA8, SRGB, 8] {
            wire.extend_from_slice(&value.to_le_bytes());
        }
        wire.extend_from_slice(&[255, 13, 4, 0, 7, 12, 250, 255]);
        wire
    }

    #[test]
    fn snapshot_keeps_blue_and_red_in_their_own_channels() {
        let wire = two_pixels();
        let frame = Frame::read(wire.as_slice()).unwrap();
        let png = frame.png().unwrap();
        let mut reader = png::Decoder::new(std::io::Cursor::new(png)).read_info().unwrap();
        assert_eq!(reader.info().srgb, Some(png::SrgbRenderingIntent::RelativeColorimetric));
        let mut rgb = [0; 6];
        reader.next_frame(&mut rgb).unwrap();
        assert_eq!(rgb, [4, 13, 255, 250, 12, 7]);
    }

    #[test]
    fn snapshot_rejects_truncated_and_mislabeled_buffers() {
        let mut wire = two_pixels();
        assert!(Frame::read(&wire[..wire.len() - 1]).is_err());
        wire[16] = 1;
        assert!(Frame::read(wire.as_slice()).is_err());
        wire[16] = 0;
        wire[20] = 4;
        assert!(Frame::read(wire.as_slice()).is_err());
    }
}
