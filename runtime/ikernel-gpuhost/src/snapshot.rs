// SPDX-License-Identifier: GPL-3.0-or-later

//! One on-demand SDR compositor frame over a private, root-only local link.

const BGRA8: u32 = 2;
const SRGB: u32 = 0;
const MAX_AXIS: u32 = 8192;
const MAX_BYTES: u32 = 64 * 1024 * 1024;

fn header(width: u32, height: u32) -> Option<[u8; 24]> {
    if !(1..=MAX_AXIS).contains(&width) || !(1..=MAX_AXIS).contains(&height) {
        return None;
    }
    let length = width * height * 4;
    if length > MAX_BYTES {
        return None;
    }
    let mut header = [0; 24];
    header[..4].copy_from_slice(b"OSSP");
    for (field, bytes) in [width, height, BGRA8, SRGB, length].into_iter().zip(header[4..].chunks_exact_mut(4)) {
        bytes.copy_from_slice(&field.to_le_bytes());
    }
    Some(header)
}

#[cfg(target_os = "android")]
mod android {
    use std::io::{self, Write};
    use std::os::android::net::SocketAddrExt;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
    use std::ptr::{self, NonNull};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use crate::host::Host;
    use crate::rvg::{DisplayFrameReleaseFn, Rvg, RvgDisplayFrame, RvgGraphicsDevice};

    pub struct Frame {
        owner: NonNull<RvgDisplayFrame>,
        release: DisplayFrameReleaseFn,
        pixels: *const u8,
        header: [u8; 24],
    }

    impl Frame {
        /// # Safety
        /// `device` is live through this frame's drop, and `rvg` is its DSO.
        pub(crate) unsafe fn read(rvg: &Rvg, device: *mut RvgGraphicsDevice) -> io::Result<Self> {
            let read = rvg.graphics_device_display_frame_at.ok_or(io::ErrorKind::Unsupported)?;
            let release = rvg.display_frame_release.ok_or(io::ErrorKind::Unsupported)?;
            let (mut owner, mut pixels) = (ptr::null_mut(), ptr::null_mut());
            let (mut width, mut height) = (0, 0);
            let mut count = 0;
            // SAFETY: this device and the output pointers are live across the synchronous call.
            let status = unsafe { read(device, 0, &mut count, &mut owner, &mut pixels, &mut width, &mut height) };
            let owner = NonNull::new(owner).ok_or(io::ErrorKind::InvalidData)?;
            let mut frame = Self { owner, release, pixels, header: [0; 24] };
            if status != 0 || frame.pixels.is_null() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            frame.header = super::header(width, height).ok_or(io::ErrorKind::InvalidData)?;
            Ok(frame)
        }

        fn write(&self, stream: &mut UnixStream) -> io::Result<()> {
            let length = u32::from_le_bytes(self.header[20..24].try_into().unwrap()) as usize;
            // SAFETY: Reims keeps the entire completed readback mapped and immutable until release.
            let pixels = unsafe { std::slice::from_raw_parts(self.pixels, length) };
            stream.write_all(&self.header)?;
            stream.write_all(pixels)
        }

        fn dimensions(&self) -> (u32, u32) {
            let width = u32::from_le_bytes(self.header[4..8].try_into().unwrap());
            let height = u32::from_le_bytes(self.header[8..12].try_into().unwrap());
            (width, height)
        }
    }

    impl Drop for Frame {
        fn drop(&mut self) {
            // SAFETY: only this frame owns the Reims handle.
            unsafe { (self.release)(self.owner.as_ptr()) };
        }
    }

    fn root_peer(stream: &UnixStream) -> bool {
        let mut cred = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
        let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
        // SAFETY: cred and len are valid writable buffers of the size SO_PEERCRED expects.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        rc == 0 && len as usize == std::mem::size_of_val(&cred) && cred.uid == 0
    }

    pub fn start(host: Arc<Host>, say: fn(&str)) {
        let listen = || {
            let address = SocketAddr::from_abstract_name(b"oneios-screen-snapshot")?;
            let listener = UnixListener::bind_addr(&address)?;
            std::thread::Builder::new().name("screen-snapshot".into()).spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { break };
                    if !root_peer(&stream) || stream.set_write_timeout(Some(Duration::from_secs(5))).is_err() {
                        continue;
                    }
                    let started = Instant::now();
                    let Ok(frame) = host.sdr_snapshot() else { continue };
                    let captured = started.elapsed();
                    if frame.write(&mut stream).is_ok() {
                        let (width, height) = frame.dimensions();
                        say(&format!(
                            "screen snapshot: {width}x{height} BGRA8 sRGB, capture {} ms, transferred in {} ms",
                            captured.as_millis(),
                            started.elapsed().saturating_sub(captured).as_millis(),
                        ));
                    }
                }
            })
        };
        if let Err(err) = listen() {
            say(&format!("screen snapshot listener unavailable: {err}"));
        }
    }
}

#[cfg(target_os = "android")]
pub use android::{start, Frame};

#[cfg(test)]
mod tests {
    use super::header;

    #[test]
    fn frame_header_declares_packed_bgra_and_srgb() {
        let header = header(1440, 3120).unwrap();
        assert_eq!(&header[..4], b"OSSP");
        let fields: Vec<_> =
            header[4..].chunks_exact(4).map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap())).collect();
        assert_eq!(fields, [1440, 3120, 2, 0, 1440 * 3120 * 4]);
    }

    #[test]
    fn hostile_geometry_cannot_claim_an_oversized_frame() {
        assert!(header(0, 1440).is_none());
        assert!(header(u32::MAX, 960).is_none());
        assert!(header(8192, 8192).is_none());
        assert!(header(4096, 4096).is_some());
    }
}
