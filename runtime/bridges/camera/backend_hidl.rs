// SPDX-License-Identifier: MIT
//! Direct HIDL `android.hardware.camera.provider@2.4..2.7::ICameraProvider` + `device@3.2` backend over `/dev/hwbinder`.
//!
//! Used on devices (such as Honor 90 / Snapdragon 7 Gen 1) whose vendor camera HAL registers HIDL
//! (`android.hardware.camera.provider@2.4::ICameraProvider/legacy/1`) rather than AIDL, allowing camera capture
//! in takeover mode when `system_server` is stopped (and `cameraserver` refuses NDK clients).
//!
//! Reuses [`onebridges::hal::binder`] and [`onebridges::hal::hidl`] directly (zero C++ HIDL library dependencies)
//! alongside `libnativewindow` (`AHardwareBuffer`) and `crate::meta`.

use onebridges::hal::hidl::{HidlParcel, HidlReader, HIDL_REF};
use xh_core::bytes::ne;

pub const HIDL_MANAGER: &std::ffi::CStr = c"android.hidl.manager@1.0::IServiceManager";
pub const HIDL_BASE: &std::ffi::CStr = c"android.hidl.base@1.0::IBase";
pub const CAM_PROVIDER_2_4: &std::ffi::CStr = c"android.hardware.camera.provider@2.4::ICameraProvider";
pub const CAM_PROVIDER_CB_2_4: &std::ffi::CStr = c"android.hardware.camera.provider@2.4::ICameraProviderCallback";
pub const CAM_DEVICE_3_2: &std::ffi::CStr = c"android.hardware.camera.device@3.2::ICameraDevice";
pub const CAM_SESSION_3_2: &std::ffi::CStr = c"android.hardware.camera.device@3.2::ICameraDeviceSession";
pub const CAM_SESSION_3_5: &std::ffi::CStr = c"android.hardware.camera.device@3.5::ICameraDeviceSession";
pub const CAM_CB_3_2: &std::ffi::CStr = c"android.hardware.camera.device@3.2::ICameraDeviceCallback";

// Transaction codes from frozen AOSP hardware/interfaces/camera/{provider/2.4,device/3.2}.
pub const HWM_GET: u32 = 1;
pub const PROV_SET_CALLBACK: u32 = 1;
pub const PROV_GET_CAMERA_ID_LIST: u32 = 3;
pub const PROV_GET_DEVICE_V3: u32 = 6;

pub const DEV_GET_CHARACTERISTICS: u32 = 2;
pub const DEV_SET_TORCH_MODE: u32 = 3;
pub const DEV_OPEN: u32 = 4;

pub const SESS_CONSTRUCT_DEFAULT: u32 = 1;
pub const SESS_CONFIGURE_STREAMS: u32 = 2;
pub const SESS_PROCESS_CAPTURE_REQUEST: u32 = 3;
pub const SESS_GET_REQ_QUEUE: u32 = 4;
pub const SESS_GET_RES_QUEUE: u32 = 5;
pub const SESS_FLUSH: u32 = 6;
pub const SESS_CLOSE: u32 = 7;
pub const SESS_CONFIGURE_STREAMS_3_5: u32 = 11;

pub const CB_PROCESS_CAPTURE_RESULT: u32 = 1;
pub const CB_NOTIFY: u32 = 2;

pub const STATUS_OK: u32 = 0;
pub const STATUS_ILLEGAL_ARGUMENT: u32 = 1;
pub const STATUS_CAMERA_IN_USE: u32 = 2;
pub const STATUS_MAX_CAMERAS_IN_USE: u32 = 3;
pub const STATUS_CAMERA_DISCONNECTED: u32 = 5;

pub const FORMAT_YCBCR_420_888: i32 = 0x23;
pub const DATASPACE_UNKNOWN: i32 = 0;
pub const DATASPACE_JFIF: i32 = 0x08c2_0000;
pub const USAGE_CPU_READ_OFTEN: u64 = 3;
pub const USAGE_GPU_TEXTURE: u64 = 1 << 8;
pub const USAGE_CAMERA_OUTPUT: u64 = 1 << 17;

// Struct sizes on 64-bit Android HIDL (AAPCS64 alignment).
pub const STREAM_SIZE: usize = 40;
pub const STREAM_3_4_SIZE: usize = 64;
pub const STREAM_CONFIG_SIZE: usize = 24;
pub const STREAM_CONFIG_3_5_SIZE: usize = 48;
pub const HAL_STREAM_SIZE: usize = 32;
pub const HAL_STREAM_3_4_SIZE: usize = 56;
pub const STREAM_BUFFER_SIZE: usize = 72;
pub const CAPTURE_REQUEST_SIZE: usize = 120;
pub const CAPTURE_RESULT_SIZE: usize = 128;
pub const NOTIFY_MSG_SIZE: usize = 24;

/// Decoded `HalStream` (3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HalStreamInfo {
    pub id: i32,
    pub override_format: i32,
    pub producer_usage: u64,
    pub consumer_usage: u64,
    pub max_buffers: u32,
}

/// Decoded output buffer completion from `CaptureResult` (3.2).
#[derive(Debug)]
pub struct ResultBuffer {
    pub frame_number: u32,
    pub stream_id: i32,
    pub buffer_id: u64,
    pub status: u32,
    pub release_fence: i32,
}

/// Decoded `NotifyMsg` (3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotifyEvent {
    Shutter { frame: u32, timestamp_ns: u64 },
    Error { frame: u32, stream_id: i32, code: u32 },
}

/// Extracts the short numeric camera ID from a HIDL device name (e.g. `"device@3.6/legacy/0"` -> `"0"`).
pub fn short_camera_id(device_name: &str) -> &str {
    device_name.rsplit('/').next().unwrap_or(device_name)
}

/// Encodes `ICameraDeviceSession@3.2::configureStreams(StreamConfiguration)` for a single OUTPUT stream.
pub fn write_configure_streams<'a>(
    p: &mut HidlParcel<'a>,
    stream_id: i32,
    width: u32,
    height: u32,
    format: i32,
    usage: u64,
    dataspace: i32,
) {
    p.put_token(CAM_SESSION_3_2);

    // Stream (40 bytes): id(0), streamType(4), width(8), height(12), format(16), pad(20), usage(24), dataSpace(32), rotation(36).
    let mut stream = [0u8; STREAM_SIZE];
    stream[0..4].copy_from_slice(&stream_id.to_ne_bytes());
    stream[4..8].copy_from_slice(&0u32.to_ne_bytes()); // StreamType::OUTPUT
    stream[8..12].copy_from_slice(&width.to_ne_bytes());
    stream[12..16].copy_from_slice(&height.to_ne_bytes());
    stream[16..20].copy_from_slice(&format.to_ne_bytes());
    stream[24..32].copy_from_slice(&usage.to_ne_bytes());
    stream[32..36].copy_from_slice(&dataspace.to_ne_bytes());
    stream[36..40].copy_from_slice(&0u32.to_ne_bytes()); // ROTATION_0

    // StreamConfiguration (24 bytes): hidl_vec<Stream> streams(0..16), operationMode(16..20), pad(20..24).
    let mut cfg = [0u8; STREAM_CONFIG_SIZE];
    cfg[8..12].copy_from_slice(&1u32.to_ne_bytes()); // count = 1
    cfg[16..20].copy_from_slice(&0u32.to_ne_bytes()); // NORMAL_MODE

    let top = p.put_scratch_buffer(&cfg);
    p.put_scratch_embedded(&stream, top, 0);
}

/// Encodes `ICameraDeviceSession@3.5::configureStreams_3_5(@3.5::StreamConfiguration)` for a single OUTPUT stream
/// with `sessionParams`.
#[allow(clippy::too_many_arguments)]
pub fn write_configure_streams_3_5<'a>(
    p: &mut HidlParcel<'a>,
    stream_id: i32,
    width: u32,
    height: u32,
    format: i32,
    usage: u64,
    dataspace: i32,
    session_params: &'a [u8],
    counter: u32,
) {
    p.put_token(CAM_SESSION_3_5);

    // @3.5::StreamConfiguration (48 bytes):
    //   0..16: vec<@3.4::Stream> streams (count = 1)
    //  16..20: operationMode (0 = NORMAL_MODE)
    //  24..40: CameraMetadata sessionParams
    //  40..44: streamConfigCounter
    let mut cfg = [0u8; STREAM_CONFIG_3_5_SIZE];
    cfg[8..12].copy_from_slice(&1u32.to_ne_bytes());
    cfg[24 + 8..24 + 12].copy_from_slice(&(session_params.len() as u32).to_ne_bytes());
    cfg[40..44].copy_from_slice(&counter.to_ne_bytes());
    let top = p.put_scratch_buffer(&cfg);

    // @3.4::Stream (64 bytes): @3.2::Stream(0..40), hidl_string physicalCameraId(40..56), u32 bufferSize(56..60).
    let mut stream = [0u8; STREAM_3_4_SIZE];
    stream[0..4].copy_from_slice(&stream_id.to_ne_bytes());
    stream[4..8].copy_from_slice(&0u32.to_ne_bytes()); // OUTPUT
    stream[8..12].copy_from_slice(&width.to_ne_bytes());
    stream[12..16].copy_from_slice(&height.to_ne_bytes());
    stream[16..20].copy_from_slice(&format.to_ne_bytes());
    stream[24..32].copy_from_slice(&usage.to_ne_bytes());
    stream[32..36].copy_from_slice(&dataspace.to_ne_bytes());
    stream[36..40].copy_from_slice(&0u32.to_ne_bytes()); // ROTATION_0
                                                         // physicalCameraId = "" (size = 0 at offset 48, 1-byte NUL string embedded at offset 40).
    let s_arr = p.put_scratch_embedded(&stream, top, 0);
    p.put_scratch_embedded(b"\0", s_arr, 40);

    // sessionParams embedded at (top, 24).
    if session_params.is_empty() {
        p.put_null_embedded(top, 24);
    } else {
        p.put_embedded(session_params, top, 24);
    }
}

/// Decodes `(Status, @3.4::HalStreamConfiguration)` reply from `configureStreams_3_5`.
pub fn read_hal_streams_3_4(r: &mut HidlReader<'_>) -> Option<(u32, Vec<HalStreamInfo>)> {
    let status = r.u32();
    let (raw, count, arr_idx) = r.raw_vec(HAL_STREAM_3_4_SIZE, 16)?;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let base = i * HAL_STREAM_3_4_SIZE;
        let b = &raw[base..base + HAL_STREAM_3_4_SIZE];
        let _ = r.embedded_buffer(arr_idx, (base + 40) as u64); // physicalCameraId
        out.push(HalStreamInfo {
            id: ne::u32(b, 0) as i32,
            override_format: ne::u32(b, 4) as i32,
            producer_usage: ne::u64(b, 8),
            consumer_usage: ne::u64(b, 16),
            max_buffers: ne::u32(b, 24),
        });
    }
    Some((status, out))
}

/// Decodes `(Status, HalStreamConfiguration)` reply from `configureStreams`.
pub fn read_hal_streams(r: &mut HidlReader<'_>) -> Option<(u32, Vec<HalStreamInfo>)> {
    let status = r.u32();
    let (raw, count, _arr_idx) = r.raw_vec(HAL_STREAM_SIZE, 16)?;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let b = &raw[i * HAL_STREAM_SIZE..(i + 1) * HAL_STREAM_SIZE];
        out.push(HalStreamInfo {
            id: ne::u32(b, 0) as i32,
            override_format: ne::u32(b, 4) as i32,
            producer_usage: ne::u64(b, 8),
            consumer_usage: ne::u64(b, 16),
            max_buffers: ne::u32(b, 24),
        });
    }
    Some((status, out))
}

/// Encodes `ICameraDeviceSession@3.2::processCaptureRequest(vec<CaptureRequest>, vec<BufferCache>)`
/// for a single output buffer on stream `stream_id`.
pub fn write_capture_request<'a>(
    p: &mut HidlParcel<'a>,
    frame_number: u32,
    settings: &'a [u8],
    stream_id: i32,
    buffer_id: u64,
    native_handle: Option<(&'a [u8], usize)>,
) {
    p.put_token(CAM_SESSION_3_2);

    // Arg 1: vec<CaptureRequest> (1 element).
    let mut req_vec = [0u8; HIDL_REF];
    req_vec[8..12].copy_from_slice(&1u32.to_ne_bytes());
    let req_vec_obj = p.put_scratch_buffer(&req_vec);

    // CaptureRequest (120 bytes):
    //   0..4: frameNumber
    //   8..16: fmqSettingsSize (0 = inline settings)
    //  16..32: vec<uint8_t> settings
    //  32..104: StreamBuffer inputBuffer (streamId = -1, bufferId = 0)
    // 104..120: vec<StreamBuffer> outputBuffers (count = 1)
    let mut req = [0u8; CAPTURE_REQUEST_SIZE];
    req[0..4].copy_from_slice(&frame_number.to_ne_bytes());
    req[24..28].copy_from_slice(&(settings.len() as u32).to_ne_bytes());
    req[32..36].copy_from_slice(&(-1i32).to_ne_bytes()); // inputBuffer.streamId = -1
    req[112..116].copy_from_slice(&1u32.to_ne_bytes()); // outputBuffers.size = 1
    let req_arr_obj = p.put_scratch_embedded(&req, req_vec_obj, 0);

    // Embedded 1: settings (offset 16 inside req_arr_obj).
    if settings.is_empty() {
        p.put_null_embedded(req_arr_obj, 16);
    } else {
        p.put_embedded(settings, req_arr_obj, 16);
    }

    // Embedded 2..4: inputBuffer's 3 null hidl_handles (offsets 32+16=48, 32+40=72, 32+56=88).
    p.put_embedded_hidl_handle(None, req_arr_obj, 48);
    p.put_embedded_hidl_handle(None, req_arr_obj, 72);
    p.put_embedded_hidl_handle(None, req_arr_obj, 88);

    // Embedded 5: outputBuffers array (1 StreamBuffer = 72 bytes, offset 104 inside req_arr_obj).
    let mut sb = [0u8; STREAM_BUFFER_SIZE];
    sb[0..4].copy_from_slice(&stream_id.to_ne_bytes());
    sb[8..16].copy_from_slice(&buffer_id.to_ne_bytes());
    // status = 0 (OK) at offset 32.
    let out_arr_obj = p.put_scratch_embedded(&sb, req_arr_obj, 104);

    // Embedded inside out_arr_obj: buffer (16), acquireFence (40), releaseFence (56).
    p.put_embedded_hidl_handle(native_handle, out_arr_obj, 16);
    p.put_embedded_hidl_handle(None, out_arr_obj, 40);
    p.put_embedded_hidl_handle(None, out_arr_obj, 56);

    // Arg 2: empty vec<BufferCache> cachesToRemove.
    p.put_empty_vec();
}

/// Decodes `ICameraDeviceCallback@3.2::notify(vec<NotifyMsg>)`.
pub fn decode_notify(r: &mut HidlReader<'_>) -> Vec<NotifyEvent> {
    let Some((raw, count, _)) = r.raw_vec(NOTIFY_MSG_SIZE, 64) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let b = &raw[i * NOTIFY_MSG_SIZE..(i + 1) * NOTIFY_MSG_SIZE];
        let kind = ne::u32(b, 0);
        if kind == 2 {
            // SHUTTER: frameNumber @ 8, timestamp @ 16.
            out.push(NotifyEvent::Shutter { frame: ne::u32(b, 8), timestamp_ns: ne::u64(b, 16) });
        } else if kind == 1 {
            // ERROR: frameNumber @ 8, errorStreamId @ 12, errorCode @ 16.
            out.push(NotifyEvent::Error {
                frame: ne::u32(b, 8),
                stream_id: ne::u32(b, 12) as i32,
                code: ne::u32(b, 16),
            });
        }
    }
    out
}

/// Decodes `ICameraDeviceCallback@3.2::processCaptureResult(vec<CaptureResult>)`.
/// Closes any stray received file descriptors other than the returned `release_fence` (which the caller owns).
pub fn decode_capture_results(r: &mut HidlReader<'_>) -> (Vec<ResultBuffer>, String) {
    let mut out = Vec::new();
    let mut diag = String::new();
    let Some((raw, count, arr_idx)) = r.raw_vec(CAPTURE_RESULT_SIZE, 64) else {
        for fd in r.drain_all_remaining_fds() {
            close_fd(fd);
        }
        return (out, "raw_vec=None".into());
    };
    for i in 0..count {
        let base = i * CAPTURE_RESULT_SIZE;
        let b = &raw[base..base + CAPTURE_RESULT_SIZE];
        let frame = ne::u32(b, 0);
        let fmq = ne::u64(b, 8);
        let res_len = ne::u32(b, 16 + 8);
        let out_count = ne::u32(b, 32 + 8) as usize;
        let partial = ne::u32(b, 120);

        // Embedded 1: result metadata at base + 16.
        let dbg_before = r.debug_objects(6);
        if r.embedded_buffer(arr_idx, (base + 16) as u64).is_none() {
            diag = format!("f={frame} out={out_count} part={partial} emb1=None {dbg_before}");
            break;
        }
        // Embedded 2: outputBuffers array at base + 32.
        let Some((ob_raw, ob_arr_idx)) = r.embedded_buffer(arr_idx, (base + 32) as u64) else {
            diag = format!("f={frame} emb2=None");
            break;
        };
        if diag.is_empty() {
            diag = format!(
                "n={count} f={frame} fmq={fmq} res={res_len} out={out_count} ob_len={} part={partial}",
                ob_raw.len()
            );
        }
        let n_ob = out_count.min(ob_raw.len() / STREAM_BUFFER_SIZE);
        for j in 0..n_ob {
            let ob = j * STREAM_BUFFER_SIZE;
            let sb = &ob_raw[ob..ob + STREAM_BUFFER_SIZE];
            let stream_id = ne::u32(sb, 0) as i32;
            let buffer_id = ne::u64(sb, 8);
            let status = ne::u32(sb, 32);

            // buffer handle (null in results), acquireFence (null), releaseFence (optional sync fd).
            let Some(buf_fds) = r.embedded_hidl_handle_fds(ob_arr_idx, (ob + 16) as u64) else {
                diag.push_str(" buf_h=None");
                break;
            };
            for fd in buf_fds {
                close_fd(fd);
            }
            let Some(acq_fds) = r.embedded_hidl_handle_fds(ob_arr_idx, (ob + 40) as u64) else {
                diag.push_str(" acq_h=None");
                break;
            };
            for fd in acq_fds {
                close_fd(fd);
            }
            let Some(rel_fds) = r.embedded_hidl_handle_fds(ob_arr_idx, (ob + 56) as u64) else {
                diag.push_str(" rel_h=None");
                break;
            };
            let mut release_fence = -1;
            for (k, fd) in rel_fds.into_iter().enumerate() {
                if k == 0 && fd >= 0 {
                    release_fence = fd;
                } else {
                    close_fd(fd);
                }
            }
            out.push(ResultBuffer { frame_number: frame, stream_id, buffer_id, status, release_fence });
        }
        // Embedded 3..5: inputBuffer handles at base + 48 + {16, 40, 56} = base + {64, 88, 104}.
        for off in [64usize, 88, 104] {
            if let Some(fds) = r.embedded_hidl_handle_fds(arr_idx, (base + off) as u64) {
                for fd in fds {
                    close_fd(fd);
                }
            }
        }
    }
    for fd in r.drain_all_remaining_fds() {
        close_fd(fd);
    }
    (out, diag)
}

fn close_fd(fd: i32) {
    if fd >= 0 {
        // SAFETY: closing an owned file descriptor received from binder.
        unsafe { libc::close(fd) };
    }
}

#[cfg(target_os = "android")]
mod android_impl {
    use super::*;
    use crate::android::platform_symbol;
    use crate::cam_log;
    use crate::convert::Yuv;
    use crate::core::{Backend, FrameSink};
    use crate::meta::{set_i32, CamInfo, CAM_TAG_AE_TARGET_FPS_RANGE};
    use onebridges::hal::binder::{self, Binder, Commands, Handler, Incoming, Looper};
    use onebridges::hal::hidl::{self, HidlParcel, HidlReader};
    use std::collections::HashMap;
    use std::ffi::{c_int, c_void, CString};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
    use std::thread::JoinHandle;
    use std::time::Duration;

    const PROVIDER_CB_OBJ: u64 = 0x4361_5043; // 'CaPC'
    const DEVICE_CB_OBJ: u64 = 0x4361_4443; // 'CaDC'
    const PREVIEW_STREAM_ID: i32 = 0;

    #[repr(C)]
    struct AHardwareBuffer {
        _p: [u8; 0],
    }

    #[repr(C)]
    struct HardwareBufferDesc {
        width: u32,
        height: u32,
        layers: u32,
        format: u32,
        usage: u64,
        stride: u32,
        rfu0: u32,
        rfu1: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct HardwareBufferPlane {
        data: *mut u8,
        pixel_stride: u32,
        row_stride: u32,
    }

    #[repr(C)]
    struct HardwareBufferPlanes {
        count: u32,
        planes: [HardwareBufferPlane; 4],
    }

    #[repr(C)]
    struct RawNativeHandle {
        version: c_int,
        num_fds: c_int,
        num_ints: c_int,
        data: [c_int; 0],
    }

    extern "C" {
        fn AHardwareBuffer_allocate(desc: *const HardwareBufferDesc, out: *mut *mut AHardwareBuffer) -> c_int;
        fn AHardwareBuffer_release(buffer: *mut AHardwareBuffer);
        fn AHardwareBuffer_lockPlanes(
            buffer: *mut AHardwareBuffer,
            usage: u64,
            fence: i32,
            rect: *const c_void,
            out: *mut HardwareBufferPlanes,
        ) -> c_int;
        fn AHardwareBuffer_unlock(buffer: *mut AHardwareBuffer, fence: *mut i32) -> c_int;
    }

    fn get_native_handle_bytes(buffer: *mut AHardwareBuffer) -> Option<(Vec<u8>, usize)> {
        static FN: OnceLock<usize> = OnceLock::new();
        let p = *FN.get_or_init(|| platform_symbol(c"AHardwareBuffer_getNativeHandle").map_or(0, |ptr| ptr as usize));
        if p == 0 {
            return None;
        }
        // SAFETY: platform symbol `AHardwareBuffer_getNativeHandle` returns a valid `native_handle_t*` owned by `buffer`.
        unsafe {
            let f: extern "C" fn(*const AHardwareBuffer) -> *const RawNativeHandle = std::mem::transmute(p);
            let h = f(buffer);
            if h.is_null() {
                return None;
            }
            let num_fds = (*h).num_fds;
            let num_ints = (*h).num_ints;
            if num_fds < 0 || num_ints < 0 || num_fds > 32 || num_ints > 256 {
                return None;
            }
            let total_ints = 3 + num_fds as usize + num_ints as usize;
            let bytes = std::slice::from_raw_parts(h.cast::<u8>(), total_ints * 4).to_vec();
            Some((bytes, num_fds as usize))
        }
    }

    struct Slot {
        id: u64,
        frame_number: u32,
        buffer: *mut AHardwareBuffer,
        native_handle: Vec<u8>,
        num_fds: usize,
        sent_handle: bool,
        in_flight: bool,
    }

    // SAFETY: `AHardwareBuffer*` is thread-safe per Android NDK and only released after stream stops and joins.
    unsafe impl Send for Slot {}

    impl Drop for Slot {
        fn drop(&mut self) {
            if !self.buffer.is_null() {
                // SAFETY: owned buffer allocated by `AHardwareBuffer_allocate`.
                unsafe { AHardwareBuffer_release(self.buffer) };
                self.buffer = std::ptr::null_mut();
            }
        }
    }

    struct StreamState {
        running: bool,
        width: usize,
        height: usize,
        sink: Option<Arc<dyn FrameSink>>,
        slots: Vec<Slot>,
        shutters: HashMap<u32, u64>,
        frames_delivered: u64,
        cb_count: u64,
        copying: usize,
    }

    impl StreamState {
        fn new() -> Self {
            Self {
                running: false,
                width: 0,
                height: 0,
                sink: None,
                slots: Vec::new(),
                shutters: HashMap::new(),
                frames_delivered: 0,
                cb_count: 0,
                copying: 0,
            }
        }
    }

    struct StreamShared {
        state: Mutex<StreamState>,
        cv: Condvar,
    }

    impl StreamShared {
        fn new() -> Self {
            Self { state: Mutex::new(StreamState::new()), cv: Condvar::new() }
        }
        fn lock(&self) -> std::sync::MutexGuard<'_, StreamState> {
            self.state.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    fn wait_fence(fd: i32) {
        if fd < 0 {
            return;
        }
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: valid pollfd on owned sync_file fd.
        unsafe {
            let _ = libc::poll(&mut pfd, 1, 500);
            libc::close(fd);
        }
    }

    struct CamHidlHandler {
        shared: Arc<StreamShared>,
    }

    impl Handler for CamHidlHandler {
        fn transaction(&self, tr: Incoming<'_>) {
            let code = tr.code();
            let obj = tr.target();
            let (data, offsets) = tr.parts();
            // SAFETY: driver-owned transaction buffers remain mapped until `tr.finish`.
            let mut r = unsafe { HidlReader::new(data, offsets) };
            let mut reply = HidlParcel::new();
            let mut results_to_deliver: Vec<ResultBuffer> = Vec::new();
            let answer: Result<(), i32> = (|| {
                let token = r.token().ok_or(hidl::UNKNOWN_TRANSACTION)?;
                reply.put_i32(0); // Status::ok()
                let is_prov = obj == PROVIDER_CB_OBJ;
                match code {
                    hidl::INTERFACE_CHAIN => {
                        if is_prov {
                            reply.put_string_vec(&[CAM_PROVIDER_CB_2_4, HIDL_BASE]);
                        } else {
                            reply.put_string_vec(&[CAM_CB_3_2, HIDL_BASE]);
                        }
                        Ok(())
                    }
                    hidl::INTERFACE_DESCRIPTOR => {
                        reply.put_string(if is_prov { CAM_PROVIDER_CB_2_4 } else { CAM_CB_3_2 });
                        Ok(())
                    }
                    hidl::GET_HASH_CHAIN => {
                        reply.put_empty_vec();
                        Ok(())
                    }
                    hidl::GET_DEBUG_INFO => {
                        reply.put_struct(&[u64::from(u32::MAX), 0, 1]);
                        Ok(())
                    }
                    hidl::PING | hidl::SET_HAL_INSTRUMENTATION | hidl::NOTIFY_SYSPROPS_CHANGED | hidl::DEBUG => Ok(()),
                    CB_PROCESS_CAPTURE_RESULT if !is_prov && token == CAM_CB_3_2 => {
                        let (res, diag) = decode_capture_results(&mut r);
                        results_to_deliver = res;
                        if r.is_bad() {
                            cam_log!("hidl: processCaptureResult decode error: {diag}");
                        }
                        Ok(())
                    }
                    CB_NOTIFY if !is_prov && token == CAM_CB_3_2 => {
                        let events = decode_notify(&mut r);
                        let mut st = self.shared.lock();
                        for ev in events {
                            match ev {
                                NotifyEvent::Shutter { frame, timestamp_ns } => {
                                    st.shutters.insert(frame, timestamp_ns);
                                    if st.shutters.len() > 64 {
                                        let min_keep = frame.saturating_sub(32);
                                        st.shutters.retain(|&k, _| k >= min_keep);
                                    }
                                }
                                NotifyEvent::Error { frame, stream_id, code } => {
                                    if st.running {
                                        cam_log!("hidl: notify error frame={frame} stream={stream_id} code={code}");
                                    }
                                }
                            }
                        }
                        Ok(())
                    }
                    _ if is_prov && token == CAM_PROVIDER_CB_2_4 => {
                        // cameraDeviceStatusChange / torchModeStatusChange: acknowledge.
                        Ok(())
                    }
                    _ => {
                        cam_log!(
                            "hidl: unhandled callback obj=0x{obj:x} code={code} token={}",
                            token.to_string_lossy()
                        );
                        Err(hidl::UNKNOWN_TRANSACTION)
                    }
                }
            })();
            // Always finish the binder reply BEFORE locking gralloc / waiting on sync fences so the HAL never stalls.
            tr.finish(answer.map(|()| &reply as &dyn binder::Outgoing));

            for rb in results_to_deliver {
                if rb.release_fence >= 0 {
                    wait_fence(rb.release_fence);
                }
                let mut job: Option<(*mut AHardwareBuffer, usize, usize, u64, Arc<dyn FrameSink>, usize)> = None;
                {
                    let mut st = self.shared.lock();
                    let found = if rb.buffer_id != 0 {
                        st.slots.iter().position(|s| s.id == rb.buffer_id)
                    } else {
                        st.slots.iter().position(|s| s.in_flight && s.frame_number == rb.frame_number)
                    };
                    if let Some(idx) = found {
                        if rb.status == 0 && st.running {
                            if let Some(sink) = st.sink.clone() {
                                let ts = st.shutters.remove(&rb.frame_number).unwrap_or_else(crate::util::monotonic_ns);
                                st.copying += 1;
                                job = Some((st.slots[idx].buffer, st.width, st.height, ts, sink, idx));
                            } else {
                                st.slots[idx].in_flight = false;
                                self.shared.cv.notify_all();
                            }
                        } else {
                            st.slots[idx].in_flight = false;
                            self.shared.cv.notify_all();
                        }
                    }
                }
                if let Some((buf, width, height, ts, sink, idx)) = job {
                    // SAFETY: buffer is held alive while `st.copying > 0` (stop waits until `copying == 0`).
                    let mut planes: HardwareBufferPlanes = unsafe { std::mem::zeroed() };
                    // SAFETY: valid AHardwareBuffer allocated with CPU_READ_OFTEN.
                    let rc = unsafe {
                        AHardwareBuffer_lockPlanes(buf, USAGE_CPU_READ_OFTEN, -1, std::ptr::null(), &mut planes)
                    };
                    if rc == 0 {
                        let p = planes.planes;
                        let y_stride = p[0].row_stride as usize;
                        let uv_stride = p[1].row_stride as usize;
                        let uv_step = p[1].pixel_stride as usize;
                        if planes.count >= 3
                            && !p[0].data.is_null()
                            && !p[1].data.is_null()
                            && !p[2].data.is_null()
                            && y_stride >= width
                            && uv_step >= 1
                            && uv_stride >= (width / 2) * uv_step
                        {
                            // SAFETY: gralloc planes locked for CPU read until `AHardwareBuffer_unlock`.
                            let yuv = unsafe {
                                Yuv::from_raw(
                                    p[0].data, p[1].data, p[2].data, y_stride, uv_stride, uv_step, width, height,
                                )
                            };
                            sink.frame(&yuv, ts);
                            let mut st = self.shared.lock();
                            st.frames_delivered += 1;
                            if st.frames_delivered == 1 {
                                cam_log!("hidl: first frame {width}x{height} delivered");
                            }
                        } else {
                            cam_log!(
                                "hidl: unexpected planes count={} y_stride={} uv_stride={} uv_step={} ({width}x{height})",
                                planes.count,
                                y_stride,
                                uv_stride,
                                uv_step
                            );
                        }
                        // SAFETY: matching unlock for `AHardwareBuffer_lockPlanes`.
                        unsafe { AHardwareBuffer_unlock(buf, std::ptr::null_mut()) };
                    } else {
                        cam_log!("hidl: AHardwareBuffer_lockPlanes failed rc={rc}");
                    }
                    let mut st = self.shared.lock();
                    st.copying = st.copying.saturating_sub(1);
                    if idx < st.slots.len() {
                        st.slots[idx].in_flight = false;
                    }
                    self.shared.cv.notify_all();
                }
            }
        }
    }

    pub struct HidlBackend {
        inventory_only: bool,
        binder: Option<Arc<Binder>>,
        handler: Option<Arc<CamHidlHandler>>,
        _looper: Option<Looper>,
        shared: Arc<StreamShared>,
        provider: Option<u32>,
        /// Maps short camera ID (e.g. `"0"`) to full HIDL device name (e.g. `"device@3.6/legacy/0"`).
        names: HashMap<String, String>,
        /// Cached `ICameraDevice` handles by short ID.
        devices: HashMap<String, u32>,
        session: Option<u32>,
        stop_req: Arc<AtomicBool>,
        req_thread: Option<JoinHandle<()>>,
    }

    impl Default for HidlBackend {
        fn default() -> Self {
            Self {
                inventory_only: false,
                binder: None,
                handler: None,
                _looper: None,
                shared: Arc::new(StreamShared::new()),
                provider: None,
                names: HashMap::new(),
                devices: HashMap::new(),
                session: None,
                stop_req: Arc::new(AtomicBool::new(false)),
                req_thread: None,
            }
        }
    }

    impl HidlBackend {
        pub fn for_inventory(mut self) -> Self {
            self.inventory_only = true;
            self
        }

        fn call<T>(
            binder: &Binder,
            handler: &CamHidlHandler,
            handle: u32,
            code: u32,
            p: &HidlParcel<'_>,
            on_reply: impl FnOnce(&mut HidlReader<'_>) -> Result<T, i32>,
        ) -> Result<T, i32> {
            let reply = binder.transact(handle, code, p, handler).map_err(|e| e.abs().max(1))?;
            if let Some(st) = reply.status_code() {
                return Err(if st < 0 { -st } else { libc::EIO });
            }
            let (data, offsets) = reply.parts();
            // SAFETY: driver-owned reply buffer remains mapped until `reply` drops.
            let mut r = unsafe { HidlReader::new(data, offsets) };
            let transport = r.i32();
            if r.is_bad() || transport != 0 {
                return Err(libc::EPROTO);
            }
            on_reply(&mut r)
        }

        fn acquire(binder: &Binder, handle: u32) -> Result<u32, i32> {
            let cmds = Commands::new().acquire(handle);
            binder.write_cmds(&cmds).map_err(|e| e.abs().max(1))?;
            Ok(handle)
        }

        fn release(binder: &Binder, handle: u32) {
            let cmds = Commands::new().release(handle);
            let _ = binder.write_cmds(&cmds);
        }

        fn ensure_provider(&mut self) -> Result<(), i32> {
            if self.provider.is_some() {
                return Ok(());
            }
            if !self.inventory_only {
                crate::backend_hal::hidl_sensor::stand_in_if_missing();
            }
            let path = Binder::path_from_env("ONEIOS_HWBINDER", "/dev/hwbinder");
            let binder = Arc::new(Binder::open(std::path::Path::new(&path)).map_err(|e| e.errno().abs().max(1))?);
            let handler = Arc::new(CamHidlHandler { shared: self.shared.clone() });
            let looper = Looper::start(binder.clone(), handler.clone()).map_err(|_| libc::EIO)?;

            let mut candidates: Vec<String> = Vec::new();
            if let Ok(env) = std::env::var("ONEIOS_CAMERA_PROVIDER") {
                if !env.is_empty() {
                    candidates.push(env);
                }
            }
            for inst in ["legacy/1", "internal/0", "legacy/0", "default"] {
                if !candidates.iter().any(|c| c == inst) {
                    candidates.push(inst.to_owned());
                }
            }

            let mut found = None;
            for inst in &candidates {
                let Ok(cinst) = CString::new(inst.as_str()) else { continue };
                let mut p = HidlParcel::new();
                p.put_token(HIDL_MANAGER);
                p.put_string(CAM_PROVIDER_2_4);
                p.put_string(&cinst);
                if let Ok(h) = Self::call(&binder, &handler, 0, HWM_GET, &p, |r| {
                    let h = r.handle().ok_or(libc::ENOENT)?;
                    Self::acquire(&binder, h)
                }) {
                    cam_log!("hidl: connected to android.hardware.camera.provider@2.4::ICameraProvider/{inst}");
                    found = Some(h);
                    break;
                }
            }
            let provider = found.ok_or(libc::ENOENT)?;

            if !self.inventory_only {
                let mut cb = HidlParcel::new();
                cb.put_token(CAM_PROVIDER_2_4);
                cb.put_binder(PROVIDER_CB_OBJ, PROVIDER_CB_OBJ);
                let _ = Self::call(&binder, &handler, provider, PROV_SET_CALLBACK, &cb, |r| {
                    let st = r.u32();
                    if st == STATUS_OK {
                        Ok(())
                    } else {
                        Err(libc::EIO)
                    }
                });
            }

            self.binder = Some(binder);
            self.handler = Some(handler);
            self._looper = Some(looper);
            self.provider = Some(provider);
            Ok(())
        }

        fn drop_provider(&mut self) {
            if let Some(binder) = self.binder.as_ref() {
                for (_, h) in self.devices.drain() {
                    Self::release(binder, h);
                }
                if let Some(p) = self.provider.take() {
                    Self::release(binder, p);
                }
            } else {
                self.devices.clear();
                self.provider = None;
            }
            self._looper = None;
            self.handler = None;
            self.binder = None;
        }

        fn device_handle(&mut self, short_id: &str) -> Result<u32, i32> {
            if let Some(&h) = self.devices.get(short_id) {
                return Ok(h);
            }
            let full = self.names.get(short_id).cloned().ok_or(libc::ENODEV)?;
            let binder = self.binder.as_ref().ok_or(libc::ENODEV)?;
            let handler = self.handler.as_ref().ok_or(libc::ENODEV)?;
            let provider = self.provider.ok_or(libc::ENODEV)?;
            let cname = CString::new(full.as_str()).map_err(|_| libc::EINVAL)?;
            let mut p = HidlParcel::new();
            p.put_token(CAM_PROVIDER_2_4);
            p.put_string(&cname);
            let h = Self::call(binder, handler, provider, PROV_GET_DEVICE_V3, &p, |r| {
                let st = r.u32();
                if st != STATUS_OK {
                    return Err(libc::ENODEV);
                }
                let h = r.handle().ok_or(libc::ENODEV)?;
                Self::acquire(binder, h)
            })?;
            self.devices.insert(short_id.to_owned(), h);
            Ok(h)
        }
    }

    impl Backend for HidlBackend {
        fn name(&self) -> &'static str {
            "hidl"
        }

        fn list(&mut self, max: usize) -> Result<Vec<CamInfo>, i32> {
            self.ensure_provider()?;
            let binder = self.binder.as_ref().ok_or(libc::ENODEV)?.clone();
            let handler = self.handler.as_ref().ok_or(libc::ENODEV)?.clone();
            let provider = self.provider.ok_or(libc::ENODEV)?;

            let mut p = HidlParcel::new();
            p.put_token(CAM_PROVIDER_2_4);
            let device_names = Self::call(&binder, &handler, provider, PROV_GET_CAMERA_ID_LIST, &p, |r| {
                let st = r.u32();
                if st != STATUS_OK {
                    return Err(libc::EIO);
                }
                r.string_vec(max.max(32)).ok_or(libc::EPROTO)
            })?;

            let mut cams = Vec::new();
            for full in device_names {
                if !full.starts_with("device@3.") {
                    continue;
                }
                let short = short_camera_id(&full).to_owned();
                self.names.insert(short.clone(), full.clone());
                let Ok(dev) = self.device_handle(&short) else {
                    continue;
                };
                let mut gp = HidlParcel::new();
                gp.put_token(CAM_DEVICE_3_2);
                let meta = match Self::call(&binder, &handler, dev, DEV_GET_CHARACTERISTICS, &gp, |r| {
                    let st = r.u32();
                    if st != STATUS_OK {
                        return Err(libc::EIO);
                    }
                    r.bytes().map(|b| b.to_vec()).ok_or(libc::EPROTO)
                }) {
                    Ok(m) if !m.is_empty() => m,
                    _ => continue,
                };
                let mut c = CamInfo::named(&short, "");
                c.read(&meta[..]);
                cams.push(c);
                if cams.len() >= max {
                    break;
                }
            }
            if cams.is_empty() {
                return Err(libc::ENODEV);
            }
            Ok(cams)
        }

        fn start(
            &mut self,
            camera: &CamInfo,
            width: i32,
            height: i32,
            fps_lo: i32,
            fps_hi: i32,
            sink: Arc<dyn FrameSink>,
        ) -> Result<(), i32> {
            self.stop();
            self.ensure_provider()?;
            let dev = self.device_handle(&camera.id)?;
            let binder = self.binder.as_ref().ok_or(libc::ENODEV)?.clone();
            let handler = self.handler.as_ref().ok_or(libc::ENODEV)?.clone();

            // 1. ICameraDevice@3.2::open(callback); reconnect once if the HIDL provider restarted.
            let mut op = HidlParcel::new();
            op.put_token(CAM_DEVICE_3_2);
            op.put_binder(DEVICE_CB_OBJ, DEVICE_CB_OBJ);
            let open_res = Self::call(&binder, &handler, dev, DEV_OPEN, &op, |r| {
                let st = r.u32();
                if st != STATUS_OK {
                    cam_log!("hidl: open({}) failed: status={st}", camera.id);
                    return Err(match st {
                        STATUS_CAMERA_IN_USE | STATUS_MAX_CAMERAS_IN_USE => libc::EBUSY,
                        STATUS_CAMERA_DISCONNECTED => libc::ENODEV,
                        _ => libc::EIO,
                    });
                }
                let h = r.handle().ok_or(libc::EIO)?;
                Self::acquire(&binder, h)
            });
            let (binder, handler, session) = match open_res {
                Ok(h) => (binder, handler, h),
                Err(e) if e == libc::EPIPE || e == libc::ENODEV => {
                    cam_log!("hidl: provider lost during open({}) (err={e}); reconnecting once", camera.id);
                    self.drop_provider();
                    self.ensure_provider()?;
                    let dev2 = self.device_handle(&camera.id)?;
                    let binder2 = self.binder.as_ref().ok_or(libc::ENODEV)?.clone();
                    let handler2 = self.handler.as_ref().ok_or(libc::ENODEV)?.clone();
                    let mut op2 = HidlParcel::new();
                    op2.put_token(CAM_DEVICE_3_2);
                    op2.put_binder(DEVICE_CB_OBJ, DEVICE_CB_OBJ);
                    let h = Self::call(&binder2, &handler2, dev2, DEV_OPEN, &op2, |r| {
                        let st = r.u32();
                        if st != STATUS_OK {
                            cam_log!("hidl: open({}) retry failed: status={st}", camera.id);
                            return Err(match st {
                                STATUS_CAMERA_IN_USE | STATUS_MAX_CAMERAS_IN_USE => libc::EBUSY,
                                STATUS_CAMERA_DISCONNECTED => libc::ENODEV,
                                _ => libc::EIO,
                            });
                        }
                        let h = r.handle().ok_or(libc::EIO)?;
                        Self::acquire(&binder2, h)
                    })?;
                    (binder2, handler2, h)
                }
                Err(e) => return Err(e),
            };
            self.session = Some(session);

            // 1b. Query request/result metadata queues (matching AOSP Camera3Device & backend_hal).
            for (code, label) in [(SESS_GET_REQ_QUEUE, "req"), (SESS_GET_RES_QUEUE, "res")] {
                let mut qp = HidlParcel::new();
                qp.put_token(CAM_SESSION_3_2);
                let _ = Self::call(&binder, &handler, session, code, &qp, |r| {
                    for fd in r.drain_all_remaining_fds() {
                        close_fd(fd);
                    }
                    Ok(())
                });
                let _ = label;
            }

            // 2. constructDefaultRequestSettings(PREVIEW = 1)
            let mut dp = HidlParcel::new();
            dp.put_token(CAM_SESSION_3_2);
            dp.put_u32(1); // RequestTemplate::PREVIEW
            let mut settings = match Self::call(&binder, &handler, session, SESS_CONSTRUCT_DEFAULT, &dp, |r| {
                let st = r.u32();
                if st != STATUS_OK {
                    return Err(libc::EIO);
                }
                r.bytes().map(|b| b.to_vec()).ok_or(libc::EPROTO)
            }) {
                Ok(s) => s,
                Err(e) => {
                    self.stop();
                    return Err(e);
                }
            };
            if fps_lo > 0 && fps_hi >= fps_lo {
                let _ = set_i32(&mut settings, CAM_TAG_AE_TARGET_FPS_RANGE, &[fps_lo, fps_hi]);
            }

            // 3. configureStreams_3_5 (with sessionParams) first, then fall back to 3.2 configureStreams.
            let mut hal_stream = None;
            let mut last_cfg_status = STATUS_ILLEGAL_ARGUMENT;
            let mut chosen_consumer_usage = USAGE_CPU_READ_OFTEN;
            let attempts: [(bool, i32, u64); 4] = [
                (true, DATASPACE_JFIF, USAGE_CPU_READ_OFTEN),
                (true, DATASPACE_UNKNOWN, USAGE_CPU_READ_OFTEN),
                (false, DATASPACE_JFIF, USAGE_CPU_READ_OFTEN),
                (false, DATASPACE_UNKNOWN, USAGE_CPU_READ_OFTEN),
            ];
            for (use_3_5, ds, usage) in attempts {
                let mut cp = HidlParcel::new();
                let res = if use_3_5 {
                    write_configure_streams_3_5(
                        &mut cp,
                        PREVIEW_STREAM_ID,
                        width as u32,
                        height as u32,
                        FORMAT_YCBCR_420_888,
                        usage,
                        ds,
                        &settings,
                        1,
                    );
                    Self::call(&binder, &handler, session, SESS_CONFIGURE_STREAMS_3_5, &cp, |r| {
                        read_hal_streams_3_4(r).ok_or(libc::EPROTO)
                    })
                } else {
                    write_configure_streams(
                        &mut cp,
                        PREVIEW_STREAM_ID,
                        width as u32,
                        height as u32,
                        FORMAT_YCBCR_420_888,
                        usage,
                        ds,
                    );
                    Self::call(&binder, &handler, session, SESS_CONFIGURE_STREAMS, &cp, |r| {
                        read_hal_streams(r).ok_or(libc::EPROTO)
                    })
                };
                match res {
                    Ok((STATUS_OK, streams)) if !streams.is_empty() => {
                        cam_log!(
                            "hidl: configureStreams{} ok (ds=0x{ds:x}, u=0x{usage:x})",
                            if use_3_5 { "_3_5" } else { "" }
                        );
                        hal_stream = Some(streams[0]);
                        chosen_consumer_usage = usage;
                        break;
                    }
                    Ok((st, _)) => {
                        last_cfg_status = st;
                        cam_log!(
                            "hidl: configureStreams{}({width}x{height}, ds=0x{ds:x}) -> status={st}",
                            if use_3_5 { "_3_5" } else { "" }
                        );
                    }
                    Err(e) => {
                        cam_log!(
                            "hidl: configureStreams{}({width}x{height}, ds=0x{ds:x}) -> err={e}",
                            if use_3_5 { "_3_5" } else { "" }
                        );
                    }
                }
            }
            let Some(hs) = hal_stream else {
                self.stop();
                return Err(if last_cfg_status == STATUS_ILLEGAL_ARGUMENT { libc::EOPNOTSUPP } else { libc::EIO });
            };

            let alloc_fmt =
                if hs.override_format > 0 { hs.override_format as u32 } else { FORMAT_YCBCR_420_888 as u32 };
            let alloc_usage = chosen_consumer_usage | hs.producer_usage | USAGE_CAMERA_OUTPUT;
            let buf_count = (hs.max_buffers as usize).clamp(4, 12);
            let mut slots = Vec::with_capacity(buf_count);
            for i in 0..buf_count {
                let desc = HardwareBufferDesc {
                    width: width as u32,
                    height: height as u32,
                    layers: 1,
                    format: alloc_fmt,
                    usage: alloc_usage,
                    stride: 0,
                    rfu0: 0,
                    rfu1: 0,
                };
                let mut raw_buf: *mut AHardwareBuffer = std::ptr::null_mut();
                // SAFETY: valid desc and out pointer for `AHardwareBuffer_allocate`.
                let rc = unsafe { AHardwareBuffer_allocate(&desc, &mut raw_buf) };
                if rc != 0 || raw_buf.is_null() {
                    cam_log!(
                        "hidl: AHardwareBuffer_allocate failed rc={rc} fmt=0x{alloc_fmt:x} usage=0x{alloc_usage:x}"
                    );
                    self.stop();
                    return Err(libc::ENOMEM);
                }
                let Some((native_handle, num_fds)) = get_native_handle_bytes(raw_buf) else {
                    // SAFETY: releasing just-allocated buffer on error.
                    unsafe { AHardwareBuffer_release(raw_buf) };
                    self.stop();
                    return Err(libc::EIO);
                };
                slots.push(Slot {
                    id: (i + 1) as u64,
                    frame_number: 0,
                    buffer: raw_buf,
                    native_handle,
                    num_fds,
                    sent_handle: false,
                    in_flight: false,
                });
            }

            {
                let mut st = self.shared.lock();
                st.running = true;
                st.width = width as usize;
                st.height = height as usize;
                st.sink = Some(sink);
                st.slots = slots;
                st.shutters.clear();
                st.frames_delivered = 0;
                st.cb_count = 0;
                st.copying = 0;
            }

            cam_log!(
                "hidl: camera {} {}x{} at {fps_lo}-{fps_hi} fps (fmt=0x{alloc_fmt:x}, usage=0x{alloc_usage:x}, bufs={buf_count})",
                camera.id,
                width,
                height
            );

            self.stop_req.store(false, Ordering::Release);
            let stop_req = self.stop_req.clone();
            let shared = self.shared.clone();
            let req_thread = std::thread::Builder::new()
                .name("cam-hidl-req".into())
                .spawn(move || {
                    let mut frame_num = 1u32;
                    while !stop_req.load(Ordering::Acquire) {
                        let picked: Option<(u64, Option<(Vec<u8>, usize)>)> = {
                            let mut st = shared.lock();
                            loop {
                                if stop_req.load(Ordering::Acquire) || !st.running {
                                    break None;
                                }
                                if let Some(slot) = st.slots.iter_mut().find(|s| !s.in_flight) {
                                    slot.in_flight = true;
                                    slot.frame_number = frame_num;
                                    let nh = if !slot.sent_handle {
                                        slot.sent_handle = true;
                                        Some((slot.native_handle.clone(), slot.num_fds))
                                    } else {
                                        None
                                    };
                                    break Some((slot.id, nh));
                                }
                                let (guard, _) = shared
                                    .cv
                                    .wait_timeout(st, Duration::from_millis(50))
                                    .unwrap_or_else(PoisonError::into_inner);
                                st = guard;
                            }
                        };
                        let Some((buf_id, nh)) = picked else {
                            break;
                        };
                        let req_settings: &[u8] = if frame_num == 1 { &settings } else { &[] };
                        let nh_ref = nh.as_ref().map(|(v, n)| (v.as_slice(), *n));
                        let mut rp = HidlParcel::new();
                        write_capture_request(&mut rp, frame_num, req_settings, PREVIEW_STREAM_ID, buf_id, nh_ref);
                        let rc = Self::call(&binder, &handler, session, SESS_PROCESS_CAPTURE_REQUEST, &rp, |r| {
                            let st = r.u32();
                            let _processed = r.u32();
                            if st == STATUS_OK {
                                Ok(())
                            } else {
                                Err(st as i32)
                            }
                        });
                        if let Err(e) = rc {
                            cam_log!("hidl: processCaptureRequest frame={frame_num} failed: {e}");
                            let mut st = shared.lock();
                            if let Some(slot) = st.slots.iter_mut().find(|s| s.id == buf_id) {
                                slot.in_flight = false;
                            }
                            if let Some(sink) = st.sink.clone() {
                                sink.error(libc::EIO);
                            }
                            break;
                        }
                        frame_num = frame_num.wrapping_add(1).max(1);
                    }
                })
                .map_err(|_| libc::EIO)?;
            self.req_thread = Some(req_thread);
            Ok(())
        }

        fn stop(&mut self) {
            self.stop_req.store(true, Ordering::Release);
            {
                let mut st = self.shared.lock();
                st.running = false;
                self.shared.cv.notify_all();
            }
            if let Some(t) = self.req_thread.take() {
                let _ = t.join();
            }
            if let (Some(session), Some(binder), Some(handler)) =
                (self.session.take(), self.binder.as_ref(), self.handler.as_ref())
            {
                let mut fp = HidlParcel::new();
                fp.put_token(CAM_SESSION_3_2);
                let _ = Self::call(binder, handler, session, SESS_FLUSH, &fp, |r| {
                    let _ = r.u32();
                    Ok(())
                });
                let mut cp = HidlParcel::new();
                cp.put_token(CAM_SESSION_3_2);
                let _ = Self::call(binder, handler, session, SESS_CLOSE, &cp, |_| Ok(()));
                Self::release(binder, session);
            }
            // Wait briefly for any in-flight callback frame copy to finish before releasing AHardwareBuffers.
            let mut st = self.shared.lock();
            for _ in 0..40 {
                if st.copying == 0 {
                    break;
                }
                let (guard, _) =
                    self.shared.cv.wait_timeout(st, Duration::from_millis(25)).unwrap_or_else(PoisonError::into_inner);
                st = guard;
            }
            st.slots.clear();
            st.sink = None;
            st.shutters.clear();
        }

        fn set_torch(&mut self, camera: &CamInfo, level_milli: u32) -> Result<(), i32> {
            self.ensure_provider()?;
            let dev = self.device_handle(&camera.id)?;
            let binder = self.binder.as_ref().ok_or(libc::ENODEV)?;
            let handler = self.handler.as_ref().ok_or(libc::ENODEV)?;
            let mut p = HidlParcel::new();
            p.put_token(CAM_DEVICE_3_2);
            p.put_u32(u32::from(level_milli > 0)); // TorchMode::ON = 1, OFF = 0
            Self::call(binder, handler, dev, DEV_SET_TORCH_MODE, &p, |r| {
                let st = r.u32();
                if st == STATUS_OK {
                    Ok(())
                } else {
                    Err(libc::EIO)
                }
            })
        }

        fn set_control(&mut self, _control: crate::msg::CameraControl) -> Result<(), i32> {
            // Live AF/AE/zoom overrides are not yet wired into HIDL CaptureRequest metadata;
            // accept cleanly so iOS ramp events do not spam stderr at 60 Hz.
            Ok(())
        }
    }

    impl Drop for HidlBackend {
        fn drop(&mut self) {
            self.stop();
            if let Some(binder) = self.binder.as_ref() {
                for (_, h) in self.devices.drain() {
                    Self::release(binder, h);
                }
                if let Some(p) = self.provider.take() {
                    Self::release(binder, p);
                }
            }
        }
    }
}

#[cfg(target_os = "android")]
pub use android_impl::HidlBackend;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_camera_id_parses_hidl_names() {
        assert_eq!(short_camera_id("device@3.6/legacy/0"), "0");
        assert_eq!(short_camera_id("device@3.7/legacy/1"), "1");
        assert_eq!(short_camera_id("2"), "2");
    }

    #[test]
    fn configure_streams_and_hal_reply_round_trip() {
        let mut p = HidlParcel::new();
        write_configure_streams(&mut p, 0, 1280, 720, FORMAT_YCBCR_420_888, USAGE_CPU_READ_OFTEN, DATASPACE_UNKNOWN);
        assert!(!p.is_overflow());
        assert_eq!(p.object_offsets().len(), 2);

        // Build a synthetic (STATUS_OK, HalStreamConfiguration) reply and decode it.
        let mut rep = HidlParcel::new();
        rep.put_u32(STATUS_OK);
        let mut vec_ref = [0u8; HIDL_REF];
        vec_ref[8..12].copy_from_slice(&1u32.to_ne_bytes());
        let top = rep.put_scratch_buffer(&vec_ref);
        let mut hs = [0u8; HAL_STREAM_SIZE];
        hs[0..4].copy_from_slice(&0i32.to_ne_bytes());
        hs[4..8].copy_from_slice(&FORMAT_YCBCR_420_888.to_ne_bytes());
        hs[8..16].copy_from_slice(&USAGE_CAMERA_OUTPUT.to_ne_bytes());
        hs[24..28].copy_from_slice(&6u32.to_ne_bytes());
        rep.put_scratch_embedded(&hs, top, 0);

        let mut r = rep.reader();
        let (st, streams) = read_hal_streams(&mut r).unwrap();
        assert_eq!(st, STATUS_OK);
        assert_eq!(streams.len(), 1);
        assert_eq!(streams[0].override_format, FORMAT_YCBCR_420_888);
        assert_eq!(streams[0].producer_usage, USAGE_CAMERA_OUTPUT);
        assert_eq!(streams[0].max_buffers, 6);
    }

    #[test]
    fn capture_request_parcel_builds_cleanly() {
        let fake_nh: [u8; 20] = [12, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 7, 0, 0, 0, 42, 0, 0, 0];
        let mut p = HidlParcel::new();
        write_capture_request(&mut p, 1, &[1, 2, 3, 4], 0, 1, Some((&fake_nh, 1)));
        assert!(!p.is_overflow());
        // Objects: req_vec, req_arr, settings, out_arr, nh_buf, fda, cache_vec, cache_arr = 8 (5 null handles are u64(0)).
        assert_eq!(p.object_offsets().len(), 8);
    }

    #[test]
    fn notify_and_capture_result_decode() {
        let mut np = HidlParcel::new();
        let mut nvec = [0u8; HIDL_REF];
        nvec[8..12].copy_from_slice(&1u32.to_ne_bytes());
        let top = np.put_scratch_buffer(&nvec);
        let mut msg = [0u8; NOTIFY_MSG_SIZE];
        msg[0..4].copy_from_slice(&2u32.to_ne_bytes()); // SHUTTER
        msg[8..12].copy_from_slice(&5u32.to_ne_bytes()); // frame 5
        msg[16..24].copy_from_slice(&123_456_789u64.to_ne_bytes());
        np.put_scratch_embedded(&msg, top, 0);
        let evs = decode_notify(&mut np.reader());
        assert_eq!(evs, vec![NotifyEvent::Shutter { frame: 5, timestamp_ns: 123_456_789 }]);

        // CaptureResult with 1 output buffer and null fences.
        let mut rp = HidlParcel::new();
        let mut rvec = [0u8; HIDL_REF];
        rvec[8..12].copy_from_slice(&1u32.to_ne_bytes());
        let rtop = rp.put_scratch_buffer(&rvec);
        let mut cr = [0u8; CAPTURE_RESULT_SIZE];
        cr[0..4].copy_from_slice(&5u32.to_ne_bytes()); // frame 5
        cr[32 + 8..32 + 12].copy_from_slice(&1u32.to_ne_bytes()); // 1 output buffer
        let rarr = rp.put_scratch_embedded(&cr, rtop, 0);
        rp.put_null_embedded(rarr, 16); // empty result metadata
        let mut sb = [0u8; STREAM_BUFFER_SIZE];
        sb[0..4].copy_from_slice(&0i32.to_ne_bytes());
        sb[8..16].copy_from_slice(&2u64.to_ne_bytes());
        let ob_arr = rp.put_scratch_embedded(&sb, rarr, 32);
        rp.put_embedded_hidl_handle(None, ob_arr, 16);
        rp.put_embedded_hidl_handle(None, ob_arr, 40);
        rp.put_embedded_hidl_handle(None, ob_arr, 56);
        rp.put_embedded_hidl_handle(None, rarr, 64);
        rp.put_embedded_hidl_handle(None, rarr, 88);
        rp.put_embedded_hidl_handle(None, rarr, 104);

        let (res, _) = decode_capture_results(&mut rp.reader());
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].frame_number, 5);
        assert_eq!(res[0].buffer_id, 2);
        assert_eq!(res[0].status, 0);
        assert_eq!(res[0].release_fence, -1);
    }
}
