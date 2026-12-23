// SPDX-License-Identifier: MIT
//! The wire format of a HIDL transaction on /dev/hwbinder, as far as the Bluetooth HAL needs it: an interface token,
//! hidl_string and hidl_vec<uint8_t> arguments (scatter-gather buffer objects), strong binders. Written from the
//! kernel's binder UAPI and libhwbinder's Parcel layout; no Android library. The transport is [`super::binder`].
//! C: the generic half of bt/hidl_parcel.h, bt/hidl_parcel.c (the Bluetooth HAL's parcels: `bt::hidl_parcel`).

use super::binder::{self, Outgoing};
use std::ffi::CStr;
use std::marker::PhantomData;
use xh_core::bytes::ne;

pub const TYPE_BINDER: u32 = binder::uapi::TYPE_BINDER;
pub const TYPE_HANDLE: u32 = binder::uapi::TYPE_HANDLE;
pub const TYPE_PTR: u32 = binder::uapi::TYPE_PTR;
pub const TYPE_FDA: u32 = binder::uapi::TYPE_FDA;
pub const BUFFER_HAS_PARENT: u32 = binder::uapi::BUFFER_FLAG_HAS_PARENT;

pub const PARCEL_DATA: usize = 16384;
pub const PARCEL_OBJECTS: usize = 64;
pub const PARCEL_SCRATCH: usize = 4096;
/// hidl_string and hidl_vec<T> have the same 16-byte shape: { u64 pointer; u32 size; u8 owns; u8 pad[3] }.
pub const HIDL_REF: usize = 16;
pub const FLAT_OBJECT: usize = 24;
pub const FD_ARRAY_OBJECT: usize = 32;
pub const BUFFER_OBJECT: usize = 40;

// HIDL transaction codes.
pub const FIRST_CALL: u32 = 1;
pub const INTERFACE_CHAIN: u32 = 0x0f43_484e;
pub const DEBUG: u32 = 0x0f44_4247;
pub const INTERFACE_DESCRIPTOR: u32 = 0x0f44_5343;
pub const GET_HASH_CHAIN: u32 = 0x0f48_5348;
pub const SET_HAL_INSTRUMENTATION: u32 = 0x0f49_4e54;
pub const PING: u32 = 0x0f50_4e47;
pub const GET_DEBUG_INFO: u32 = 0x0f52_4546;
pub const NOTIFY_SYSPROPS_CHANGED: u32 = 0x0f53_5953;
/// -EBADMSG, android::UNKNOWN_TRANSACTION
pub const UNKNOWN_TRANSACTION: i32 = binder::UNKNOWN_TRANSACTION;

/// The kernel's binder_buffer_object (40 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BufferObject {
    pub kind: u32,
    pub flags: u32,
    pub buffer: u64,
    pub length: u64,
    pub parent: u64,
    pub parent_offset: u64,
}

impl BufferObject {
    pub fn to_bytes(self) -> [u8; BUFFER_OBJECT] {
        let mut b = [0u8; BUFFER_OBJECT];
        b[0..4].copy_from_slice(&self.kind.to_ne_bytes());
        b[4..8].copy_from_slice(&self.flags.to_ne_bytes());
        b[8..16].copy_from_slice(&self.buffer.to_ne_bytes());
        b[16..24].copy_from_slice(&self.length.to_ne_bytes());
        b[24..32].copy_from_slice(&self.parent.to_ne_bytes());
        b[32..40].copy_from_slice(&self.parent_offset.to_ne_bytes());
        b
    }
    pub fn parse(b: &[u8]) -> BufferObject {
        BufferObject {
            kind: ne::u32(b, 0),
            flags: ne::u32(b, 4),
            buffer: ne::u64(b, 8),
            length: ne::u64(b, 16),
            parent: ne::u64(b, 24),
            parent_offset: ne::u64(b, 32),
        }
    }
}

/// An outgoing parcel. The buffers given to the put_* calls are borrowed for 'a: the kernel copies them when the
/// transaction is written. The refs of strings and vectors live in the parcel's own scratch (on the heap: they keep
/// their address when the parcel moves).
pub struct HidlParcel<'a> {
    data: Vec<u8>,
    offsets: Vec<u64>,
    buffers_size: u64, // the buffer objects' lengths, each rounded up to 8
    scratch: Box<[u64; PARCEL_SCRATCH / 8]>,
    scratch_used: usize, // in u64 words
    overflow: bool,
    _borrows: PhantomData<&'a [u8]>,
}

impl Default for HidlParcel<'_> {
    fn default() -> Self {
        HidlParcel {
            data: Vec::with_capacity(256),
            offsets: Vec::new(),
            buffers_size: 0,
            scratch: Box::new([0; PARCEL_SCRATCH / 8]),
            scratch_used: 0,
            overflow: false,
            _borrows: PhantomData,
        }
    }
}

impl<'a> HidlParcel<'a> {
    pub fn new() -> HidlParcel<'a> {
        HidlParcel::default()
    }
    /// Empties it for the next parcel (its memory is kept).
    pub fn clear(&mut self) {
        self.data.clear();
        self.offsets.clear();
        self.buffers_size = 0;
        self.scratch_used = 0;
        self.overflow = false;
    }
    /// The same memory, emptied, for parcels that borrow for another lifetime (a caller keeps one parcel for every
    /// packet it sends).
    pub fn recycle<'b>(mut self) -> HidlParcel<'b> {
        self.clear();
        HidlParcel {
            data: std::mem::take(&mut self.data),
            offsets: std::mem::take(&mut self.offsets),
            buffers_size: 0,
            scratch: std::mem::replace(&mut self.scratch, Box::new([0; PARCEL_SCRATCH / 8])),
            scratch_used: 0,
            overflow: false,
            _borrows: PhantomData,
        }
    }
    pub fn size(&self) -> usize {
        self.data.len()
    }
    pub fn bytes(&self) -> &[u8] {
        &self.data
    }
    pub fn object_offsets(&self) -> &[u64] {
        &self.offsets
    }
    pub fn buffers(&self) -> u64 {
        self.buffers_size
    }
    pub fn is_overflow(&self) -> bool {
        self.overflow
    }
    /// The object at `index` as a buffer object (the tests look at what was written).
    pub fn buffer_object(&self, index: usize) -> BufferObject {
        let at = self.offsets[index] as usize;
        BufferObject::parse(&self.data[at..at + BUFFER_OBJECT])
    }
    /// A reader over this parcel (the client's tests read their own send parcels).
    pub fn reader(&self) -> HidlReader<'_> {
        self.reader_prefix(self.data.len())
    }
    /// A reader over the first `size` bytes (a truncated parcel).
    pub fn reader_prefix(&self, size: usize) -> HidlReader<'_> {
        // SAFETY: every buffer pointer in this parcel is one of its own scratch's or a buffer borrowed for 'a,
        // which outlives the reader's borrow of self.
        unsafe { HidlReader::new(&self.data[..size.min(self.data.len())], binder::offsets_bytes(&self.offsets)) }
    }

    fn reserve(&mut self, bytes: usize) -> Option<usize> {
        let padded = (bytes + 3) & !3;
        if self.overflow || padded > PARCEL_DATA - self.data.len() {
            self.overflow = true;
            return None;
        }
        let at = self.data.len();
        self.data.resize(at + padded, 0);
        Some(at)
    }

    /// `words` zeroed u64s of scratch: their address and index, None (and overflow) when full.
    fn scratch(&mut self, words: usize) -> Option<(u64, usize)> {
        if self.overflow || words > self.scratch.len() - self.scratch_used {
            self.overflow = true;
            return None;
        }
        let at = self.scratch_used;
        self.scratch[at..at + words].fill(0);
        self.scratch_used += words;
        Some((self.scratch[at..].as_ptr() as u64, at))
    }

    /// A hidl_ref { pointer, size } in scratch word `at`.
    fn set_ref(&mut self, at: usize, pointer: u64, size: u32) {
        self.scratch[at] = pointer;
        let mut second = [0u8; 8];
        second[..4].copy_from_slice(&size.to_ne_bytes());
        self.scratch[at + 1] = u64::from_ne_bytes(second); // owns 0, padding 0
    }

    /// writeInterfaceToken: the name and its NUL, padded to 4.
    pub fn put_token(&mut self, interface: &CStr) {
        let n = interface.to_bytes_with_nul();
        if let Some(at) = self.reserve(n.len()) {
            self.data[at..at + n.len()].copy_from_slice(n);
        }
    }

    pub fn put_i32(&mut self, value: i32) {
        if let Some(at) = self.reserve(4) {
            self.data[at..at + 4].copy_from_slice(&value.to_ne_bytes());
        }
    }

    pub fn put_u32(&mut self, value: u32) {
        self.put_i32(value as i32);
    }

    pub fn put_u64(&mut self, value: u64) {
        if let Some(at) = self.reserve(8) {
            self.data[at..at + 8].copy_from_slice(&value.to_ne_bytes());
        }
    }

    fn put_object(&mut self, object: &[u8]) -> usize {
        if self.offsets.len() == PARCEL_OBJECTS {
            self.overflow = true;
            return 0;
        }
        let Some(at) = self.reserve(object.len()) else { return 0 };
        self.data[at..at + object.len()].copy_from_slice(object);
        self.offsets.push(at as u64);
        self.offsets.len() - 1
    }

    fn put_buffer_raw(&mut self, buffer: u64, length: usize, parent: Option<(usize, usize)>) -> usize {
        let o = BufferObject {
            kind: TYPE_PTR,
            flags: if parent.is_some() { BUFFER_HAS_PARENT } else { 0 },
            buffer,
            length: length as u64,
            parent: parent.map_or(0, |p| p.0 as u64),
            parent_offset: parent.map_or(0, |p| p.1 as u64),
        };
        self.buffers_size += (length as u64 + 7) & !7;
        self.put_object(&o.to_bytes())
    }

    /// A top-level buffer: its index among the parcel's objects.
    pub fn put_buffer(&mut self, buffer: &'a [u8]) -> usize {
        self.put_buffer_raw(buffer.as_ptr() as u64, buffer.len(), None)
    }
    /// A buffer embedded in `parent` at `parent_offset`.
    pub fn put_embedded(&mut self, buffer: &'a [u8], parent: usize, parent_offset: usize) -> usize {
        self.put_buffer_raw(buffer.as_ptr() as u64, buffer.len(), Some((parent, parent_offset)))
    }
    /// A null/zero-length buffer embedded in `parent` at `parent_offset` (e.g. empty hidl_vec or null hidl_handle).
    pub fn put_null_embedded(&mut self, parent: usize, parent_offset: usize) -> usize {
        self.put_buffer_raw(0, 0, Some((parent, parent_offset)))
    }
    /// Copies `bytes` into the parcel's internal scratch and emits it as a top-level buffer object.
    pub fn put_scratch_buffer(&mut self, bytes: &[u8]) -> usize {
        let words = bytes.len().div_ceil(8).max(1);
        let Some((at, word)) = self.scratch(words) else { return 0 };
        // SAFETY: `scratch[word..word+words]` is an initialized `[u64]` slice of at least `bytes.len()` bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), self.scratch[word..].as_mut_ptr().cast::<u8>(), bytes.len());
        }
        self.put_buffer_raw(at, bytes.len(), None)
    }
    /// Copies `bytes` into the parcel's internal scratch and emits it as an embedded buffer object.
    pub fn put_scratch_embedded(&mut self, bytes: &[u8], parent: usize, parent_offset: usize) -> usize {
        if bytes.is_empty() {
            return self.put_null_embedded(parent, parent_offset);
        }
        let words = bytes.len().div_ceil(8);
        let Some((at, word)) = self.scratch(words) else { return 0 };
        // SAFETY: `scratch[word..word+words]` is an initialized `[u64]` slice of at least `bytes.len()` bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), self.scratch[word..].as_mut_ptr().cast::<u8>(), bytes.len());
        }
        self.put_buffer_raw(at, bytes.len(), Some((parent, parent_offset)))
    }
    /// A `binder_fd_array_object` (32 bytes) referencing `num_fds` file descriptors inside `parent` at `parent_offset`.
    pub fn put_fd_array(&mut self, num_fds: usize, parent: usize, parent_offset: usize) -> usize {
        let mut b = [0u8; FD_ARRAY_OBJECT];
        b[0..4].copy_from_slice(&TYPE_FDA.to_ne_bytes());
        b[4..8].copy_from_slice(&0u32.to_ne_bytes());
        b[8..16].copy_from_slice(&(num_fds as u64).to_ne_bytes());
        b[16..24].copy_from_slice(&(parent as u64).to_ne_bytes());
        b[24..32].copy_from_slice(&(parent_offset as u64).to_ne_bytes());
        self.put_object(&b)
    }
    /// Writes a `hidl_handle` embedded in `parent` at `parent_offset` matching AOSP `libhwbinder`
    /// `Parcel::writeNativeHandleNoDup`:
    /// - `None` (null handle): `uint64_t(0)` only.
    /// - `Some((raw, num_fds))`: `uint64_t(raw.len())`, embedded `TYPE_PTR` buffer, and `TYPE_FDA` at offset 12.
    pub fn put_embedded_hidl_handle(
        &mut self,
        native_handle: Option<(&'a [u8], usize)>,
        parent: usize,
        parent_offset: usize,
    ) {
        match native_handle {
            Some((raw, num_fds)) => {
                self.put_u64(raw.len() as u64);
                let nh_obj = self.put_embedded(raw, parent, parent_offset);
                self.put_fd_array(num_fds, nh_obj, 12);
            }
            None => {
                self.put_u64(0);
            }
        }
    }

    /// A hidl_ref in scratch and its pointee: the ref as a top-level buffer, the pointee embedded in it.
    fn put_ref(&mut self, pointer: u64, size: u32, length: usize) {
        let Some((at, word)) = self.scratch(2) else { return };
        self.set_ref(word, pointer, size);
        let parent = self.put_buffer_raw(at, HIDL_REF, None);
        self.put_buffer_raw(pointer, length, Some((parent, 0)));
    }

    /// hidl_string: the text and its NUL.
    pub fn put_string(&mut self, text: &'a CStr) {
        let n = text.to_bytes().len();
        self.put_ref(text.as_ptr() as u64, n as u32, n + 1);
    }
    /// hidl_vec<uint8_t>
    pub fn put_bytes(&mut self, bytes: &'a [u8]) {
        self.put_ref(bytes.as_ptr() as u64, bytes.len() as u32, bytes.len());
    }
    /// hidl_vec<hidl_string>: the vector's ref, its array of refs embedded in it, each string embedded in the array.
    pub fn put_string_vec(&mut self, texts: &[&'a CStr]) {
        let Some((vec_at, vec_word)) = self.scratch(2) else { return };
        let Some((items_at, items_word)) = self.scratch(2 * texts.len()) else { return };
        self.set_ref(vec_word, items_at, texts.len() as u32);
        let parent = self.put_buffer_raw(vec_at, HIDL_REF, None);
        let array = self.put_buffer_raw(items_at, texts.len() * HIDL_REF, Some((parent, 0)));
        for (i, text) in texts.iter().enumerate() {
            let n = text.to_bytes().len();
            self.set_ref(items_word + 2 * i, text.as_ptr() as u64, n as u32);
            self.put_buffer_raw(text.as_ptr() as u64, n + 1, Some((array, i * HIDL_REF)));
        }
    }
    /// An empty hidl_vec<T>: its ref and a null embedded buffer (getHashChain's answer).
    pub fn put_empty_vec(&mut self) {
        self.put_ref(0, 0, 0);
    }
    /// A struct of `words` u64s in scratch as a top-level buffer (DebugInfo).
    pub fn put_struct(&mut self, words: &[u64]) {
        let Some((at, word)) = self.scratch(words.len()) else { return };
        self.scratch[word..word + words.len()].copy_from_slice(words);
        self.put_buffer_raw(at, words.len() * 8, None);
    }
    /// A HIDL struct `{ uint32_t tag; hidl_string text; }` (24 bytes, e.g. `ISupplicant::IfaceInfo`):
    /// tag at offset 0, hidl_string ref at offset 8, NUL-terminated text embedded at parent offset 8.
    pub fn put_tagged_string(&mut self, tag: u32, text: &'a CStr) {
        let Some((at, word)) = self.scratch(3) else { return };
        let n = text.to_bytes().len();
        self.scratch[word] = u64::from(tag);
        self.set_ref(word + 1, text.as_ptr() as u64, n as u32);
        let parent = self.put_buffer_raw(at, 24, None);
        self.put_buffer_raw(text.as_ptr() as u64, n + 1, Some((parent, 8)));
    }
    /// A local object (0x7f: the lowest priority the object accepts; 0x100: FLAT_BINDER_FLAG_ACCEPTS_FDS).
    pub fn put_binder(&mut self, pointer: u64, cookie: u64) {
        let o = super::aidl::FlatObject { kind: TYPE_BINDER, flags: 0x17f, binder_or_handle: pointer, cookie };
        self.put_object(&o.to_bytes());
    }
}

impl Outgoing for HidlParcel<'_> {
    fn data(&self) -> &[u8] {
        &self.data
    }
    fn offsets(&self) -> &[u64] {
        &self.offsets
    }
    fn buffers_size(&self) -> Option<u64> {
        Some(self.buffers_size)
    }
    fn overflow(&self) -> bool {
        self.overflow
    }
}

/// An incoming parcel: data and the offsets of its objects, as the kernel hands them over (buffer pointers already
/// point into this process). A malformed one sets `bad`.
pub struct HidlReader<'a> {
    data: &'a [u8],
    offsets: &'a [u8],
    position: usize,
    next_object: usize,
    bad: bool,
}

impl<'a> HidlReader<'a> {
    /// # Safety
    /// Every buffer object's pointer in `data` (and the hidl_refs they point at) must be readable for its length
    /// for 'a: true of a transaction the driver delivered (until its buffer is freed) and of our own parcels.
    pub unsafe fn new(data: &'a [u8], offsets: &'a [u8]) -> HidlReader<'a> {
        HidlReader { data, offsets, position: 0, next_object: 0, bad: false }
    }
    pub fn is_bad(&self) -> bool {
        self.bad
    }

    /// The interface token; None (and bad) when it is not a terminated string.
    pub fn token(&mut self) -> Option<&'a CStr> {
        if self.bad || self.position >= self.data.len() {
            self.bad = true;
            return None;
        }
        match CStr::from_bytes_until_nul(&self.data[self.position..]) {
            Ok(text) => {
                self.position += (text.to_bytes().len() + 1 + 3) & !3;
                Some(text)
            }
            Err(_) => {
                self.bad = true;
                None
            }
        }
    }

    pub fn i32(&mut self) -> i32 {
        if self.bad || self.data.len() < 4 || self.position > self.data.len() - 4 {
            self.bad = true;
            return 0;
        }
        let v = ne::u32(self.data, self.position) as i32;
        self.position += 4;
        v
    }

    pub fn u32(&mut self) -> u32 {
        self.i32() as u32
    }

    pub fn u64(&mut self) -> u64 {
        if self.bad || self.data.len() < 8 || self.position > self.data.len() - 8 {
            self.bad = true;
            return 0;
        }
        let v = ne::u64(self.data, self.position);
        self.position += 8;
        v
    }

    /// Reads a `hidl_vec<hidl_string>` (at most `max` strings).
    pub fn string_vec(&mut self, max: usize) -> Option<Vec<String>> {
        let vec_idx = self.next_object as u64;
        let top = BufferObject::parse(self.next_object(BUFFER_OBJECT)?);
        let arr_idx = self.next_object as u64;
        let arr = BufferObject::parse(self.next_object(BUFFER_OBJECT)?);
        if top.kind != TYPE_PTR
            || arr.kind != TYPE_PTR
            || top.length != HIDL_REF as u64
            || top.buffer == 0
            || arr.flags & BUFFER_HAS_PARENT == 0
            || arr.parent != vec_idx
            || arr.parent_offset != 0
        {
            self.bad = true;
            return None;
        }
        // SAFETY: top.buffer is a 16-byte hidl_ref carried by this parcel.
        let r = unsafe { std::slice::from_raw_parts(top.buffer as *const u8, HIDL_REF) };
        let count = ne::u32(r, 8) as usize;
        if count > max || (count * HIDL_REF) as u64 != arr.length {
            self.bad = true;
            return None;
        }
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let s_obj = BufferObject::parse(self.next_object(BUFFER_OBJECT)?);
            if s_obj.kind != TYPE_PTR
                || s_obj.flags & BUFFER_HAS_PARENT == 0
                || s_obj.parent != arr_idx
                || s_obj.parent_offset != (i * HIDL_REF) as u64
            {
                self.bad = true;
                return None;
            }
            if s_obj.buffer != 0 && s_obj.length > 0 {
                // SAFETY: s_obj.buffer holds a NUL-terminated string of s_obj.length bytes.
                let raw = unsafe { std::slice::from_raw_parts(s_obj.buffer as *const u8, s_obj.length as usize) };
                let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                out.push(String::from_utf8_lossy(&raw[..end]).into_owned());
            } else {
                out.push(String::new());
            }
        }
        Some(out)
    }

    /// Reads the next top-level `hidl_vec<T>` where each element is `elem_size` bytes:
    /// returns `(elements_bytes, count, array_object_index)`.
    pub fn raw_vec(&mut self, elem_size: usize, max: usize) -> Option<(&'a [u8], usize, u64)> {
        let parent_index = self.next_object as u64;
        let top = BufferObject::parse(self.next_object(BUFFER_OBJECT)?);
        let child_index = self.next_object as u64;
        let child = BufferObject::parse(self.next_object(BUFFER_OBJECT)?);
        if top.kind != TYPE_PTR
            || child.kind != TYPE_PTR
            || top.length != HIDL_REF as u64
            || top.buffer == 0
            || child.flags & BUFFER_HAS_PARENT == 0
            || child.parent != parent_index
            || child.parent_offset != 0
        {
            self.bad = true;
            return None;
        }
        // SAFETY: top.buffer is a 16-byte hidl_ref carried by this parcel.
        let r = unsafe { std::slice::from_raw_parts(top.buffer as *const u8, HIDL_REF) };
        let count = ne::u32(r, 8) as usize;
        let byte_len = count.checked_mul(elem_size)?;
        if count > max || byte_len as u64 != child.length {
            self.bad = true;
            return None;
        }
        if byte_len == 0 {
            return Some((&[], 0, child_index));
        }
        if child.buffer == 0 {
            self.bad = true;
            return None;
        }
        // SAFETY: child.buffer holds byte_len bytes carried by this parcel.
        let bytes = unsafe { std::slice::from_raw_parts(child.buffer as *const u8, byte_len) };
        Some((bytes, count, child_index))
    }

    /// Diagnostic dump of remaining binder objects in this parcel (from `next_object` onward).
    pub fn debug_objects(&self, max: usize) -> String {
        let mut s = format!("pos={} data={} next_obj={}:", self.position, self.data.len(), self.next_object);
        for k in self.next_object..(self.next_object + max) {
            let Some(off) = binder::offset_at(self.offsets, k) else { break };
            let o = off as usize;
            if o + 4 > self.data.len() {
                break;
            }
            let kind = ne::u32(self.data, o);
            if kind == TYPE_PTR && o + BUFFER_OBJECT <= self.data.len() {
                let bo = BufferObject::parse(&self.data[o..o + BUFFER_OBJECT]);
                s.push_str(&format!(
                    " [{k}@{o}:PTR fl={} len={} par={} poff={}]",
                    bo.flags, bo.length, bo.parent, bo.parent_offset
                ));
            } else if kind == TYPE_FDA && o + FD_ARRAY_OBJECT <= self.data.len() {
                let nf = ne::u64(self.data, o + 8);
                let par = ne::u64(self.data, o + 16);
                let poff = ne::u64(self.data, o + 24);
                s.push_str(&format!(" [{k}@{o}:FDA nf={nf} par={par} poff={poff}]"));
            } else {
                s.push_str(&format!(" [{k}@{o}:0x{kind:x}]"));
            }
        }
        s
    }

    /// Reads an embedded buffer object (returns `(bytes, object_index)`).
    /// Note: Android's `libhwbinder` writes a 40-byte zero-length `TYPE_PTR` `BufferObject` into `data`
    /// without adding an entry to `offsets` when a `hidl_vec` has `data() == nullptr && size() == 0`.
    pub fn embedded_buffer(&mut self, expected_parent: u64, expected_offset: u64) -> Option<(&'a [u8], u64)> {
        if self.bad {
            return None;
        }
        // Check if the current position holds an unlisted zero-length TYPE_PTR BufferObject before the next listed offset.
        let next_off = binder::offset_at(self.offsets, self.next_object);
        if next_off.is_none_or(|o| o > self.position as u64) && self.position + BUFFER_OBJECT <= self.data.len() {
            let bo = BufferObject::parse(&self.data[self.position..self.position + BUFFER_OBJECT]);
            if bo.kind == TYPE_PTR
                && bo.length == 0
                && bo.buffer == 0
                && (bo.flags & BUFFER_HAS_PARENT != 0)
                && bo.parent == expected_parent
                && bo.parent_offset == expected_offset
            {
                self.position += BUFFER_OBJECT;
                return Some((&[], u64::MAX));
            }
        }
        let idx = self.next_object as u64;
        let obj = BufferObject::parse(self.next_object(BUFFER_OBJECT)?);
        if obj.kind != TYPE_PTR
            || obj.flags & BUFFER_HAS_PARENT == 0
            || obj.parent != expected_parent
            || obj.parent_offset != expected_offset
        {
            self.bad = true;
            return None;
        }
        if obj.length == 0 || obj.buffer == 0 {
            return Some((&[], idx));
        }
        // SAFETY: obj.buffer holds obj.length bytes carried by this parcel.
        let bytes = unsafe { std::slice::from_raw_parts(obj.buffer as *const u8, obj.length as usize) };
        Some((bytes, idx))
    }

    /// Reads an embedded `hidl_handle` matching AOSP `libhwbinder` `Parcel::readNullableNativeHandleNoDup`:
    /// `uint64_t size` (0 = null handle, else embedded `TYPE_PTR` + `TYPE_FDA`). Returns transferred fds.
    pub fn embedded_hidl_handle_fds(&mut self, expected_parent: u64, expected_offset: u64) -> Option<Vec<i32>> {
        let nh_size = self.u64();
        if self.bad {
            return None;
        }
        if nh_size == 0 {
            return Some(Vec::new());
        }
        let (raw, nh_idx) = self.embedded_buffer(expected_parent, expected_offset)?;
        if raw.len() < 12 || raw.len() as u64 != nh_size {
            self.bad = true;
            return None;
        }
        let num_fds = ne::u32(raw, 4) as usize;
        // Consume the matching binder_fd_array_object.
        let fda = self.next_object(FD_ARRAY_OBJECT)?;
        if ne::u32(fda, 0) != TYPE_FDA || ne::u64(fda, 16) != nh_idx {
            self.bad = true;
            return None;
        }
        let mut fds = Vec::new();
        if num_fds > 0 && raw.len() >= 12 + num_fds * 4 {
            for i in 0..num_fds {
                fds.push(ne::u32(raw, 12 + i * 4) as i32);
            }
        }
        Some(fds)
    }

    /// Reads any embedded `TYPE_PTR` / `TYPE_FDA` objects whose `parent` matches `parent_idx` (or their children)
    /// — useful for closing all fds in any skipped embedded structures.
    pub fn drain_all_remaining_fds(&mut self) -> Vec<i32> {
        let mut fds = Vec::new();
        while let Some(off) = binder::offset_at(self.offsets, self.next_object) {
            self.next_object += 1;
            let o = off as usize;
            if o + 4 > self.data.len() {
                break;
            }
            let kind = ne::u32(self.data, o);
            if kind == TYPE_FDA && o + FD_ARRAY_OBJECT <= self.data.len() {
                let num_fds = ne::u64(self.data, o + 8) as usize;
                let parent = ne::u64(self.data, o + 16) as usize;
                let parent_off = ne::u64(self.data, o + 24) as usize;
                if let Some(poff) = binder::offset_at(self.offsets, parent) {
                    let po = poff as usize;
                    if po + BUFFER_OBJECT <= self.data.len() {
                        let pobj = BufferObject::parse(&self.data[po..po + BUFFER_OBJECT]);
                        if pobj.kind == TYPE_PTR && pobj.buffer != 0 && parent_off + num_fds * 4 <= pobj.length as usize
                        {
                            // SAFETY: pobj.buffer holds pobj.length bytes carried by this parcel.
                            let raw =
                                unsafe { std::slice::from_raw_parts(pobj.buffer as *const u8, pobj.length as usize) };
                            for i in 0..num_fds {
                                let fd = ne::u32(raw, parent_off + i * 4) as i32;
                                if fd >= 0 {
                                    fds.push(fd);
                                }
                            }
                        }
                    }
                }
            }
        }
        fds
    }

    /// The object at the read position, which must be the next in the offsets list.
    fn next_object(&mut self, size: usize) -> Option<&'a [u8]> {
        let offset = if self.bad { None } else { binder::offset_at(self.offsets, self.next_object) };
        match offset {
            Some(o) if o == self.position as u64 && size <= self.data.len() && o as usize <= self.data.len() - size => {
                self.next_object += 1;
                self.position += size;
                Some(&self.data[o as usize..o as usize + size])
            }
            _ => {
                self.bad = true;
                None
            }
        }
    }

    /// The next hidl_vec<uint8_t>: its bytes. None (and bad) on a malformed parcel.
    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        let parent_index = self.next_object as u64;
        let top = BufferObject::parse(self.next_object(BUFFER_OBJECT)?);
        let child = BufferObject::parse(self.next_object(BUFFER_OBJECT)?);
        if top.kind != TYPE_PTR
            || child.kind != TYPE_PTR
            || top.length != HIDL_REF as u64
            || top.buffer == 0
            || child.flags & BUFFER_HAS_PARENT == 0
            || child.parent != parent_index
            || child.parent_offset != 0
        {
            self.bad = true;
            return None;
        }
        // SAFETY: top.buffer is a buffer of HIDL_REF bytes the parcel carries (HidlReader::new's contract).
        let r = unsafe { std::slice::from_raw_parts(top.buffer as *const u8, HIDL_REF) };
        let (pointer, size) = (ne::u64(r, 0), ne::u32(r, 8));
        if size as u64 != child.length || (size != 0 && pointer != child.buffer) {
            self.bad = true;
            return None;
        }
        if size == 0 {
            return Some(&[]);
        }
        // SAFETY: child.buffer is a buffer of child.length bytes the parcel carries (HidlReader::new's contract).
        Some(unsafe { std::slice::from_raw_parts(child.buffer as *const u8, size as usize) })
    }

    /// A fixed-size top-level buffer (e.g. `uint8_t[6]` Bssid/MacAddress or a HIDL struct).
    pub fn buffer(&mut self, expected_len: usize) -> Option<&'a [u8]> {
        let obj = BufferObject::parse(self.next_object(BUFFER_OBJECT)?);
        if obj.kind != TYPE_PTR || obj.length != expected_len as u64 || (expected_len > 0 && obj.buffer == 0) {
            self.bad = true;
            return None;
        }
        if expected_len == 0 {
            return Some(&[]);
        }
        // SAFETY: obj.buffer is a buffer of expected_len bytes carried by this parcel (HidlReader::new's contract).
        Some(unsafe { std::slice::from_raw_parts(obj.buffer as *const u8, expected_len) })
    }

    /// Reads a HIDL struct `{ uint32_t code; hidl_string debugMessage; }` (24 bytes + embedded string child)
    /// and returns `(code, debugMessage)`.
    pub fn tagged_status(&mut self) -> Option<(u32, &'a str)> {
        let parent_index = self.next_object as u64;
        let top = BufferObject::parse(self.next_object(BUFFER_OBJECT)?);
        let child = BufferObject::parse(self.next_object(BUFFER_OBJECT)?);
        if top.kind != TYPE_PTR
            || child.kind != TYPE_PTR
            || top.length != 24
            || top.buffer == 0
            || child.flags & BUFFER_HAS_PARENT == 0
            || child.parent != parent_index
            || child.parent_offset != 8
        {
            self.bad = true;
            return None;
        }
        // SAFETY: top.buffer is a 24-byte buffer carried by this parcel.
        let raw = unsafe { std::slice::from_raw_parts(top.buffer as *const u8, 24) };
        let code = ne::u32(raw, 0);
        let msg_len = ne::u32(raw, 16) as usize;
        let msg = if msg_len > 0 && child.buffer != 0 && child.length as usize >= msg_len {
            // SAFETY: child.buffer holds at least msg_len bytes.
            let slice = unsafe { std::slice::from_raw_parts(child.buffer as *const u8, msg_len) };
            std::str::from_utf8(slice).unwrap_or("")
        } else {
            ""
        };
        Some((code, msg))
    }

    /// The next `hidl_vec<uint32_t>` (at most `max` elements).
    pub fn u32_vec(&mut self, max: usize) -> Option<Vec<u32>> {
        let parent_index = self.next_object as u64;
        let top = BufferObject::parse(self.next_object(BUFFER_OBJECT)?);
        let child = BufferObject::parse(self.next_object(BUFFER_OBJECT)?);
        if top.kind != TYPE_PTR
            || child.kind != TYPE_PTR
            || top.length != HIDL_REF as u64
            || top.buffer == 0
            || child.flags & BUFFER_HAS_PARENT == 0
            || child.parent != parent_index
            || child.parent_offset != 0
        {
            self.bad = true;
            return None;
        }
        // SAFETY: top.buffer is a 16-byte hidl_ref carried by this parcel.
        let r = unsafe { std::slice::from_raw_parts(top.buffer as *const u8, HIDL_REF) };
        let (pointer, count) = (ne::u64(r, 0), ne::u32(r, 8) as usize);
        let byte_len = count.checked_mul(4)?;
        if count > max || byte_len as u64 != child.length || (count != 0 && pointer != child.buffer) {
            self.bad = true;
            return None;
        }
        if count == 0 {
            return Some(Vec::new());
        }
        // SAFETY: child.buffer holds count * 4 bytes.
        let bytes = unsafe { std::slice::from_raw_parts(child.buffer as *const u8, byte_len) };
        Some((0..count).map(|i| ne::u32(bytes, i * 4)).collect())
    }

    /// The next `hidl_string` (NUL-terminated embedded buffer, at most `max` bytes excluding NUL).
    pub fn string(&mut self, max: usize) -> Option<String> {
        let parent_index = self.next_object as u64;
        let top = BufferObject::parse(self.next_object(BUFFER_OBJECT)?);
        let child = BufferObject::parse(self.next_object(BUFFER_OBJECT)?);
        if top.kind != TYPE_PTR
            || child.kind != TYPE_PTR
            || top.length != HIDL_REF as u64
            || top.buffer == 0
            || child.flags & BUFFER_HAS_PARENT == 0
            || child.parent != parent_index
            || child.parent_offset != 0
        {
            self.bad = true;
            return None;
        }
        // SAFETY: top.buffer is a 16-byte hidl_ref carried by this parcel.
        let r = unsafe { std::slice::from_raw_parts(top.buffer as *const u8, HIDL_REF) };
        let size = ne::u32(r, 8) as usize;
        if size > max || (size as u64) > child.length {
            self.bad = true;
            return None;
        }
        if size == 0 || child.buffer == 0 {
            return Some(String::new());
        }
        // SAFETY: child.buffer holds at least `size` bytes carried by this parcel.
        let raw = unsafe { std::slice::from_raw_parts(child.buffer as *const u8, size) };
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        Some(String::from_utf8_lossy(&raw[..end]).into_owned())
    }

    /// The next strong binder: a handle, or None for a null or local object (bad when there is none).
    pub fn handle(&mut self) -> Option<u32> {
        let o = super::aidl::FlatObject::parse(self.next_object(FLAT_OBJECT)?);
        (o.kind == TYPE_HANDLE).then_some(o.binder_or_handle as u32)
    }
}
