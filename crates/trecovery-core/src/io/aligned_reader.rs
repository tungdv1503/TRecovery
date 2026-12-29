//! Sector-aligned and 4096-byte memory-aligned read wrapper for raw Win32 volume I/O.

use crate::error::Result;
use crate::io::VolumeReader;
use std::alloc::{alloc_zeroed, dealloc, Layout};

const BOUNCE_ALIGN: usize = 4096;
const DEFAULT_BOUNCE_CAP: usize = 64 * 1024;

/// Heap buffer guaranteed to be 4096-byte aligned for strict 4Kn/unbuffered Win32 volume reads.
pub struct AlignedBuffer {
    ptr: *mut u8,
    len: usize,
    layout: Layout,
}

// SAFETY: `AlignedBuffer` owns its heap allocation exclusively.
unsafe impl Send for AlignedBuffer {}
unsafe impl Sync for AlignedBuffer {}

impl AlignedBuffer {
    pub fn new(len: usize) -> Self {
        let actual_len = len.max(BOUNCE_ALIGN).div_ceil(BOUNCE_ALIGN) * BOUNCE_ALIGN;
        let layout = Layout::from_size_align(actual_len, BOUNCE_ALIGN).expect("valid layout");
        // SAFETY: `actual_len` is non-zero and multiple of `BOUNCE_ALIGN`.
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            std::alloc::handle_alloc_error(layout);
        }
        Self {
            ptr,
            len: actual_len,
            layout,
        }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `ptr` is valid for `len` bytes for the lifetime of `self`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for AlignedBuffer {
    fn drop(&mut self) {
        // SAFETY: `ptr` was allocated with `self.layout`.
        unsafe { dealloc(self.ptr, self.layout) };
    }
}

/// Adapts any sector-aligned `VolumeReader` so callers can read arbitrary byte offsets & lengths.
pub struct AlignedReader<R: VolumeReader> {
    inner: R,
}

impl<R: VolumeReader> AlignedReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner }
    }

    pub fn inner(&self) -> &R {
        &self.inner
    }
}

impl<R: VolumeReader> VolumeReader for AlignedReader<R> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let vol_size = self.inner.volume_size();
        if offset >= vol_size {
            return Ok(0);
        }

        let sector = (self.inner.sector_size().max(512)) as u64;
        let to_read = (buf.len() as u64).min(vol_size - offset) as usize;

        // Fast path: already sector-aligned offset, length, and 4096-byte aligned buffer pointer.
        if offset.is_multiple_of(sector)
            && (to_read as u64).is_multiple_of(sector)
            && (buf.as_ptr() as usize).is_multiple_of(BOUNCE_ALIGN)
        {
            return self.inner.read_at(offset, &mut buf[..to_read]);
        }

        let mut bounce = AlignedBuffer::new(DEFAULT_BOUNCE_CAP.max(sector as usize));
        let mut total_copied = 0usize;

        while total_copied < to_read {
            let cur_offset = offset + total_copied as u64;
            let aligned_start = (cur_offset / sector) * sector;
            let head_skip = (cur_offset - aligned_start) as usize;
            let remaining = to_read - total_copied;

            let max_aligned_read = bounce.len() as u64;
            let needed_aligned = ((head_skip + remaining) as u64).div_ceil(sector) * sector;
            let available_aligned = (vol_size - aligned_start).div_ceil(sector) * sector;
            let chunk_len = needed_aligned.min(max_aligned_read).min(available_aligned) as usize;

            let slice = &mut bounce.as_mut_slice()[..chunk_len];
            let n = self.inner.read_at(aligned_start, slice)?;
            if n <= head_skip {
                break;
            }
            let copy_len = (n - head_skip).min(remaining);
            buf[total_copied..total_copied + copy_len]
                .copy_from_slice(&slice[head_skip..head_skip + copy_len]);
            total_copied += copy_len;

            if n < chunk_len {
                break;
            }
        }

        Ok(total_copied)
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn volume_size(&self) -> u64 {
        self.inner.volume_size()
    }

    fn volume_guid(&self) -> Option<&str> {
        self.inner.volume_guid()
    }

    fn physical_disk_number(&self) -> Option<u32> {
        self.inner.physical_disk_number()
    }
}
