//! Windows read-only raw volume reader (`\\.\X:` or `\\?\Volume{GUID}`).

use crate::error::{RecoveryError, Result};
use crate::io::{
    normalize_volume_guid, validate_physical_disk_path, validate_win32_device_path, VolumeReader,
};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::Mutex;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GetLastError, GENERIC_READ, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, SetFilePointerEx, FILE_BEGIN, FILE_FLAG_RANDOM_ACCESS, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Ioctl::{
    DISK_GEOMETRY_EX, GET_LENGTH_INFORMATION, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
    IOCTL_DISK_GET_LENGTH_INFO,
};
use windows::Win32::System::IO::DeviceIoControl;

const MAX_POOLED_HANDLES: usize = 4;

// Raw Win32 error codes mapped to typed `RecoveryError` variants.
const ERR_ACCESS_DENIED: u32 = 5;
const ERR_NOT_READY: u32 = 21;
const ERR_CRC: u32 = 23;
const ERR_SECTOR_NOT_FOUND: u32 = 27;
const ERR_NO_SUCH_DEVICE: u32 = 433;
const ERR_IO_DEVICE: u32 = 1117;
const ERR_DEVICE_NOT_CONNECTED: u32 = 1167;
const ERR_FVE_LOCKED_VOLUME: u32 = 0x8031_0000;

struct OwnedHandle(HANDLE);

// SAFETY: Win32 raw volume handles opened with FILE_SHARE_READ | FILE_SHARE_WRITE
// are safe to transfer across threads when exclusively held by one caller at a time.
unsafe impl Send for OwnedHandle {}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: Handle is owned exclusively by this wrapper and closed once on Drop.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Strictly read-only Win32 raw volume reader with an internal bounded handle pool.
/// Dropping `Win32VolumeReader` deterministically closes every pooled handle so USB
/// Safe Eject is never blocked.
pub struct Win32VolumeReader {
    device_path: String,
    volume_guid: Option<String>,
    physical_disk_number: Option<u32>,
    sector_size: u32,
    volume_size: u64,
    pool: Mutex<Vec<OwnedHandle>>,
}

impl Win32VolumeReader {
    /// Opens a Windows mounted raw volume read-only (`GENERIC_READ`).
    /// `device_path` must have NO trailing backslash (`\\.\C:` or `\\?\Volume{GUID}`).
    pub fn open(device_path: &str, canonical_volume_guid: &str) -> Result<Self> {
        validate_win32_device_path(device_path)?;
        let handle = open_raw_handle(device_path)?;
        let (sector_size, volume_size) = query_geometry_and_length(handle.0)?;

        let mut handles = Vec::with_capacity(MAX_POOLED_HANDLES);
        handles.push(handle);

        Ok(Self {
            device_path: device_path.to_string(),
            volume_guid: Some(normalize_volume_guid(canonical_volume_guid)),
            physical_disk_number: None,
            sector_size,
            volume_size,
            pool: Mutex::new(handles),
        })
    }

    /// Opens a Windows raw physical disk (`\\.\PhysicalDrive<N>`) strictly read-only (`GENERIC_READ`).
    /// Callers MUST wrap this inside `AlignedReader` and confine partition I/O with `SubRangeVolumeReader`.
    pub fn open_physical_disk(disk_num: u32) -> Result<Self> {
        let device_path = format!(r"\\.\PhysicalDrive{disk_num}");
        let parsed = validate_physical_disk_path(&device_path)?;
        let handle = open_raw_handle(&device_path)?;
        let (sector_size, volume_size) = query_geometry_and_length(handle.0)?;

        let mut handles = Vec::with_capacity(MAX_POOLED_HANDLES);
        handles.push(handle);

        Ok(Self {
            device_path,
            volume_guid: None,
            physical_disk_number: Some(parsed),
            sector_size,
            volume_size,
            pool: Mutex::new(handles),
        })
    }

    fn checkout_handle(&self) -> Result<OwnedHandle> {
        if let Ok(mut pool) = self.pool.lock() {
            if let Some(h) = pool.pop() {
                return Ok(h);
            }
        }
        open_raw_handle(&self.device_path)
    }

    fn checkin_handle(&self, handle: OwnedHandle) {
        if let Ok(mut pool) = self.pool.lock() {
            if pool.len() < MAX_POOLED_HANDLES {
                pool.push(handle);
                return;
            }
        }
        // Pool full: drop closes the extra handle immediately.
        drop(handle);
    }
}

impl VolumeReader for Win32VolumeReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() || offset >= self.volume_size {
            return Ok(0);
        }
        let max_len = (buf.len() as u64).min(self.volume_size - offset) as usize;
        let handle = self.checkout_handle()?;

        let res = read_with_handle(handle.0, offset, &mut buf[..max_len]);
        match &res {
            // Do not return a dead handle to the pool if the device disconnected.
            Err(RecoveryError::DeviceDisconnected) => drop(handle),
            _ => self.checkin_handle(handle),
        }
        res
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn volume_size(&self) -> u64 {
        self.volume_size
    }

    fn volume_guid(&self) -> Option<&str> {
        self.volume_guid.as_deref()
    }

    fn physical_disk_number(&self) -> Option<u32> {
        self.physical_disk_number
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn open_raw_handle(device_path: &str) -> Result<OwnedHandle> {
    let wide = to_wide_null(device_path);
    // SAFETY: Strictly GENERIC_READ only; null-terminated UTF-16 path validated above.
    let handle_res = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_RANDOM_ACCESS,
            None,
        )
    };

    match handle_res {
        Ok(h) => Ok(OwnedHandle(h)),
        Err(err) => {
            let hr = err.code().0 as u32;
            let code = if hr == ERR_FVE_LOCKED_VOLUME {
                ERR_FVE_LOCKED_VOLUME
            } else {
                hr & 0xFFFF
            };
            Err(map_win32_error(code, device_path, 0))
        }
    }
}

fn query_geometry_and_length(handle: HANDLE) -> Result<(u32, u64)> {
    let mut bytes_returned: u32 = 0;

    let mut geom = DISK_GEOMETRY_EX::default();
    let sector_size = unsafe {
        let ok = DeviceIoControl(
            handle,
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
            None,
            0,
            Some(&mut geom as *mut _ as *mut _),
            std::mem::size_of::<DISK_GEOMETRY_EX>() as u32,
            Some(&mut bytes_returned),
            None,
        );
        if ok.is_ok() && geom.Geometry.BytesPerSector >= 512 {
            geom.Geometry.BytesPerSector
        } else {
            512
        }
    };

    let mut len_info = GET_LENGTH_INFORMATION::default();
    let volume_size = unsafe {
        let ok = DeviceIoControl(
            handle,
            IOCTL_DISK_GET_LENGTH_INFO,
            None,
            0,
            Some(&mut len_info as *mut _ as *mut _),
            std::mem::size_of::<GET_LENGTH_INFORMATION>() as u32,
            Some(&mut bytes_returned),
            None,
        );
        if ok.is_ok() && len_info.Length > 0 {
            len_info.Length as u64
        } else if geom.DiskSize > 0 {
            geom.DiskSize as u64
        } else {
            return Err(RecoveryError::Io(std::io::Error::last_os_error()));
        }
    };

    Ok((sector_size, volume_size))
}

fn read_with_handle(handle: HANDLE, offset: u64, buf: &mut [u8]) -> Result<usize> {
    let offset_i64 = i64::try_from(offset)
        .map_err(|_| RecoveryError::InvalidVolumePath(format!("offset overflow: {offset}")))?;

    // SAFETY: Handle is exclusively checked out by current thread.
    unsafe {
        if SetFilePointerEx(handle, offset_i64, None, FILE_BEGIN).is_err() {
            let code = GetLastError().0;
            return Err(map_win32_error(code, "SetFilePointerEx", offset));
        }

        let mut bytes_read: u32 = 0;
        if ReadFile(handle, Some(buf), Some(&mut bytes_read), None).is_err() {
            let code = GetLastError().0;
            return Err(map_win32_error(code, "ReadFile", offset));
        }
        Ok(bytes_read as usize)
    }
}

pub(crate) fn map_win32_error(code: u32, ctx: &str, offset: u64) -> RecoveryError {
    match code {
        ERR_ACCESS_DENIED => RecoveryError::PermissionDenied(ctx.to_string()),
        ERR_DEVICE_NOT_CONNECTED | ERR_NO_SUCH_DEVICE | ERR_NOT_READY => {
            RecoveryError::DeviceDisconnected
        }
        ERR_CRC | ERR_SECTOR_NOT_FOUND | ERR_IO_DEVICE => RecoveryError::BadSector {
            offset,
            message: format!("Win32 I/O error {code} in {ctx}"),
        },
        ERR_FVE_LOCKED_VOLUME => RecoveryError::BitLockerLocked,
        _ => RecoveryError::Io(std::io::Error::from_raw_os_error(code as i32)),
    }
}
