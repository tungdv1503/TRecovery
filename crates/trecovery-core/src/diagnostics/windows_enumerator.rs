//! Windows volume discovery and HDD/SSD/USB/TRIM hardware diagnostics.

use crate::diagnostics::volume_info::{FilesystemType, MediaType, VolumeInfo};
use crate::error::Result;
use crate::io::{normalize_volume_guid, strip_trailing_backslash};
use std::ffi::OsStr;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetDiskFreeSpaceExW,
    GetDriveTypeW, GetVolumeInformationW, GetVolumePathNamesForVolumeNameW, ReadFile,
    FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceProperty, StorageDeviceSeekPenaltyProperty,
    StorageDeviceTrimProperty, DEVICE_SEEK_PENALTY_DESCRIPTOR, DEVICE_TRIM_DESCRIPTOR,
    DISK_GEOMETRY_EX, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_STORAGE_QUERY_PROPERTY,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, VOLUME_DISK_EXTENTS,
};
use windows::Win32::System::IO::DeviceIoControl;

const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const BUS_TYPE_USB: i32 = 7;
const BUS_TYPE_SD: i32 = 12;
const BUS_TYPE_MMC: i32 = 13;
const BUS_TYPE_NVME: i32 = 17;

struct QueryHandle(HANDLE);

impl Drop for QueryHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Enumerates mounted Windows volumes with filesystem, capacity, and HDD/SSD/USB/TRIM info.
pub fn enumerate_volumes() -> Result<Vec<VolumeInfo>> {
    let mut volumes = Vec::new();
    let mut name_buf = [0u16; 1024];

    // SAFETY: Standard Win32 FindFirstVolumeW / FindNextVolumeW iteration.
    let find_handle = unsafe { FindFirstVolumeW(&mut name_buf) };
    let Ok(find_handle) = find_handle else {
        return Ok(volumes);
    };

    loop {
        let mount_guid = wide_buf_to_string(&name_buf);
        if let Some(info) = inspect_volume(&mount_guid) {
            volumes.push(info);
        }

        name_buf.fill(0);
        let next_ok = unsafe { FindNextVolumeW(find_handle, &mut name_buf) };
        if next_ok.is_err() {
            break;
        }
    }

    unsafe {
        let _ = FindVolumeClose(find_handle);
    }

    volumes.sort_by(|a, b| a.mount_points.cmp(&b.mount_points));
    Ok(volumes)
}

fn inspect_volume(mount_guid: &str) -> Option<VolumeInfo> {
    let mount_points = query_mount_points(mount_guid);
    if mount_points.is_empty() {
        // Skip unmounted recovery/EFI hidden partitions that have no user mount point.
        return None;
    }

    let drive_type = unsafe { GetDriveTypeW(PCWSTR(to_wide_null(mount_guid).as_ptr())) };
    if drive_type != DRIVE_FIXED && drive_type != DRIVE_REMOVABLE {
        return None;
    }

    let device_path = strip_trailing_backslash(mount_guid).to_string();
    let volume_guid = normalize_volume_guid(mount_guid);

    let (label, mut filesystem) = query_volume_label_and_fs(mount_guid);
    let (total_bytes, free_bytes) = query_disk_space(mount_guid);
    let (sector_size, media_type, trim_likely) = query_hardware_properties(&device_path, drive_type);

    // If Windows reported Unknown filesystem, sniff boot sector (best-effort when elevated)
    // to identify locked BitLocker (-FVE-FS-) volumes cleanly.
    if filesystem == FilesystemType::Unknown && is_bitlocker_locked_boot_sector(&device_path) {
        filesystem = FilesystemType::BitLockerLocked;
    }

    Some(VolumeInfo {
        volume_guid,
        device_path,
        mount_points,
        label,
        filesystem,
        total_bytes,
        free_bytes,
        sector_size,
        media_type,
        trim_likely,
    })
}

fn query_mount_points(mount_guid: &str) -> Vec<String> {
    let wide = to_wide_null(mount_guid);
    let mut buf = vec![0u16; 1024];
    let mut returned: u32 = 0;

    let ok = unsafe {
        GetVolumePathNamesForVolumeNameW(PCWSTR(wide.as_ptr()), Some(&mut buf), &mut returned)
    };
    if ok.is_err() {
        return Vec::new();
    }

    let mut result = Vec::new();
    let mut start = 0usize;
    while start < buf.len() && buf[start] != 0 {
        let end = buf[start..]
            .iter()
            .position(|&c| c == 0)
            .map(|p| start + p)
            .unwrap_or(buf.len());
        let s = std::ffi::OsString::from_wide(&buf[start..end])
            .to_string_lossy()
            .into_owned();
        if !s.is_empty() {
            result.push(s);
        }
        start = end + 1;
    }
    result
}

fn query_volume_label_and_fs(mount_guid: &str) -> (String, FilesystemType) {
    let wide = to_wide_null(mount_guid);
    let mut label_buf = [0u16; 261];
    let mut fs_buf = [0u16; 64];

    let ok = unsafe {
        GetVolumeInformationW(
            PCWSTR(wide.as_ptr()),
            Some(&mut label_buf),
            None,
            None,
            None,
            Some(&mut fs_buf),
        )
    };
    if ok.is_err() {
        return (String::new(), FilesystemType::Unknown);
    }

    let label = wide_buf_to_string(&label_buf);
    let fs_name = wide_buf_to_string(&fs_buf);
    (label, FilesystemType::from_win32_name(&fs_name))
}

fn query_disk_space(mount_guid: &str) -> (u64, u64) {
    let wide = to_wide_null(mount_guid);
    let mut free_avail: u64 = 0;
    let mut total: u64 = 0;
    let mut total_free: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(wide.as_ptr()),
            Some(&mut free_avail),
            Some(&mut total),
            Some(&mut total_free),
        )
    };
    if ok.is_ok() {
        (total, total_free)
    } else {
        (0, 0)
    }
}

fn open_query_only(path: &str) -> Option<QueryHandle> {
    let wide = to_wide_null(path);
    // dwDesiredAccess = 0 allows metadata IOCTLs even without elevated read permissions.
    let res = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    };
    res.ok().map(QueryHandle)
}

fn query_hardware_properties(device_path: &str, drive_type: u32) -> (u32, MediaType, bool) {
    let Some(vol_handle) = open_query_only(device_path) else {
        let fallback_media = if drive_type == DRIVE_REMOVABLE {
            MediaType::UsbFlash
        } else {
            MediaType::Unknown
        };
        return (512, fallback_media, false);
    };

    let sector_size = query_sector_size(vol_handle.0);

    // Resolve underlying physical disk number(s) via IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS.
    let disk_numbers = query_disk_extents(vol_handle.0);
    if disk_numbers.is_empty() {
        let (media, trim) = query_storage_props_on_handle(vol_handle.0, drive_type);
        return (sector_size, media, trim);
    }

    let mut media_type = MediaType::Unknown;
    let mut trim_likely = false;

    for disk_num in disk_numbers {
        let phys_path = format!(r"\\.\PhysicalDrive{disk_num}");
        if let Some(phys_handle) = open_query_only(&phys_path) {
            let (m, t) = query_storage_props_on_handle(phys_handle.0, drive_type);
            if media_type == MediaType::Unknown {
                media_type = m;
            }
            if t {
                trim_likely = true;
            }
        }
    }

    if media_type == MediaType::Unknown && drive_type == DRIVE_REMOVABLE {
        media_type = MediaType::UsbFlash;
    }

    (sector_size, media_type, trim_likely)
}

fn query_sector_size(handle: HANDLE) -> u32 {
    let mut geom = DISK_GEOMETRY_EX::default();
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
            None,
            0,
            Some(&mut geom as *mut _ as *mut _),
            std::mem::size_of::<DISK_GEOMETRY_EX>() as u32,
            Some(&mut returned),
            None,
        )
    };
    if ok.is_ok() && geom.Geometry.BytesPerSector >= 512 {
        geom.Geometry.BytesPerSector
    } else {
        512
    }
}

fn query_disk_extents(handle: HANDLE) -> Vec<u32> {
    let mut buf = [0u64; 64];
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            None,
            0,
            Some(buf.as_mut_ptr() as *mut _),
            std::mem::size_of_val(&buf) as u32,
            Some(&mut returned),
            None,
        )
    };
    if ok.is_err() || (returned as usize) < std::mem::size_of::<VOLUME_DISK_EXTENTS>() {
        return Vec::new();
    }

    let extents = unsafe { &*(buf.as_ptr() as *const VOLUME_DISK_EXTENTS) };
    let count = (extents.NumberOfDiskExtents as usize).min(8);
    let mut disks = Vec::with_capacity(count);
    let base_ptr = extents.Extents.as_ptr();
    for i in 0..count {
        let ext = unsafe { std::ptr::read_unaligned(base_ptr.add(i)) };
        if !disks.contains(&ext.DiskNumber) {
            disks.push(ext.DiskNumber);
        }
    }
    disks
}

fn query_storage_props_on_handle(handle: HANDLE, drive_type: u32) -> (MediaType, bool) {
    let bus_type = query_bus_type(handle);
    let seek_penalty = query_seek_penalty(handle);
    let trim_enabled = query_trim_enabled(handle);

    let is_ssd = seek_penalty == Some(false) || bus_type == Some(BUS_TYPE_NVME);
    let trim_likely = trim_enabled == Some(true) || is_ssd;

    let media_type = match bus_type {
        Some(BUS_TYPE_SD | BUS_TYPE_MMC) => MediaType::SdCard,
        Some(BUS_TYPE_USB) => {
            if drive_type == DRIVE_REMOVABLE {
                MediaType::UsbFlash
            } else {
                MediaType::UsbExternal
            }
        }
        _ if drive_type == DRIVE_REMOVABLE => MediaType::UsbFlash,
        _ if is_ssd => MediaType::Ssd,
        _ if seek_penalty == Some(true) => MediaType::Hdd,
        _ => MediaType::Unknown,
    };

    (media_type, trim_likely)
}

fn query_bus_type(handle: HANDLE) -> Option<i32> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut buf = [0u64; 64];
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&query as *const _ as *const _),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(buf.as_mut_ptr() as *mut _),
            std::mem::size_of_val(&buf) as u32,
            Some(&mut returned),
            None,
        )
    };
    if ok.is_ok() && (returned as usize) >= std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        let desc = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
        Some(desc.BusType.0)
    } else {
        None
    }
}

fn query_seek_penalty(handle: HANDLE) -> Option<bool> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceSeekPenaltyProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut desc = DEVICE_SEEK_PENALTY_DESCRIPTOR::default();
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&query as *const _ as *const _),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(&mut desc as *mut _ as *mut _),
            std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
            Some(&mut returned),
            None,
        )
    };
    if ok.is_ok() {
        Some(desc.IncursSeekPenalty.as_bool())
    } else {
        None
    }
}

fn query_trim_enabled(handle: HANDLE) -> Option<bool> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceTrimProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut desc = DEVICE_TRIM_DESCRIPTOR::default();
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&query as *const _ as *const _),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(&mut desc as *mut _ as *mut _),
            std::mem::size_of::<DEVICE_TRIM_DESCRIPTOR>() as u32,
            Some(&mut returned),
            None,
        )
    };
    if ok.is_ok() {
        Some(desc.TrimEnabled.as_bool())
    } else {
        None
    }
}

fn is_bitlocker_locked_boot_sector(device_path: &str) -> bool {
    let wide = to_wide_null(device_path);
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    };
    let Ok(h) = handle else {
        return false;
    };
    let _guard = QueryHandle(h);
    let mut aligned = crate::io::aligned_reader::AlignedBuffer::new(4096);
    let mut read: u32 = 0;
    let ok = unsafe { ReadFile(h, Some(aligned.as_mut_slice()), Some(&mut read), None) };
    let slice = aligned.as_mut_slice();
    ok.is_ok() && read >= 11 && &slice[3..11] == b"-FVE-FS-"
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn wide_buf_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    std::ffi::OsString::from_wide(&buf[..len])
        .to_string_lossy()
        .into_owned()
}
