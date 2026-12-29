//! Windows volume discovery (mounted Win32 volumes + unmounted external GPT APFS partitions)
//! and HDD/SSD/USB/TRIM hardware diagnostics.

use crate::diagnostics::volume_info::{FilesystemType, MediaType, VolumeInfo};
use crate::error::Result;
use crate::fs::apfs::list_container_volumes;
use crate::io::gpt::parse_gpt_partitions;
use crate::io::{
    normalize_volume_guid, strip_trailing_backslash, AlignedReader, SubRangeVolumeReader,
    VolumeReader, Win32VolumeReader,
};
use std::ffi::OsStr;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::sync::Arc;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GetLastError, GENERIC_READ, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetDiskFreeSpaceExW,
    GetDriveTypeW, GetVolumeInformationW, GetVolumePathNamesForVolumeNameW, ReadFile,
    FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceProperty, StorageDeviceSeekPenaltyProperty,
    StorageDeviceTrimProperty, DEVICE_SEEK_PENALTY_DESCRIPTOR, DEVICE_TRIM_DESCRIPTOR,
    DISK_EXTENT, DISK_GEOMETRY_EX, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_STORAGE_QUERY_PROPERTY,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, VOLUME_DISK_EXTENTS,
};
use windows::Win32::System::IO::DeviceIoControl;

const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
const ERR_MORE_DATA: u32 = 234;
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const BUS_TYPE_USB: i32 = 7;
const BUS_TYPE_SD: i32 = 12;
const BUS_TYPE_MMC: i32 = 13;
const BUS_TYPE_NVME: i32 = 17;
const MAX_PHYSICAL_DISKS_PROBED: u32 = 32;
const MAX_APFS_PARTITIONS_PER_DISK: usize = 16;
const MAX_VOLUME_EXTENTS_CAP: usize = 256;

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

/// Physical disk extent range `(disk_number, starting_offset_bytes, extent_length_bytes)`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PhysicalExtent {
    pub disk_number: u32,
    pub starting_offset: u64,
    pub extent_length: u64,
}

/// Enumerates mounted Windows volumes AND unmounted external GPT APFS partitions cleanly.
pub fn enumerate_volumes() -> Result<Vec<VolumeInfo>> {
    let mut volumes = Vec::new();
    let mut mounted_extents: Vec<PhysicalExtent> = Vec::new();
    let mut name_buf = [0u16; 1024];

    // SAFETY: Standard Win32 FindFirstVolumeW / FindNextVolumeW iteration.
    let find_handle = unsafe { FindFirstVolumeW(&mut name_buf) };
    if let Ok(find_handle) = find_handle {
        loop {
            let mount_guid = wide_buf_to_string(&name_buf);
            if let Some((info, extents)) = inspect_volume(&mount_guid) {
                mounted_extents.extend(extents);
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
    }

    // Probe physical disks for unmounted GPT APFS partitions (requires Administrator for raw read;
    // skips inaccessible or absent disks gracefully without failing mounted volume enumeration).
    discover_unmounted_apfs_partitions(&mounted_extents, &mut volumes);

    volumes.sort_by(|a, b| {
        let a_unmounted = a.mount_points.is_empty();
        let b_unmounted = b.mount_points.is_empty();
        a_unmounted
            .cmp(&b_unmounted)
            .then_with(|| a.mount_points.cmp(&b.mount_points))
            .then_with(|| a.physical_disk_number.cmp(&b.physical_disk_number))
            .then_with(|| a.volume_guid.cmp(&b.volume_guid))
    });
    Ok(volumes)
}

fn discover_unmounted_apfs_partitions(
    mounted_extents: &[PhysicalExtent],
    out_volumes: &mut Vec<VolumeInfo>,
) {
    for disk_num in 0..MAX_PHYSICAL_DISKS_PROBED {
        let phys_path = format!(r"\\.\PhysicalDrive{disk_num}");
        // Fast probe with dwDesiredAccess = 0 first to skip absent disk numbers cleanly.
        let Some(query_handle) = open_query_only(&phys_path) else {
            continue;
        };

        let (media_type, trim_likely) = query_physical_disk_media(query_handle.0);
        drop(query_handle);

        // Open strictly read-only and wrap in AlignedReader BEFORE calling GPT parser.
        let Ok(raw_disk) = Win32VolumeReader::open_physical_disk(disk_num) else {
            continue;
        };
        let aligned_disk: Arc<dyn VolumeReader> = Arc::new(AlignedReader::new(raw_disk));
        let Ok(gpt_info) = parse_gpt_partitions(aligned_disk.as_ref()) else {
            continue;
        };

        let mut apfs_found_on_disk = 0usize;
        for part in gpt_info.partitions {
            if !part.is_apfs() {
                continue;
            }
            if apfs_found_on_disk >= MAX_APFS_PARTITIONS_PER_DISK {
                break;
            }
            // Suppress any partition already covered by a mounted Win32 volume.
            let already_mounted = mounted_extents.iter().any(|ext| {
                ext.disk_number == disk_num
                    && ext.starting_offset < part.start_byte.saturating_add(part.byte_len)
                    && part.start_byte < ext.starting_offset.saturating_add(ext.extent_length)
            });
            if already_mounted {
                continue;
            }

            apfs_found_on_disk += 1;

            // Probe NXSB -> APSB volumes inside this APFS container (bail fast on BadSector).
            let sub_reader = SubRangeVolumeReader::new(
                Arc::clone(&aligned_disk),
                part.start_byte,
                part.byte_len,
                None,
            );
            if let Ok(sub) = sub_reader {
                let sub_arc: Arc<dyn VolumeReader> = Arc::new(sub);
                if let Ok((container_uuid, apfs_vols)) = list_container_volumes(sub_arc, true) {
                    if !apfs_vols.is_empty() {
                        for vol in apfs_vols {
                            out_volumes.push(VolumeInfo {
                                volume_guid: format!(
                                    "rawdisk://disk{disk_num}/part{}/vol{}",
                                    part.index, vol.volume_index
                                ),
                                device_path: phys_path.clone(),
                                mount_points: Vec::new(),
                                label: vol.name,
                                filesystem: if vol.is_encrypted {
                                    FilesystemType::ApfsEncrypted
                                } else {
                                    FilesystemType::Apfs
                                },
                                total_bytes: part.byte_len,
                                free_bytes: None,
                                sector_size: gpt_info.sector_size,
                                media_type,
                                trim_likely,
                                partition_offset: Some(part.start_byte),
                                partition_length: Some(part.byte_len),
                                physical_disk_number: Some(disk_num),
                                apfs_volume_index: Some(vol.volume_index),
                                gpt_disk_guid: Some(gpt_info.disk_guid.clone()),
                                gpt_partition_guid: Some(part.partition_guid.clone()),
                                apfs_container_uuid: Some(container_uuid.clone()),
                            });
                        }
                        continue;
                    }
                }
            }

            // Fallback card when APFS GPT partition superblock is damaged (still allows Deep Scan).
            let vol_label = if part.name.trim().is_empty() {
                format!("APFS Container (Disk {disk_num})")
            } else {
                part.name.clone()
            };

            out_volumes.push(VolumeInfo {
                volume_guid: format!("rawdisk://disk{disk_num}/part{}/vol0", part.index),
                device_path: phys_path.clone(),
                mount_points: Vec::new(),
                label: vol_label,
                filesystem: FilesystemType::Apfs,
                total_bytes: part.byte_len,
                free_bytes: None,
                sector_size: gpt_info.sector_size,
                media_type,
                trim_likely,
                partition_offset: Some(part.start_byte),
                partition_length: Some(part.byte_len),
                physical_disk_number: Some(disk_num),
                apfs_volume_index: Some(0),
                gpt_disk_guid: Some(gpt_info.disk_guid.clone()),
                gpt_partition_guid: Some(part.partition_guid),
                apfs_container_uuid: None,
            });
        }
    }
}

fn inspect_volume(mount_guid: &str) -> Option<(VolumeInfo, Vec<PhysicalExtent>)> {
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
    let (sector_size, media_type, trim_likely, extents) =
        query_hardware_properties(&device_path, drive_type);
    let primary_disk = extents.first().map(|e| e.disk_number);

    // If Windows reported Unknown filesystem, sniff boot sector (best-effort when elevated)
    // to identify locked BitLocker (-FVE-FS-) volumes cleanly.
    if filesystem == FilesystemType::Unknown && is_bitlocker_locked_boot_sector(&device_path) {
        filesystem = FilesystemType::BitLockerLocked;
    }

    let info = VolumeInfo {
        volume_guid,
        device_path,
        mount_points,
        label,
        filesystem,
        total_bytes,
        free_bytes: Some(free_bytes),
        sector_size,
        media_type,
        trim_likely,
        partition_offset: None,
        partition_length: None,
        physical_disk_number: primary_disk,
        apfs_volume_index: None,
        gpt_disk_guid: None,
        gpt_partition_guid: None,
        apfs_container_uuid: None,
    };

    Some((info, extents))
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

fn query_hardware_properties(
    device_path: &str,
    drive_type: u32,
) -> (u32, MediaType, bool, Vec<PhysicalExtent>) {
    let Some(vol_handle) = open_query_only(device_path) else {
        let fallback_media = if drive_type == DRIVE_REMOVABLE {
            MediaType::UsbFlash
        } else {
            MediaType::Unknown
        };
        return (512, fallback_media, false, Vec::new());
    };

    let sector_size = query_sector_size(vol_handle.0);

    // Resolve underlying physical disk extents via dynamically-sized IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS.
    let extents = query_disk_extents_full(vol_handle.0).unwrap_or_default();
    if extents.is_empty() {
        let (media, trim) = query_storage_props_on_handle(vol_handle.0, drive_type == DRIVE_REMOVABLE);
        return (sector_size, media, trim, extents);
    }

    let mut media_type = MediaType::Unknown;
    let mut trim_likely = false;
    let mut seen_disks = Vec::new();

    for ext in &extents {
        if seen_disks.contains(&ext.disk_number) {
            continue;
        }
        seen_disks.push(ext.disk_number);
        let phys_path = format!(r"\\.\PhysicalDrive{}", ext.disk_number);
        if let Some(phys_handle) = open_query_only(&phys_path) {
            let (m, t) =
                query_storage_props_on_handle(phys_handle.0, drive_type == DRIVE_REMOVABLE);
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

    (sector_size, media_type, trim_likely, extents)
}

fn query_physical_disk_media(handle: HANDLE) -> (MediaType, bool) {
    let (_, removable) = query_bus_type_and_removable(handle).unwrap_or((-1, false));
    query_storage_props_on_handle(handle, removable)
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

/// Queries ALL physical disk extents for a volume handle, resizing dynamically on `ERROR_MORE_DATA`.
/// Returns `None` if the IOCTL fails or extent count exceeds `MAX_VOLUME_EXTENTS_CAP`.
pub(crate) fn query_disk_extents_full(handle: HANDLE) -> Option<Vec<PhysicalExtent>> {
    let mut capacity_extents = 8usize;
    loop {
        let byte_size = std::mem::size_of::<VOLUME_DISK_EXTENTS>()
            + capacity_extents.saturating_sub(1) * std::mem::size_of::<DISK_EXTENT>();
        let u64_len = byte_size.div_ceil(8).max(8);
        let mut buf = vec![0u64; u64_len];
        let mut returned: u32 = 0;

        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                None,
                0,
                Some(buf.as_mut_ptr() as *mut _),
                (buf.len() * 8) as u32,
                Some(&mut returned),
                None,
            )
        };

        if ok.is_err() {
            let err = unsafe { GetLastError().0 };
            if err == ERR_MORE_DATA && (returned as usize) >= 4 {
                let needed = unsafe { *(buf.as_ptr() as *const u32) } as usize;
                if needed > MAX_VOLUME_EXTENTS_CAP || needed <= capacity_extents {
                    return None;
                }
                capacity_extents = needed;
                continue;
            }
            return None;
        }

        if (returned as usize) < std::mem::size_of::<VOLUME_DISK_EXTENTS>() {
            return None;
        }

        let extents = unsafe { &*(buf.as_ptr() as *const VOLUME_DISK_EXTENTS) };
        let count = extents.NumberOfDiskExtents as usize;
        if count > MAX_VOLUME_EXTENTS_CAP {
            return None;
        }
        let needed_bytes = std::mem::size_of::<VOLUME_DISK_EXTENTS>()
            + count.saturating_sub(1) * std::mem::size_of::<DISK_EXTENT>();
        if (returned as usize) < needed_bytes {
            return None;
        }

        let mut out = Vec::with_capacity(count);
        let base_ptr = extents.Extents.as_ptr();
        for i in 0..count {
            let ext = unsafe { std::ptr::read_unaligned(base_ptr.add(i)) };
            out.push(PhysicalExtent {
                disk_number: ext.DiskNumber,
                starting_offset: ext.StartingOffset.max(0) as u64,
                extent_length: ext.ExtentLength.max(0) as u64,
            });
        }
        return Some(out);
    }
}

fn query_storage_props_on_handle(handle: HANDLE, is_removable_hint: bool) -> (MediaType, bool) {
    let (bus_type, removable_desc) = match query_bus_type_and_removable(handle) {
        Some((b, r)) => (Some(b), r),
        None => (None, false),
    };
    let is_removable = is_removable_hint || removable_desc;
    let seek_penalty = query_seek_penalty(handle);
    let trim_enabled = query_trim_enabled(handle);

    let is_ssd = seek_penalty == Some(false) || bus_type == Some(BUS_TYPE_NVME);
    let trim_likely = trim_enabled == Some(true) || is_ssd;

    let media_type = match bus_type {
        Some(BUS_TYPE_SD | BUS_TYPE_MMC) => MediaType::SdCard,
        Some(BUS_TYPE_USB) => {
            if is_removable {
                MediaType::UsbFlash
            } else {
                MediaType::UsbExternal
            }
        }
        _ if is_removable => MediaType::UsbFlash,
        _ if is_ssd => MediaType::Ssd,
        _ if seek_penalty == Some(true) => MediaType::Hdd,
        _ => MediaType::Unknown,
    };

    (media_type, trim_likely)
}

fn query_bus_type_and_removable(handle: HANDLE) -> Option<(i32, bool)> {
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
        let desc =
            unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
        Some((desc.BusType.0, desc.RemovableMedia.as_bool()))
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
