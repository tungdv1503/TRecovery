//! Phase 1 TDD tests: `validate_physical_disk_path`, `SubRangeVolumeReader` + `AlignedReader`
//! `physical_disk_number()` forwarding and boundary clamping, and CRC32-verified 512B/4Kn GPT parsing.

use std::sync::Arc;
use trecovery_core::diagnostics::FilesystemType;
use trecovery_core::error::{RecoveryError, Result};
use trecovery_core::io::gpt::{
    crc32_ieee, encode_mixed_endian_guid, parse_gpt_partitions, APFS_PARTITION_TYPE_GUID,
};
use trecovery_core::io::{
    validate_physical_disk_path, validate_win32_device_path, AlignedReader, SubRangeVolumeReader,
    VolumeReader,
};

struct MemDiskReader {
    data: Vec<u8>,
    sector_size: u32,
    disk_num: Option<u32>,
    enforce_aligned_reads: bool,
}

impl VolumeReader for MemDiskReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if self.enforce_aligned_reads {
            assert_eq!(
                offset % self.sector_size as u64,
                0,
                "inner disk read offset {offset} not aligned to sector_size {}",
                self.sector_size
            );
            assert_eq!(
                buf.len() % self.sector_size as usize,
                0,
                "inner disk read len {} not aligned to sector_size {}",
                buf.len(),
                self.sector_size
            );
        }
        if offset >= self.data.len() as u64 || buf.is_empty() {
            return Ok(0);
        }
        let take = buf.len().min(self.data.len() - offset as usize);
        buf[..take].copy_from_slice(&self.data[offset as usize..offset as usize + take]);
        Ok(take)
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn volume_size(&self) -> u64 {
        self.data.len() as u64
    }

    fn volume_guid(&self) -> Option<&str> {
        None
    }

    fn physical_disk_number(&self) -> Option<u32> {
        self.disk_num
    }
}

fn build_synthetic_gpt_disk(sector_size: u32, total_sectors: u64) -> Vec<u8> {
    let ss = sector_size as usize;
    let mut disk = vec![0u8; (total_sectors as usize) * ss];

    // Protective MBR signature at LBA 0
    disk[510] = 0x55;
    disk[511] = 0xAA;

    // Partition entry array at LBA 2 (128 entries * 128 bytes = 16384 bytes)
    let entry_lba: u64 = 2;
    let num_entries: u32 = 128;
    let entry_size: u32 = 128;
    let entry_off = (entry_lba as usize) * ss;
    let array_len = (num_entries * entry_size) as usize;

    // Partition 1: EFI System Partition (first_lba=40..50)
    let e0 = &mut disk[entry_off..entry_off + 128];
    e0[0..16].copy_from_slice(&encode_mixed_endian_guid("c12a7328-f81f-11d2-ba4b-00a0c93ec93b").unwrap());
    e0[16..32].copy_from_slice(&encode_mixed_endian_guid("11111111-2222-3333-4444-555555555555").unwrap());
    e0[32..40].copy_from_slice(&40u64.to_le_bytes());
    e0[40..48].copy_from_slice(&50u64.to_le_bytes());

    // Partition 2: Apple APFS Container (first_lba=64..191 -> 128 sectors)
    let e1 = &mut disk[entry_off + 128..entry_off + 256];
    e1[0..16].copy_from_slice(&encode_mixed_endian_guid(APFS_PARTITION_TYPE_GUID).unwrap());
    e1[16..32].copy_from_slice(&encode_mixed_endian_guid("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap());
    e1[32..40].copy_from_slice(&64u64.to_le_bytes());
    e1[40..48].copy_from_slice(&191u64.to_le_bytes());
    let utf16: Vec<u16> = "MacExternal".encode_utf16().collect();
    for (i, ch) in utf16.iter().enumerate() {
        e1[56 + i * 2..58 + i * 2].copy_from_slice(&ch.to_le_bytes());
    }

    let arr_crc = crc32_ieee(&disk[entry_off..entry_off + array_len]);

    // Primary GPT header at LBA 1
    let hdr_off = ss;
    let hdr = &mut disk[hdr_off..hdr_off + 92];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // Rev 1.0
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes()); // HeaderSize
    hdr[24..32].copy_from_slice(&1u64.to_le_bytes()); // MyLBA
    hdr[32..40].copy_from_slice(&(total_sectors - 1).to_le_bytes()); // AlternateLBA
    hdr[40..48].copy_from_slice(&34u64.to_le_bytes()); // FirstUsableLBA
    hdr[48..56].copy_from_slice(&(total_sectors - 34).to_le_bytes()); // LastUsableLBA
    hdr[56..72].copy_from_slice(&encode_mixed_endian_guid("deadbeef-1234-5678-9abc-def012345678").unwrap());
    hdr[72..80].copy_from_slice(&entry_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&num_entries.to_le_bytes());
    hdr[84..88].copy_from_slice(&entry_size.to_le_bytes());
    hdr[88..92].copy_from_slice(&arr_crc.to_le_bytes());
    let hdr_crc = crc32_ieee(hdr);
    hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());

    disk
}

#[test]
fn physical_disk_validator_is_isolated_from_volume_validator() {
    // Existing volume validator MUST continue rejecting PhysicalDrive paths
    assert!(validate_win32_device_path(r"\\.\PhysicalDrive0").is_err());

    assert_eq!(validate_physical_disk_path(r"\\.\PhysicalDrive0").unwrap(), 0);
    assert_eq!(validate_physical_disk_path(r"\\.\PhysicalDrive12").unwrap(), 12);
    assert_eq!(validate_physical_disk_path(r"\\.\PhysicalDrive255").unwrap(), 255);

    assert!(validate_physical_disk_path(r"\\.\PhysicalDrive").is_err());
    assert!(validate_physical_disk_path(r"\\.\PhysicalDrive0\").is_err());
    assert!(validate_physical_disk_path(r"\\.\PhysicalDrive1234").is_err());
    assert!(validate_physical_disk_path(r"\\.\PhysicalDrive0a").is_err());
    assert!(validate_physical_disk_path(r"\\.\C:").is_err());
}

#[test]
fn filesystem_type_apfs_support_flags() {
    assert!(FilesystemType::Apfs.is_supported());
    assert!(!FilesystemType::ApfsEncrypted.is_supported());
    assert!(!FilesystemType::BitLockerLocked.is_supported());
}

#[test]
fn subrange_over_aligned_reader_clamps_bounds_and_forwards_physical_disk() {
    let mut raw = vec![0u8; 64 * 1024];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = ((i * 13 + 5) & 0xFF) as u8;
    }

    // Enforce strict 4Kn alignment on the inner disk reader (simulating Win32 PhysicalDrive ReadFile!)
    let inner_disk = MemDiskReader {
        data: raw.clone(),
        sector_size: 4096,
        disk_num: Some(3),
        enforce_aligned_reads: true,
    };
    let aligned = Arc::new(AlignedReader::new(inner_disk));
    assert_eq!(aligned.physical_disk_number(), Some(3));

    // Deliberately choose non-sector-multiple length (9000 bytes) inside [8192..17192)
    let sub = SubRangeVolumeReader::new(
        aligned,
        8192,
        9000,
        Some("rawdisk://disk3/part2/vol0".into()),
    )
    .unwrap();
    assert_eq!(sub.physical_disk_number(), Some(3));
    assert_eq!(sub.volume_size(), 9000);
    assert_eq!(sub.volume_guid(), Some("rawdisk://disk3/part2/vol0"));

    // Unaligned read inside subrange
    let mut buf = vec![0u8; 1234];
    sub.read_exact_at(517, &mut buf).unwrap();
    assert_eq!(&buf[..], &raw[8192 + 517..8192 + 517 + 1234]);

    // Tail read straddling end of subrange clamps cleanly without violating 4Kn inner alignment
    let mut tail = vec![0u8; 1024];
    let n = sub.read_at(8900, &mut tail).unwrap();
    assert_eq!(n, 100);
    assert_eq!(&tail[..100], &raw[8192 + 8900..8192 + 9000]);

    // At/past EOF returns 0; overflow fails cleanly
    assert_eq!(sub.read_at(9000, &mut tail).unwrap(), 0);
    assert_eq!(sub.read_at(u64::MAX, &mut tail).unwrap(), 0);

    // Out-of-bounds construction rejected
    let inner2 = Arc::new(AlignedReader::new(MemDiskReader {
        data: raw,
        sector_size: 4096,
        disk_num: Some(3),
        enforce_aligned_reads: true,
    }));
    assert!(SubRangeVolumeReader::new(inner2.clone(), 60 * 1024, 8 * 1024, None).is_err());
    assert!(SubRangeVolumeReader::new(inner2, u64::MAX - 10, 100, None).is_err());
}

#[test]
fn gpt_parser_extracts_apfs_on_512_and_4kn_and_rejects_corrupt_or_oom() {
    for sector_size in [512u32, 4096u32] {
        let disk = build_synthetic_gpt_disk(sector_size, 256);
        let aligned = AlignedReader::new(MemDiskReader {
            data: disk.clone(),
            sector_size,
            disk_num: Some(1),
            enforce_aligned_reads: true,
        });

        let info = parse_gpt_partitions(&aligned).unwrap();
        assert_eq!(info.disk_guid, "deadbeef-1234-5678-9abc-def012345678");
        assert_eq!(info.sector_size, sector_size);
        assert_eq!(info.partitions.len(), 2);

        let apfs = &info.partitions[1];
        assert_eq!(apfs.index, 2);
        assert!(apfs.is_apfs());
        assert_eq!(apfs.partition_guid, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        assert_eq!(apfs.name, "MacExternal");
        assert_eq!(apfs.start_byte, 64 * sector_size as u64);
        assert_eq!(apfs.byte_len, 128 * sector_size as u64);

        // Corrupt header CRC32 -> must fail
        let mut bad_hdr = disk.clone();
        bad_hdr[sector_size as usize + 16] ^= 0xFF;
        let bad_hdr_reader = AlignedReader::new(MemDiskReader {
            data: bad_hdr,
            sector_size,
            disk_num: None,
            enforce_aligned_reads: true,
        });
        assert!(parse_gpt_partitions(&bad_hdr_reader).is_err());

        // Corrupt entry-array CRC32 -> must fail
        let mut bad_arr = disk.clone();
        bad_arr[2 * sector_size as usize + 56] ^= 0x01;
        let bad_arr_reader = AlignedReader::new(MemDiskReader {
            data: bad_arr,
            sector_size,
            disk_num: None,
            enforce_aligned_reads: true,
        });
        assert!(parse_gpt_partitions(&bad_arr_reader).is_err());

        // OOM attack: valid header CRC32 claiming 10_000_000 partition entries -> AllocationCapExceeded
        let mut oom_disk = disk.clone();
        let hdr_off = sector_size as usize;
        oom_disk[hdr_off + 80..hdr_off + 84].copy_from_slice(&10_000_000u32.to_le_bytes());
        oom_disk[hdr_off + 16..hdr_off + 20].fill(0);
        let new_crc = crc32_ieee(&oom_disk[hdr_off..hdr_off + 92]);
        oom_disk[hdr_off + 16..hdr_off + 20].copy_from_slice(&new_crc.to_le_bytes());
        let oom_reader = AlignedReader::new(MemDiskReader {
            data: oom_disk,
            sector_size,
            disk_num: None,
            enforce_aligned_reads: true,
        });
        let err = parse_gpt_partitions(&oom_reader).unwrap_err();
        assert!(
            matches!(err, RecoveryError::AllocationCapExceeded(_)),
            "expected AllocationCapExceeded, got {err:?}"
        );
    }
}
