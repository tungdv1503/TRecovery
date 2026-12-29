mod common;

use rayon::prelude::*;
use std::sync::Arc;
use trecovery_core::io::{
    normalize_volume_guid, strip_trailing_backslash, validate_win32_device_path, AlignedReader,
    ImageVolumeReader, VolumeReader,
};

#[test]
fn validate_win32_device_path_accepts_valid_and_rejects_traversal() {
    assert!(validate_win32_device_path(r"\\.\C:").is_ok());
    assert!(validate_win32_device_path(r"\\.\z:").is_ok());
    assert!(validate_win32_device_path(
        r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}"
    )
    .is_ok());

    // Must reject trailing backslashes, path suffixes, and arbitrary files!
    assert!(validate_win32_device_path(
        r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\"
    )
    .is_err());
    assert!(validate_win32_device_path(
        r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\Windows\System32\config\SAM"
    )
    .is_err());
    assert!(validate_win32_device_path(r"\\.\C:\Windows\win.ini").is_err());
    assert!(validate_win32_device_path(r"\\.\PhysicalDrive0").is_err());
    assert!(validate_win32_device_path(r"C:\test.img").is_err());
}

#[test]
fn strip_and_normalize_volume_guid_helpers() {
    let raw = r"\\?\Volume{ABCDEF01-2345-6789-ABCD-EF0123456789}\";
    assert_eq!(
        strip_trailing_backslash(raw),
        r"\\?\Volume{ABCDEF01-2345-6789-ABCD-EF0123456789}"
    );
    assert_eq!(
        normalize_volume_guid(strip_trailing_backslash(raw)),
        r"\\?\volume{abcdef01-2345-6789-abcd-ef0123456789}\"
    );
}

#[test]
fn aligned_reader_handles_unaligned_cross_sector_512_and_4096_and_eof() {
    let dir = common::unique_temp_dir("aligned");
    let data: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
    let img = common::write_disk_image(&dir, "test.img", &data);

    for sector_size in [512u32, 4096u32] {
        let reader = AlignedReader::new(ImageVolumeReader::open(&img, sector_size).unwrap());
        assert_eq!(reader.volume_guid(), None);
        assert_eq!(reader.volume_size(), data.len() as u64);

        // Unaligned offset & length crossing multiple sectors
        let mut out = vec![0u8; 9001];
        let n = reader.read_at(513, &mut out).unwrap();
        assert_eq!(n, 9001);
        assert_eq!(&out[..], &data[513..513 + 9001]);

        // Unaligned read crossing 64 KB bounce buffer boundary
        let mut big = vec![0u8; 70_000];
        reader.read_exact_at(4099, &mut big).unwrap();
        assert_eq!(&big[..], &data[4099..4099 + 70_000]);

        // EOF clamping
        let mut tail = vec![0u8; 1024];
        let n_tail = reader.read_at(data.len() as u64 - 137, &mut tail).unwrap();
        assert_eq!(n_tail, 137);
        assert_eq!(&tail[..137], &data[data.len() - 137..]);

        // Past EOF returns 0
        assert_eq!(reader.read_at(data.len() as u64 + 10, &mut tail).unwrap(), 0);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn aligned_reader_supports_concurrent_rayon_reads() {
    let dir = common::unique_temp_dir("rayon");
    let data: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    let img = common::write_disk_image(&dir, "concurrent.img", &data);
    let reader = Arc::new(AlignedReader::new(ImageVolumeReader::open(&img, 4096).unwrap()));

    let offsets: Vec<u64> = (0..64).map(|i| i * 3997 + 13).collect();
    offsets.into_par_iter().for_each(|off| {
        let mut buf = [0u8; 519];
        reader.read_exact_at(off, &mut buf).unwrap();
        assert_eq!(&buf[..], &data[off as usize..off as usize + 519]);
    });

    let _ = std::fs::remove_dir_all(&dir);
}
