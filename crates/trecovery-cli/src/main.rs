use clap::{Parser, Subcommand};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use trecovery_core::diagnostics::list_volumes;
use trecovery_core::index::{FilterCriteria, ScanSession, SelectionSpec, SortSpec};
use trecovery_core::io::gpt::parse_gpt_partitions;
use trecovery_core::io::{
    normalize_volume_guid, strip_trailing_backslash, validate_physical_disk_path, AlignedReader,
    ImageVolumeReader, SubRangeVolumeReader, VolumeReader,
};
use trecovery_core::recovery::recover_entries;
use trecovery_core::scanner::{run_scan_with_options, ScanMode, ScanOptions};

#[derive(Parser)]
#[command(name = "trecovery-cli", version, about = "Headless CLI harness for TRecovery core engine")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// List mounted Windows volumes and unmounted external GPT APFS volumes
    ListVolumes {
        #[arg(long)]
        json: bool,
    },
    /// Run Quick Scan or Deep Scan on a live volume (`\\.\E:`), `rawdisk://diskN/partP/volV`, `\\.\PhysicalDriveN`, or `.img`
    Scan {
        #[arg(long)]
        target: String,
        #[arg(long, default_value = "quick")]
        mode: String,
        #[arg(long)]
        partition: Option<u32>,
        #[arg(long)]
        apfs_volume: Option<u32>,
        #[arg(long)]
        sector_size: Option<u32>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Recover selected entry IDs (or all entries if `--ids` omitted) to a safe destination directory
    Recover {
        #[arg(long)]
        target: String,
        #[arg(long, default_value = "quick")]
        mode: String,
        #[arg(long)]
        partition: Option<u32>,
        #[arg(long)]
        apfs_volume: Option<u32>,
        #[arg(long)]
        sector_size: Option<u32>,
        #[arg(long, value_delimiter = ',')]
        ids: Vec<u32>,
        #[arg(long)]
        out: String,
        #[arg(long, default_value_t = true)]
        preserve_tree: bool,
    },
}

fn parse_mode(raw: &str) -> std::result::Result<ScanMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "quick" | "quick-scan" | "quick_scan" | "quickscan" => Ok(ScanMode::QuickScan),
        "deep" | "carve" | "deep-carve" | "deep_carve" | "deepcarve" => Ok(ScanMode::DeepCarve),
        other => Err(format!(
            "Invalid --mode '{other}'. Expected 'quick' or 'deep'."
        )),
    }
}

/// Parses `rawdisk://disk<N>/part<P>[/vol<V>]` printed by `list-volumes`.
fn parse_rawdisk_uri(uri: &str) -> Option<(u32, u32, Option<u32>)> {
    let rest = uri.strip_prefix("rawdisk://")?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return None;
    }
    let disk = parts[0].strip_prefix("disk")?.parse::<u32>().ok()?;
    let part = parts[1].strip_prefix("part")?.parse::<u32>().ok()?;
    let vol = if parts.len() == 3 {
        Some(parts[2].strip_prefix("vol")?.parse::<u32>().ok()?)
    } else {
        None
    };
    Some((disk, part, vol))
}

fn slice_gpt_partition(
    aligned_disk: Arc<dyn VolumeReader>,
    requested_part: Option<u32>,
    guid_label: Option<String>,
) -> trecovery_core::Result<Arc<dyn VolumeReader>> {
    let gpt = parse_gpt_partitions(aligned_disk.as_ref())?;
    let chosen = if let Some(pidx) = requested_part {
        gpt.partitions.into_iter().find(|p| p.index == pidx)
    } else {
        gpt.partitions.into_iter().find(|p| p.is_apfs())
    }
    .ok_or_else(|| {
        trecovery_core::RecoveryError::UnsupportedFilesystem(
            "No matching GPT APFS partition found on target disk/image".into(),
        )
    })?;
    let sub = SubRangeVolumeReader::new(aligned_disk, chosen.start_byte, chosen.byte_len, guid_label)?;
    Ok(Arc::new(sub))
}

fn open_target(
    target: &str,
    partition: Option<u32>,
    apfs_volume: Option<u32>,
    sector_size: Option<u32>,
) -> trecovery_core::Result<(Arc<dyn VolumeReader>, ScanOptions)> {
    // Case 1: rawdisk://diskN/partP[/volV]
    if let Some((disk_num, part_idx, uri_vol)) = parse_rawdisk_uri(target) {
        #[cfg(windows)]
        {
            let raw = trecovery_core::io::Win32VolumeReader::open_physical_disk(disk_num)?;
            let aligned: Arc<dyn VolumeReader> = Arc::new(AlignedReader::new(raw));
            let sliced = slice_gpt_partition(aligned, partition.or(Some(part_idx)), None)?;
            return Ok((
                sliced,
                ScanOptions {
                    apfs_volume_index: apfs_volume.or(uri_vol),
                },
            ));
        }
    }

    // Case 2: \\.\PhysicalDriveN -> MUST open via open_physical_disk + GPT slice!
    if let Ok(disk_num) = validate_physical_disk_path(target) {
        #[cfg(windows)]
        {
            let raw = trecovery_core::io::Win32VolumeReader::open_physical_disk(disk_num)?;
            let aligned: Arc<dyn VolumeReader> = Arc::new(AlignedReader::new(raw));
            let sliced = slice_gpt_partition(aligned, partition, None)?;
            return Ok((
                sliced,
                ScanOptions {
                    apfs_volume_index: apfs_volume,
                },
            ));
        }
    }

    // Case 3: Mounted Win32 volume path (\\.\X: or \\?\Volume{GUID})
    if target.starts_with(r"\\.\") || target.starts_with(r"\\?\") {
        #[cfg(windows)]
        {
            let device = strip_trailing_backslash(target);
            let guid = if device.len() == 6 && device.starts_with(r"\\.\") && device.ends_with(':') {
                let mount_root = format!("{}\\", &device[4..6]);
                trecovery_core::recovery::resolve_path_volume_guid(Path::new(&mount_root))?
            } else {
                normalize_volume_guid(device)
            };
            let raw = trecovery_core::io::Win32VolumeReader::open(device, &guid)?;
            return Ok((
                Arc::new(AlignedReader::new(raw)),
                ScanOptions {
                    apfs_volume_index: apfs_volume,
                },
            ));
        }
    }

    // Case 4: Raw disk or partition image file (`.img`), auto-probing 512B/4Kn GPT if present!
    let probe_sectors: Vec<u32> = match sector_size {
        Some(ss) => vec![ss],
        None => vec![512, 4096],
    };
    let mut last_gpt_err = None;
    for &ss in &probe_sectors {
        let img = ImageVolumeReader::open(target, ss)?;
        let aligned: Arc<dyn VolumeReader> = Arc::new(AlignedReader::new(img));
        match slice_gpt_partition(Arc::clone(&aligned), partition, None) {
            Ok(sliced) => {
                return Ok((
                    sliced,
                    ScanOptions {
                        apfs_volume_index: apfs_volume,
                    },
                ));
            }
            Err(err) => last_gpt_err = Some(err),
        }
    }
    // If user explicitly requested `--partition <N>`, never silently fall back to whole-disk carving!
    if partition.is_some() {
        return Err(last_gpt_err.unwrap_or_else(|| {
            trecovery_core::RecoveryError::UnsupportedFilesystem(
                "Requested GPT partition not found in disk image".into(),
            )
        }));
    }

    let img = ImageVolumeReader::open(target, sector_size.unwrap_or(512))?;
    Ok((
        Arc::new(AlignedReader::new(img)),
        ScanOptions {
            apfs_volume_index: apfs_volume,
        },
    ))
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::ListVolumes { json } => match list_volumes() {
            Ok(volumes) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&volumes).unwrap_or_else(|_| "[]".into())
                    );
                } else {
                    for v in volumes {
                        let mounts = if v.mount_points.is_empty() {
                            v.physical_disk_number
                                .map(|d| format!("Disk {d}"))
                                .unwrap_or_else(|| "-".into())
                        } else {
                            v.mount_points.join(", ")
                        };
                        println!(
                            "{:<8} {:<14} {:<10} {:<16} trim_likely={:<5} {} GB  ({})",
                            mounts,
                            format!("{:?}", v.filesystem),
                            format!("{:?}", v.media_type),
                            if v.label.is_empty() { "-" } else { &v.label },
                            v.trim_likely,
                            v.total_bytes / (1024 * 1024 * 1024),
                            v.volume_guid
                        );
                    }
                }
            }
            Err(err) => {
                eprintln!("Failed to enumerate volumes: {err}");
                std::process::exit(1);
            }
        },
        Commands::Scan {
            target,
            mode,
            partition,
            apfs_volume,
            sector_size,
            limit,
        } => {
            let scan_mode = match parse_mode(&mode) {
                Ok(m) => m,
                Err(err) => {
                    eprintln!("{err}");
                    std::process::exit(2);
                }
            };
            match open_target(&target, partition, apfs_volume, sector_size) {
                Ok((reader, options)) => {
                    let cancel = Arc::new(AtomicBool::new(false));
                    match run_scan_with_options(scan_mode, reader, options, cancel, &|_| {}) {
                        Ok(output) => {
                            let session = ScanSession::from_output(output);
                            let page = session.query(
                                &FilterCriteria::default(),
                                SortSpec::default(),
                                0,
                                limit,
                            );
                            println!(
                                "[{:?}] Found {} files (live={}, deleted={}, {} bytes total, bad_sectors={}):",
                                scan_mode,
                                page.total_matched,
                                page.live_count,
                                page.deleted_count,
                                page.total_matched_bytes,
                                session.bad_sector_warnings
                            );
                            for item in page.items {
                                let state_tag = if item.is_deleted { "DEL " } else { "LIVE" };
                                println!(
                                    "  [{}] [{}] {:?} {:>10} B  {}\\{}",
                                    item.id,
                                    state_tag,
                                    item.health,
                                    item.size,
                                    item.dir_path,
                                    item.name
                                );
                            }
                        }
                        Err(err) => {
                            eprintln!("Scan failed: {err}");
                            std::process::exit(1);
                        }
                    }
                }
                Err(err) => {
                    eprintln!("Cannot open target '{target}': {err}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Recover {
            target,
            mode,
            partition,
            apfs_volume,
            sector_size,
            ids,
            out,
            preserve_tree,
        } => {
            let scan_mode = match parse_mode(&mode) {
                Ok(m) => m,
                Err(err) => {
                    eprintln!("{err}");
                    std::process::exit(2);
                }
            };
            match open_target(&target, partition, apfs_volume, sector_size) {
                Ok((reader, options)) => {
                    let cancel = Arc::new(AtomicBool::new(false));
                    let output = match run_scan_with_options(
                        scan_mode,
                        reader.clone(),
                        options,
                        cancel.clone(),
                        &|_| {},
                    ) {
                        Ok(o) => o,
                        Err(err) => {
                            eprintln!("Scan failed: {err}");
                            std::process::exit(1);
                        }
                    };
                    let session = ScanSession::from_output(output);
                    let selection = if ids.is_empty() {
                        SelectionSpec::Filtered {
                            filter: FilterCriteria::default(),
                            excluded_ids: Vec::new(),
                        }
                    } else {
                        SelectionSpec::Explicit { ids }
                    };
                    match recover_entries(
                        &session,
                        reader.as_ref(),
                        &selection,
                        Path::new(&out),
                        preserve_tree,
                        &cancel,
                        &|_| {},
                    ) {
                        Ok(report) => {
                            println!(
                                "Recovered {} files ({} bytes) in {} ms; failed={}",
                                report.succeeded,
                                report.total_bytes_written,
                                report.duration_ms,
                                report.failed.len()
                            );
                            for f in report.failed {
                                eprintln!("  FAILED [{}] {}: {}", f.entry_id, f.file_name, f.reason);
                            }
                        }
                        Err(err) => {
                            eprintln!("Recovery blocked/failed: {err}");
                            std::process::exit(1);
                        }
                    }
                }
                Err(err) => {
                    eprintln!("Cannot open target '{target}': {err}");
                    std::process::exit(1);
                }
            }
        }
    }
}
