use clap::{Parser, Subcommand};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use trecovery_core::diagnostics::list_volumes;
use trecovery_core::index::{FilterCriteria, ScanSession, SelectionSpec, SortSpec};
use trecovery_core::io::{
    normalize_volume_guid, strip_trailing_backslash, AlignedReader, ImageVolumeReader, VolumeReader,
};
use trecovery_core::recovery::recover_entries;
use trecovery_core::scanner::{run_scan, ScanMode};

#[derive(Parser)]
#[command(name = "trecovery-cli", version, about = "Headless CLI harness for TRecovery core engine")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// List mounted Windows volumes and HDD/SSD/TRIM diagnostics
    ListVolumes {
        #[arg(long)]
        json: bool,
    },
    /// Run Quick Scan or Deep Scan (File Carving) on a live volume (`\\.\E:`) or disk image (`.img`)
    Scan {
        #[arg(long)]
        target: String,
        #[arg(long, default_value = "quick")]
        mode: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Recover selected entry IDs (or all entries if `--ids` omitted) to a safe destination directory
    Recover {
        #[arg(long)]
        target: String,
        #[arg(long, default_value = "quick")]
        mode: String,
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

fn open_target(target: &str) -> trecovery_core::Result<Arc<dyn VolumeReader>> {
    if target.starts_with(r"\\.\") || target.starts_with(r"\\?\") {
        #[cfg(windows)]
        {
            let device = strip_trailing_backslash(target);
            // Resolve canonical \\?\volume{...}\ GUID even when user passes \\.\E: so
            // volume_guard's same-volume check cannot be bypassed via drive-letter paths!
            let guid = if device.len() == 6 && device.starts_with(r"\\.\") && device.ends_with(':') {
                let mount_root = format!("{}\\", &device[4..6]);
                trecovery_core::recovery::resolve_path_volume_guid(Path::new(&mount_root))?
            } else {
                normalize_volume_guid(device)
            };
            let raw = trecovery_core::io::Win32VolumeReader::open(device, &guid)?;
            return Ok(Arc::new(AlignedReader::new(raw)));
        }
    }
    let img = ImageVolumeReader::open(target, 512)?;
    Ok(Arc::new(AlignedReader::new(img)))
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
                        let mounts = v.mount_points.join(", ");
                        println!(
                            "{:<8} {:<12} {:<10} {:<12} trim_likely={:<5} {} GB  ({})",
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
            limit,
        } => {
            let scan_mode = match parse_mode(&mode) {
                Ok(m) => m,
                Err(err) => {
                    eprintln!("{err}");
                    std::process::exit(2);
                }
            };
            match open_target(&target) {
            Ok(reader) => {
                let cancel = Arc::new(AtomicBool::new(false));
                match run_scan(scan_mode, reader, cancel, &|_| {}) {
                    Ok(output) => {
                        let session = ScanSession::from_output(output);
                        let page = session.query(&FilterCriteria::default(), SortSpec::default(), 0, limit);
                        println!(
                            "[{:?}] Found {} files ({} bytes total, bad_sectors={}):",
                            scan_mode,
                            page.total_matched,
                            page.total_matched_bytes,
                            session.bad_sector_warnings
                        );
                        for item in page.items {
                            println!(
                                "  [{}] {:?} {:>10} B  {}\\{}",
                                item.id, item.health, item.size, item.dir_path, item.name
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
            match open_target(&target) {
            Ok(reader) => {
                let cancel = Arc::new(AtomicBool::new(false));
                let output = match run_scan(scan_mode, reader.clone(), cancel.clone(), &|_| {}) {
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
