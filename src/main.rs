//! zfsdedup - Safe, verified offline deduplication tool for OpenZFS.

mod dedup;
mod hash;
mod scanner;
mod sys;
mod zfs;

use dedup::{run_dedup, verify_manifest, write_manifest, DedupMode, DedupOptions, DedupReport};
use scanner::{scan_paths, ScanOptions};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug)]
struct Cli {
    cmd: Command,
    paths: Vec<PathBuf>,
    mode: DedupMode,
    min_size: Option<u64>,
    chunk_size: Option<u64>,
    excludes: Vec<String>,
    dry_run: bool,
    same_dataset_only: bool,
    preserve_hardlinks: bool,
    json: bool,
    verbose: bool,
    manifest: Option<PathBuf>,
    allow_non_zfs: bool,
    threads: usize,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Scan,
    Run,
    Status,
    Verify,
}

fn print_usage() {
    eprintln!(
        "\
zfsdedup 0.1.0 - Safe, verified offline deduplication for OpenZFS (Block Cloning / BRT)

USAGE:
    zfsdedup <COMMAND> [OPTIONS] <PATH>...

COMMANDS:
    scan      Read-only scan showing duplicate files, duplicate blocks, and potential savings
    run       Deduplicate files and/or aligned blocks via atomic copy_file_range cloning
    status    Show ZFS pool health, block_cloning feature state, and BRT usage statistics
    verify    Verify files against a SHA-256 manifest created with --manifest

OPTIONS:
    --mode <file|block|both>   Deduplication mode (default: both)
    --min-size <SIZE>          Minimum file size (e.g. 128K, 1M; default: dataset recordsize)
    --chunk-size <SIZE>        Block chunk size for block mode (default: dataset recordsize)
    --exclude <PATTERN>        Exclude paths/filenames matching glob (repeatable)
    --threads <N>              Worker threads for parallel hashing (default: auto, max 32)
    --dry-run                  Simulate actions without modifying any files
    --same-dataset-only        Do not cross ZFS dataset mountpoint boundaries
    --allow-hardlink-break     Allow replacing hardlinked files (nlink > 1)
    --manifest <PATH>          Write SHA-256 verification manifest (for scan/run) or check it
    --json                     Output structured JSON report
    -v, --verbose              Print individual clone operations
    --allow-non-zfs            Bypass ZFS pool/block_cloning checks (for testing only)
    -h, --help                 Show this help message"
    );
}

fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty size".to_string());
    }
    let (num_part, mult) = match s.chars().last().unwrap() {
        'k' | 'K' => (&s[..s.len() - 1], 1024u64),
        'm' | 'M' => (&s[..s.len() - 1], 1024u64 * 1024),
        'g' | 'G' => (&s[..s.len() - 1], 1024u64 * 1024 * 1024),
        'b' | 'B' => (&s[..s.len() - 1], 1u64),
        _ => (s, 1u64),
    };
    let n = num_part
        .parse::<u64>()
        .map_err(|_| format!("invalid size: {s}"))?;
    n.checked_mul(mult)
        .ok_or_else(|| format!("size overflow: {s}"))
}

fn human_bytes(b: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut val = b as f64;
    let mut u = 0;
    while val >= 1024.0 && u + 1 < UNITS.len() {
        val /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{b} B")
    } else {
        format!("{val:.2} {}", UNITS[u])
    }
}

fn parse_args() -> Result<Option<Cli>, String> {
    let mut args = std::env::args().skip(1);
    let Some(first) = args.next() else {
        print_usage();
        return Ok(None);
    };
    if first == "-h" || first == "--help" {
        print_usage();
        return Ok(None);
    }

    let cmd = match first.as_str() {
        "scan" => Command::Scan,
        "run" => Command::Run,
        "status" => Command::Status,
        "verify" => Command::Verify,
        other => return Err(format!("unknown command '{other}' (expected scan|run|status|verify)")),
    };

    let mut cli = Cli {
        cmd,
        paths: Vec::new(),
        mode: DedupMode::Both,
        min_size: None,
        chunk_size: None,
        excludes: Vec::new(),
        dry_run: false,
        same_dataset_only: false,
        preserve_hardlinks: true,
        json: false,
        verbose: false,
        manifest: None,
        allow_non_zfs: false,
        threads: 0,
    };

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "--mode" => {
                let v = args.next().ok_or("--mode requires a value")?;
                cli.mode = match v.as_str() {
                    "file" => DedupMode::File,
                    "block" => DedupMode::Block,
                    "both" => DedupMode::Both,
                    _ => return Err(format!("invalid --mode '{v}' (expected file|block|both)")),
                };
            }
            "--min-size" => {
                let v = args.next().ok_or("--min-size requires a value")?;
                cli.min_size = Some(parse_size(&v)?);
            }
            "--chunk-size" => {
                let v = args.next().ok_or("--chunk-size requires a value")?;
                let sz = parse_size(&v)?;
                if sz < 4096 || !sz.is_power_of_two() {
                    return Err(format!(
                        "--chunk-size must be a power of 2 >= 4096 (got {sz})"
                    ));
                }
                cli.chunk_size = Some(sz);
            }
            "--exclude" => {
                let v = args.next().ok_or("--exclude requires a pattern")?;
                cli.excludes.push(v);
            }
            "--threads" => {
                let v = args.next().ok_or("--threads requires a number")?;
                let n = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --threads value: {v}"))?;
                cli.threads = n.max(1);
            }
            "--dry-run" => cli.dry_run = true,
            "--same-dataset-only" => cli.same_dataset_only = true,
            "--allow-hardlink-break" => cli.preserve_hardlinks = false,
            "--manifest" => {
                let v = args.next().ok_or("--manifest requires a path")?;
                cli.manifest = Some(PathBuf::from(v));
            }
            "--json" => cli.json = true,
            "-v" | "--verbose" => cli.verbose = true,
            "--allow-non-zfs" => cli.allow_non_zfs = true,
            "--" => {
                for rest in args.by_ref() {
                    cli.paths.push(PathBuf::from(rest));
                }
            }
            s if s.starts_with('-') => return Err(format!("unknown flag: {s}")),
            s => cli.paths.push(PathBuf::from(s)),
        }
    }

    if cli.cmd == Command::Scan {
        cli.dry_run = true;
    }

    if cli.cmd != Command::Verify && cli.paths.is_empty() {
        return Err("at least one <PATH> is required".to_string());
    }
    if cli.cmd == Command::Verify && cli.manifest.is_none() && cli.paths.is_empty() {
        return Err("verify requires --manifest <PATH> or a manifest path argument".to_string());
    }

    Ok(Some(cli))
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn print_pool_info(info: &zfs::PoolInfo, label: &str) {
    println!("Pool ({label}): {}", info.name);
    println!("  health:                {}", info.health);
    println!(
        "  space:                 {} alloc / {} free / {} total ({}%)",
        human_bytes(info.alloc),
        human_bytes(info.free),
        human_bytes(info.size),
        info.cap
    );
    println!("  feature@block_cloning: {}", info.block_cloning_feature);
    if let Some(k) = info.kernel_bclone_enabled {
        println!("  zfs_bclone_enabled:    {}", if k { "1" } else { "0" });
    }
    println!(
        "  bclone stats:          used={} saved={} ratio={}",
        human_bytes(info.bclone_used),
        human_bytes(info.bclone_saved),
        info.bclone_ratio
    );
}

fn print_report_json(
    pool_before: Option<&zfs::PoolInfo>,
    pool_after: Option<&zfs::PoolInfo>,
    chunk_size: u64,
    dry_run: bool,
    rep: &DedupReport,
) {
    let mut s = String::new();
    s.push('{');
    s.push_str(&format!("\"dry_run\":{dry_run},"));
    s.push_str(&format!("\"chunk_size\":{chunk_size},"));
    if let Some(p) = pool_before {
        s.push_str(&format!(
            "\"pool_before\":{{\"name\":\"{}\",\"health\":\"{}\",\"alloc\":{},\"free\":{},\"bclone_used\":{},\"bclone_saved\":{},\"bclone_ratio\":\"{}\",\"feature_block_cloning\":\"{}\"}},",
            json_escape(&p.name),
            json_escape(&p.health),
            p.alloc,
            p.free,
            p.bclone_used,
            p.bclone_saved,
            json_escape(&p.bclone_ratio),
            json_escape(&p.block_cloning_feature)
        ));
    }
    if let Some(p) = pool_after {
        s.push_str(&format!(
            "\"pool_after\":{{\"name\":\"{}\",\"health\":\"{}\",\"alloc\":{},\"free\":{},\"bclone_used\":{},\"bclone_saved\":{},\"bclone_ratio\":\"{}\"}},",
            json_escape(&p.name),
            json_escape(&p.health),
            p.alloc,
            p.free,
            p.bclone_used,
            p.bclone_saved,
            json_escape(&p.bclone_ratio)
        ));
    }
    s.push_str(&format!("\"files_scanned\":{},", rep.files_scanned));
    s.push_str(&format!("\"whole_file_groups\":{},", rep.whole_file_groups));
    s.push_str(&format!(
        "\"whole_file_dups_found\":{},",
        rep.whole_file_dups_found
    ));
    s.push_str(&format!(
        "\"whole_file_dups_deduped\":{},",
        rep.whole_file_dups_deduped
    ));
    s.push_str(&format!(
        "\"whole_file_bytes_potential\":{},",
        rep.whole_file_bytes_potential
    ));
    s.push_str(&format!(
        "\"whole_file_bytes_deduped\":{},",
        rep.whole_file_bytes_deduped
    ));
    s.push_str(&format!("\"block_files_deduped\":{},", rep.block_files_deduped));
    s.push_str(&format!("\"block_chunks_hashed\":{},", rep.block_chunks_hashed));
    s.push_str(&format!(
        "\"block_chunks_zero_skipped\":{},",
        rep.block_chunks_zero_skipped
    ));
    s.push_str(&format!(
        "\"block_chunks_dup_found\":{},",
        rep.block_chunks_dup_found
    ));
    s.push_str(&format!(
        "\"block_chunks_dup_deduped\":{},",
        rep.block_chunks_dup_deduped
    ));
    s.push_str(&format!(
        "\"block_bytes_potential\":{},",
        rep.block_bytes_potential
    ));
    s.push_str(&format!("\"block_bytes_deduped\":{},", rep.block_bytes_deduped));
    s.push_str(&format!("\"skipped_hardlinks\":{},", rep.skipped_hardlinks));
    s.push_str(&format!("\"skipped_changed\":{},", rep.skipped_changed));
    s.push_str(&format!("\"verify_mismatches\":{},", rep.verify_mismatches));
    s.push_str(&format!("\"errors\":{},", rep.errors));
    s.push_str("\"warnings\":[");
    for (i, w) in rep.warnings.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push('"');
        s.push_str(&json_escape(w));
        s.push('"');
    }
    s.push(']');
    s.push('}');
    println!("{s}");
}

fn run_main() -> Result<ExitCode, String> {
    let Some(cli) = parse_args()? else {
        return Ok(ExitCode::SUCCESS);
    };

    if cli.cmd == Command::Verify {
        let mpath = cli
            .manifest
            .as_deref()
            .or_else(|| cli.paths.first().map(|p| p.as_path()))
            .ok_or("missing manifest path")?;
        let (verified, mismatches) =
            verify_manifest(mpath, cli.threads).map_err(|e| format!("verify failed: {e}"))?;
        if cli.json {
            println!(
                "{{\"verified\":{verified},\"mismatches\":{}}}",
                mismatches.len()
            );
        } else {
            println!("Verified {verified} files against {}", mpath.display());
            for m in &mismatches {
                eprintln!("  FAIL: {m}");
            }
        }
        return Ok(if mismatches.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        });
    }

    // Discover ZFS pool & datasets unless explicitly bypassed.
    let mut pool_before: Option<zfs::PoolInfo> = None;
    let mut detected_recordsize: u64 = 128 * 1024;
    let mut snapshot_warnings = Vec::new();

    if !cli.allow_non_zfs {
        let datasets =
            zfs::list_datasets().map_err(|e| format!("failed to query ZFS datasets: {e}"))?;
        let mut target_pool: Option<String> = None;
        let mut max_rs: u64 = 0;

        for p in &cli.paths {
            let ds = zfs::dataset_for_path(&datasets, p).ok_or_else(|| {
                format!(
                    "path {} is not on a mounted ZFS dataset (use --allow-non-zfs only for testing)",
                    p.display()
                )
            })?;
            match &target_pool {
                None => target_pool = Some(ds.pool.clone()),
                Some(existing) if existing != &ds.pool => {
                    return Err(format!(
                        "all paths must reside on the same ZFS pool (got '{existing}' and '{}')",
                        ds.pool
                    ));
                }
                _ => {}
            }
            if ds.recordsize > max_rs {
                max_rs = ds.recordsize;
            }
            if ds.has_snapshots {
                snapshot_warnings.push(format!(
                    "dataset {} has {} snapshot(s); overwritten blocks remain allocated until snapshots are removed",
                    ds.name, ds.snapshot_count
                ));
            }
        }

        let pool_name = target_pool.ok_or("no ZFS pool found for target paths")?;
        let info = zfs::get_pool_info(&pool_name)
            .map_err(|e| format!("failed to inspect ZFS pool '{pool_name}': {e}"))?;

        if info.health != "ONLINE" {
            return Err(format!(
                "refusing to operate on pool '{pool_name}' with health '{}'",
                info.health
            ));
        }
        if !info.block_cloning_ready() && cli.cmd == Command::Run && !cli.dry_run {
            return Err(format!(
                "block_cloning is not enabled on pool '{pool_name}' (feature={}, kernel={:?})",
                info.block_cloning_feature, info.kernel_bclone_enabled
            ));
        }

        if max_rs >= 4096 {
            detected_recordsize = max_rs;
        }
        pool_before = Some(info);
    }

    if cli.cmd == Command::Status {
        if let Some(ref info) = pool_before {
            if cli.json {
                println!(
                    "{{\"pool\":\"{}\",\"health\":\"{}\",\"alloc\":{},\"free\":{},\"size\":{},\"cap\":{},\"feature_block_cloning\":\"{}\",\"bclone_used\":{},\"bclone_saved\":{},\"bclone_ratio\":\"{}\",\"ready\":{}}}",
                    json_escape(&info.name),
                    json_escape(&info.health),
                    info.alloc,
                    info.free,
                    info.size,
                    info.cap,
                    json_escape(&info.block_cloning_feature),
                    info.bclone_used,
                    info.bclone_saved,
                    json_escape(&info.bclone_ratio),
                    info.block_cloning_ready()
                );
            } else {
                print_pool_info(info, "current");
                for w in &snapshot_warnings {
                    println!("  note: {w}");
                }
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    let chunk_size = cli.chunk_size.unwrap_or(detected_recordsize);
    let min_size = cli.min_size.unwrap_or(chunk_size);

    let scan_res = scan_paths(
        &cli.paths,
        &ScanOptions {
            min_size,
            excludes: cli.excludes.clone(),
            one_file_system: cli.same_dataset_only,
        },
    );

    if let Some(ref mpath) = cli.manifest {
        write_manifest(&scan_res.entries, mpath, cli.threads)
            .map_err(|e| format!("failed to write manifest {}: {e}", mpath.display()))?;
    }

    let mut report = run_dedup(
        &scan_res.entries,
        &DedupOptions {
            mode: cli.mode,
            chunk_size,
            dry_run: cli.dry_run,
            preserve_hardlinks: cli.preserve_hardlinks,
            verbose: cli.verbose,
            threads: cli.threads,
        },
    );
    report.warnings.extend(snapshot_warnings);
    report.warnings.extend(scan_res.warnings);

    // Sync pool stats after a real run.
    let pool_after = if !cli.dry_run && !cli.allow_non_zfs {
        if let Some(ref before) = pool_before {
            let _ = std::process::Command::new("sync").status();
            zfs::get_pool_info(&before.name).ok()
        } else {
            None
        }
    } else {
        None
    };

    if cli.json {
        print_report_json(
            pool_before.as_ref(),
            pool_after.as_ref(),
            chunk_size,
            cli.dry_run,
            &report,
        );
    } else {
        let mode_label = match cli.mode {
            DedupMode::File => "file",
            DedupMode::Block => "block",
            DedupMode::Both => "both",
        };
        println!(
            "zfsdedup {} (mode={mode_label}, chunk_size={}, min_size={})",
            if cli.dry_run { "SCAN/DRY-RUN" } else { "RUN" },
            human_bytes(chunk_size),
            human_bytes(min_size)
        );
        if let Some(ref p) = pool_before {
            print_pool_info(p, "before");
        }
        println!("Summary:");
        println!(
            "  files scanned:        {} (eligible: {}, hardlink aliases: {}, skipped small: {})",
            scan_res.stats.files_seen,
            scan_res.stats.files_eligible,
            scan_res.stats.hardlink_aliases,
            scan_res.stats.files_skipped_small
        );
        println!(
            "  whole-file dupes:     {} found ({}), {} deduped ({})",
            report.whole_file_dups_found,
            human_bytes(report.whole_file_bytes_potential),
            report.whole_file_dups_deduped,
            human_bytes(report.whole_file_bytes_deduped)
        );
        println!(
            "  block chunks:         {} hashed, {} zero-skipped, {} dup found ({}), {} deduped ({})",
            report.block_chunks_hashed,
            report.block_chunks_zero_skipped,
            report.block_chunks_dup_found,
            human_bytes(report.block_bytes_potential),
            report.block_chunks_dup_deduped,
            human_bytes(report.block_bytes_deduped)
        );
        println!(
            "  safety counters:      skipped_hardlinks={}, skipped_changed={}, verify_mismatches={}, errors={}",
            report.skipped_hardlinks,
            report.skipped_changed,
            report.verify_mismatches,
            report.errors
        );
        if let Some(ref p) = pool_after {
            print_pool_info(p, "after");
        }
        if cli.verbose || cli.dry_run {
            for a in &report.actions {
                println!("  {a}");
            }
        }
        for w in &report.warnings {
            eprintln!("  WARN: {w}");
        }
    }

    if report.errors > 0 || report.verify_mismatches > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn main() -> ExitCode {
    match run_main() {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}
