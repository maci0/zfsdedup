//! Core offline deduplication engine for OpenZFS using Block Cloning (BRT).
//!
//! Performance architecture:
//! - Fast 128-bit folded mul-mix hash (`fast_hash128`) for candidate discovery (~15-30+ GB/s/core).
//! - Parallel worker pool (`std::thread::scope`) for sample, whole-file, and block chunk hashing.
//! - `SEEK_DATA` / `SEEK_HOLE` sparse extent skipping to avoid reading zero holes.
//! - Batched 1 MiB sequential I/O with `posix_fadvise(POSIX_FADV_SEQUENTIAL)`.
//! - Coalesced `copy_file_range(2)` calls when rebuilding files in block mode.
//!
//! Safety guarantees (unchanged):
//! 1. Mandatory byte-for-byte verification (`pread`) before every clone (never trusts hashes alone).
//! 2. Crash-safe atomic replacement via same-directory temp file + fsync + rename + dir fsync.
//! 3. Concurrent modification detection: verifies (dev, ino, size, mtime, ctime) before and after.
//! 4. Preserves POSIX permissions (including setuid/setgid/sticky), uid/gid, xattrs, and timestamps.
//! 5. Skips renaming hardlinked files (nlink > 1) by default to preserve hardlink topology.
//! 6. Skips all-zero chunks in block-level mode so sparse files remain sparse.

use crate::hash::{
    fast_hash128, fast_hash128_nonzero, is_all_zero, FastBuildHasher, FastHash, FastHasher, Sha256,
};
use crate::scanner::{FileEntry, TEMP_FILE_PREFIX};
use crate::sys::{
    atomic_rename, copy_range_exact, data_extents, fadvise_sequential, fstat_file, fsync_dir,
    lstat_path, preserve_metadata, FileStat,
};
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
const IO_BUF_SIZE: usize = 512 * 1024; // 512 KiB L2-friendly reusable buffer per worker

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DedupMode {
    File,
    Block,
    Both,
}

#[derive(Clone, Debug)]
pub struct DedupOptions {
    pub mode: DedupMode,
    pub chunk_size: u64,
    pub dry_run: bool,
    pub preserve_hardlinks: bool,
    pub verbose: bool,
    pub threads: usize,
}

#[derive(Clone, Debug, Default)]
pub struct DedupReport {
    pub files_scanned: u64,
    pub whole_file_groups: u64,
    pub whole_file_dups_found: u64,
    pub whole_file_dups_deduped: u64,
    pub whole_file_bytes_deduped: u64,
    pub whole_file_bytes_potential: u64,
    pub block_files_deduped: u64,
    pub block_chunks_hashed: u64,
    pub block_chunks_zero_skipped: u64,
    pub block_chunks_dup_found: u64,
    pub block_chunks_dup_deduped: u64,
    pub block_bytes_potential: u64,
    pub block_bytes_deduped: u64,
    pub skipped_hardlinks: u64,
    pub skipped_changed: u64,
    pub verify_mismatches: u64,
    pub errors: u64,
    pub warnings: Vec<String>,
    pub actions: Vec<String>,
}

/// RAII guard that removes a temp file if not explicitly committed via `commit()`.
struct TempFileGuard {
    path: PathBuf,
    committed: bool,
}

impl TempFileGuard {
    fn new(dir: &Path) -> io::Result<(Self, File)> {
        let pid = std::process::id();
        for _ in 0..100 {
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("{TEMP_FILE_PREFIX}{pid}.{seq}"));
            match OpenOptions::new()
                .write(true)
                .read(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => {
                    return Ok((
                        Self {
                            path,
                            committed: false,
                        },
                        file,
                    ));
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create unique temp file",
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn default_threads(requested: usize) -> usize {
    if requested > 0 {
        return requested;
    }
    std::thread::available_parallelism()
        .map(|n| n.get().min(32))
        .unwrap_or(4)
        .max(1)
}

/// Parallel map over `items` using a bounded `std::thread::scope` worker pool
/// where each worker gets a reusable state value initialized once (e.g. a scratch buffer)
/// and collects results in a thread-local Vec (eliminating per-item mutex allocations).
fn par_map_with<T, S, R, Init, F>(items: &[T], threads: usize, init: Init, f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    Init: Fn() -> S + Sync,
    F: Fn(&mut S, &T) -> R + Sync,
{
    let n = items.len();
    if n == 0 {
        return Vec::new();
    }
    let workers = threads.clamp(1, n);
    if workers == 1 {
        let mut st = init();
        return items.iter().map(|it| f(&mut st, it)).collect();
    }

    let next_idx = AtomicUsize::new(0);
    let mut shards: Vec<Vec<(usize, R)>> = Vec::with_capacity(workers);

    std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            handles.push(s.spawn(|| {
                let mut st = init();
                let mut local = Vec::new();
                loop {
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    if i >= n {
                        break;
                    }
                    local.push((i, f(&mut st, &items[i])));
                }
                local
            }));
        }
        for h in handles {
            shards.push(h.join().unwrap());
        }
    });

    let mut ordered: Vec<Option<R>> = (0..n).map(|_| None).collect();
    for shard in shards {
        for (i, val) in shard {
            ordered[i] = Some(val);
        }
    }
    ordered.into_iter().map(|o| o.unwrap()).collect()
}

fn par_map<T, R, F>(items: &[T], threads: usize, f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    par_map_with(items, threads, || (), |_, item| f(item))
}

pub fn run_dedup(entries: &[FileEntry], opts: &DedupOptions) -> DedupReport {
    let mut report = DedupReport {
        files_scanned: entries.len() as u64,
        ..Default::default()
    };

    let threads = default_threads(opts.threads);
    let mut whole_file_deduped_indices: HashSet<usize> = HashSet::new();

    if opts.mode == DedupMode::File || opts.mode == DedupMode::Both {
        run_whole_file_phase(
            entries,
            opts,
            threads,
            &mut report,
            &mut whole_file_deduped_indices,
        );
    }

    if opts.mode == DedupMode::Block || opts.mode == DedupMode::Both {
        run_block_phase(
            entries,
            opts,
            threads,
            &mut report,
            &whole_file_deduped_indices,
        );
    }

    report
}

fn run_whole_file_phase(
    entries: &[FileEntry],
    opts: &DedupOptions,
    threads: usize,
    report: &mut DedupReport,
    deduped_indices: &mut HashSet<usize>,
) {
    // 1. Group by exact file size using FastBuildHasher.
    let mut by_size: HashMap<u64, Vec<usize>, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(entries.len(), FastBuildHasher);
    for (idx, e) in entries.iter().enumerate() {
        if e.stat.size == 0 {
            continue;
        }
        by_size.entry(e.stat.size).or_default().push(idx);
    }

    // Collect all indices that belong to a size collision so we sample-hash them in parallel.
    let mut sample_candidates: Vec<(usize, u64)> = Vec::new();
    for (&size, group) in &by_size {
        if group.len() >= 2 {
            for &idx in group {
                sample_candidates.push((idx, size));
            }
        }
    }
    sample_candidates.sort_by_key(|&(idx, _)| idx);

    if sample_candidates.is_empty() {
        return;
    }

    // 2. Parallel fast 3x4 KiB sample hash.
    let sample_results = par_map(&sample_candidates, threads, |&(idx, size)| {
        (idx, size, sample_fast_hash(&entries[idx].path, size))
    });

    let mut by_sample: HashMap<(u64, FastHash), Vec<usize>, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(sample_candidates.len(), FastBuildHasher);
    for (idx, size, res) in sample_results {
        match res {
            Ok(h) => by_sample.entry((size, h)).or_default().push(idx),
            Err(e) => {
                report.warnings.push(format!(
                    "sample hash failed for {}: {e}",
                    entries[idx].path.display()
                ));
                report.errors += 1;
            }
        }
    }

    // Collect sample-hash collision candidates for parallel full-file fast hashing.
    let mut full_candidates: Vec<(usize, u64)> = Vec::new();
    for ((size, _), idxs) in by_sample {
        if idxs.len() >= 2 {
            for idx in idxs {
                full_candidates.push((idx, size));
            }
        }
    }
    full_candidates.sort_by_key(|&(idx, _)| idx);

    // 3. Parallel full-file fast_hash128 with reusable per-worker buffer.
    let full_results = par_map_with(
        &full_candidates,
        threads,
        || vec![0u8; IO_BUF_SIZE],
        |buf, &(idx, size)| (idx, size, full_file_fast_hash_buf(&entries[idx].path, buf)),
    );

    let mut by_full: HashMap<(u64, FastHash), Vec<usize>, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(full_candidates.len(), FastBuildHasher);
    for (idx, size, res) in full_results {
        match res {
            Ok(h) => by_full.entry((size, h)).or_default().push(idx),
            Err(e) => {
                report.warnings.push(format!(
                    "hash failed for {}: {e}",
                    entries[idx].path.display()
                ));
                report.errors += 1;
            }
        }
    }

    // 4. For each duplicate group, pick canonical and clone duplicates.
    let mut hash_groups: Vec<(u64, Vec<usize>)> = by_full
        .into_iter()
        .filter(|(_, v)| v.len() >= 2)
        .map(|((size, _), mut v)| {
            v.sort_unstable();
            (size, v)
        })
        .collect();
    hash_groups.sort_by_key(|(_, v)| v[0]);

    for (size, dup_group) in hash_groups {
        report.whole_file_groups += 1;
        let canon_idx = dup_group[0];
        let canon = &entries[canon_idx];

        for &tgt_idx in &dup_group[1..] {
            let tgt = &entries[tgt_idx];
            report.whole_file_dups_found += 1;
            report.whole_file_bytes_potential =
                report.whole_file_bytes_potential.saturating_add(size);

            if opts.preserve_hardlinks && tgt.stat.nlink > 1 {
                report.skipped_hardlinks += 1;
                report.warnings.push(format!(
                    "skipping hardlinked file (nlink={}): {}",
                    tgt.stat.nlink,
                    tgt.path.display()
                ));
                continue;
            }

            if opts.dry_run {
                report.actions.push(format!(
                    "[dry-run] clone-file {} -> {} ({size} bytes)",
                    canon.path.display(),
                    tgt.path.display()
                ));
                deduped_indices.insert(tgt_idx);
                continue;
            }

            match clone_whole_file_atomic(canon, tgt) {
                Ok(CloneOutcome::Deduped(warnings)) => {
                    report.whole_file_dups_deduped += 1;
                    report.whole_file_bytes_deduped =
                        report.whole_file_bytes_deduped.saturating_add(size);
                    report.warnings.extend(warnings);
                    deduped_indices.insert(tgt_idx);
                    if opts.verbose {
                        report.actions.push(format!(
                            "clone-file {} -> {} ({size} bytes)",
                            canon.path.display(),
                            tgt.path.display()
                        ));
                    }
                }
                Ok(CloneOutcome::SkippedChanged(msg)) => {
                    report.skipped_changed += 1;
                    report.warnings.push(msg);
                }
                Ok(CloneOutcome::VerifyMismatch(msg)) => {
                    report.verify_mismatches += 1;
                    report.warnings.push(msg);
                }
                Err(e) => {
                    report.errors += 1;
                    report.warnings.push(format!(
                        "clone-file failed {} -> {}: {e}",
                        canon.path.display(),
                        tgt.path.display()
                    ));
                }
            }
        }
    }
}

enum CloneOutcome {
    Deduped(Vec<String>),
    SkippedChanged(String),
    VerifyMismatch(String),
}

fn clone_whole_file_atomic(canon: &FileEntry, tgt: &FileEntry) -> io::Result<CloneOutcome> {
    let src_file = File::open(&canon.path)?;
    let tgt_file = File::open(&tgt.path)?;
    fadvise_sequential(&src_file);
    fadvise_sequential(&tgt_file);

    let src_stat_now = fstat_file(&src_file)?;
    if !canon.stat.same_version(&src_stat_now) {
        return Ok(CloneOutcome::SkippedChanged(format!(
            "canonical file changed during run, skipping: {}",
            canon.path.display()
        )));
    }
    let tgt_stat_now = fstat_file(&tgt_file)?;
    if !tgt.stat.same_version(&tgt_stat_now) {
        return Ok(CloneOutcome::SkippedChanged(format!(
            "target file changed during run, skipping: {}",
            tgt.path.display()
        )));
    }
    if src_stat_now.size != tgt_stat_now.size {
        return Ok(CloneOutcome::VerifyMismatch(format!(
            "size mismatch {} ({}) vs {} ({})",
            canon.path.display(),
            src_stat_now.size,
            tgt.path.display(),
            tgt_stat_now.size
        )));
    }

    // Mandatory byte-for-byte verification before replacing anything.
    if !verify_equal_range(&src_file, 0, &tgt_file, 0, src_stat_now.size)? {
        return Ok(CloneOutcome::VerifyMismatch(format!(
            "BYTE MISMATCH (hash collision prevented!): {} vs {}",
            canon.path.display(),
            tgt.path.display()
        )));
    }

    let parent = tgt.path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "target file has no parent dir")
    })?;
    let (mut tmp_guard, tmp_file) = TempFileGuard::new(parent)?;

    copy_range_exact(&src_file, 0, &tmp_file, 0, src_stat_now.size)?;
    tmp_file.set_len(src_stat_now.size)?;

    let warnings = preserve_metadata(&tgt_file, &tgt_stat_now, &tmp_file)?;
    tmp_file.sync_all()?;

    // Re-verify both files have not changed on disk before atomic rename.
    let tgt_stat_path = lstat_path(&tgt.path)?;
    if !tgt_stat_now.same_version(&tgt_stat_path) {
        return Ok(CloneOutcome::SkippedChanged(format!(
            "target file modified concurrently before rename, aborting: {}",
            tgt.path.display()
        )));
    }
    let src_stat_after = fstat_file(&src_file)?;
    if !src_stat_now.same_version(&src_stat_after) {
        return Ok(CloneOutcome::SkippedChanged(format!(
            "canonical file modified concurrently before rename, aborting: {}",
            canon.path.display()
        )));
    }

    atomic_rename(tmp_guard.path(), &tgt.path)?;
    tmp_guard.commit();
    let _ = fsync_dir(parent);

    Ok(CloneOutcome::Deduped(warnings))
}

#[derive(Clone, Copy, Debug)]
struct ChunkLoc {
    file_idx: usize,
    offset: u64,
}

#[derive(Clone, Copy, Debug)]
struct ChunkMatch {
    offset: u64,
    len: u64,
    src_file_idx: usize,
    src_offset: u64,
}

struct FileBlockScan {
    file_idx: usize,
    chunks: Vec<(u64, FastHash)>,
    zero_skipped: u64,
    error: Option<String>,
}

/// Scans a single file in parallel using `SEEK_DATA`/`SEEK_HOLE` to skip sparse holes
/// and batched L2-friendly `pread` reads hashed with single-pass `fast_hash128_nonzero`.
fn scan_file_blocks(
    file_idx: usize,
    entry: &FileEntry,
    chunk_size: u64,
    buf: &mut [u8],
) -> FileBlockScan {
    let f = match File::open(&entry.path) {
        Ok(f) => f,
        Err(e) => {
            return FileBlockScan {
                file_idx,
                chunks: Vec::new(),
                zero_skipped: 0,
                error: Some(format!("cannot open {} for block scan: {e}", entry.path.display())),
            };
        }
    };
    fadvise_sequential(&f);

    let full_chunk_end = (entry.stat.size / chunk_size) * chunk_size;
    let total_chunks = full_chunk_end / chunk_size;
    if total_chunks == 0 {
        return FileBlockScan {
            file_idx,
            chunks: Vec::new(),
            zero_skipped: 0,
            error: None,
        };
    }

    let extents = data_extents(&f, 0, full_chunk_end);
    // Build sorted list of chunk-aligned offsets that overlap allocated data extents.
    let mut active_ranges: Vec<(u64, u64)> = Vec::new();
    for (ds, de) in extents {
        let aligned_start = (ds / chunk_size) * chunk_size;
        let aligned_end = de.div_ceil(chunk_size) * chunk_size;
        let end = aligned_end.min(full_chunk_end);
        if end <= aligned_start {
            continue;
        }
        if let Some(last) = active_ranges.last_mut() {
            if aligned_start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        active_ranges.push((aligned_start, end));
    }

    let active_chunks: u64 = active_ranges
        .iter()
        .map(|(s, e)| (e - s) / chunk_size)
        .sum();
    let mut zero_skipped = total_chunks.saturating_sub(active_chunks);
    let mut chunks = Vec::with_capacity(active_chunks as usize);

    let batch_bytes = buf.len() as u64;

    for (range_start, range_end) in active_ranges {
        let mut off = range_start;
        while off < range_end {
            let read_len = (range_end - off).min(batch_bytes) as usize;
            if let Err(e) = f.read_exact_at(&mut buf[..read_len], off) {
                return FileBlockScan {
                    file_idx,
                    chunks,
                    zero_skipped,
                    error: Some(format!(
                        "read error in {} at offset {off}: {e}",
                        entry.path.display()
                    )),
                };
            }
            let cs = chunk_size as usize;
            let mut rel = 0usize;
            while rel + cs <= read_len {
                let slice = &buf[rel..rel + cs];
                match fast_hash128_nonzero(slice) {
                    None => zero_skipped += 1,
                    Some(h) => chunks.push((off + rel as u64, h)),
                }
                rel += cs;
            }
            off += read_len as u64;
        }
    }

    FileBlockScan {
        file_idx,
        chunks,
        zero_skipped,
        error: None,
    }
}

fn run_block_phase(
    entries: &[FileEntry],
    opts: &DedupOptions,
    threads: usize,
    report: &mut DedupReport,
    skip_whole_deduped: &HashSet<usize>,
) {
    let chunk_size = opts.chunk_size;
    if chunk_size == 0 {
        return;
    }

    let targets: Vec<usize> = (0..entries.len())
        .filter(|&i| entries[i].stat.size >= chunk_size && !skip_whole_deduped.contains(&i))
        .collect();

    if targets.is_empty() {
        return;
    }

    // 1. Parallel chunk scanning & fast hashing across worker threads with reusable buffers.
    let batch_bytes = ((IO_BUF_SIZE as u64 / chunk_size).max(1) * chunk_size) as usize;
    let scans = par_map_with(
        &targets,
        threads,
        || vec![0u8; batch_bytes],
        |buf, &file_idx| scan_file_blocks(file_idx, &entries[file_idx], chunk_size, buf),
    );

    // 2. Merge chunk hashes deterministically in sorted file order.
    // Pre-size index and use FastBuildHasher (FastHash is already uniformly mixed 128-bit).
    let total_hashed_chunks: usize = scans.iter().map(|s| s.chunks.len()).sum();
    let mut index: HashMap<FastHash, ChunkLoc, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(total_hashed_chunks, FastBuildHasher);
    let mut live_stats: Vec<FileStat> = entries.iter().map(|e| e.stat.clone()).collect();

    for scan in scans {
        report.block_chunks_zero_skipped += scan.zero_skipped;
        if let Some(err) = scan.error {
            report.errors += 1;
            report.warnings.push(err);
            continue;
        }

        let file_idx = scan.file_idx;
        let entry = &entries[file_idx];
        let mut matches: Vec<ChunkMatch> = Vec::new();

        for (offset, hash) in scan.chunks {
            report.block_chunks_hashed += 1;
            if let Some(canon_loc) = index.get(&hash).copied() {
                if canon_loc.file_idx == file_idx && canon_loc.offset == offset {
                    continue;
                }
                matches.push(ChunkMatch {
                    offset,
                    len: chunk_size,
                    src_file_idx: canon_loc.file_idx,
                    src_offset: canon_loc.offset,
                });
            } else {
                index.insert(hash, ChunkLoc { file_idx, offset });
            }
        }

        if matches.is_empty() {
            continue;
        }

        report.block_chunks_dup_found += matches.len() as u64;
        let potential_bytes: u64 = matches.iter().map(|m| m.len).sum();
        report.block_bytes_potential = report.block_bytes_potential.saturating_add(potential_bytes);

        if opts.preserve_hardlinks && entry.stat.nlink > 1 {
            report.skipped_hardlinks += 1;
            report.warnings.push(format!(
                "skipping hardlinked file in block phase (nlink={}): {}",
                entry.stat.nlink,
                entry.path.display()
            ));
            continue;
        }

        if opts.dry_run {
            report.actions.push(format!(
                "[dry-run] clone-blocks {} ({} chunks, {} bytes)",
                entry.path.display(),
                matches.len(),
                potential_bytes
            ));
            continue;
        }

        match clone_blocks_atomic(entries, &live_stats, file_idx, &matches, opts.verbose) {
            Ok(BlockOutcome::Deduped {
                chunks,
                bytes,
                mismatches,
                warnings,
                action,
                new_stat,
            }) => {
                live_stats[file_idx] = new_stat;
                report.block_files_deduped += 1;
                report.block_chunks_dup_deduped += chunks;
                report.block_bytes_deduped = report.block_bytes_deduped.saturating_add(bytes);
                report.verify_mismatches += mismatches;
                report.warnings.extend(warnings);
                if let Some(a) = action {
                    report.actions.push(a);
                }
            }
            Ok(BlockOutcome::NoVerifiedMatches {
                mismatches,
                warnings,
            }) => {
                report.verify_mismatches += mismatches;
                report.warnings.extend(warnings);
            }
            Ok(BlockOutcome::SkippedChanged(msg)) => {
                report.skipped_changed += 1;
                report.warnings.push(msg);
            }
            Err(e) => {
                report.errors += 1;
                report.warnings.push(format!(
                    "clone-blocks failed for {}: {e}",
                    entry.path.display()
                ));
            }
        }
    }
}

enum BlockOutcome {
    Deduped {
        chunks: u64,
        bytes: u64,
        mismatches: u64,
        warnings: Vec<String>,
        action: Option<String>,
        new_stat: FileStat,
    },
    NoVerifiedMatches {
        mismatches: u64,
        warnings: Vec<String>,
    },
    SkippedChanged(String),
}

fn clone_blocks_atomic(
    entries: &[FileEntry],
    live_stats: &[FileStat],
    tgt_idx: usize,
    matches: &[ChunkMatch],
    verbose: bool,
) -> io::Result<BlockOutcome> {
    let tgt = &entries[tgt_idx];
    let tgt_expected = &live_stats[tgt_idx];
    let tgt_file = File::open(&tgt.path)?;
    fadvise_sequential(&tgt_file);
    let tgt_stat_now = fstat_file(&tgt_file)?;
    if !tgt_expected.same_version(&tgt_stat_now) {
        return Ok(BlockOutcome::SkippedChanged(format!(
            "target file changed during block scan, skipping: {}",
            tgt.path.display()
        )));
    }

    // Open canonical source files once and verify every single chunk byte-for-byte
    // using a reusable pair of scratch buffers (avoids per-chunk heap allocations).
    let mut src_files: HashMap<usize, (File, FileStat), FastBuildHasher> =
        HashMap::with_hasher(FastBuildHasher);
    let mut verified_list: Vec<ChunkMatch> = Vec::with_capacity(matches.len());
    let mut mismatches: u64 = 0;
    let mut warnings = Vec::new();
    let mut verify_buf_a = vec![0u8; IO_BUF_SIZE];
    let mut verify_buf_b = vec![0u8; IO_BUF_SIZE];

    for &m in matches {
        if m.src_file_idx == tgt_idx {
            if verify_equal_range_bufs(
                &tgt_file,
                m.src_offset,
                &tgt_file,
                m.offset,
                m.len,
                &mut verify_buf_a,
                &mut verify_buf_b,
            )? {
                verified_list.push(m);
            } else {
                mismatches += 1;
                warnings.push(format!(
                    "BYTE MISMATCH (self-chunk) in {} offsets {} vs {}",
                    tgt.path.display(),
                    m.src_offset,
                    m.offset
                ));
            }
            continue;
        }

        if let std::collections::hash_map::Entry::Vacant(vac) = src_files.entry(m.src_file_idx) {
            let src_entry = &entries[m.src_file_idx];
            let sf = match File::open(&src_entry.path) {
                Ok(f) => f,
                Err(e) => {
                    warnings.push(format!(
                        "cannot open canonical {}: {e}",
                        src_entry.path.display()
                    ));
                    continue;
                }
            };
            fadvise_sequential(&sf);
            let ss = fstat_file(&sf)?;
            if !live_stats[m.src_file_idx].same_version(&ss) {
                warnings.push(format!(
                    "canonical {} changed, skipping chunks referencing it",
                    src_entry.path.display()
                ));
                continue;
            }
            vac.insert((sf, ss));
        }

        let Some((sf, _)) = src_files.get(&m.src_file_idx) else {
            continue;
        };
        if verify_equal_range_bufs(
            sf,
            m.src_offset,
            &tgt_file,
            m.offset,
            m.len,
            &mut verify_buf_a,
            &mut verify_buf_b,
        )? {
            verified_list.push(m);
        } else {
            mismatches += 1;
            warnings.push(format!(
                "BYTE MISMATCH (chunk) {}@{} vs {}@{}",
                entries[m.src_file_idx].path.display(),
                m.src_offset,
                tgt.path.display(),
                m.offset
            ));
        }
    }

    if verified_list.is_empty() {
        return Ok(BlockOutcome::NoVerifiedMatches {
            mismatches,
            warnings,
        });
    }

    let chunks = verified_list.len() as u64;
    let bytes: u64 = verified_list.iter().map(|m| m.len).sum();

    // Sort and coalesce contiguous verified runs from the same canonical source
    // into a single large `copy_file_range(2)` syscall.
    verified_list.sort_by_key(|m| m.offset);
    let mut coalesced: Vec<ChunkMatch> = Vec::with_capacity(verified_list.len());
    for m in verified_list {
        if let Some(last) = coalesced.last_mut() {
            if last.src_file_idx == m.src_file_idx
                && last.offset + last.len == m.offset
                && last.src_offset + last.len == m.src_offset
            {
                last.len += m.len;
                continue;
            }
        }
        coalesced.push(m);
    }

    let parent = tgt.path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "target file has no parent dir")
    })?;
    let (mut tmp_guard, tmp_file) = TempFileGuard::new(parent)?;
    let size = tgt_stat_now.size;

    // Rebuild the file into `tmp_file`, reusing `verify_buf_a` as our zero-check buffer.
    let mut cursor: u64 = 0;

    for m in &coalesced {
        if m.offset > cursor {
            copy_preserving_holes(&tgt_file, &tmp_file, cursor, m.offset - cursor, &mut verify_buf_a)?;
        }
        let src_ref = if m.src_file_idx == tgt_idx {
            &tgt_file
        } else {
            &src_files[&m.src_file_idx].0
        };
        copy_range_exact(src_ref, m.src_offset as i64, &tmp_file, m.offset as i64, m.len)?;
        cursor = m.offset + m.len;
    }

    if cursor < size {
        copy_preserving_holes(&tgt_file, &tmp_file, cursor, size - cursor, &mut verify_buf_a)?;
    }

    tmp_file.set_len(size)?;
    let meta_warnings = preserve_metadata(&tgt_file, &tgt_stat_now, &tmp_file)?;
    warnings.extend(meta_warnings);
    tmp_file.sync_all()?;

    // Re-check target and all canonicals have not changed on disk before rename.
    let tgt_stat_path = lstat_path(&tgt.path)?;
    if !tgt_stat_now.same_version(&tgt_stat_path) {
        return Ok(BlockOutcome::SkippedChanged(format!(
            "target file modified concurrently before rename, aborting: {}",
            tgt.path.display()
        )));
    }
    for (src_idx, (sf, ss)) in &src_files {
        let now = fstat_file(sf)?;
        if !ss.same_version(&now) {
            return Ok(BlockOutcome::SkippedChanged(format!(
                "canonical {} modified concurrently before rename, aborting {}",
                entries[*src_idx].path.display(),
                tgt.path.display()
            )));
        }
    }

    atomic_rename(tmp_guard.path(), &tgt.path)?;
    tmp_guard.commit();
    let _ = fsync_dir(parent);
    let new_stat = fstat_file(&tmp_file)?;

    let action = if verbose {
        Some(format!(
            "clone-blocks {} ({chunks} chunks, {bytes} bytes)",
            tgt.path.display()
        ))
    } else {
        None
    };

    Ok(BlockOutcome::Deduped {
        chunks,
        bytes,
        mismatches,
        warnings,
        action,
        new_stat,
    })
}

/// Copies `[start, start + len)` from `src` to `dst`, using `SEEK_DATA`/`SEEK_HOLE`
/// and coalesced `copy_file_range` calls so sparse holes remain unallocated and zero-read.
fn copy_preserving_holes(
    src: &File,
    dst: &File,
    start: u64,
    len: u64,
    buf: &mut [u8],
) -> io::Result<()> {
    let end = start + len;
    for (ds, de) in data_extents(src, start, end) {
        let mut pos = ds;
        let mut run_start: Option<u64> = None;
        while pos < de {
            let n = (de - pos).min(buf.len() as u64) as usize;
            src.read_exact_at(&mut buf[..n], pos)?;
            if is_all_zero(&buf[..n]) {
                if let Some(rs) = run_start.take() {
                    copy_range_exact(src, rs as i64, dst, rs as i64, pos - rs)?;
                }
            } else if run_start.is_none() {
                run_start = Some(pos);
            }
            pos += n as u64;
        }
        if let Some(rs) = run_start {
            copy_range_exact(src, rs as i64, dst, rs as i64, de - rs)?;
        }
    }
    Ok(())
}

/// Fast 128-bit sample hash of first 4 KiB + middle 4 KiB + last 4 KiB.
fn sample_fast_hash(path: &Path, size: u64) -> io::Result<FastHash> {
    let f = File::open(path)?;
    let sample_len: usize = 4096;

    if size <= (sample_len as u64) * 3 {
        let mut buf = vec![0u8; size as usize];
        f.read_exact_at(&mut buf, 0)?;
        return Ok(fast_hash128(&buf));
    }

    let mut combined = [0u8; 4096 * 3];
    let offsets = [0u64, size / 2 - (sample_len as u64) / 2, size - sample_len as u64];
    for (i, &off) in offsets.iter().enumerate() {
        f.read_exact_at(&mut combined[i * sample_len..(i + 1) * sample_len], off)?;
    }
    Ok(fast_hash128(&combined))
}

fn full_file_fast_hash_buf(path: &Path, buf: &mut [u8]) -> io::Result<FastHash> {
    let mut f = File::open(path)?;
    fadvise_sequential(&f);
    let mut h = FastHasher::new();
    loop {
        let n = f.read(buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize())
}

fn full_file_sha256_buf(path: &Path, buf: &mut [u8]) -> io::Result<crate::hash::Digest> {
    let mut f = File::open(path)?;
    fadvise_sequential(&f);
    let mut h = Sha256::new();
    loop {
        let n = f.read(buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize())
}

/// Mandatory byte-for-byte comparison of two file ranges using `pread` and caller-provided buffers.
/// Safe even when `a` and `b` refer to the same file descriptor (self-chunk dedup).
fn verify_equal_range_bufs(
    a: &File,
    mut a_off: u64,
    b: &File,
    mut b_off: u64,
    mut remaining: u64,
    buf_a: &mut [u8],
    buf_b: &mut [u8],
) -> io::Result<bool> {
    let cap = buf_a.len().min(buf_b.len()).max(1) as u64;
    while remaining > 0 {
        let n = remaining.min(cap) as usize;
        a.read_exact_at(&mut buf_a[..n], a_off)?;
        b.read_exact_at(&mut buf_b[..n], b_off)?;
        if buf_a[..n] != buf_b[..n] {
            return Ok(false);
        }
        a_off += n as u64;
        b_off += n as u64;
        remaining -= n as u64;
    }
    Ok(true)
}

fn verify_equal_range(
    a: &File,
    a_off: u64,
    b: &File,
    b_off: u64,
    remaining: u64,
) -> io::Result<bool> {
    let buf_len = IO_BUF_SIZE.min(remaining.max(1) as usize);
    let mut buf_a = vec![0u8; buf_len];
    let mut buf_b = vec![0u8; buf_len];
    verify_equal_range_bufs(a, a_off, b, b_off, remaining, &mut buf_a, &mut buf_b)
}

/// Writes a SHA-256 manifest (`<sha256>  <size>  <path>`) in parallel using SHA-NI + reusable buffers.
pub fn write_manifest(
    entries: &[FileEntry],
    manifest_path: &Path,
    threads: usize,
) -> io::Result<()> {
    let t = default_threads(threads);
    let results = par_map_with(
        entries,
        t,
        || vec![0u8; IO_BUF_SIZE],
        |buf, e| full_file_sha256_buf(&e.path, buf),
    );
    let mut out = std::io::BufWriter::new(File::create(manifest_path)?);
    for (e, res) in entries.iter().zip(results) {
        let d = res?;
        writeln!(out, "{}  {}  {}", d, e.stat.size, e.path.display())?;
    }
    out.flush()
}

/// Verifies every line in a manifest written by `write_manifest` in parallel.
pub fn verify_manifest(manifest_path: &Path, threads: usize) -> io::Result<(u64, Vec<String>)> {
    let content = std::fs::read_to_string(manifest_path)?;
    let lines: Vec<&str> = content.lines().filter(|l| !l.is_empty()).collect();
    let t = default_threads(threads);

    let results = par_map_with(
        &lines,
        t,
        || vec![0u8; IO_BUF_SIZE],
        |buf, &line| {
            let mut parts = line.splitn(3, "  ");
            let (Some(expected_hash), Some(expected_size), Some(path_str)) =
                (parts.next(), parts.next(), parts.next())
            else {
                return Err(format!("malformed manifest line: {line}"));
            };
            let path = Path::new(path_str);
            let expected_size = expected_size.parse::<u64>().unwrap_or(u64::MAX);
            match lstat_path(path) {
                Ok(st) if st.size != expected_size => {
                    return Err(format!(
                        "SIZE MISMATCH {path_str}: expected {expected_size}, got {}",
                        st.size
                    ));
                }
                Err(e) => {
                    return Err(format!("MISSING/UNREADABLE {path_str}: {e}"));
                }
                _ => {}
            }
            match full_file_sha256_buf(path, buf) {
                Ok(actual) if actual.to_hex() == expected_hash => Ok(()),
                Ok(actual) => Err(format!(
                    "HASH MISMATCH {path_str}: expected {expected_hash}, got {}",
                    actual
                )),
                Err(e) => Err(format!("READ ERROR {path_str}: {e}")),
            }
        },
    );

    let mut verified = 0u64;
    let mut mismatches = Vec::new();
    for r in results {
        match r {
            Ok(()) => verified += 1,
            Err(m) => mismatches.push(m),
        }
    }

    Ok((verified, mismatches))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::{scan_paths, ScanOptions};

    #[test]
    fn test_whole_file_and_block_dedup_local() {
        let dir = std::env::temp_dir().join(format!("zfsdedup_unit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let a = dir.join("a.bin");
        let b = dir.join("b.bin");
        let c = dir.join("c.bin");
        let pattern: Vec<u8> = (0..(256 * 1024)).map(|i| (i * 31 % 251) as u8).collect();
        std::fs::write(&a, &pattern).unwrap();
        std::fs::write(&b, &pattern).unwrap();

        let mut c_data = pattern[..128 * 1024].to_vec();
        c_data.extend((0..(128 * 1024)).map(|i| (i * 17 % 251) as u8));
        std::fs::write(&c, &c_data).unwrap();

        let scan = scan_paths(
            std::slice::from_ref(&dir),
            &ScanOptions {
                min_size: 4096,
                excludes: vec![],
                one_file_system: false,
            },
        );
        let manifest = dir.join("manifest.txt");
        write_manifest(&scan.entries, &manifest, 4).unwrap();

        let rep = run_dedup(
            &scan.entries,
            &DedupOptions {
                mode: DedupMode::Both,
                chunk_size: 128 * 1024,
                dry_run: false,
                preserve_hardlinks: true,
                verbose: true,
                threads: 4,
            },
        );

        assert_eq!(rep.errors, 0, "warnings: {:?}", rep.warnings);
        assert_eq!(rep.whole_file_dups_deduped, 1);
        assert_eq!(rep.whole_file_bytes_deduped, 256 * 1024);
        assert_eq!(rep.block_chunks_dup_deduped, 1);
        assert_eq!(rep.block_bytes_deduped, 128 * 1024);

        let (verified, mismatches) = verify_manifest(&manifest, 4).unwrap();
        assert_eq!(verified, 3);
        assert!(mismatches.is_empty(), "{mismatches:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
