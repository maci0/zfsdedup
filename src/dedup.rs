//! Core offline deduplication engine for OpenZFS using Block Cloning (BRT).
//!
//! Safety guarantees:
//! 1. Mandatory byte-for-byte verification before every clone (never trusts hashes alone).
//! 2. Crash-safe atomic replacement via same-directory temp file + fsync + rename + dir fsync.
//! 3. Concurrent modification detection: verifies (dev, ino, size, mtime, ctime) before and after.
//! 4. Preserves POSIX permissions (including setuid/setgid/sticky), uid/gid, xattrs, and timestamps.
//! 5. Skips renaming hardlinked files (nlink > 1) by default to preserve hardlink topology.
//! 6. Skips all-zero chunks in block-level mode so sparse files remain sparse.

use crate::hash::{is_all_zero, sha256, Digest, Sha256};
use crate::scanner::{FileEntry, TEMP_FILE_PREFIX};
use crate::sys::{
    atomic_rename, copy_range_exact, fstat_file, fsync_dir, lstat_path, preserve_metadata, FileStat,
};
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
const IO_BUF_SIZE: usize = 256 * 1024;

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

pub fn run_dedup(entries: &[FileEntry], opts: &DedupOptions) -> DedupReport {
    let mut report = DedupReport {
        files_scanned: entries.len() as u64,
        ..Default::default()
    };

    // Tracks indices of files that were already deduplicated as whole-file clones.
    let mut whole_file_deduped_indices: HashSet<usize> = HashSet::new();

    if opts.mode == DedupMode::File || opts.mode == DedupMode::Both {
        run_whole_file_phase(entries, opts, &mut report, &mut whole_file_deduped_indices);
    }

    if opts.mode == DedupMode::Block || opts.mode == DedupMode::Both {
        run_block_phase(entries, opts, &mut report, &whole_file_deduped_indices);
    }

    report
}

fn run_whole_file_phase(
    entries: &[FileEntry],
    opts: &DedupOptions,
    report: &mut DedupReport,
    deduped_indices: &mut HashSet<usize>,
) {
    // 1. Group by exact file size.
    let mut by_size: HashMap<u64, Vec<usize>> = HashMap::new();
    for (idx, e) in entries.iter().enumerate() {
        if e.stat.size == 0 {
            continue;
        }
        by_size.entry(e.stat.size).or_default().push(idx);
    }

    // 2. For size groups with >= 2 files, filter by fast sample hash.
    let mut size_keys: Vec<u64> = by_size
        .iter()
        .filter(|(_, v)| v.len() >= 2)
        .map(|(&k, _)| k)
        .collect();
    size_keys.sort_unstable();

    for size in size_keys {
        let group = &by_size[&size];
        let mut by_sample: HashMap<Digest, Vec<usize>> = HashMap::new();
        for &idx in group {
            match sample_hash(&entries[idx].path, size) {
                Ok(d) => by_sample.entry(d).or_default().push(idx),
                Err(e) => {
                    report.warnings.push(format!(
                        "sample hash failed for {}: {e}",
                        entries[idx].path.display()
                    ));
                    report.errors += 1;
                }
            }
        }

        // 3. For sample-hash collisions, compute full SHA-256.
        let mut by_full: HashMap<Digest, Vec<usize>> = HashMap::new();
        for idxs in by_sample.into_values() {
            if idxs.len() < 2 {
                continue;
            }
            for idx in idxs {
                match full_file_sha256(&entries[idx].path) {
                    Ok(d) => by_full.entry(d).or_default().push(idx),
                    Err(e) => {
                        report.warnings.push(format!(
                            "sha256 failed for {}: {e}",
                            entries[idx].path.display()
                        ));
                        report.errors += 1;
                    }
                }
            }
        }

        // 4. For each full-hash duplicate group, pick canonical and clone duplicates.
        let mut hash_groups: Vec<Vec<usize>> = by_full
            .into_values()
            .filter(|v| v.len() >= 2)
            .collect();
        hash_groups.sort_by_key(|v| v[0]);

        for mut dup_group in hash_groups {
            dup_group.sort_unstable();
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
}

enum CloneOutcome {
    Deduped(Vec<String>),
    SkippedChanged(String),
    VerifyMismatch(String),
}

fn clone_whole_file_atomic(canon: &FileEntry, tgt: &FileEntry) -> io::Result<CloneOutcome> {
    let src_file = File::open(&canon.path)?;
    let tgt_file = File::open(&tgt.path)?;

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

fn run_block_phase(
    entries: &[FileEntry],
    opts: &DedupOptions,
    report: &mut DedupReport,
    skip_whole_deduped: &HashSet<usize>,
) {
    let chunk_size = opts.chunk_size;
    if chunk_size == 0 {
        return;
    }

    // Index: (len, sha256) -> canonical first occurrence.
    let mut index: HashMap<(u64, Digest), ChunkLoc> = HashMap::new();
    let mut buf = vec![0u8; chunk_size as usize];
    // Track updated FileStat after we atomically replace a file ourselves,
    // so later files referencing its chunks do not see a false "canonical changed".
    let mut live_stats: Vec<FileStat> = entries.iter().map(|e| e.stat.clone()).collect();

    for (file_idx, entry) in entries.iter().enumerate() {
        if entry.stat.size < chunk_size {
            continue;
        }
        // Skip files already whole-file-cloned in phase 1 (we don't want to rewrite them,
        // and their blocks are already indexed via their canonical).
        if skip_whole_deduped.contains(&file_idx) {
            continue;
        }

        let f = match File::open(&entry.path) {
            Ok(f) => f,
            Err(e) => {
                report.errors += 1;
                report.warnings.push(format!(
                    "cannot open {} for block scan: {e}",
                    entry.path.display()
                ));
                continue;
            }
        };

        let mut matches: Vec<ChunkMatch> = Vec::new();
        let mut offset: u64 = 0;

        while offset + chunk_size <= entry.stat.size {
            if let Err(e) = f.read_exact_at(&mut buf, offset) {
                report.errors += 1;
                report.warnings.push(format!(
                    "read error in {} at offset {offset}: {e}",
                    entry.path.display()
                ));
                break;
            }

            if is_all_zero(&buf) {
                report.block_chunks_zero_skipped += 1;
                offset += chunk_size;
                continue;
            }

            report.block_chunks_hashed += 1;
            let digest = sha256(&buf);
            let key = (chunk_size, digest);

            if let Some(canon_loc) = index.get(&key).copied() {
                if canon_loc.file_idx == file_idx && canon_loc.offset == offset {
                    // unreachable, defensive
                    offset += chunk_size;
                    continue;
                }
                // Record potential duplicate chunk (we will byte-verify before cloning).
                matches.push(ChunkMatch {
                    offset,
                    len: chunk_size,
                    src_file_idx: canon_loc.file_idx,
                    src_offset: canon_loc.offset,
                });
            } else {
                index.insert(
                    key,
                    ChunkLoc {
                        file_idx,
                        offset,
                    },
                );
            }

            offset += chunk_size;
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

        // Wait: if a file has self-duplicate chunks (src_file_idx == file_idx), our atomic
        // rebuild copies from `orig_file` (the untouched original fd) into `tmp_file`, so
        // self-deduplication is 100% safe too!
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
            Ok(BlockOutcome::NoVerifiedMatches { mismatches, warnings }) => {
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
    let tgt_stat_now = fstat_file(&tgt_file)?;
    if !tgt_expected.same_version(&tgt_stat_now) {
        return Ok(BlockOutcome::SkippedChanged(format!(
            "target file changed during block scan, skipping: {}",
            tgt.path.display()
        )));
    }

    // Open canonical source files once and verify every single chunk byte-for-byte.
    let mut src_files: HashMap<usize, (File, FileStat)> = HashMap::new();
    let mut verified_by_offset: HashMap<u64, ChunkMatch> = HashMap::new();
    let mut mismatches: u64 = 0;
    let mut warnings = Vec::new();

    for &m in matches {
        if m.src_file_idx == tgt_idx {
            // Self-duplicate chunk within the same file.
            if verify_equal_range(&tgt_file, m.src_offset, &tgt_file, m.offset, m.len)? {
                verified_by_offset.insert(m.offset, m);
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

        if !src_files.contains_key(&m.src_file_idx) {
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
            let ss = fstat_file(&sf)?;
            if !live_stats[m.src_file_idx].same_version(&ss) {
                warnings.push(format!(
                    "canonical {} changed, skipping chunks referencing it",
                    src_entry.path.display()
                ));
                continue;
            }
            src_files.insert(m.src_file_idx, (sf, ss));
        }

        let Some((sf, _)) = src_files.get(&m.src_file_idx) else {
            continue;
        };
        if verify_equal_range(sf, m.src_offset, &tgt_file, m.offset, m.len)? {
            verified_by_offset.insert(m.offset, m);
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

    if verified_by_offset.is_empty() {
        return Ok(BlockOutcome::NoVerifiedMatches {
            mismatches,
            warnings,
        });
    }

    let parent = tgt.path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "target file has no parent dir")
    })?;
    let (mut tmp_guard, mut tmp_file) = TempFileGuard::new(parent)?;
    let size = tgt_stat_now.size;

    // Sort verified match offsets ascending.
    let mut match_list: Vec<ChunkMatch> = verified_by_offset.values().copied().collect();
    match_list.sort_by_key(|m| m.offset);

    // Rebuild the file into `tmp_file`:
    // - Non-matching regions are cloned from `tgt_file` (or skipped if all-zero, preserving sparsity!).
    // - Matching regions are cloned from canonical `src_file` (or `tgt_file` for self-chunks).
    let mut cursor: u64 = 0;
    let mut zero_check_buf = vec![0u8; IO_BUF_SIZE];

    for m in &match_list {
        if m.offset > cursor {
            copy_preserving_holes(
                &tgt_file,
                &mut tmp_file,
                cursor,
                m.offset - cursor,
                &mut zero_check_buf,
            )?;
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
        copy_preserving_holes(
            &tgt_file,
            &mut tmp_file,
            cursor,
            size - cursor,
            &mut zero_check_buf,
        )?;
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

    let chunks = match_list.len() as u64;
    let bytes: u64 = match_list.iter().map(|m| m.len).sum();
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

/// Copies `[start, start + len)` from `src` to `dst`, skipping all-zero segments
/// so sparse holes remain sparse on disk.
fn copy_preserving_holes(
    src: &File,
    dst: &mut File,
    mut start: u64,
    mut remaining: u64,
    buf: &mut [u8],
) -> io::Result<()> {
    let src_reader = src;
    while remaining > 0 {
        let to_read = remaining.min(buf.len() as u64) as usize;
        src_reader.read_exact_at(&mut buf[..to_read], start)?;
        if is_all_zero(&buf[..to_read]) {
            // Leave hole unwritten; set_len(size) at end ensures trailing zeros exist.
            start += to_read as u64;
            remaining -= to_read as u64;
            continue;
        }
        // Non-zero segment: use copy_file_range so OpenZFS clones the unchanged block.
        copy_range_exact(src, start as i64, dst, start as i64, to_read as u64)?;
        start += to_read as u64;
        remaining -= to_read as u64;
    }
    Ok(())
}

/// Hashes first 4 KiB + middle 4 KiB + last 4 KiB for fast pre-filtering.
fn sample_hash(path: &Path, size: u64) -> io::Result<Digest> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let sample_len: usize = 4096;
    let mut buf = [0u8; 4096];

    if size <= (sample_len as u64) * 3 {
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        return Ok(h.finalize());
    }

    for &off in &[0u64, size / 2 - (sample_len as u64) / 2, size - sample_len as u64] {
        f.read_exact_at(&mut buf, off)?;
        h.update(&buf);
    }
    Ok(h.finalize())
}

pub fn full_file_sha256(path: &Path) -> io::Result<Digest> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; IO_BUF_SIZE];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize())
}

/// Mandatory byte-for-byte comparison of two file ranges.
/// Uses `pread` via `FileExt::read_exact_at` so it is safe even when `a` and `b`
/// refer to the same underlying file descriptor (self-chunk dedup).
fn verify_equal_range(
    a: &File,
    mut a_off: u64,
    b: &File,
    mut b_off: u64,
    mut remaining: u64,
) -> io::Result<bool> {
    let mut buf_a = vec![0u8; IO_BUF_SIZE.min(remaining.max(1) as usize)];
    let mut buf_b = vec![0u8; buf_a.len()];

    while remaining > 0 {
        let n = remaining.min(buf_a.len() as u64) as usize;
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

/// Writes a SHA-256 manifest (`<sha256>  <size>  <path>`) for integrity verification.
pub fn write_manifest(entries: &[FileEntry], manifest_path: &Path) -> io::Result<()> {
    let mut out = std::io::BufWriter::new(File::create(manifest_path)?);
    for e in entries {
        let d = full_file_sha256(&e.path)?;
        writeln!(out, "{}  {}  {}", d, e.stat.size, e.path.display())?;
    }
    out.flush()
}

/// Verifies every line in a manifest written by `write_manifest`.
/// Returns `(verified_count, mismatches)`.
pub fn verify_manifest(manifest_path: &Path) -> io::Result<(u64, Vec<String>)> {
    let content = std::fs::read_to_string(manifest_path)?;
    let mut verified = 0u64;
    let mut mismatches = Vec::new();

    for line in content.lines() {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, "  ");
        let (Some(expected_hash), Some(expected_size), Some(path_str)) =
            (parts.next(), parts.next(), parts.next())
        else {
            mismatches.push(format!("malformed manifest line: {line}"));
            continue;
        };
        let path = Path::new(path_str);
        let expected_size = expected_size.parse::<u64>().unwrap_or(u64::MAX);
        match lstat_path(path) {
            Ok(st) if st.size != expected_size => {
                mismatches.push(format!(
                    "SIZE MISMATCH {path_str}: expected {expected_size}, got {}",
                    st.size
                ));
                continue;
            }
            Err(e) => {
                mismatches.push(format!("MISSING/UNREADABLE {path_str}: {e}"));
                continue;
            }
            _ => {}
        }
        match full_file_sha256(path) {
            Ok(actual) if actual.to_hex() == expected_hash => {
                verified += 1;
            }
            Ok(actual) => {
                mismatches.push(format!(
                    "HASH MISMATCH {path_str}: expected {expected_hash}, got {}",
                    actual
                ));
            }
            Err(e) => {
                mismatches.push(format!("READ ERROR {path_str}: {e}"));
            }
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

        // c.bin shares first 128 KiB with a.bin, second 128 KiB is unique
        let mut c_data = pattern[..128 * 1024].to_vec();
        c_data.extend((0..(128 * 1024)).map(|i| (i * 17 % 251) as u8));
        std::fs::write(&c, &c_data).unwrap();

        // Scan and write manifest
        let scan = scan_paths(
            &[dir.clone()],
            &ScanOptions {
                min_size: 4096,
                excludes: vec![],
                one_file_system: false,
            },
        );
        let manifest = dir.join("manifest.txt");
        write_manifest(&scan.entries, &manifest).unwrap();

        // Run dedup (on tmpfs/ext4 copy_file_range still copies accurately)
        let rep = run_dedup(
            &scan.entries,
            &DedupOptions {
                mode: DedupMode::Both,
                chunk_size: 128 * 1024,
                dry_run: false,
                preserve_hardlinks: true,
                verbose: true,
            },
        );

        assert_eq!(rep.errors, 0, "warnings: {:?}", rep.warnings);
        assert_eq!(rep.whole_file_dups_deduped, 1);
        assert_eq!(rep.whole_file_bytes_deduped, 256 * 1024);
        assert_eq!(rep.block_chunks_dup_deduped, 1);
        assert_eq!(rep.block_bytes_deduped, 128 * 1024);

        let (verified, mismatches) = verify_manifest(&manifest).unwrap();
        assert_eq!(verified, 3);
        assert!(mismatches.is_empty(), "{mismatches:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
