//! Safe, parallel filesystem scanner for zfsdedup.
//! Never follows symlinks, skips non-regular files, ignores internal temp files,
//! and tracks inode identity to handle hardlinks safely.

use crate::hash::FastBuildHasher;
use crate::sys::{lstat_path, FileStat};
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};

pub const TEMP_FILE_PREFIX: &str = ".zfsdedup.tmp.";

#[derive(Clone, Debug)]
pub struct FileEntry {
    pub path: PathBuf,
    pub stat: FileStat,
}

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub min_size: u64,
    pub excludes: Vec<String>,
    pub one_file_system: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ScanStats {
    pub files_seen: u64,
    pub files_eligible: u64,
    pub files_skipped_small: u64,
    pub files_skipped_special: u64,
    pub files_skipped_excluded: u64,
    pub files_skipped_temp: u64,
    pub files_skipped_cross_fs: u64,
    pub files_unreadable: u64,
    pub hardlink_aliases: u64,
    pub bytes_eligible: u64,
}

impl ScanStats {
    fn merge(&mut self, other: &ScanStats) {
        self.files_seen += other.files_seen;
        self.files_eligible += other.files_eligible;
        self.files_skipped_small += other.files_skipped_small;
        self.files_skipped_special += other.files_skipped_special;
        self.files_skipped_excluded += other.files_skipped_excluded;
        self.files_skipped_temp += other.files_skipped_temp;
        self.files_skipped_cross_fs += other.files_skipped_cross_fs;
        self.files_unreadable += other.files_unreadable;
        self.hardlink_aliases += other.hardlink_aliases;
        self.bytes_eligible = self.bytes_eligible.saturating_add(other.bytes_eligible);
    }
}

pub struct ScanResult {
    pub entries: Vec<FileEntry>,
    pub stats: ScanStats,
    pub warnings: Vec<String>,
}

struct DirQueue {
    dirs: VecDeque<(PathBuf, u64)>,
    active_workers: usize,
}

pub fn scan_paths(roots: &[PathBuf], opts: &ScanOptions) -> ScanResult {
    let mut initial_dirs: VecDeque<(PathBuf, u64)> = VecDeque::new();
    let mut raw_entries: Vec<FileEntry> = Vec::new();
    let mut stats = ScanStats::default();
    let mut warnings = Vec::new();

    for root in roots {
        if is_excluded(root, &opts.excludes) {
            stats.files_skipped_excluded += 1;
            continue;
        }
        let meta = match std::fs::symlink_metadata(root) {
            Ok(m) => m,
            Err(e) => {
                warnings.push(format!("cannot stat root {}: {e}", root.display()));
                stats.files_unreadable += 1;
                continue;
            }
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            stats.files_skipped_special += 1;
            continue;
        }
        let stat = FileStat::from_metadata(&meta);
        if ft.is_dir() {
            initial_dirs.push_back((root.clone(), stat.dev));
        } else if ft.is_file() {
            if let Some(name) = root.file_name().and_then(|n| n.to_str()) {
                if name.starts_with(TEMP_FILE_PREFIX) {
                    stats.files_skipped_temp += 1;
                    continue;
                }
            }
            stats.files_seen += 1;
            if stat.size < opts.min_size {
                stats.files_skipped_small += 1;
            } else {
                raw_entries.push(FileEntry {
                    path: root.clone(),
                    stat,
                });
            }
        } else {
            stats.files_skipped_special += 1;
        }
    }

    if !initial_dirs.is_empty() {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().min(16))
            .unwrap_or(4)
            .max(1);

        let queue = Mutex::new(DirQueue {
            dirs: initial_dirs,
            active_workers: 0,
        });
        let cvar = Condvar::new();

        let mut worker_outputs: Vec<(Vec<FileEntry>, ScanStats, Vec<String>)> =
            Vec::with_capacity(workers);

        std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                handles.push(s.spawn(|| {
                    let mut local_entries = Vec::new();
                    let mut local_stats = ScanStats::default();
                    let mut local_warnings = Vec::new();
                    let mut local_subdirs: Vec<(PathBuf, u64)> = Vec::new();

                    loop {
                        let item = {
                            let mut q = queue.lock().unwrap();
                            loop {
                                if let Some(d) = q.dirs.pop_front() {
                                    q.active_workers += 1;
                                    break Some(d);
                                }
                                if q.active_workers == 0 {
                                    break None;
                                }
                                q = cvar.wait(q).unwrap();
                            }
                        };

                        let Some((dir_path, root_dev)) = item else {
                            break;
                        };

                        local_subdirs.clear();
                        match std::fs::read_dir(&dir_path) {
                            Ok(rd) => {
                                for entry_res in rd {
                                    let de = match entry_res {
                                        Ok(d) => d,
                                        Err(e) => {
                                            local_warnings.push(format!(
                                                "dir entry error in {}: {e}",
                                                dir_path.display()
                                            ));
                                            local_stats.files_unreadable += 1;
                                            continue;
                                        }
                                    };
                                    let path = de.path();
                                    if is_excluded(&path, &opts.excludes) {
                                        local_stats.files_skipped_excluded += 1;
                                        continue;
                                    }

                                    // Fast path: inspect d_type from getdents64 before calling lstat.
                                    if let Ok(ft) = de.file_type() {
                                        if ft.is_symlink() {
                                            local_stats.files_skipped_special += 1;
                                            continue;
                                        }
                                        if ft.is_dir() {
                                            if opts.one_file_system {
                                                match lstat_path(&path) {
                                                    Ok(st) if st.dev != root_dev => {
                                                        local_stats.files_skipped_cross_fs += 1;
                                                        continue;
                                                    }
                                                    Err(e) => {
                                                        local_warnings.push(format!(
                                                            "cannot stat {}: {e}",
                                                            path.display()
                                                        ));
                                                        local_stats.files_unreadable += 1;
                                                        continue;
                                                    }
                                                    _ => {}
                                                }
                                            }
                                            local_subdirs.push((path, root_dev));
                                            continue;
                                        }
                                        if !ft.is_file() {
                                            local_stats.files_skipped_special += 1;
                                            continue;
                                        }
                                        if let Some(name) = de.file_name().to_str() {
                                            if name.starts_with(TEMP_FILE_PREFIX) {
                                                local_stats.files_skipped_temp += 1;
                                                continue;
                                            }
                                        }
                                        let stat = match lstat_path(&path) {
                                            Ok(s) => s,
                                            Err(e) => {
                                                local_warnings.push(format!(
                                                    "cannot stat {}: {e}",
                                                    path.display()
                                                ));
                                                local_stats.files_unreadable += 1;
                                                continue;
                                            }
                                        };
                                        if opts.one_file_system && stat.dev != root_dev {
                                            local_stats.files_skipped_cross_fs += 1;
                                            continue;
                                        }
                                        local_stats.files_seen += 1;
                                        if stat.size < opts.min_size {
                                            local_stats.files_skipped_small += 1;
                                            continue;
                                        }
                                        local_entries.push(FileEntry { path, stat });
                                        continue;
                                    }

                                    // Fallback when filesystem returns DT_UNKNOWN: lstat directly.
                                    let meta = match std::fs::symlink_metadata(&path) {
                                        Ok(m) => m,
                                        Err(e) => {
                                            local_warnings.push(format!(
                                                "cannot stat {}: {e}",
                                                path.display()
                                            ));
                                            local_stats.files_unreadable += 1;
                                            continue;
                                        }
                                    };
                                    let ft = meta.file_type();
                                    if ft.is_symlink() {
                                        local_stats.files_skipped_special += 1;
                                        continue;
                                    }
                                    let stat = FileStat::from_metadata(&meta);
                                    if opts.one_file_system && stat.dev != root_dev {
                                        local_stats.files_skipped_cross_fs += 1;
                                        continue;
                                    }
                                    if ft.is_dir() {
                                        local_subdirs.push((path, root_dev));
                                        continue;
                                    }
                                    if !ft.is_file() {
                                        local_stats.files_skipped_special += 1;
                                        continue;
                                    }
                                    if let Some(name) = de.file_name().to_str() {
                                        if name.starts_with(TEMP_FILE_PREFIX) {
                                            local_stats.files_skipped_temp += 1;
                                            continue;
                                        }
                                    }
                                    local_stats.files_seen += 1;
                                    if stat.size < opts.min_size {
                                        local_stats.files_skipped_small += 1;
                                        continue;
                                    }
                                    local_entries.push(FileEntry { path, stat });
                                }
                            }
                            Err(e) => {
                                local_warnings.push(format!(
                                    "cannot read dir {}: {e}",
                                    dir_path.display()
                                ));
                                local_stats.files_unreadable += 1;
                            }
                        }

                        let mut q = queue.lock().unwrap();
                        q.active_workers -= 1;
                        if !local_subdirs.is_empty() {
                            q.dirs.extend(local_subdirs.drain(..));
                            cvar.notify_all();
                        } else if q.dirs.is_empty() && q.active_workers == 0 {
                            cvar.notify_all();
                        }
                    }

                    (local_entries, local_stats, local_warnings)
                }));
            }
            for h in handles {
                worker_outputs.push(h.join().unwrap());
            }
        });

        let total_hint: usize = worker_outputs.iter().map(|(e, _, _)| e.len()).sum();
        raw_entries.reserve(total_hint);
        for (mut le, ls, mut lw) in worker_outputs {
            raw_entries.append(&mut le);
            stats.merge(&ls);
            warnings.append(&mut lw);
        }
    }

    // Sort deterministically by path BEFORE inode dedup so canonical selection is 100% stable.
    raw_entries.sort_unstable_by(|a, b| a.path.cmp(&b.path));

    let mut seen_inodes: HashSet<(u64, u64), FastBuildHasher> =
        HashSet::with_capacity_and_hasher(raw_entries.len(), FastBuildHasher);
    let mut entries = Vec::with_capacity(raw_entries.len());

    for entry in raw_entries {
        if !seen_inodes.insert(entry.stat.inode_key()) {
            stats.hardlink_aliases += 1;
            continue;
        }
        stats.files_eligible += 1;
        stats.bytes_eligible = stats.bytes_eligible.saturating_add(entry.stat.size);
        entries.push(entry);
    }

    ScanResult {
        entries,
        stats,
        warnings,
    }
}

fn is_excluded(path: &Path, excludes: &[String]) -> bool {
    if excludes.is_empty() {
        return false;
    }
    let s = path.to_string_lossy();
    let fname = path.file_name().map(|n| n.to_string_lossy());
    for pat in excludes {
        if simple_glob_match(pat, &s) {
            return true;
        }
        if let Some(ref fn_s) = fname {
            if simple_glob_match(pat, fn_s) {
                return true;
            }
        }
    }
    false
}

/// Zero-allocation glob matching supporting `*` and `?` over UTF-8 bytes.
pub fn simple_glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_glob() {
        assert!(simple_glob_match("*.tmp", "foo.tmp"));
        assert!(!simple_glob_match("*.tmp", "foo.txt"));
        assert!(simple_glob_match("file?.bin", "file1.bin"));
        assert!(!simple_glob_match("file?.bin", "file12.bin"));
        assert!(simple_glob_match("*/.zfs/*", "/tank/.zfs/snapshot"));
    }
}
