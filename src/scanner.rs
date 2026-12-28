//! Safe filesystem scanner for zfsdedup.
//! Never follows symlinks, skips non-regular files, ignores internal temp files,
//! and tracks inode identity to handle hardlinks safely.

use crate::sys::{lstat_path, FileStat};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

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

pub struct ScanResult {
    pub entries: Vec<FileEntry>,
    pub stats: ScanStats,
    pub warnings: Vec<String>,
}

pub fn scan_paths(roots: &[PathBuf], opts: &ScanOptions) -> ScanResult {
    let mut entries = Vec::new();
    let mut stats = ScanStats::default();
    let mut warnings = Vec::new();
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();

    for root in roots {
        let root_stat = match lstat_path(root) {
            Ok(s) => s,
            Err(e) => {
                warnings.push(format!("cannot stat root {}: {e}", root.display()));
                stats.files_unreadable += 1;
                continue;
            }
        };
        let root_dev = root_stat.dev;

        let mut stack = vec![root.clone()];
        while let Some(path) = stack.pop() {
            if is_excluded(&path, &opts.excludes) {
                stats.files_skipped_excluded += 1;
                continue;
            }

            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    warnings.push(format!("cannot stat {}: {e}", path.display()));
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
            if opts.one_file_system && stat.dev != root_dev {
                stats.files_skipped_cross_fs += 1;
                continue;
            }

            if ft.is_dir() {
                let rd = match std::fs::read_dir(&path) {
                    Ok(r) => r,
                    Err(e) => {
                        warnings.push(format!("cannot read dir {}: {e}", path.display()));
                        stats.files_unreadable += 1;
                        continue;
                    }
                };
                let mut children = Vec::new();
                for item in rd {
                    match item {
                        Ok(de) => children.push(de.path()),
                        Err(e) => {
                            warnings.push(format!("dir entry error in {}: {e}", path.display()));
                            stats.files_unreadable += 1;
                        }
                    }
                }
                // Deterministic order: reverse sort so pop() visits lexicographically.
                children.sort_by(|a, b| b.cmp(a));
                stack.extend(children);
                continue;
            }

            if !ft.is_file() {
                stats.files_skipped_special += 1;
                continue;
            }

            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if name.starts_with(TEMP_FILE_PREFIX) {
                    stats.files_skipped_temp += 1;
                    continue;
                }
            }

            stats.files_seen += 1;

            if stat.size < opts.min_size {
                stats.files_skipped_small += 1;
                continue;
            }

            let canon_path = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if !seen_paths.insert(canon_path) {
                continue;
            }

            // Track hardlinks so we don't double-count or clone a file against itself.
            if !seen_inodes.insert(stat.inode_key()) {
                stats.hardlink_aliases += 1;
                continue;
            }

            stats.files_eligible += 1;
            stats.bytes_eligible = stats.bytes_eligible.saturating_add(stat.size);
            entries.push(FileEntry { path, stat });
        }
    }

    // Sort deterministically by path so canonical selection is stable across runs.
    entries.sort_by(|a, b| a.path.cmp(&b.path));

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

/// Minimal glob matching supporting `*` and `?`.
pub fn simple_glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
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
    while pi < p.len() && p[pi] == '*' {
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
