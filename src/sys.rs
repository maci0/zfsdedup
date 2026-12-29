//! Safe wrappers around Linux/POSIX system calls used by zfsdedup.
//! Zero external crate dependencies.

use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;

#[repr(C)]
#[derive(Clone, Copy)]
struct TimeSpec {
    tv_sec: i64,
    tv_nsec: i64,
}

const SEEK_DATA: i32 = 3;
const SEEK_HOLE: i32 = 4;
const POSIX_FADV_SEQUENTIAL: i32 = 2;

extern "C" {
    fn copy_file_range(
        fd_in: i32,
        off_in: *mut i64,
        fd_out: i32,
        off_out: *mut i64,
        len: usize,
        flags: u32,
    ) -> isize;
    fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
    fn posix_fadvise(fd: i32, offset: i64, len: i64, advice: i32) -> i32;
    fn fchmod(fd: i32, mode: u32) -> i32;
    fn fchown(fd: i32, owner: u32, group: u32) -> i32;
    fn futimens(fd: i32, times: *const TimeSpec) -> i32;
    fn flistxattr(fd: i32, list: *mut u8, size: usize) -> isize;
    fn fgetxattr(fd: i32, name: *const i8, value: *mut u8, size: usize) -> isize;
    fn fsetxattr(fd: i32, name: *const i8, value: *const u8, size: usize, flags: i32) -> i32;
    fn fsync(fd: i32) -> i32;
    fn rename(oldpath: *const i8, newpath: *const i8) -> i32;
}

/// Snapshot of a file's identity and metadata for change detection and preservation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileStat {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub nlink: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub atime_sec: i64,
    pub atime_nsec: i64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
    pub blocks: u64,
}

impl FileStat {
    pub fn from_metadata(m: &std::fs::Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            nlink: m.nlink(),
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
            atime_sec: m.atime(),
            atime_nsec: m.atime_nsec(),
            mtime_sec: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            ctime_sec: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
            blocks: m.blocks(),
        }
    }

    pub fn inode_key(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }

    /// Returns true if the file identity or timestamps/size changed.
    pub fn same_version(&self, other: &Self) -> bool {
        self.dev == other.dev
            && self.ino == other.ino
            && self.size == other.size
            && self.mtime_sec == other.mtime_sec
            && self.mtime_nsec == other.mtime_nsec
            && self.ctime_sec == other.ctime_sec
            && self.ctime_nsec == other.ctime_nsec
    }

    /// Allocated bytes on disk (`st_blocks * 512`).
    #[allow(dead_code)]
    pub fn allocated_bytes(&self) -> u64 {
        self.blocks.saturating_mul(512)
    }
}

pub fn lstat_path(path: &Path) -> io::Result<FileStat> {
    let m = std::fs::symlink_metadata(path)?;
    Ok(FileStat::from_metadata(&m))
}

pub fn fstat_file(file: &File) -> io::Result<FileStat> {
    let m = file.metadata()?;
    Ok(FileStat::from_metadata(&m))
}

/// Copies/clones `[src_off, src_off + len)` from `src` to `[dst_off, dst_off + len)` in `dst`
/// using `copy_file_range(2)`. On OpenZFS 2.2+ with `feature@block_cloning` enabled, this performs
/// CoW block cloning in the Block Reference Table (BRT) for aligned record ranges.
///
/// Returns the total bytes transferred, or an error if `copy_file_range` fails.
/// Handles short returns and `EINTR`.
pub fn copy_range_exact(
    src: &File,
    mut src_off: i64,
    dst: &File,
    mut dst_off: i64,
    mut remaining: u64,
) -> io::Result<u64> {
    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let total = remaining;

    while remaining > 0 {
        let chunk = remaining.min(1024 * 1024 * 1024) as usize; // max 1 GiB per syscall
        let ret = unsafe {
            copy_file_range(
                src_fd,
                &mut src_off as *mut i64,
                dst_fd,
                &mut dst_off as *mut i64,
                chunk,
                0,
            )
        };
        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if ret == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "copy_file_range returned 0 bytes before end of requested range",
            ));
        }
        remaining -= ret as u64;
    }

    Ok(total)
}

/// Copies POSIX permissions, ownership (best-effort if unprivileged), extended attributes,
/// and timestamps (`atime`, `mtime`) from `orig_file` / `orig_stat` to `tmp_file`.
pub fn preserve_metadata(
    orig_file: &File,
    orig_stat: &FileStat,
    tmp_file: &File,
) -> io::Result<Vec<String>> {
    let mut warnings = Vec::new();
    let tmp_fd = tmp_file.as_raw_fd();

    // Owner/group must be set BEFORE chmod because chown can clear setuid/setgid bits.
    let rc = unsafe { fchown(tmp_fd, orig_stat.uid, orig_stat.gid) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        // If running as non-root and ownership differs, record a warning; otherwise fail.
        if err.raw_os_error() == Some(1) /* EPERM */ {
            warnings.push(format!(
                "could not preserve uid:gid ({}:{}): {}",
                orig_stat.uid, orig_stat.gid, err
            ));
        } else {
            return Err(io::Error::new(
                err.kind(),
                format!("fchown failed: {err}"),
            ));
        }
    }

    // Preserve permission bits including setuid/setgid/sticky (mask to 0o7777).
    let mode = orig_stat.mode & 0o7777;
    if unsafe { fchmod(tmp_fd, mode) } != 0 {
        return Err(io::Error::new(
            io::Error::last_os_error().kind(),
            format!("fchmod({mode:#o}) failed: {}", io::Error::last_os_error()),
        ));
    }

    // Preserve extended attributes (xattrs).
    if let Err(e) = copy_xattrs(orig_file, tmp_file) {
        warnings.push(format!("xattr copy warning: {e}"));
    }

    // Preserve atime and mtime with nanosecond precision.
    let times = [
        TimeSpec {
            tv_sec: orig_stat.atime_sec,
            tv_nsec: orig_stat.atime_nsec,
        },
        TimeSpec {
            tv_sec: orig_stat.mtime_sec,
            tv_nsec: orig_stat.mtime_nsec,
        },
    ];
    if unsafe { futimens(tmp_fd, times.as_ptr()) } != 0 {
        return Err(io::Error::new(
            io::Error::last_os_error().kind(),
            format!("futimens failed: {}", io::Error::last_os_error()),
        ));
    }

    Ok(warnings)
}

fn copy_xattrs(src: &File, dst: &File) -> io::Result<()> {
    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();

    let list_len = unsafe { flistxattr(src_fd, std::ptr::null_mut(), 0) };
    if list_len < 0 {
        let err = io::Error::last_os_error();
        // ENOTSUP / EOPNOTSUPP means filesystem does not support xattrs
        if matches!(err.raw_os_error(), Some(95) | Some(45) | Some(38)) {
            return Ok(());
        }
        return Err(err);
    }
    if list_len == 0 {
        return Ok(());
    }

    let mut list_buf = vec![0u8; list_len as usize];
    let n = unsafe { flistxattr(src_fd, list_buf.as_mut_ptr(), list_buf.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    list_buf.truncate(n as usize);

    for raw_name in list_buf.split(|&b| b == 0) {
        if raw_name.is_empty() {
            continue;
        }
        let Ok(c_name) = CString::new(raw_name) else {
            continue;
        };
        let val_len = unsafe { fgetxattr(src_fd, c_name.as_ptr(), std::ptr::null_mut(), 0) };
        if val_len < 0 {
            continue;
        }
        let mut val_buf = vec![0u8; val_len as usize];
        let got = if val_len > 0 {
            unsafe { fgetxattr(src_fd, c_name.as_ptr(), val_buf.as_mut_ptr(), val_buf.len()) }
        } else {
            0
        };
        if got < 0 {
            continue;
        }
        val_buf.truncate(got as usize);

        let rc = unsafe {
            fsetxattr(
                dst_fd,
                c_name.as_ptr(),
                val_buf.as_ptr(),
                val_buf.len(),
                0,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            let name_str = CStr::from_bytes_with_nul(c_name.as_bytes_with_nul())
                .map(|c| c.to_string_lossy().into_owned())
                .unwrap_or_default();
            // Skip security.selinux / capability errors when unprivileged
            if !name_str.starts_with("security.") && !name_str.starts_with("system.") {
                return Err(io::Error::new(
                    err.kind(),
                    format!("fsetxattr({name_str}) failed: {err}"),
                ));
            }
        }
    }

    Ok(())
}

pub fn fadvise_sequential(file: &File) {
    unsafe {
        let _ = posix_fadvise(file.as_raw_fd(), 0, 0, POSIX_FADV_SEQUENTIAL);
    }
}

/// Returns allocated data extents `[start, end)` within `[range_start, range_end)` using
/// `SEEK_DATA` / `SEEK_HOLE`. Falls back to a single full extent if unsupported.
pub fn data_extents(file: &File, range_start: u64, range_end: u64) -> Vec<(u64, u64)> {
    if range_start >= range_end {
        return Vec::new();
    }
    let fd = file.as_raw_fd();
    let mut extents = Vec::new();
    let mut pos = range_start;

    while pos < range_end {
        let data_start = unsafe { lseek(fd, pos as i64, SEEK_DATA) };
        if data_start < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(6) /* ENXIO: no more data */ {
                break;
            }
            // SEEK_DATA unsupported: fall back to entire remaining range.
            extents.push((pos, range_end));
            break;
        }
        let ds = (data_start as u64).max(pos);
        if ds >= range_end {
            break;
        }
        let data_end = unsafe { lseek(fd, ds as i64, SEEK_HOLE) };
        if data_end < 0 {
            extents.push((ds, range_end));
            break;
        }
        let de = (data_end as u64).min(range_end);
        if de > ds {
            extents.push((ds, de));
        }
        pos = de.max(ds + 1);
    }

    extents
}

pub fn fsync_dir(dir: &Path) -> io::Result<()> {
    let f = File::open(dir)?;
    let rc = unsafe { fsync(f.as_raw_fd()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn atomic_rename(from: &Path, to: &Path) -> io::Result<()> {
    let c_from = path_to_cstring(from)?;
    let c_to = path_to_cstring(to)?;
    let rc = unsafe { rename(c_from.as_ptr(), c_to.as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn path_to_cstring(path: &Path) -> io::Result<CString> {
    let os: &OsStr = path.as_os_str();
    CString::new(os.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))
}
