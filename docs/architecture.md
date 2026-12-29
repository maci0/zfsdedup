# zfsdedup Low-Level Architecture

`zfsdedup` performs offline deduplication on OpenZFS 2.2+ by delegating all block pointer and reference-count updates to the OpenZFS kernel driver via `copy_file_range(2)` and the **Block Reference Table (BRT)**. It never parses or mutates raw pool vdev structures on disk.

## Pipeline Overview

1. **Pre-flight ZFS checks (`src/zfs.rs`)**
   - Calls `zfs list -H -p -t filesystem -o name,mountpoint,recordsize,compression,encryption,dedup` to map target paths to datasets and pools.
   - Verifies all target paths belong to the **same** pool, `health == ONLINE`, `feature@block_cloning` is `enabled` or `active`, and `/sys/module/zfs/parameters/zfs_bclone_enabled != 0`.
   - Sets default `--chunk-size` to the maximum dataset `recordsize` (typically `131072` B = 128 KiB).

2. **Safe scan (`src/scanner.rs`)**
   - Uses `lstat` (`symlink_metadata`) only; never follows symlinks.
   - Skips directories, symlinks, FIFOs, sockets, device nodes, and `.zfsdedup.tmp.*` files.
   - Tracks `(st_dev, st_ino)` so hardlink aliases are neither double-counted nor cloned against themselves.
   - Captures `FileStat { dev, ino, size, nlink, mode, uid, gid, atime_ns, mtime_ns, ctime_ns, blocks }`.

3. **Duplicate detection (`src/dedup.rs`, `src/hash.rs`)**
   - **Fast candidate hashing:** uses a zero-dependency 128-bit folded mul-mix hash (`fast_hash128`) with a single-pass all-zero detector (`fast_hash128_nonzero`) for dedup indexing, keeping FIPS 180-4 SHA-256 exclusively for `--manifest` / `verify`.
   - **Parallel worker pool:** bounded `std::thread::scope` pool (`--threads`, default `available_parallelism().min(32)`) where each worker reuses a single L2-friendly 512 KiB scratch buffer across files.
   - **Whole-file phase:** size grouping -> parallel 3×4 KiB sample hash -> parallel full-file `fast_hash128` -> lexicographically first file becomes canonical.
   - **Block-level phase:** skips sparse holes with `SEEK_DATA`/`SEEK_HOLE`, batches sequential `pread` reads with `posix_fadvise(POSIX_FADV_SEQUENTIAL)`, hashes non-zero aligned chunks in parallel, merges deterministically in sorted file order, and detects both cross-file and self-duplicate chunks.

4. **Verification and atomic commit (`src/dedup.rs`, `src/sys.rs`)**
   - Re-checks `fstat` against scanned `FileStat` before opening.
   - Runs mandatory byte-for-byte comparison via `pread(2)` (`FileExt::read_exact_at`) so shared file descriptors during self-chunk dedup never clobber a shared offset.
   - Skips renaming hardlinked files (`nlink > 1`) unless `--allow-hardlink-break` is passed.
   - Creates `.zfsdedup.tmp.<pid>.<seq>` (`O_CREAT | O_EXCL`, `0600`) in the target's parent directory via an RAII `TempFileGuard` that unlinks it on any error.
   - Clones blocks with coalesced `copy_file_range(2)` calls (up to 1 GiB per syscall, handling short returns and `EINTR`).
   - Restores metadata in strict order: `fchown` -> `fchmod(mode & 0o7777)` -> `flistxattr`/`fgetxattr`/`fsetxattr` -> `futimens`.
   - Calls `fsync(tmp)`, re-checks target `lstat` and source `fstat`, atomically calls `rename(tmp, target)`, and calls `fsync(parent_dir)`.
   - Updates `live_stats[file_idx]` in block mode so subsequent files referencing its chunks see the new inode/ctime.

5. **Post-rename ZFS behavior**
   - Unlinked duplicate blocks are freed asynchronously during TXG sync (`zpool sync` / `zpool wait -t free`).
   - BRT entries are **symmetric CoW references** (no parent-to-child chain): deleting the canonical file only decrements refcounts, leaving all clones intact.
   - Blocks pinned by snapshots stay allocated until those snapshots are destroyed.

## Verified OpenZFS VM Results

Measured on Ubuntu 24.04 Noble (`zfs-2.2.2-0ubuntu9.5`, kernel `6.8.0-155-generic`) via `./tests/vm/run_vm_tests.sh` (**PASS=36, FAIL=0**):

| Pool | Layout | Before `allocated` | After `allocated` | `bclonesaved` | `bcloneratio` | Errors / Scrub |
|---|---|---:|---:|---:|---:|---|
| `testpool` | single-disk + cross-dataset | 49,307,648 B | 18,804,736 B | 30,670,848 B | `3.25x` | 0 / clean |
| `mpool` | mirror (lz4) | 19,701,760 B | 19,791,872 B* | 6,291,456 B | `2.00x` | 0 / clean |
| `rpool1` | raidz1 (zstd) | 30,007,296 B | 30,212,096 B* | 6,285,312 B | `2.00x` | 0 / clean |

*\*Captured immediately after `sync`, before waiting for asynchronous TXG free.*
