# zfsdedup

Safe, verified offline deduplication tool for OpenZFS 2.2+ using **Block Cloning (BRT)** via `copy_file_range(2)`. Zero external Rust crate dependencies.

- **Interactive visualizer:** https://maci0.github.io/zfsdedup/
- **Low-level architecture:** [docs/architecture.md](docs/architecture.md)

## Features

- **Whole-file dedup** (`--mode file`): size grouping -> fast 12 KiB sample hash -> full SHA-256 -> mandatory byte-for-byte verification -> atomic clone replacement.
- **Block-level dedup** (`--mode block`): recordsize-aligned chunk deduplication (including self-duplicate chunks within a single file) for VM images, backups, and archives. Skips all-zero chunks so sparse files remain sparse.
- **Both** (`--mode both`, default): runs whole-file dedup first, then block-level dedup on remaining unique files.
- **Cross-dataset support**: clones duplicate files and blocks across datasets within the same ZFS pool (use `--same-dataset-only` to restrict).
- **High-throughput parallel scanning**: 128-bit `fast_hash128` + single-pass zero detection (`fast_hash128_nonzero`), `SEEK_DATA`/`SEEK_HOLE` sparse skipping, `posix_fadvise(POSIX_FADV_SEQUENTIAL)`, and reusable 512 KiB L2-friendly worker buffers (`--threads`). **98.14% faster (53.65× speedup)** than the initial scalar SHA-256 single-threaded baseline on a 640 MiB mixed corpus (`1920.8 ms → 35.8 ms`).
- **Manifest verification**: `--manifest <PATH>` saves SHA-256 checksums for verification via `zfsdedup verify`.

## Safety Guarantees

1. **No raw on-disk pool mutation**: delegates all block pointer and BRT updates to the OpenZFS kernel driver via `copy_file_range(2)`.
2. **Mandatory byte-for-byte verification** before every clone (never trusts hashes alone).
3. **Crash-safe atomic replacement**: clones into a same-directory `.zfsdedup.tmp.*` file, preserves metadata, calls `fsync`, re-checks file identity, atomically `rename()`s, and calls `fsync` on the parent directory.
4. **Concurrent modification detection**: compares `(dev, ino, size, mtime, ctime)` before and after cloning.
5. **Metadata preservation**: permissions (including setuid/setgid/sticky), `uid:gid`, extended attributes (`xattrs`), and nanosecond `atime`/`mtime`.
6. **Topology safety**: never follows symlinks, skips FIFOs/sockets/devices, skips renaming hardlinked files (`nlink > 1`) by default, and warns when ZFS snapshots hold old blocks.
7. **Pre-flight ZFS checks**: refuses to run on non-`ONLINE` pools, across different pools, or when `feature@block_cloning` / `zfs_bclone_enabled` is disabled.

## Usage

```bash
# Build
cargo build --release

# Check ZFS pool block-cloning status
zfsdedup status /tank

# Read-only scan + write verification manifest
zfsdedup scan --manifest /tmp/manifest.txt /tank/ds1 /tank/ds2

# Run deduplication (supports --dry-run, --json, -v)
zfsdedup run /tank/ds1 /tank/ds2

# Verify bit-for-bit integrity against manifest
zfsdedup verify /tmp/manifest.txt
```

> **Note (Ubuntu 24.04 / OpenZFS 2.2.2):** `zfs_bclone_enabled` may default to `0`. `zfsdedup run` checks `/sys/module/zfs/parameters/zfs_bclone_enabled` and refuses to run unless it is enabled (`echo 1 | sudo tee /sys/module/zfs/parameters/zfs_bclone_enabled`).

## Testing

```bash
# Unit tests (no ZFS required)
cargo test

# Full QEMU/KVM OpenZFS VM test suite (single-disk, cross-dataset, mirror, raidz1)
./tests/vm/run_vm_tests.sh
```
