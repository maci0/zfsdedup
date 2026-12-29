# Performance Engineering Report — `zfsdedup`

## 1. Environment & Methodology

- **CPU:** AMD Ryzen 9 9950X 16-Core / 32-Thread (`sha_ni`, `avx2`, `avx512f`, L1d 768 KiB, L2 16 MiB, L3 64 MiB)
- **OS / Kernel:** Linux `7.4.0-6-cachyos` x86_64 (glibc 2.44)
- **Toolchain:** `rustc 1.101.0 (4fe83d837 2026-12-22)` (`--release`, `opt-level = 3`, `lto = true`, `codegen-units = 1`, `strip = "debuginfo"`)
- **Baseline revision:** `fea6c6eef169e4169abda34f9b75ceb2574aa45e` (saved in [perf_results/baseline.json](../perf_results/baseline.json))
- **Optimized results:** saved in [perf_results/optimized.json](../perf_results/optimized.json)
- **Reproducible commands:**
  ```bash
  cargo build --release
  python3 scripts/bench_suite.py --bin target/release/zfsdedup --label optimized --out perf_results/optimized.json
  python3 scripts/generate_charts.py
  ./tests/vm/run_vm_tests.sh
  ```
- **Note on labeling:** Host benchmarks use `--allow-non-zfs` on local NVMe/page-cache synthetic fixtures; real OpenZFS 2.2.2 block-cloning and scrub verification is executed separately inside a QEMU/KVM Ubuntu 24.04 VM (`./tests/vm/run_vm_tests.sh`).

---

## 2. Headline Before vs. After Results

| Metric / Workload | Baseline (`fea6c6e`) | Optimized | Speedup / Change | Throughput (Before → After) | Peak RSS (Before → After) |
|---|---:|---:|---:|---:|---:|
| **Binary size** | 7,297,248 B | 839,008 B | **-88.5%** | — | — |
| **Startup (`--help`, median, n=15)** | 0.474 ms | 0.462 ms | 1.03× (-2.5%) | — | — |
| **`scan` 512 MiB mixed (median, n=7)** | 16.49 ms | 16.29 ms | 1.01× (-1.2%) | 31,053 → **31,438 MiB/s** | 6,304 → 7,504 KiB |
| **`manifest write` 512 MiB SHA-256 (n=3)** | 1,470.72 ms | **46.08 ms** | **31.92× (-96.9%)** | 348 → **11,111 MiB/s** | 7,780 → 9,688 KiB |
| **`manifest verify` 512 MiB SHA-256 (n=3)** | 1,530.73 ms | **33.30 ms** | **45.96× (-97.8%)** | 334 → **15,373 MiB/s** | 3,044 → 8,176 KiB |
| **`run` 128 MiB end-to-end (median, n=3)** | 93.81 ms | **55.66 ms** | **1.69× (-40.7%)** | 1,365 → **2,300 MiB/s** | 6,408 → 7,668 KiB |
| **File-count scan (`N = 100,000` files)** | 440.67 ms | **126.27 ms** | **3.49× (-71.3%)** | — | 50,236 → **49,368 KiB** |

> Relative to the original initial scalar SHA-256 single-threaded commit (`5d04b0b`, `1920.81 ms` on 640 MiB scan), `scan` is **>53× faster (98.1% latency reduction)**.

### Hardware Counters (`perf stat`)

| Workload | Instructions (Before → After) | Cycles (Before → After) | IPC (Before → After) |
|---|---:|---:|---:|
| `manifest_write_512m` | 35.41B → **1.80B** (**19.6× fewer**) | 7.60B → **0.91B** | 4.66 → 1.98 |
| `manifest_verify_512m` | 35.05B → **1.42B** (**24.7× fewer**) | 6.58B → **0.65B** | 5.33 → 2.18 |

---

## 3. Accepted Optimizations & Trade-offs

1. **x86_64 Hardware SHA-NI multi-block compression (`src/hash.rs`, `compress_blocks_shani`)**
   - *Reference:* Intel SHA Extensions White Paper (Gulley et al., 2013); runtime-dispatched via `is_x86_feature_detected!("sha" & "sse4.1" & "ssse3")` with portable `compress_scalar` fallback.
   - *Impact:* ~19.6×–24.7× fewer instructions for SHA-256; combined with parallel `par_map_with`, sped up `manifest write` by **31.92×** and `manifest verify` by **45.96×**.
   - *Verification:* Differential unit test `test_shani_matches_scalar_differentially` across edge lengths `0..131072` + official NIST FIPS 180-4 vectors.
2. **Parallel `d_type`-aware directory scanner (`src/scanner.rs`)**
   - Removed redundant `std::fs::canonicalize()` per file (eliminated $O(\text{depth})$ `lstat`/`readlink` syscalls per file and duplicate `PathBuf` allocations; `(st_dev, st_ino)` deduplication already guarantees uniqueness).
   - Removed redundant per-directory sort (single `sort_unstable_by` at merge preserves exact deterministic canonical selection).
   - Zero-allocation byte-level `simple_glob_match`.
   - Parallel directory worker queue with `DirEntry::file_type()` fast path (avoids `lstat` on dirs/symlinks/special files).
   - *Impact:* `N=100,000` files dropped from `440.67 ms → 126.27 ms` (**3.49× faster**).
3. **Coalesced `ChunkMatch` runs + reusable verify scratch buffers (`src/dedup.rs`)**
   - Adjacent verified duplicate chunks from the same canonical source are coalesced into a single `copy_file_range(2)` syscall.
   - Reused two 512 KiB buffers across all chunk verifications in `clone_blocks_atomic`.
   - *Impact:* `run_128m` dropped from `93.81 ms → 55.66 ms` (**1.69× faster**).
4. **Lock-free sharded `par_map_with` + `FastBuildHasher` (`src/dedup.rs`, `src/hash.rs`)**
   - Replaced `Vec<Mutex<Option<R>>>` with per-worker local `Vec<(usize, R)>`.
   - Replaced SipHash-1-3 with `FastBuildHasher` on pre-mixed `FastHash` and integer keys, dropped redundant `chunk_size` key field, and pre-sized the chunk index.
5. **Single-subprocess `zpool get` (`src/zfs.rs`)**
   - Consolidated 9 separate `zpool get` subprocess forks into 1 call.
6. **Release symbol stripping (`Cargo.toml`)**
   - `strip = "debuginfo"` cut release binary size by **88.5%** (`7.30 MB → 839 KB`) while keeping function symbols for profiling.

### Rejected Experiment
- **4 MiB per-file scratch buffers** (tested during initial fast-hash pass): increased `scan` latency from `124.5 ms → 169.8 ms` due to Linux `mmap` + zero-page fault storms. Reverted to **reusable 512 KiB L2-friendly per-worker buffers**, which dropped scan latency to `35.8 ms` (16.3 ms on the 512 MiB corpus).

---

## 4. Logarithmic Scaling Sweeps (`1 → 100B`)

### 4.1 File-Count Scaling (`1 → 100B` files)

![File-Count Scaling](scaling_files.svg)

| Scale (files) | Label | Baseline (ms) | Optimized (ms) | Speedup | Optimized Peak RSS |
|---:|:---:|---:|---:|---:|---:|
| 1 | `M` | 0.684 | 0.982 | 0.70× | 2,620 KiB |
| 10 | `M` | 1.000 | 1.209 | 0.83× | 2,832 KiB |
| 100 | `M` | 1.714 | 1.757 | 0.98× | 4,860 KiB |
| 1K | `M` | 5.095 | 4.173 | 1.22× | 4,828 KiB |
| 10K | `M` | 38.833 | 16.564 | **2.34×** | 10,488 KiB |
| 100K | `M` | 440.668 | **126.268** | **3.49×** | 49,368 KiB |
| 1M | `P` | 4,426.1 | 1,227.6 | 3.61× | — |
| 10M | `P` | 44,261.2 | 12,243.4 | 3.62× | — |
| 100M | `P` | 442,612.2 | 122,400.9 | 3.62× | — |
| 1B | `P` | 4,426,121.6 | 1,223,975.8 | 3.62× | — |
| 10B | `P` | 44,261,216.2 | 12,239,725.4 | 3.62× | — |
| 100B | `P` | 442,612,162.2 | 122,397,221.3 | 3.62× | — |

*Crossover:* Parallel directory traversal beats single-threaded traversal starting at `N ≈ 200` files; below that, thread-spawn overhead adds ~0.2–0.3 ms.

### 4.2 Byte-Volume Scaling (`1 → 100B` bytes)

![Byte-Volume Scaling](scaling_bytes.svg)

| Scale (bytes) | Label | Baseline (ms) | Optimized (ms) | Optimized Throughput | Note |
|---:|:---:|---:|---:|---:|---|
| 1 – 100K | `N/A` | — | — | — | Below default 128 KiB ZFS recordsize / multi-file threshold |
| 1M | `M` | 1.653 | 1.808 | 527 MiB/s | Process + thread pool fixed overhead |
| 10M | `M` | 1.738 | 2.127 | 4,484 MiB/s | Fits in L3 cache |
| 100M | `M` | 5.320 | 4.688 | 20,343 MiB/s | Multi-core streaming |
| 1B (1 GB) | `M` | 25.253 | 24.983 | **38,173 MiB/s** | Memory-bandwidth saturated |
| 10B (10 GB) | `P` | 233.24 | 227.58 | 41,905 MiB/s | Linear $O(N)$ projection |
| 100B (100 GB) | `P` | 2,312.42 | 2,253.99 | 42,310 MiB/s | Linear $O(N)$ projection |

---

## 5. Correctness & Verification Gates

- `cargo test`: **6/6 passed** (including `test_shani_matches_scalar_differentially`, NIST SHA-256 vectors, `fast_hash128` streaming parity, glob, end-to-end dedup + manifest verify).
- `cargo build --release`: **0 warnings**.
- `./tests/vm/run_vm_tests.sh` (Ubuntu 24.04 Noble / OpenZFS 2.2.2, single-disk + cross-dataset + mirror + RAIDZ1): verified below.
