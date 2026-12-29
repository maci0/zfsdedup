#!/usr/bin/env python3
"""
Reproducible benchmark, profiling, and 1 -> 100B logarithmic scaling suite for zfsdedup.
Captures wall-clock distributions, throughput, peak RSS, page faults, perf hardware counters,
strace syscall summaries, and binary size into machine-readable JSON.
"""

import argparse
import hashlib
import json
import math
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

POWERS_OF_10 = [10**i for i in range(12)]  # 1 .. 100B


def run_cmd(cmd, check=True):
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def get_env_info(bin_path: Path):
    rev = run_cmd(["git", "rev-parse", "HEAD"], check=False).stdout.strip()
    rustc = run_cmd(["rustc", "--version"], check=False).stdout.strip()
    cpu_model = ""
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    cpu_model = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass
    return {
        "git_rev": rev,
        "hostname": platform.node(),
        "os": platform.platform(),
        "kernel": platform.release(),
        "cpu_model": cpu_model,
        "cpu_count": os.cpu_count(),
        "rustc": rustc,
        "binary_bytes": bin_path.stat().st_size,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def time_runs(cmd, runs=5, warmup=1):
    for _ in range(warmup):
        run_cmd(cmd)
    samples_ms = []
    last_stdout = ""
    for _ in range(runs):
        t0 = time.perf_counter()
        res = run_cmd(cmd)
        samples_ms.append((time.perf_counter() - t0) * 1000.0)
        last_stdout = res.stdout
    samples_sorted = sorted(samples_ms)
    return {
        "runs": runs,
        "samples_ms": [round(x, 3) for x in samples_ms],
        "min_ms": round(samples_sorted[0], 3),
        "median_ms": round(statistics.median(samples_sorted), 3),
        "mean_ms": round(statistics.mean(samples_sorted), 3),
        "p95_ms": round(samples_sorted[min(len(samples_sorted) - 1, int(math.ceil(0.95 * len(samples_sorted))) - 1)], 3),
        "stdev_ms": round(statistics.stdev(samples_sorted), 3) if len(samples_sorted) > 1 else 0.0,
        "stdout": last_stdout,
    }


def measure_rusage(cmd):
    """Captures peak RSS, page faults, CPU time, and context switches via /usr/bin/time -v."""
    if not shutil.which("/usr/bin/time"):
        return {}
    res = subprocess.run(["/usr/bin/time", "-v"] + cmd, capture_output=True, text=True)
    text = res.stderr
    def grab_int(pat):
        m = re.search(pat, text)
        return int(m.group(1)) if m else None
    def grab_float(pat):
        m = re.search(pat, text)
        return float(m.group(1)) if m else None
    return {
        "peak_rss_kib": grab_int(r"Maximum resident set size \(kbytes\):\s*(\d+)"),
        "minor_faults": grab_int(r"Minor \(reclaiming a frame\) page faults:\s*(\d+)"),
        "major_faults": grab_int(r"Major \(requiring I/O\) page faults:\s*(\d+)"),
        "user_sec": grab_float(r"User time \(seconds\):\s*([0-9.]+)"),
        "sys_sec": grab_float(r"System time \(seconds\):\s*([0-9.]+)"),
        "vol_ctx_switches": grab_int(r"Voluntary context switches:\s*(\d+)"),
        "invol_ctx_switches": grab_int(r"Involuntary context switches:\s*(\d+)"),
    }


def measure_perf_stat(cmd):
    """Captures hardware counters via perf stat (if permitted)."""
    if not shutil.which("perf"):
        return {}
    res = subprocess.run(
        ["perf", "stat", "-x,", "-e", "cycles,instructions,cache-references,cache-misses,branches,branch-misses"] + cmd,
        capture_output=True, text=True
    )
    if res.returncode != 0:
        return {"error": res.stderr.strip()[:200]}
    out = {}
    for line in res.stderr.splitlines():
        parts = line.split(",")
        if len(parts) >= 3:
            val_s, _, name = parts[0].strip(), parts[1], parts[2].strip()
            try:
                out[name] = int(val_s)
            except ValueError:
                pass
    if out.get("cycles") and out.get("instructions"):
        out["ipc"] = round(out["instructions"] / out["cycles"], 3)
    if out.get("cache-references") and out.get("cache-misses"):
        out["cache_miss_pct"] = round(100.0 * out["cache-misses"] / out["cache-references"], 3)
    return out


def measure_strace_summary(cmd):
    """Captures top syscalls and total syscall count via strace -f -c."""
    if not shutil.which("strace"):
        return {}
    res = subprocess.run(["strace", "-f", "-c"] + cmd, capture_output=True, text=True)
    top = []
    total_calls = None
    for line in res.stderr.splitlines():
        line = line.strip()
        if line.startswith("100.00"):
            parts = line.split()
            if len(parts) >= 4:
                try:
                    total_calls = int(parts[3])
                except ValueError:
                    pass
        elif re.match(r"^[0-9]+\.[0-9]+\s+", line):
            parts = line.split()
            if len(parts) >= 5:
                name = parts[-1]
                try:
                    calls = int(parts[3])
                    pct = float(parts[0])
                    top.append({"syscall": name, "calls": calls, "time_pct": pct})
                except ValueError:
                    pass
    return {"total_calls": total_calls, "top_syscalls": top[:10]}


def make_chunk_bytes(seed: int, size: int) -> bytes:
    out = bytearray()
    block = hashlib.sha256(seed.to_bytes(4, "little")).digest() * 4096  # 128 KiB
    idx = 0
    while len(out) < size:
        b = bytearray(block)
        b[0:8] = (seed * 1000003 + idx).to_bytes(8, "little")
        out.extend(b)
        idx += 1
    return bytes(out[:size])


def create_mixed_corpus(root: Path, total_bytes: int):
    """Creates a realistic mixed corpus (whole-file dupes, shared-prefix VM images, unique, sparse)."""
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)
    unit = max(131072, total_bytes // 16)
    unit = (unit // 131072) * 131072
    dup_data = make_chunk_bytes(1, unit)
    for i in range(6):
        (root / f"dup_{i}.bin").write_bytes(dup_data)
    shared = make_chunk_bytes(10, max(131072, unit // 2))
    for i in range(4):
        with open(root / f"vm_{i}.raw", "wb") as f:
            f.write(shared)
            f.write(make_chunk_bytes(100 + i, max(131072, unit - len(shared))))
    for i in range(4):
        (root / f"uniq_{i}.bin").write_bytes(make_chunk_bytes(200 + i, unit))
    # Sparse file with 2x128 KiB data + large hole
    with open(root / "sparse.raw", "wb") as f:
        f.write(shared[:131072])
        f.seek(max(1024 * 1024, unit * 2))
        f.write(shared[:131072])


def create_many_files_corpus(root: Path, n_files: int):
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)
    # Fan out into subdirectories of up to 1000 files each to keep dir lookups realistic
    dirs = max(1, (n_files + 999) // 1000)
    payload = b"A" * 4096
    for d in range(dirs):
        sub = root / f"d{d:04d}"
        sub.mkdir()
    for i in range(n_files):
        sub = root / f"d{i // 1000:04d}"
        p = sub / f"f{i:07d}.dat"
        with open(p, "wb") as f:
            if i < 20:
                f.write(payload)
            else:
                f.write(i.to_bytes(8, "little"))


def fit_linear_projection(measured_points):
    """Fits time_ms = a * scale + b on the largest measured points for honest projection."""
    pts = measured_points[-3:] if len(measured_points) >= 3 else measured_points
    xs = [p[0] for p in pts]
    ys = [p[1] for p in pts]
    if len(pts) < 2:
        slope = ys[0] / xs[0] if xs[0] else 0.0
        return slope, 0.0
    mx = sum(xs) / len(xs)
    my = sum(ys) / len(ys)
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    den = sum((x - mx) ** 2 for x in xs)
    slope = max(0.0, num / den) if den > 0 else ys[-1] / xs[-1]
    intercept = max(0.0, my - slope * mx)
    return slope, intercept


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True, help="Path to zfsdedup binary")
    ap.add_argument("--label", required=True, help="Run label (e.g. baseline, optimized)")
    ap.add_argument("--out", required=True, help="Output JSON path")
    ap.add_argument("--work", default="/tmp/zfsdedup_perf_work", help="Temp fixture dir")
    args = ap.parse_args()

    bin_path = Path(args.bin).resolve()
    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)

    result = {
        "label": args.label,
        "env": get_env_info(bin_path),
        "startup": {},
        "workloads": {},
        "scaling_files": [],
        "scaling_bytes": [],
    }

    # 1. Startup latency (--help)
    print(f"[{args.label}] Measuring startup latency...", flush=True)
    result["startup"] = time_runs([str(bin_path), "--help"], runs=15, warmup=3)
    result["startup"].pop("stdout", None)

    # 2. Primary mixed corpus (512 MiB allocated + sparse)
    corpus_512m = work / "corpus_512m"
    if not corpus_512m.exists():
        print(f"[{args.label}] Generating 512 MiB mixed corpus...", flush=True)
        create_mixed_corpus(corpus_512m, 512 * 1024 * 1024)

    scan_cmd = [str(bin_path), "scan", "--allow-non-zfs", "--json", str(corpus_512m)]
    print(f"[{args.label}] Benchmarking 512 MiB scan...", flush=True)
    scan_t = time_runs(scan_cmd, runs=7, warmup=2)
    scan_json = json.loads(scan_t.pop("stdout").strip())
    result["workloads"]["scan_512m"] = {
        "timing": scan_t,
        "throughput_mib_s": round(512.0 / (scan_t["median_ms"] / 1000.0), 2),
        "rusage": measure_rusage(scan_cmd),
        "perf": measure_perf_stat(scan_cmd),
        "strace": measure_strace_summary(scan_cmd),
        "report": scan_json,
    }

    # 3. Manifest write + verify (SHA-256) on 512 MiB corpus
    manifest_file = work / "manifest_512m.txt"
    man_cmd = [str(bin_path), "scan", "--allow-non-zfs", "--manifest", str(manifest_file), "--json", str(corpus_512m)]
    ver_cmd = [str(bin_path), "verify", "--json", str(manifest_file)]
    print(f"[{args.label}] Benchmarking 512 MiB manifest write + verify (SHA-256)...", flush=True)
    man_t = time_runs(man_cmd, runs=3, warmup=1)
    man_t.pop("stdout", None)
    ver_t = time_runs(ver_cmd, runs=3, warmup=1)
    ver_json = json.loads(ver_t.pop("stdout").strip())
    result["workloads"]["manifest_write_512m"] = {
        "timing": man_t,
        "throughput_mib_s": round(512.0 / (man_t["median_ms"] / 1000.0), 2),
        "rusage": measure_rusage(man_cmd),
        "perf": measure_perf_stat(man_cmd),
    }
    result["workloads"]["manifest_verify_512m"] = {
        "timing": ver_t,
        "throughput_mib_s": round(512.0 / (ver_t["median_ms"] / 1000.0), 2),
        "rusage": measure_rusage(ver_cmd),
        "perf": measure_perf_stat(ver_cmd),
        "report": ver_json,
    }

    # 4. End-to-end `run` (actual file/block verification + atomic rewrite) on 128 MiB corpus
    print(f"[{args.label}] Benchmarking 128 MiB end-to-end dedup run...", flush=True)
    run_samples = []
    run_report = None
    for _ in range(3):
        c128 = work / "corpus_128m_run"
        create_mixed_corpus(c128, 128 * 1024 * 1024)
        cmd = [str(bin_path), "run", "--allow-non-zfs", "--json", str(c128)]
        t0 = time.perf_counter()
        r = run_cmd(cmd)
        run_samples.append((time.perf_counter() - t0) * 1000.0)
        run_report = json.loads(r.stdout.strip())
    c128 = work / "corpus_128m_run"
    create_mixed_corpus(c128, 128 * 1024 * 1024)
    run_rusage = measure_rusage([str(bin_path), "run", "--allow-non-zfs", "--json", str(c128)])
    shutil.rmtree(c128, ignore_errors=True)
    result["workloads"]["run_128m"] = {
        "timing": {
            "runs": len(run_samples),
            "samples_ms": [round(x, 3) for x in run_samples],
            "min_ms": round(min(run_samples), 3),
            "median_ms": round(statistics.median(run_samples), 3),
            "mean_ms": round(statistics.mean(run_samples), 3),
        },
        "throughput_mib_s": round(128.0 / (statistics.median(run_samples) / 1000.0), 2),
        "rusage": run_rusage,
        "report": run_report,
    }

    # 5. Logarithmic scaling sweep: File count (1 -> 100B, M up to 100K, P for 1M..100B)
    print(f"[{args.label}] Running 1 -> 100B file-count scaling sweep...", flush=True)
    measured_file_pts = []
    measured_file_rows = {}
    for n in [1, 10, 100, 1000, 10000, 100000]:
        fdir = work / f"files_{n}"
        if not fdir.exists():
            create_many_files_corpus(fdir, n)
        cmd = [str(bin_path), "scan", "--allow-non-zfs", "--min-size", "1", "--exclude", "*.nope", "--json", str(fdir)]
        t = time_runs(cmd, runs=3 if n <= 10000 else 2, warmup=1)
        t.pop("stdout", None)
        ru = measure_rusage(cmd)
        measured_file_pts.append((n, t["median_ms"]))
        measured_file_rows[n] = {
            "scale": n,
            "label": "M",
            "median_ms": t["median_ms"],
            "per_op_us": round((t["median_ms"] * 1000.0) / n, 4),
            "peak_rss_kib": ru.get("peak_rss_kib"),
        }
    slope_f, inter_f = fit_linear_projection(measured_file_pts)
    for p10 in POWERS_OF_10:
        if p10 in measured_file_rows:
            result["scaling_files"].append(measured_file_rows[p10])
        else:
            proj_ms = round(slope_f * p10 + inter_f, 2)
            result["scaling_files"].append({
                "scale": p10,
                "label": "P",
                "median_ms": proj_ms,
                "per_op_us": round((proj_ms * 1000.0) / p10, 4),
                "note": "Linear O(N) projection from 1K-100K measured sweep (host inode/RAM cap)",
            })

    # 6. Logarithmic scaling sweep: Byte volume (1 -> 100B, M for 1M..1G, N/A < 1M below recordsize, P for 10B..100B)
    print(f"[{args.label}] Running 1 -> 100B byte-volume scaling sweep...", flush=True)
    measured_byte_pts = []
    measured_byte_rows = {}
    for sz in [10**6, 10**7, 10**8, 10**9]:
        bdir = work / f"bytes_{sz}"
        if not bdir.exists():
            create_mixed_corpus(bdir, sz)
        cmd = [str(bin_path), "scan", "--allow-non-zfs", "--json", str(bdir)]
        t = time_runs(cmd, runs=3 if sz <= 10**8 else 2, warmup=1)
        t.pop("stdout", None)
        ru = measure_rusage(cmd)
        measured_byte_pts.append((sz, t["median_ms"]))
        measured_byte_rows[sz] = {
            "scale": sz,
            "label": "M",
            "median_ms": t["median_ms"],
            "throughput_mib_s": round((sz / (1024 * 1024)) / (t["median_ms"] / 1000.0), 2),
            "peak_rss_kib": ru.get("peak_rss_kib"),
        }
    slope_b, inter_b = fit_linear_projection(measured_byte_pts)
    for p10 in POWERS_OF_10:
        if p10 in measured_byte_rows:
            result["scaling_bytes"].append(measured_byte_rows[p10])
        elif p10 < 10**6:
            result["scaling_bytes"].append({
                "scale": p10,
                "label": "N/A",
                "median_ms": None,
                "note": "Below default 128 KiB ZFS recordsize / multi-file corpus threshold",
            })
        else:
            proj_ms = round(slope_b * p10 + inter_b, 2)
            result["scaling_bytes"].append({
                "scale": p10,
                "label": "P",
                "median_ms": proj_ms,
                "throughput_mib_s": round((p10 / (1024 * 1024)) / (proj_ms / 1000.0), 2) if proj_ms > 0 else None,
                "note": "Linear O(N) projection from 10M-1G measured sweep (NVMe/RAM cache limit)",
            })

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2) + "\n")
    print(f"[{args.label}] Saved results to {out_path}")


if __name__ == "__main__":
    main()
