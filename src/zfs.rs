//! OpenZFS pool and dataset inspection via `zpool` and `zfs` CLIs.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug)]
pub struct PoolInfo {
    pub name: String,
    pub health: String,
    pub size: u64,
    pub alloc: u64,
    pub free: u64,
    pub cap: u64,
    pub block_cloning_feature: String,
    pub bclone_used: u64,
    pub bclone_saved: u64,
    pub bclone_ratio: String,
    pub kernel_bclone_enabled: Option<bool>,
}

impl PoolInfo {
    pub fn block_cloning_ready(&self) -> bool {
        let feat_ok = self.block_cloning_feature == "enabled"
            || self.block_cloning_feature == "active";
        let kernel_ok = self.kernel_bclone_enabled.unwrap_or(true);
        feat_ok && kernel_ok
    }
}

#[derive(Clone, Debug)]
pub struct DatasetInfo {
    pub name: String,
    pub pool: String,
    pub mountpoint: PathBuf,
    pub recordsize: u64,
    #[allow(dead_code)]
    pub compression: String,
    #[allow(dead_code)]
    pub encryption: String,
    #[allow(dead_code)]
    pub dedup: String,
    pub has_snapshots: bool,
    pub snapshot_count: usize,
}

fn run_cmd(prog: &str, args: &[&str]) -> io::Result<String> {
    let output = Command::new(prog).args(args).output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(io::Error::other(format!(
            "{prog} {} failed: {stderr}",
            args.join(" ")
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim_end().to_string())
}

/// Lists all mounted ZFS filesystem datasets.
pub fn list_datasets() -> io::Result<Vec<DatasetInfo>> {
    let out = run_cmd(
        "zfs",
        &[
            "list",
            "-H",
            "-p",
            "-t",
            "filesystem",
            "-o",
            "name,mountpoint,recordsize,compression,encryption,dedup",
        ],
    )?;

    let snap_counts = count_snapshots_by_dataset().unwrap_or_default();

    let mut datasets = Vec::new();
    for line in out.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 6 {
            continue;
        }
        let name = cols[0].to_string();
        let mp = cols[1];
        if mp == "none" || mp == "legacy" || mp == "-" {
            continue;
        }
        let pool = name.split('/').next().unwrap_or(&name).to_string();
        let recordsize = cols[2].parse::<u64>().unwrap_or(131072);
        let snapshot_count = snap_counts.get(&name).copied().unwrap_or(0);
        datasets.push(DatasetInfo {
            name,
            pool,
            mountpoint: PathBuf::from(mp),
            recordsize,
            compression: cols[3].to_string(),
            encryption: cols[4].to_string(),
            dedup: cols[5].to_string(),
            has_snapshots: snapshot_count > 0,
            snapshot_count,
        });
    }
    Ok(datasets)
}

fn count_snapshots_by_dataset() -> io::Result<std::collections::HashMap<String, usize>> {
    let out = run_cmd("zfs", &["list", "-H", "-t", "snapshot", "-o", "name"])?;
    let mut map = std::collections::HashMap::new();
    for line in out.lines() {
        if let Some((ds, _snap)) = line.split_once('@') {
            *map.entry(ds.to_string()).or_insert(0) += 1;
        }
    }
    Ok(map)
}

/// Finds the dataset with the longest matching mountpoint for `path`.
pub fn dataset_for_path<'a>(datasets: &'a [DatasetInfo], path: &Path) -> Option<&'a DatasetInfo> {
    let canon = std::fs::canonicalize(path).ok()?;
    datasets
        .iter()
        .filter(|ds| canon == ds.mountpoint || canon.starts_with(&ds.mountpoint))
        .max_by_key(|ds| ds.mountpoint.as_os_str().len())
}

/// Queries ZFS pool properties including `feature@block_cloning` and BRT counters
/// in a single `zpool get` invocation (avoiding 9 separate subprocess forks).
pub fn get_pool_info(pool: &str) -> io::Result<PoolInfo> {
    let props_out = run_cmd(
        "zpool",
        &[
            "get",
            "-H",
            "-p",
            "-o",
            "property,value",
            "health,size,allocated,free,capacity,feature@block_cloning,bcloneused,bclonesaved",
            pool,
        ],
    )?;

    let mut map = std::collections::HashMap::new();
    for line in props_out.lines() {
        if let Some((k, v)) = line.split_once('\t') {
            map.insert(k, v);
        }
    }

    let health = map.get("health").copied().unwrap_or("UNKNOWN").to_string();
    let size = map.get("size").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let alloc = map.get("allocated").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let free = map.get("free").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let cap = map.get("capacity").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let block_cloning_feature = map
        .get("feature@block_cloning")
        .copied()
        .unwrap_or("unsupported")
        .to_string();
    let bclone_used = map
        .get("bcloneused")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let bclone_saved = map
        .get("bclonesaved")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);

    // bcloneratio is formatted as e.g. "3.25x" without -p, or compute directly from bclone_used/saved
    let bclone_ratio = if bclone_used > 0 {
        format!("{:.2}x", (bclone_used + bclone_saved) as f64 / (bclone_used as f64))
    } else {
        "1.00x".to_string()
    };

    let kernel_bclone_enabled = read_kernel_bclone_param();

    Ok(PoolInfo {
        name: pool.to_string(),
        health,
        size,
        alloc,
        free,
        cap,
        block_cloning_feature,
        bclone_used,
        bclone_saved,
        bclone_ratio,
        kernel_bclone_enabled,
    })
}

fn read_kernel_bclone_param() -> Option<bool> {
    let content = std::fs::read_to_string("/sys/module/zfs/parameters/zfs_bclone_enabled").ok()?;
    match content.trim() {
        "1" | "Y" | "y" | "true" => Some(true),
        "0" | "N" | "n" | "false" => Some(false),
        _ => None,
    }
}
