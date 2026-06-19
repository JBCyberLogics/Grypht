use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::log::ProbeLog;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Partition {
    pub name: String,
    pub size_bytes: u64,
    pub mount_point: Option<String>,
    pub filesystem: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Disk {
    pub name: String,
    pub model: String,
    pub size_bytes: u64,
    pub is_removable: bool,
    pub is_rotational: bool,
    pub partitions: Vec<Partition>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Storage {
    pub disks: Vec<Disk>,
}

pub fn collect(log: &mut ProbeLog) -> Storage {
    let mut disks = Vec::new();

    let block_dir = Path::new("/sys/block");
    if block_dir.exists() {
        if let Ok(entries) = std::fs::read_dir(block_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();

                // Only physical devices (sd*, nvme*, vd*, nbd*, mmcblk*)
                if !name.starts_with("sd")
                    && !name.starts_with("nvme")
                    && !name.starts_with("vd")
                    && !name.starts_with("mmcblk")
                {
                    continue;
                }

                let dev_path = entry.path();
                let size_sectors = std::fs::read_to_string(dev_path.join("size"))
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .unwrap_or(0);

                let size_bytes = size_sectors * 512;

                let model = read_attr(&dev_path, "device/model");
                let removable = read_attr(&dev_path, "removable") == "1";
                let rotational = read_attr(&dev_path, "queue/rotational") == "1";
                let partitions = scan_partitions(&name);

                disks.push(Disk {
                    name,
                    model,
                    size_bytes,
                    is_removable: removable,
                    is_rotational: rotational,
                    partitions,
                });
            }
        }
    }

    if disks.is_empty() {
        log.warnings.push("No block devices found via sysfs".into());
    }

    Storage { disks }
}

fn read_attr(dev_path: &Path, attr: &str) -> String {
    std::fs::read_to_string(dev_path.join(attr))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn scan_partitions(dev_name: &str) -> Vec<Partition> {
    let mut partitions = Vec::new();
    let mounts = load_mounts();

    let prefix = format!("/sys/block/{}/{}", dev_name, dev_name);
    let part_dir = Path::new(&prefix)
        .parent()
        .unwrap_or(Path::new("/sys/block"));

    if let Ok(entries) = std::fs::read_dir(part_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == dev_name || !name.starts_with(dev_name) {
                continue;
            }

            let size_sectors = std::fs::read_to_string(entry.path().join("size"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);

            let size_bytes = size_sectors * 512;
            let (mount_point, filesystem) = mounts
                .get(&name)
                .map(|m| (Some(m.mount_point.clone()), Some(m.filesystem.clone())))
                .unwrap_or((None, None));

            partitions.push(Partition {
                name,
                size_bytes,
                mount_point,
                filesystem,
            });
        }
    }

    partitions
}

struct MountInfo {
    mount_point: String,
    filesystem: String,
}

fn load_mounts() -> std::collections::HashMap<String, MountInfo> {
    let mut map = std::collections::HashMap::new();
    if let Ok(content) = std::fs::read_to_string("/proc/mounts") {
        for line in content.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 {
                let dev = parts[0].trim_start_matches("/dev/");
                let mnt = parts[1].to_string();
                let fs = parts[2].to_string();
                map.insert(
                    dev.to_string(),
                    MountInfo {
                        mount_point: mnt,
                        filesystem: fs,
                    },
                );
            }
        }
    }
    map
}
