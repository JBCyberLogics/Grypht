use serde::{Deserialize, Serialize};

use crate::log::ProbeLog;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuDevice {
    pub vendor: String,
    pub model: String,
    pub pcie_address: String,
    pub driver: String,
    pub vram_size_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Gpu {
    pub devices: Vec<GpuDevice>,
}

pub fn collect(log: &mut ProbeLog) -> Gpu {
    let mut devices = Vec::new();
    let pci_root = Path::new("/sys/bus/pci/devices");

    if pci_root.exists() {
        if let Ok(entries) = std::fs::read_dir(pci_root) {
            for entry in entries.flatten() {
                let class_path = entry.path().join("class");
                let class = match std::fs::read_to_string(&class_path) {
                    Ok(c) => c.trim().to_string(),
                    Err(_) => continue,
                };
                // PCI class 0x03 = Display Controller
                if !class.starts_with("0x03") && !class.starts_with("0300") {
                    continue;
                }

                let pcie_address = entry
                    .file_name()
                    .to_string_lossy()
                    .replace('_', ":");

                let vendor = read_pci_id(entry.path().join("vendor"));
                let device_id = read_pci_id(entry.path().join("device"));
                let model = format!("{} / {}", vendor, device_id);

                let driver = std::fs::read_link(entry.path().join("driver"))
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                    .unwrap_or_default();

                let vram = detect_vram(&entry.path(), &pcie_address);

                devices.push(GpuDevice {
                    vendor: vendor.trim().to_string(),
                    model: model.trim().to_string(),
                    pcie_address,
                    driver,
                    vram_size_bytes: vram,
                });
            }
        }
    }

    if devices.is_empty() {
        log.warnings.push("No GPU devices found via sysfs".into());
    }

    Gpu { devices }
}

use std::path::Path;

fn read_pci_id(path: std::path::PathBuf) -> String {
    std::fs::read_to_string(&path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn detect_vram(_path: &std::path::Path, _pcie_addr: &str) -> Option<u64> {
    // Check DRM VRAM total
    if let Ok(drm_dir) = std::fs::read_dir("/sys/class/drm") {
        for entry in drm_dir.flatten() {
            let vram_path = entry.path().join("device").join("mem_info_vram_total");
            if let Ok(s) = std::fs::read_to_string(&vram_path) {
                if let Ok(bytes) = s.trim().parse::<u64>() {
                    if bytes > 0 {
                        return Some(bytes);
                    }
                }
            }
        }
    }
    None
}
