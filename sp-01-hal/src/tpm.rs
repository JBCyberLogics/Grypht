use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::log::ProbeLog;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tpm {
    pub present: bool,
    pub version: Option<String>,
    pub manufacturer: Option<String>,
    pub spec_version: Option<String>,
}

pub fn collect(log: &mut ProbeLog) -> Tpm {
    let tpm0_exists = Path::new("/dev/tpm0").exists();
    let tpmrm0_exists = Path::new("/dev/tpmrm0").exists();
    let present = tpm0_exists || tpmrm0_exists;

    let (version, manufacturer, spec_version) = if present {
        let caps = read_sysfs_tpm_caps();
        caps
    } else {
        (None, None, None)
    };

    if !present {
        log.warnings.push("No TPM device found".into());
    }

    Tpm {
        present,
        version,
        manufacturer,
        spec_version,
    }
}

fn read_sysfs_tpm_caps() -> (Option<String>, Option<String>, Option<String>) {
    let tpm_dir = Path::new("/sys/class/tpm/tpm0");
    if !tpm_dir.exists() {
        return (None, None, None);
    }

    let version = std::fs::read_to_string(tpm_dir.join("device/version"))
        .ok()
        .map(|s| s.trim().to_string());

    let manufacturer = std::fs::read_to_string(tpm_dir.join("device/manufacturer"))
        .ok()
        .map(|s| s.trim().to_string());

    let spec_version = std::fs::read_to_string(tpm_dir.join("device/caps"))
        .ok()
        .and_then(|s| {
            for line in s.lines() {
                if line.contains("Spec") && line.contains("Version") {
                    let parts: Vec<&str> = line.split(':').collect();
                    if parts.len() >= 2 {
                        return Some(parts[1].trim().to_string());
                    }
                }
            }
            None
        });

    (version, manufacturer, spec_version)
}
