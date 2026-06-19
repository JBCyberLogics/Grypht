use nix::sys::utsname::uname;
use serde::{Deserialize, Serialize};

use crate::log::ProbeLog;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatingSystem {
    pub name: String,
    pub kernel_version: String,
    pub version_id: String,
    pub architecture: String,
    pub uptime_seconds: u64,
}

pub fn collect(_log: &mut ProbeLog) -> OperatingSystem {
    let kernel_version = uname()
        .map(|u| u.release().to_string_lossy().into_owned())
        .unwrap_or_default();

    let architecture = std::env::consts::ARCH.to_string();
    let (name, version_id) = read_os_release();

    let uptime = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|s| s as u64)
        .unwrap_or(0);

    OperatingSystem {
        name,
        kernel_version,
        version_id,
        architecture,
        uptime_seconds: uptime,
    }
}

fn read_os_release() -> (String, String) {
    let paths = ["/etc/os-release", "/usr/lib/os-release"];
    let mut name = String::new();
    let mut version_id = String::new();

    for path in &paths {
        if let Ok(content) = std::fs::read_to_string(path) {
            for line in content.lines() {
                if let Some(val) = line.strip_prefix("NAME=") {
                    name = val.trim_matches('"').to_string();
                } else if let Some(val) = line.strip_prefix("VERSION_ID=") {
                    version_id = val.trim_matches('"').to_string();
                }
            }
            if !name.is_empty() {
                break;
            }
        }
    }

    if name.is_empty() {
        name = std::env::consts::OS.to_string();
    }

    (name, version_id)
}
