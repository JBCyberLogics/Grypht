use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::UvmError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UvmConfig {
    pub max_vms: u32,
    pub vm_memory_mb: u64,
    pub vm_timeout_seconds: u64,
    pub sandbox_temp_dir: String,
    pub enable_networking: bool,
    pub enable_filesystem: bool,
    pub snapshot_dir: String,
    pub max_concurrent_executions: u32,
}

impl UvmConfig {
    pub fn from_capability_map(cap_json: &str) -> Result<Self, UvmError> {
        if cap_json.trim().is_empty() {
            return Ok(UvmConfig {
                max_vms: 2,
                vm_memory_mb: 512,
                vm_timeout_seconds: 30,
                sandbox_temp_dir: "/tmp/grypht_sandbox".into(),
                enable_networking: false,
                enable_filesystem: true,
                snapshot_dir: "/var/lib/grypht/snapshots".into(),
                max_concurrent_executions: 4,
            });
        }
        let root: Value = serde_json::from_str(cap_json)
            .map_err(|e| UvmError::ConfigInvalid(e.to_string()))?;

        let cpu_core_count = root["cpu_core_count"].as_u64().unwrap_or(4);
        let ram_total_gb = root["ram_total_gb"].as_f64().unwrap_or(4.0);

        let max_vms = (cpu_core_count as u32).max(1).min(16);
        let vm_memory_mb = if ram_total_gb >= 16.0 {
            2048
        } else if ram_total_gb >= 8.0 {
            1024
        } else {
            512
        };
        let vm_timeout_seconds = 30;
        let sandbox_temp_dir = "/tmp/grypht_sandbox".into();
        let enable_networking = false;
        let enable_filesystem = true;
        let snapshot_dir = "/var/lib/grypht/snapshots".into();
        let max_concurrent_executions = (cpu_core_count as u32 * 2).max(1);

        Ok(UvmConfig {
            max_vms,
            vm_memory_mb,
            vm_timeout_seconds,
            sandbox_temp_dir,
            enable_networking,
            enable_filesystem,
            snapshot_dir,
            max_concurrent_executions,
        })
    }
}
