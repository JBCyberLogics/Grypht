use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::BehavioralError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehavioralConfig {
    pub monitoring_interval_ms: u64,
    pub max_profiles: usize,
    pub anomaly_threshold: f64,
    pub syscall_window_size: usize,
    pub enable_process_tracking: bool,
    pub enable_network_monitoring: bool,
    pub history_retention_hours: u64,
}

impl BehavioralConfig {
    pub fn from_capability_map(cap_json: &str) -> Result<Self, BehavioralError> {
        if cap_json.trim().is_empty() {
            return Ok(BehavioralConfig {
                monitoring_interval_ms: 2000,
                max_profiles: 5000,
                anomaly_threshold: 0.65,
                syscall_window_size: 500,
                enable_process_tracking: true,
                enable_network_monitoring: false,
                history_retention_hours: 24,
            });
        }
        let root: Value = serde_json::from_str(cap_json)
            .map_err(|e| BehavioralError::ConfigInvalid(e.to_string()))?;

        let ram_total_bytes = root["memory"]["total_bytes"]
            .as_u64()
            .unwrap_or(8_589_934_592);
        let ram_total_gb = ram_total_bytes / 1_073_741_824;
        let cpu_core_count = root["cpu_core_count"].as_u64().unwrap_or(4);
        let sec_level = root["derived_feature_configuration"]["security_level"]
            .as_str()
            .unwrap_or("Low");

        let monitoring_interval_ms = if cpu_core_count >= 8 { 1000 } else { 2000 };
        let max_profiles = if ram_total_gb >= 8 { 10000 } else { 5000 };
        let anomaly_threshold = match sec_level {
            "High" | "Maximum" => 0.45,
            "Medium" => 0.55,
            _ => 0.65,
        };
        let syscall_window_size = if ram_total_gb >= 8 { 1000 } else { 500 };
        let enable_process_tracking = true;
        let enable_network_monitoring = ram_total_gb >= 8;
        let history_retention_hours = 24;

        Ok(BehavioralConfig {
            monitoring_interval_ms,
            max_profiles,
            anomaly_threshold,
            syscall_window_size,
            enable_process_tracking,
            enable_network_monitoring,
            history_retention_hours,
        })
    }
}
