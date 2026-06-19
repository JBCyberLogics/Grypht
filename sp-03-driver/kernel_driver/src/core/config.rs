use serde::{Deserialize, Serialize};
use serde_json::Value;

impl Default for CoreConfig {
    fn default() -> Self {
        CoreConfig {
            kernel_version: String::new(),
            cpu_core_count: 0,
            ram_total_bytes: 8_589_934_592,
            tpm_present: false,
            tpm_version: None,
            security_level: "Low".into(),
            storage_tier: "SSD_Standard".into(),
            power_mode: "Desktop".into(),
            battery_percent: 100,
            ac_power: true,
            event_ring_buffer_pages: 64,
            breakpoint_rotation_interval_us: 1000,
            integrity_check_interval_seconds: 60,
            heartbeat_interval_seconds: 5,
            max_hardware_breakpoints: 4,
            canary_file_count: 20,
            removable_media_monitoring: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreConfig {
    pub kernel_version: String,
    pub cpu_core_count: u8,
    pub ram_total_bytes: u64,
    pub tpm_present: bool,
    pub tpm_version: Option<String>,
    pub security_level: String,
    pub storage_tier: String,
    pub power_mode: String,
    pub battery_percent: u8,
    pub ac_power: bool,
    pub event_ring_buffer_pages: u32,
    pub breakpoint_rotation_interval_us: u64,
    pub integrity_check_interval_seconds: u64,
    pub heartbeat_interval_seconds: u64,
    pub max_hardware_breakpoints: u8,
    pub canary_file_count: u8,
    pub removable_media_monitoring: bool,
}

impl CoreConfig {
    pub fn from_capability_json(json: &str) -> Result<Self, String> {
        let root: Value =
            serde_json::from_str(json).map_err(|e| format!("JSON parse error: {}", e))?;

        let cpu_core_count = root["cpu_core_count"].as_u64().unwrap_or(4) as u32;
        let ram_total_bytes = root["memory"]["total_bytes"].as_u64().unwrap_or(8_589_934_592);
        let tpm_present = root["tpm"]["present"].as_bool().unwrap_or(false);
        let tpm_version = root["tpm"]["version"].as_str().map(String::from);
        let kernel_version = root["operating_system"]["kernel_version"]
            .as_str()
            .unwrap_or("unknown")
            .to_string();

        let drv = &root["derived_feature_configuration"];
        let security_level = drv["security_level"].as_str().unwrap_or("Low").to_string();
        let storage_tier = drv["storage_performance_tier"]
            .as_str()
            .unwrap_or("SSD_Standard")
            .to_string();
        let power_mode = drv["power_profile"].as_str().unwrap_or("Desktop").to_string();

        let power_obj = &root["power"];
        let _has_battery = power_obj["has_battery"].as_bool().unwrap_or(false);
        let ac_power = power_obj["ac_power_connected"].as_bool().unwrap_or(true);
        let battery_percent = power_obj["batteries"]
            .as_array()
            .and_then(|b| b.first())
            .and_then(|b| b["capacity_percent"].as_f64())
            .map(|p| p as u8)
            .unwrap_or(100);

        Ok(CoreConfig {
            kernel_version,
            cpu_core_count: cpu_core_count.min(255) as u8,
            ram_total_bytes,
            tpm_present,
            tpm_version,
            security_level,
            storage_tier,
            power_mode,
            battery_percent,
            ac_power,
            event_ring_buffer_pages: 64,
            breakpoint_rotation_interval_us: 1000,
            integrity_check_interval_seconds: 60,
            heartbeat_interval_seconds: 5,
            max_hardware_breakpoints: 4,
            canary_file_count: 20,
            removable_media_monitoring: true,
        })
    }
}
