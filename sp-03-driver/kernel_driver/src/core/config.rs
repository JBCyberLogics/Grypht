use serde::{Deserialize, Serialize};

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
    pub fn from_capability_map(cap: &grapht::CapabilityMap) -> Self {
        let security_level = cap.derived_feature_configuration.security_level.clone();
        let storage_tier = cap
            .derived_feature_configuration
            .storage_performance_tier
            .clone();
        let power_mode = cap.derived_feature_configuration.power_profile.clone();
        let battery_percent = cap
            .power
            .batteries
            .first()
            .map(|b| b.capacity_percent as u8)
            .unwrap_or(100);

        CoreConfig {
            kernel_version: cap.operating_system.kernel_version.clone(),
            cpu_core_count: cap.cpu_core_count.min(255) as u8,
            ram_total_bytes: cap.memory.total_bytes,
            tpm_present: cap.tpm.present,
            tpm_version: cap.tpm.version.clone(),
            security_level,
            storage_tier,
            power_mode,
            battery_percent,
            ac_power: cap.power.ac_power_connected,
            event_ring_buffer_pages: 64,
            breakpoint_rotation_interval_us: 1000,
            integrity_check_interval_seconds: 60,
            heartbeat_interval_seconds: 5,
            max_hardware_breakpoints: 4,
            canary_file_count: 20,
            removable_media_monitoring: true,
        }
    }

    pub fn from_capability_json(json: &str) -> Result<Self, String> {
        let cap: grapht::CapabilityMap =
            serde_json::from_str(json).map_err(|e| format!("JSON parse error: {}", e))?;
        Ok(Self::from_capability_map(&cap))
    }
}
