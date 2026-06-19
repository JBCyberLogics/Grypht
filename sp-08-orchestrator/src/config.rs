use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::OrchestratorError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrchestratorConfig {
    pub thread_pool_size: u8,
    pub event_buffer_capacity: usize,
    pub fusion_prior: f64,
    pub critical_threshold: f64,
    pub high_threshold: f64,
    pub medium_threshold: f64,
    pub event_history_size: usize,
    pub heartbeat_timeout_ms: u64,
    pub platform: String,
}

impl OrchestratorConfig {
    pub fn from_capability_map(cap_json: &str) -> Result<Self, OrchestratorError> {
        if cap_json.trim().is_empty() {
            return Ok(OrchestratorConfig {
                thread_pool_size: 4,
                event_buffer_capacity: 10000,
                fusion_prior: 0.001,
                critical_threshold: 0.92,
                high_threshold: 0.75,
                medium_threshold: 0.50,
                event_history_size: 10000,
                heartbeat_timeout_ms: 5000,
                platform: "linux".into(),
            });
        }
        let root: Value = serde_json::from_str(cap_json)
            .map_err(|e| OrchestratorError::ConfigError(e.to_string()))?;

        let cpu_core_count = root["cpu_core_count"].as_u64().unwrap_or(4) as u8;
        let ram_total_gb = root["ram_total_gb"].as_f64().unwrap_or(4.0);
        let platform = root["operating_system"]["name"]
            .as_str()
            .or_else(|| root["platform"].as_str())
            .unwrap_or("linux")
            .to_string();

        let thread_pool_size = (cpu_core_count / 2).max(2).min(16);
        let event_buffer_capacity = if ram_total_gb >= 8.0 { 50000 } else { 10000 };
        let event_history_size = if ram_total_gb >= 16.0 { 50000 } else { 10000 };

        Ok(OrchestratorConfig {
            thread_pool_size,
            event_buffer_capacity,
            fusion_prior: 0.001,
            critical_threshold: 0.92,
            high_threshold: 0.75,
            medium_threshold: 0.50,
            event_history_size,
            heartbeat_timeout_ms: 5000,
            platform,
        })
    }
}
