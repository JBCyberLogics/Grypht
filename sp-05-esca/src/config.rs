use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::EscaError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscaConfig {
    pub sampling_rate: f64,
    pub fft_window_size: usize,
    pub channels: u8,
    pub threshold_benign: f32,
    pub threshold_suspicious: f32,
    pub threshold_attack: f32,
    pub sample_interval_us: u64,
    pub scale_factor: f32,
    pub detection_mode: String,
    pub bus_path: String,
    pub endpoint_id: u32,
    pub endpoint_name: String,
}

impl EscaConfig {
    pub fn from_capability_map(cap_json: &str) -> Result<Self, EscaError> {
        if cap_json.trim().is_empty() {
            return Ok(EscaConfig::default());
        }
        let root: Value =
            serde_json::from_str(cap_json).map_err(|e| EscaError::ConfigInvalid(e.to_string()))?;

        let cpu_core_count = root["cpu_core_count"].as_u64().unwrap_or(4);
        let ram_total_gb = root["ram_total_gb"].as_f64().unwrap_or(4.0);
        let cpu_freq_mhz = root["cpu"]["frequency_mhz"].as_f64().unwrap_or(2400.0);

        let bus_path = std::env::var("GRYPHT_BUS_SOCKET").unwrap_or_else(|_| {
            root["bus_path"]
                .as_str()
                .unwrap_or("/var/run/grypht/bus.sock")
                .to_string()
        });

        let sampling_rate = if cpu_freq_mhz >= 3000.0 {
            1_000_000.0
        } else if cpu_freq_mhz >= 2000.0 {
            500_000.0
        } else {
            100_000.0
        };

        let fft_window_size = if ram_total_gb >= 8.0 { 2048 } else { 1024 };

        let channels = if cpu_core_count >= 8 { 4 } else { 2 };

        let threshold_benign = 0.3;
        let threshold_suspicious = 0.6;
        let threshold_attack = 0.85;

        let sample_interval_us = (1_000_000.0 / sampling_rate * 1_000_000.0) as u64;

        let scale_factor = (cpu_freq_mhz / 2400.0) as f32 * 1e-5;

        let detection_mode = "hybrid".into();
        let endpoint_id = root["endpoints"]["esca"]["id"].as_u64().unwrap_or(3) as u32;
        let endpoint_name = root["endpoints"]["esca"]["name"]
            .as_str()
            .unwrap_or("esca_engine")
            .to_string();

        Ok(EscaConfig {
            sampling_rate,
            fft_window_size,
            channels,
            threshold_benign,
            threshold_suspicious,
            threshold_attack,
            sample_interval_us,
            scale_factor,
            detection_mode,
            bus_path,
            endpoint_id,
            endpoint_name,
        })
    }
}

impl Default for EscaConfig {
    fn default() -> Self {
        EscaConfig {
            sampling_rate: 500_000.0,
            fft_window_size: 1024,
            channels: 2,
            threshold_benign: 0.3,
            threshold_suspicious: 0.6,
            threshold_attack: 0.85,
            sample_interval_us: 2,
            scale_factor: 1e-5,
            detection_mode: "hybrid".into(),
            bus_path: std::env::var("GRYPHT_BUS_SOCKET")
                .unwrap_or_else(|_| "/var/run/grypht/bus.sock".into()),
            endpoint_id: 3,
            endpoint_name: "esca_engine".into(),
        }
    }
}
