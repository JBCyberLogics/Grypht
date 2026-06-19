use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::HunterError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HunterGanConfig {
    pub siem_connections: Vec<SiemConnection>,
    pub gan_config: GanConfig,
    pub local_scan_threads: u8,
    pub yara_min_string_length: u32,
    pub max_concurrent_hunts: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiemConnection {
    pub id: String,
    pub platform: SiemPlatform,
    pub url: String,
    pub api_key: String,
    pub api_secret: String,
    pub verify_ssl: bool,
    pub timeout_seconds: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SiemPlatform {
    Splunk,
    Elasticsearch,
    MicrosoftSentinel,
    CrowdStrikeFalcon,
    SentinelOne,
    QRadar,
    ArcSight,
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GanConfig {
    pub batch_size: u32,
    pub learning_rate: f64,
    pub latent_dim: u32,
    pub training_epochs: u32,
    pub variants_per_cycle: u32,
    pub idle_cpu_threshold: f64,
    pub idle_time_required_seconds: u32,
}

impl HunterGanConfig {
    pub fn from_capability_map(cap_json: &str) -> Result<Self, HunterError> {
        if cap_json.trim().is_empty() {
            return Ok(HunterGanConfig {
                siem_connections: Vec::new(),
                gan_config: GanConfig {
                    batch_size: 64,
                    learning_rate: 0.0002,
                    latent_dim: 100,
                    training_epochs: 100,
                    variants_per_cycle: 50,
                    idle_cpu_threshold: 10.0,
                    idle_time_required_seconds: 300,
                },
                local_scan_threads: 4,
                yara_min_string_length: 32,
                max_concurrent_hunts: 2,
            });
        }

        let root: Value =
            serde_json::from_str(cap_json).map_err(|e| HunterError::ConfigError(e.to_string()))?;

        let cpu_core_count = root["cpu_core_count"].as_u64().unwrap_or(4) as u8;
        let _ram_total_gb = root["ram_total_gb"].as_f64().unwrap_or(4.0);
        let gpu_vram = root["gpu"]["devices"]
            .as_array()
            .and_then(|d| d.first())
            .and_then(|g| g["vram_size_bytes"].as_u64())
            .unwrap_or(0);

        let siem_connections = root["siem"]["connections"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| {
                        Some(SiemConnection {
                            id: v["id"].as_str()?.to_string(),
                            platform: match v["platform"].as_str()? {
                                "splunk" => SiemPlatform::Splunk,
                                "elasticsearch" => SiemPlatform::Elasticsearch,
                                "sentinel" => SiemPlatform::MicrosoftSentinel,
                                "crowdstrike" => SiemPlatform::CrowdStrikeFalcon,
                                "sentinelone" => SiemPlatform::SentinelOne,
                                "qradar" => SiemPlatform::QRadar,
                                "arcsight" => SiemPlatform::ArcSight,
                                _ => SiemPlatform::Custom,
                            },
                            url: v["url"].as_str()?.to_string(),
                            api_key: v["api_key"].as_str()?.to_string(),
                            api_secret: v["api_secret"].as_str()?.to_string(),
                            verify_ssl: v["verify_ssl"].as_bool().unwrap_or(true),
                            timeout_seconds: v["timeout_seconds"].as_u64().unwrap_or(30) as u32,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        let gan_config = GanConfig {
            batch_size: root["gan"]["batch_size"].as_u64().unwrap_or(64) as u32,
            learning_rate: root["gan"]["learning_rate"].as_f64().unwrap_or(0.0002),
            latent_dim: root["gan"]["latent_dim"].as_u64().unwrap_or(100) as u32,
            training_epochs: root["gan"]["training_epochs"].as_u64().unwrap_or(100) as u32,
            variants_per_cycle: root["gan"]["variants_per_cycle"].as_u64().unwrap_or(50) as u32,
            idle_cpu_threshold: root["gan"]["idle_cpu_threshold"].as_f64().unwrap_or(10.0),
            idle_time_required_seconds: root["gan"]["idle_time_required_seconds"]
                .as_u64()
                .unwrap_or(300) as u32,
        };

        let local_scan_threads = (cpu_core_count / 2).max(1).min(8) as u8;
        let yara_min_string_length = 32;
        let max_concurrent_hunts = if gpu_vram >= 2_147_483_648 { 4 } else { 2 };

        Ok(HunterGanConfig {
            siem_connections,
            gan_config,
            local_scan_threads,
            yara_min_string_length,
            max_concurrent_hunts,
        })
    }
}
