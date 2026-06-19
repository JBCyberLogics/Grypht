use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::StaticAIError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AIConfig {
    pub models_to_load: Vec<String>,
    pub execution_provider: String,
    pub inference_precision: String,
    pub thread_pool_size: u8,
    pub cache_max_entries: usize,
    pub max_file_size_bytes: u64,
    pub max_concurrent_analyses: u8,
    pub model_directory: String,
}

impl AIConfig {
    pub fn from_capability_map(cap_json: &str) -> Result<Self, StaticAIError> {
        if cap_json.trim().is_empty() {
            return Ok(AIConfig {
                models_to_load: vec!["tiny".into()],
                execution_provider: "CPU".into(),
                inference_precision: "FP32".into(),
                thread_pool_size: 2,
                cache_max_entries: 5000,
                max_file_size_bytes: 536_870_912,
                max_concurrent_analyses: 4,
                model_directory: "/var/lib/grypht/models".into(),
            });
        }
        let root: Value = serde_json::from_str(cap_json)
            .map_err(|e| StaticAIError::ConfigInvalid(e.to_string()))?;

        let cpu_core_count = root["cpu_core_count"].as_u64().unwrap_or(4) as u8;
        let ram_total_gb = root["ram_total_gb"].as_f64().unwrap_or(4.0);
        let has_avx2 = root["cpu"]["features"]
            .as_array()
            .map(|f| f.iter().any(|v| v == "avx2"))
            .unwrap_or(false);

        let gpu_vram = root["gpu"]["devices"]
            .as_array()
            .and_then(|d| d.first())
            .and_then(|g| g["vram_size_bytes"].as_u64())
            .unwrap_or(0);

        let models_to_load = if gpu_vram >= 2_147_483_648 {
            vec!["vit".into(), "cnn".into()]
        } else if ram_total_gb >= 8.0 && has_avx2 {
            vec!["cnn".into(), "gnn".into()]
        } else {
            vec!["tiny".into()]
        };

        let execution_provider = if gpu_vram >= 2_147_483_648 {
            "CUDA".into()
        } else {
            "CPU".into()
        };

        let inference_precision = if gpu_vram >= 2_147_483_648 {
            "FP16".into()
        } else if has_avx2 {
            "FP32".into()
        } else {
            "INT8".into()
        };

        let thread_pool_size = (cpu_core_count / 2).max(1).min(8);
        let cache_max_entries = if ram_total_gb >= 8.0 { 10000 } else { 5000 };
        let max_file_size_bytes = if ram_total_gb >= 8.0 {
            1_073_741_824
        } else {
            536_870_912
        };
        let max_concurrent_analyses = thread_pool_size * 2;
        let model_directory = "/var/lib/grypht/models".into();

        Ok(AIConfig {
            models_to_load,
            execution_provider,
            inference_precision,
            thread_pool_size,
            cache_max_entries,
            max_file_size_bytes,
            max_concurrent_analyses,
            model_directory,
        })
    }
}
