use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::BusError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BusConfig {
    pub node_identity: String,
    pub hardware_aes_ni: bool,
    pub hardware_sha_ni: bool,
    pub cpu_simd_level: u8,
    pub cpu_core_count: u8,
    pub ram_total_gb: f64,
    pub tpm_available: bool,
    pub tpm_version: Option<String>,
    pub max_message_size: usize,
    pub max_connections: usize,
    pub message_timeout_ms: u64,
    pub platform: String,
    #[serde(skip)]
    pub session_key: [u8; 32],
}

impl BusConfig {
    pub fn from_capability_map(cap_json: &str) -> Result<Self, BusError> {
        #[derive(Deserialize)]
        struct CapabilityMap {
            cpu_core_count: u32,
            ram_total_gb: f64,
            metadata: Metadata,
            cpu: Cpu,
            tpm: Tpm,
            operating_system: Os,
        }

        #[derive(Deserialize)]
        struct Metadata {
            probe_id: String,
        }

        #[derive(Deserialize)]
        struct Cpu {
            features: Vec<String>,
        }

        #[derive(Deserialize)]
        struct Tpm {
            present: bool,
            version: Option<String>,
        }

        #[derive(Deserialize)]
        struct Os {
            name: String,
        }

        let cap: CapabilityMap =
            serde_json::from_str(cap_json).map_err(|e| BusError::ConfigError(e.to_string()))?;

        let node_identity = cap.metadata.probe_id;
        let hardware_aes_ni = cap.cpu.features.iter().any(|f| f == "aes");
        let hardware_sha_ni = cap.cpu.features.iter().any(|f| f == "sha");

        let cpu_simd_level: u8 = {
            if cap.cpu.features.iter().any(|f| f.starts_with("avx512")) {
                4
            } else if cap.cpu.features.iter().any(|f| f == "avx2") {
                3
            } else if cap.cpu.features.iter().any(|f| f == "avx") {
                2
            } else if cap.cpu.features.iter().any(|f| f == "sse4.2" || f == "sse4.1") {
                1
            } else {
                0
            }
        };

        let cpu_core_count = cap.cpu_core_count.min(255) as u8;
        let ram_total_gb = cap.ram_total_gb;
        let tpm_available = cap.tpm.present;
        let tpm_version = cap.tpm.version;
        let platform = cap.operating_system.name;

        let max_message_size = if ram_total_gb >= 8.0 {
            1_048_576 // 1 MB
        } else if ram_total_gb >= 4.0 {
            524_288 // 512 KB
        } else {
            65_536 // 64 KB
        };

        let max_connections = (cpu_core_count as usize * 4).max(8).min(64);

        let mut session_key = [0u8; 32];
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(&mut session_key);

        Ok(BusConfig {
            node_identity,
            hardware_aes_ni,
            hardware_sha_ni,
            cpu_simd_level,
            cpu_core_count,
            ram_total_gb,
            tpm_available,
            tpm_version,
            max_message_size,
            max_connections,
            message_timeout_ms: 5000,
            platform,
            session_key,
        })
    }
}

impl Drop for BusConfig {
    fn drop(&mut self) {
        self.session_key.zeroize();
    }
}
