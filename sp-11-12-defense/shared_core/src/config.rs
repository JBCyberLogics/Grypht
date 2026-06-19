use grapht::CapabilityMap;
use serde::{Deserialize, Serialize};

use crate::error::DefenseError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationConfig {
    pub enabled: bool,
    pub coverage_percent: f32,
    pub interval_minutes: u32,
    pub max_binary_size_bytes: u64,
    pub excluded_paths: Vec<String>,
    pub equivalence_test_timeout_ms: u64,
    pub idle_cpu_threshold_percent: u8,
    pub idle_time_required_seconds: u64,
    pub logical_cores: u32,
    pub memory_available_bytes: u64,
    pub isa_features: Vec<String>,
    pub os_name: String,
    pub kernel_version: String,
}

impl Default for MutationConfig {
    fn default() -> Self {
        MutationConfig {
            enabled: false,
            coverage_percent: 10.0,
            interval_minutes: 360,
            max_binary_size_bytes: 104_857_600,
            excluded_paths: vec![
                "/opt/grypht".into(),
                "/swap".into(),
                "/dev".into(),
                "/proc".into(),
                "/sys".into(),
            ],
            equivalence_test_timeout_ms: 1000,
            idle_cpu_threshold_percent: 20,
            idle_time_required_seconds: 300,
            logical_cores: 0,
            memory_available_bytes: 0,
            isa_features: Vec::new(),
            os_name: String::new(),
            kernel_version: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeceptionConfig {
    pub enabled: bool,
    pub canary_count: u8,
    pub fake_credentials_enabled: bool,
    pub bogus_kerberos_enabled: bool,
    pub decoy_registry_count: u8,
    pub temporal_traps_enabled: bool,
    pub temporal_trap_count: u8,
    pub rotation_interval_minutes: u32,
    pub counter_exploitation_enabled: bool,
    pub canary_storage_paths: Vec<String>,
    pub network_interfaces: Vec<String>,
    pub is_removable_media_detected: bool,
}

impl Default for DeceptionConfig {
    fn default() -> Self {
        DeceptionConfig {
            enabled: false,
            canary_count: 5,
            fake_credentials_enabled: false,
            bogus_kerberos_enabled: false,
            decoy_registry_count: 3,
            temporal_traps_enabled: false,
            temporal_trap_count: 0,
            rotation_interval_minutes: 1440,
            counter_exploitation_enabled: true,
            canary_storage_paths: Vec::new(),
            network_interfaces: Vec::new(),
            is_removable_media_detected: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefenseConfig {
    pub mutation: MutationConfig,
    pub deception: DeceptionConfig,
}

impl Default for DefenseConfig {
    fn default() -> Self {
        DefenseConfig {
            mutation: MutationConfig::default(),
            deception: DeceptionConfig::default(),
        }
    }
}

impl DefenseConfig {
    pub fn from_capability_map(cap: &CapabilityMap) -> Result<Self, DefenseError> {
        let security_level = &cap.derived_feature_configuration.security_level;
        let is_low = security_level == "Low";
        let ram_gb = cap.ram_total_gb;
        let storage_tier = &cap.derived_feature_configuration.storage_performance_tier;
        let is_ssd = storage_tier.starts_with("SSD");

        let mutation_enabled = !is_low;
        let coverage_percent = if ram_gb >= 8.0 && is_ssd {
            20.0
        } else if ram_gb >= 4.0 && is_ssd {
            10.0
        } else {
            5.0
        };

        let power_profile = &cap.derived_feature_configuration.power_profile;
        let interval_minutes = match power_profile.as_str() {
            "Mobile" => 1440,
            "Server" => 60,
            _ => 360,
        };

        let canary_count = if ram_gb >= 8.0 {
            20
        } else if ram_gb >= 4.0 {
            10
        } else {
            5
        };
        let fake_creds = ram_gb >= 4.0;
        let bogus_kerberos = ram_gb >= 4.0;
        let decoy_registry = if ram_gb >= 8.0 { 10 } else { 3 };
        let temporal_traps = ram_gb >= 8.0;

        let logical_cores = cap.cpu_core_count;
        let isa_features: Vec<String> = cap.cpu.features.iter().map(|f| f.to_string()).collect();
        let memory_available = cap.memory.available_bytes;
        let os_name = cap.operating_system.name.clone();
        let kernel_ver = cap.operating_system.kernel_version.clone();
        let network_interfaces: Vec<String> = cap
            .network
            .interfaces
            .iter()
            .map(|i| i.name.clone())
            .collect();

        let has_removable = cap.storage.disks.iter().any(|d| d.is_removable);

        let mut canary_paths = Vec::new();
        if let Ok(home) = std::env::var("HOME") {
            canary_paths.push(format!("{}/Documents", home));
            canary_paths.push(format!("{}/Desktop", home));
            canary_paths.push(format!("{}/Downloads", home));
        }
        canary_paths.push(std::env::temp_dir().to_string_lossy().to_string());

        for disk in &cap.storage.disks {
            if disk.is_removable {
                for part in &disk.partitions {
                    if let Some(ref mp) = part.mount_point {
                        canary_paths.push(mp.clone());
                    }
                }
            }
        }

        Ok(DefenseConfig {
            mutation: MutationConfig {
                enabled: mutation_enabled,
                coverage_percent,
                interval_minutes,
                logical_cores,
                memory_available_bytes: memory_available,
                isa_features,
                os_name,
                kernel_version: kernel_ver,
                ..Default::default()
            },
            deception: DeceptionConfig {
                enabled: !is_low,
                canary_count,
                fake_credentials_enabled: fake_creds,
                bogus_kerberos_enabled: bogus_kerberos,
                decoy_registry_count: decoy_registry,
                temporal_traps_enabled: temporal_traps,
                temporal_trap_count: if temporal_traps { 5 } else { 0 },
                canary_storage_paths: canary_paths,
                network_interfaces,
                is_removable_media_detected: has_removable,
                ..Default::default()
            },
        })
    }
}
