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

#[cfg(test)]
mod tests {
    use super::*;
    use grapht::{
        cpu::Cpu,
        derived::{DerivedFeatureConfig, VirtualizationInfo},
        gpu::{Gpu, GpuDevice},
        log::ProbeLog,
        memory::Memory,
        metadata::ProbeMetadata,
        motherboard::Motherboard,
        network::{Network, NetworkInterface},
        operating_system::OperatingSystem,
        power::{Battery, Power},
        storage::{Disk, Partition, Storage},
        tpm::Tpm,
        CapabilityMap,
    };
    use chrono::Utc;

    fn make_cap_high_end() -> CapabilityMap {
        CapabilityMap {
            cpu_core_count: 16,
            ram_total_gb: 16.0,
            cpu: Cpu {
                vendor_id: "GenuineIntel".into(),
                model_name: "Test CPU".into(),
                architecture: "x86_64".into(),
                physical_cores: 8,
                logical_cores: 16,
                max_frequency_mhz: 5000.0,
                cache_l1_kb: 64,
                cache_l2_kb: 512,
                cache_l3_kb: 16384,
                features: vec!["sse4_2".into(), "avx2".into(), "aes".into(), "vmx".into()],
            },
            memory: Memory {
                total_bytes: 17179869184,
                free_bytes: 8589934592,
                available_bytes: 8589934592,
                swap_total_bytes: 0,
                swap_free_bytes: 0,
                page_size_bytes: 4096,
            },
            gpu: Gpu { devices: vec![] },
            storage: Storage {
                disks: vec![Disk {
                    name: "nvme0n1".into(),
                    model: "Test SSD".into(),
                    size_bytes: 512110190592,
                    is_removable: false,
                    is_rotational: false,
                    partitions: vec![Partition {
                        name: "nvme0n1p1".into(),
                        size_bytes: 512110190592,
                        mount_point: Some("/".into()),
                        filesystem: Some("ext4".into()),
                    }],
                }],
            },
            network: Network {
                interfaces: vec![NetworkInterface {
                    name: "eth0".into(),
                    mac_address: Some("00:11:22:33:44:55".into()),
                    ipv4_addresses: vec!["192.168.1.1".into()],
                    ipv6_addresses: vec![],
                    is_up: true,
                    speed_mbps: Some(1000),
                    is_loopback: false,
                }],
            },
            tpm: Tpm {
                present: true,
                version: Some("2.0".into()),
                manufacturer: Some("Intel".into()),
                spec_version: Some("2.0".into()),
            },
            motherboard: Motherboard {
                vendor: "Test Vendor".into(),
                product_name: "Test Board".into(),
                version: "1.0".into(),
                serial_number: "SN12345".into(),
                bios_vendor: "Test BIOS".into(),
                bios_version: "1.0.0".into(),
                bios_release_date: "2024-01-01".into(),
            },
            power: Power {
                has_battery: false,
                ac_power_connected: true,
                batteries: vec![],
            },
            operating_system: OperatingSystem {
                name: "Linux".into(),
                kernel_version: "6.8.0".into(),
                version_id: "24.04".into(),
                architecture: "x86_64".into(),
                uptime_seconds: 3600,
            },
            derived_feature_configuration: DerivedFeatureConfig {
                virtualization: VirtualizationInfo { is_guest: false, hypervisor: None },
                security_level: "High".into(),
                hpc_capable: false,
                power_profile: "Server".into(),
                storage_performance_tier: "SSD_Performance".into(),
            },
            metadata: ProbeMetadata {
                timestamp: Utc::now(),
                probe_id: uuid::Uuid::nil(),
                boot_id: "test-boot-id".into(),
                hostname: "test-host".into(),
                username: "test-user".into(),
            },
            probe_log: ProbeLog { duration_ms: 42, errors: vec![], warnings: vec![] },
        }
    }

    fn make_cap_low_end() -> CapabilityMap {
        CapabilityMap {
            cpu_core_count: 2,
            ram_total_gb: 2.0,
            cpu: Cpu {
                vendor_id: "GenuineIntel".into(),
                model_name: "Test Low CPU".into(),
                architecture: "x86_64".into(),
                physical_cores: 2,
                logical_cores: 2,
                max_frequency_mhz: 2000.0,
                cache_l1_kb: 32,
                cache_l2_kb: 256,
                cache_l3_kb: 2048,
                features: vec!["sse4_2".into()],
            },
            memory: Memory {
                total_bytes: 2147483648,
                free_bytes: 1073741824,
                available_bytes: 1073741824,
                swap_total_bytes: 0,
                swap_free_bytes: 0,
                page_size_bytes: 4096,
            },
            gpu: Gpu { devices: vec![] },
            storage: Storage {
                disks: vec![Disk {
                    name: "sda".into(),
                    model: "Test HDD".into(),
                    size_bytes: 500000000000,
                    is_removable: false,
                    is_rotational: true,
                    partitions: vec![Partition {
                        name: "sda1".into(),
                        size_bytes: 500000000000,
                        mount_point: Some("/".into()),
                        filesystem: Some("ext4".into()),
                    }],
                }],
            },
            network: Network { interfaces: vec![] },
            tpm: Tpm { present: false, version: None, manufacturer: None, spec_version: None },
            motherboard: Motherboard {
                vendor: "".into(), product_name: "".into(), version: "".into(),
                serial_number: "".into(), bios_vendor: "".into(), bios_version: "".into(),
                bios_release_date: "".into(),
            },
            power: Power { has_battery: true, ac_power_connected: false, batteries: vec![] },
            operating_system: OperatingSystem {
                name: "Linux".into(), kernel_version: "5.15.0".into(),
                version_id: "20.04".into(), architecture: "x86_64".into(), uptime_seconds: 100,
            },
            derived_feature_configuration: DerivedFeatureConfig {
                virtualization: VirtualizationInfo { is_guest: false, hypervisor: None },
                security_level: "Low".into(),
                hpc_capable: false,
                power_profile: "Mobile".into(),
                storage_performance_tier: "HDD".into(),
            },
            metadata: ProbeMetadata {
                timestamp: Utc::now(), probe_id: uuid::Uuid::nil(),
                boot_id: "".into(), hostname: "".into(), username: "".into(),
            },
            probe_log: ProbeLog { duration_ms: 0, errors: vec![], warnings: vec![] },
        }
    }

    fn make_cap_mid_range() -> CapabilityMap {
        let mut cap = make_cap_low_end();
        cap.ram_total_gb = 4.0;
        cap.cpu_core_count = 4;
        cap.cpu.logical_cores = 4;
        cap.cpu.features = vec!["sse4_2".into(), "aes".into()];
        cap.memory.total_bytes = 4294967296;
        cap.memory.available_bytes = 2147483648;
        cap.storage.disks[0].is_rotational = false;
        cap.storage.disks[0].name = "sdb".into();
        cap.power.has_battery = false;
        cap.power.ac_power_connected = true;
        cap.derived_feature_configuration.security_level = "Medium".into();
        cap.derived_feature_configuration.storage_performance_tier = "SSD_Standard".into();
        cap.derived_feature_configuration.power_profile = "Desktop".into();
        cap.tpm.present = true;
        cap
    }

    #[test]
    fn test_from_capability_map_high_end() {
        let cap = make_cap_high_end();
        let config = DefenseConfig::from_capability_map(&cap).unwrap();
        assert!(config.mutation.enabled);
        assert!((config.mutation.coverage_percent - 20.0).abs() < f64::EPSILON as f32);
        assert_eq!(config.mutation.interval_minutes, 60);
        assert_eq!(config.mutation.logical_cores, 16);
        assert!(config.deception.enabled);
        assert_eq!(config.deception.canary_count, 20);
        assert!(config.deception.fake_credentials_enabled);
        assert!(config.deception.bogus_kerberos_enabled);
        assert_eq!(config.deception.decoy_registry_count, 10);
        assert!(config.deception.temporal_traps_enabled);
        assert!(config.deception.network_interfaces.contains(&"eth0".into()));
        assert!(config.deception.canary_storage_paths.iter().any(|p| p.contains("Documents")));
        assert_eq!(config.mutation.isa_features, vec!["sse4_2", "avx2", "aes", "vmx"]);
        assert_eq!(config.mutation.os_name, "Linux");
        assert_eq!(config.mutation.kernel_version, "6.8.0");
    }

    #[test]
    fn test_from_capability_map_low_end() {
        let cap = make_cap_low_end();
        let config = DefenseConfig::from_capability_map(&cap).unwrap();
        assert!(!config.mutation.enabled);
        assert!((config.mutation.coverage_percent - 5.0).abs() < f64::EPSILON as f32);
        assert_eq!(config.mutation.interval_minutes, 1440);
        assert!(!config.deception.enabled);
        assert_eq!(config.deception.canary_count, 5);
        assert!(!config.deception.fake_credentials_enabled);
        assert!(!config.deception.bogus_kerberos_enabled);
        assert_eq!(config.deception.decoy_registry_count, 3);
        assert!(!config.deception.temporal_traps_enabled);
        assert_eq!(config.deception.temporal_trap_count, 0);
        assert!(!config.deception.is_removable_media_detected);
    }

    #[test]
    fn test_from_capability_map_mid() {
        let cap = make_cap_mid_range();
        let config = DefenseConfig::from_capability_map(&cap).unwrap();
        assert!(config.mutation.enabled);
        assert!((config.mutation.coverage_percent - 10.0).abs() < f64::EPSILON as f32);
        assert_eq!(config.mutation.interval_minutes, 360);
        assert_eq!(config.deception.canary_count, 10);
        assert!(config.deception.fake_credentials_enabled);
        assert!(config.deception.bogus_kerberos_enabled);
        assert_eq!(config.deception.decoy_registry_count, 3);
    }

    #[test]
    fn test_config_removable_media_paths() {
        let mut cap = make_cap_high_end();
        cap.storage.disks.push(Disk {
            name: "sdb".into(),
            model: "USB Drive".into(),
            size_bytes: 32000000000,
            is_removable: true,
            is_rotational: false,
            partitions: vec![Partition {
                name: "sdb1".into(),
                size_bytes: 32000000000,
                mount_point: Some("/media/usb".into()),
                filesystem: Some("vfat".into()),
            }],
        });
        let config = DefenseConfig::from_capability_map(&cap).unwrap();
        assert!(config.deception.is_removable_media_detected);
        assert!(config.deception.canary_storage_paths.contains(&"/media/usb".into()));
    }

    #[test]
    fn test_config_default_values() {
        let config = DefenseConfig::default();
        assert!(!config.mutation.enabled);
        assert_eq!(config.mutation.coverage_percent, 10.0);
        assert_eq!(config.mutation.interval_minutes, 360);
        assert!(!config.deception.enabled);
        assert_eq!(config.deception.canary_count, 5);
        assert!(config.deception.counter_exploitation_enabled);
    }

    #[test]
    fn test_mutation_config_builder_defaults() {
        let mc = MutationConfig::default();
        assert!(!mc.enabled);
        assert_eq!(mc.max_binary_size_bytes, 104_857_600);
        assert_eq!(mc.equivalence_test_timeout_ms, 1000);
        assert!(mc.excluded_paths.contains(&"/dev".into()));
    }
}
