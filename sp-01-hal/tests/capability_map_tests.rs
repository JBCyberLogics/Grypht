use grapht::CapabilityMap;
use grapht::cpu::Cpu;
use grapht::derived::{DerivedFeatureConfig, VirtualizationInfo};
use grapht::gpu::{Gpu, GpuDevice};
use grapht::log::ProbeLog;
use grapht::memory::Memory;
use grapht::metadata::ProbeMetadata;
use grapht::motherboard::Motherboard;
use grapht::network::{Network, NetworkInterface};
use grapht::operating_system::OperatingSystem;
use grapht::power::Power;
use grapht::storage::{Disk, Partition, Storage};
use grapht::tpm::Tpm;
use uuid::Uuid;

fn make_test_cpu() -> Cpu {
    Cpu {
        vendor_id: "GenuineIntel".into(),
        model_name: "Test CPU".into(),
        architecture: "x86_64".into(),
        physical_cores: 4,
        logical_cores: 8,
        max_frequency_mhz: 3500.0,
        cache_l1_kb: 32,
        cache_l2_kb: 256,
        cache_l3_kb: 8192,
        features: vec!["aes".into(), "avx2".into(), "vmx".into()],
    }
}

fn make_test_memory() -> Memory {
    Memory {
        total_bytes: 17179869184,
        free_bytes: 8589934592,
        available_bytes: 10737418240,
        swap_total_bytes: 4294967296,
        swap_free_bytes: 2147483648,
        page_size_bytes: 4096,
    }
}

fn make_test_gpu() -> Gpu {
    Gpu {
        devices: vec![GpuDevice {
            vendor: "0x10de".into(),
            model: "0x10de / 0x2204".into(),
            pcie_address: "0000:01:00.0".into(),
            driver: "nvidia".into(),
            vram_size_bytes: Some(8589934592),
        }],
    }
}

fn make_test_storage() -> Storage {
    Storage {
        disks: vec![Disk {
            name: "nvme0n1".into(),
            model: "Samsung SSD 980".into(),
            size_bytes: 1000204886016,
            is_removable: false,
            is_rotational: false,
            partitions: vec![Partition {
                name: "nvme0n1p1".into(),
                size_bytes: 107374182400,
                mount_point: Some("/".into()),
                filesystem: Some("ext4".into()),
            }],
        }],
    }
}

fn make_test_network() -> Network {
    Network {
        interfaces: vec![NetworkInterface {
            name: "eth0".into(),
            mac_address: Some("00:11:22:33:44:55".into()),
            ipv4_addresses: vec!["192.168.1.1".into()],
            ipv6_addresses: vec!["fe80::1".into()],
            is_up: true,
            speed_mbps: Some(1000),
            is_loopback: false,
        }],
    }
}

fn make_test_tpm() -> Tpm {
    Tpm {
        present: true,
        version: Some("2.0".into()),
        manufacturer: Some("0x12345678".into()),
        spec_version: Some("1.3".into()),
    }
}

fn make_test_motherboard() -> Motherboard {
    Motherboard {
        vendor: "Test Vendor".into(),
        product_name: "Test Board".into(),
        version: "1.0".into(),
        serial_number: "SN123456".into(),
        bios_vendor: "Test BIOS".into(),
        bios_version: "2.0".into(),
        bios_release_date: "01/01/2024".into(),
    }
}

fn make_test_power() -> Power {
    Power {
        has_battery: false,
        ac_power_connected: true,
        batteries: vec![],
    }
}

fn make_test_os() -> OperatingSystem {
    OperatingSystem {
        name: "TestOS".into(),
        kernel_version: "6.0.0".into(),
        version_id: "24.04".into(),
        architecture: "x86_64".into(),
        uptime_seconds: 3600,
    }
}

fn make_test_derived() -> DerivedFeatureConfig {
    DerivedFeatureConfig {
        virtualization: VirtualizationInfo {
            is_guest: false,
            hypervisor: None,
        },
        security_level: "High".into(),
        hpc_capable: true,
        power_profile: "Desktop".into(),
        storage_performance_tier: "SSD_Performance".into(),
    }
}

fn make_test_metadata() -> ProbeMetadata {
    ProbeMetadata {
        timestamp: chrono::Utc::now(),
        probe_id: Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap(),
        boot_id: "abc123".into(),
        hostname: "testhost".into(),
        username: "testuser".into(),
    }
}

fn make_test_capability_map() -> CapabilityMap {
    let metadata = make_test_metadata();
    let cpu = make_test_cpu();
    let probe_log = ProbeLog::default();
    CapabilityMap {
        cpu_core_count: cpu.logical_cores,
        ram_total_gb: 16.0,
        metadata,
        cpu,
        memory: make_test_memory(),
        gpu: make_test_gpu(),
        storage: make_test_storage(),
        network: make_test_network(),
        tpm: make_test_tpm(),
        motherboard: make_test_motherboard(),
        power: make_test_power(),
        operating_system: make_test_os(),
        derived_feature_configuration: make_test_derived(),
        probe_log,
    }
}

#[test]
fn test_capability_map_json_roundtrip() {
    let original = make_test_capability_map();

    let json = serde_json::to_string(&original).expect("serialize CapabilityMap");
    let deserialized: CapabilityMap = serde_json::from_str(&json).expect("deserialize CapabilityMap");

    assert_eq!(deserialized.cpu_core_count, original.cpu_core_count);
    assert_eq!(deserialized.ram_total_gb, original.ram_total_gb);
    assert_eq!(deserialized.metadata.boot_id, original.metadata.boot_id);
    assert_eq!(deserialized.cpu.vendor_id, original.cpu.vendor_id);
    assert_eq!(deserialized.memory.total_bytes, original.memory.total_bytes);
    assert_eq!(deserialized.storage.disks.len(), original.storage.disks.len());
    assert_eq!(
        deserialized.network.interfaces.len(),
        original.network.interfaces.len()
    );
    assert_eq!(deserialized.tpm.present, original.tpm.present);
    assert_eq!(
        deserialized.motherboard.vendor,
        original.motherboard.vendor
    );
    assert_eq!(deserialized.power.ac_power_connected, original.power.ac_power_connected);
    assert_eq!(
        deserialized.operating_system.name,
        original.operating_system.name
    );
    assert_eq!(
        deserialized.derived_feature_configuration.security_level,
        original.derived_feature_configuration.security_level
    );
    assert_eq!(
        deserialized.derived_feature_configuration.power_profile,
        original.derived_feature_configuration.power_profile
    );
    assert_eq!(
        deserialized
            .derived_feature_configuration
            .storage_performance_tier,
        original
            .derived_feature_configuration
            .storage_performance_tier
    );
}

#[test]
fn test_cpu_json_roundtrip() {
    let original = make_test_cpu();

    let json = serde_json::to_string(&original).expect("serialize Cpu");
    let deserialized: Cpu = serde_json::from_str(&json).expect("deserialize Cpu");

    assert_eq!(deserialized.vendor_id, original.vendor_id);
    assert_eq!(deserialized.model_name, original.model_name);
    assert_eq!(deserialized.architecture, original.architecture);
    assert_eq!(deserialized.physical_cores, original.physical_cores);
    assert_eq!(deserialized.logical_cores, original.logical_cores);
    assert_eq!(deserialized.features, original.features);
}

#[test]
fn test_memory_json_roundtrip() {
    let original = make_test_memory();

    let json = serde_json::to_string(&original).expect("serialize Memory");
    let deserialized: Memory = serde_json::from_str(&json).expect("deserialize Memory");

    assert_eq!(deserialized.total_bytes, original.total_bytes);
    assert_eq!(deserialized.free_bytes, original.free_bytes);
    assert_eq!(deserialized.available_bytes, original.available_bytes);
    assert_eq!(deserialized.swap_total_bytes, original.swap_total_bytes);
    assert_eq!(deserialized.swap_free_bytes, original.swap_free_bytes);
    assert_eq!(deserialized.page_size_bytes, original.page_size_bytes);
}

#[test]
fn test_storage_json_roundtrip() {
    let original = make_test_storage();

    let json = serde_json::to_string(&original).expect("serialize Storage");
    let deserialized: Storage = serde_json::from_str(&json).expect("deserialize Storage");

    assert_eq!(deserialized.disks.len(), original.disks.len());
    assert_eq!(deserialized.disks[0].name, original.disks[0].name);
    assert_eq!(deserialized.disks[0].model, original.disks[0].model);
    assert_eq!(deserialized.disks[0].size_bytes, original.disks[0].size_bytes);
    assert_eq!(
        deserialized.disks[0].partitions.len(),
        original.disks[0].partitions.len()
    );
    assert_eq!(
        deserialized.disks[0].partitions[0].mount_point,
        original.disks[0].partitions[0].mount_point
    );
}

#[test]
fn test_network_json_roundtrip() {
    let original = make_test_network();

    let json = serde_json::to_string(&original).expect("serialize Network");
    let deserialized: Network = serde_json::from_str(&json).expect("deserialize Network");

    assert_eq!(deserialized.interfaces.len(), original.interfaces.len());
    assert_eq!(
        deserialized.interfaces[0].name,
        original.interfaces[0].name
    );
    assert_eq!(
        deserialized.interfaces[0].mac_address,
        original.interfaces[0].mac_address
    );
    assert_eq!(
        deserialized.interfaces[0].is_up,
        original.interfaces[0].is_up
    );
    assert_eq!(
        deserialized.interfaces[0].speed_mbps,
        original.interfaces[0].speed_mbps
    );
}

#[test]
fn test_derived_feature_config_json_roundtrip() {
    let original = make_test_derived();

    let json = serde_json::to_string(&original).expect("serialize DerivedFeatureConfig");
    let deserialized: DerivedFeatureConfig =
        serde_json::from_str(&json).expect("deserialize DerivedFeatureConfig");

    assert_eq!(deserialized.security_level, original.security_level);
    assert_eq!(
        deserialized.storage_performance_tier,
        original.storage_performance_tier
    );
    assert_eq!(deserialized.power_profile, original.power_profile);
    assert_eq!(deserialized.hpc_capable, original.hpc_capable);
    assert_eq!(
        deserialized.virtualization.is_guest,
        original.virtualization.is_guest
    );
}

#[test]
fn test_probe_log_duration_ms_tracking() {
    let mut log = ProbeLog::default();
    assert_eq!(log.duration_ms, 0);
    assert!(log.errors.is_empty());
    assert!(log.warnings.is_empty());

    log.duration_ms = 42;
    log.errors.push("error 1".into());
    log.warnings.push("warning 1".into());

    assert_eq!(log.duration_ms, 42);
    assert_eq!(log.errors.len(), 1);
    assert_eq!(log.warnings.len(), 1);

    let json = serde_json::to_string(&log).expect("serialize ProbeLog");
    let deserialized: ProbeLog = serde_json::from_str(&json).expect("deserialize ProbeLog");
    assert_eq!(deserialized.duration_ms, 42);
    assert_eq!(deserialized.errors, vec!["error 1"]);
    assert_eq!(deserialized.warnings, vec!["warning 1"]);
}

#[test]
fn test_operating_system_json_roundtrip() {
    let original = make_test_os();

    let json = serde_json::to_string(&original).expect("serialize OperatingSystem");
    let deserialized: OperatingSystem =
        serde_json::from_str(&json).expect("deserialize OperatingSystem");

    assert_eq!(deserialized.name, original.name);
    assert_eq!(deserialized.kernel_version, original.kernel_version);
    assert_eq!(deserialized.version_id, original.version_id);
    assert_eq!(deserialized.architecture, original.architecture);
    assert_eq!(deserialized.uptime_seconds, original.uptime_seconds);
}

#[test]
fn test_probe_metadata_json_roundtrip() {
    let original = make_test_metadata();

    let json = serde_json::to_string(&original).expect("serialize ProbeMetadata");
    let deserialized: ProbeMetadata =
        serde_json::from_str(&json).expect("deserialize ProbeMetadata");

    assert_eq!(deserialized.boot_id, original.boot_id);
    assert_eq!(deserialized.hostname, original.hostname);
    assert_eq!(deserialized.username, original.username);
    assert_eq!(deserialized.probe_id, original.probe_id);
}
