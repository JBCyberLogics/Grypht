use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::cpu::Cpu;
use crate::gpu::Gpu;
use crate::log::ProbeLog;
use crate::memory::Memory;
use crate::operating_system::OperatingSystem;
use crate::power::Power;
use crate::storage::Storage;
use crate::tpm::Tpm;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualizationInfo {
    pub is_guest: bool,
    pub hypervisor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DerivedFeatureConfig {
    pub virtualization: VirtualizationInfo,
    pub security_level: String,
    pub hpc_capable: bool,
    pub power_profile: String,
    pub storage_performance_tier: String,
}

pub fn collect(
    cpu: &Cpu,
    _memory: &Memory,
    gpu: &Gpu,
    tpm: &Tpm,
    power: &Power,
    _os: &OperatingSystem,
    storage: &Storage,
    _log: &ProbeLog,
) -> DerivedFeatureConfig {
    let virtualization = detect_virtualization(cpu);

    let security_level = if tpm.present
        && cpu.features.iter().any(|f| f == "vmx" || f == "svm")
        && cpu.features.iter().any(|f| f == "aes")
    {
        "High".into()
    } else if tpm.present || cpu.features.iter().any(|f| f == "aes") {
        "Medium".into()
    } else {
        "Low".into()
    };

    let hpc_capable = gpu
        .devices
        .iter()
        .any(|d| d.vram_size_bytes.unwrap_or(0) >= 4_294_967_296)
        && cpu.features.iter().any(|f| f.starts_with("avx512"));

    let power_profile = if power.has_battery {
        "Mobile".into()
    } else if power.batteries.is_empty() && !power.ac_power_connected {
        "Server".into()
    } else {
        "Desktop".into()
    };

    let storage_performance_tier = derive_storage_tier(storage);

    DerivedFeatureConfig {
        virtualization,
        security_level,
        hpc_capable,
        power_profile,
        storage_performance_tier,
    }
}

fn detect_virtualization(cpu: &Cpu) -> VirtualizationInfo {
    let is_guest_by_cpuid = cpu.features.iter().any(|f| f == "hypervisor");

    let dmi_hypervisor = detect_hypervisor_from_dmi();

    let is_guest = is_guest_by_cpuid || dmi_hypervisor.is_some();

    let hypervisor = if dmi_hypervisor.is_some() {
        dmi_hypervisor
    } else if is_guest_by_cpuid {
        Some("Unknown (CPUID hypervisor bit set)".into())
    } else {
        None
    };

    VirtualizationInfo {
        is_guest,
        hypervisor,
    }
}

fn derive_storage_tier(storage: &Storage) -> String {
    for disk in &storage.disks {
        if disk.name.starts_with("nvme") {
            return "SSD_Performance".into();
        }
    }
    let any_rotational = storage.disks.iter().any(|d| d.is_rotational);
    if any_rotational {
        "HDD".into()
    } else {
        "SSD_Standard".into()
    }
}

fn detect_hypervisor_from_dmi() -> Option<String> {
    let product_path = Path::new("/sys/class/dmi/id/product_name");
    let sys_vendor_path = Path::new("/sys/class/dmi/id/sys_vendor");

    let product = std::fs::read_to_string(product_path)
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();

    let vendor = std::fs::read_to_string(sys_vendor_path)
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();

    let haystack = format!("{} {}", product, vendor);
    let keywords = [
        ("vmware", "VMware"),
        ("virtualbox", "VirtualBox"),
        ("kvm", "KVM"),
        ("qemu", "QEMU"),
        ("xen", "Xen"),
        ("parallels", "Parallels"),
        ("hyper-v", "Hyper-V"),
        ("microsoft corporation", "Hyper-V"),
    ];

    for (kw, name) in &keywords {
        if haystack.contains(kw) {
            return Some(name.to_string());
        }
    }

    None
}
