use raw_cpuid::{CpuId, CpuIdReader};
use serde::{Deserialize, Serialize};

use crate::log::ProbeLog;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cpu {
    pub vendor_id: String,
    pub model_name: String,
    pub architecture: String,
    pub physical_cores: u32,
    pub logical_cores: u32,
    pub max_frequency_mhz: f64,
    pub cache_l1_kb: u32,
    pub cache_l2_kb: u32,
    pub cache_l3_kb: u32,
    pub features: Vec<String>,
}

pub fn collect(_log: &mut ProbeLog) -> Cpu {
    let cpuid = CpuId::new();
    let architecture = std::env::consts::ARCH.to_string();

    let vendor_id = cpuid
        .get_vendor_info()
        .map(|v| v.to_string())
        .unwrap_or_else(|| read_cpuinfo_field("vendor_id"));

    let model_name = cpuid
        .get_processor_brand_string()
        .map(|s| s.as_str().to_string())
        .unwrap_or_default();

    let logical_cores = num_cpus::get() as u32;
    let physical_cores = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .filter(|l| l.contains("cpu cores"))
                .filter_map(|l| l.split(':').nth(1))
                .filter_map(|v| v.trim().parse::<u32>().ok())
                .next()
        })
        .unwrap_or(logical_cores);

    let max_frequency_mhz = detect_max_freq();

    let (l1, l2, l3) = detect_cache(&cpuid);

    let features = collect_features(&cpuid);
    let features = add_detected_features(features);

    Cpu {
        vendor_id,
        model_name,
        architecture,
        physical_cores,
        logical_cores,
        max_frequency_mhz,
        cache_l1_kb: l1,
        cache_l2_kb: l2,
        cache_l3_kb: l3,
        features,
    }
}

fn detect_max_freq() -> f64 {
    let freq_path = "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq";
    if let Ok(s) = std::fs::read_to_string(freq_path) {
        if let Ok(khz) = s.trim().parse::<f64>() {
            return khz / 1000.0;
        }
    }
    let cpuid = CpuId::new();
    if let Some(info) = cpuid.get_processor_frequency_info() {
        let base = info.processor_base_frequency();
        if base > 0 {
            return base as f64;
        }
    }
    0.0
}

fn detect_cache<R: CpuIdReader>(cpuid: &CpuId<R>) -> (u32, u32, u32) {
    let mut l1 = 32u32;
    let mut l2 = 256u32;
    let mut l3 = 8192u32;

    if let Some(cparams) = cpuid.get_cache_parameters() {
        for cache in cparams {
            let level = cache.level();
            let size = (cache.associativity()
                * cache.physical_line_partitions()
                * cache.coherency_line_size()
                * cache.sets()) as u32;
            let size_kb = size / 1024;
            if size_kb == 0 {
                continue;
            }
            match level {
                1 => {
                    if cache.cache_type() == raw_cpuid::CacheType::Data
                        || cache.cache_type() == raw_cpuid::CacheType::Unified
                    {
                        l1 = size_kb;
                    }
                }
                2 => l2 = size_kb,
                3 => l3 = size_kb,
                _ => {}
            }
        }
    }

    (l1, l2, l3)
}

fn collect_features<R: CpuIdReader>(cpuid: &CpuId<R>) -> Vec<String> {
    let mut features = Vec::new();

    if let Some(feat) = cpuid.get_feature_info() {
        if feat.has_aesni() {
            features.push("aes".into());
        }
        if feat.has_avx() {
            features.push("avx".into());
        }
        if feat.has_sse3() {
            features.push("sse3".into());
        }
        if feat.has_pclmulqdq() {
            features.push("pclmulqdq".into());
        }
        if feat.has_ssse3() {
            features.push("ssse3".into());
        }
        if feat.has_fma() {
            features.push("fma".into());
        }
        if feat.has_sse41() {
            features.push("sse4.1".into());
        }
        if feat.has_sse42() {
            features.push("sse4.2".into());
        }
        if feat.has_movbe() {
            features.push("movbe".into());
        }
        if feat.has_popcnt() {
            features.push("popcnt".into());
        }
        if feat.has_rdrand() {
            features.push("rdrand".into());
        }
        if feat.has_vmx() {
            features.push("vmx".into());
        }
        if feat.has_xsave() {
            features.push("xsave".into());
        }
        if feat.has_hypervisor() {
            features.push("hypervisor".into());
        }
    }

    if let Some(feat) = cpuid.get_extended_feature_info() {
        if feat.has_bmi1() {
            features.push("bmi1".into());
        }
        if feat.has_bmi2() {
            features.push("bmi2".into());
        }
        if feat.has_avx2() {
            features.push("avx2".into());
        }
        if feat.has_sha() {
            features.push("sha".into());
        }
        if feat.has_hle() {
            features.push("hle".into());
        }
        if feat.has_rtm() {
            features.push("rtm".into());
        }
        if feat.has_rdseed() {
            features.push("rdseed".into());
        }
        if feat.has_adx() {
            features.push("adx".into());
        }
        if feat.has_avx512f() {
            features.push("avx512f".into());
        }
    }

    features
}

fn add_detected_features(mut features: Vec<String>) -> Vec<String> {
    // Detect EPT (Extended Page Tables) via kernel module parameter
    if std::path::Path::new("/sys/module/kvm_intel/parameters/ept").exists() {
        if let Ok(content) = std::fs::read_to_string("/sys/module/kvm_intel/parameters/ept") {
            if content.trim() == "Y" || content.trim() == "1" {
                features.push("ept".into());
            }
        }
    }
    // Also check AMD nested page tables (npt)
    if std::path::Path::new("/sys/module/kvm_amd/parameters/npt").exists() {
        if let Ok(content) = std::fs::read_to_string("/sys/module/kvm_amd/parameters/npt") {
            if content.trim() == "Y" || content.trim() == "1" {
                features.push("npt".into());
            }
        }
    }
    // Check /proc/cpuinfo for ept in flags
    if !features.contains(&"ept".into()) {
        let all_flags = std::fs::read_to_string("/proc/cpuinfo")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.contains("flags"))
                    .map(|l| l.to_lowercase())
            })
            .unwrap_or_default();
        if all_flags.contains("ept") {
            features.push("ept".into());
        }
    }
    features
}

fn read_cpuinfo_field(field: &str) -> String {
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .filter(|l| l.contains(field))
                .filter_map(|l| l.split(':').nth(1))
                .next()
                .map(|v| v.trim().to_string())
        })
        .unwrap_or_default()
}
