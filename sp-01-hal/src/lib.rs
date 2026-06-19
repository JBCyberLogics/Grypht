pub mod cpu;
pub mod derived;
pub mod gpu;
pub mod log;
pub mod memory;
pub mod metadata;
pub mod motherboard;
pub mod network;
pub mod operating_system;
pub mod power;
pub mod storage;
pub mod tpm;

use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityMap {
    pub cpu_core_count: u32,
    pub ram_total_gb: f64,
    pub metadata: metadata::ProbeMetadata,
    pub cpu: cpu::Cpu,
    pub memory: memory::Memory,
    pub gpu: gpu::Gpu,
    pub storage: storage::Storage,
    pub network: network::Network,
    pub tpm: tpm::Tpm,
    pub motherboard: motherboard::Motherboard,
    pub power: power::Power,
    pub operating_system: operating_system::OperatingSystem,
    pub derived_feature_configuration: derived::DerivedFeatureConfig,
    pub probe_log: log::ProbeLog,
}

pub fn probe_all() -> CapabilityMap {
    let start = Instant::now();
    let mut probe_log = log::ProbeLog::default();

    let meta = metadata::collect(&mut probe_log);
    let cpu = cpu::collect(&mut probe_log);
    let memory = memory::collect(&mut probe_log);
    let gpu = gpu::collect(&mut probe_log);
    let storage = storage::collect(&mut probe_log);
    let network = network::collect(&mut probe_log);
    let tpm = tpm::collect(&mut probe_log);
    let motherboard = motherboard::collect(&mut probe_log);
    let power = power::collect(&mut probe_log);
    let os = operating_system::collect(&mut probe_log);
    let derived = derived::collect(&cpu, &memory, &gpu, &tpm, &power, &os, &storage, &probe_log);

    probe_log.duration_ms = start.elapsed().as_millis() as u64;

    CapabilityMap {
        cpu_core_count: cpu.logical_cores,
        ram_total_gb: memory.total_bytes as f64 / 1_073_741_824.0,
        metadata: meta,
        cpu,
        memory,
        gpu,
        storage,
        network,
        tpm,
        motherboard,
        power,
        operating_system: os,
        derived_feature_configuration: derived,
        probe_log,
    }
}
