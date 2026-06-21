use serde::{Deserialize, Serialize};
use sysinfo::System;

use crate::log::ProbeLog;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Memory {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub available_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_free_bytes: u64,
    pub page_size_bytes: u64,
}

pub fn collect(_log: &mut ProbeLog) -> Memory {
    let mut sys = System::new_all();
    sys.refresh_memory();

    let total_bytes = sys.total_memory();
    let free_bytes = sys.free_memory();
    let available_bytes = sys.available_memory();
    let swap_total_bytes = sys.total_swap();
    let swap_free_bytes = sys.free_swap();

    // Also read /proc/meminfo for detailed swap info
    let (swap_total_from_proc, swap_free_from_proc) = parse_proc_meminfo_swap();

    let page_size_bytes = page_size();

    Memory {
        total_bytes,
        free_bytes,
        available_bytes,
        swap_total_bytes: swap_total_bytes.max(swap_total_from_proc),
        swap_free_bytes: swap_free_bytes.max(swap_free_from_proc),
        page_size_bytes,
    }
}

fn parse_proc_meminfo_swap() -> (u64, u64) {
    let content = match std::fs::read_to_string("/proc/meminfo") {
        Ok(c) => c,
        Err(_) => return (0, 0),
    };

    let mut swap_total = 0u64;
    let mut swap_free = 0u64;

    for line in content.lines() {
        if line.starts_with("SwapTotal:") {
            if let Some(val) = parse_meminfo_value(line) {
                swap_total = val;
            }
        } else if line.starts_with("SwapFree:") {
            if let Some(val) = parse_meminfo_value(line) {
                swap_free = val;
            }
        }
    }

    (swap_total, swap_free)
}

fn parse_meminfo_value(line: &str) -> Option<u64> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }
    let val = parts[1].parse::<u64>().ok()?;
    // Values are in kB, convert to bytes
    Some(val * 1024)
}

fn page_size() -> u64 {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 {
        ps as u64
    } else {
        4096
    }
}
