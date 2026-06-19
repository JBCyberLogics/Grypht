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

    let page_size_bytes = page_size();

    Memory {
        total_bytes,
        free_bytes,
        available_bytes,
        swap_total_bytes,
        swap_free_bytes,
        page_size_bytes,
    }
}

fn page_size() -> u64 {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 {
        ps as u64
    } else {
        4096
    }
}
