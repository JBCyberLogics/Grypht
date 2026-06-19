use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tracing::info;

use crate::core::error::CoreError;

const MAX_BREAKPOINTS: usize = 4;

pub struct BreakpointManager {
    active: AtomicBool,
    addresses: Mutex<Vec<u64>>,
}

impl BreakpointManager {
    pub fn new() -> Self {
        BreakpointManager {
            active: AtomicBool::new(false),
            addresses: Mutex::new(Vec::with_capacity(MAX_BREAKPOINTS)),
        }
    }

    pub fn initialize(&self) -> Result<(), CoreError> {
        info!("Initializing Windows breakpoint manager (KeSetHardwareBreakpoint)");
        self.active.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub fn set_breakpoints(&self, addresses: &[u64]) -> Result<(), CoreError> {
        let mut addrs = self.addresses.lock().unwrap();
        for (i, &addr) in addresses.iter().enumerate().take(MAX_BREAKPOINTS) {
            let breakpoint_number = i as u32;
            let addr_lo = (addr & 0xFFFF_FFFF) as u32;
            let addr_hi = (addr >> 32) as u32;

            let status = unsafe {
                KeSetHardwareBreakpoint(
                    breakpoint_number,
                    addr_lo,
                    addr_hi,
                    2,
                    3,
                )
            };
            if status != 0 {
                return Err(CoreError::BreakpointFailed(format!(
                    "KeSetHardwareBreakpoint {} failed: NTSTATUS 0x{:x}",
                    i, status
                )));
            }
            addrs.push(addr);
            info!("Hardware breakpoint {} set at 0x{:016x}", i, addr);
        }
        Ok(())
    }

    pub fn shutdown(&self) {
        let addrs = self.addresses.lock().unwrap();
        for (i, _addr) in addrs.iter().enumerate() {
            unsafe {
                KeClearHardwareBreakpoint(i as u32);
            }
        }
        self.active.store(false, Ordering::Relaxed);
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }
}

extern "system" {
    fn KeSetHardwareBreakpoint(
        breakpoint_number: u32,
        address_low: u32,
        address_high: u32,
        data_access: u32,
        data_length: u32,
    ) -> i32;

    fn KeClearHardwareBreakpoint(breakpoint_number: u32) -> i32;
}
