use std::mem;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tracing::info;
use uuid::Uuid;

use crate::core::error::CoreError;
use crate::core::event_types::BreakpointEvent;
use crate::core::event_types::BreakpointType;

const PERF_TYPE_BREAKPOINT: u32 = 5;
const HW_BREAKPOINT_RW: u64 = 3;
const HW_BREAKPOINT_LEN_8: u64 = 8;

#[repr(C)]
struct perf_event_attr {
    type_: u32,
    size: u32,
    config: u64,
    __reserved1: u64,
    __reserved2: u64,
    bp_addr: u64,
    __reserved3: u64,
    bp_len: u64,
    __reserved4: [u64; 8],
}

#[repr(C)]
struct perf_event_header {
    type_: u32,
    misc: u16,
    size: u16,
}

pub struct BreakpointManager {
    fds: Mutex<Vec<i32>>,
    addresses: Mutex<Vec<u64>>,
    active: AtomicBool,
}

impl Default for BreakpointManager {
    fn default() -> Self {
        Self::new()
    }
}

impl BreakpointManager {
    pub fn new() -> Self {
        BreakpointManager {
            fds: Mutex::new(Vec::new()),
            addresses: Mutex::new(Vec::new()),
            active: AtomicBool::new(false),
        }
    }

    pub fn initialize(&self) -> Result<(), CoreError> {
        info!("Initializing Linux breakpoint manager (perf_event_open)");
        self.active.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub fn set_breakpoints(&self, addresses: &[u64]) -> Result<(), CoreError> {
        let mut fds = self.fds.lock().unwrap();
        let mut addrs = self.addresses.lock().unwrap();
        for &addr in addresses.iter().take(4) {
            if addrs.contains(&addr) {
                continue;
            }
            let fd = open_perf_breakpoint(addr)
                .map_err(|e| CoreError::BreakpointFailed(format!("perf_event_open: {}", e)))?;
            fds.push(fd);
            addrs.push(addr);
            info!("Hardware breakpoint set at 0x{:x}", addr);
        }
        Ok(())
    }

    pub fn remove_breakpoints(&self, addresses: &[u64]) -> Result<(), CoreError> {
        let mut fds = self.fds.lock().unwrap();
        let mut addrs = self.addresses.lock().unwrap();
        for addr in addresses {
            if let Some(pos) = addrs.iter().position(|a| a == addr) {
                if pos < fds.len() {
                    unsafe { libc::close(fds[pos]); }
                    fds.remove(pos);
                }
                addrs.remove(pos);
                info!("Hardware breakpoint removed at 0x{:x}", addr);
            }
        }
        Ok(())
    }

    pub fn shutdown(&self) {
        let mut fds = self.fds.lock().unwrap();
        for &fd in fds.iter() {
            unsafe {
                libc::close(fd);
            }
        }
        fds.clear();
        self.addresses.lock().unwrap().clear();
        self.active.store(false, Ordering::Relaxed);
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    pub fn fds(&self) -> Vec<i32> {
        self.fds.lock().unwrap().clone()
    }

    pub fn addresses(&self) -> Vec<u64> {
        self.addresses.lock().unwrap().clone()
    }

    pub fn read_triggered(&self) -> Vec<BreakpointEvent> {
        let fds = self.fds.lock().unwrap();
        let addrs = self.addresses.lock().unwrap();
        let mut events = Vec::new();

        for (i, &fd) in fds.iter().enumerate() {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ret = unsafe { libc::poll(&mut pfd, 1, 0) };
            if ret <= 0 || pfd.revents & libc::POLLIN == 0 {
                continue;
            }

            let mut buf = [0u8; 64];
            let n = unsafe {
                libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
            };
            if n > 0 {
                let addr = addrs.get(i).copied().unwrap_or(0);
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                events.push(BreakpointEvent {
                    event_id: Uuid::new_v4(),
                    timestamp_ns: now.as_nanos() as u64,
                    trigger_type: BreakpointType::ReadWrite,
                    accessed_address: addr,
                    pid: 0,
                    tid: 0,
                    process_name: String::new(),
                    canary_id: i as u32,
                });
            }
        }

        events
    }
}

fn open_perf_breakpoint(addr: u64) -> Result<i32, String> {
    let attr = perf_event_attr {
        type_: PERF_TYPE_BREAKPOINT,
        size: mem::size_of::<perf_event_attr>() as u32,
        config: HW_BREAKPOINT_RW,
        __reserved1: 0,
        __reserved2: 0,
        bp_addr: addr,
        __reserved3: 0,
        bp_len: HW_BREAKPOINT_LEN_8,
        __reserved4: [0u64; 8],
    };

    let fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            &attr as *const perf_event_attr,
            -1i32,
            0i32,
            -1i32,
            0u64,
        ) as i32
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(fd)
}
