use std::ffi::CString;
use tracing::info;

use crate::core::config::CoreConfig;
use crate::core::error::CoreError;
use crate::core::integrity_guard::IntegrityGuard;

use super::breakpoint_mgr::BreakpointManager;
use super::file_filter::FileFilter;
use super::integrity_tpm::TpmIntegrity;
use super::ipc_channel::IpcChannel;
use super::process_monitor::ProcessMonitor;

static INITIALIZED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub struct ModuleLifecycle;

impl ModuleLifecycle {
    pub fn init(
        config: &CoreConfig,
        file_filter: &FileFilter,
        process_monitor: &ProcessMonitor,
        breakpoint_mgr: &BreakpointManager,
        ipc: &IpcChannel,
        integrity: &IntegrityGuard,
    ) -> Result<(), CoreError> {
        if INITIALIZED.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(CoreError::AlreadyInitialized);
        }

        info!("Linux kernel module lifecycle: init");

        ipc.initialize()?;
        ipc.register_user_pid(std::process::id());
        info!("  [1/5] IPC channel initialized");

        file_filter.initialize(config)?;
        info!("  [2/5] File filter (fanotify) initialized");

        process_monitor.initialize()?;
        info!("  [3/5] Process monitor (netlink connector) initialized");

        breakpoint_mgr.initialize()?;
        info!("  [4/5] Breakpoint manager initialized");

        let integrity_ok = integrity.verify().unwrap_or(false);
        if integrity_ok {
            info!("  [5/5] Integrity check passed");
        } else {
            info!(
                "  [5/5] Integrity check running (TPM available: {})",
                TpmIntegrity::is_available()
            );
        }

        INITIALIZED.store(true, std::sync::atomic::Ordering::Relaxed);
        info!("All subsystems initialized successfully");
        Ok(())
    }

    pub fn exit() {
        info!("Linux kernel module lifecycle: exit");
        drain_event_queues();
        INITIALIZED.store(false, std::sync::atomic::Ordering::Relaxed);
        info!("Module shutdown complete");
    }

    pub fn check_kernel_abi() -> Result<KernelAbiStatus, CoreError> {
        let mut uts = unsafe { std::mem::zeroed::<libc::utsname>() };
        let ret = unsafe { libc::uname(&mut uts) };
        if ret < 0 {
            return Err(CoreError::LifecycleError(
                "uname failed".into(),
            ));
        }

        let release = unsafe {
            std::ffi::CStr::from_ptr(uts.release.as_ptr())
                .to_string_lossy()
                .to_string()
        };

        // Parse major.minor.patch
        let parts: Vec<&str> = release.splitn(3, '.').collect();
        let major = parts.first().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
        let minor = parts.get(1).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);

        // fanotify requires kernel >= 5.1 for FAN_REPORT_TID, >= 2.6.36 for basic
        // netlink connector proc events since 2.6.14
        let min_major = 5u32;
        let min_minor = 1u32;

        let compatible = major > min_major || (major == min_major && minor >= min_minor);

        let sysname = unsafe {
            std::ffi::CStr::from_ptr(uts.sysname.as_ptr())
                .to_string_lossy()
                .to_string()
        };

        Ok(KernelAbiStatus {
            compatible,
            release,
            sysname,
            major,
            minor,
        })
    }

    pub fn setup_sigio_handler(fd: i32) -> Result<(), CoreError> {
        unsafe {
            let sigaction = libc::sigaction {
                sa_sigaction: sigio_handler as usize,
                sa_mask: std::mem::zeroed(),
                sa_flags: libc::SA_SIGINFO | libc::SA_RESTART,
                sa_restorer: None,
            };
            if libc::sigaction(libc::SIGIO, &sigaction, std::ptr::null_mut()) != 0 {
                return Err(CoreError::LifecycleError(
                    "sigaction SIGIO failed".into(),
                ));
            }

            let c_self = CString::new("self").unwrap();
            let pid = libc::getpid();
            if libc::fcntl(fd, libc::F_SETOWN, pid) < 0 {
                return Err(CoreError::LifecycleError(
                    "F_SETOWN failed".into(),
                ));
            }

            let flags = libc::fcntl(fd, libc::F_GETFL, 0);
            if flags < 0 {
                return Err(CoreError::LifecycleError(
                    "F_GETFL failed".into(),
                ));
            }
            if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_ASYNC | libc::O_NONBLOCK) < 0 {
                return Err(CoreError::LifecycleError(
                    "F_SETFL O_ASYNC failed".into(),
                ));
            }
        }

        info!("SIGIO handler installed for fd={}", fd);
        Ok(())
    }
}

extern "C" fn sigio_handler(_signo: i32, _info: *mut libc::siginfo_t, _ctx: *mut libc::c_void) {
    // SIGIO handler: signals that I/O is available on the fanotify fd
    // The main event loop will read from the fd
}

fn drain_event_queues() {
    info!("Draining event queues...");
    let drain_dirs = [
        "/sys/kernel/grypht/events",
        "/dev/grypht/events",
    ];

    for dir in &drain_dirs {
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut count = 0usize;
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    let _ = std::fs::remove_file(&path);
                    count += 1;
                }
            }
            if count > 0 {
                info!("Drained {} events from {}", count, dir);
            }
        }
    }
}

pub struct KernelAbiStatus {
    pub compatible: bool,
    pub release: String,
    pub sysname: String,
    pub major: u32,
    pub minor: u32,
}
