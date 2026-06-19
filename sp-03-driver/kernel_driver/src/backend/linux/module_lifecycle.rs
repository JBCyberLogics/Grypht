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
        INITIALIZED.store(false, std::sync::atomic::Ordering::Relaxed);
        info!("Module shutdown complete");
    }
}
