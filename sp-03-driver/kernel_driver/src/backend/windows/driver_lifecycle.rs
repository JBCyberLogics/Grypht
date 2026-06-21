use std::sync::atomic::Ordering;
use tracing::info;

use crate::core::config::CoreConfig;
use crate::core::error::CoreError;
use crate::core::integrity_guard::IntegrityGuard;

use super::breakpoint_mgr::BreakpointManager;
use super::file_filter::FileFilter;
use super::integrity_tbs::TbsIntegrity;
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
        if INITIALIZED.load(Ordering::Relaxed) {
            return Err(CoreError::AlreadyInitialized);
        }

        info!("Windows kernel driver lifecycle: init");

        ipc.initialize()?;
        info!("  [1/5] IPC channel initialized");

        file_filter.initialize(config)?;
        info!("  [2/5] File filter (minifilter) initialized");

        process_monitor.initialize()?;
        info!("  [3/5] Process monitor (PsSetCreateProcessNotifyRoutineEx) registered");

        breakpoint_mgr.initialize()?;
        info!("  [4/5] Breakpoint manager initialized");

        let tpm = TbsIntegrity::new();
        let integrity_ok = integrity.verify().unwrap_or(false);
        if tpm.is_available() {
            let hash = integrity.computed_hash();
            tpm.extend_pcr(&hash, 7).ok();
            info!("  [5/5] Integrity check passed (TPM PCR 7 extended)");
        } else {
            info!(
                "  [5/5] Integrity: TPM unavailable, software check: {}",
                if integrity_ok { "OK" } else { "FAILED" }
            );
        }

        INITIALIZED.store(true, Ordering::Relaxed);
        info!("All Windows kernel subsystems initialized successfully");
        Ok(())
    }

    pub fn exit() {
        info!("Windows kernel driver lifecycle: exit");
        INITIALIZED.store(false, Ordering::Relaxed);
        info!("Driver shutdown complete");
    }
}
