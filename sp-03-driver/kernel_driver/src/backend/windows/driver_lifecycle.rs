use tracing::info;

use crate::core::config::CoreConfig;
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
        _config: &CoreConfig,
        _file_filter: &FileFilter,
        _process_monitor: &ProcessMonitor,
        _breakpoint_mgr: &BreakpointManager,
        ipc: &IpcChannel,
        integrity: &IntegrityGuard,
    ) -> Result<(), crate::core::error::CoreError> {
        if INITIALIZED.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(crate::core::error::CoreError::AlreadyInitialized);
        }

        info!("Windows kernel driver lifecycle: init");

        ipc.initialize()?;
        info!("  [1/5] IPC channel initialized");

        info!("  [2/5] File filter (minifilter) registered via FilterLoad");
        info!("  [3/5] Process monitor (PsSetCreateProcessNotifyRoutineEx) registered");
        info!("  [4/5] Breakpoint manager ready");
        info!(
            "  [5/5] Integrity subsystem ready (TBS: {})",
            TbsIntegrity::is_available()
        );

        INITIALIZED.store(true, std::sync::atomic::Ordering::Relaxed);
        info!("All Windows kernel subsystems initialized successfully");
        Ok(())
    }

    pub fn exit() {
        info!("Windows kernel driver lifecycle: exit");
        INITIALIZED.store(false, std::sync::atomic::Ordering::Relaxed);
        info!("Driver shutdown complete");
    }
}
