#[cfg(target_os = "linux")]
pub use crate::backend::linux as platform;

#[cfg(target_os = "windows")]
pub use crate::backend::windows as platform;

pub use platform::breakpoint_mgr::BreakpointManager;
pub use platform::file_filter::FileFilter;
pub use platform::ipc_channel::IpcChannel;
pub use platform::process_monitor::ProcessMonitor;

#[cfg(target_os = "windows")]
pub use platform::driver_lifecycle::ModuleLifecycle;
#[cfg(target_os = "linux")]
pub use platform::module_lifecycle::ModuleLifecycle;

#[cfg(target_os = "windows")]
pub use platform::integrity_tbs::TbsIntegrity;
#[cfg(target_os = "linux")]
pub use platform::integrity_tpm::TpmIntegrity;
