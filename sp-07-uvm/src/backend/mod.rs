use std::path::Path;
use std::sync::Arc;

use uuid::Uuid;

use crate::config::UvmConfig;
use crate::error::UvmError;
use crate::vm::sandbox::ExecutionResult;

cfg_if::cfg_if! {
    if #[cfg(target_os = "linux")] {
        mod linux;
        pub mod kvm;
        pub use self::linux::LinuxBackend as BackendImpl;
        pub use self::kvm::KvmBackend;
    } else if #[cfg(target_os = "windows")] {
        mod windows;
        pub use self::windows::WindowsBackend as BackendImpl;
    } else {
        compile_error!("unsupported platform for UVM backend");
    }
}

pub mod memory_manager;
pub mod uvm_core;

pub trait Backend: Send + Sync {
    fn create_vm(&self) -> Result<Uuid, UvmError>;
    fn destroy_vm(&self, id: Uuid) -> Result<(), UvmError>;
    fn execute_in_vm(
        &self,
        vm_id: Uuid,
        file_path: &Path,
        config: &UvmConfig,
    ) -> Result<ExecutionResult, UvmError>;
    fn read_file(&self, vm_id: Uuid, path: &Path) -> Result<Vec<u8>, UvmError>;
    fn write_file(&self, vm_id: Uuid, path: &Path, data: &[u8]) -> Result<(), UvmError>;
}

pub fn create_backend(config: &UvmConfig) -> Result<Arc<dyn Backend>, UvmError> {
    BackendImpl::new(config).map(|b| Arc::new(b) as Arc<dyn Backend>)
}
