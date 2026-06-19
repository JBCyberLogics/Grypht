use std::path::Path;

use uuid::Uuid;

use crate::config::UvmConfig;
use crate::error::UvmError;
use crate::vm::sandbox::ExecutionResult;

pub struct WindowsBackend;

impl WindowsBackend {
    pub fn new(_config: &UvmConfig) -> Result<Self, UvmError> {
        Err(UvmError::UnsupportedPlatform)
    }

    pub fn create_vm(&self) -> Result<Uuid, UvmError> {
        Err(UvmError::UnsupportedPlatform)
    }

    pub fn destroy_vm(&self, _id: Uuid) -> Result<(), UvmError> {
        Err(UvmError::UnsupportedPlatform)
    }

    pub fn execute_in_vm(
        &self,
        _vm_id: Uuid,
        _file_path: &Path,
        _config: &UvmConfig,
    ) -> Result<ExecutionResult, UvmError> {
        Err(UvmError::UnsupportedPlatform)
    }

    pub fn read_file(&self, _vm_id: Uuid, _path: &Path) -> Result<Vec<u8>, UvmError> {
        Err(UvmError::UnsupportedPlatform)
    }

    pub fn write_file(&self, _vm_id: Uuid, _path: &Path, _data: &[u8]) -> Result<(), UvmError> {
        Err(UvmError::UnsupportedPlatform)
    }
}
