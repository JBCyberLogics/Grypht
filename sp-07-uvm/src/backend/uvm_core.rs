use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use dashmap::DashMap;
use parking_lot::Mutex;
use tracing::info;
use uuid::Uuid;

use crate::backend::memory_manager::MemoryManager;
use crate::backend::{Backend, KvmBackend};
use crate::config::UvmConfig;
use crate::error::UvmError;
use crate::vm::sandbox::ExecutionResult;

enum ActiveBackend {
    Kvm(Arc<KvmBackend>),
    Container(Arc<dyn Backend>),
}

struct VmEntry {
    created_at: Instant,
    vm_id: Uuid,
}

pub struct UvmCore {
    config: UvmConfig,
    active_vms: Arc<DashMap<Uuid, VmEntry>>,
    memory_manager: Arc<MemoryManager>,
    backend_type: Mutex<String>,
    backend: ActiveBackend,
}

impl UvmCore {
    pub fn new(config: &UvmConfig) -> Result<Self, UvmError> {
        let memory_manager = Arc::new(MemoryManager::new());
        let active_vms = Arc::new(DashMap::new());

        let backend = Self::select_backend(config)?;
        let backend_type = match &backend {
            ActiveBackend::Kvm(_) => "kvm",
            ActiveBackend::Container(_) => "container",
        };

        info!("UVM Core initialized with {} backend", backend_type);

        Ok(UvmCore {
            config: config.clone(),
            active_vms,
            memory_manager,
            backend_type: Mutex::new(backend_type.into()),
            backend,
        })
    }

    pub fn create_vm(&self) -> Result<Uuid, UvmError> {
        let vm_id = match &self.backend {
            ActiveBackend::Kvm(b) => b.create_vm()?,
            ActiveBackend::Container(b) => b.create_vm()?,
        };

        self.active_vms.insert(
            vm_id,
            VmEntry {
                created_at: Instant::now(),
                vm_id,
            },
        );

        info!("Created VM {} through UVM Core", vm_id);
        Ok(vm_id)
    }

    pub fn destroy_vm(&self, id: Uuid) -> Result<(), UvmError> {
        self.memory_manager.zeroize_vm(id)?;
        match &self.backend {
            ActiveBackend::Kvm(b) => { let _ = b.destroy_vm(id); }
            ActiveBackend::Container(b) => { let _ = b.destroy_vm(id); }
        }
        self.active_vms.remove(&id);
        info!("Destroyed VM {} through UVM Core", id);
        Ok(())
    }

    pub fn execute_in_vm(
        &self,
        vm_id: Uuid,
        file_path: &Path,
    ) -> Result<ExecutionResult, UvmError> {
        if !self.active_vms.contains_key(&vm_id) {
            return Err(UvmError::VmStartFailed(format!("VM {} not found", vm_id)));
        }

        match &self.backend {
            ActiveBackend::Kvm(b) => b.execute_in_vm(vm_id, file_path, &self.config),
            ActiveBackend::Container(b) => b.execute_in_vm(vm_id, file_path, &self.config),
        }
    }

    pub fn read_file(&self, vm_id: Uuid, path: &Path) -> Result<Vec<u8>, UvmError> {
        if !self.active_vms.contains_key(&vm_id) {
            return Err(UvmError::VmStartFailed(format!("VM {} not found", vm_id)));
        }

        match &self.backend {
            ActiveBackend::Kvm(b) => b.read_file(vm_id, path),
            ActiveBackend::Container(b) => b.read_file(vm_id, path),
        }
    }

    pub fn write_file(&self, vm_id: Uuid, path: &Path, data: &[u8]) -> Result<(), UvmError> {
        if !self.active_vms.contains_key(&vm_id) {
            return Err(UvmError::VmStartFailed(format!("VM {} not found", vm_id)));
        }

        match &self.backend {
            ActiveBackend::Kvm(b) => b.write_file(vm_id, path, data),
            ActiveBackend::Container(b) => b.write_file(vm_id, path, data),
        }
    }

    pub fn cleanup_all(&self) -> Result<(), UvmError> {
        let ids: Vec<Uuid> = self.active_vms.iter().map(|e| e.key().clone()).collect();
        let count = ids.len();
        for id in ids {
            let _ = self.destroy_vm(id);
        }
        info!("Cleaned up all {} VMs through UVM Core", count);
        Ok(())
    }

    pub fn active_vm_count(&self) -> usize {
        self.active_vms.len()
    }

    pub fn backend_type(&self) -> String {
        self.backend_type.lock().clone()
    }

    pub fn memory_manager(&self) -> &Arc<MemoryManager> {
        &self.memory_manager
    }

    fn select_backend(config: &UvmConfig) -> Result<ActiveBackend, UvmError> {
        if cfg!(target_os = "linux") && KvmBackend::is_available() {
            let kvm = KvmBackend::new(config)?;
            Ok(ActiveBackend::Kvm(Arc::new(kvm)))
        } else {
            let backend = crate::backend::create_backend(config)?;
            Ok(ActiveBackend::Container(backend))
        }
    }
}

impl Drop for UvmCore {
    fn drop(&mut self) {
        let _ = self.cleanup_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn test_config() -> UvmConfig {
        let tmp = std::env::temp_dir().join("uvm_core_test");
        let _ = fs::create_dir_all(&tmp);
        UvmConfig {
            max_vms: 4,
            vm_memory_mb: 256,
            vm_timeout_seconds: 10,
            sandbox_temp_dir: tmp.join("sandbox").to_string_lossy().to_string(),
            enable_networking: false,
            enable_filesystem: true,
            snapshot_dir: tmp.join("snapshots").to_string_lossy().to_string(),
            max_concurrent_executions: 2,
        }
    }

    #[test]
    fn test_uvm_core_creation() {
        let config = test_config();
        let core = UvmCore::new(&config).unwrap();
        assert_eq!(core.active_vm_count(), 0);
        assert!(!core.backend_type().is_empty());
    }

    #[test]
    fn test_cleanup_all_empty() {
        let config = test_config();
        let core = UvmCore::new(&config).unwrap();
        assert!(core.cleanup_all().is_ok());
    }

    #[test]
    fn test_memory_manager_accessible() {
        let config = test_config();
        let core = UvmCore::new(&config).unwrap();
        assert_eq!(core.memory_manager().memory_usage_bytes(), 0);
    }

    #[test]
    fn test_drop_cleans_up() {
        let config = test_config();
        {
            let core = UvmCore::new(&config).unwrap();
            assert_eq!(core.active_vm_count(), 0);
        }
    }

    #[test]
    fn test_execute_in_nonexistent_vm() {
        let config = test_config();
        let core = UvmCore::new(&config).unwrap();
        let result = core.execute_in_vm(Uuid::new_v4(), Path::new("/bin/true"));
        assert!(result.is_err());
    }

    #[test]
    fn test_read_write_nonexistent_vm() {
        let config = test_config();
        let core = UvmCore::new(&config).unwrap();
        let path = Path::new("/tmp/test.txt");
        assert!(core.read_file(Uuid::new_v4(), path).is_err());
        assert!(core.write_file(Uuid::new_v4(), path, b"data").is_err());
    }

    #[test]
    fn test_double_destroy_handled() {
        let config = test_config();
        let core = UvmCore::new(&config).unwrap();
        let id = Uuid::new_v4();
        assert!(core.destroy_vm(id).is_ok());
        assert!(core.destroy_vm(id).is_ok());
    }
}
