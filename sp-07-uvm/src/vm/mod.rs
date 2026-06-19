pub mod lifecycle;
pub mod sandbox;
pub mod snapshot;

use std::collections::VecDeque;
use std::sync::Arc;

use parking_lot::Mutex;
use uuid::Uuid;

use crate::config::UvmConfig;
use crate::error::UvmError;

#[derive(Debug, Clone)]
pub struct VmHandle {
    pub id: Uuid,
    pub allocated_at: std::time::Instant,
}

pub struct VmPool {
    #[allow(dead_code)]
    config: UvmConfig,
    available: Arc<Mutex<VecDeque<VmHandle>>>,
    allocated: Arc<Mutex<Vec<VmHandle>>>,
    pool_size: usize,
}

impl VmPool {
    pub fn new(config: &UvmConfig) -> Result<Self, UvmError> {
        let size = config.max_vms as usize;
        let mut available = VecDeque::with_capacity(size);
        for _ in 0..size {
            let handle = VmHandle {
                id: Uuid::new_v4(),
                allocated_at: std::time::Instant::now(),
            };
            available.push_back(handle);
        }
        Ok(VmPool {
            config: config.clone(),
            available: Arc::new(Mutex::new(available)),
            allocated: Arc::new(Mutex::new(Vec::with_capacity(size))),
            pool_size: size,
        })
    }

    pub fn allocate(&self) -> Result<VmHandle, UvmError> {
        let mut available = self.available.lock();
        let handle = available
            .pop_front()
            .ok_or_else(|| UvmError::ResourceExhausted("no available VMs in pool".into()))?;
        let mut allocated = self.allocated.lock();
        allocated.push(handle.clone());
        Ok(handle)
    }

    pub fn release(&self, handle: VmHandle) {
        let mut allocated = self.allocated.lock();
        allocated.retain(|h| h.id != handle.id);
        let mut available = self.available.lock();
        available.push_back(handle);
    }

    pub fn pool_size(&self) -> usize {
        self.pool_size
    }

    pub fn available(&self) -> usize {
        self.available.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> crate::config::UvmConfig {
        crate::config::UvmConfig {
            max_vms: 3,
            vm_memory_mb: 512,
            vm_timeout_seconds: 30,
            sandbox_temp_dir: std::env::temp_dir().join("grypht_test_vm").to_string_lossy().into(),
            enable_networking: false,
            enable_filesystem: true,
            snapshot_dir: std::env::temp_dir().join("grypht_test_snap").to_string_lossy().into(),
            max_concurrent_executions: 4,
        }
    }

    #[test]
    fn test_pool_creation() {
        let config = test_config();
        let pool = VmPool::new(&config).unwrap();
        assert_eq!(pool.pool_size(), 3);
        assert_eq!(pool.available(), 3);
    }

    #[test]
    fn test_allocate_release() {
        let config = test_config();
        let pool = VmPool::new(&config).unwrap();
        let handle = pool.allocate().unwrap();
        assert_eq!(pool.available(), 2);
        pool.release(handle);
        assert_eq!(pool.available(), 3);
    }

    #[test]
    fn test_allocate_beyond_capacity() {
        let config = crate::config::UvmConfig {
            max_vms: 2,
            ..test_config()
        };
        let pool = VmPool::new(&config).unwrap();
        let _h1 = pool.allocate().unwrap();
        let _h2 = pool.allocate().unwrap();
        let result = pool.allocate();
        assert!(result.is_err());
        assert!(matches!(result, Err(UvmError::ResourceExhausted(_))));
    }

    #[test]
    fn test_allocate_all_and_release_all() {
        let config = crate::config::UvmConfig {
            max_vms: 3,
            ..test_config()
        };
        let pool = VmPool::new(&config).unwrap();
        let h1 = pool.allocate().unwrap();
        let h2 = pool.allocate().unwrap();
        let h3 = pool.allocate().unwrap();
        assert_eq!(pool.available(), 0);
        pool.release(h1);
        assert_eq!(pool.available(), 1);
        pool.release(h2);
        assert_eq!(pool.available(), 2);
        pool.release(h3);
        assert_eq!(pool.available(), 3);
    }

    #[test]
    fn test_pool_size_reflects_config() {
        let config = crate::config::UvmConfig {
            max_vms: 5,
            ..test_config()
        };
        let pool = VmPool::new(&config).unwrap();
        assert_eq!(pool.pool_size(), 5);
    }

    #[test]
    fn test_vm_handle_has_unique_ids() {
        let config = test_config();
        let pool = VmPool::new(&config).unwrap();
        let h1 = pool.allocate().unwrap();
        let h2 = pool.allocate().unwrap();
        assert_ne!(h1.id, h2.id);
        pool.release(h1);
        pool.release(h2);
    }
}
