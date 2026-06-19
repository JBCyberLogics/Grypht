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
