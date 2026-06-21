use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use dashmap::DashMap;
use parking_lot::Mutex;
use tracing::info;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::UvmError;

const PAGE_SIZE: u64 = 4096;
const GUARD_PAGES: u64 = 4;

#[derive(Debug, Clone)]
pub struct MemoryRegion {
    pub addr: *mut u8,
    pub size: u64,
    pub slot: u32,
    pub is_protected: bool,
}

unsafe impl Send for MemoryRegion {}
unsafe impl Sync for MemoryRegion {}

pub struct MemoryManager {
    vm_regions: DashMap<Uuid, Vec<MemoryRegion>>,
    total_protected: AtomicU64,
    total_unprotected: AtomicU64,
    page_faults_prevented: AtomicU64,
    vmmap_cache: Arc<Mutex<HashMap<Uuid, Vec<String>>>>,
}

impl MemoryManager {
    pub fn new() -> Self {
        MemoryManager {
            vm_regions: DashMap::new(),
            total_protected: AtomicU64::new(0),
            total_unprotected: AtomicU64::new(0),
            page_faults_prevented: AtomicU64::new(0),
            vmmap_cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn register_region(&self, vm_id: Uuid, region: MemoryRegion) {
        let size = region.size;
        let is_protected = region.is_protected;
        self.vm_regions.entry(vm_id).or_insert_with(Vec::new).push(region);
        if is_protected {
            self.total_protected.fetch_add(size, Ordering::SeqCst);
        } else {
            self.total_unprotected.fetch_add(size, Ordering::SeqCst);
        }
        info!("Registered memory region for VM {}: {} bytes (protected: {is_protected})", vm_id, size);
    }

    pub fn register_region_raw(
        &self,
        vm_id: Uuid,
        addr: *mut u8,
        size: u64,
        slot: u32,
    ) -> MemoryRegion {
        let region = MemoryRegion {
            addr,
            size,
            slot,
            is_protected: false,
        };
        self.register_region(vm_id, region.clone());
        region
    }

    pub fn register_protected_region(
        &self,
        vm_id: Uuid,
        _addr: *mut u8,
        size: u64,
        slot: u32,
    ) -> Result<MemoryRegion, UvmError> {
        let guard_size = GUARD_PAGES * PAGE_SIZE;
        let total_size = size + guard_size * 2;

        let mem = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total_size as usize,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if mem == libc::MAP_FAILED {
            return Err(UvmError::VmCreationFailed("guard page mmap failed".into()));
        }

        let usable_start = unsafe { mem.add(guard_size as usize) };
        let usable_size = size as usize;

        let ret = unsafe {
            libc::mprotect(
                usable_start as *mut libc::c_void,
                usable_size,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        };
        if ret < 0 {
            unsafe { libc::munmap(mem, total_size as usize); }
            return Err(UvmError::VmCreationFailed("mprotect for guard region failed".into()));
        }

        unsafe {
            std::ptr::write_bytes(usable_start, 0, usable_size);
        }

        let region = MemoryRegion {
            addr: usable_start as *mut u8,
            size,
            slot,
            is_protected: true,
        };
        self.register_region(vm_id, region.clone());
        Ok(region)
    }

    pub fn zeroize_vm(&self, vm_id: Uuid) -> Result<(), UvmError> {
        let regions: Vec<MemoryRegion> = self
            .vm_regions
            .remove(&vm_id)
            .map(|(_k, v)| v)
            .unwrap_or_default();

        if regions.is_empty() {
            return Ok(());
        }

        let mut total_bytes: u64 = 0;
        for region in &regions {
            if !region.addr.is_null() {
                unsafe {
                    let slice = std::slice::from_raw_parts_mut(region.addr, region.size as usize);
                    slice.zeroize();
                    total_bytes += region.size;

                    if region.is_protected {
                        let guard_size = GUARD_PAGES * PAGE_SIZE;
                        let base = region.addr.sub(guard_size as usize);
                        libc::mprotect(
                            base as *mut libc::c_void,
                            (region.size + guard_size * 2) as usize,
                            libc::PROT_READ | libc::PROT_WRITE,
                        );
                        std::ptr::write_bytes(base, 0, (region.size + guard_size * 2) as usize);
                        libc::munmap(base as *mut libc::c_void, (region.size + guard_size * 2) as usize);
                    } else {
                        libc::munmap(region.addr as *mut libc::c_void, region.size as usize);
                    }
                }
            }
        }

        let protected_delta: u64 = regions.iter().filter(|r| r.is_protected).map(|r| r.size).sum();
        let unprotected_delta: u64 = regions.iter().filter(|r| !r.is_protected).map(|r| r.size).sum();
        self.total_protected.fetch_sub(protected_delta, Ordering::SeqCst);
        self.total_unprotected.fetch_sub(unprotected_delta, Ordering::SeqCst);

        let mut cache = self.vmmap_cache.lock();
        cache.remove(&vm_id);

        info!("Zeroized {} for VM {} ({} regions, {} bytes)", 
            if regions.iter().any(|r| r.is_protected) { "protected memory" } else { "memory" },
            vm_id, 
            regions.len(), 
            total_bytes
        );
        Ok(())
    }

    pub fn record_page_fault_prevented(&self) {
        self.page_faults_prevented.fetch_add(1, Ordering::SeqCst);
    }

    pub fn memory_usage_bytes(&self) -> u64 {
        self.total_protected.load(Ordering::SeqCst) + self.total_unprotected.load(Ordering::SeqCst)
    }

    pub fn protected_bytes(&self) -> u64 {
        self.total_protected.load(Ordering::SeqCst)
    }

    pub fn unprotected_bytes(&self) -> u64 {
        self.total_unprotected.load(Ordering::SeqCst)
    }

    pub fn page_faults_prevented(&self) -> u64 {
        self.page_faults_prevented.load(Ordering::SeqCst)
    }

    pub fn vm_region_count(&self, vm_id: Uuid) -> usize {
        self.vm_regions.get(&vm_id).map(|r| r.len()).unwrap_or(0)
    }

    pub fn snapshot_memory_map(&self, vm_id: Uuid) -> Vec<(u64, u64, bool)> {
        self.vm_regions
            .get(&vm_id)
            .map(|regions| {
                regions
                    .iter()
                    .map(|r| (r.addr as u64, r.size, r.is_protected))
                    .collect()
            })
            .unwrap_or_default()
    }
}

impl Default for MemoryManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_manager_empty() {
        let mm = MemoryManager::new();
        assert_eq!(mm.memory_usage_bytes(), 0);
        assert_eq!(mm.protected_bytes(), 0);
        assert_eq!(mm.page_faults_prevented(), 0);
    }

    #[test]
    fn test_register_region() {
        let mm = MemoryManager::new();
        let vm_id = Uuid::new_v4();
        let data = vec![0u8; 4096];
        let addr = data.as_ptr() as *mut u8;

        let region = mm.register_region_raw(vm_id, addr, 4096, 0);
        assert!(!region.is_protected);
        assert_eq!(mm.vm_region_count(vm_id), 1);
        assert_eq!(mm.unprotected_bytes(), 4096);
    }

    #[test]
    fn test_register_protected_region() {
        let mm = MemoryManager::new();
        let vm_id = Uuid::new_v4();

        let result = mm.register_protected_region(vm_id, std::ptr::null_mut(), 4096, 0);
        assert!(result.is_ok());
        let region = result.unwrap();
        assert!(region.is_protected);
        assert_eq!(mm.protected_bytes(), 4096);
    }

    #[test]
    fn test_zeroize_vm_unknown() {
        let mm = MemoryManager::new();
        let result = mm.zeroize_vm(Uuid::new_v4());
        assert!(result.is_ok());
    }

    #[test]
    fn test_memory_map_snapshot() {
        let mm = MemoryManager::new();
        let vm_id = Uuid::new_v4();
        let data = vec![0u8; 8192];
        let addr = data.as_ptr() as *mut u8;

        mm.register_region_raw(vm_id, addr, 8192, 0);
        let snapshot = mm.snapshot_memory_map(vm_id);
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].1, 8192);
        assert!(!snapshot[0].2);
    }

    #[test]
    fn test_page_fault_counter() {
        let mm = MemoryManager::new();
        assert_eq!(mm.page_faults_prevented(), 0);
        mm.record_page_fault_prevented();
        assert_eq!(mm.page_faults_prevented(), 1);
        mm.record_page_fault_prevented();
        assert_eq!(mm.page_faults_prevented(), 2);
    }
}
