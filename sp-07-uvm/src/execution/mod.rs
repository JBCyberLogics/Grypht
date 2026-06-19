pub mod monitor;

use std::path::{Path, PathBuf};
use std::time::Instant;

use crossbeam_queue::ArrayQueue;
use dashmap::DashMap;
use uuid::Uuid;

use crate::config::UvmConfig;
use crate::error::UvmError;
use crate::vm::sandbox::ExecutionResult;

enum ExecutionStatus {
    Queued,
    Running { #[allow(dead_code)] started_at: Instant },
    Completed(ExecutionResult),
    Failed(#[allow(dead_code)] String),
}

pub struct ExecutionManager {
    queue: ArrayQueue<PathBuf>,
    in_flight: DashMap<Uuid, ExecutionStatus>,
    #[allow(dead_code)]
    max_concurrent: u32,
}

impl ExecutionManager {
    pub fn new(config: &UvmConfig) -> Self {
        let capacity = config.max_concurrent_executions as usize * 2;
        ExecutionManager {
            queue: ArrayQueue::new(capacity.max(16)),
            in_flight: DashMap::new(),
            max_concurrent: config.max_concurrent_executions,
        }
    }

    pub fn submit(&self, file_path: &Path) -> Result<Uuid, UvmError> {
        if !file_path.exists() {
            return Err(UvmError::InvalidFilePath(
                file_path.to_string_lossy().into(),
            ));
        }

        let id = Uuid::new_v4();
        self.queue
            .push(file_path.to_path_buf())
            .map_err(|_| UvmError::ResourceExhausted("execution queue full".into()))?;
        self.in_flight.insert(id, ExecutionStatus::Queued);
        Ok(id)
    }

    pub fn poll(&self, id: Uuid) -> Option<ExecutionResult> {
        if let Some(entry) = self.in_flight.get(&id) {
            match entry.value() {
                ExecutionStatus::Completed(result) => Some(result.clone()),
                _ => None,
            }
        } else {
            None
        }
    }

    pub fn cancel(&self, id: Uuid) -> Result<(), UvmError> {
        if self.in_flight.contains_key(&id) {
            self.in_flight.remove(&id);
            Ok(())
        } else {
            Err(UvmError::VmStopFailed("execution not found".into()))
        }
    }

    pub fn dequeue(&self) -> Option<PathBuf> {
        self.queue.pop()
    }

    pub fn mark_running(&self, id: Uuid) -> Result<(), UvmError> {
        self.in_flight.insert(
            id,
            ExecutionStatus::Running {
                started_at: Instant::now(),
            },
        );
        Ok(())
    }

    pub fn mark_completed(&self, id: Uuid, result: ExecutionResult) {
        self.in_flight
            .insert(id, ExecutionStatus::Completed(result));
    }

    pub fn mark_failed(&self, id: Uuid, error: String) {
        self.in_flight.insert(id, ExecutionStatus::Failed(error));
    }

    pub fn in_flight_count(&self) -> usize {
        let mut count = 0;
        for entry in self.in_flight.iter() {
            match entry.value() {
                ExecutionStatus::Queued | ExecutionStatus::Running { .. } => count += 1,
                _ => {}
            }
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> crate::config::UvmConfig {
        crate::config::UvmConfig {
            max_vms: 2,
            vm_memory_mb: 512,
            vm_timeout_seconds: 30,
            sandbox_temp_dir: "/tmp/grypht_test_exec".into(),
            enable_networking: false,
            enable_filesystem: true,
            snapshot_dir: "/tmp/grypht_test_exec_snap".into(),
            max_concurrent_executions: 4,
        }
    }

    #[test]
    fn test_execution_manager_new() {
        let config = test_config();
        let mgr = ExecutionManager::new(&config);
        assert_eq!(mgr.in_flight_count(), 0);
    }

    #[test]
    fn test_submit_invalid_path() {
        let config = test_config();
        let mgr = ExecutionManager::new(&config);
        let path = Path::new("/tmp/nonexistent_file_grypht_test");
        let result = mgr.submit(path);
        assert!(result.is_err());
    }

    #[test]
    fn test_submit_valid_path() {
        let config = test_config();
        let mgr = ExecutionManager::new(&config);
        let path = std::env::temp_dir().join("grypht_exec_test_file");
        std::fs::write(&path, b"test").unwrap();
        let result = mgr.submit(&path);
        assert!(result.is_ok());
        let id = result.unwrap();
        assert_eq!(mgr.in_flight_count(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_poll_queued() {
        let config = test_config();
        let mgr = ExecutionManager::new(&config);
        let path = std::env::temp_dir().join("grypht_poll_test_file");
        std::fs::write(&path, b"test").unwrap();
        let id = mgr.submit(&path).unwrap();
        let result = mgr.poll(id);
        assert!(result.is_none());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_poll_completed() {
        let config = test_config();
        let mgr = ExecutionManager::new(&config);
        let id = Uuid::new_v4();
        let exec_result = ExecutionResult {
            exit_code: 0,
            stdout: "done".into(),
            stderr: String::new(),
            file_operations: Vec::new(),
            network_connections: Vec::new(),
            execution_time_ms: 10,
            memory_peak_bytes: 0,
            verdict: crate::vm::sandbox::Verdict::Benign,
        };
        mgr.mark_completed(id, exec_result);
        let polled = mgr.poll(id);
        assert!(polled.is_some());
        assert_eq!(polled.unwrap().stdout, "done");
    }

    #[test]
    fn test_poll_nonexistent() {
        let config = test_config();
        let mgr = ExecutionManager::new(&config);
        let result = mgr.poll(Uuid::new_v4());
        assert!(result.is_none());
    }

    #[test]
    fn test_cancel_existing() {
        let config = test_config();
        let mgr = ExecutionManager::new(&config);
        let path = std::env::temp_dir().join("grypht_cancel_test_file");
        std::fs::write(&path, b"test").unwrap();
        let id = mgr.submit(&path).unwrap();
        mgr.cancel(id).unwrap();
        assert_eq!(mgr.in_flight_count(), 0);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_cancel_nonexistent() {
        let config = test_config();
        let mgr = ExecutionManager::new(&config);
        let result = mgr.cancel(Uuid::new_v4());
        assert!(result.is_err());
    }

    #[test]
    fn test_dequeue() {
        let config = test_config();
        let mgr = ExecutionManager::new(&config);
        let path = std::env::temp_dir().join("grypht_dequeue_test");
        std::fs::write(&path, b"test").unwrap();
        mgr.submit(&path).unwrap();
        let dequeued = mgr.dequeue();
        assert!(dequeued.is_some());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_mark_running() {
        let config = test_config();
        let mgr = ExecutionManager::new(&config);
        let id = Uuid::new_v4();
        mgr.mark_running(id).unwrap();
        assert_eq!(mgr.in_flight_count(), 1);
    }

    #[test]
    fn test_mark_failed() {
        let config = test_config();
        let mgr = ExecutionManager::new(&config);
        let id = Uuid::new_v4();
        mgr.mark_failed(id, "test error".into());
        assert_eq!(mgr.in_flight_count(), 0);
    }

    #[test]
    fn test_in_flight_count() {
        let config = test_config();
        let mgr = ExecutionManager::new(&config);
        let path = std::env::temp_dir().join("grypht_count_test");
        std::fs::write(&path, b"test").unwrap();
        let id1 = mgr.submit(&path).unwrap();
        let id2 = Uuid::new_v4();
        mgr.mark_running(id2).unwrap();
        let result = ExecutionResult {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            file_operations: Vec::new(),
            network_connections: Vec::new(),
            execution_time_ms: 0,
            memory_peak_bytes: 0,
            verdict: crate::vm::sandbox::Verdict::Benign,
        };
        let id3 = Uuid::new_v4();
        mgr.mark_completed(id3, result);
        assert_eq!(mgr.in_flight_count(), 2);
        mgr.cancel(id1).unwrap();
        assert_eq!(mgr.in_flight_count(), 1);
        let _ = std::fs::remove_file(&path);
    }
}
