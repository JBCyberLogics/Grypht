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
    Running { started_at: Instant },
    Completed(ExecutionResult),
    Failed(String),
}

pub struct ExecutionManager {
    queue: ArrayQueue<PathBuf>,
    in_flight: DashMap<Uuid, ExecutionStatus>,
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
