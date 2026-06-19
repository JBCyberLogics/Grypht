use std::time::{Duration, Instant};

use dashmap::DashMap;
use uuid::Uuid;

use crate::error::UvmError;

#[derive(Debug, Clone)]
pub struct ResourceUsage {
    pub cpu_time_ms: u64,
    pub memory_bytes: u64,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
}

struct WatchEntry {
    id: Uuid,
    #[allow(dead_code)]
    started_at: Instant,
    completed: bool,
}

pub struct Monitor {
    watches: DashMap<Uuid, WatchEntry>,
    timeouts: DashMap<Uuid, Duration>,
}

impl Default for Monitor {
    fn default() -> Self {
        Self::new()
    }
}

impl Monitor {
    pub fn new() -> Self {
        Monitor {
            watches: DashMap::new(),
            timeouts: DashMap::new(),
        }
    }

    pub fn watch(&self, id: Uuid, timeout: Duration) {
        self.watches.insert(
            id,
            WatchEntry {
                id,
                started_at: Instant::now(),
                completed: false,
            },
        );
        self.timeouts.insert(id, timeout);
    }

    pub fn check_timeouts(&self) -> Vec<Uuid> {
        let mut timed_out = Vec::new();
        for entry in self.watches.iter() {
            if entry.completed {
                continue;
            }
            if let Some(timeout) = self.timeouts.get(&entry.id) {
                if entry.started_at.elapsed() > *timeout {
                    timed_out.push(entry.id);
                }
            }
        }
        timed_out
    }

    pub fn mark_completed(&self, id: Uuid) {
        if let Some(mut entry) = self.watches.get_mut(&id) {
            entry.completed = true;
        }
    }

    pub fn resource_usage(&self, id: Uuid) -> Result<ResourceUsage, UvmError> {
        #[cfg(target_os = "linux")]
        {
            let pid = match self.get_pid_for_id(id) {
                Some(pid) => pid,
                None => return Err(UvmError::VmStopFailed("not found".into())),
            };

            let mut usage = ResourceUsage {
                cpu_time_ms: 0,
                memory_bytes: 0,
                io_read_bytes: 0,
                io_write_bytes: 0,
            };

            let proc_stat_path = format!("/proc/{}/stat", pid);
            if let Ok(content) = std::fs::read_to_string(&proc_stat_path) {
                let parts: Vec<&str> = content.split_whitespace().collect();
                if parts.len() > 13 {
                    if let Ok(utime) = parts[13].parse::<u64>() {
                        usage.cpu_time_ms = utime / 1000;
                    }
                }
            }

            let proc_status_path = format!("/proc/{}/status", pid);
            if let Ok(content) = std::fs::read_to_string(&proc_status_path) {
                for line in content.lines() {
                    if line.starts_with("VmPeak:") {
                        if let Some(val) = line.split_whitespace().nth(1) {
                            usage.memory_bytes = val.parse::<u64>().unwrap_or(0) * 1024;
                        }
                    }
                }
            }

            let proc_io_path = format!("/proc/{}/io", pid);
            if let Ok(content) = std::fs::read_to_string(&proc_io_path) {
                for line in content.lines() {
                    if line.starts_with("read_bytes:") {
                        if let Some(val) = line.split_whitespace().nth(1) {
                            usage.io_read_bytes = val.parse().unwrap_or(0);
                        }
                    }
                    if line.starts_with("write_bytes:") {
                        if let Some(val) = line.split_whitespace().nth(1) {
                            usage.io_write_bytes = val.parse().unwrap_or(0);
                        }
                    }
                }
            }

            Ok(usage)
        }

        #[cfg(not(target_os = "linux"))]
        {
            Err(UvmError::UnsupportedPlatform)
        }
    }

    fn get_pid_for_id(&self, _id: Uuid) -> Option<u32> {
        None
    }
}
