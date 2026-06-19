use std::collections::HashSet;
use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use dashmap::DashSet;
use serde::{Deserialize, Serialize};

use crate::error::BehavioralError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub parent_pid: u32,
    pub cpu: f64,
    pub memory: u64,
    pub state: String,
    pub cmdline: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ProcessEventType {
    Created,
    Terminated,
    Forked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEvent {
    pub event_type: ProcessEventType,
    pub pid: u32,
    pub timestamp: DateTime<Utc>,
    pub name: String,
}

pub struct ProcessMonitor {
    known_pids: DashSet<u32>,
}

impl Default for ProcessMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessMonitor {
    pub fn new() -> Self {
        ProcessMonitor {
            known_pids: DashSet::new(),
        }
    }

    pub fn scan() -> Result<Vec<ProcessInfo>, BehavioralError> {
        let mut processes = Vec::new();
        let proc_dir = Path::new("/proc");
        for entry in
            fs::read_dir(proc_dir).map_err(|e| BehavioralError::MonitorInitFailed(e.to_string()))?
        {
            let entry = entry.map_err(|e| BehavioralError::MonitorInitFailed(e.to_string()))?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let pid: u32 = match name_str.parse() {
                Ok(p) => p,
                Err(_) => continue,
            };
            if let Ok(info) = Self::read_process_info(pid) {
                processes.push(info);
            }
        }
        Ok(processes)
    }

    fn read_process_info(pid: u32) -> Result<ProcessInfo, BehavioralError> {
        let stat_path = format!("/proc/{}/stat", pid);
        let stat_content =
            fs::read_to_string(&stat_path).map_err(|_| BehavioralError::ProcessNotFound(pid))?;

        let status_path = format!("/proc/{}/status", pid);
        let status_content =
            fs::read_to_string(&status_path).map_err(|_| BehavioralError::ProcessNotFound(pid))?;

        let cmdline_path = format!("/proc/{}/cmdline", pid);
        let cmdline_content = fs::read_to_string(&cmdline_path).unwrap_or_default();

        let fields: Vec<&str> = stat_content.split_whitespace().collect();
        let name = fields
            .get(1)
            .map(|s| s.trim_start_matches('(').trim_end_matches(')').to_string())
            .unwrap_or_default();
        let state = fields.get(2).unwrap_or(&"?").to_string();
        let parent_pid = fields.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
        let utime: u64 = fields.get(13).and_then(|s| s.parse().ok()).unwrap_or(0);
        let stime: u64 = fields.get(14).and_then(|s| s.parse().ok()).unwrap_or(0);
        let total_cpu = (utime + stime) as f64;

        let memory = Self::extract_vm_rss(&status_content);
        let cmdline = cmdline_content.replace('\0', " ").trim().to_string();

        Ok(ProcessInfo {
            pid,
            name,
            parent_pid,
            cpu: total_cpu,
            memory,
            state,
            cmdline,
        })
    }

    fn extract_vm_rss(status_content: &str) -> u64 {
        for line in status_content.lines() {
            if line.starts_with("VmRSS:") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if let Some(val) = parts.get(1) {
                    return val.parse().unwrap_or(0);
                }
            }
        }
        0
    }

    pub fn get_cpu_usage(pid: u32) -> Result<f64, BehavioralError> {
        let info = Self::read_process_info(pid)?;
        Ok(info.cpu)
    }

    pub fn get_memory_usage(pid: u32) -> Result<u64, BehavioralError> {
        let info = Self::read_process_info(pid)?;
        Ok(info.memory)
    }

    pub fn detect_new_processes(&self) -> Result<Vec<ProcessEvent>, BehavioralError> {
        let mut events = Vec::new();
        let processes = Self::scan()?;
        let current_pids: HashSet<u32> = processes.iter().map(|p| p.pid).collect();

        for pid in &current_pids {
            if !self.known_pids.contains(pid) {
                events.push(ProcessEvent {
                    event_type: ProcessEventType::Created,
                    pid: *pid,
                    timestamp: Utc::now(),
                    name: String::new(),
                });
            }
        }

        for pid in self.known_pids.iter() {
            if !current_pids.contains(&pid) {
                events.push(ProcessEvent {
                    event_type: ProcessEventType::Terminated,
                    pid: *pid,
                    timestamp: Utc::now(),
                    name: String::new(),
                });
            }
        }

        self.known_pids.clear();
        for pid in current_pids {
            self.known_pids.insert(pid);
        }

        Ok(events)
    }
}
