use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub process_name: String,
    pub exe_path: String,
    pub start_time: DateTime<Utc>,
    pub exit_time: Option<DateTime<Utc>>,
    pub is_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeNode {
    pub info: ProcessInfo,
    pub children: Vec<TreeNode>,
}

pub struct ProcessTree {
    processes: DashMap<u32, ProcessInfo>,
}

impl Default for ProcessTree {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessTree {
    pub fn new() -> Self {
        ProcessTree {
            processes: DashMap::new(),
        }
    }

    pub fn on_fork(&self, parent_pid: u32, child_pid: u32, process_name: String, exe_path: String) {
        self.processes.insert(
            child_pid,
            ProcessInfo {
                pid: child_pid,
                ppid: parent_pid,
                process_name,
                exe_path,
                start_time: Utc::now(),
                exit_time: None,
                is_active: true,
            },
        );
    }

    pub fn on_exec(&self, pid: u32, process_name: String, exe_path: String) {
        if let Some(mut entry) = self.processes.get_mut(&pid) {
            entry.process_name = process_name;
            entry.exe_path = exe_path;
        } else {
            self.processes.insert(
                pid,
                ProcessInfo {
                    pid,
                    ppid: 0,
                    process_name,
                    exe_path,
                    start_time: Utc::now(),
                    exit_time: None,
                    is_active: true,
                },
            );
        }
    }

    pub fn on_exit(&self, pid: u32) {
        if let Some(mut entry) = self.processes.get_mut(&pid) {
            entry.is_active = false;
            entry.exit_time = Some(Utc::now());
        }
    }

    pub fn get_ancestors(&self, pid: u32) -> Vec<ProcessInfo> {
        let mut ancestors = Vec::new();
        let mut current_pid = pid;

        for _ in 0..64 {
            let proc = match self.processes.get(&current_pid) {
                Some(p) => p.clone(),
                None => break,
            };

            if proc.ppid == 0 || proc.ppid == current_pid {
                break;
            }

            if let Some(parent) = self.processes.get(&proc.ppid) {
                ancestors.push(parent.clone());
                current_pid = proc.ppid;
            } else {
                break;
            }
        }

        ancestors
    }

    pub fn get_descendants(&self, pid: u32) -> Vec<ProcessInfo> {
        self.processes
            .iter()
            .filter(|e| e.ppid == pid)
            .map(|e| e.value().clone())
            .collect()
    }

    pub fn get_parent(&self, pid: u32) -> Option<ProcessInfo> {
        self.processes
            .get(&pid)
            .and_then(|p| self.processes.get(&p.ppid))
            .map(|p| p.clone())
    }

    pub fn get_process(&self, pid: u32) -> Option<ProcessInfo> {
        self.processes.get(&pid).map(|p| p.clone())
    }

    pub fn get_full_tree(&self) -> Vec<TreeNode> {
        let roots: Vec<ProcessInfo> = self
            .processes
            .iter()
            .filter(|e| e.ppid == 0 || !self.processes.contains_key(&e.ppid))
            .map(|e| e.value().clone())
            .collect();

        roots
            .into_iter()
            .map(|root| self.build_tree(root))
            .collect()
    }

    fn build_tree(&self, info: ProcessInfo) -> TreeNode {
        let children: Vec<TreeNode> = self
            .processes
            .iter()
            .filter(|e| e.ppid == info.pid)
            .map(|e| self.build_tree(e.value().clone()))
            .collect();

        TreeNode { info, children }
    }

    pub fn count(&self) -> usize {
        self.processes.len()
    }
}
