use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehavioralProfile {
    pub pid: u32,
    pub name: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub total_cpu: f64,
    pub peak_memory: u64,
    pub syscall_counts: HashMap<u64, u64>,
    pub file_accesses: Vec<String>,
    pub network_connections: usize,
    pub anomaly_history: Vec<(DateTime<Utc>, f64)>,
    pub current_risk_score: f64,
}

impl BehavioralProfile {
    pub fn new(pid: u32, name: &str) -> Self {
        BehavioralProfile {
            pid,
            name: name.to_string(),
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            total_cpu: 0.0,
            peak_memory: 0,
            syscall_counts: HashMap::new(),
            file_accesses: Vec::new(),
            network_connections: 0,
            anomaly_history: Vec::new(),
            current_risk_score: 0.0,
        }
    }

    pub fn record_syscall(&mut self, num: u64) {
        *self.syscall_counts.entry(num).or_insert(0) += 1;
    }

    pub fn record_file_access(&mut self, path: &str) {
        self.file_accesses.push(path.to_string());
    }

    pub fn record_network_connection(&mut self) {
        self.network_connections += 1;
    }

    pub fn risk_score(&self) -> f64 {
        let unusual_patterns = [
            59, 61, 62, 82, 101, 231, 256, 257, 272, 273, 274, 275, 322, 329, 200, 201, 202, 203,
            298, 299, 300, 248, 249,
        ];
        let total: u64 = self.syscall_counts.values().sum();
        if total == 0 {
            return 0.0;
        }
        let unusual: u64 = self
            .syscall_counts
            .iter()
            .filter(|(k, _)| unusual_patterns.contains(k))
            .map(|(_, v)| v)
            .sum();
        let syscall_factor = unusual as f64 / total as f64;

        let memory_factor = if self.peak_memory > 1_000_000 {
            (self.peak_memory as f64 / 10_000_000.0).min(1.0)
        } else {
            0.0
        };

        let net_factor = if self.network_connections > 100 {
            0.4
        } else if self.network_connections > 20 {
            0.2
        } else {
            0.0
        };

        let max_hist = self
            .anomaly_history
            .iter()
            .map(|(_, s)| s)
            .copied()
            .fold(0.0, f64::max);

        let raw = syscall_factor * 0.5 + memory_factor * 0.2 + net_factor * 0.15 + max_hist * 0.15;
        raw.min(1.0)
    }

    pub fn baseline() -> HashMap<String, (f64, f64)> {
        let mut b = HashMap::new();
        b.insert("syscall_rate".into(), (0.0, 100.0));
        b.insert("cpu_percent".into(), (0.0, 80.0));
        b.insert("memory_mb".into(), (0.0, 500.0));
        b.insert("network_connections".into(), (0.0, 50.0));
        b.insert("file_accesses_per_min".into(), (0.0, 100.0));
        b
    }
}
