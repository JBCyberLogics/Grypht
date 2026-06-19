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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_profile() {
        let profile = BehavioralProfile::new(1234, "test_process");
        assert_eq!(profile.pid, 1234);
        assert_eq!(profile.name, "test_process");
        assert_eq!(profile.total_cpu, 0.0);
        assert_eq!(profile.peak_memory, 0);
        assert!(profile.syscall_counts.is_empty());
        assert!(profile.file_accesses.is_empty());
        assert_eq!(profile.network_connections, 0);
        assert!((profile.current_risk_score).abs() < 1e-6);
    }

    #[test]
    fn test_record_syscall() {
        let mut profile = BehavioralProfile::new(1, "p");
        profile.record_syscall(0);
        profile.record_syscall(0);
        profile.record_syscall(1);
        assert_eq!(profile.syscall_counts.get(&0), Some(&2));
        assert_eq!(profile.syscall_counts.get(&1), Some(&1));
    }

    #[test]
    fn test_record_file_access() {
        let mut profile = BehavioralProfile::new(2, "p");
        profile.record_file_access("/etc/passwd");
        profile.record_file_access("/tmp/evil.sh");
        assert_eq!(profile.file_accesses.len(), 2);
        assert_eq!(profile.file_accesses[0], "/etc/passwd");
    }

    #[test]
    fn test_record_network_connection() {
        let mut profile = BehavioralProfile::new(3, "p");
        assert_eq!(profile.network_connections, 0);
        profile.record_network_connection();
        assert_eq!(profile.network_connections, 1);
        profile.record_network_connection();
        assert_eq!(profile.network_connections, 2);
    }

    #[test]
    fn test_risk_score_empty() {
        let profile = BehavioralProfile::new(4, "p");
        assert!((profile.risk_score()).abs() < 1e-6);
    }

    #[test]
    fn test_risk_score_normal_syscalls() {
        let mut profile = BehavioralProfile::new(5, "p");
        for _ in 0..100 {
            profile.record_syscall(0);
        }
        let score = profile.risk_score();
        assert!((score).abs() < 1e-6, "expected 0 got {}", score);
    }

    #[test]
    fn test_risk_score_unusual_syscalls() {
        let mut profile = BehavioralProfile::new(6, "p");
        profile.record_syscall(59);
        profile.record_syscall(59);
        profile.record_syscall(61);
        profile.record_syscall(0);
        let score = profile.risk_score();
        assert!(score > 0.0, "expected positive risk got {}", score);
    }

    #[test]
    fn test_risk_score_high_memory() {
        let mut profile = BehavioralProfile::new(7, "p");
        profile.peak_memory = 2_000_000;
        profile.syscall_counts.insert(0, 10);
        let score = profile.risk_score();
        assert!(score > 0.0);
    }

    #[test]
    fn test_risk_score_high_network() {
        let mut profile = BehavioralProfile::new(8, "p");
        profile.network_connections = 150;
        profile.syscall_counts.insert(0, 10);
        let score = profile.risk_score();
        assert!((score - 0.15 * 0.4).abs() < 1e-6);
    }

    #[test]
    fn test_risk_score_capped_at_one() {
        let mut profile = BehavioralProfile::new(9, "p");
        profile.syscall_counts.insert(59, 1000);
        profile.peak_memory = 100_000_000;
        profile.network_connections = 1000;
        let score = profile.risk_score();
        assert!(score <= 1.0);
    }

    #[test]
    fn test_risk_score_anomaly_history() {
        let mut profile = BehavioralProfile::new(10, "p");
        profile.syscall_counts.insert(0, 10);
        profile
            .anomaly_history
            .push((Utc::now(), 0.8));
        let score = profile.risk_score();
        assert!(score > 0.0);
    }

    #[test]
    fn test_baseline() {
        let baseline = BehavioralProfile::baseline();
        assert!(baseline.contains_key("syscall_rate"));
        assert!(baseline.contains_key("cpu_percent"));
        assert!(baseline.contains_key("memory_mb"));
        assert!(baseline.contains_key("network_connections"));
        assert!(baseline.contains_key("file_accesses_per_min"));
        assert_eq!(baseline.len(), 5);
    }
}
