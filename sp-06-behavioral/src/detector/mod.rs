use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::profiler::BehavioralProfile;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AnomalyLevel {
    Benign,
    Suspicious,
    Anomalous,
    Malicious,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyReport {
    pub pid: u32,
    pub name: String,
    pub score: f64,
    pub level: AnomalyLevel,
    pub indicators: Vec<String>,
    pub timestamp: DateTime<Utc>,
}

pub struct AnomalyScorer;

impl AnomalyScorer {
    pub fn score(profile: &BehavioralProfile) -> f64 {
        profile.risk_score()
    }

    pub fn classify(score: f64) -> AnomalyLevel {
        if score >= 0.85 {
            AnomalyLevel::Malicious
        } else if score >= 0.65 {
            AnomalyLevel::Anomalous
        } else if score >= 0.35 {
            AnomalyLevel::Suspicious
        } else {
            AnomalyLevel::Benign
        }
    }

    pub fn analyze(profile: &BehavioralProfile) -> AnomalyReport {
        let score = Self::score(profile);
        let level = Self::classify(score);
        let mut indicators = Vec::new();

        if score > 0.5 {
            indicators.push("Elevated syscall anomaly score".into());
        }
        if profile.peak_memory > 500_000 {
            indicators.push(format!("High memory usage: {} kB", profile.peak_memory));
        }
        if profile.network_connections > 50 {
            indicators.push(format!(
                "Excessive network connections: {}",
                profile.network_connections
            ));
        }
        let unusual = [59, 61, 62, 82, 101, 231, 256, 257, 322, 329];
        let found_unusual: Vec<u64> = profile
            .syscall_counts
            .keys()
            .filter(|k| unusual.contains(k))
            .copied()
            .collect();
        if !found_unusual.is_empty() {
            indicators.push(format!("Suspicious syscalls detected: {:?}", found_unusual));
        }

        AnomalyReport {
            pid: profile.pid,
            name: profile.name.clone(),
            score,
            level,
            indicators,
            timestamp: Utc::now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiler::BehavioralProfile;

    #[test]
    fn test_classify_benign() {
        assert!(matches!(AnomalyScorer::classify(0.0), AnomalyLevel::Benign));
        assert!(matches!(AnomalyScorer::classify(0.34), AnomalyLevel::Benign));
    }

    #[test]
    fn test_classify_suspicious() {
        assert!(matches!(AnomalyScorer::classify(0.35), AnomalyLevel::Suspicious));
        assert!(matches!(AnomalyScorer::classify(0.64), AnomalyLevel::Suspicious));
    }

    #[test]
    fn test_classify_anomalous() {
        assert!(matches!(AnomalyScorer::classify(0.65), AnomalyLevel::Anomalous));
        assert!(matches!(AnomalyScorer::classify(0.84), AnomalyLevel::Anomalous));
    }

    #[test]
    fn test_classify_malicious() {
        assert!(matches!(AnomalyScorer::classify(0.85), AnomalyLevel::Malicious));
        assert!(matches!(AnomalyScorer::classify(1.0), AnomalyLevel::Malicious));
    }

    #[test]
    fn test_score_low() {
        let profile = BehavioralProfile::new(1001, "test_proc");
        let score = AnomalyScorer::score(&profile);
        assert!((score).abs() < 1e-6);
    }

    #[test]
    fn test_analyze_low_score() {
        let profile = BehavioralProfile::new(2001, "normal_process");
        let report = AnomalyScorer::analyze(&profile);
        assert!(matches!(report.level, AnomalyLevel::Benign));
        assert_eq!(report.pid, 2001);
        assert!(report.indicators.is_empty());
    }

    #[test]
    fn test_analyze_high_memory() {
        let mut profile = BehavioralProfile::new(3001, "memory_hog");
        profile.peak_memory = 600_000;
        profile.syscall_counts.insert(0, 10);
        let report = AnomalyScorer::analyze(&profile);
        assert!(report.indicators.iter().any(|i| i.contains("memory")));
    }

    #[test]
    fn test_analyze_excessive_network() {
        let mut profile = BehavioralProfile::new(4001, "net_hog");
        profile.network_connections = 100;
        profile.syscall_counts.insert(0, 10);
        let report = AnomalyScorer::analyze(&profile);
        assert!(report.indicators.iter().any(|i| i.contains("network")));
    }

    #[test]
    fn test_analyze_unusual_syscalls() {
        let mut profile = BehavioralProfile::new(5001, "suspicious");
        profile.syscall_counts.insert(59, 5);
        let report = AnomalyScorer::analyze(&profile);
        assert!(report.indicators.iter().any(|i| i.contains("syscall")));
    }

    #[test]
    fn test_anomaly_report_fields() {
        let profile = BehavioralProfile::new(6001, "test");
        let report = AnomalyScorer::analyze(&profile);
        assert_eq!(report.name, "test");
        assert_eq!(report.pid, 6001);
    }
}
