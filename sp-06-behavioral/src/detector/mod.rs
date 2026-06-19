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
