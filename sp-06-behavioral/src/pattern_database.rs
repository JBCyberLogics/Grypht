use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::info;
use uuid::Uuid;

use crate::error::BehavioralError;
use crate::profiler::BehavioralProfile;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum PatternSeverity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatternRules {
    pub min_risk_score: f64,
    pub unusual_syscalls: Vec<u64>,
    pub max_memory_kb: u64,
    pub max_network_connections: usize,
    pub suspicious_file_patterns: Vec<String>,
    pub max_file_access_rate: f64,
    pub cooldown_secs: u64,
}

impl Default for PatternRules {
    fn default() -> Self {
        PatternRules {
            min_risk_score: 0.5,
            unusual_syscalls: vec![],
            max_memory_kb: 1_000_000,
            max_network_connections: 100,
            suspicious_file_patterns: vec![],
            max_file_access_rate: 100.0,
            cooldown_secs: 300,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackPattern {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub severity: PatternSeverity,
    pub rules: PatternRules,
    pub created_at: DateTime<Utc>,
}

impl AttackPattern {
    pub fn new(name: &str, description: &str, severity: PatternSeverity, rules: PatternRules) -> Self {
        AttackPattern {
            id: Uuid::new_v4(),
            name: name.to_string(),
            description: description.to_string(),
            severity,
            rules,
            created_at: Utc::now(),
        }
    }

    pub fn matches(&self, profile: &BehavioralProfile, _file_rate: f64) -> (bool, f64) {
        let mut match_score = 0.0;
        let mut total_weight = 0.0;

        if profile.current_risk_score >= self.rules.min_risk_score {
            match_score += 1.0;
        }
        total_weight += 1.0;

        if !self.rules.unusual_syscalls.is_empty() {
            let found: u64 = self
                .rules
                .unusual_syscalls
                .iter()
                .filter(|s| profile.syscall_counts.contains_key(s))
                .count() as u64;
            let ratio = found as f64 / self.rules.unusual_syscalls.len() as f64;
            match_score += ratio;
            total_weight += 1.0;
        }

        if profile.peak_memory > self.rules.max_memory_kb {
            match_score += 1.0;
        }
        total_weight += 1.0;

        if profile.network_connections > self.rules.max_network_connections {
            match_score += 1.0;
        }
        total_weight += 1.0;

        if !self.rules.suspicious_file_patterns.is_empty() {
            let matched: usize = self
                .rules
                .suspicious_file_patterns
                .iter()
                .filter(|pat| {
                    profile
                        .file_accesses
                        .iter()
                        .any(|f| f.contains(pat.as_str()))
                })
                .count();
            let ratio = matched as f64 / self.rules.suspicious_file_patterns.len() as f64;
            match_score += ratio;
            total_weight += 1.0;
        }

        let score = if total_weight > 0.0 {
            match_score / total_weight
        } else {
            0.0
        };

        (score >= 0.5, score)
    }
}

#[derive(Debug, Clone)]
pub struct PatternMatch {
    pub pattern: AttackPattern,
    pub profile: BehavioralProfile,
    pub match_score: f64,
    pub matched_at: DateTime<Utc>,
}

pub struct PatternDatabase {
    patterns: Vec<AttackPattern>,
    match_history: Vec<PatternMatch>,
    cooldowns: HashMap<Uuid, DateTime<Utc>>,
    retention: Duration,
}

impl PatternDatabase {
    pub fn new() -> Self {
        let mut db = PatternDatabase {
            patterns: Vec::new(),
            match_history: Vec::new(),
            cooldowns: HashMap::new(),
            retention: Duration::from_secs(3600),
        };
        db.load_builtin_patterns();
        db
    }

    fn load_builtin_patterns(&mut self) {
        let patterns = vec![
            AttackPattern::new(
                "memory_scraper",
                "Process exhibiting memory scraping behavior with excessive memory allocation",
                PatternSeverity::High,
                PatternRules {
                    min_risk_score: 0.4,
                    unusual_syscalls: vec![],
                    max_memory_kb: 500_000,
                    max_network_connections: 50,
                    suspicious_file_patterns: vec!["/proc/".into(), "/dev/mem".into(), ".env".into()],
                    max_file_access_rate: 200.0,
                    cooldown_secs: 600,
                },
            ),
            AttackPattern::new(
                "network_exfil",
                "Process making excessive network connections indicative of data exfiltration",
                PatternSeverity::Critical,
                PatternRules {
                    min_risk_score: 0.3,
                    unusual_syscalls: vec![],
                    max_memory_kb: 1_000_000,
                    max_network_connections: 20,
                    suspicious_file_patterns: vec![],
                    max_file_access_rate: 100.0,
                    cooldown_secs: 900,
                },
            ),
            AttackPattern::new(
                "syscall_probe",
                "Process using unusual syscall patterns associated with reconnaissance",
                PatternSeverity::High,
                PatternRules {
                    min_risk_score: 0.3,
                    unusual_syscalls: vec![59, 61, 62, 82, 101, 231, 256, 257, 322, 329],
                    max_memory_kb: 1_000_000,
                    max_network_connections: 100,
                    suspicious_file_patterns: vec![],
                    max_file_access_rate: 100.0,
                    cooldown_secs: 600,
                },
            ),
            AttackPattern::new(
                "credential_access",
                "Process accessing sensitive credential files",
                PatternSeverity::Critical,
                PatternRules {
                    min_risk_score: 0.2,
                    unusual_syscalls: vec![],
                    max_memory_kb: 1_000_000,
                    max_network_connections: 100,
                    suspicious_file_patterns: vec![
                        "/etc/shadow".into(),
                        "/etc/passwd".into(),
                        "/etc/security".into(),
                        ".ssh/".into(),
                        ".gnupg/".into(),
                        "keychain".into(),
                    ],
                    max_file_access_rate: 100.0,
                    cooldown_secs: 1200,
                },
            ),
        ];

        for p in patterns {
            info!("Loaded builtin pattern: {} ({:?})", p.name, p.severity);
            self.patterns.push(p);
        }
    }

    pub fn add_pattern(&mut self, pattern: AttackPattern) {
        info!("Added pattern: {} ({:?})", pattern.name, pattern.severity);
        self.patterns.push(pattern);
    }

    pub fn remove_pattern(&mut self, id: Uuid) -> Result<(), BehavioralError> {
        let len = self.patterns.len();
        self.patterns.retain(|p| p.id != id);
        if self.patterns.len() == len {
            return Err(BehavioralError::PatternNotFound(id.to_string()));
        }
        info!("Removed pattern {}", id);
        Ok(())
    }

    pub fn get_pattern(&self, id: Uuid) -> Option<&AttackPattern> {
        self.patterns.iter().find(|p| p.id == id)
    }

    pub fn list_patterns(&self) -> &[AttackPattern] {
        &self.patterns
    }

    pub fn match_profile(&mut self, profile: &BehavioralProfile, file_rate: f64) -> Vec<PatternMatch> {
        let now = Utc::now();
        let mut matches = Vec::new();

        for pattern in &self.patterns {
            if let Some(cooldown_end) = self.cooldowns.get(&pattern.id) {
                if now < *cooldown_end {
                    continue;
                }
            }

            let (matched, score) = pattern.matches(profile, file_rate);
            if matched {
                let pm = PatternMatch {
                    pattern: pattern.clone(),
                    profile: profile.clone(),
                    match_score: score,
                    matched_at: now,
                };
                info!(
                    "Pattern matched: {} against pid {} (score: {:.3})",
                    pattern.name, profile.pid, score
                );
                self.cooldowns
                    .insert(pattern.id, now + Duration::from_secs(pattern.rules.cooldown_secs));
                self.match_history.push(pm.clone());
                matches.push(pm);
            }
        }

        self.prune_history();
        matches
    }

    pub fn recent_matches(&self, count: usize) -> Vec<&PatternMatch> {
        let mut history: Vec<&PatternMatch> = self.match_history.iter().collect();
        history.sort_by(|a, b| b.matched_at.cmp(&a.matched_at));
        history.truncate(count);
        history
    }

    fn prune_history(&mut self) {
        let cutoff = Utc::now()
            - chrono::Duration::from_std(self.retention).unwrap_or(chrono::Duration::hours(1));
        self.match_history.retain(|m| m.matched_at > cutoff);
    }
}

impl Default for PatternDatabase {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiler::BehavioralProfile;

    #[test]
    fn test_pattern_database_new() {
        let db = PatternDatabase::new();
        assert!(!db.list_patterns().is_empty());
    }

    #[test]
    fn test_add_and_remove_pattern() {
        let mut db = PatternDatabase::new();
        let pattern = AttackPattern::new("test", "desc", PatternSeverity::Low, PatternRules::default());
        let id = pattern.id;
        db.add_pattern(pattern);
        assert!(db.get_pattern(id).is_some());
        db.remove_pattern(id).unwrap();
        assert!(db.get_pattern(id).is_none());
    }

    #[test]
    fn test_remove_nonexistent_pattern() {
        let mut db = PatternDatabase::new();
        let result = db.remove_pattern(Uuid::new_v4());
        assert!(result.is_err());
    }

    #[test]
    fn test_pattern_match() {
        let mut db = PatternDatabase::new();
        let mut profile = BehavioralProfile::new(100, "test_proc");
        profile.current_risk_score = 0.9;
        profile.peak_memory = 2_000_000;
        let matches = db.match_profile(&profile, 0.0);
        assert!(!matches.is_empty());
    }

    #[test]
    fn test_pattern_no_match_low_risk() {
        let mut db = PatternDatabase::new();
        let profile = BehavioralProfile::new(101, "normal");
        let matches = db.match_profile(&profile, 0.0);
        assert!(matches.is_empty());
    }

    #[test]
    fn test_cooldown_suppresses_duplicate_matches() {
        let mut db = PatternDatabase::new();
        let mut profile = BehavioralProfile::new(200, "repeat_offender");
        profile.current_risk_score = 0.9;
        profile.peak_memory = 2_000_000;
        let first = db.match_profile(&profile, 0.0);
        assert!(!first.is_empty());
        let second = db.match_profile(&profile, 0.0);
        assert!(second.is_empty());
    }

    #[test]
    fn test_recent_matches() {
        let mut db = PatternDatabase::new();
        let mut profile = BehavioralProfile::new(300, "recent_test");
        profile.current_risk_score = 0.9;
        profile.peak_memory = 2_000_000;
        db.match_profile(&profile, 0.0);
        let recent = db.recent_matches(10);
        assert_eq!(recent.len(), 4);
        assert!(recent.iter().any(|m| m.pattern.name == "memory_scraper"));
    }
}
