use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::config::HunterGanConfig;
use crate::error::HunterError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraString {
    pub identifier: String,
    pub modifier: String,
    pub pattern_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraRule {
    pub rule_name: String,
    pub description: String,
    pub strings: Vec<YaraString>,
    pub condition: String,
    pub severity: u8,
    pub generated_at: i64,
    pub source_threat_id: String,
}

pub struct YaraGenerator {
    min_string_length: u32,
}

impl YaraGenerator {
    pub fn new(config: &HunterGanConfig) -> Self {
        YaraGenerator {
            min_string_length: config.yara_min_string_length,
        }
    }

    pub fn generate_from_payload(&self, payload_path: &str) -> Result<Vec<YaraRule>, HunterError> {
        let rule = YaraRule {
            rule_name: format!("payload_{}", payload_path.replace('/', "_")),
            description: format!("Auto-generated rule from payload: {}", payload_path),
            strings: vec![YaraString {
                identifier: "$s1".into(),
                modifier: "nocase".into(),
                pattern_bytes: payload_path.as_bytes().to_vec(),
            }],
            condition: "any of them".into(),
            severity: 7,
            generated_at: Utc::now().timestamp(),
            source_threat_id: "unknown".into(),
        };
        Ok(vec![rule])
    }

    pub fn generate_from_behavior(
        &self,
        syscall_trace: &str,
    ) -> Result<Vec<YaraRule>, HunterError> {
        let rule = YaraRule {
            rule_name: format!("behavior_{}", &syscall_trace[..syscall_trace.len().min(32)]),
            description: "Auto-generated rule from syscall trace".into(),
            strings: vec![YaraString {
                identifier: "$b1".into(),
                modifier: "wide".into(),
                pattern_bytes: syscall_trace.as_bytes().to_vec(),
            }],
            condition: "any of them".into(),
            severity: 6,
            generated_at: Utc::now().timestamp(),
            source_threat_id: "behavior_analysis".into(),
        };
        Ok(vec![rule])
    }

    pub fn generate_from_network(
        &self,
        c2_addresses: &[String],
    ) -> Result<Vec<YaraRule>, HunterError> {
        let rules: Vec<YaraRule> = c2_addresses
            .iter()
            .map(|addr| YaraRule {
                rule_name: format!("c2_{}", addr.replace(['.', ':'], "_")),
                description: format!("C2 indicator for: {}", addr),
                strings: vec![YaraString {
                    identifier: "$c2".into(),
                    modifier: "ascii".into(),
                    pattern_bytes: addr.as_bytes().to_vec(),
                }],
                condition: "any of them".into(),
                severity: 9,
                generated_at: Utc::now().timestamp(),
                source_threat_id: "network_intel".into(),
            })
            .collect();
        Ok(rules)
    }

    pub fn validate_rule(&self, rule: &YaraRule) -> Result<bool, HunterError> {
        if rule.rule_name.is_empty() || rule.strings.is_empty() {
            return Ok(false);
        }
        for s in &rule.strings {
            if s.pattern_bytes.len() < self.min_string_length as usize {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
