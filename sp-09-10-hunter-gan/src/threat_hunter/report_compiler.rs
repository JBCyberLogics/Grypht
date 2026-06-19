use std::fs;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::HunterError;

use super::local_scanner::ScanMatch;
use super::siem_connector::CorrelatedEvent;
use super::yara_generator::YaraRule;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitreTechnique {
    pub id: String,
    pub name: String,
    pub tactic: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatReport {
    pub report_id: String,
    pub threat_id: String,
    pub generated_at: i64,
    pub classification: String,
    pub severity: u8,
    pub executive_summary: String,
    pub attack_timeline: Vec<String>,
    pub mitre_techniques: Vec<MitreTechnique>,
    pub indicators_of_compromise: Vec<String>,
    pub yara_rules: Vec<YaraRule>,
    pub scan_findings: Vec<ScanMatch>,
    pub correlated_events: Vec<CorrelatedEvent>,
    pub remediation_steps: Vec<String>,
    pub confidence_score: f64,
}

pub struct ReportCompiler;

impl Default for ReportCompiler {
    fn default() -> Self {
        Self::new()
    }
}

impl ReportCompiler {
    pub fn new() -> Self {
        ReportCompiler
    }

    pub fn compile(
        &self,
        threat_id: &str,
        forensic_artifacts: &[String],
        scan_results: &[ScanMatch],
        correlated_events: &[CorrelatedEvent],
    ) -> ThreatReport {
        let iocs: Vec<String> = forensic_artifacts.to_vec();

        ThreatReport {
            report_id: Uuid::new_v4().to_string(),
            threat_id: threat_id.to_string(),
            generated_at: Utc::now().timestamp(),
            classification: "malicious".into(),
            severity: 7,
            executive_summary: format!(
                "Threat analysis completed for {}. Found {} matches across {} correlated events.",
                threat_id,
                scan_results.len(),
                correlated_events.len()
            ),
            attack_timeline: vec!["Initial access".into(), "Execution".into()],
            mitre_techniques: vec![MitreTechnique {
                id: "T1059".into(),
                name: "Command and Scripting Interpreter".into(),
                tactic: "Execution".into(),
                description: "Adversaries abuse command interpreters".into(),
            }],
            indicators_of_compromise: iocs,
            yara_rules: Vec::new(),
            scan_findings: scan_results.to_vec(),
            correlated_events: correlated_events.to_vec(),
            remediation_steps: vec![
                "Block identified IPs".into(),
                "Isolate affected endpoints".into(),
            ],
            confidence_score: 0.85,
        }
    }

    pub fn export_json(&self, report: &ThreatReport, path: &str) -> Result<(), HunterError> {
        let json = serde_json::to_string_pretty(report)
            .map_err(|e| HunterError::ReportCompilationFailed(e.to_string()))?;
        fs::write(path, json).map_err(|e| HunterError::ReportCompilationFailed(e.to_string()))?;
        Ok(())
    }

    pub fn export_pdf(&self, _report: &ThreatReport, _path: &str) -> Result<(), HunterError> {
        Err(HunterError::ReportCompilationFailed(
            "PDF export not implemented".into(),
        ))
    }
}
