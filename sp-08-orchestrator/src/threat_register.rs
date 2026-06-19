use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatRecord {
    pub threat_id: Uuid,
    pub uvm_id: Uuid,
    pub classification: String,
    pub severity: String,
    pub file_hash: String,
    pub file_path: String,
    pub detection_timestamp: DateTime<Utc>,
    pub detection_methods: Vec<String>,
    pub fused_score: f64,
    pub containment_success: bool,
    pub forensic_path: Option<String>,
    pub mitre_techniques: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventSummary {
    pub event_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub source_endpoint: u32,
    pub event_type: String,
    pub severity: String,
    pub description: String,
}

pub struct ThreatRegister {
    threats: DashMap<Uuid, ThreatRecord>,
    events: DashMap<Uuid, EventSummary>,
}

impl ThreatRegister {
    pub fn new() -> Self {
        ThreatRegister {
            threats: DashMap::new(),
            events: DashMap::new(),
        }
    }

    pub fn add(&self, threat: ThreatRecord) {
        self.threats.insert(threat.threat_id, threat);
    }

    pub fn get(&self, threat_id: &Uuid) -> Option<ThreatRecord> {
        self.threats.get(threat_id).map(|e| e.clone())
    }

    pub fn list(&self) -> Vec<ThreatRecord> {
        self.threats
            .iter()
            .map(|e| e.value().clone())
            .collect()
    }

    pub fn count(&self) -> usize {
        self.threats.len()
    }

    pub fn count_by_severity(&self, severity: &str) -> usize {
        self.threats
            .iter()
            .filter(|e| e.severity == severity)
            .count()
    }

    pub fn count_today(&self) -> usize {
        let now = Utc::now();
        self.threats
            .iter()
            .filter(|e| {
                e.detection_timestamp.date_naive() == now.date_naive()
            })
            .count()
    }

    pub fn get_latest(&self, n: usize) -> Vec<ThreatRecord> {
        let mut records: Vec<ThreatRecord> = self
            .threats
            .iter()
            .map(|e| e.value().clone())
            .collect();
        records.sort_by(|a, b| b.detection_timestamp.cmp(&a.detection_timestamp));
        records.truncate(n);
        records
    }

    pub fn update_forensic_path(&self, threat_id: &Uuid, path: String) {
        if let Some(mut entry) = self.threats.get_mut(threat_id) {
            entry.forensic_path = Some(path);
        }
    }
}
