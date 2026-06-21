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
    pub static_ai_score: f64,
    pub esca_score: f64,
    pub behavioral_score: f64,
    pub files_affected: u64,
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
    #[allow(dead_code)]
    events: DashMap<Uuid, EventSummary>,
}

impl Default for ThreatRegister {
    fn default() -> Self {
        Self::new()
    }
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
        self.threats.iter().map(|e| e.value().clone()).collect()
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
            .filter(|e| e.detection_timestamp.date_naive() == now.date_naive())
            .count()
    }

    pub fn get_latest(&self, n: usize) -> Vec<ThreatRecord> {
        let mut records: Vec<ThreatRecord> =
            self.threats.iter().map(|e| e.value().clone()).collect();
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

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeDelta, Utc};

    fn make_record(
        id: Uuid,
        severity: &str,
        timestamp: DateTime<Utc>,
    ) -> ThreatRecord {
        ThreatRecord {
            threat_id: id,
            uvm_id: Uuid::new_v4(),
            classification: "test".into(),
            severity: severity.into(),
            file_hash: "abc".into(),
            file_path: "/tmp/test".into(),
            detection_timestamp: timestamp,
            detection_methods: vec!["static".into()],
            fused_score: 0.5,
            static_ai_score: 0.0,
            esca_score: 0.0,
            behavioral_score: 0.0,
            files_affected: 1,
            containment_success: false,
            forensic_path: None,
            mitre_techniques: Vec::new(),
        }
    }

    #[test]
    fn test_new_empty() {
        let reg = ThreatRegister::new();
        assert_eq!(reg.count(), 0);
        assert!(reg.list().is_empty());
    }

    #[test]
    fn test_add_and_count() {
        let reg = ThreatRegister::new();
        let id = Uuid::new_v4();
        reg.add(make_record(id, "high", Utc::now()));
        assert_eq!(reg.count(), 1);
    }

    #[test]
    fn test_get_returns_record() {
        let reg = ThreatRegister::new();
        let id = Uuid::new_v4();
        reg.add(make_record(id, "medium", Utc::now()));
        let got = reg.get(&id);
        assert!(got.is_some());
        assert_eq!(got.unwrap().threat_id, id);
    }

    #[test]
    fn test_get_nonexistent() {
        let reg = ThreatRegister::new();
        let id = Uuid::new_v4();
        reg.add(make_record(id, "low", Utc::now()));
        let got = reg.get(&Uuid::new_v4());
        assert!(got.is_none());
    }

    #[test]
    fn test_list_returns_all() {
        let reg = ThreatRegister::new();
        let id1 = Uuid::new_v4();
        let id2 = Uuid::new_v4();
        reg.add(make_record(id1, "high", Utc::now()));
        reg.add(make_record(id2, "low", Utc::now()));
        assert_eq!(reg.list().len(), 2);
    }

    #[test]
    fn test_count_by_severity() {
        let reg = ThreatRegister::new();
        let now = Utc::now();
        reg.add(make_record(Uuid::new_v4(), "critical", now));
        reg.add(make_record(Uuid::new_v4(), "high", now));
        reg.add(make_record(Uuid::new_v4(), "high", now));
        reg.add(make_record(Uuid::new_v4(), "low", now));
        assert_eq!(reg.count_by_severity("critical"), 1);
        assert_eq!(reg.count_by_severity("high"), 2);
        assert_eq!(reg.count_by_severity("low"), 1);
        assert_eq!(reg.count_by_severity("nonexistent"), 0);
    }

    #[test]
    fn test_get_latest_sorted_by_timestamp_descending() {
        let reg = ThreatRegister::new();
        let now = Utc::now();
        let old = now - TimeDelta::hours(2);
        let older = now - TimeDelta::hours(4);

        let id_recent = Uuid::new_v4();
        let id_mid = Uuid::new_v4();
        let id_oldest = Uuid::new_v4();

        reg.add(make_record(id_recent, "critical", now));
        reg.add(make_record(id_mid, "high", old));
        reg.add(make_record(id_oldest, "low", older));

        let latest = reg.get_latest(2);
        assert_eq!(latest.len(), 2);
        assert_eq!(latest[0].threat_id, id_recent);
        assert_eq!(latest[1].threat_id, id_mid);
    }

    #[test]
    fn test_get_latest_clamps_count() {
        let reg = ThreatRegister::new();
        reg.add(make_record(Uuid::new_v4(), "high", Utc::now()));
        let latest = reg.get_latest(10);
        assert_eq!(latest.len(), 1);
    }

    #[test]
    fn test_update_forensic_path() {
        let reg = ThreatRegister::new();
        let id = Uuid::new_v4();
        let mut rec = make_record(id, "high", Utc::now());
        rec.forensic_path = None;
        reg.add(rec);
        reg.update_forensic_path(&id, "/forensics/dump.bin".into());
        let updated = reg.get(&id).unwrap();
        assert_eq!(updated.forensic_path, Some("/forensics/dump.bin".into()));
    }

    #[test]
    fn test_update_forensic_path_nonexistent() {
        let reg = ThreatRegister::new();
        reg.update_forensic_path(&Uuid::new_v4(), "/dev/null".into());
        assert_eq!(reg.count(), 0);
    }

    #[test]
    fn test_count_today_returns_zero_for_old_records() {
        let reg = ThreatRegister::new();
        let yesterday = Utc::now() - TimeDelta::days(1);
        reg.add(make_record(Uuid::new_v4(), "low", yesterday));
        assert_eq!(reg.count_today(), 0);
    }

    #[test]
    fn test_default_is_empty() {
        let reg = ThreatRegister::default();
        assert_eq!(reg.count(), 0);
    }
}
