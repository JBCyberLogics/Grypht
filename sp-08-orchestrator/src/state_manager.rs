use std::sync::Arc;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::verdict_engine::Verdict;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionStatus {
    pub status: String,
    pub engines_active: u32,
    pub engines_total: u32,
    pub threats_today: u32,
    pub uvm_destroyed_today: u32,
    pub files_protected: u64,
    pub cpu_overhead_percent: f64,
    pub ram_usage_mb: f64,
    pub uptime_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UvmState {
    pub uvm_id: Uuid,
    pub pid: u32,
    pub process_name: String,
    pub status: String,
    pub elapsed_ms: u64,
    pub lifespan_ms: u64,
    pub scores: UvmScores,
    pub verdict: Option<Verdict>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UvmScores {
    pub static_ai: Option<f64>,
    pub esca: Option<f64>,
    pub behavioral: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingAnalysis {
    pub request_id: Uuid,
    pub file_path: String,
    pub file_hash: String,
    pub submitted_at: DateTime<Utc>,
    pub status: String,
}

pub struct StateManager {
    active_uvms: DashMap<Uuid, UvmState>,
    pending_analyses: DashMap<Uuid, PendingAnalysis>,
    threat_register: Arc<crate::threat_register::ThreatRegister>,
    process_tree: Arc<crate::process_tree::ProcessTree>,
    event_history: DashMap<Uuid, String>,
    protection_status: RwLock<ProtectionStatus>,
    start_time: DateTime<Utc>,
}

impl StateManager {
    pub fn new(
        threat_register: Arc<crate::threat_register::ThreatRegister>,
        process_tree: Arc<crate::process_tree::ProcessTree>,
    ) -> Self {
        let now = Utc::now();
        StateManager {
            active_uvms: DashMap::new(),
            pending_analyses: DashMap::new(),
            threat_register,
            process_tree,
            event_history: DashMap::new(),
            protection_status: RwLock::new(ProtectionStatus {
                status: "active".into(),
                engines_active: 0,
                engines_total: 13,
                threats_today: 0,
                uvm_destroyed_today: 0,
                files_protected: 0,
                cpu_overhead_percent: 0.0,
                ram_usage_mb: 0.0,
                uptime_seconds: 0,
            }),
            start_time: now,
        }
    }

    pub fn get_active_uvms(&self) -> Vec<(Uuid, UvmState)> {
        self.active_uvms
            .iter()
            .map(|e| (*e.key(), e.value().clone()))
            .collect()
    }

    pub fn get_pending_analyses(&self) -> Vec<(Uuid, PendingAnalysis)> {
        self.pending_analyses
            .iter()
            .map(|e| (*e.key(), e.value().clone()))
            .collect()
    }

    pub fn get_threat_register(&self) -> Arc<crate::threat_register::ThreatRegister> {
        self.threat_register.clone()
    }

    pub fn get_process_tree(&self) -> Arc<crate::process_tree::ProcessTree> {
        self.process_tree.clone()
    }

    pub fn get_event_history(&self) -> Vec<(Uuid, String)> {
        self.event_history
            .iter()
            .map(|e| (*e.key(), e.value().clone()))
            .collect()
    }

    pub fn get_protection_status(&self) -> ProtectionStatus {
        let mut status = self.protection_status.read().clone();
        status.uptime_seconds = (Utc::now() - self.start_time).num_seconds().max(0) as u64;
        status
    }

    pub fn record_event(&self, event_id: Uuid, description: String) {
        self.event_history.insert(event_id, description);
    }

    pub fn add_uvm(&self, uvm_id: Uuid, state: UvmState) {
        self.active_uvms.insert(uvm_id, state);
    }

    pub fn update_uvm_score(&self, uvm_id: &Uuid, score_type: &str, value: f64) {
        if let Some(mut entry) = self.active_uvms.get_mut(uvm_id) {
            match score_type {
                "static_ai" => entry.scores.static_ai = Some(value.clamp(0.0, 1.0)),
                "esca" => entry.scores.esca = Some(value.clamp(0.0, 1.0)),
                "behavioral" => entry.scores.behavioral = Some(value.clamp(0.0, 1.0)),
                _ => {}
            }
        }
    }

    pub fn update_uvm_score_by_request(&self, request_id: &Uuid, score_type: &str, value: f64) {
        for mut entry in self.active_uvms.iter_mut() {
            if self.pending_analyses.get(request_id).is_some() {
                // Match pending analysis request_id to the UVM that triggered it
                self.pending_analyses.remove(request_id);
            }
            match score_type {
                "static_ai" => entry.scores.static_ai = Some(value.clamp(0.0, 1.0)),
                "esca" => entry.scores.esca = Some(value.clamp(0.0, 1.0)),
                "behavioral" => entry.scores.behavioral = Some(value.clamp(0.0, 1.0)),
                _ => {}
            }
        }
    }

    pub fn all_scores_present(&self, uvm_id: &Uuid) -> bool {
        self.active_uvms.get(uvm_id).is_some_and(|entry| {
            entry.scores.static_ai.is_some()
                && entry.scores.esca.is_some()
                && entry.scores.behavioral.is_some()
        })
    }

    pub fn remove_uvm(&self, uvm_id: &Uuid) -> Option<UvmState> {
        self.active_uvms.remove(uvm_id).map(|(_, v)| v)
    }

    pub fn add_threat(&self, threat: crate::threat_register::ThreatRecord) {
        self.threat_register.add(threat);
        self.protection_status.write().threats_today += 1;
    }

    pub fn add_analysis(&self, analysis: PendingAnalysis) {
        self.pending_analyses.insert(analysis.request_id, analysis);
    }

    pub fn remove_analysis(&self, request_id: &Uuid) -> Option<PendingAnalysis> {
        self.pending_analyses.remove(request_id).map(|(_, v)| v)
    }
}
