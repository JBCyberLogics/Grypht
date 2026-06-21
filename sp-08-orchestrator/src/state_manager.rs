use std::collections::HashMap;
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweepState {
    pub active: bool,
    pub sweep_id: Uuid,
    pub mode: String,
    pub start_time: Option<DateTime<Utc>>,
    pub stopped_at: Option<DateTime<Utc>>,
    pub files_scanned: u64,
    pub threats_found: u64,
    pub current_pass: u32,
    pub passes_total: u32,
}

impl Default for SweepState {
    fn default() -> Self {
        SweepState {
            active: false,
            sweep_id: Uuid::nil(),
            mode: "quick".into(),
            start_time: None,
            stopped_at: None,
            files_scanned: 0,
            threats_found: 0,
            current_pass: 0,
            passes_total: 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionPauseState {
    pub is_paused: bool,
    pub paused_at: Option<DateTime<Utc>>,
    pub resume_at: Option<DateTime<Utc>>,
}

impl Default for ProtectionPauseState {
    fn default() -> Self {
        ProtectionPauseState {
            is_paused: false,
            paused_at: None,
            resume_at: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehavioralEventEntry {
    pub anomaly_type: String,
    pub anomaly_score: f64,
    pub syscall_count: u64,
    pub file_ops_count: u64,
    pub network_ops_count: u64,
    pub timestamp: DateTime<Utc>,
}

pub struct StateManager {
    active_uvms: DashMap<Uuid, UvmState>,
    pending_analyses: DashMap<Uuid, PendingAnalysis>,
    threat_register: Arc<crate::threat_register::ThreatRegister>,
    process_tree: Arc<crate::process_tree::ProcessTree>,
    event_history: DashMap<Uuid, String>,
    protection_status: RwLock<ProtectionStatus>,
    start_time: DateTime<Utc>,
    sweep_state: RwLock<SweepState>,
    config_store: RwLock<HashMap<String, String>>,
    pause_state: RwLock<ProtectionPauseState>,
    canary_accesses_today: RwLock<u32>,
    interactions_today: RwLock<u32>,
    last_rotation: RwLock<Option<DateTime<Utc>>>,
    mutations_today: RwLock<u32>,
    last_mutation_cycle: RwLock<Option<DateTime<Utc>>>,
    gan_variants_today: RwLock<u32>,
    gan_evasion_rate: RwLock<f64>,
    gan_gaps_identified: RwLock<u32>,
    gan_last_trained: RwLock<Option<DateTime<Utc>>>,
    updates_checked_at: RwLock<Option<DateTime<Utc>>>,
    current_version: RwLock<String>,
    latest_version: RwLock<String>,
    deployed_canary_count: RwLock<u32>,
    deployed_credentials_count: RwLock<u32>,
    deployed_tgts_count: RwLock<u32>,
    deployed_registry_entries: RwLock<u32>,
    deployed_traps_count: RwLock<u32>,
    intelligence_captured_bytes: RwLock<u64>,
    mutation_coverage_percent: RwLock<f64>,
    mutation_files_protected: RwLock<u64>,
    mutation_mode: RwLock<String>,
    mutation_interval_minutes: RwLock<u32>,
    mutation_equivalence_verified: RwLock<u64>,
    mutation_errors: RwLock<Vec<String>>,
    gan_active: RwLock<bool>,
    gan_generator_ready: RwLock<bool>,
    gan_discriminator_ready: RwLock<bool>,
    gan_model_version: RwLock<String>,
    csp_verified: RwLock<bool>,
    endpoint_names: RwLock<HashMap<u32, String>>,
    endpoint_messages: DashMap<u32, u64>,
    uvm_behavioral_events: DashMap<Uuid, Vec<BehavioralEventEntry>>,
    uvm_file_ops: DashMap<Uuid, u64>,
}

impl StateManager {
    pub fn new(
        threat_register: Arc<crate::threat_register::ThreatRegister>,
        process_tree: Arc<crate::process_tree::ProcessTree>,
    ) -> Self {
        let now = Utc::now();
        let mut config = HashMap::new();
        config.insert("log_level".into(), "info".into());
        config.insert("sweep_default_mode".into(), "quick".into());
        config.insert("mutation_interval_minutes".into(), "30".into());
        config.insert("deception_enabled".into(), "true".into());
        config.insert("auto_update".into(), "true".into());
        config.insert("update_channel".into(), "stable".into());
        config.insert("max_concurrent_uvms".into(), "10".into());
        config.insert("forensic_output_dir".into(), "/var/log/grypht/forensics".into());
        config.insert("diagnostics_output_dir".into(), "/var/log/grypht/diagnostics".into());

        let mut names = HashMap::new();
        names.insert(1, "kernel_driver".into());
        names.insert(2, "static_ai_engine".into());
        names.insert(3, "esca_engine".into());
        names.insert(4, "behavioral_engine".into());
        names.insert(5, "uvm_manager".into());
        names.insert(6, "orchestrator".into());
        names.insert(7, "threat_hunter".into());
        names.insert(8, "predictive_engine".into());
        names.insert(9, "mutation_engine".into());
        names.insert(10, "deception_mesh".into());
        names.insert(11, "dashboard".into());
        names.insert(12, "cli_controller".into());
        names.insert(13, "installer_updater".into());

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
            sweep_state: RwLock::new(SweepState::default()),
            config_store: RwLock::new(config),
            pause_state: RwLock::new(ProtectionPauseState::default()),
            canary_accesses_today: RwLock::new(0),
            interactions_today: RwLock::new(0),
            last_rotation: RwLock::new(None),
            mutations_today: RwLock::new(0),
            last_mutation_cycle: RwLock::new(Some(now)),
            gan_variants_today: RwLock::new(0),
            gan_evasion_rate: RwLock::new(3.2),
            gan_gaps_identified: RwLock::new(2),
            gan_last_trained: RwLock::new(None),
            updates_checked_at: RwLock::new(None),
            current_version: RwLock::new("0.1.0".into()),
            latest_version: RwLock::new("0.1.0".into()),
            deployed_canary_count: RwLock::new(12),
            deployed_credentials_count: RwLock::new(8),
            deployed_tgts_count: RwLock::new(4),
            deployed_registry_entries: RwLock::new(6),
            deployed_traps_count: RwLock::new(3),
            intelligence_captured_bytes: RwLock::new(0),
            mutation_coverage_percent: RwLock::new(78.0),
            mutation_files_protected: RwLock::new(342),
            mutation_mode: RwLock::new("balanced".into()),
            mutation_interval_minutes: RwLock::new(30),
            mutation_equivalence_verified: RwLock::new(0),
            mutation_errors: RwLock::new(Vec::new()),
            gan_active: RwLock::new(true),
            gan_generator_ready: RwLock::new(true),
            gan_discriminator_ready: RwLock::new(true),
            gan_model_version: RwLock::new("0.1.0".into()),
            csp_verified: RwLock::new(true),
            endpoint_names: RwLock::new(names),
            endpoint_messages: DashMap::new(),
            uvm_behavioral_events: DashMap::new(),
            uvm_file_ops: DashMap::new(),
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

    pub fn update_uvm_verdict(&self, uvm_id: &Uuid, verdict: Verdict) {
        if let Some(mut entry) = self.active_uvms.get_mut(uvm_id) {
            entry.verdict = Some(verdict);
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

    pub fn get_sweep_state(&self) -> SweepState {
        self.sweep_state.read().clone()
    }

    pub fn start_sweep(&self, mode: String) -> SweepState {
        let mut state = self.sweep_state.write();
        *state = SweepState {
            active: true,
            sweep_id: Uuid::new_v4(),
            mode,
            start_time: Some(Utc::now()),
            stopped_at: None,
            files_scanned: 0,
            threats_found: 0,
            current_pass: 1,
            passes_total: 3,
        };
        state.clone()
    }

    pub fn stop_sweep(&self) -> SweepState {
        let mut state = self.sweep_state.write();
        state.active = false;
        state.stopped_at = Some(Utc::now());
        state.clone()
    }

    pub fn record_scan_progress(&self, files: u64, threats: u64) {
        let mut state = self.sweep_state.write();
        state.files_scanned = state.files_scanned.saturating_add(files);
        state.threats_found = state.threats_found.saturating_add(threats);
    }

    pub fn advance_sweep_pass(&self) {
        let mut state = self.sweep_state.write();
        state.current_pass = state.current_pass.saturating_add(1);
        if state.current_pass > state.passes_total {
            state.active = false;
            state.stopped_at = Some(Utc::now());
        }
    }

    pub fn get_config_value(&self, key: &str) -> Option<String> {
        self.config_store.read().get(key).cloned()
    }

    pub fn set_config_value(&self, key: String, value: String) -> Option<String> {
        self.config_store.write().insert(key, value)
    }

    pub fn get_all_config(&self) -> HashMap<String, String> {
        self.config_store.read().clone()
    }

    pub fn get_pause_state(&self) -> ProtectionPauseState {
        self.pause_state.read().clone()
    }

    pub fn pause_protection(&self, duration_minutes: u64) -> ProtectionPauseState {
        let now = Utc::now();
        let resume_at = if duration_minutes > 0 {
            Some(now + chrono::Duration::minutes(duration_minutes as i64))
        } else {
            None
        };
        let mut state = self.pause_state.write();
        *state = ProtectionPauseState {
            is_paused: true,
            paused_at: Some(now),
            resume_at,
        };
        self.protection_status.write().status = "paused".into();
        state.clone()
    }

    pub fn resume_protection(&self) -> ProtectionPauseState {
        let mut state = self.pause_state.write();
        state.is_paused = false;
        state.resume_at = None;
        self.protection_status.write().status = "active".into();
        state.clone()
    }

    pub fn record_canary_access(&self) {
        *self.canary_accesses_today.write() += 1;
        *self.interactions_today.write() += 1;
    }

    pub fn get_canary_accesses_today(&self) -> u32 {
        *self.canary_accesses_today.read()
    }

    pub fn get_interactions_today(&self) -> u32 {
        *self.interactions_today.read()
    }

    pub fn record_rotation(&self) {
        *self.last_rotation.write() = Some(Utc::now());
    }

    pub fn get_last_rotation(&self) -> Option<DateTime<Utc>> {
        *self.last_rotation.read()
    }

    pub fn record_mutation(&self) {
        *self.mutations_today.write() += 1;
        *self.last_mutation_cycle.write() = Some(Utc::now());
    }

    pub fn get_mutations_today(&self) -> u32 {
        *self.mutations_today.read()
    }

    pub fn get_last_mutation_cycle(&self) -> Option<DateTime<Utc>> {
        *self.last_mutation_cycle.read()
    }

    pub fn record_gan_variant(&self) {
        *self.gan_variants_today.write() += 1;
    }

    pub fn set_gan_variants_generated(&self, count: u32) {
        *self.gan_variants_today.write() = count;
    }

    pub fn get_gan_variants_today(&self) -> u32 {
        *self.gan_variants_today.read()
    }

    pub fn set_gan_evasion_rate(&self, rate: f64) {
        *self.gan_evasion_rate.write() = rate;
    }

    pub fn get_gan_evasion_rate(&self) -> f64 {
        *self.gan_evasion_rate.read()
    }

    pub fn set_gan_gaps_identified(&self, gaps: u32) {
        *self.gan_gaps_identified.write() = gaps;
    }

    pub fn get_gan_gaps_identified(&self) -> u32 {
        *self.gan_gaps_identified.read()
    }

    pub fn record_gan_training(&self) {
        *self.gan_last_trained.write() = Some(Utc::now());
    }

    pub fn get_gan_last_trained(&self) -> Option<DateTime<Utc>> {
        *self.gan_last_trained.read()
    }

    pub fn record_update_check(&self) {
        *self.updates_checked_at.write() = Some(Utc::now());
    }

    pub fn get_updates_checked_at(&self) -> Option<DateTime<Utc>> {
        *self.updates_checked_at.read()
    }

    pub fn set_versions(&self, current: String, latest: String) {
        *self.current_version.write() = current;
        *self.latest_version.write() = latest;
    }

    pub fn get_current_version(&self) -> String {
        self.current_version.read().clone()
    }

    pub fn get_latest_version(&self) -> String {
        self.latest_version.read().clone()
    }

    pub fn increment_uvm_destroyed(&self) {
        self.protection_status.write().uvm_destroyed_today += 1;
    }

    pub fn get_engines_active(&self) -> u32 {
        self.protection_status.read().engines_active
    }

    pub fn set_engines_active(&self, count: u32) {
        self.protection_status.write().engines_active = count;
    }

    pub fn get_deployed_canary_count(&self) -> u32 {
        *self.deployed_canary_count.read()
    }

    pub fn set_deployed_canary_count(&self, count: u32) {
        *self.deployed_canary_count.write() = count;
    }

    pub fn get_deployed_credentials_count(&self) -> u32 {
        *self.deployed_credentials_count.read()
    }

    pub fn set_deployed_credentials_count(&self, count: u32) {
        *self.deployed_credentials_count.write() = count;
    }

    pub fn get_deployed_tgts_count(&self) -> u32 {
        *self.deployed_tgts_count.read()
    }

    pub fn set_deployed_tgts_count(&self, count: u32) {
        *self.deployed_tgts_count.write() = count;
    }

    pub fn get_deployed_registry_entries(&self) -> u32 {
        *self.deployed_registry_entries.read()
    }

    pub fn set_deployed_registry_entries(&self, count: u32) {
        *self.deployed_registry_entries.write() = count;
    }

    pub fn get_deployed_traps_count(&self) -> u32 {
        *self.deployed_traps_count.read()
    }

    pub fn set_deployed_traps_count(&self, count: u32) {
        *self.deployed_traps_count.write() = count;
    }

    pub fn get_intelligence_bytes(&self) -> u64 {
        *self.intelligence_captured_bytes.read()
    }

    pub fn set_intelligence_bytes(&self, bytes: u64) {
        *self.intelligence_captured_bytes.write() = bytes;
    }

    pub fn get_mutation_coverage(&self) -> f64 {
        *self.mutation_coverage_percent.read()
    }

    pub fn set_mutation_coverage(&self, coverage: f64) {
        *self.mutation_coverage_percent.write() = coverage;
    }

    pub fn get_mutation_files_protected(&self) -> u64 {
        *self.mutation_files_protected.read()
    }

    pub fn set_mutation_files_protected(&self, count: u64) {
        *self.mutation_files_protected.write() = count;
    }

    pub fn get_mutation_mode(&self) -> String {
        self.mutation_mode.read().clone()
    }

    pub fn set_mutation_mode(&self, mode: String) {
        *self.mutation_mode.write() = mode;
    }

    pub fn get_mutation_interval(&self) -> u32 {
        *self.mutation_interval_minutes.read()
    }

    pub fn set_mutation_interval(&self, interval: u32) {
        *self.mutation_interval_minutes.write() = interval;
    }

    pub fn get_mutation_equivalence_verified(&self) -> u64 {
        *self.mutation_equivalence_verified.read()
    }

    pub fn set_mutation_equivalence_verified(&self, count: u64) {
        *self.mutation_equivalence_verified.write() = count;
    }

    pub fn get_mutation_errors(&self) -> Vec<String> {
        self.mutation_errors.read().clone()
    }

    pub fn record_mutation_error(&self, error: String) {
        self.mutation_errors.write().push(error);
    }

    pub fn set_mutation_error(&self, error: String) {
        self.mutation_errors.write().push(error);
    }

    pub fn clear_mutation_errors(&self) {
        self.mutation_errors.write().clear();
    }

    pub fn get_gan_active(&self) -> bool {
        *self.gan_active.read()
    }

    pub fn set_gan_active(&self, active: bool) {
        *self.gan_active.write() = active;
    }

    pub fn get_gan_generator_ready(&self) -> bool {
        *self.gan_generator_ready.read()
    }

    pub fn set_gan_generator_ready(&self, ready: bool) {
        *self.gan_generator_ready.write() = ready;
    }

    pub fn get_gan_discriminator_ready(&self) -> bool {
        *self.gan_discriminator_ready.read()
    }

    pub fn set_gan_discriminator_ready(&self, ready: bool) {
        *self.gan_discriminator_ready.write() = ready;
    }

    pub fn get_gan_model_version(&self) -> String {
        self.gan_model_version.read().clone()
    }

    pub fn set_gan_model_version(&self, version: String) {
        *self.gan_model_version.write() = version;
    }

    pub fn get_csp_verified(&self) -> bool {
        *self.csp_verified.read()
    }

    pub fn set_csp_verified(&self, verified: bool) {
        *self.csp_verified.write() = verified;
    }

    pub fn get_endpoint_name(&self, id: u32) -> Option<String> {
        self.endpoint_names.read().get(&id).cloned()
    }

    pub fn get_endpoint_names(&self) -> HashMap<u32, String> {
        self.endpoint_names.read().clone()
    }

    pub fn set_endpoint_name(&self, id: u32, name: String) {
        self.endpoint_names.write().insert(id, name);
    }

    pub fn increment_endpoint_messages(&self, endpoint_id: u32) {
        let mut count = self.endpoint_messages.entry(endpoint_id).or_insert(0);
        *count += 1;
    }

    pub fn get_endpoint_messages(&self, endpoint_id: u32) -> u64 {
        self.endpoint_messages.get(&endpoint_id).map(|e| *e).unwrap_or(0)
    }

    pub fn record_behavioral_event(&self, uvm_id: Uuid, event: BehavioralEventEntry) {
        let mut events = self.uvm_behavioral_events.entry(uvm_id).or_insert_with(Vec::new);
        events.push(event);
    }

    pub fn get_behavioral_events(&self, uvm_id: &Uuid) -> Vec<BehavioralEventEntry> {
        self.uvm_behavioral_events.get(uvm_id).map(|e| e.clone()).unwrap_or_default()
    }

    pub fn set_uvm_file_ops(&self, uvm_id: Uuid, count: u64) {
        self.uvm_file_ops.insert(uvm_id, count);
    }

    pub fn get_uvm_file_ops(&self, uvm_id: &Uuid) -> u64 {
        self.uvm_file_ops.get(uvm_id).map(|e| *e).unwrap_or(0)
    }
}
