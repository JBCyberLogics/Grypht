use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use lru::LruCache;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json;
use tracing::{error, info, warn};
use uuid::Uuid;

use grypht_bus::{BusCore, Message, MessageType};

use crate::bayesian_fusion::BayesianFusion;
use crate::containment_dispatcher::ContainmentDispatcher;
use crate::error::OrchestratorError;
use crate::heartbeat_monitor::HeartbeatMonitor;
use crate::request_handler::RequestHandler;
use crate::state_manager::StateManager;
use crate::threat_register::ThreatRecord;
use crate::verdict_engine::{Verdict, VerdictEngine};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEventWire {
    pub file_path: String,
    pub file_hash: String,
    pub file_size: u64,
    pub pid: u32,
    pub process_name: String,
    pub timestamp_ms: u64,
    pub request_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEventWire {
    pub event_type: String,
    pub pid: u32,
    pub ppid: u32,
    pub process_name: String,
    pub exe_path: String,
    pub uvm_id: Uuid,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResultWire {
    pub request_id: Uuid,
    pub file_hash: String,
    pub file_path: String,
    pub static_ai_score: f64,
    pub verdict: String,
    pub model_name: String,
    pub inference_time_ms: u64,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscaResultWire {
    pub sequence: u64,
    pub timestamp_ms: u64,
    pub endpoint_id: u32,
    pub spectral_energy: f64,
    pub dominant_freq: f64,
    pub spectral_entropy: f64,
    pub threat_score: f64,
    pub verdict: String,
    pub uvm_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehavioralResultWire {
    pub uvm_id: Uuid,
    pub anomaly_score: f64,
    pub syscall_count: u64,
    pub file_ops_count: u64,
    pub network_ops_count: u64,
    pub anomaly_type: String,
    pub verdict: String,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UvmEventWire {
    pub uvm_id: Uuid,
    pub event_type: String,
    pub pid: u32,
    pub process_name: String,
    pub status: String,
    pub elapsed_ms: u64,
    pub lifespan_ms: u64,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakpointEventWire {
    pub breakpoint_type: String,
    pub pid: u32,
    pub process_name: String,
    pub rva: u64,
    pub module_name: String,
    pub uvm_id: Option<Uuid>,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HeartbeatWire {
    pub endpoint_id: u32,
    pub timestamp_ms: u64,
    pub component_name: String,
    pub interval_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeployStateWire {
    pub canary_count: u32,
    pub credentials_count: u32,
    pub tgts_count: u32,
    pub registry_entries: u32,
    pub traps_count: u32,
    pub intelligence_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MutationStateWire {
    pub coverage_percent: f64,
    pub files_protected: u64,
    pub mode: String,
    pub interval_minutes: u32,
    pub equivalence_verified: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GanStateWire {
    pub active: bool,
    pub generator_ready: bool,
    pub discriminator_ready: bool,
    pub model_version: String,
    pub variants_generated: u32,
    pub evasion_rate: f64,
    pub gaps_identified: u32,
}

pub struct EventIngestion {
    bus: Arc<BusCore>,
    fusion: Arc<BayesianFusion>,
    verdict_engine: Arc<VerdictEngine>,
    dispatcher: Arc<ContainmentDispatcher>,
    state_manager: Arc<StateManager>,
    heartbeat_monitor: Arc<HeartbeatMonitor>,
    request_handler: Arc<RequestHandler>,
    dedup_cache: Arc<RwLock<LruCache<(u32, u64), Instant>>>,
    endpoint_id: u32,
    response_tx: Arc<parking_lot::Mutex<Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>>>,
}

impl EventIngestion {
    pub fn new(
        bus: Arc<BusCore>,
        fusion: Arc<BayesianFusion>,
        verdict_engine: Arc<VerdictEngine>,
        dispatcher: Arc<ContainmentDispatcher>,
        state_manager: Arc<StateManager>,
        heartbeat_monitor: Arc<HeartbeatMonitor>,
        endpoint_id: u32,
    ) -> Self {
        let request_handler = Arc::new(RequestHandler::new(
            state_manager.clone(),
            heartbeat_monitor.clone(),
            verdict_engine.clone(),
            dispatcher.clone(),
        ));
        EventIngestion {
            bus,
            fusion,
            verdict_engine,
            dispatcher,
            state_manager,
            heartbeat_monitor,
            request_handler,
            dedup_cache: Arc::new(RwLock::new(LruCache::new(
                std::num::NonZeroUsize::new(100_000).unwrap(),
            ))),
            endpoint_id,
            response_tx: Arc::new(parking_lot::Mutex::new(None)),
        }
    }

    pub fn request_handler(&self) -> Arc<RequestHandler> {
        self.request_handler.clone()
    }

    pub fn set_response_tx(&self, tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>) {
        *self.response_tx.lock() = Some(tx);
    }

    pub async fn start(&self) -> Result<(), OrchestratorError> {
        info!("Event ingestion started");

        loop {
            match self.bus.receive(self.endpoint_id, 1000).await {
                Ok(msg) => {
                    if let Err(e) = self.process_event(&msg).await {
                        warn!("Failed to process event: {}", e);
                    }
                }
                Err(grypht_bus::error::BusError::Timeout)
                | Err(grypht_bus::error::BusError::NotInitialized) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e) => {
                    warn!("Bus receive error: {}", e);
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }

    pub fn process_raw_message(&self, data: &[u8]) -> Result<(), OrchestratorError> {
        let msg: Message = bincode::deserialize(data)
            .map_err(|e| OrchestratorError::InvalidEvent(e.to_string()))?;
        let rt = tokio::runtime::Handle::try_current()
            .map_err(|e| OrchestratorError::InvalidEvent(e.to_string()))?;
        rt.block_on(self.process_event(&msg))
    }

    async fn process_event(&self, msg: &Message) -> Result<(), OrchestratorError> {
        match msg.header.message_type {
            MessageType::Heartbeat => self.handle_heartbeat(msg).await,
            MessageType::Event => {
                let dedup_key = (msg.header.sender_id, msg.header.sequence_number);
                {
                    let mut cache = self.dedup_cache.write();
                    if cache.contains(&dedup_key) {
                        return Ok(());
                    }
                    cache.put(dedup_key, Instant::now());
                }

                self.state_manager.increment_endpoint_messages(msg.header.sender_id);

                if let Ok(file_evt) = bincode::deserialize::<FileEventWire>(&msg.payload) {
                    return self.handle_file_event(file_evt).await;
                }
                if let Ok(proc_evt) = bincode::deserialize::<ProcessEventWire>(&msg.payload) {
                    return self.handle_process_event(proc_evt).await;
                }
                if let Ok(analysis) = bincode::deserialize::<AnalysisResultWire>(&msg.payload) {
                    return self.handle_analysis_result(analysis).await;
                }
                if let Ok(esca) = bincode::deserialize::<EscaResultWire>(&msg.payload) {
                    return self.handle_esca_result(esca).await;
                }
                if let Ok(behavioral) = bincode::deserialize::<BehavioralResultWire>(&msg.payload) {
                    return self.handle_behavioral_result(behavioral).await;
                }
                if let Ok(uvm_evt) = bincode::deserialize::<UvmEventWire>(&msg.payload) {
                    return self.handle_uvm_event(uvm_evt).await;
                }
                if let Ok(bp_evt) = bincode::deserialize::<BreakpointEventWire>(&msg.payload) {
                    return self.handle_breakpoint_event(bp_evt).await;
                }
                if let Ok(deploy) = bincode::deserialize::<DeployStateWire>(&msg.payload) {
                    return self.handle_deploy_state(deploy);
                }
                if let Ok(mutation) = bincode::deserialize::<MutationStateWire>(&msg.payload) {
                    return self.handle_mutation_state(mutation);
                }
                if let Ok(gan) = bincode::deserialize::<GanStateWire>(&msg.payload) {
                    return self.handle_gan_state(gan);
                }

                warn!(
                    "Unknown event payload from endpoint {}",
                    msg.header.sender_id
                );
                Err(OrchestratorError::InvalidEvent(format!(
                    "Unrecognized payload from endpoint {}",
                    msg.header.sender_id
                )))
            }
            MessageType::Response => {
                info!(
                    "Received response from endpoint {} ({} bytes)",
                    msg.header.sender_id,
                    msg.payload.len(),
                );
                if msg.header.sender_id == 7 || msg.header.sender_id == 8 {
                    info!("Threat hunt report received from SP-09/10");
                }
                Ok(())
            }
            MessageType::Request => {
                info!("Received request from endpoint {}", msg.header.sender_id);
                if let Ok(json_body) = serde_json::from_slice::<serde_json::Value>(&msg.payload) {
                    let request_type = json_body.get("type").and_then(|v| v.as_str()).unwrap_or("unknown");
                    let params = json_body.get("params").cloned().unwrap_or(serde_json::Value::Null);
                    let response_value = self.request_handler.handle_request(request_type, &params);
                    let response_bytes = serde_json::to_vec(&response_value)
                        .map_err(|e| OrchestratorError::ConfigError(e.to_string()))?;

                    let response_msg = Message::new(
                        MessageType::Response,
                        self.endpoint_id,
                        msg.header.sender_id,
                        response_bytes,
                        Vec::new(),
                    );

                    if let Ok(msg_bytes) = response_msg.to_bytes() {
                        let tx_opt = self.response_tx.lock().clone();
                        if let Some(tx) = tx_opt {
                            let len = (msg_bytes.len() as u32).to_be_bytes();
                            let mut framed = Vec::with_capacity(4 + msg_bytes.len());
                            framed.extend_from_slice(&len);
                            framed.extend_from_slice(&msg_bytes);
                            let _ = tx.send(framed);
                        } else {
                            let _ = self.bus.send(msg.header.sender_id, msg_bytes).await;
                        }
                    }
                }
                Ok(())
            }
            MessageType::Command => {
                info!("Received command from endpoint {}", msg.header.sender_id);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    async fn handle_file_event(&self, event: FileEventWire) -> Result<(), OrchestratorError> {
        info!(
            file_path = event.file_path,
            file_hash = event.file_hash,
            file_size = event.file_size,
            "File event received; requesting SP-04 analysis"
        );

        let request_id = event.request_id.unwrap_or_else(Uuid::new_v4);
        let analysis_req = serde_json::json!({
            "command": "analyze_file",
            "request_id": request_id,
            "file_path": event.file_path,
            "file_hash": event.file_hash,
            "file_size": event.file_size,
            "pid": event.pid,
            "process_name": event.process_name,
        });

        let payload = serde_json::to_vec(&analysis_req)
            .map_err(|e| OrchestratorError::ConfigError(e.to_string()))?;

        let msg = Message::new(
            MessageType::Request,
            self.endpoint_id,
            2,
            payload,
            Vec::new(),
        );
        let bytes = msg
            .to_bytes()
            .map_err(|e| OrchestratorError::ConfigError(e.to_string()))?;

        match self.bus.send(2, bytes).await {
            Ok(_) => info!(%request_id, "Sent analysis request to SP-04 (static_ai_engine)"),
            Err(e) => warn!(%request_id, error = %e, "Failed to send analysis request to SP-04"),
        }

        Ok(())
    }

    async fn handle_process_event(&self, event: ProcessEventWire) -> Result<(), OrchestratorError> {
        info!(
            event_type = event.event_type,
            pid = event.pid,
            process_name = event.process_name,
            uvm_id = %event.uvm_id,
            "Process event received"
        );

        match event.event_type.as_str() {
            "fork" => {
                self.state_manager.get_process_tree().on_fork(
                    event.ppid,
                    event.pid,
                    event.process_name.clone(),
                    event.exe_path.clone(),
                );
            }
            "exec" => {
                self.state_manager.get_process_tree().on_exec(
                    event.pid,
                    event.process_name.clone(),
                    event.exe_path.clone(),
                );
            }
            "exit" => {
                self.state_manager.get_process_tree().on_exit(event.pid);
            }
            _ => {
                warn!("Unknown process event type: {}", event.event_type);
            }
        }

        Ok(())
    }

    async fn handle_analysis_result(
        &self,
        result: AnalysisResultWire,
    ) -> Result<(), OrchestratorError> {
        info!(
            request_id = %result.request_id,
            file_hash = result.file_hash,
            score = result.static_ai_score,
            "Static AI analysis result received; storing score"
        );

        self.state_manager.update_uvm_score_by_request(
            &result.request_id,
            "static_ai",
            result.static_ai_score,
        );

        Ok(())
    }

    async fn handle_esca_result(&self, result: EscaResultWire) -> Result<(), OrchestratorError> {
        info!(
            threat_score = result.threat_score,
            spectral_energy = result.spectral_energy,
            "ESCA result received; storing score"
        );

        if let Some(uvm_id) = result.uvm_id {
            self.state_manager
                .update_uvm_score(&uvm_id, "esca", result.threat_score);

            if self.state_manager.all_scores_present(&uvm_id) {
                self.check_fusion_readiness(uvm_id).await;
            }
        }

        Ok(())
    }

    async fn handle_behavioral_result(
        &self,
        result: BehavioralResultWire,
    ) -> Result<(), OrchestratorError> {
        info!(
            uvm_id = %result.uvm_id,
            anomaly_score = result.anomaly_score,
            anomaly_type = result.anomaly_type,
            "Behavioral result received; storing score"
        );

        self.state_manager
            .update_uvm_score(&result.uvm_id, "behavioral", result.anomaly_score);

        self.state_manager.set_uvm_file_ops(result.uvm_id, result.file_ops_count);

        self.state_manager.record_behavioral_event(
            result.uvm_id,
            crate::state_manager::BehavioralEventEntry {
                anomaly_type: result.anomaly_type,
                anomaly_score: result.anomaly_score,
                syscall_count: result.syscall_count,
                file_ops_count: result.file_ops_count,
                network_ops_count: result.network_ops_count,
                timestamp: Utc::now(),
            },
        );

        if self.state_manager.all_scores_present(&result.uvm_id) {
            self.check_fusion_readiness(result.uvm_id).await;
        }

        Ok(())
    }

    async fn handle_uvm_event(&self, event: UvmEventWire) -> Result<(), OrchestratorError> {
        info!(
            uvm_id = %event.uvm_id,
            event_type = event.event_type,
            status = event.status,
            "UVM event received"
        );

        match event.event_type.as_str() {
            "created" | "started" => {
                self.state_manager.add_uvm(
                    event.uvm_id,
                    crate::state_manager::UvmState {
                        uvm_id: event.uvm_id,
                        pid: event.pid,
                        process_name: event.process_name.clone(),
                        status: event.status.clone(),
                        elapsed_ms: event.elapsed_ms,
                        lifespan_ms: event.lifespan_ms,
                        scores: crate::state_manager::UvmScores {
                            static_ai: None,
                            esca: None,
                            behavioral: None,
                        },
                        verdict: None,
                    },
                );
            }
            "destroyed" | "completed" => {
                self.state_manager.remove_uvm(&event.uvm_id);
                if event.event_type == "destroyed" {
                    self.state_manager.increment_uvm_destroyed();
                }
            }
            _ => {
                warn!("Unknown UVM event type: {}", event.event_type);
            }
        }

        Ok(())
    }

    async fn handle_breakpoint_event(
        &self,
        event: BreakpointEventWire,
    ) -> Result<(), OrchestratorError> {
        info!(
            breakpoint_type = event.breakpoint_type,
            pid = event.pid,
            process_name = event.process_name,
            "Breakpoint event received; canary triggered"
        );

        self.state_manager.record_canary_access();

        let uvm_id = event.uvm_id.unwrap_or_else(Uuid::nil);

        let fusion_result = self.fusion.fuse(0.0, 0.0, 0.0, true);

        info!(
            %uvm_id,
            fused_score = fusion_result.fused_score,
            canary_triggered = true,
            "Canary-triggered fusion complete"
        );

        let verdict = self.verdict_engine.evaluate(fusion_result.clone(), uvm_id);

        info!(
            %uvm_id,
            verdict = ?verdict,
            "Canary-triggered verdict produced"
        );

        match &verdict {
            Verdict::Critical { reason }
            | Verdict::High { reason }
            | Verdict::Medium { reason } => {
                info!(%uvm_id, verdict = ?verdict, reason = reason, "Canary threat detected; dispatching containment");

                match self
                    .dispatcher
                    .execute_containment(uvm_id, verdict.clone())
                    .await
                {
                    Ok(result) => {
                        info!(
                            %uvm_id,
                            success = result.success,
                            actions = ?result.actions_taken,
                            "Canary containment executed"
                        );

                        let threat_record = ThreatRecord {
                            threat_id: Uuid::new_v4(),
                            uvm_id,
                            classification: format!("breakpoint:{}", event.breakpoint_type),
                            severity: match &verdict {
                                Verdict::Critical { .. } => "critical".into(),
                                Verdict::High { .. } => "high".into(),
                                Verdict::Medium { .. } => "medium".into(),
                                Verdict::Benign => "benign".into(),
                            },
                            file_hash: String::new(),
                            file_path: String::new(),
                            detection_timestamp: Utc::now(),
                            detection_methods: vec!["canary_breakpoint".into()],
                            fused_score: fusion_result.fused_score,
                            static_ai_score: 0.0,
                            esca_score: 0.0,
                            behavioral_score: 0.0,
                            files_affected: 1,
                            containment_success: result.success,
                            forensic_path: None,
                            mitre_techniques: Vec::new(),
                        };
                        self.state_manager.add_threat(threat_record);
                    }
                    Err(e) => {
                        error!(%uvm_id, error = %e, "Canary containment failed");
                    }
                }
            }
            Verdict::Benign => {
                info!(%uvm_id, "Canary verdict Benign — no action needed");
            }
        }

        Ok(())
    }

    async fn handle_heartbeat(&self, msg: &Message) -> Result<(), OrchestratorError> {
        if let Ok(hb) = bincode::deserialize::<HeartbeatWire>(&msg.payload) {
            self.heartbeat_monitor.record_heartbeat(hb.endpoint_id);
        } else {
            self.heartbeat_monitor
                .record_heartbeat(msg.header.sender_id);
        }
        Ok(())
    }

    fn handle_deploy_state(&self, state: DeployStateWire) -> Result<(), OrchestratorError> {
        info!("Received deploy state update");
        self.state_manager
            .set_deployed_canary_count(state.canary_count);
        self.state_manager
            .set_deployed_credentials_count(state.credentials_count);
        self.state_manager.set_deployed_tgts_count(state.tgts_count);
        self.state_manager
            .set_deployed_registry_entries(state.registry_entries);
        self.state_manager.set_deployed_traps_count(state.traps_count);
        self.state_manager
            .set_intelligence_bytes(state.intelligence_bytes);
        Ok(())
    }

    fn handle_mutation_state(&self, state: MutationStateWire) -> Result<(), OrchestratorError> {
        info!(
            coverage = state.coverage_percent,
            "Received mutation state update"
        );
        self.state_manager
            .set_mutation_coverage(state.coverage_percent);
        self.state_manager
            .set_mutation_files_protected(state.files_protected);
        self.state_manager.set_mutation_mode(state.mode);
        self.state_manager
            .set_mutation_interval(state.interval_minutes);
        self.state_manager
            .set_mutation_equivalence_verified(state.equivalence_verified);
        if let Some(err) = state.error {
            self.state_manager.set_mutation_error(err);
        }
        Ok(())
    }

    fn handle_gan_state(&self, state: GanStateWire) -> Result<(), OrchestratorError> {
        info!(
            model = state.model_version,
            active = state.active,
            "Received GAN state update"
        );
        self.state_manager.set_gan_active(state.active);
        self.state_manager
            .set_gan_generator_ready(state.generator_ready);
        self.state_manager
            .set_gan_discriminator_ready(state.discriminator_ready);
        self.state_manager.set_gan_model_version(state.model_version);
        self.state_manager
            .set_gan_variants_generated(state.variants_generated);
        self.state_manager
            .set_gan_evasion_rate(state.evasion_rate);
        self.state_manager
            .set_gan_gaps_identified(state.gaps_identified);
        Ok(())
    }

    async fn check_fusion_readiness(&self, uvm_id: Uuid) {
        let uvm_state = {
            let uvms = self.state_manager.get_active_uvms();
            uvms.iter()
                .find(|(id, _)| *id == uvm_id)
                .map(|(_, s)| s.clone())
        };

        let uvm_state = match uvm_state {
            Some(s) => s,
            None => {
                warn!(%uvm_id, "UVM not found in active state for fusion check");
                return;
            }
        };

        let scores = &uvm_state.scores;
        let all_scores_present =
            scores.static_ai.is_some() && scores.esca.is_some() && scores.behavioral.is_some();

        if !all_scores_present {
            return;
        }

        let static_ai_score = scores.static_ai.unwrap();
        let esca_score = scores.esca.unwrap();
        let behavioral_score = scores.behavioral.unwrap();

        info!(
            %uvm_id,
            static_ai = static_ai_score,
            esca = esca_score,
            behavioral = behavioral_score,
            "All 3 scores received for uVM; running fusion"
        );

        let fusion_result = self
            .fusion
            .fuse(static_ai_score, esca_score, behavioral_score, false);

        info!(
            %uvm_id,
            fused_score = fusion_result.fused_score,
            confidence = fusion_result.confidence,
            "Fusion complete"
        );

        let verdict = self.verdict_engine.evaluate(fusion_result.clone(), uvm_id);

        info!(
            %uvm_id,
            verdict = ?verdict,
            "Verdict produced"
        );

        match &verdict {
            Verdict::Critical { reason }
            | Verdict::High { reason }
            | Verdict::Medium { reason } => {
                info!(%uvm_id, verdict = ?verdict, reason = reason, "Threat detected; dispatching containment");

                match self
                    .dispatcher
                    .execute_containment(uvm_id, verdict.clone())
                    .await
                {
                    Ok(result) => {
                        info!(
                            %uvm_id,
                            success = result.success,
                            actions = ?result.actions_taken,
                            "Containment executed"
                        );

                        let threat_record = ThreatRecord {
                            threat_id: Uuid::new_v4(),
                            uvm_id,
                            classification: format!("{:?}", verdict),
                            severity: match &verdict {
                                Verdict::Critical { .. } => "critical".into(),
                                Verdict::High { .. } => "high".into(),
                                Verdict::Medium { .. } => "medium".into(),
                                Verdict::Benign => "benign".into(),
                            },
                            file_hash: String::new(),
                            file_path: String::new(),
                            detection_timestamp: Utc::now(),
                            detection_methods: vec![
                                "static_ai".into(),
                                "esca".into(),
                                "behavioral".into(),
                            ],
                            fused_score: fusion_result.fused_score,
                            static_ai_score,
                            esca_score,
                            behavioral_score,
                            files_affected: self
                                .state_manager
                                .get_uvm_file_ops(&uvm_id)
                                .max(1),
                            containment_success: result.success,
                            forensic_path: None,
                            mitre_techniques: Vec::new(),
                        };
                        self.state_manager.add_threat(threat_record);
                    }
                    Err(e) => {
                        error!(%uvm_id, error = %e, "Containment failed");
                    }
                }
            }
            Verdict::Benign => {
                info!(%uvm_id, "Verdict: Benign, no action needed");
            }
        }
    }
}
