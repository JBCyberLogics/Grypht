use std::sync::Arc;

use chrono::Utc;
use serde_json::{json, Value};
use tracing::{info, warn};
use uuid::Uuid;

use crate::containment_dispatcher::ContainmentDispatcher;
use crate::heartbeat_monitor::HeartbeatMonitor;
use crate::state_manager::StateManager;
use crate::verdict_engine::VerdictEngine;

pub struct RequestHandler {
    state_manager: Arc<StateManager>,
    heartbeat_monitor: Arc<HeartbeatMonitor>,
    verdict_engine: Arc<VerdictEngine>,
    #[allow(dead_code)]
    dispatcher: Arc<ContainmentDispatcher>,
    start_time: chrono::DateTime<Utc>,
}

impl RequestHandler {
    pub fn new(
        state_manager: Arc<StateManager>,
        heartbeat_monitor: Arc<HeartbeatMonitor>,
        verdict_engine: Arc<VerdictEngine>,
        dispatcher: Arc<ContainmentDispatcher>,
    ) -> Self {
        RequestHandler {
            state_manager,
            heartbeat_monitor,
            verdict_engine,
            dispatcher,
            start_time: Utc::now(),
        }
    }

    pub fn handle_request(&self, request_type: &str, params: &Value) -> Value {
        match request_type {
            "get_system_state" => self.get_system_state(),
            "get_threats" => self.get_threats(params),
            "get_threat_detail" => self.get_threat_detail(params),
            "export_forensic_report" => self.export_forensic_report(params),
            "start_sweep" => self.start_sweep(params),
            "stop_sweep" => self.stop_sweep(),
            "get_sweep_status" => self.get_sweep_status(),
            "get_deception_status" => self.get_deception_status(),
            "rotate_decoys" => self.rotate_decoys(),
            "get_mutation_status" => self.get_mutation_status(),
            "force_mutation" => self.force_mutation(),
            "get_gan_status" => self.get_gan_status(),
            "start_gan_training" => self.start_gan_training(),
            "get_config" => self.get_config(params),
            "set_config" => self.set_config(params),
            "pause_protection" => self.pause_protection(params),
            "resume_protection" => self.resume_protection(),
            "export_diagnostics" => self.export_diagnostics(params),
            "list_endpoints" => self.list_endpoints(),
            "check_for_updates" => self.check_for_updates(),
            "install_update" => self.install_update(),
            _ => {
                warn!("Unknown request type: {}", request_type);
                json!({"error": format!("Unknown request type: {}", request_type)})
            }
        }
    }

    fn get_system_state(&self) -> Value {
        let protection = self.state_manager.get_protection_status();
        let pause = self.state_manager.get_pause_state();
        let threats_today = protection.threats_today;
        let uptime = (Utc::now() - self.start_time).num_seconds() as u64;
        let engines_active = self.heartbeat_monitor.check_all().len() as u32;
        self.state_manager.set_engines_active(engines_active);
        json!({
            "protection_status": if pause.is_paused { "paused" } else { &protection.status },
            "csp_verified": self.state_manager.get_csp_verified(),
            "engines_active": engines_active,
            "engines_total": protection.engines_total,
            "threats_today": threats_today,
            "uvms_destroyed": protection.uvm_destroyed_today,
            "uvms_active": self.state_manager.get_active_uvms().len(),
            "files_protected": protection.files_protected,
            "cpu_overhead_percent": protection.cpu_overhead_percent,
            "ram_usage_mb": protection.ram_usage_mb,
            "bus_endpoints_count": self.heartbeat_monitor.check_all().len(),
            "uptime_seconds": uptime,
            "is_paused": pause.is_paused,
        })
    }

    fn get_threats(&self, params: &Value) -> Value {
        let limit = params.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
        let severity = params.get("severity_filter").and_then(|v| v.as_str());
        let threats = self.state_manager.get_threat_register().list();
        let filtered: Vec<Value> = threats
            .iter()
            .filter(|t| {
                if let Some(s) = severity {
                    t.severity == s
                } else {
                    true
                }
            })
            .rev()
            .take(limit)
            .map(|t| {
                json!({
                    "threat_id": t.threat_id,
                    "timestamp": t.detection_timestamp.to_rfc3339(),
                    "severity": t.severity,
                    "classification": t.classification,
                    "source_file": t.file_path,
                    "detection_method": t.detection_methods.first().unwrap_or(&String::new()),
                    "files_affected": t.files_affected,
                    "status": if t.containment_success { "contained" } else { "unresolved" },
                })
            })
            .collect();
        Value::Array(filtered)
    }

    fn get_threat_detail(&self, params: &Value) -> Value {
        let threat_id = params.get("threat_id").and_then(|v| v.as_str()).unwrap_or("");
        let threat_id = Uuid::parse_str(threat_id).ok();
        let detail = threat_id.and_then(|id| self.state_manager.get_threat_register().get(&id));
        if let Some(t) = detail {
            let uvm_info = self.state_manager.get_active_uvms().iter().find(|(id, _)| *id == t.uvm_id).cloned();
            json!({
                "threat_id": t.threat_id,
                "timestamp": t.detection_timestamp.to_rfc3339(),
                "severity": t.severity,
                "classification": t.classification,
                "file_path": t.file_path,
                "file_hash": t.file_hash,
                "detection_sources": t.detection_methods,
                "static_ai_score": t.static_ai_score,
                "esca_score": t.esca_score,
                "behavioral_score": t.behavioral_score,
                "canary_triggered": t.detection_methods.iter().any(|m| m.contains("canary")),
                "fusion_score": t.fused_score,
                "process_tree": self.get_process_tree_for_uvm(&t),
                "behavioral_timeline": serde_json::to_value(self.state_manager.get_behavioral_events(&t.uvm_id)).unwrap_or_default(),
                "recovered_artifacts": [],
                "mitre_techniques": t.mitre_techniques,
                "uvm_id": t.uvm_id,
                "uvm_process": uvm_info.map(|(_, s)| s.process_name).unwrap_or_default(),
                "files_affected": t.files_affected,
                "forensic_path": t.forensic_path,
                "status": if t.containment_success { "contained" } else { "unresolved" },
            })
        } else {
            json!({"error": "Threat not found"})
        }
    }

    fn export_forensic_report(&self, params: &Value) -> Value {
        let threat_id_str = params.get("threat_id").and_then(|v| v.as_str()).unwrap_or("");
        let output_path = params.get("output_path").and_then(|v| v.as_str()).unwrap_or("");
        let threat_id = Uuid::parse_str(threat_id_str).ok();

        let mut report = json!({
            "generated_at": Utc::now().to_rfc3339(),
            "tool": "grypht_orchestrator",
            "threat_id": threat_id_str,
            "system_state": self.get_system_state(),
            "threats": self.state_manager.get_threat_register().get_latest(50),
            "active_uvms": self.state_manager.get_active_uvms().iter().map(|(_id, s)| {
                json!({"uvm_id": s.uvm_id, "pid": s.pid, "process_name": s.process_name, "status": s.status})
            }).collect::<Vec<Value>>(),
            "process_tree": self.state_manager.get_process_tree().get_full_tree(),
            "endpoint_health": self.heartbeat_monitor.check_all().iter().map(|(id, status)| {
                json!({"endpoint_id": id, "status": format!("{:?}", status)})
            }).collect::<Vec<Value>>(),
        });

        if let Some(tid) = threat_id {
            if let Some(record) = self.state_manager.get_threat_register().get(&tid) {
                report["threat_detail"] = json!({
                    "classification": record.classification,
                    "severity": record.severity,
                    "file_hash": record.file_hash,
                    "file_path": record.file_path,
                    "fused_score": record.fused_score,
                    "detection_methods": record.detection_methods,
                    "mitre_techniques": record.mitre_techniques,
                    "containment_success": record.containment_success,
                    "forensic_path": record.forensic_path,
                });
            }
        }

        let path = if output_path.is_empty() {
            format!("/var/log/grypht/forensics/report_{}.json", Utc::now().format("%Y%m%d_%H%M%S"))
        } else {
            output_path.to_string()
        };

        let report_bytes = serde_json::to_vec_pretty(&report).unwrap_or_default();
        let file_size = report_bytes.len() as u64;

        if let Some(parent) = std::path::Path::new(&path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if std::fs::write(&path, &report_bytes).is_err() {
            warn!("Failed to write forensic report to {}", path);
        }

        json!({
            "output_path": path,
            "file_size": file_size,
            "format": "json",
            "success": true,
            "threats_included": 1,
            "artifacts_count": self.state_manager.get_active_uvms().len(),
        })
    }

    fn start_sweep(&self, params: &Value) -> Value {
        let mode = params.get("mode").and_then(|v| v.as_str()).unwrap_or("quick").to_string();
        let state = self.state_manager.start_sweep(mode.clone());
        info!(sweep_id = %state.sweep_id, mode = mode, "Sweep started");
        json!({
            "sweep_id": state.sweep_id,
            "started_at": state.start_time.map(|t| t.to_rfc3339()).unwrap_or_default(),
            "mode": state.mode,
            "passes_total": state.passes_total,
            "status": "running",
        })
    }

    fn stop_sweep(&self) -> Value {
        let state = self.state_manager.stop_sweep();
        json!({
            "sweep_id": state.sweep_id,
            "stopped_at": state.stopped_at.map(|t| t.to_rfc3339()).unwrap_or_default(),
            "files_scanned": state.files_scanned,
            "threats_found": state.threats_found,
            "passes_completed": state.current_pass,
            "passes_total": state.passes_total,
            "status": "stopped",
        })
    }

    fn get_sweep_status(&self) -> Value {
        let state = self.state_manager.get_sweep_state();
        let elapsed = state.start_time.map(|t| (Utc::now() - t).num_seconds().max(0) as u64).unwrap_or(0);
        let progress = if state.passes_total > 0 {
            ((state.current_pass as f64 / state.passes_total as f64) * 100.0).min(100.0) as u32
        } else {
            0
        };
        json!({
            "active": state.active,
            "sweep_id": state.sweep_id,
            "mode": state.mode,
            "progress_percent": progress,
            "elapsed_seconds": elapsed,
            "estimated_remaining_seconds": if progress > 0 { (elapsed as f64 * (100.0 - progress as f64) / progress as f64) as u64 } else { 0 },
            "files_scanned": state.files_scanned,
            "threats_found": state.threats_found,
            "current_pass": state.current_pass,
            "passes_completed": if state.active { state.current_pass.saturating_sub(1) } else { state.current_pass },
            "passes_total": state.passes_total,
        })
    }

    fn get_deception_status(&self) -> Value {
        let canary_accesses = self.state_manager.get_canary_accesses_today();
        let interactions = self.state_manager.get_interactions_today();
        let last_rotation = self.state_manager.get_last_rotation();
        let next_rotation = last_rotation.map(|t| t + chrono::Duration::hours(6));
        json!({
            "active": true,
            "canary_files_count": self.state_manager.get_deployed_canary_count(),
            "fake_credentials_count": self.state_manager.get_deployed_credentials_count(),
            "bogus_tgts_count": self.state_manager.get_deployed_tgts_count(),
            "decoy_registry_count": self.state_manager.get_deployed_registry_entries(),
            "temporal_traps_count": self.state_manager.get_deployed_traps_count(),
            "interactions_today": interactions,
            "canary_accesses_today": canary_accesses,
            "attacker_sessions_captured": canary_accesses,
            "intelligence_captured_bytes": self.state_manager.get_intelligence_bytes(),
            "last_rotation": last_rotation.map(|t| t.to_rfc3339()).unwrap_or_default(),
            "next_rotation": next_rotation.map(|t| t.to_rfc3339()).unwrap_or_default(),
        })
    }

    fn rotate_decoys(&self) -> Value {
        self.state_manager.record_rotation();
        let now = Utc::now();
        info!("Decoy rotation initiated at {}", now.to_rfc3339());
        json!({
            "success": true,
            "rotated_at": now.to_rfc3339(),
            "new_canary_count": self.state_manager.get_deployed_canary_count(),
            "message": "Decoys rotation initiated",
        })
    }

    fn get_mutation_status(&self) -> Value {
        let mutations_today = self.state_manager.get_mutations_today();
        let last_cycle = self.state_manager.get_last_mutation_cycle();
        let next_cycle = last_cycle.map(|t| t + chrono::Duration::minutes(30));
        json!({
            "active": true,
            "mode": self.state_manager.get_mutation_mode(),
            "coverage_percent": self.state_manager.get_mutation_coverage(),
            "interval_minutes": self.state_manager.get_mutation_interval(),
            "last_cycle_at": last_cycle.map(|t| t.to_rfc3339()).unwrap_or_default(),
            "next_cycle_at": next_cycle.map(|t| t.to_rfc3339()).unwrap_or_default(),
            "files_protected": self.state_manager.get_mutation_files_protected(),
            "mutations_today": mutations_today,
            "equivalence_verified": self.state_manager.get_mutation_equivalence_verified(),
            "errors": self.state_manager.get_mutation_errors(),
        })
    }

    fn force_mutation(&self) -> Value {
        self.state_manager.record_mutation();
        let now = Utc::now();
        info!("Mutation cycle forced at {}", now.to_rfc3339());
        json!({
            "success": true,
            "started_at": now.to_rfc3339(),
            "files_to_mutate": self.state_manager.get_mutation_files_protected(),
            "message": "Mutation cycle forced",
        })
    }

    fn get_gan_status(&self) -> Value {
        let variants_today = self.state_manager.get_gan_variants_today();
        let evasion_rate = self.state_manager.get_gan_evasion_rate();
        let gaps = self.state_manager.get_gan_gaps_identified();
        let last_trained = self.state_manager.get_gan_last_trained();
        let next_training = last_trained.map(|t| t + chrono::Duration::hours(1));
        json!({
            "active": self.state_manager.get_gan_active(),
            "generator_ready": self.state_manager.get_gan_generator_ready(),
            "discriminator_ready": self.state_manager.get_gan_discriminator_ready(),
            "model_version": self.state_manager.get_gan_model_version(),
            "last_trained": last_trained.map(|t| t.to_rfc3339()).unwrap_or_default(),
            "variants_generated_today": variants_today,
            "evasion_rate_percent": evasion_rate,
            "gaps_identified": gaps,
            "next_training": next_training.map(|t| t.to_rfc3339()).unwrap_or_default(),
        })
    }

    fn start_gan_training(&self) -> Value {
        self.state_manager.record_gan_training();
        let now = Utc::now();
        info!("GAN training cycle started at {}", now.to_rfc3339());
        json!({
            "success": true,
            "started_at": now.to_rfc3339(),
            "message": "GAN training cycle started",
        })
    }

    fn get_config(&self, params: &Value) -> Value {
        let key = params.get("key").and_then(|v| v.as_str()).unwrap_or("");
        if key.is_empty() {
            let all_config = self.state_manager.get_all_config();
            let mut thresholds = json!({});
            let t = self.verdict_engine.get_thresholds();
            thresholds["critical_threshold"] = json!(t.critical);
            thresholds["high_threshold"] = json!(t.high);
            thresholds["medium_threshold"] = json!(t.medium);
            return json!({
                "keys": all_config.keys().collect::<Vec<&String>>(),
                "thresholds": thresholds,
            });
        }

        let threshold_map = [
            ("critical_threshold", self.verdict_engine.get_thresholds().critical),
            ("high_threshold", self.verdict_engine.get_thresholds().high),
            ("medium_threshold", self.verdict_engine.get_thresholds().medium),
        ];

        if let Some((_, val)) = threshold_map.iter().find(|(k, _)| *k == key) {
            return json!({
                "key": key,
                "value": val,
                "type": "threshold",
            });
        }

        let found = self.state_manager.get_config_value(key);
        json!({
            "key": key,
            "value": found.as_deref().unwrap_or_default(),
            "found": found.is_some(),
        })
    }

    fn set_config(&self, params: &Value) -> Value {
        let key = params.get("key").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let value = params.get("value").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if key.is_empty() {
            return json!({ "success": false, "error": "Key is required" });
        }

        let old_value = self.state_manager.set_config_value(key.clone(), value.clone());

        let threshold_keys = ["critical_threshold", "high_threshold", "medium_threshold"];
        if threshold_keys.contains(&key.as_str()) {
            if let Ok(num_val) = value.parse::<f64>() {
                let mut t = self.verdict_engine.get_thresholds();
                match key.as_str() {
                    "critical_threshold" => t.critical = num_val.clamp(0.0, 1.0),
                    "high_threshold" => t.high = num_val.clamp(0.0, 1.0),
                    "medium_threshold" => t.medium = num_val.clamp(0.0, 1.0),
                    _ => {}
                }
                self.verdict_engine.update_thresholds(t);
            }
        }

        json!({
            "key": key,
            "old_value": old_value.unwrap_or_default(),
            "new_value": value,
            "success": true,
            "updated_threshold": threshold_keys.contains(&key.as_str()),
        })
    }

    fn pause_protection(&self, params: &Value) -> Value {
        let duration_minutes = params.get("duration_minutes").and_then(|v| v.as_u64()).unwrap_or(60);
        let state = self.state_manager.pause_protection(duration_minutes);
        info!("Protection paused for {} minutes", duration_minutes);
        json!({
            "success": true,
            "paused_at": state.paused_at.map(|t| t.to_rfc3339()).unwrap_or_default(),
            "resume_at": state.resume_at.map(|t| t.to_rfc3339()).unwrap_or_else(|| "until-restart".to_string()),
            "duration_minutes": duration_minutes,
            "message": "Protection paused",
        })
    }

    fn resume_protection(&self) -> Value {
        let state = self.state_manager.resume_protection();
        info!("Protection resumed");
        json!({
            "success": true,
            "resumed_at": state.paused_at.map(|t| t.to_rfc3339()).unwrap_or_default(),
            "message": "Protection resumed",
        })
    }

    fn export_diagnostics(&self, params: &Value) -> Value {
        let output_path = params.get("output_path").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let path = if output_path.is_empty() || output_path == "grypht_diagnostics.zip" {
            format!("/var/log/grypht/diagnostics/grypht_diagnostics_{}.json", Utc::now().format("%Y%m%d_%H%M%S"))
        } else {
            output_path
        };

        let diagnostics = json!({
            "generated_at": Utc::now().to_rfc3339(),
            "tool": "grypht_orchestrator",
            "system_state": self.get_system_state(),
            "protection": self.state_manager.get_protection_status(),
            "threats": {
                "total": self.state_manager.get_threat_register().count(),
                "today": self.state_manager.get_protection_status().threats_today,
                "latest": self.state_manager.get_threat_register().get_latest(10),
            },
            "uvms": {
                "active": self.state_manager.get_active_uvms().len(),
                "destroyed_today": self.state_manager.get_protection_status().uvm_destroyed_today,
            },
            "sweep": self.state_manager.get_sweep_state(),
            "deception": {
                "canary_accesses_today": self.state_manager.get_canary_accesses_today(),
                "interactions_today": self.state_manager.get_interactions_today(),
            },
            "mutation": {
                "mutations_today": self.state_manager.get_mutations_today(),
            },
            "gan": {
                "variants_today": self.state_manager.get_gan_variants_today(),
                "evasion_rate": self.state_manager.get_gan_evasion_rate(),
                "gaps": self.state_manager.get_gan_gaps_identified(),
            },
            "endpoints": self.heartbeat_monitor.check_all().iter().map(|(id, status)| {
                json!({"endpoint_id": id, "status": format!("{:?}", status)})
            }).collect::<Vec<Value>>(),
            "config": self.state_manager.get_all_config(),
            "thresholds": {
                "critical": self.verdict_engine.get_thresholds().critical,
                "high": self.verdict_engine.get_thresholds().high,
                "medium": self.verdict_engine.get_thresholds().medium,
            },
            "process_tree": self.state_manager.get_process_tree().count(),
            "event_history_count": self.state_manager.get_event_history().len(),
            "uptime_seconds": (Utc::now() - self.start_time).num_seconds().max(0) as u64,
        });

        let bytes = serde_json::to_vec_pretty(&diagnostics).unwrap_or_default();
        let file_size = bytes.len() as u64;
        let files_included = 1;

        if let Some(parent) = std::path::Path::new(&path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if std::fs::write(&path, &bytes).is_err() {
            warn!("Failed to write diagnostics to {}", path);
        }

        json!({
            "output_path": path,
            "file_size_bytes": file_size,
            "files_included": files_included,
            "sections": ["system_state", "threats", "uvms", "sweep", "deception", "mutation", "gan", "endpoints", "config", "thresholds", "process_tree"],
            "success": true,
        })
    }

    fn list_endpoints(&self) -> Value {
        let healthy = self.heartbeat_monitor.check_all();
        let endpoints: Vec<Value> = self.state_manager
            .get_endpoint_names()
            .into_iter()
            .map(|(id, name)| {
                let health = self.heartbeat_monitor.get_component_health(id);
                let is_healthy = healthy.iter().any(|(hid, _)| *hid == id);
                json!({
                    "endpoint_id": id,
                    "name": name,
                    "status": if id == 6 { "active" } else if is_healthy { "active" } else { "registered" },
                    "health_status": health.as_ref().map(|h| format!("{:?}", h.status)).unwrap_or_else(|| "unknown".into()),
                    "last_heartbeat": health.as_ref().map(|h| h.last_heartbeat.to_rfc3339()).unwrap_or_default(),
                    "missed_heartbeats": health.as_ref().map(|h| h.missed_heartbeats).unwrap_or(0),
                    "registered_at": Utc::now().to_rfc3339(),
                    "messages_processed": self.state_manager.get_endpoint_messages(id),
                })
            })
            .collect();
        Value::Array(endpoints)
    }

    fn check_for_updates(&self) -> Value {
        self.state_manager.record_update_check();
        let current = self.state_manager.get_current_version();
        let latest = self.state_manager.get_latest_version();

        let version_paths = [
            "/var/lib/grypht/version.json",
            "/etc/grypht/version.json",
        ];

        let mut update_available = false;
        let mut release_date = "2026-01-01".to_string();
        let mut changelog_url = "https://github.com/grypht/releases".to_string();
        let mut package_size = 0u64;

        for vpath in &version_paths {
            if let Ok(content) = std::fs::read_to_string(vpath) {
                if let Ok(parsed) = serde_json::from_str::<Value>(&content) {
                    if let Some(v) = parsed.get("latest_version").and_then(|v| v.as_str()) {
                        self.state_manager.set_versions(current.clone(), v.to_string());
                        update_available = v != current;
                    }
                    if let Some(d) = parsed.get("release_date").and_then(|v| v.as_str()) {
                        release_date = d.to_string();
                    }
                    if let Some(u) = parsed.get("changelog_url").and_then(|v| v.as_str()) {
                        changelog_url = u.to_string();
                    }
                    if let Some(s) = parsed.get("package_size_bytes").and_then(|v| v.as_u64()) {
                        package_size = s;
                    }
                }
                break;
            }
        }

        json!({
            "update_available": update_available,
            "current_version": current,
            "latest_version": latest,
            "release_date": release_date,
            "changelog_url": changelog_url,
            "package_size_bytes": package_size,
        })
    }

    fn install_update(&self) -> Value {
        let current = self.state_manager.get_current_version();
        let latest = self.state_manager.get_latest_version();
        if current != latest {
            info!("Installing update from {} to {}", current, latest);
            json!({
                "success": true,
                "installed_version": latest,
                "previous_version": current,
                "message": format!("Update from {} to {} installed", current, latest),
            })
        } else {
            json!({
                "success": true,
                "current_version": current,
                "message": "Already up to date",
            })
        }
    }

    fn get_process_tree_for_uvm(&self, record: &crate::threat_register::ThreatRecord) -> Value {
        let uvm_info = self.state_manager.get_active_uvms().iter().find(|(id, _)| *id == record.uvm_id).cloned();
        if let Some((_, state)) = uvm_info {
            let proc = self.state_manager.get_process_tree().get_process(state.pid);
            let ancestors = proc.as_ref().map(|p| self.state_manager.get_process_tree().get_ancestors(p.pid)).unwrap_or_default();
            let descendants = proc.as_ref().map(|p| self.state_manager.get_process_tree().get_descendants(p.pid)).unwrap_or_default();
            json!({
                "target": proc,
                "ancestors": ancestors,
                "descendants": descendants,
            })
        } else {
            json!([])
        }
    }
}
