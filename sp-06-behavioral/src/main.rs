use std::time::Duration;

use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use grypht_behavioral::{
    AnomalyScorer, BehavioralBusClient, BehavioralConfig, MonitorHandle, PatternDatabase,
    ProcessMonitor, Profiler, SessionManager, CanaryHandler,
};
use grypht_behavioral::monitor::process_monitor::ProcessEvent;
use grypht_behavioral::session_manager::{SessionEvent, SessionEventType};

const ENDPOINT_NAME: &str = "behavioral_engine";
const CANARY_DIR: &str = "/var/lib/grypht/canaries";

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .json()
        .init();

    info!(
        endpoint_name = ENDPOINT_NAME,
        "Grypht Behavioral Analysis Engine starting"
    );

    let cap_json = match std::fs::read_to_string("/var/lib/grypht/capability_map.json") {
        Ok(s) => s,
        Err(e) => {
            warn!("Capability map not found: {}. Using defaults.", e);
            String::new()
        }
    };

    let config = match BehavioralConfig::from_capability_map(&cap_json) {
        Ok(c) => c,
        Err(e) => {
            error!("Config error: {}", e);
            std::process::exit(1);
        }
    };

    info!(
        "Monitoring interval: {}ms, threshold: {:.2}, tracking: {}",
        config.monitoring_interval_ms,
        config.anomaly_threshold,
        config.enable_process_tracking,
    );

    let mut monitor_handle = MonitorHandle::new(config.syscall_window_size);
    monitor_handle.start();

    let profiler = Profiler::new(config.max_profiles, config.history_retention_hours);
    let mut pattern_db = PatternDatabase::new();
    let session_mgr = SessionManager::new(config.max_profiles, 5000);

    let mut canary_handler = CanaryHandler::new(
        std::path::Path::new(CANARY_DIR),
        60,
    );
    canary_handler.deploy_default_canaries();
    canary_handler.start();

    info!("Connecting to bus...");
    let bus_path = std::env::var("GRYPHT_BUS_SOCKET")
        .unwrap_or_else(|_| "/var/run/grypht/bus.sock".to_string());
    let mut bus_client = BehavioralBusClient::new(&bus_path, 4);
    match bus_client.connect() {
        Ok(_) => info!("Bus connected."),
        Err(e) => warn!("Bus connection failed: {}. Running in standalone mode.", e),
    }

    info!("Behavioral Engine ready. Monitoring system behavior.");

    loop {
        if let Err(e) = bus_client.send_heartbeat() {
            warn!("Heartbeat failed: {}", e);
        }

        let processes = match ProcessMonitor::scan() {
            Ok(p) => p,
            Err(e) => {
                warn!("Process scan failed: {}", e);
                Vec::new()
            }
        };

        for proc in &processes {
            let pid = proc.pid;
            let event = ProcessEvent {
                event_type: grypht_behavioral::monitor::process_monitor::ProcessEventType::Created,
                pid,
                timestamp: chrono::Utc::now(),
                name: proc.name.clone(),
            };

            let _ = session_mgr.start_session(pid, &proc.name);

            if let Err(e) = profiler.update(pid, &event) {
                warn!("Profile update failed for pid {}: {}", pid, e);
                continue;
            }

            if let Some(mut profile) = profiler.get_profile(pid) {
                profile.total_cpu += proc.cpu;
                if proc.memory > profile.peak_memory {
                    profile.peak_memory = proc.memory;
                }

                let score = monitor_handle.syscall_tracker.anomaly_score(pid);
                profile.current_risk_score = score;

                let _ = session_mgr.record_event(
                    pid,
                    SessionEvent::new(SessionEventType::Anomaly {
                        score,
                        description: format!("syscall anomaly score: {:.3}", score),
                    }),
                );

                let matches = pattern_db.match_profile(&profile, 0.0);
                for pm in matches {
                    warn!(
                        "Pattern match: {} against pid {} (score: {:.3}, severity: {:?})",
                        pm.pattern.name, pid, pm.match_score, pm.pattern.severity,
                    );
                    let _ = session_mgr.record_event(
                        pid,
                        SessionEvent::new(SessionEventType::PatternMatch {
                            pattern_name: pm.pattern.name.clone(),
                            score: pm.match_score,
                        }),
                    );
                }

                if score > config.anomaly_threshold {
                    let report = AnomalyScorer::analyze(&profile);
                    info!(
                        "Anomaly detected: pid={}, name={}, score={:.3}, level={:?}",
                        report.pid, report.name, report.score, report.level,
                    );
                    if let Err(e) = bus_client.publish_anomaly(&report) {
                        warn!("Failed to publish anomaly: {}", e);
                    }
                }
            }
        }

        let canary_alerts = canary_handler.check_canaries();
        for alert in canary_alerts {
            warn!(
                "Canary triggered: {} at {:?}, severity: {:?}",
                alert.identifier, alert.path, alert.severity,
            );
            let _ = bus_client.publish_anomaly(&alert);
        }

        profiler.prune_old();
        session_mgr.prune_closed();

        tokio::time::sleep(Duration::from_millis(config.monitoring_interval_ms)).await;
    }
}
