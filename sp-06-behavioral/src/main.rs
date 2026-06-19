use std::time::Duration;

const ENDPOINT_NAME: &str = "behavioral_engine";

use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use grypht_behavioral::{
    AnomalyScorer, BehavioralBusClient, BehavioralConfig, MonitorHandle, ProcessMonitor, Profiler,
};

use grypht_behavioral::monitor::process_monitor::ProcessEvent;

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
        config.monitoring_interval_ms, config.anomaly_threshold, config.enable_process_tracking,
    );

    let mut monitor_handle = MonitorHandle::new(config.syscall_window_size);
    monitor_handle.start();

    let profiler = Profiler::new(config.max_profiles, config.history_retention_hours);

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
            let event = ProcessEvent {
                event_type: grypht_behavioral::monitor::process_monitor::ProcessEventType::Created,
                pid: proc.pid,
                timestamp: chrono::Utc::now(),
                name: proc.name.clone(),
            };

            if let Err(e) = profiler.update(proc.pid, &event) {
                warn!("Profile update failed for pid {}: {}", proc.pid, e);
                continue;
            }

            if let Some(mut profile) = profiler.get_profile(proc.pid) {
                profile.total_cpu += proc.cpu;
                if proc.memory > profile.peak_memory {
                    profile.peak_memory = proc.memory;
                }

                let score = monitor_handle.syscall_tracker.anomaly_score(proc.pid);
                profile.current_risk_score = score;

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

        profiler.prune_old();

        tokio::time::sleep(Duration::from_millis(config.monitoring_interval_ms)).await;
    }
}
