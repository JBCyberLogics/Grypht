use std::time::Duration;

use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .json()
        .init();

    info!("Grypht Hunter+GAN Engine starting (endpoints 7/8)");

    let cap_json = match std::fs::read_to_string("/var/lib/grypht/capability_map.json") {
        Ok(s) => s,
        Err(e) => {
            warn!("Capability map not found: {}. Using defaults.", e);
            String::new()
        }
    };

    let config = match grypht_hunter_gan::HunterGanConfig::from_capability_map(&cap_json) {
        Ok(c) => c,
        Err(e) => {
            error!("Config error: {}", e);
            std::process::exit(1);
        }
    };

    info!(
        "SIEM connections: {}, GAN batch size: {}, max hunts: {}",
        config.siem_connections.len(),
        config.gan_config.batch_size,
        config.max_concurrent_hunts,
    );

    let bus_socket = std::env::var("GRYPHT_BUS_SOCKET")
        .unwrap_or_else(|_| "/var/run/grypht/bus.sock".to_string());

    let mut bus = grypht_hunter_gan::HunterBusClient::new(&bus_socket);
    match bus.connect() {
        Ok(_) => {
            info!("Connected to bus at {}", bus_socket);
            let _ = bus.register_endpoint(7, "threat_hunter");
            let _ = bus.register_endpoint(8, "predictive_engine");
        }
        Err(e) => warn!("Bus connection failed: {}. Running standalone.", e),
    }

    let mut hunter = grypht_hunter_gan::ThreatHunter::new(config.clone(), None);
    for conn in &config.siem_connections {
        if let Err(e) = hunter.add_connection(conn.clone()) {
            warn!("SIEM connection {} failed: {}", conn.id, e);
        }
    }

    let mut predictive_gan = grypht_hunter_gan::PredictiveGan::new(config, None);

    info!("Hunter+GAN Engine initialized. Listening for containment events.");

    let mut hunt_count: u8 = 0;

    loop {
        if let Some(event) = bus.read_containment_event().unwrap_or(None) {
            info!("Received containment event ({} bytes)", event.len());
            match hunter.hunt(&String::from_utf8_lossy(&event)).await {
                Ok(report) => {
                    info!("Hunt complete: {} (confidence {})", report.report_id, report.confidence_score);
                    if let Ok(bytes) = serde_json::to_vec(&report) {
                        let _ = bus.send_containment_result(&bytes, 7);
                    }
                }
                Err(e) => warn!("Hunt failed: {}", e),
            }
        }

        if predictive_gan.should_train() {
            info!("System idle. Running GAN training cycle.");
            match predictive_gan.train_cycle() {
                Ok(result) => info!(
                    "GAN training complete: {} variants, {}s, evasion {:.2}->{:.2}",
                    result.variants_generated,
                    result.duration_seconds,
                    result.evasion_rate_before,
                    result.evasion_rate_after,
                ),
                Err(e) => warn!("GAN training skipped: {}", e),
            }
        }

        hunt_count += 1;
        if hunt_count >= 12 {
            let _ = bus.send_heartbeat(7);
            let _ = bus.send_heartbeat(8);
            hunt_count = 0;
        }

        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}
