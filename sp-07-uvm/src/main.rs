use std::time::Duration;

const ENDPOINT_NAME: &str = "uvm_manager";

use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use grypht_uvm::ExecutionManager;
use grypht_uvm::UvmBusClient;
use grypht_uvm::UvmConfig;
use grypht_uvm::VmPool;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .json()
        .init();

    info!(endpoint_name = ENDPOINT_NAME, "Grypht UVM Manager starting");

    let cap_json = match std::fs::read_to_string("/var/lib/grypht/capability_map.json") {
        Ok(s) => s,
        Err(e) => {
            warn!("Capability map not found: {}. Using defaults.", e);
            String::new()
        }
    };

    let config = match UvmConfig::from_capability_map(&cap_json) {
        Ok(c) => c,
        Err(e) => {
            error!("Config error: {}", e);
            std::process::exit(1);
        }
    };

    let bus_path = std::env::var("GRYPHT_BUS_SOCKET")
        .unwrap_or_else(|_| "/var/run/grypht/bus.sock".to_string());
    let mut bus_client = UvmBusClient::new(&bus_path, 5);
    match bus_client.connect() {
        Ok(()) => info!("Connected to bus as endpoint 5"),
        Err(e) => warn!("Bus connection failed: {}. Running standalone.", e),
    }

    let vm_pool = match VmPool::new(&config) {
        Ok(p) => {
            info!("VM pool initialized with {} VMs", p.pool_size());
            p
        }
        Err(e) => {
            error!("VM pool init failed: {}", e);
            std::process::exit(1);
        }
    };

    let exec_mgr = ExecutionManager::new(&config);
    info!(
        "Execution manager ready, max concurrent: {}",
        config.max_concurrent_executions
    );

    info!("UVM Manager ready. Listening for analysis requests.");

    let mut heartbeat_interval = tokio::time::interval(Duration::from_secs(5));

    loop {
        tokio::select! {
            _ = heartbeat_interval.tick() => {
                info!(
                    "UVM heartbeat - pool: {}/{} available, in-flight: {}",
                    vm_pool.available(),
                    vm_pool.pool_size(),
                    exec_mgr.in_flight_count(),
                );
                let _ = bus_client.send_heartbeat();
            }
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                if let Ok(requests) = bus_client.listen_for_analysis_requests() {
                    for payload in requests {
                        info!(
                            endpoint_name = ENDPOINT_NAME,
                            payload_len = payload.len(),
                            "Received analysis request (payload bytes)"
                        );
                    }
                }
            }
        }
    }
}
