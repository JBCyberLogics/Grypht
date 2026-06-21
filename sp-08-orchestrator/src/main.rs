use std::sync::Arc;
use std::time::Duration;

use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use grypht_bus::{BusConfig, BusCore};
use grypht_orchestrator::{
    BayesianFusion, ContainmentDispatcher, EventIngestion, HeartbeatMonitor, OrchestratorConfig,
    ProcessTree, StateManager, ThreatRegister, Thresholds, VerdictEngine,
};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .json()
        .init();

    info!("Grypht Orchestrator Engine starting");

    let cap_json = match std::fs::read_to_string("/var/lib/grypht/capability_map.json") {
        Ok(s) => s,
        Err(e) => {
            warn!("Capability map not found: {}. Using defaults.", e);
            String::new()
        }
    };

    let config = match OrchestratorConfig::from_capability_map(&cap_json) {
        Ok(c) => c,
        Err(e) => {
            error!("Config error: {}", e);
            std::process::exit(1);
        }
    };

    info!(
        thread_pool = config.thread_pool_size,
        buffer = config.event_buffer_capacity,
        platform = config.platform,
        "Orchestrator configured"
    );

    let bus_socket = std::env::var("GRYPHT_BUS_SOCKET");

    let threat_register = Arc::new(ThreatRegister::new());
    let process_tree = Arc::new(ProcessTree::new());
    let state_manager = Arc::new(StateManager::new(
        threat_register.clone(),
        process_tree.clone(),
    ));

    let fusion = Arc::new(BayesianFusion::new(config.fusion_prior));
    let thresholds = Thresholds {
        critical: config.critical_threshold,
        high: config.high_threshold,
        medium: config.medium_threshold,
    };
    let verdict_engine = Arc::new(VerdictEngine::new(thresholds));
    let heartbeat_monitor = Arc::new(HeartbeatMonitor::new());

    heartbeat_monitor.register_component(2, "static_ai_engine".into(), 5);
    heartbeat_monitor.register_component(3, "esca_engine".into(), 5);
    heartbeat_monitor.register_component(4, "behavioral_engine".into(), 5);
    heartbeat_monitor.register_component(5, "uvm_manager".into(), 5);
    heartbeat_monitor.register_component(6, "orchestrator".into(), 5);
    heartbeat_monitor.register_component(7, "threat_hunter".into(), 5);

    if let Ok(socket_path) = bus_socket {
        info!("Connecting to existing bus at {}", socket_path);

        let dispatcher = Arc::new(ContainmentDispatcher::new_with_socket(&socket_path));

        let ingestion = Arc::new(EventIngestion::new(
            Arc::new(
                BusCore::new(BusConfig {
                    node_identity: "orchestrator".into(),
                    hardware_aes_ni: false,
                    hardware_sha_ni: false,
                    cpu_simd_level: 0,
                    cpu_core_count: config.thread_pool_size as u8,
                    ram_total_gb: 4.0,
                    tpm_available: false,
                    tpm_version: None,
                    max_message_size: 1024 * 1024,
                    max_connections: 64,
                    message_timeout_ms: 5000,
                    platform: config.platform.clone(),
                    session_key: [0u8; 32],
                })
                .unwrap(),
            ),
            fusion.clone(),
            verdict_engine.clone(),
            dispatcher.clone(),
            state_manager.clone(),
            heartbeat_monitor.clone(),
            6,
        ));

        info!("Orchestrator initialized in client mode. Reading from bus.");
        let ingestion_bus = ingestion.clone();
        let sock_path = socket_path.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            use tokio::io::AsyncWriteExt;
            use tokio::net::UnixStream;

            let mut buf = Vec::new();
            let mut stream = match UnixStream::connect(&sock_path).await {
                Ok(s) => s,
                Err(e) => {
                    error!("Bus connect failed: {}", e);
                    return;
                }
            };

            let (mut reader, mut writer) = stream.into_split();

            // Initial registration
            let reg_msg = bincode::serialize(&grypht_bus::Message::new(
                grypht_bus::MessageType::Command,
                6,
                0,
                Vec::new(),
                Vec::new(),
            ))
            .unwrap();
            let reg_len = (reg_msg.len() as u32).to_be_bytes();
            if writer.write_all(&reg_len).await.is_err()
                || writer.write_all(&reg_msg).await.is_err()
            {
                error!("Failed to register with bus");
                return;
            }
            info!("Registered with bus as endpoint 6");

            // Set up response channel for bus request handling
            let (resp_tx, mut resp_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
            ingestion_bus.set_response_tx(resp_tx);

            // Writer task: drains response channel and writes to bus
            tokio::spawn(async move {
                while let Some(data) = resp_rx.recv().await {
                    if writer.write_all(&data).await.is_err() {
                        break;
                    }
                }
            });

            loop {
                let mut length_buf = [0u8; 4];
                match reader.read_exact(&mut length_buf).await {
                    Ok(_) => {}
                    Err(_) => {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        stream = match UnixStream::connect(&sock_path).await {
                            Ok(s) => s,
                            Err(_) => continue,
                        };
                        let (new_r, mut new_w) = stream.into_split();
                        reader = new_r;

                        // Register with bus
                        let reg = bincode::serialize(&grypht_bus::Message::new(
                            grypht_bus::MessageType::Command,
                            6,
                            0,
                            Vec::new(),
                            Vec::new(),
                        ))
                        .unwrap();
                        let l = (reg.len() as u32).to_be_bytes();
                        if tokio::io::AsyncWriteExt::write_all(&mut new_w, &l).await.is_err() {
                            continue;
                        }
                        if tokio::io::AsyncWriteExt::write_all(&mut new_w, &reg).await.is_err() {
                            continue;
                        }
                        // Spawn writer task for response forwarding
                        let (new_tx2, mut new_rx2): (tokio::sync::mpsc::UnboundedSender<Vec<u8>>, _) = tokio::sync::mpsc::unbounded_channel();
                        tokio::spawn(async move {
                            while let Some(data) = new_rx2.recv().await {
                                if tokio::io::AsyncWriteExt::write_all(&mut new_w, &data).await.is_err() {
                                    break;
                                }
                            }
                        });
                        ingestion_bus.set_response_tx(new_tx2);
                        continue;
                    }
                }
                let length = u32::from_be_bytes(length_buf) as usize;
                if length > 1024 * 1024 {
                    continue;
                }
                buf.resize(length, 0);
                if reader.read_exact(&mut buf).await.is_err() {
                    continue;
                }
                if let Err(e) = ingestion_bus.process_raw_message(&buf) {
                    warn!("Event processing error: {}", e);
                }
            }
        });

        let hb = heartbeat_monitor.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let unhealthy = hb.get_unhealthy_components();
                if !unhealthy.is_empty() {
                    for comp in &unhealthy {
                        warn!(
                            endpoint = comp.endpoint_id,
                            component = comp.component_name,
                            status = ?comp.status,
                            missed = comp.missed_heartbeats,
                            "Unhealthy component detected"
                        );
                    }
                }
            }
        });

        // JSON listener for CLI commands (separate from bus protocol)
        let cli_listener_ingestion = ingestion.clone();
        let cli_socket_path = std::env::var("GRYPHT_ORCHESTRATOR_SOCKET")
            .unwrap_or_else(|_| "/tmp/grypht_orchestrator.sock".to_string());
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio::net::{UnixListener, UnixStream};

            let _ = tokio::fs::remove_file(&cli_socket_path).await;
            let listener = UnixListener::bind(&cli_socket_path).expect("Failed to bind CLI socket");
            info!("CLI JSON listener bound to {}", cli_socket_path);

            loop {
                match listener.accept().await {
                    Ok((mut stream, _addr)) => {
                        let ingestion = cli_listener_ingestion.clone();
                        tokio::spawn(async move {
                            let mut buf = Vec::with_capacity(1024);
                            loop {
                                buf.clear();
                                // Read 4-byte length prefix (big-endian)
                                let mut len_buf = [0u8; 4];
                                if let Err(_) = stream.read_exact(&mut len_buf).await {
                                    break;
                                }
                let len = u32::from_be_bytes(len_buf) as usize;
                if len > 1024 * 1024 {
                                    continue;
                                }
                buf.resize(len, 0);
                                if let Err(_) = stream.read_exact(&mut buf).await {
                                    break;
                                }

                                // Parse JSON request
                                let request: serde_json::Value = match serde_json::from_slice(&buf) {
                                    Ok(v) => v,
                                    Err(_) => {
                                        // Send error response: length 0 indicates error
                                        let _ = stream.write_all(&[0, 0, 0, 0]).await;
                                        continue;
                                    }
                                };

                                let request_type = request.get("type").and_then(|v| v.as_str()).unwrap_or("");
                                let params = request.get("params").cloned().unwrap_or(serde_json::Value::Null);

                                // Process request via handler
                                let response_value = ingestion.request_handler().handle_request(request_type, &params);
                                let response_bytes = match serde_json::to_vec(&response_value) {
                                    Ok(v) => v,
                                    Err(_) => {
                                        let error_obj = serde_json::json!({
                                            "error": "Internal error serializing response"
                                        });
                                        serde_json::to_vec(&error_obj).unwrap_or_default()
                                    }
                                };

                                // Send length-prefixed JSON response
                                let len = (response_bytes.len() as u32).to_be_bytes();
                                let mut framed = Vec::with_capacity(4 + response_bytes.len());
                                framed.extend_from_slice(&len);
                                framed.extend_from_slice(&response_bytes);
                                if let Err(_) = stream.write_all(&framed).await {
                                    break;
                                }
                            }
                        });
                    }
                    Err(e) => {
                        error!("Failed to accept CLI connection: {}", e);
                    }
                }
            }
        });

        tokio::signal::ctrl_c().await.ok();
        info!("Orchestrator shutting down");
    } else {
        let bus_config = BusConfig {
            node_identity: "orchestrator".into(),
            hardware_aes_ni: false,
            hardware_sha_ni: false,
            cpu_simd_level: 0,
            cpu_core_count: config.thread_pool_size as u8,
            ram_total_gb: 4.0,
            tpm_available: false,
            tpm_version: None,
            max_message_size: 1024 * 1024,
            max_connections: 64,
            message_timeout_ms: 5000,
            platform: config.platform.clone(),
            session_key: [0u8; 32],
        };

        let bus = match BusCore::new(bus_config) {
            Ok(b) => Arc::new(b),
            Err(e) => {
                error!("Bus init failed: {}", e);
                std::process::exit(1);
            }
        };

        if let Err(e) = bus.initialize().await {
            error!("Bus initialization failed: {}", e);
            std::process::exit(1);
        }

        info!("Connected to bus as endpoint 6 (orchestrator)");

        if let Err(e) = bus.start_ipc().await {
            warn!("IPC start failed: {}", e);
        }

        let dispatcher = Arc::new(ContainmentDispatcher::new(bus.clone()));

        let ingestion = Arc::new(EventIngestion::new(
            bus.clone(),
            fusion.clone(),
            verdict_engine.clone(),
            dispatcher.clone(),
            state_manager.clone(),
            heartbeat_monitor.clone(),
            6,
        ));

        info!("Orchestrator initialized. All modules ready.");

        let ingestion_handle = {
            let ingestion = ingestion.clone();
            tokio::spawn(async move {
                if let Err(e) = ingestion.start().await {
                    error!("Event ingestion stopped: {}", e);
                }
            })
        };

        let hb = heartbeat_monitor.clone();
        let health_handle = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let unhealthy = hb.get_unhealthy_components();
                if !unhealthy.is_empty() {
                    for comp in &unhealthy {
                        warn!(
                            endpoint = comp.endpoint_id,
                            component = comp.component_name,
                            status = ?comp.status,
                            missed = comp.missed_heartbeats,
                            "Unhealthy component detected"
                        );
                    }
                }
            }
        });

        tokio::select! {
            _ = ingestion_handle => {}
            _ = health_handle => {}
            _ = tokio::signal::ctrl_c() => {
                info!("Shutdown signal received");
            }
        }

        info!("Orchestrator shutting down");
        if let Err(e) = bus.shutdown().await {
            warn!("Bus shutdown error: {}", e);
        }
    }
    info!("Orchestrator stopped");
}
