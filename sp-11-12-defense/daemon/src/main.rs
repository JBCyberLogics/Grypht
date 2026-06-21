use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{error, info, warn};

use grypht_defense::config::DefenseConfig;

mod deception_mesh;
mod engines;
mod mutation_engine;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    info!("Grypht Defense Layer starting");

    let cap = load_capability_map();
    let config = DefenseConfig::from_capability_map(&cap).unwrap_or_default();

    info!(
        "Config loaded — mutation: {} ({}% coverage, {}m interval), deception: {} ({} canaries)",
        if config.mutation.enabled {
            "ENABLED"
        } else {
            "DISABLED"
        },
        config.mutation.coverage_percent,
        config.mutation.interval_minutes,
        if config.deception.enabled {
            "ENABLED"
        } else {
            "DISABLED"
        },
        config.deception.canary_count,
    );

    let bus_path = std::env::var("GRYPHT_BUS_SOCKET")
        .unwrap_or_else(|_| "/tmp/grypht_bus_grypht-busd.sock".into());

    let (bus_tx, mut bus_rx) = mpsc::channel::<Vec<u8>>(256);

    let (ep9_result, bus_path_ep9) = connect_bus(&bus_path, 9).await;
    if ep9_result.is_ok() {
        info!("Connected to bus as endpoint 9 (mutation_engine)");
    } else if let Err(e) = &ep9_result {
        error!("Bus connection for EP=9 failed (non-fatal): {}", e);
    }

    let (ep10_result, bus_path_ep10) = connect_bus(&bus_path_ep9, 10).await;
    if ep10_result.is_ok() {
        info!("Connected to bus as endpoint 10 (deception_mesh)");
    } else if let Err(e) = &ep10_result {
        error!("Bus connection for EP=10 failed (non-fatal): {}", e);
    }

    let active_bus_path = if ep10_result.is_ok() || ep9_result.is_ok() {
        bus_path_ep10
    } else {
        bus_path
    };

    let mut engines_handles = engines::start(&config, bus_tx.clone()).await;
    let canary_paths = engines_handles.canary_paths;

    if !canary_paths.is_empty() && ep9_result.is_ok() {
        info!(
            "Registering {} canary paths as breakpoints with kernel driver",
            canary_paths.len()
        );
        if let Ok(payload) = serde_json::to_vec(&serde_json::json!({
            "command": "register_canary_breakpoints",
            "paths": canary_paths
        })) {
            send_to_bus(&active_bus_path, 10, 1, &payload).await;
        }
    }

    let bus_path_hb = active_bus_path.clone();
    let ep10_heartbeat = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            interval.tick().await;
            send_to_bus(&bus_path_hb, 10, 0, &[]).await;
        }
    });

    let bus_path_fwd = active_bus_path.clone();
    let bus_forwarder = tokio::spawn(async move {
        while let Some(payload) = bus_rx.recv().await {
            let _ = send_to_bus(&bus_path_fwd, 10, 6, &payload).await;
        }
    });

    info!("Defense layer fully active");

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("Shutdown signal received. Stopping defense layer...");
        }
        result = engines_handles.mutation_handle => {
            if let Err(e) = result {
                error!("Mutation engine exited with error: {:?}", e);
            }
        }
        result = engines_handles.deception_handle => {
            if let Err(e) = result {
                error!("Deception mesh exited with error: {:?}", e);
            }
        }
        result = engines_handles.counter_exploitation_handle => {
            if let Err(e) = result {
                error!("Counter-exploitation exited with error: {:?}", e);
            }
        }
        _ = ep10_heartbeat => {},
        _ = bus_forwarder => {},
    }

    info!("Defense layer shutdown complete");
}

async fn connect_bus(path: &str, endpoint_id: u32) -> (Result<(), Box<dyn std::error::Error>>, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    let result = async {
        let mut stream = UnixStream::connect(path).await?;

        let connect_msg = grypht_bus::Message::new(
            grypht_bus::MessageType::Command,
            endpoint_id,
            0,
            Vec::new(),
            Vec::new(),
        );
        let bytes = bincode::serialize(&connect_msg)?;
        let len = (bytes.len() as u32).to_be_bytes();
        stream.write_all(&len).await?;
        stream.write_all(&bytes).await?;

        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await?;
        drop(stream);

        info!("Registered on bus as endpoint {}", endpoint_id);
        Ok::<_, Box<dyn std::error::Error>>(())
    }
    .await;

    (result, path.to_string())
}

async fn send_to_bus(path: &str, sender_id: u32, recipient_id: u32, payload: &[u8]) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixStream;

    if let Ok(mut stream) = UnixStream::connect(path).await {
        let msg = grypht_bus::Message::new(
            grypht_bus::MessageType::Event,
            sender_id,
            recipient_id,
            payload.to_vec(),
            Vec::new(),
        );
        if let Ok(bytes) = bincode::serialize(&msg) {
            let len = (bytes.len() as u32).to_be_bytes();
            let _ = stream.write_all(&len).await;
            let _ = stream.write_all(&bytes).await;
        }
    }
}

fn load_capability_map() -> grapht::CapabilityMap {
    let paths = ["/var/lib/grypht/capability_map.json", "capability_map.json"];
    for path in &paths {
        if let Ok(json) = std::fs::read_to_string(path) {
            if let Ok(cap) = serde_json::from_str::<grapht::CapabilityMap>(&json) {
                return cap;
            }
        }
    }
    grapht::probe_all()
}
