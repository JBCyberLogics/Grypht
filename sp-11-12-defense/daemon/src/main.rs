#![allow(dead_code)]

use tracing::{error, info};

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

    let bus_connected = connect_bus(&bus_path, 9).await;
    match &bus_connected {
        Ok(_) => info!("Connected to bus at {}", bus_path),
        Err(e) => error!("Bus connection failed (non-fatal): {}", e),
    }

    let (mutation_handle, deception_handle) = engines::start(&config).await;

    info!("Defense layer fully active");

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("Shutdown signal received. Stopping defense layer...");
        }
        result = mutation_handle => {
            if let Err(e) = result {
                error!("Mutation engine exited with error: {:?}", e);
            }
        }
        result = deception_handle => {
            if let Err(e) = result {
                error!("Deception mesh exited with error: {:?}", e);
            }
        }
    }

    info!("Defense layer shutdown complete");
}

async fn connect_bus(path: &str, endpoint_id: u32) -> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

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
    let _resp_len = u32::from_be_bytes(len_buf) as usize;

    info!("Registered on bus as endpoint {}", endpoint_id);
    Ok(())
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
