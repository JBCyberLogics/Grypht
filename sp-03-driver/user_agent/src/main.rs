use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tracing::{error, info};

use grapht::CapabilityMap;
use grypht_core::core::config::CoreConfig;
use grypht_core::core::integrity_guard::IntegrityGuard;
use grypht_core::platform;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    info!("Grypht User Agent starting");

    let config = load_config();
    let kernel = KernelSubsystems::init(&config);

    loop {
        match try_connect(&kernel).await {
            Ok(_) => {
                info!("User agent connection ended, reconnecting in 5s...");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            Err(e) => {
                error!("Connection failed: {}. Retrying in 10s...", e);
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }
    }
}

#[allow(dead_code)]
struct KernelSubsystems {
    file_filter: platform::FileFilter,
    process_monitor: platform::ProcessMonitor,
    breakpoint_mgr: platform::BreakpointManager,
    ipc: platform::IpcChannel,
    integrity: IntegrityGuard,
}

impl KernelSubsystems {
    fn init(config: &CoreConfig) -> Self {
        let file_filter = platform::FileFilter::new();
        let process_monitor = platform::ProcessMonitor::new();
        let breakpoint_mgr = platform::BreakpointManager::new();
        let ipc = platform::IpcChannel::new();
        let integrity = IntegrityGuard::new([0u8; 48]);

        let _ = platform::ModuleLifecycle::init(
            config,
            &file_filter,
            &process_monitor,
            &breakpoint_mgr,
            &ipc,
            &integrity,
        );

        KernelSubsystems {
            file_filter,
            process_monitor,
            breakpoint_mgr,
            ipc,
            integrity,
        }
    }
}

fn load_config() -> CoreConfig {
    let cap_paths = ["/var/lib/grypht/capability_map.json", "capability_map.json"];

    for path in &cap_paths {
        if let Ok(json) = std::fs::read_to_string(path) {
            match serde_json::from_str::<CapabilityMap>(&json) {
                Ok(cap) => {
                    info!("Loaded capability map from {}", path);
                    info!(
                        "System: {} cores, {:.1} GB RAM, {}",
                        cap.cpu_core_count, cap.ram_total_gb, cap.cpu.model_name
                    );
                    return CoreConfig::from_capability_map(&cap);
                }
                Err(e) => {
                    error!("Failed to parse {}: {}", path, e);
                }
            }
        }
    }

    info!("No capability map found, using defaults");
    CoreConfig::default()
}

async fn try_connect(_kernel: &KernelSubsystems) -> Result<(), Box<dyn std::error::Error>> {
    let bus_path = std::env::var("GRYPHT_BUS_SOCKET")
        .unwrap_or_else(|_| "/tmp/grypht_bus_orchestrator.sock".into());

    info!("Connecting to bus at {}", bus_path);
    let mut stream = UnixStream::connect(&bus_path).await?;

    info!("Registering as endpoint 'kernel_driver' (ID 1)");
    let registration = grypht_bus::Message::new(
        grypht_bus::MessageType::Command,
        1,
        0,
        b"REGISTER_ENDPOINT".to_vec(),
        Vec::new(),
    );
    let reg_bytes = registration.to_bytes()?;
    let mut framed = Vec::with_capacity(4 + reg_bytes.len());
    framed.extend_from_slice(&(reg_bytes.len() as u32).to_be_bytes());
    framed.extend_from_slice(&reg_bytes);
    stream.write_all(&framed).await?;

    let (reader, writer) = stream.into_split();

    let read_handle = tokio::spawn(read_relay(reader));
    let write_handle = tokio::spawn(write_relay(writer));

    tokio::select! {
        _ = read_handle => {},
        _ = write_handle => {},
        _ = tokio::signal::ctrl_c() => {
            info!("User agent shutting down");
        }
    }

    Ok(())
}

async fn read_relay(mut reader: tokio::net::unix::OwnedReadHalf) {
    loop {
        let mut len_buf = [0u8; 4];
        if reader.read_exact(&mut len_buf).await.is_err() {
            info!("Read relay ended (connection closed)");
            return;
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut buf = vec![0u8; len];
        if reader.read_exact(&mut buf).await.is_err() {
            info!("Read relay ended (connection closed)");
            return;
        }
        match grypht_bus::Message::from_bytes(&buf) {
            Ok(msg) => {
                info!(
                    "Received message from bus: type={:?}, sender={}",
                    msg.header.message_type, msg.header.sender_id
                );
            }
            Err(e) => {
                error!("Failed to deserialize message: {}", e);
            }
        }
    }
}

async fn write_relay(mut writer: tokio::net::unix::OwnedWriteHalf) {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let heartbeat = grypht_bus::Message::heartbeat(1);
        if let Ok(bytes) = heartbeat.to_bytes() {
            let mut framed = Vec::with_capacity(4 + bytes.len());
            framed.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            framed.extend_from_slice(&bytes);
            if writer.write_all(&framed).await.is_err() {
                info!("Write relay ended (connection closed)");
                return;
            }
            info!("Sent heartbeat to bus as endpoint 1");
        }
    }
}
