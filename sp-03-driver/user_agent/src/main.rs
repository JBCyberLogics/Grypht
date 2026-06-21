use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use tracing::{error, info};

use grapht::CapabilityMap;
use grypht_bus::{Message, MessageType};
use grypht_core::core::bus_bridge::BridgeEnvelope;
use grypht_core::core::config::CoreConfig;
use grypht_core::core::integrity_guard::IntegrityGuard;
use grypht_core::platform;
use grypht_core::platform::{BreakpointManager, FileFilter, ProcessMonitor};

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
    let kernel = Arc::new(KernelSubsystems::init(&config));

    loop {
        match try_connect(Arc::clone(&kernel)).await {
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
    pub fanotify: FileFilter,
    pub procmon: ProcessMonitor,
    pub breakpoints: BreakpointManager,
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
            fanotify: file_filter,
            procmon: process_monitor,
            breakpoints: breakpoint_mgr,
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

async fn try_connect(kernel: Arc<KernelSubsystems>) -> Result<(), Box<dyn std::error::Error>> {
    let bus_path = std::env::var("GRYPHT_BUS_SOCKET")
        .unwrap_or_else(|_| "/tmp/grypht_bus_orchestrator.sock".into());

    info!("Connecting to bus at {}", bus_path);
    let mut stream = UnixStream::connect(&bus_path).await?;

    info!("Registering as endpoint 'kernel_driver' (ID 1)");
    let registration = Message::new(
        MessageType::Command,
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

    let (_reader, writer) = stream.into_split();

    let (event_tx, event_rx) = mpsc::channel::<Vec<u8>>(1024);

    let ff_kernel = Arc::clone(&kernel);
    let ff_tx = event_tx.clone();
    let ff_handle = tokio::spawn(async move {
        loop {
            let events = tokio::task::spawn_blocking({
                let k = Arc::clone(&ff_kernel);
                move || k.fanotify.read_events()
            })
            .await
            .unwrap_or_default();
            for event in events {
                if let Ok(payload) = bincode::serialize(&event) {
                    let envelope = BridgeEnvelope::new(MessageType::Event, payload);
                    if let Ok(msg) = envelope.to_bus_message() {
                        if let Ok(bytes) = msg.to_bytes() {
                            let mut framed = Vec::with_capacity(4 + bytes.len());
                            framed.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&bytes);
                            let _ = ff_tx.send(framed).await;
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    let pm_kernel = Arc::clone(&kernel);
    let pm_tx = event_tx.clone();
    let pm_handle = tokio::spawn(async move {
        loop {
            let events = tokio::task::spawn_blocking({
                let k = Arc::clone(&pm_kernel);
                move || k.procmon.read_events()
            })
            .await
            .unwrap_or_default();
            for event in events {
                if let Ok(payload) = bincode::serialize(&event) {
                    let envelope = BridgeEnvelope::new(MessageType::Event, payload);
                    if let Ok(msg) = envelope.to_bus_message() {
                        if let Ok(bytes) = msg.to_bytes() {
                            let mut framed = Vec::with_capacity(4 + bytes.len());
                            framed.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&bytes);
                            let _ = pm_tx.send(framed).await;
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });

    let bp_kernel = Arc::clone(&kernel);
    let bp_tx = event_tx;
    let bp_handle = tokio::spawn(async move {
        loop {
            let events = tokio::task::spawn_blocking({
                let k = Arc::clone(&bp_kernel);
                move || k.breakpoints.read_triggered()
            })
            .await
            .unwrap_or_default();
            for event in events {
                if let Ok(payload) = bincode::serialize(&event) {
                    let envelope = BridgeEnvelope::new(MessageType::Event, payload);
                    if let Ok(msg) = envelope.to_bus_message() {
                        if let Ok(bytes) = msg.to_bytes() {
                            let mut framed = Vec::with_capacity(4 + bytes.len());
                            framed.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&bytes);
                            let _ = bp_tx.send(framed).await;
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });

    let read_handle = tokio::spawn(read_relay(Arc::clone(&kernel)));
    let write_handle = tokio::spawn(write_relay(writer, event_rx));

    tokio::select! {
        _ = read_handle => {},
        _ = write_handle => {},
        _ = ff_handle => {},
        _ = pm_handle => {},
        _ = bp_handle => {},
        _ = tokio::signal::ctrl_c() => {
            info!("User agent shutting down");
        }
    }

    Ok(())
}

#[allow(dead_code)]
async fn read_relay(_kernel: Arc<KernelSubsystems>) {
    info!("Read relay active — waiting for breakpoint registration commands");
    tokio::time::sleep(Duration::from_secs(u64::MAX)).await;
}

async fn write_relay(
    mut writer: tokio::net::unix::OwnedWriteHalf,
    mut event_rx: mpsc::Receiver<Vec<u8>>,
) {
    let mut heartbeat_interval = tokio::time::interval(Duration::from_secs(5));

    loop {
        tokio::select! {
            _ = heartbeat_interval.tick() => {
                let heartbeat = Message::heartbeat(1);
                if let Ok(bytes) = heartbeat.to_bytes() {
                    let mut framed = Vec::with_capacity(4 + bytes.len());
                    framed.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                    framed.extend_from_slice(&bytes);
                    if writer.write_all(&framed).await.is_err() {
                        info!("Write relay ended (connection closed)");
                        return;
                    }
                }
            }
            Some(framed) = event_rx.recv() => {
                if writer.write_all(&framed).await.is_err() {
                    info!("Write relay ended (connection closed)");
                    return;
                }
            }
        }
    }
}
