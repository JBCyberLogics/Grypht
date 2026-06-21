use std::collections::HashMap;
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
use grypht_core::core::event_types::{CommandType, DriverCommand};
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

    let (reader, writer) = stream.into_split();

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

    let read_handle = tokio::spawn(read_relay(reader, Arc::clone(&kernel)));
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

struct CanaryTracker {
    mappings: HashMap<String, memmap2::Mmap>,
    kernel: Arc<KernelSubsystems>,
}

impl CanaryTracker {
    fn new(kernel: Arc<KernelSubsystems>) -> Self {
        CanaryTracker {
            mappings: HashMap::new(),
            kernel,
        }
    }

    fn register_paths(&mut self, paths: &[String]) -> Result<(), String> {
        let mut addresses = Vec::new();
        for path in paths {
            if self.mappings.contains_key(path) {
                continue;
            }
            let file = std::fs::File::open(path)
                .map_err(|e| format!("open {}: {}", path, e))?;
            let mmap = unsafe { memmap2::Mmap::map(&file) }
                .map_err(|e| format!("mmap {}: {}", path, e))?;
            let addr = mmap.as_ptr() as u64;
            if addr != 0 {
                addresses.push(addr);
                self.mappings.insert(path.clone(), mmap);
                info!("Mapped canary {} at 0x{:x}", path, addr);
            }
        }
        if !addresses.is_empty() {
            self.kernel
                .breakpoints
                .set_breakpoints(&addresses)
                .map_err(|e| format!("set_breakpoints: {}", e))?;
        }
        Ok(())
    }

    fn remove(&mut self, path: &str) {
        self.mappings.remove(path);
    }

    fn remove_all(&mut self) {
        let addresses: Vec<u64> = self
            .mappings
            .values()
            .map(|m| m.as_ptr() as u64)
            .collect();
        let _ = self.kernel.breakpoints.remove_breakpoints(&addresses);
        self.mappings.clear();
    }
}

async fn read_relay(
    mut reader: tokio::net::unix::OwnedReadHalf,
    kernel: Arc<KernelSubsystems>,
) {
    use tokio::io::AsyncReadExt;

    info!("Read relay active — listening for commands");
    let mut canary_tracker = CanaryTracker::new(kernel);
    let mut len_buf = [0u8; 4];

    loop {
        match reader.read_exact(&mut len_buf).await {
            Ok(_) => {
                let len = u32::from_be_bytes(len_buf) as usize;
                let mut payload = vec![0u8; len];
                if reader.read_exact(&mut payload).await.is_err() {
                    info!("Read relay: connection closed");
                    return;
                }

                // Try JSON commands first (from Phase 4 daemon)
                if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&payload) {
                    if let Some(cmd) = json.get("command").and_then(|c| c.as_str()) {
                        match cmd {
                            "register_canary_breakpoints" => {
                                if let Some(paths) = json.get("paths").and_then(|p| p.as_array()) {
                                    let paths: Vec<String> = paths
                                        .iter()
                                        .filter_map(|v| v.as_str().map(String::from))
                                        .collect();
                                    if paths.is_empty() {
                                        error!("register_canary_breakpoints: no paths provided");
                                    } else if let Err(e) = canary_tracker.register_paths(&paths) {
                                        error!("Canary registration failed: {}", e);
                                    } else {
                                        info!(
                                            "Registered {} canary breakpoints",
                                            paths.len()
                                        );
                                    }
                                }
                            }
                            "remove_canary_breakpoints" => {
                                if let Some(paths) = json.get("paths").and_then(|p| p.as_array()) {
                                    for path in paths.iter().filter_map(|v| v.as_str()) {
                                        canary_tracker.remove(path);
                                    }
                                    info!("Removed specified canary breakpoints");
                                }
                            }
                            _ => error!("Unknown JSON command: {}", cmd),
                        }
                        continue;
                    }
                }

                // Try typed DriverCommand via bincode
                if let Ok(cmd) = bincode::deserialize::<DriverCommand>(&payload) {
                    dispatch_command(cmd, &mut canary_tracker);
                }
            }
            Err(e) => {
                error!("Read relay error: {}", e);
                return;
            }
        }
    }
}

fn dispatch_command(cmd: DriverCommand, tracker: &mut CanaryTracker) {
    match cmd.command_type {
        CommandType::SetBreakpoints => {
            if let Ok(addrs) = bincode::deserialize::<Vec<u64>>(&cmd.payload) {
                info!("Setting {} breakpoints via command", addrs.len());
                if let Err(e) = tracker.kernel.breakpoints.set_breakpoints(&addrs) {
                    error!("Failed to set breakpoints: {}", e);
                }
            }
        }
        CommandType::AddCanary => {
            if let Ok(paths) = bincode::deserialize::<Vec<String>>(&cmd.payload) {
                info!("Adding {} canaries via command", paths.len());
                if let Err(e) = tracker.register_paths(&paths) {
                    error!("Failed to register canaries: {}", e);
                }
            }
        }
        CommandType::RemoveCanary => {
            if let Ok(paths) = bincode::deserialize::<Vec<String>>(&cmd.payload) {
                for path in &paths {
                    tracker.remove(path);
                }
                info!("Removed {} canaries via command", paths.len());
            }
        }
        CommandType::RotateBreakpoints => {
            info!("Rotating all breakpoints");
            tracker.remove_all();
        }
        CommandType::SuspendMonitoring => {
            info!("Suspend monitoring command received");
        }
        CommandType::ResumeMonitoring => {
            info!("Resume monitoring command received");
        }
        CommandType::Shutdown => {
            info!("Shutdown command received — exiting");
            std::process::exit(0);
        }
    }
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
