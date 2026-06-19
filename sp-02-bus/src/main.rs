use std::env;
use std::path::Path;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

struct Args {
    config_path: String,
    _socket_path: Option<String>,
    log_level: String,
}

fn parse_args() -> Args {
    let args: Vec<String> = env::args().collect();
    let mut config_path = String::new();
    let mut _socket_path = None;
    let mut log_level = "info".to_string();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                config_path = args[i + 1].clone();
                i += 2;
            }
            "--socket" if i + 1 < args.len() => {
                _socket_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--log-level" if i + 1 < args.len() => {
                log_level = args[i + 1].clone();
                i += 2;
            }
            "--foreground" => {
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    Args {
        config_path,
        _socket_path,
        log_level,
    }
}

fn resolve_cap_path(cfg: &str) -> String {
    if !cfg.is_empty() && Path::new(cfg).exists() {
        return cfg.to_string();
    }

    let defaults = [
        "/var/lib/grypht/capability_map.json",
        "capability_map.json",
    ];

    for p in &defaults {
        if Path::new(p).exists() {
            return p.to_string();
        }
    }

    if !cfg.is_empty() {
        return cfg.to_string();
    }

    defaults[0].to_string()
}

#[tokio::main]
async fn main() {
    let args = parse_args();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new(&args.log_level)),
        )
        .json()
        .init();

    let cap_path = resolve_cap_path(&args.config_path);
    let cap_json = match std::fs::read_to_string(&cap_path) {
        Ok(s) => s,
        Err(e) => {
            warn!(
                "Capability map not found at {}: {}. Using conservative defaults.",
                cap_path, e
            );
            String::new()
        }
    };

    let config = if cap_json.is_empty() {
        let default_cap = serde_json::json!({
            "cpu_core_count": 4,
            "ram_total_gb": 8.0,
            "metadata": { "probe_id": "degraded-mode" },
            "cpu": { "features": [] },
            "tpm": { "present": false, "version": null },
            "operating_system": { "name": std::env::consts::OS }
        });
        match grypht_bus::BusConfig::from_capability_map(&default_cap.to_string()) {
            Ok(cfg) => cfg,
            Err(e) => {
                error!("Failed to create default config: {}", e);
                std::process::exit(1);
            }
        }
    } else {
        match grypht_bus::BusConfig::from_capability_map(&cap_json) {
            Ok(cfg) => cfg,
            Err(e) => {
                error!("Failed to parse capability map: {}", e);
                std::process::exit(1);
            }
        }
    };

    info!(
        "Starting Grypht Bus (node: {}, platform: {})",
        config.node_identity, config.platform
    );

    let bus = match grypht_bus::BusCore::new(config) {
        Ok(b) => b,
        Err(e) => {
            error!("Failed to create bus: {}", e);
            std::process::exit(1);
        }
    };

    if let Err(e) = bus.initialize().await {
        error!("Failed to initialize bus: {}", e);
        std::process::exit(1);
    }

    info!(
        "Bus initialized. Registered {} endpoints.",
        bus.health_check().endpoints_registered
    );

    if let Err(e) = bus.start_ipc().await {
        error!("IPC server failed: {}", e);
    }

    match tokio::signal::ctrl_c().await {
        Ok(()) => {
            info!("Received shutdown signal, shutting down bus...");
            if let Err(e) = bus.shutdown().await {
                error!("Error during shutdown: {}", e);
            }
            info!("Bus shutdown complete.");
        }
        Err(e) => {
            error!("Failed to listen for shutdown signal: {}", e);
        }
    }
}
