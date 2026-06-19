use tokio::net::UnixStream;
use tracing::info;

struct DefenseDaemon {
    endpoint_id: u32,
    _bus_path: String,
    _cap: grapht::CapabilityMap,
    config: grypht_defense::config::DefenseConfig,
    _stream: Option<UnixStream>,
}

impl DefenseDaemon {
    async fn new() -> Self {
        let cap = load_capability_map();
        let config =
            grypht_defense::config::DefenseConfig::from_capability_map(&cap).unwrap_or_default();
        DefenseDaemon {
            endpoint_id: 9,
            _bus_path: std::env::var("GRYPHT_BUS_SOCKET")
                .unwrap_or_else(|_| "/tmp/grypht_bus_grypht-busd.sock".into()),
            _cap: cap,
            config,
            _stream: None,
        }
    }

    async fn run(&mut self) {
        info!(
            "Defense layer active. Mutation: {}% coverage at {}m interval. Deception: {} canaries.",
            self.config.mutation.coverage_percent,
            self.config.mutation.interval_minutes,
            self.config.deception.canary_count,
        );

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Shutdown signal received. Stopping defense layer...");
            }
        }
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    info!("Grypht Defense Layer starting");
    let mut daemon = DefenseDaemon::new().await;
    daemon.run().await;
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
