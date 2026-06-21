use clap::{Parser, Subcommand};
use tracing::level_filters::LevelFilter;

mod bus_client;
mod commands;
mod error;
mod output;

use bus_client::BusClient;
#[derive(Parser)]
#[command(name = "grypht-cli", about = "Grypht Cognitive Security CLI", version)]
struct Cli {
    #[arg(long, help = "Override SP-02 bus socket path")]
    bus_socket: Option<String>,

    #[arg(long, help = "Output in JSON format")]
    json: bool,

    #[arg(long, default_value = "10", help = "Request timeout in seconds")]
    timeout: u64,

    #[arg(long, help = "Enable verbose logging")]
    verbose: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Display live system protection status
    Status,
    /// List, show details, or export threats
    Threats {
        #[command(subcommand)]
        action: ThreatAction,
    },
    /// Control and monitor system sweeps
    Sweep {
        #[command(subcommand)]
        action: SweepAction,
    },
    /// View and control deception mesh
    Shield {
        #[command(subcommand)]
        action: ShieldAction,
    },
    /// View and control mutation engine
    Mutation {
        #[command(subcommand)]
        action: MutationAction,
    },
    /// View and control predictive GAN engine
    Gan {
        #[command(subcommand)]
        action: GanAction,
    },
    /// Read and write configuration
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Pause protection
    Pause {
        #[arg(long, default_value = "60", help = "Duration in minutes (0 = until restart)")]
        duration: u32,
    },
    /// Resume protection
    Resume,
    /// Export diagnostic bundle
    Diagnostics {
        #[arg(long, default_value = "grypht_diagnostics.zip", help = "Output path")]
        output: String,
    },
    /// List registered bus endpoints
    Endpoints,
    /// Check for and install updates
    Updates {
        #[command(subcommand)]
        action: UpdateAction,
    },
}

#[derive(Subcommand)]
enum ThreatAction {
    List {
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        severity: Option<String>,
        #[arg(long)]
        hours: Option<u32>,
    },
    Show {
        threat_id: String,
    },
    Export {
        threat_id: String,
        #[arg(long)]
        output: String,
        #[arg(long, default_value = "json")]
        format: String,
    },
}

#[derive(Subcommand)]
enum SweepAction {
    Start {
        #[arg(long, help = "Full system sweep")]
        full: bool,
    },
    Stop,
    Status,
}

#[derive(Subcommand)]
enum ShieldAction {
    Status,
    Rotate,
}

#[derive(Subcommand)]
enum MutationAction {
    Status,
    Force,
}

#[derive(Subcommand)]
enum GanAction {
    Status,
    Start,
}

#[derive(Subcommand)]
enum ConfigAction {
    Get {
        key: String,
    },
    Set {
        key: String,
        value: String,
    },
}

#[derive(Subcommand)]
enum UpdateAction {
    Check,
    Install,
}

fn default_socket_path() -> String {
    #[cfg(unix)]
    {
        std::env::var("GRYPHT_BUS_SOCKET")
            .unwrap_or_else(|_| "/tmp/grypht_orchestrator.sock".to_string())
    }
    #[cfg(windows)]
    {
        std::env::var("GRYPHT_BUS_SOCKET")
            .unwrap_or_else(|_| r"\\.\pipe\grypht_bus".to_string())
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    if cli.verbose {
        tracing_subscriber::fmt()
            .with_max_level(LevelFilter::DEBUG)
            .with_target(false)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_max_level(LevelFilter::WARN)
            .with_target(false)
            .init();
    }

    let socket_path = cli.bus_socket.unwrap_or_else(default_socket_path);
    let json_mode = cli.json;

    let mut client = BusClient::new(&socket_path, cli.timeout);

    if let Err(e) = client.connect().await {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }

    let result = match cli.command {
        Some(Commands::Status) => commands::status::handle_status(&mut client, json_mode).await,
        Some(Commands::Threats { action }) => match action {
            ThreatAction::List { limit, severity, hours } => {
                commands::threats::handle_threats_list(&mut client, limit, severity, hours, json_mode).await
            }
            ThreatAction::Show { threat_id } => {
                commands::threats::handle_threats_show(&mut client, &threat_id, json_mode).await
            }
            ThreatAction::Export { threat_id, output, format } => {
                commands::threats::handle_threats_export(&mut client, &threat_id, &output, &format).await
            }
        },
        Some(Commands::Sweep { action }) => match action {
            SweepAction::Start { full } => commands::sweep::handle_sweep_start(&mut client, full).await,
            SweepAction::Stop => commands::sweep::handle_sweep_stop(&mut client).await,
            SweepAction::Status => commands::sweep::handle_sweep_status(&mut client, json_mode).await,
        },
        Some(Commands::Shield { action }) => match action {
            ShieldAction::Status => commands::shield::handle_shield_status(&mut client, json_mode).await,
            ShieldAction::Rotate => commands::shield::handle_shield_rotate(&mut client).await,
        },
        Some(Commands::Mutation { action }) => match action {
            MutationAction::Status => commands::mutation::handle_mutation_status(&mut client, json_mode).await,
            MutationAction::Force => commands::mutation::handle_mutation_force(&mut client).await,
        },
        Some(Commands::Gan { action }) => match action {
            GanAction::Status => commands::gan::handle_gan_status(&mut client, json_mode).await,
            GanAction::Start => commands::gan::handle_gan_start(&mut client).await,
        },
        Some(Commands::Config { action }) => match action {
            ConfigAction::Get { key } => commands::config::handle_config_get(&mut client, &key, json_mode).await,
            ConfigAction::Set { key, value } => commands::config::handle_config_set(&mut client, &key, &value).await,
        },
        Some(Commands::Pause { duration }) => {
            commands::protection::handle_protection_pause(&mut client, duration).await
        }
        Some(Commands::Resume) => commands::protection::handle_protection_resume(&mut client).await,
        Some(Commands::Diagnostics { output }) => {
            commands::diagnostics::handle_diagnostics(&mut client, &output).await
        }
        Some(Commands::Endpoints) => commands::endpoints::handle_endpoints(&mut client, json_mode).await,
        Some(Commands::Updates { action }) => match action {
            UpdateAction::Check => commands::updates::handle_updates_check(&mut client, json_mode).await,
            UpdateAction::Install => commands::updates::handle_updates_install(&mut client).await,
        },
        None => commands::status::handle_status(&mut client, json_mode).await,
    };

    client.disconnect().await;

    if let Err(e) = result {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}
