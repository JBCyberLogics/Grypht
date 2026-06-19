pub mod config;
pub mod error;
pub mod monitor;
pub mod profiler;
pub mod detector;
pub mod bus_client;

pub use config::BehavioralConfig;
pub use error::BehavioralError;
pub use monitor::SyscallTracker;
pub use monitor::ProcessMonitor;
pub use monitor::MonitorHandle;
pub use profiler::BehavioralProfile;
pub use profiler::Profiler;
pub use detector::AnomalyScorer;
pub use bus_client::BehavioralBusClient;
