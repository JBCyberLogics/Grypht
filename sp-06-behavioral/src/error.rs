use thiserror::Error;

#[derive(Debug, Clone, Error)]
pub enum BehavioralError {
    #[error("Monitor initialization failed: {0}")]
    MonitorInitFailed(String),
    #[error("Syscall tracking failed: {0}")]
    SyscallTrackingFailed(String),
    #[error("Profile build failed: {0}")]
    ProfileBuildFailed(String),
    #[error("Anomaly detection failed: {0}")]
    AnomalyDetectionFailed(String),
    #[error("Config invalid: {0}")]
    ConfigInvalid(String),
    #[error("Process not found: {0}")]
    ProcessNotFound(u32),
    #[error("Bus disconnected")]
    BusDisconnected,
    #[error("Shutting down")]
    ShuttingDown,
    #[error("Unsupported platform")]
    UnsupportedPlatform,
}
