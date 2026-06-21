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
    #[error("Pattern not found: {0}")]
    PatternNotFound(String),
    #[error("Session not found: {0}")]
    SessionNotFound(u32),
    #[error("Canary deployment failed: {0}")]
    CanaryDeploymentFailed(String),
    #[error("Canary alert: {0}")]
    CanaryAlert(String),
    #[error("Bus disconnected")]
    BusDisconnected,
    #[error("Shutting down")]
    ShuttingDown,
    #[error("Unsupported platform")]
    UnsupportedPlatform,
}
