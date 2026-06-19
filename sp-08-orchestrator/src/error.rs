use thiserror::Error;

#[derive(Debug, Clone, Error)]
pub enum OrchestratorError {
    #[error("Fusion failed: {0}")]
    FusionFailed(String),
    #[error("Component unreachable: {0}")]
    ComponentUnreachable(u32),
    #[error("State corrupted: {0}")]
    StateCorrupted(String),
    #[error("Decision timeout: {0}")]
    DecisionTimeout(u32),
    #[error("Containment failed: {0}")]
    ContainmentFailed(String),
    #[error("Event queue full")]
    EventQueueFull,
    #[error("Bus disconnected")]
    BusDisconnected,
    #[error("Invalid event: {0}")]
    InvalidEvent(String),
    #[error("Config error: {0}")]
    ConfigError(String),
}
