use thiserror::Error;

#[derive(Debug, Clone, Error)]
pub enum CoreError {
    #[error("Core not initialized")]
    NotInitialized,

    #[error("Core already initialized")]
    AlreadyInitialized,

    #[error("Invalid configuration")]
    ConfigInvalid,

    #[error("File filter failed: {0}")]
    FileFilterFailed(String),

    #[error("Process monitor failed: {0}")]
    ProcessMonitorFailed(String),

    #[error("Breakpoint failed: {0}")]
    BreakpointFailed(String),

    #[error("IPC channel failed: {0}")]
    IpcChannelFailed(String),

    #[error("Integrity check failed: {0}")]
    IntegrityCheckFailed(String),

    #[error("TPM unavailable")]
    TpmUnavailable,

    #[error("Event queue full")]
    EventQueueFull,

    #[error("Serialization failed")]
    SerializationFailed,

    #[error("Shutting down")]
    ShuttingDown,

    #[error("Lifecycle error: {0}")]
    LifecycleError(String),
}
