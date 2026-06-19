use thiserror::Error;

#[derive(Debug, Clone, Error)]
pub enum UvmError {
    #[error("VM creation failed: {0}")]
    VmCreationFailed(String),

    #[error("VM start failed: {0}")]
    VmStartFailed(String),

    #[error("VM stop failed: {0}")]
    VmStopFailed(String),

    #[error("Snapshot failed: {0}")]
    SnapshotFailed(String),

    #[error("Restore failed: {0}")]
    RestoreFailed(String),

    #[error("Sandbox init failed: {0}")]
    SandboxInitFailed(String),

    #[error("Execution timeout")]
    ExecutionTimeout,

    #[error("Config invalid: {0}")]
    ConfigInvalid(String),

    #[error("File read failed: {0}")]
    FileReadFailed(String),

    #[error("Bus disconnected")]
    BusDisconnected,

    #[error("Shutting down")]
    ShuttingDown,

    #[error("Resource exhausted: {0}")]
    ResourceExhausted(String),

    #[error("Unsupported platform")]
    UnsupportedPlatform,

    #[error("Invalid file path: {0}")]
    InvalidFilePath(String),
}
