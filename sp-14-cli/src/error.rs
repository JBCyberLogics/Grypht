use thiserror::Error;

#[derive(Debug, Error)]
#[allow(dead_code)]
pub enum CliError {
    #[error("Bus connection failed: {0}")]
    BusConnectionFailed(String),

    #[error("Disconnected from bus")]
    BusDisconnected,

    #[error("Request timed out after {0}s")]
    RequestTimeout(u64),

    #[error("Invalid response from bus: {0}")]
    InvalidResponse(String),

    #[error("Command failed: {0}")]
    CommandFailed(String),

    #[error("Export failed: {0}")]
    ExportFailed(String),

    #[error("Configuration key not found: {0}")]
    ConfigKeyNotFound(String),

    #[error("Invalid arguments: {0}")]
    InvalidArgs(String),

    #[error(transparent)]
    IoError(#[from] std::io::Error),

    #[error(transparent)]
    SerializationError(#[from] serde_json::Error),
}
