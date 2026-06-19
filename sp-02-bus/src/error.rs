use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Error, Serialize, Deserialize)]
pub enum BusError {
    #[error("Bus already initialized")]
    AlreadyInitialized,

    #[error("Bus not initialized")]
    NotInitialized,

    #[error("Endpoint not found: {0}")]
    EndpointNotFound(u32),

    #[error("Endpoint already exists: {0}")]
    EndpointAlreadyExists(String),

    #[error("Invalid message: {0}")]
    InvalidMessage(String),

    #[error("Crypto error: {0}")]
    CryptoError(String),

    #[error("Connection error: {0}")]
    ConnectionError(String),

    #[error("Platform error: {0}")]
    PlatformError(String),

    #[error("Unsupported platform")]
    UnsupportedPlatform,

    #[error("Config error: {0}")]
    ConfigError(String),

    #[error("Serialization error")]
    SerializationError,

    #[error("I/O error: {0}")]
    IoError(String),

    #[error("Timeout")]
    Timeout,

    #[error("Bus is shutting down")]
    ShuttingDown,

    #[error("Buffer too small")]
    BufferTooSmall,

    #[error("Unauthorized")]
    Unauthorized,
}

impl From<std::io::Error> for BusError {
    fn from(e: std::io::Error) -> Self {
        BusError::IoError(e.to_string())
    }
}

impl From<bincode::Error> for BusError {
    fn from(_e: bincode::Error) -> Self {
        BusError::SerializationError
    }
}
