use thiserror::Error;

#[derive(Debug, Clone, Error)]
pub enum StaticAIError {
    #[error("Model load failed: {0}")]
    ModelLoadFailed(String),
    #[error("Inference failed: {0}")]
    InferenceFailed(String),
    #[error("Feature extraction failed: {0}")]
    FeatureExtractionFailed(String),
    #[error("File read failed: {0}")]
    FileReadFailed(String),
    #[error("Unsupported file format")]
    UnsupportedFormat,
    #[error("File too large: {0} bytes (max {1})")]
    FileTooLarge(u64, u64),
    #[error("Cache error: {0}")]
    CacheError(String),
    #[error("Bus disconnected")]
    BusDisconnected,
    #[error("Shutting down")]
    ShuttingDown,
    #[error("Config invalid: {0}")]
    ConfigInvalid(String),
    #[error("ONNX runtime not found")]
    OnnxRuntimeNotFound,
}
