use thiserror::Error;

#[derive(Debug, Clone, Error)]
pub enum EscaError {
    #[error("Signal acquisition failed: {0}")]
    SignalAcquisitionFailed(String),
    #[error("FFT processing failed: {0}")]
    FFTProcessingFailed(String),
    #[error("Statistical test failed: {0}")]
    StatisticalTestFailed(String),
    #[error("Pattern detection failed: {0}")]
    PatternDetectionFailed(String),
    #[error("Config invalid: {0}")]
    ConfigInvalid(String),
    #[error("File read failed: {0}")]
    FileReadFailed(String),
    #[error("Bus disconnected")]
    BusDisconnected,
    #[error("Shutting down")]
    ShuttingDown,
    #[error("Unsupported platform")]
    UnsupportedPlatform,
}
