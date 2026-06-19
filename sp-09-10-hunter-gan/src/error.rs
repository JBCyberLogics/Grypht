use thiserror::Error;

impl From<pyo3::PyErr> for HunterError {
    fn from(e: pyo3::PyErr) -> Self {
        HunterError::PythonError(e.to_string())
    }
}

#[derive(Debug, Clone, Error)]
pub enum HunterError {
    #[error("YARA rule generation failed: {0}")]
    YaraGenerationFailed(String),
    #[error("Local scan failed: {0}")]
    LocalScanFailed(String),
    #[error("SIEM connection failed: {0}")]
    SiemConnectionFailed(String),
    #[error("SIEM query timed out: {0}")]
    SiemQueryTimeout(String),
    #[error("Report compilation failed: {0}")]
    ReportCompilationFailed(String),
    #[error("Remediation failed: {0}")]
    RemediationFailed(String),
    #[error("Hunt limit reached")]
    HuntLimitReached,
    #[error("GAN initialization failed: {0}")]
    GanInitFailed(String),
    #[error("GAN training failed: {0}")]
    GanTrainingFailed(String),
    #[error("GAN variant invalid: {0}")]
    GanVariantInvalid(String),
    #[error("GAN validation UVM failed: {0}")]
    GanValidationUvmFailed(String),
    #[error("Model export failed: {0}")]
    ModelExportFailed(String),
    #[error("Python error: {0}")]
    PythonError(String),
    #[error("Bus error: {0}")]
    BusError(String),
    #[error("Config error: {0}")]
    ConfigError(String),
}
