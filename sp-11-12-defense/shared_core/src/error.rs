use thiserror::Error;

#[derive(Debug, Error)]
pub enum DefenseError {
    #[error("Configuration error: {0}")]
    ConfigInvalid(String),

    #[error("Bus error: {0}")]
    BusError(#[from] Box<dyn std::error::Error + Send + Sync>),
}

impl From<String> for DefenseError {
    fn from(s: String) -> Self {
        DefenseError::ConfigInvalid(s)
    }
}
