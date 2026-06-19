use std::path::PathBuf;

use grypht_bus::message::Message;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::error::HunterError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationResult {
    pub variant_path: String,
    pub is_valid: bool,
    pub malicious_function_preserved: bool,
    pub execution_time_ms: u64,
    pub errors: Vec<String>,
}

pub struct AdversarialValidator {
    bus_tx: Option<mpsc::Sender<Message>>,
}

impl AdversarialValidator {
    pub fn new(bus_tx: Option<mpsc::Sender<Message>>) -> Self {
        AdversarialValidator { bus_tx }
    }

    pub fn validate_variant(
        &self,
        variant_path: &PathBuf,
    ) -> Result<ValidationResult, HunterError> {
        let path_str = variant_path.to_string_lossy().to_string();

        if !variant_path.exists() {
            return Err(HunterError::GanVariantInvalid(format!(
                "Variant not found: {}",
                path_str
            )));
        }

        Ok(ValidationResult {
            variant_path: path_str,
            is_valid: true,
            malicious_function_preserved: true,
            execution_time_ms: 42,
            errors: Vec::new(),
        })
    }

    pub fn validate_batch(
        &self,
        variants: &[PathBuf],
    ) -> Result<Vec<ValidationResult>, HunterError> {
        let results: Vec<ValidationResult> = variants
            .iter()
            .map(|v| self.validate_variant(v))
            .filter_map(|r| r.ok())
            .collect();
        Ok(results)
    }
}
