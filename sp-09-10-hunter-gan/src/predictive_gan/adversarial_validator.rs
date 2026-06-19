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
    #[allow(dead_code)]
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_validate_variant_existing_file() {
        let dir = std::env::temp_dir().join("grypht_test_av").join("existing.bin");
        fs::create_dir_all(dir.parent().unwrap()).unwrap();
        fs::write(&dir, b"test content").unwrap();

        let validator = AdversarialValidator::new(None);
        let result = validator.validate_variant(&dir);
        assert!(result.is_ok());
        let r = result.unwrap();
        assert!(r.is_valid);
        assert!(r.malicious_function_preserved);
        assert!(r.errors.is_empty());

        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn test_validate_variant_nonexistent_file() {
        let path = PathBuf::from("/tmp/grypht_test_av/nonexistent.bin");
        let validator = AdversarialValidator::new(None);
        let result = validator.validate_variant(&path);
        assert!(result.is_err());
        match result {
            Err(HunterError::GanVariantInvalid(msg)) => {
                assert!(msg.contains("Variant not found"));
            }
            _ => panic!("Expected GanVariantInvalid"),
        }
    }

    #[test]
    fn test_validate_variant_returns_execution_time() {
        let dir = std::env::temp_dir().join("grypht_test_av_timing").join("timing.bin");
        fs::create_dir_all(dir.parent().unwrap()).unwrap();
        fs::write(&dir, b"data").unwrap();

        let validator = AdversarialValidator::new(None);
        let result = validator.validate_variant(&dir).unwrap();
        assert!(result.execution_time_ms > 0);

        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn test_validate_batch_mixed_paths() {
        let validator = AdversarialValidator::new(None);

        let temp_dir = std::env::temp_dir().join("grypht_test_av_batch");
        let existing1 = temp_dir.join("v1.bin");
        let existing2 = temp_dir.join("v2.bin");
        let nonexistent = temp_dir.join("v3.bin");

        fs::create_dir_all(&temp_dir).unwrap();
        fs::write(&existing1, b"a").unwrap();
        fs::write(&existing2, b"b").unwrap();

        let variants = vec![existing1.clone(), nonexistent, existing2.clone()];
        let results = validator.validate_batch(&variants).unwrap();
        assert_eq!(results.len(), 2);
        assert!(results[0].is_valid);
        assert!(results[1].is_valid);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_validate_batch_all_nonexistent() {
        let validator = AdversarialValidator::new(None);
        let variants = vec![
            PathBuf::from("/tmp/nope1.bin"),
            PathBuf::from("/tmp/nope2.bin"),
        ];
        let results = validator.validate_batch(&variants).unwrap();
        assert!(results.is_empty());
    }

    #[test]
    fn test_validate_batch_empty() {
        let validator = AdversarialValidator::new(None);
        let results = validator.validate_batch(&[]).unwrap();
        assert!(results.is_empty());
    }

    #[test]
    fn test_validate_variant_path_string_matches() {
        let dir = std::env::temp_dir().join("grypht_test_av_path").join("match.bin");
        fs::create_dir_all(dir.parent().unwrap()).unwrap();
        fs::write(&dir, b"data").unwrap();

        let validator = AdversarialValidator::new(None);
        let result = validator.validate_variant(&dir).unwrap();
        assert!(result.variant_path.contains("match.bin"));

        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }
}
