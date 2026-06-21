use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ort::session::Session;
use tracing::{info, warn};

use super::EscaThreat;
use crate::error::EscaError;

pub struct CnnClassifier {
    session: Mutex<Option<Session>>,
    model_path: PathBuf,
    signal_length: usize,
}

impl CnnClassifier {
    pub fn new(model_path: &Path, signal_length: usize) -> Self {
        let session = match Self::load_model(model_path) {
            Ok(s) => {
                info!("CNN model loaded from {}", model_path.display());
                Some(s)
            }
            Err(e) => {
                warn!("CNN model not loaded ({}): falling back to rule-based", e);
                None
            }
        };

        CnnClassifier {
            session: Mutex::new(session),
            model_path: model_path.to_path_buf(),
            signal_length,
        }
    }

    fn load_model(path: &Path) -> Result<Session, EscaError> {
        if !path.exists() {
            return Err(EscaError::ConfigInvalid(format!(
                "Model not found: {}",
                path.display()
            )));
        }
        Session::builder()
            .map_err(|e| EscaError::ConfigInvalid(format!("Session builder: {}", e)))?
            .commit_from_file(path)
            .map_err(|e| EscaError::ConfigInvalid(format!("Load model: {}", e)))
    }

    pub fn is_available(&self) -> bool {
        self.session.lock().unwrap().is_some()
    }

    pub fn model_path(&self) -> &Path {
        &self.model_path
    }

    pub fn predict(&self, samples: &[f32]) -> Result<(f32, EscaThreat), EscaError> {
        let mut guard = self
            .session
            .lock()
            .map_err(|e| EscaError::PatternDetectionFailed(format!("Lock: {}", e)))?;
        let session = guard
            .as_mut()
            .ok_or_else(|| EscaError::ConfigInvalid("CNN model not loaded".into()))?;

        let len = samples.len().min(self.signal_length);
        let mut padded = vec![0.0f32; self.signal_length];
        padded[..len].copy_from_slice(&samples[..len]);

        let input = ort::value::Value::from_array((
            [1_usize, 1, 1, self.signal_length],
            padded,
        ))
        .map_err(|e| EscaError::PatternDetectionFailed(format!("Tensor creation: {}", e)))?;

        let outputs = session
            .run(ort::inputs!["input" => input])
            .map_err(|e| EscaError::PatternDetectionFailed(format!("Inference: {}", e)))?;

        let output = outputs["output"]
            .try_extract_array::<f32>()
            .map_err(|e| EscaError::PatternDetectionFailed(format!("Extract output: {}", e)))?;

        let score = output[[0, 0]];
        let clamped = score.clamp(0.0, 1.0);
        let threat = Self::score_to_threat(clamped);

        Ok((clamped, threat))
    }

    fn score_to_threat(score: f32) -> EscaThreat {
        if score >= 0.85 {
            EscaThreat::Attack
        } else if score >= 0.6 {
            EscaThreat::LikelyAttack
        } else if score >= 0.3 {
            EscaThreat::Suspicious
        } else {
            EscaThreat::Benign
        }
    }
}
