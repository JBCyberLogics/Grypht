use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::HunterError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionTestResult {
    pub variant_path: String,
    pub static_ai_score: f64,
    pub esca_score: f64,
    pub behavioral_score: f64,
    pub detected: bool,
    pub detection_method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GapRecord {
    pub timestamp: i64,
    pub variant_path: String,
    pub evasion_type: String,
    pub detection_scores: DetectionTestResult,
    pub retraining_triggered: bool,
}

pub struct GapReporter {
    gap_history: std::sync::Mutex<Vec<GapRecord>>,
}

impl Default for GapReporter {
    fn default() -> Self {
        Self::new()
    }
}

impl GapReporter {
    pub fn new() -> Self {
        GapReporter {
            gap_history: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub fn report_gap(
        &self,
        variant_path: &PathBuf,
        detection_results: &DetectionTestResult,
    ) -> Result<(), HunterError> {
        let record = GapRecord {
            timestamp: chrono::Utc::now().timestamp(),
            variant_path: variant_path.to_string_lossy().to_string(),
            evasion_type: if !detection_results.detected {
                "undetected"
            } else {
                "partial"
            }
            .into(),
            detection_scores: detection_results.clone(),
            retraining_triggered: !detection_results.detected,
        };

        let mut history = self.gap_history.lock().unwrap();
        history.push(record);
        Ok(())
    }

    pub fn trigger_retraining(&self, _gap_samples: &[PathBuf]) -> Result<(), HunterError> {
        Ok(())
    }

    pub fn get_gap_history(&self) -> Vec<GapRecord> {
        self.gap_history.lock().unwrap().clone()
    }
}
