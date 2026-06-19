use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::bayesian_fusion::FusionResult;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Verdict {
    Critical { reason: String },
    High { reason: String },
    Medium { reason: String },
    Benign,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Thresholds {
    pub critical: f64,
    pub high: f64,
    pub medium: f64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            critical: 0.92,
            high: 0.75,
            medium: 0.50,
        }
    }
}

pub struct VerdictEngine {
    thresholds: RwLock<Thresholds>,
}

impl VerdictEngine {
    pub fn new(thresholds: Thresholds) -> Self {
        VerdictEngine {
            thresholds: RwLock::new(thresholds),
        }
    }

    pub fn evaluate(&self, fusion: FusionResult, _uvm_id: Uuid) -> Verdict {
        let t = self.thresholds.read();
        let score = fusion.fused_score;

        if score >= t.critical {
            return Verdict::Critical {
                reason: format!(
                    "Fused score {:.4} exceeds critical threshold {:.2}; ",
                    score, t.critical
                ),
            };
        }

        if score >= t.high {
            return Verdict::High {
                reason: format!(
                    "Fused score {:.4} exceeds high threshold {:.2}; ",
                    score, t.high
                ),
            };
        }

        if score >= t.medium {
            return Verdict::Medium {
                reason: format!(
                    "Fused score {:.4} exceeds medium threshold {:.2}; ",
                    score, t.medium
                ),
            };
        }

        Verdict::Benign
    }

    pub fn update_thresholds(&self, thresholds: Thresholds) {
        *self.thresholds.write() = thresholds;
    }

    pub fn get_thresholds(&self) -> Thresholds {
        self.thresholds.read().clone()
    }
}
