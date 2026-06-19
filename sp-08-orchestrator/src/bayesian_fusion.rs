use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FusionResult {
    pub fused_score: f64,
    pub static_ai_score: f64,
    pub esca_score: f64,
    pub behavioral_score: f64,
    pub canary_triggered: bool,
    pub prior_used: f64,
    pub confidence: f64,
    pub timestamp: DateTime<Utc>,
}

pub struct BayesianFusion {
    prior: RwLock<f64>,
}

impl BayesianFusion {
    pub fn new(prior: f64) -> Self {
        BayesianFusion {
            prior: RwLock::new(prior.clamp(0.001, 0.999)),
        }
    }

    pub fn fuse(
        &self,
        static_ai_score: f64,
        esca_score: f64,
        behavioral_score: f64,
        canary_triggered: bool,
    ) -> FusionResult {
        let prior = *self.prior.read();

        if canary_triggered {
            return FusionResult {
                fused_score: 1.0,
                static_ai_score,
                esca_score,
                behavioral_score,
                canary_triggered: true,
                prior_used: prior,
                confidence: 1.0,
                timestamp: Utc::now(),
            };
        }

        let s1 = static_ai_score.clamp(0.0, 1.0);
        let s2 = esca_score.clamp(0.0, 1.0);
        let s3 = behavioral_score.clamp(0.0, 1.0);

        let likelihood = s1 * s2 * s3;
        let evidence = likelihood * prior + (1.0 - prior) * (1.0 - s1) * (1.0 - s2) * (1.0 - s3);

        let fused_score = if evidence.abs() < f64::EPSILON {
            prior
        } else {
            (likelihood * prior) / evidence
        };

        let fused_clamped = fused_score.clamp(0.0, 1.0);
        let confidence = if fused_clamped > 0.5 {
            fused_clamped
        } else {
            1.0 - fused_clamped
        };

        FusionResult {
            fused_score: fused_clamped,
            static_ai_score: s1,
            esca_score: s2,
            behavioral_score: s3,
            canary_triggered: false,
            prior_used: prior,
            confidence,
            timestamp: Utc::now(),
        }
    }

    pub fn set_prior(&self, prior: f64) {
        *self.prior.write() = prior.clamp(0.001, 0.999);
    }

    pub fn get_prior(&self) -> f64 {
        *self.prior.read()
    }
}
