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

#[cfg(test)]
mod tests {
    use super::*;

    fn approx_eq(a: f64, b: f64, epsilon: f64) -> bool {
        (a - b).abs() < epsilon
    }

    #[test]
    fn test_fuse_all_zero() {
        let fusion = BayesianFusion::new(0.001);
        let result = fusion.fuse(0.0, 0.0, 0.0, false);
        assert!(approx_eq(result.fused_score, 0.0, 1e-6));
        assert!(!result.canary_triggered);
    }

    #[test]
    fn test_fuse_all_max() {
        let fusion = BayesianFusion::new(0.001);
        let result = fusion.fuse(1.0, 1.0, 1.0, false);
        assert!(approx_eq(result.fused_score, 1.0, 1e-6));
        assert!(approx_eq(result.confidence, 1.0, 1e-6));
        assert!(!result.canary_triggered);
    }

    #[test]
    fn test_fuse_canary_triggered() {
        let fusion = BayesianFusion::new(0.001);
        let result = fusion.fuse(0.0, 0.0, 0.0, true);
        assert!(approx_eq(result.fused_score, 1.0, 1e-6));
        assert!(approx_eq(result.confidence, 1.0, 1e-6));
        assert!(result.canary_triggered);
    }

    #[test]
    fn test_fuse_canary_triggered_ignores_scores() {
        let fusion = BayesianFusion::new(0.001);
        let result = fusion.fuse(0.1, 0.2, 0.3, true);
        assert!(approx_eq(result.fused_score, 1.0, 1e-6));
        assert_eq!(result.static_ai_score, 0.1);
        assert_eq!(result.esca_score, 0.2);
        assert_eq!(result.behavioral_score, 0.3);
    }

    #[test]
    fn test_fuse_mixed_scores_posterior_not_exceed_prior_with_weak_evidence() {
        let fusion = BayesianFusion::new(0.001);
        let result = fusion.fuse(0.9, 0.5, 0.1, false);
        assert!(result.fused_score < 0.1);
        assert!(!result.canary_triggered);
    }

    #[test]
    fn test_fuse_scores_clamped_low() {
        let fusion = BayesianFusion::new(0.001);
        let result = fusion.fuse(-0.5, 0.5, 0.5, false);
        assert!(approx_eq(result.static_ai_score, 0.0, 1e-6));
        assert!(result.fused_score >= 0.0);
    }

    #[test]
    fn test_fuse_scores_clamped_high() {
        let fusion = BayesianFusion::new(0.001);
        let result = fusion.fuse(1.5, 0.5, 0.5, false);
        assert!(approx_eq(result.static_ai_score, 1.0, 1e-6));
    }

    #[test]
    fn test_set_prior_and_get_prior_roundtrip() {
        let fusion = BayesianFusion::new(0.5);
        assert!(approx_eq(fusion.get_prior(), 0.5, 1e-6));
        fusion.set_prior(0.75);
        assert!(approx_eq(fusion.get_prior(), 0.75, 1e-6));
    }

    #[test]
    fn test_new_with_out_of_range_prior_clamped() {
        let fusion = BayesianFusion::new(2.0);
        assert!(approx_eq(fusion.get_prior(), 0.999, 1e-6));
    }

    #[test]
    fn test_new_with_negative_prior_clamped() {
        let fusion = BayesianFusion::new(-1.0);
        assert!(approx_eq(fusion.get_prior(), 0.001, 1e-6));
    }

    #[test]
    fn test_fuse_evidence_near_zero_falls_back_to_prior() {
        let fusion = BayesianFusion::new(0.01);
        let result = fusion.fuse(0.0, 1.0, 0.0, false);
        assert!(approx_eq(result.fused_score, 0.01, 1e-6));
    }

    #[test]
    fn test_fuse_confidence_low_when_fused_below_half() {
        let fusion = BayesianFusion::new(0.001);
        let result = fusion.fuse(0.3, 0.3, 0.3, false);
        // fused_score will be low, so confidence = 1 - fused_score
        assert!(result.confidence > 0.5);
    }

    #[test]
    fn test_set_prior_clamps_correctly() {
        let fusion = BayesianFusion::new(0.5);
        fusion.set_prior(10.0);
        assert!(approx_eq(fusion.get_prior(), 0.999, 1e-6));
        fusion.set_prior(-10.0);
        assert!(approx_eq(fusion.get_prior(), 0.001, 1e-6));
    }
}
