use crate::model_manager::Verdict;

pub struct Ensemble;

impl Default for Ensemble {
    fn default() -> Self {
        Self::new()
    }
}

impl Ensemble {
    pub fn new() -> Self {
        Ensemble
    }

    pub fn vote(scores: &[f32]) -> (f32, Verdict) {
        if scores.is_empty() {
            return (0.0, Verdict::Benign);
        }

        let mean = scores.iter().sum::<f32>() / scores.len() as f32;
        let variance = scores.iter().map(|s| (s - mean).powi(2)).sum::<f32>() / scores.len() as f32;
        let std_dev = variance.sqrt();

        let all_benign = scores.iter().all(|&s| s < 0.3);
        let any_malicious = scores.iter().any(|&s| s > 0.85);
        let all_malicious = scores.iter().all(|&s| s > 0.85);

        let verdict = if all_malicious {
            Verdict::Malicious
        } else if any_malicious {
            Verdict::LikelyMalicious
        } else if std_dev > 0.2 {
            Verdict::Uncertain
        } else if all_benign {
            Verdict::Benign
        } else {
            Verdict::LikelyBenign
        };

        (mean, verdict)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vote_empty() {
        let (mean, verdict) = Ensemble::vote(&[]);
        assert!((mean).abs() < 1e-6);
        assert!(matches!(verdict, Verdict::Benign));
    }

    #[test]
    fn test_vote_all_benign() {
        let scores = vec![0.1, 0.2, 0.05, 0.15];
        let (mean, verdict) = Ensemble::vote(&scores);
        assert!((mean - 0.125).abs() < 1e-6);
        assert!(matches!(verdict, Verdict::Benign));
    }

    #[test]
    fn test_vote_all_malicious() {
        let scores = vec![0.9, 0.95, 0.99];
        let (mean, verdict) = Ensemble::vote(&scores);
        assert!(mean > 0.85);
        assert!(matches!(verdict, Verdict::Malicious));
    }

    #[test]
    fn test_vote_any_malicious() {
        let scores = vec![0.1, 0.9, 0.2];
        let (mean, _verdict) = Ensemble::vote(&scores);
        assert!(matches!(_verdict, Verdict::LikelyMalicious));
    }

    #[test]
    fn test_vote_uncertain_high_variance() {
        let scores = vec![0.1, 0.8, 0.2, 0.7];
        let (_mean, verdict) = Ensemble::vote(&scores);
        assert!(matches!(verdict, Verdict::Uncertain));
    }

    #[test]
    fn test_vote_likely_benign() {
        let scores = vec![0.1, 0.4, 0.2, 0.3];
        let (_mean, verdict) = Ensemble::vote(&scores);
        assert!(matches!(verdict, Verdict::LikelyBenign));
    }

    #[test]
    fn test_vote_single_score_benign() {
        let (mean, verdict) = Ensemble::vote(&[0.1]);
        assert!((mean - 0.1).abs() < 1e-6);
        assert!(matches!(verdict, Verdict::Benign));
    }

    #[test]
    fn test_vote_single_score_malicious() {
        let (_mean, verdict) = Ensemble::vote(&[0.99]);
        assert!(matches!(verdict, Verdict::Malicious));
    }

    #[test]
    fn test_vote_boundary_benign() {
        let scores = vec![0.29, 0.29];
        let (_mean, verdict) = Ensemble::vote(&scores);
        assert!(matches!(verdict, Verdict::Benign));
    }

    #[test]
    fn test_ensemble_default() {
        let _ensemble = Ensemble::default();
        let (m, _verdict) = Ensemble::vote(&[0.5]);
        assert!((m - 0.5).abs() < 1e-6);
    }
}
