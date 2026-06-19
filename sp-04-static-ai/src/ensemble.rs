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
