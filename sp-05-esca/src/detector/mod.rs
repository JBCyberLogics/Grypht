use crate::signal::SignalFeatures;

#[derive(Debug, Clone, PartialEq)]
pub enum EscaThreat {
    Benign,
    Suspicious,
    LikelyAttack,
    Attack,
}

pub struct EscaDetector {
    mode: DetectionMode,
    threshold_benign: f32,
    threshold_suspicious: f32,
    threshold_attack: f32,
}

enum DetectionMode {
    Statistical,
    PatternMatch,
    Hybrid,
}

impl EscaDetector {
    pub fn new(
        mode: &str,
        threshold_benign: f32,
        threshold_suspicious: f32,
        threshold_attack: f32,
    ) -> Self {
        let detection_mode = match mode {
            "statistical" => DetectionMode::Statistical,
            "pattern" => DetectionMode::PatternMatch,
            _ => DetectionMode::Hybrid,
        };
        EscaDetector {
            mode: detection_mode,
            threshold_benign,
            threshold_suspicious,
            threshold_attack,
        }
    }

    pub fn analyze(&self, features: &SignalFeatures) -> (f32, EscaThreat) {
        match self.mode {
            DetectionMode::Statistical => self.analyze_statistical(features),
            DetectionMode::PatternMatch => self.analyze_pattern(features),
            DetectionMode::Hybrid => self.analyze_hybrid(features),
        }
    }

    fn score_from_features(&self, features: &SignalFeatures) -> f32 {
        let energy = features.spectral_energy as f32;
        let entropy = features.spectral_entropy as f32;
        let skewness = features.skewness.abs() as f32;
        let kurtosis = features.kurtosis.abs() as f32;
        let chi_sq = features.chi_square_stat as f32;

        let energy_score = (energy / 1000.0).min(1.0).max(0.0);
        let entropy_score = (1.0 - (entropy / 8.0)).max(0.0);
        let skew_score = (skewness / 3.0).min(1.0);
        let kurtosis_score = (kurtosis / 10.0).min(1.0);
        let chi_score = (chi_sq / 50.0).min(1.0);

        0.3 * energy_score
            + 0.25 * entropy_score
            + 0.15 * skew_score
            + 0.1 * kurtosis_score
            + 0.2 * chi_score
    }

    fn classify(&self, score: f32) -> EscaThreat {
        if score >= self.threshold_attack {
            EscaThreat::Attack
        } else if score >= self.threshold_suspicious {
            EscaThreat::LikelyAttack
        } else if score >= self.threshold_benign {
            EscaThreat::Suspicious
        } else {
            EscaThreat::Benign
        }
    }

    fn analyze_statistical(&self, features: &SignalFeatures) -> (f32, EscaThreat) {
        let score = self.score_from_features(features);
        (score, self.classify(score))
    }

    fn analyze_pattern(&self, features: &SignalFeatures) -> (f32, EscaThreat) {
        let mut score = 0.0;

        if (400.0..1600.0).contains(&features.dominant_freq) {
            score += 0.4;
        }
        if features.spectral_entropy < 2.0 {
            score += 0.3;
        }
        if features.spectral_energy > 5000.0 {
            score += 0.3;
        }

        let threat = self.classify(score);
        (score, threat)
    }

    fn analyze_hybrid(&self, features: &SignalFeatures) -> (f32, EscaThreat) {
        let (stat_score, _) = self.analyze_statistical(features);
        let (pattern_score, _) = self.analyze_pattern(features);
        let combined = 0.6 * stat_score + 0.4 * pattern_score;
        (combined, self.classify(combined))
    }
}
