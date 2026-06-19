pub mod fft_processor;
pub mod statistical_tests;

use crate::error::EscaError;
use fft_processor::FftProcessor;
use statistical_tests::StatisticalAnalyzer;

#[derive(Debug, Clone)]
pub struct SignalFeatures {
    pub spectral_energy: f64,
    pub dominant_freq: f64,
    pub spectral_entropy: f64,
    pub mean: f64,
    pub variance: f64,
    pub skewness: f64,
    pub kurtosis: f64,
    pub chi_square_stat: f64,
}

pub struct SignalProcessor {
    fft: FftProcessor,
    stats: StatisticalAnalyzer,
    sample_rate: f64,
}

impl SignalProcessor {
    pub fn new(fft_window_size: usize, sample_rate: f64) -> Self {
        SignalProcessor {
            fft: FftProcessor::new(fft_window_size),
            stats: StatisticalAnalyzer::new(),
            sample_rate,
        }
    }

    pub fn process(&self, samples: &[f32]) -> Result<SignalFeatures, EscaError> {
        if samples.is_empty() {
            return Err(EscaError::FFTProcessingFailed("Empty sample buffer".into()));
        }

        let (magnitudes, _phases) = self.fft.process(samples);

        let spectral_energy = self.fft.spectral_energy(&magnitudes);
        let dominant_freq = self.fft.dominant_frequency(&magnitudes, self.sample_rate);
        let spectral_entropy = self.fft.spectral_entropy(&magnitudes);

        let (mean, variance, skewness, kurtosis) = self.stats.compute_stats(samples);

        let uniform: Vec<f32> = samples.iter().map(|_| mean as f32).collect();
        let chi_square_stat = self.stats.chi_squared_test(samples, &uniform);

        Ok(SignalFeatures {
            spectral_energy,
            dominant_freq,
            spectral_entropy,
            mean,
            variance,
            skewness,
            kurtosis,
            chi_square_stat,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signal_processor_process_basic() {
        let processor = SignalProcessor::new(128, 1000.0);
        let samples: Vec<f32> = (0..128).map(|i| (i as f32 / 128.0 * 2.0 * std::f32::consts::PI).sin()).collect();
        let features = processor.process(&samples).unwrap();
        assert!(features.spectral_energy > 0.0);
        assert!(features.dominant_freq >= 0.0);
        assert!(features.spectral_entropy >= 0.0);
    }

    #[test]
    fn test_signal_processor_empty_samples() {
        let processor = SignalProcessor::new(128, 1000.0);
        let result = processor.process(&[]);
        assert!(result.is_err());
    }

    #[test]
    fn test_signal_processor_zero_input() {
        let processor = SignalProcessor::new(64, 500.0);
        let samples = vec![0.0f32; 64];
        let features = processor.process(&samples).unwrap();
        assert!((features.spectral_energy).abs() < 1e-6);
        assert!((features.spectral_entropy).abs() < 1e-6);
    }

    #[test]
    fn test_signal_features_struct() {
        let features = SignalFeatures {
            spectral_energy: 1.0,
            dominant_freq: 100.0,
            spectral_entropy: 0.5,
            mean: 0.0,
            variance: 1.0,
            skewness: 0.0,
            kurtosis: 0.0,
            chi_square_stat: 0.0,
        };
        assert!((features.spectral_energy - 1.0).abs() < 1e-6);
        assert!((features.dominant_freq - 100.0).abs() < 1e-6);
    }
}
