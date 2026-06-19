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
