use rustfft::num_complex::Complex;
use rustfft::FftPlanner;

pub struct FftProcessor {
    fft: std::sync::Arc<dyn rustfft::Fft<f64>>,
    size: usize,
}

impl FftProcessor {
    pub fn new(size: usize) -> Self {
        let mut planner = FftPlanner::new();
        let fft = planner.plan_fft_forward(size);
        FftProcessor { fft, size }
    }

    pub fn process(&self, samples: &[f32]) -> (Vec<f64>, Vec<f64>) {
        let mut buffer: Vec<Complex<f64>> = samples
            .iter()
            .map(|&s| Complex::new(s as f64, 0.0))
            .collect();

        while buffer.len() < self.size {
            buffer.push(Complex::new(0.0, 0.0));
        }

        self.fft.process(&mut buffer);

        let magnitudes: Vec<f64> = buffer.iter().map(|c| c.norm()).collect();
        let phases: Vec<f64> = buffer.iter().map(|c| c.arg()).collect();

        (magnitudes, phases)
    }

    pub fn spectral_energy(&self, magnitudes: &[f64]) -> f64 {
        magnitudes.iter().map(|&m| m * m).sum()
    }

    pub fn dominant_frequency(&self, magnitudes: &[f64], sample_rate: f64) -> f64 {
        let bin_with_max = magnitudes
            .iter()
            .enumerate()
            .max_by(|(_, a), (_, b)| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal))
            .map(|(i, _)| i)
            .unwrap_or(0);
        bin_with_max as f64 * sample_rate / self.size as f64
    }

    pub fn spectral_entropy(&self, magnitudes: &[f64]) -> f64 {
        let total: f64 = magnitudes.iter().sum();
        if total == 0.0 {
            return 0.0;
        }
        let normalized: Vec<f64> = magnitudes.iter().map(|&m| m / total).collect();
        -normalized
            .iter()
            .filter(|&&p| p > 0.0)
            .map(|&p| p * p.log2())
            .sum::<f64>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fft_process_sine_wave() {
        let size = 1024;
        let processor = FftProcessor::new(size);
        let sample_rate = 1000.0;
        let freq = 50.0;
        let samples: Vec<f32> = (0..size)
            .map(|i| (2.0 * std::f64::consts::PI * freq * i as f64 / sample_rate).sin() as f32)
            .collect();
        let (magnitudes, _phases) = processor.process(&samples);
        let dom_freq = processor.dominant_frequency(&magnitudes, sample_rate);
        let expected_bin = (freq * size as f64 / sample_rate).round();
        let expected_freq = expected_bin * sample_rate / size as f64;
        let mirrored_freq = (size as f64 - expected_bin) * sample_rate / size as f64;
        let ok = (dom_freq - expected_freq).abs() < 5.0
            || (dom_freq - mirrored_freq).abs() < 5.0;
        assert!(
            ok,
            "expected dominant freq ~{}/{} got {}",
            expected_freq,
            mirrored_freq,
            dom_freq
        );
    }

    #[test]
    fn test_fft_process_constant_input() {
        let size = 128;
        let processor = FftProcessor::new(size);
        let samples = vec![1.0f32; size];
        let (magnitudes, _phases) = processor.process(&samples);
        assert_eq!(magnitudes.len(), size);
        assert!(magnitudes[0] > 0.0);
    }

    #[test]
    fn test_fft_process_short_input() {
        let size = 256;
        let processor = FftProcessor::new(size);
        let samples = vec![1.0f32; 10];
        let (magnitudes, phases) = processor.process(&samples);
        assert_eq!(magnitudes.len(), size);
        assert_eq!(phases.len(), size);
    }

    #[test]
    fn test_spectral_energy_zero() {
        let size = 64;
        let processor = FftProcessor::new(size);
        let magnitudes = vec![0.0f64; size];
        assert!((processor.spectral_energy(&magnitudes)).abs() < 1e-10);
    }

    #[test]
    fn test_spectral_energy_positive() {
        let processor = FftProcessor::new(64);
        let magnitudes = vec![1.0f64, 2.0, 3.0];
        let energy = processor.spectral_energy(&magnitudes);
        assert!((energy - 14.0).abs() < 1e-6);
    }

    #[test]
    fn test_dominant_frequency_zero_magnitudes() {
        let size = 128;
        let processor = FftProcessor::new(size);
        let magnitudes = vec![0.0f64; size];
        let freq = processor.dominant_frequency(&magnitudes, 1000.0);
        assert!(freq.is_finite());
    }

    #[test]
    fn test_dominant_frequency_peak_at_bin() {
        let size = 256;
        let processor = FftProcessor::new(size);
        let mut magnitudes = vec![0.0f64; size];
        magnitudes[10] = 100.0;
        let freq = processor.dominant_frequency(&magnitudes, 1000.0);
        let expected = 10.0 * 1000.0 / size as f64;
        assert!((freq - expected).abs() < 1e-6);
    }

    #[test]
    fn test_spectral_entropy_uniform() {
        let size = 64;
        let processor = FftProcessor::new(size);
        let magnitudes = vec![1.0f64; size];
        let entropy = processor.spectral_entropy(&magnitudes);
        let expected = -(size as f64 * (1.0 / size as f64) * (1.0 / size as f64).log2());
        assert!((entropy - expected).abs() < 1e-6);
    }

    #[test]
    fn test_spectral_entropy_zero_total() {
        let size = 64;
        let processor = FftProcessor::new(size);
        let magnitudes = vec![0.0f64; size];
        assert!((processor.spectral_entropy(&magnitudes)).abs() < 1e-6);
    }

    #[test]
    fn test_spectral_entropy_single_bin() {
        let processor = FftProcessor::new(16);
        let magnitudes = vec![0.0f64, 0.0, 5.0, 0.0, 0.0];
        assert!((processor.spectral_entropy(&magnitudes)).abs() < 1e-6);
    }
}
