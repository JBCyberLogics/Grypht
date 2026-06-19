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
