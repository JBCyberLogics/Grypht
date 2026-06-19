pub struct StatisticalAnalyzer;

impl Default for StatisticalAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl StatisticalAnalyzer {
    pub fn new() -> Self {
        StatisticalAnalyzer
    }

    pub fn compute_stats(&self, data: &[f32]) -> (f64, f64, f64, f64) {
        let n = data.len() as f64;
        if n == 0.0 {
            return (0.0, 0.0, 0.0, 0.0);
        }
        let mean = data.iter().map(|&x| x as f64).sum::<f64>() / n;
        let variance = data.iter().map(|&x| (x as f64 - mean).powi(2)).sum::<f64>() / n;
        let std = variance.sqrt();
        let skewness = if std > 0.0 {
            data.iter().map(|&x| (x as f64 - mean).powi(3)).sum::<f64>() / (n * std.powi(3))
        } else {
            0.0
        };
        let kurtosis = if variance > 0.0 {
            data.iter().map(|&x| (x as f64 - mean).powi(4)).sum::<f64>() / (n * variance.powi(2))
                - 3.0
        } else {
            0.0
        };
        (mean, variance, skewness, kurtosis)
    }

    pub fn chi_squared_test(&self, observed: &[f32], expected: &[f32]) -> f64 {
        observed
            .iter()
            .zip(expected.iter())
            .map(|(&o, &e)| {
                let e_f64 = e as f64;
                if e_f64 == 0.0 {
                    return 0.0;
                }
                let diff = o as f64 - e_f64;
                diff * diff / e_f64
            })
            .sum()
    }

    pub fn t_test(&self, sample_a: &[f32], sample_b: &[f32]) -> f64 {
        let n1 = sample_a.len() as f64;
        let n2 = sample_b.len() as f64;
        if n1 < 2.0 || n2 < 2.0 {
            return 0.0;
        }
        let mean1 = sample_a.iter().map(|&x| x as f64).sum::<f64>() / n1;
        let mean2 = sample_b.iter().map(|&x| x as f64).sum::<f64>() / n2;
        let var1 = sample_a
            .iter()
            .map(|&x| (x as f64 - mean1).powi(2))
            .sum::<f64>()
            / (n1 - 1.0);
        let var2 = sample_b
            .iter()
            .map(|&x| (x as f64 - mean2).powi(2))
            .sum::<f64>()
            / (n2 - 1.0);
        let pooled_se = ((var1 / n1) + (var2 / n2)).sqrt();
        if pooled_se == 0.0 {
            0.0
        } else {
            (mean1 - mean2) / pooled_se
        }
    }

    pub fn correlation(&self, a: &[f32], b: &[f32]) -> f64 {
        let n = a.len().min(b.len()) as f64;
        if n < 2.0 {
            return 0.0;
        }
        let mean_a = a[..n as usize].iter().map(|&x| x as f64).sum::<f64>() / n;
        let mean_b = b[..n as usize].iter().map(|&x| x as f64).sum::<f64>() / n;

        let cov = a[..n as usize]
            .iter()
            .zip(b[..n as usize].iter())
            .map(|(&x, &y)| (x as f64 - mean_a) * (y as f64 - mean_b))
            .sum::<f64>()
            / n;

        let std_a = (a[..n as usize]
            .iter()
            .map(|&x| (x as f64 - mean_a).powi(2))
            .sum::<f64>()
            / n)
            .sqrt();
        let std_b = (b[..n as usize]
            .iter()
            .map(|&y| (y as f64 - mean_b).powi(2))
            .sum::<f64>()
            / n)
            .sqrt();

        if std_a == 0.0 || std_b == 0.0 {
            0.0
        } else {
            cov / (std_a * std_b)
        }
    }
}
