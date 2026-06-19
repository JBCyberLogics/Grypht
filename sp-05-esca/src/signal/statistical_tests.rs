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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_stats_basic() {
        let analyzer = StatisticalAnalyzer::new();
        let data = vec![1.0f32, 2.0, 3.0, 4.0, 5.0];
        let (mean, variance, skewness, kurtosis) = analyzer.compute_stats(&data);
        assert!((mean - 3.0).abs() < 1e-6);
        assert!((variance - 2.0).abs() < 1e-6);
        assert!((skewness).abs() < 1e-6);
        assert!((kurtosis - (-1.3)).abs() < 0.1);
    }

    #[test]
    fn test_compute_stats_constant() {
        let analyzer = StatisticalAnalyzer::new();
        let data = vec![5.0f32, 5.0, 5.0, 5.0];
        let (mean, variance, skewness, kurtosis) = analyzer.compute_stats(&data);
        assert!((mean - 5.0).abs() < 1e-6);
        assert!((variance).abs() < 1e-6);
        assert!((skewness).abs() < 1e-6);
        assert!((kurtosis).abs() < 1e-6);
    }

    #[test]
    fn test_compute_stats_empty() {
        let analyzer = StatisticalAnalyzer::new();
        let (mean, variance, skewness, kurtosis) = analyzer.compute_stats(&[]);
        assert!((mean).abs() < 1e-6);
        assert!((variance).abs() < 1e-6);
        assert!((skewness).abs() < 1e-6);
        assert!((kurtosis).abs() < 1e-6);
    }

    #[test]
    fn test_compute_stats_single_element() {
        let analyzer = StatisticalAnalyzer::new();
        let data = vec![42.0f32];
        let (mean, variance, skewness, kurtosis) = analyzer.compute_stats(&data);
        assert!((mean - 42.0).abs() < 1e-6);
        assert!((variance).abs() < 1e-6);
        assert!((skewness).abs() < 1e-6);
        assert!((kurtosis).abs() < 1e-6);
    }

    #[test]
    fn test_chi_squared_identical() {
        let analyzer = StatisticalAnalyzer::new();
        let data = vec![1.0f32, 2.0, 3.0];
        assert!((analyzer.chi_squared_test(&data, &data)).abs() < 1e-6);
    }

    #[test]
    fn test_chi_squared_different() {
        let analyzer = StatisticalAnalyzer::new();
        let observed = vec![10.0f32, 20.0, 30.0];
        let expected = vec![15.0f32, 15.0, 30.0];
        let stat = analyzer.chi_squared_test(&observed, &expected);
        assert!(stat > 0.0);
    }

    #[test]
    fn test_chi_squared_zero_expected() {
        let analyzer = StatisticalAnalyzer::new();
        let observed = vec![5.0f32, 5.0];
        let expected = vec![0.0f32, 10.0];
        let stat = analyzer.chi_squared_test(&observed, &expected);
        assert!((stat - 2.5).abs() < 1e-6);
    }

    #[test]
    fn test_chi_squared_empty() {
        let analyzer = StatisticalAnalyzer::new();
        assert!((analyzer.chi_squared_test(&[], &[])).abs() < 1e-6);
    }

    #[test]
    fn test_t_test_identical() {
        let analyzer = StatisticalAnalyzer::new();
        let a = vec![1.0f32, 2.0, 3.0, 4.0, 5.0];
        let b = vec![1.0f32, 2.0, 3.0, 4.0, 5.0];
        assert!((analyzer.t_test(&a, &b)).abs() < 1e-6);
    }

    #[test]
    fn test_t_test_different() {
        let analyzer = StatisticalAnalyzer::new();
        let a = vec![1.0f32, 1.5, 0.5, 1.2, 1.8];
        let b = vec![5.0f32, 4.5, 5.5, 4.8, 5.2];
        let t = analyzer.t_test(&a, &b);
        assert!(t.abs() > 1.0, "expected |t| > 1.0 got {}", t);
    }

    #[test]
    fn test_t_test_small_sample() {
        let analyzer = StatisticalAnalyzer::new();
        assert!((analyzer.t_test(&[1.0f32], &[2.0f32])).abs() < 1e-6);
    }

    #[test]
    fn test_t_test_zero_variance() {
        let analyzer = StatisticalAnalyzer::new();
        let a = vec![1.0f32, 1.0];
        let b = vec![1.0f32, 1.0];
        assert!((analyzer.t_test(&a, &b)).abs() < 1e-6);
    }

    #[test]
    fn test_correlation_perfect_positive() {
        let analyzer = StatisticalAnalyzer::new();
        let a = vec![1.0f32, 2.0, 3.0, 4.0, 5.0];
        let b = vec![2.0f32, 4.0, 6.0, 8.0, 10.0];
        let r = analyzer.correlation(&a, &b);
        assert!((r - 1.0).abs() < 1e-6, "expected ~1.0 got {}", r);
    }

    #[test]
    fn test_correlation_perfect_negative() {
        let analyzer = StatisticalAnalyzer::new();
        let a = vec![1.0f32, 2.0, 3.0, 4.0, 5.0];
        let b = vec![5.0f32, 4.0, 3.0, 2.0, 1.0];
        let r = analyzer.correlation(&a, &b);
        assert!((r - (-1.0)).abs() < 1e-6, "expected ~-1.0 got {}", r);
    }

    #[test]
    fn test_correlation_uncorrelated() {
        let analyzer = StatisticalAnalyzer::new();
        let a = vec![1.0f32, 1.0, 1.0, 1.0, 1.0];
        let b = vec![1.0f32, 2.0, 3.0, 4.0, 5.0];
        let r = analyzer.correlation(&a, &b);
        assert!((r).abs() < 1e-6);
    }

    #[test]
    fn test_correlation_zero_variance() {
        let analyzer = StatisticalAnalyzer::new();
        let a = vec![1.0f32, 1.0, 1.0];
        let b = vec![1.0f32, 1.0, 1.0];
        let r = analyzer.correlation(&a, &b);
        assert!((r).abs() < 1e-6);
    }

    #[test]
    fn test_correlation_empty() {
        let analyzer = StatisticalAnalyzer::new();
        assert!((analyzer.correlation(&[], &[])).abs() < 1e-6);
    }

    #[test]
    fn test_correlation_small_sample() {
        let analyzer = StatisticalAnalyzer::new();
        assert!((analyzer.correlation(&[1.0f32], &[2.0f32])).abs() < 1e-6);
    }
}
