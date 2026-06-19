pub struct EntropyAnomaly {
    pub offset: usize,
    pub entropy: f32,
}

pub fn calculate_entropy_curve(data: &[u8]) -> [f32; 256] {
    let mut curve = [0f32; 256];
    if data.is_empty() {
        return curve;
    }

    let window = 256usize;
    let step = data.len().saturating_sub(window).max(1) / 256 + 1;

    for i in 0..256.min(data.len() / step + 1) {
        let start = (i * step).min(data.len().saturating_sub(window));
        let end = (start + window).min(data.len());
        let slice = &data[start..end];
        curve[i] = shannon_entropy(slice);
    }

    curve
}

pub fn detect_anomalous_regions(curve: &[f32; 256]) -> Vec<EntropyAnomaly> {
    let mut anomalies = Vec::new();
    let mean: f32 = curve.iter().sum::<f32>() / curve.len() as f32;
    let threshold = mean + 2.0;

    for (i, &v) in curve.iter().enumerate() {
        if v > threshold {
            anomalies.push(EntropyAnomaly {
                offset: i,
                entropy: v,
            });
        }
    }
    anomalies
}

fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f32;
    -counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f32 / len;
            p * p.log2()
        })
        .sum::<f32>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shannon_entropy_uniform() {
        let data = vec![0u8, 1, 2, 3];
        let entropy = shannon_entropy(&data);
        assert!((entropy - 2.0).abs() < 1e-6, "expected 2.0 got {}", entropy);
    }

    #[test]
    fn test_shannon_entropy_constant() {
        let data = vec![0u8; 256];
        let entropy = shannon_entropy(&data);
        assert!((entropy).abs() < 1e-6);
    }

    #[test]
    fn test_shannon_entropy_empty() {
        let entropy = shannon_entropy(&[]);
        assert!((entropy).abs() < 1e-6);
    }

    #[test]
    fn test_calculate_entropy_curve_empty() {
        let curve = calculate_entropy_curve(&[]);
        assert_eq!(curve.len(), 256);
        for v in curve.iter() {
            assert!((*v).abs() < 1e-6);
        }
    }

    #[test]
    fn test_calculate_entropy_curve_small_data() {
        let data = vec![0u8; 256];
        let curve = calculate_entropy_curve(&data);
        assert_eq!(curve.len(), 256);
    }

    #[test]
    fn test_detect_anomalous_regions_none() {
        let curve = [0.5f32; 256];
        let anomalies = detect_anomalous_regions(&curve);
        assert!(anomalies.is_empty());
    }

    #[test]
    fn test_detect_anomalous_regions_some() {
        let mut curve = [0.5f32; 256];
        curve[42] = 5.0;
        let anomalies = detect_anomalous_regions(&curve);
        assert!(!anomalies.is_empty());
        assert!(anomalies.iter().any(|a| a.offset == 42));
    }

    #[test]
    fn test_entropy_anomaly_struct() {
        let anomaly = EntropyAnomaly {
            offset: 10,
            entropy: 7.5,
        };
        assert_eq!(anomaly.offset, 10);
        assert!((anomaly.entropy - 7.5).abs() < 1e-6);
    }
}
