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
