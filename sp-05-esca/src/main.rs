use std::time::Duration;

use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use grypht_esca::{EscaConfig, EscaBusClient, EscaDetector, SamplerConfig, SignalProcessor, create_sampler};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .json()
        .init();

    info!("Grypht ESCA Engine starting");

    let cap_json = match std::fs::read_to_string("/var/lib/grypht/capability_map.json") {
        Ok(s) => s,
        Err(e) => {
            warn!("Capability map not found: {}. Using defaults.", e);
            String::new()
        }
    };

    let config = match EscaConfig::from_capability_map(&cap_json) {
        Ok(c) => c,
        Err(e) => {
            error!("Config error: {}", e);
            std::process::exit(1);
        }
    };

    info!(
        endpoint_name = config.endpoint_name,
        "ESCA configured: {}Hz FFT window {} channels {}",
        config.sampling_rate, config.fft_window_size, config.channels
    );

    let sampler_config = SamplerConfig {
        buffer_size: config.fft_window_size,
        sample_interval_us: config.sample_interval_us,
        scale_factor: config.scale_factor,
        channels: config.channels,
    };

    let mut sampler = match create_sampler(&sampler_config) {
        Ok(s) => s,
        Err(e) => {
            error!("Sampler init failed: {}", e);
            std::process::exit(1);
        }
    };

    if let Err(e) = sampler.start() {
        error!("Sampler start failed: {}", e);
        std::process::exit(1);
    }

    let signal_processor = SignalProcessor::new(config.fft_window_size, config.sampling_rate);
    let detector = EscaDetector::new(
        &config.detection_mode,
        config.threshold_benign,
        config.threshold_suspicious,
        config.threshold_attack,
    );

    let mut bus_client = EscaBusClient::new(&config.bus_path, config.endpoint_id);
    match bus_client.connect() {
        Ok(_) => info!("Connected to bus at {}", config.bus_path),
        Err(e) => warn!("Bus connection failed: {}. Running without bus.", e),
    }

    info!("ESCA Engine ready. Sampling and analyzing signals.");

    let mut last_heartbeat = std::time::Instant::now();

    loop {
        match sampler.next_sample() {
            Ok(samples) => {
                match signal_processor.process(&samples) {
                    Ok(features) => {
                        let (threat_score, threat) = detector.analyze(&features);
                        let verdict_str = format!("{:?}", threat);

                        if threat_score > config.threshold_benign {
                            info!(
                                threat_score = threat_score,
                                verdict = verdict_str,
                                energy = features.spectral_energy,
                                freq = features.dominant_freq,
                                "ESCA detection result"
                            );

                            let _ = bus_client.publish_result(
                                &features,
                                threat_score,
                                &verdict_str,
                            );
                        }
                    }
                    Err(e) => warn!("Signal processing failed: {}", e),
                }
            }
            Err(e) => {
                warn!("Sample acquisition failed: {}", e);
            }
        }

        if last_heartbeat.elapsed() >= Duration::from_secs(5) {
            let _ = bus_client.send_heartbeat();
            last_heartbeat = std::time::Instant::now();
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
