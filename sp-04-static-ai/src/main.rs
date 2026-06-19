use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use grypht_static_ai::bus_client::{AnalysisRequest, AnalysisResultPayload, StaticAiBusClient};
use grypht_static_ai::feature_extractor::FeatureExtractor;
use grypht_static_ai::{AIConfig, AnalysisCache, Ensemble, ModelManager};

const ENDPOINT_NAME: &str = "static_ai_engine";

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .json()
        .init();

    info!(
        endpoint_name = ENDPOINT_NAME,
        "Grypht Static AI Analysis Engine starting"
    );

    let cap_json = match std::fs::read_to_string("/var/lib/grypht/capability_map.json") {
        Ok(s) => s,
        Err(e) => {
            warn!("Capability map not found: {}. Using defaults.", e);
            String::new()
        }
    };

    let config = match AIConfig::from_capability_map(&cap_json) {
        Ok(c) => c,
        Err(e) => {
            error!("Config error: {}", e);
            std::process::exit(1);
        }
    };

    info!(
        "Models to load: {:?}, provider: {}",
        config.models_to_load, config.execution_provider
    );

    let mut model_mgr = match ModelManager::new(&config) {
        Ok(m) => m,
        Err(e) => {
            error!("Model manager init failed: {}", e);
            std::process::exit(1);
        }
    };

    match model_mgr.load_models() {
        Ok(_) => info!("Models loaded successfully"),
        Err(e) => warn!("Model loading: {}. Running in degraded mode.", e),
    }

    let cache = AnalysisCache::new(config.cache_max_entries, 3600);
    let extractor = FeatureExtractor::new();

    let bus_path = std::env::var("GRYPHT_BUS_SOCKET")
        .unwrap_or_else(|_| "/var/run/grypht/bus.sock".to_string());

    let mut bus_client = StaticAiBusClient::new(&bus_path, 2);
    let mut bus_connected = false;
    let mut last_heartbeat = Instant::now();

    info!("Static AI Engine ready. Waiting for analysis requests.");

    loop {
        if !bus_connected {
            match bus_client.connect() {
                Ok(_) => {
                    bus_connected = true;
                    last_heartbeat = Instant::now();
                }
                Err(e) => {
                    warn!("Bus connection failed: {}. Retrying in 10s.", e);
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    continue;
                }
            }
        }

        if last_heartbeat.elapsed() >= Duration::from_secs(5) {
            if let Err(e) = bus_client.send_heartbeat() {
                warn!("Heartbeat failed: {}. Reconnecting.", e);
                bus_connected = false;
                continue;
            }
            last_heartbeat = Instant::now();
        }

        match bus_client.read_request() {
            Ok(Some(req)) => {
                info!(
                    request_id = %req.request_id,
                    file_path = req.file_path,
                    file_hash = req.file_hash,
                    "Received analysis request"
                );

                let result =
                    process_analysis_request(&req, &extractor, &mut model_mgr, &cache, &config);

                match result {
                    Ok(payload) => {
                        if let Err(e) = bus_client.publish_result(&payload) {
                            warn!("Failed to publish result: {}", e);
                        }
                    }
                    Err(e) => {
                        warn!("Analysis failed: {}", e);
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as u64;
                        let error_payload = AnalysisResultPayload {
                            request_id: req.request_id,
                            file_hash: req.file_hash,
                            file_path: req.file_path,
                            static_ai_score: 0.0,
                            verdict: "Error".into(),
                            model_name: "none".into(),
                            inference_time_ms: 0,
                            timestamp_ms: now,
                        };
                        let _ = bus_client.publish_result(&error_payload);
                    }
                }
            }
            Ok(None) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => {
                warn!("Bus read error: {}. Reconnecting.", e);
                bus_connected = false;
            }
        }
    }
}

fn process_analysis_request(
    req: &AnalysisRequest,
    extractor: &FeatureExtractor,
    model_mgr: &mut ModelManager,
    cache: &AnalysisCache,
    config: &AIConfig,
) -> Result<AnalysisResultPayload, Box<dyn std::error::Error>> {
    let start = Instant::now();
    let file_path = Path::new(&req.file_path);

    if !file_path.exists() {
        return Err(format!("File not found: {}", req.file_path).into());
    }

    let file_size = std::fs::metadata(file_path)?.len();
    if file_size > config.max_file_size_bytes {
        return Err(format!(
            "File too large: {} bytes (max {})",
            file_size, config.max_file_size_bytes
        )
        .into());
    }

    if let Some(cached) = cache.get(&req.file_hash) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let verdict_str = classify_score(cached.threat_score);
        return Ok(AnalysisResultPayload {
            request_id: req.request_id,
            file_hash: req.file_hash.clone(),
            file_path: req.file_path.clone(),
            static_ai_score: cached.threat_score as f64,
            verdict: verdict_str,
            model_name: "cache".into(),
            inference_time_ms: 0,
            timestamp_ms: now,
        });
    }

    let features = extractor.extract_features(file_path)?;

    let scores = model_mgr.run_inference(&features)?;

    let (mean_score, verdict) = Ensemble::vote(&scores);
    let elapsed = start.elapsed();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let verdict_str = format!("{:?}", verdict);
    let model_names = model_mgr.get_loaded_model_names().join(",");

    cache.put(
        req.file_hash.clone(),
        grypht_static_ai::AnalysisResult {
            threat_score: mean_score,
            cached: false,
        },
    );

    Ok(AnalysisResultPayload {
        request_id: req.request_id,
        file_hash: req.file_hash.clone(),
        file_path: req.file_path.clone(),
        static_ai_score: mean_score as f64,
        verdict: verdict_str,
        model_name: model_names,
        inference_time_ms: elapsed.as_millis() as u64,
        timestamp_ms: now,
    })
}

fn classify_score(score: f32) -> String {
    if score >= 0.85 {
        "Malicious".into()
    } else if score >= 0.65 {
        "LikelyMalicious".into()
    } else if score >= 0.35 {
        "Uncertain".into()
    } else if score >= 0.15 {
        "LikelyBenign".into()
    } else {
        "Benign".into()
    }
}
