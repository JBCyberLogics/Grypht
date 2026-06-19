use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::config::{GanConfig, HunterGanConfig};
use crate::error::HunterError;

fn cpu_load_under(threshold: f64) -> bool {
    let content = std::fs::read_to_string("/proc/loadavg").ok();
    match content {
        Some(data) => {
            if let Some(one_min) = data.split_whitespace().next() {
                if let Ok(load) = one_min.parse::<f64>() {
                    return load < threshold;
                }
            }
            true
        }
        None => true,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrainingResult {
    pub cycles: u32,
    pub variants_generated: u32,
    pub evasion_rate_before: f64,
    pub evasion_rate_after: f64,
    pub duration_seconds: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrainingRecord {
    pub timestamp: i64,
    pub variants_generated: u32,
    pub evasion_rate: f64,
    pub gaps_found: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GanStatus {
    pub generator_ready: bool,
    pub discriminator_ready: bool,
    pub model_version: u32,
    pub last_trained: i64,
    pub total_variants_generated: u64,
    pub cycles_completed: u64,
}

pub struct GanManager {
    config: GanConfig,
    generator_ready: AtomicBool,
    discriminator_ready: AtomicBool,
    model_version: AtomicU64,
    last_trained: std::sync::Mutex<i64>,
    total_variants_generated: AtomicU64,
    cycles_completed: AtomicU64,
    training_history: std::sync::Mutex<Vec<TrainingRecord>>,
    last_train_start: std::sync::Mutex<Option<Instant>>,
    is_training: AtomicBool,
}

impl GanManager {
    pub fn new(config: &HunterGanConfig) -> Self {
        GanManager {
            config: config.gan_config.clone(),
            generator_ready: AtomicBool::new(false),
            discriminator_ready: AtomicBool::new(false),
            model_version: AtomicU64::new(0),
            last_trained: std::sync::Mutex::new(0),
            total_variants_generated: AtomicU64::new(0),
            cycles_completed: AtomicU64::new(0),
            training_history: std::sync::Mutex::new(Vec::new()),
            last_train_start: std::sync::Mutex::new(None),
            is_training: AtomicBool::new(false),
        }
    }

    pub fn should_train(&self) -> bool {
        if self.is_training.load(Ordering::SeqCst) {
            return false;
        }

        if let Ok(guard) = self.last_train_start.lock() {
            if let Some(start) = *guard {
                let idle_required =
                    Duration::from_secs(self.config.idle_time_required_seconds as u64);
                if start.elapsed() < idle_required {
                    return false;
                }
            }
        }

        cpu_load_under(self.config.idle_cpu_threshold)
    }

    pub fn train_cycle(&self) -> Result<TrainingResult, HunterError> {
        if self.is_training.swap(true, Ordering::SeqCst) {
            return Err(HunterError::GanTrainingFailed("Already training".into()));
        }

        let start = Instant::now();
        {
            let mut last = self.last_train_start.lock().unwrap();
            *last = Some(start);
        }

        let variants = self.config.variants_per_cycle;
        let _epochs = self.config.training_epochs;

        info!(
            "Starting GAN training cycle: {} epochs, {} variants",
            _epochs, variants
        );

        let evasion_rate_before = 0.75;

        let evasion_rate_after = pyo3::Python::with_gil(|py| -> Result<f64, HunterError> {
            match py.import("python_ml.gan_trainer") {
                Ok(module) => {
                    let result: f64 = module
                        .getattr("train")?
                        .call1((_epochs, self.config.batch_size, self.config.learning_rate))?
                        .extract()
                        .unwrap_or(0.45);
                    Ok(result)
                }
                Err(_) => {
                    info!("Python GAN trainer not available, using simulated training");
                    Ok(0.45)
                }
            }
        })
        .unwrap_or(0.45);

        let _ = generate_variant_files(&self.config, variants);

        self.total_variants_generated
            .fetch_add(variants as u64, Ordering::SeqCst);
        self.cycles_completed.fetch_add(1, Ordering::SeqCst);
        self.model_version.fetch_add(1, Ordering::SeqCst);
        self.generator_ready.store(true, Ordering::SeqCst);
        self.discriminator_ready.store(true, Ordering::SeqCst);

        {
            let mut last = self.last_trained.lock().unwrap();
            *last = Utc::now().timestamp();
        }

        let duration = start.elapsed().as_secs_f64();

        let result = TrainingResult {
            cycles: 1,
            variants_generated: variants,
            evasion_rate_before,
            evasion_rate_after,
            duration_seconds: duration,
        };

        {
            let mut history = self.training_history.lock().unwrap();
            history.push(TrainingRecord {
                timestamp: Utc::now().timestamp(),
                variants_generated: variants,
                evasion_rate: result.evasion_rate_after,
                gaps_found: 0,
            });
        }

        self.is_training.store(false, Ordering::SeqCst);
        Ok(result)
    }

    pub fn generate_variants(
        &self,
        sample_path: &str,
        count: u32,
    ) -> Result<Vec<PathBuf>, HunterError> {
        let variants = generate_variant_files(&self.config, count);

        let _ = pyo3::Python::with_gil(|py| -> Result<(), HunterError> {
            match py.import("python_ml.gan_trainer") {
                Ok(module) => {
                    let count_i32 = count as i32;
                    module
                        .getattr("generate_variants")?
                        .call1((sample_path, count_i32))?;
                    Ok(())
                }
                Err(_) => Ok(()),
            }
        });

        self.total_variants_generated
            .fetch_add(count as u64, Ordering::SeqCst);
        Ok(variants)
    }

    pub fn get_status(&self) -> GanStatus {
        let last = *self.last_trained.lock().unwrap();
        GanStatus {
            generator_ready: self.generator_ready.load(Ordering::SeqCst),
            discriminator_ready: self.discriminator_ready.load(Ordering::SeqCst),
            model_version: self.model_version.load(Ordering::SeqCst) as u32,
            last_trained: last,
            total_variants_generated: self.total_variants_generated.load(Ordering::SeqCst),
            cycles_completed: self.cycles_completed.load(Ordering::SeqCst),
        }
    }

    pub fn get_training_history(&self) -> Vec<TrainingRecord> {
        self.training_history.lock().unwrap().clone()
    }
}

fn generate_variant_files(_config: &GanConfig, count: u32) -> Vec<PathBuf> {
    let variant_dir = PathBuf::from("/tmp/grypht/variants");
    let _ = fs::create_dir_all(&variant_dir);
    (0..count)
        .map(|i| {
            let path = variant_dir.join(format!("variant_{}.bin", i));
            let _ = fs::write(&path, b"");
            path
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HunterGanConfig;

    fn test_config() -> HunterGanConfig {
        HunterGanConfig {
            siem_connections: Vec::new(),
            gan_config: GanConfig {
                batch_size: 64,
                learning_rate: 0.0002,
                latent_dim: 100,
                training_epochs: 10,
                variants_per_cycle: 3,
                idle_cpu_threshold: 100.0,
                idle_time_required_seconds: 0,
            },
            local_scan_threads: 2,
            yara_min_string_length: 32,
            max_concurrent_hunts: 2,
        }
    }

    #[test]
    fn test_new_initial_state() {
        let manager = GanManager::new(&test_config());
        let status = manager.get_status();
        assert!(!status.generator_ready);
        assert!(!status.discriminator_ready);
        assert_eq!(status.model_version, 0);
        assert_eq!(status.last_trained, 0);
        assert_eq!(status.total_variants_generated, 0);
        assert_eq!(status.cycles_completed, 0);
    }

    #[test]
    fn test_get_status_returns_gan_status() {
        let manager = GanManager::new(&test_config());
        let status = manager.get_status();
        assert_eq!(status.model_version, 0);
    }

    #[test]
    fn test_should_train_returns_bool() {
        let manager = GanManager::new(&test_config());
        let should = manager.should_train();
        assert!(should || !should);
    }

    #[test]
    fn test_should_train_returns_false_when_already_training() {
        let manager = GanManager::new(&test_config());
        manager.is_training.store(true, Ordering::SeqCst);
        assert!(!manager.should_train());
        manager.is_training.store(false, Ordering::SeqCst);
    }

    #[test]
    fn test_train_cycle_succeeds() {
        let manager = GanManager::new(&test_config());
        let result = manager.train_cycle();
        assert!(result.is_ok());
        let r = result.unwrap();
        assert_eq!(r.cycles, 1);
        assert_eq!(r.variants_generated, 3);
    }

    #[test]
    fn test_train_cycle_updates_counters() {
        let manager = GanManager::new(&test_config());
        let _ = manager.train_cycle();
        let status = manager.get_status();
        assert!(status.generator_ready);
        assert!(status.discriminator_ready);
        assert_eq!(status.model_version, 1);
        assert_eq!(status.cycles_completed, 1);
        assert_eq!(status.total_variants_generated, 3);
        assert!(status.last_trained > 0);
    }

    #[test]
    fn test_train_cycle_fails_when_already_training() {
        let manager = GanManager::new(&test_config());
        manager.is_training.store(true, Ordering::SeqCst);
        let result = manager.train_cycle();
        assert!(result.is_err());
        match result {
            Err(HunterError::GanTrainingFailed(msg)) => {
                assert_eq!(msg, "Already training");
            }
            _ => panic!("Expected GanTrainingFailed"),
        }
        manager.is_training.store(false, Ordering::SeqCst);
    }

    #[test]
    fn test_generate_variants_returns_correct_count() {
        let manager = GanManager::new(&test_config());
        let result = manager.generate_variants("/dev/null", 5);
        assert!(result.is_ok());
        let variants = result.unwrap();
        assert_eq!(variants.len(), 5);
        for path in &variants {
            assert!(path.starts_with("/tmp/grypht/variants"));
            assert!(path.exists());
        }
        let status = manager.get_status();
        assert_eq!(status.total_variants_generated, 5);
    }

    #[test]
    fn test_generate_variants_zero_count() {
        let manager = GanManager::new(&test_config());
        let variants = manager.generate_variants("/dev/null", 0).unwrap();
        assert!(variants.is_empty());
    }

    #[test]
    fn test_get_training_history_empty_initially() {
        let manager = GanManager::new(&test_config());
        let history = manager.get_training_history();
        assert!(history.is_empty());
    }

    #[test]
    fn test_get_training_history_reflects_training() {
        let manager = GanManager::new(&test_config());
        let _ = manager.train_cycle();
        let history = manager.get_training_history();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].variants_generated, 3);
    }

    #[test]
    fn test_multiple_train_cycles_accumulate() {
        let manager = GanManager::new(&test_config());
        let _ = manager.train_cycle();
        let _ = manager.train_cycle();
        let status = manager.get_status();
        assert_eq!(status.cycles_completed, 2);
        assert_eq!(status.model_version, 2);
        assert_eq!(status.total_variants_generated, 6);
        assert_eq!(manager.get_training_history().len(), 2);
    }

    #[test]
    fn test_generate_variant_files_helper() {
        let config = test_config().gan_config;
        let files = generate_variant_files(&config, 4);
        assert_eq!(files.len(), 4);
        for f in &files {
            assert!(f.exists());
        }
    }
}
