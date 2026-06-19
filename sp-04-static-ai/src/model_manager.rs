use std::path::PathBuf;

use ndarray::ArrayD;

use crate::config::AIConfig;
use crate::error::StaticAIError;
use crate::inference_engine::InferenceEngine;

#[derive(Debug, Clone)]
pub enum Verdict {
    Benign,
    LikelyBenign,
    Uncertain,
    LikelyMalicious,
    Malicious,
}

pub struct ModelHealth {
    pub models_loaded: usize,
    pub models_total: usize,
    pub ready: bool,
}

pub struct ModelManager {
    config: AIConfig,
    models: Vec<InferenceEngine>,
}

impl ModelManager {
    pub fn new(config: &AIConfig) -> Result<Self, StaticAIError> {
        Ok(ModelManager {
            config: config.clone(),
            models: Vec::new(),
        })
    }

    pub fn load_models(&mut self) -> Result<(), StaticAIError> {
        let model_dir = PathBuf::from(&self.config.model_directory);
        for model_name in &self.config.models_to_load {
            let model_path = model_dir.join(format!("{}_model.onnx", model_name));
            let engine = InferenceEngine::new(&model_path, &self.config.execution_provider)?;
            self.models.push(engine);
        }
        Ok(())
    }

    pub fn run_inference(&mut self, features: &[f32; 512]) -> Result<Vec<f32>, StaticAIError> {
        if self.models.is_empty() {
            return Ok(Vec::new());
        }

        let input = ndarray::Array2::from_shape_vec((1, 512), features.to_vec())
            .map_err(|e| StaticAIError::InferenceFailed(format!("input shape: {}", e)))?;
        let dyn_input: ArrayD<f32> = input.into_dyn();

        let mut scores = Vec::with_capacity(self.models.len());
        for engine in &mut self.models {
            let score = engine.run(&dyn_input)?;
            scores.push(score);
        }
        Ok(scores)
    }

    pub fn get_loaded_model_names(&self) -> Vec<String> {
        self.config.models_to_load.clone()
    }

    pub fn health_check(&self) -> ModelHealth {
        ModelHealth {
            models_loaded: self.models.len(),
            models_total: self.config.models_to_load.len(),
            ready: self.models.len() == self.config.models_to_load.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AIConfig;

    fn test_config() -> AIConfig {
        AIConfig {
            models_to_load: vec!["test_model".into()],
            execution_provider: "CPU".into(),
            inference_precision: "FP32".into(),
            thread_pool_size: 2,
            cache_max_entries: 100,
            max_file_size_bytes: 1024,
            max_concurrent_analyses: 2,
            model_directory: "/tmp/grypht_test_models".into(),
        }
    }

    #[test]
    fn test_model_manager_new() {
        let config = test_config();
        let manager = ModelManager::new(&config).unwrap();
        assert!(manager.models.is_empty());
    }

    #[test]
    fn test_health_check_empty() {
        let config = test_config();
        let manager = ModelManager::new(&config).unwrap();
        let health = manager.health_check();
        assert_eq!(health.models_loaded, 0);
        assert_eq!(health.models_total, 1);
        assert!(!health.ready);
    }

    #[test]
    fn test_run_inference_no_models() {
        let config = test_config();
        let mut manager = ModelManager::new(&config).unwrap();
        let features = [0.0f32; 512];
        let scores = manager.run_inference(&features).unwrap();
        assert!(scores.is_empty());
    }

    #[test]
    fn test_get_loaded_model_names() {
        let config = test_config();
        let manager = ModelManager::new(&config).unwrap();
        let names = manager.get_loaded_model_names();
        assert_eq!(names, vec!["test_model"]);
    }

    #[test]
    fn test_health_check_zero_models() {
        let config = AIConfig {
            models_to_load: vec![],
            ..test_config()
        };
        let manager = ModelManager::new(&config).unwrap();
        let health = manager.health_check();
        assert_eq!(health.models_loaded, 0);
        assert_eq!(health.models_total, 0);
        assert!(health.ready);
    }

    #[test]
    fn test_verdict_variants() {
        match Verdict::Benign {
            Verdict::Benign => {}
            _ => panic!("expected Benign"),
        }
        match Verdict::LikelyBenign {
            Verdict::LikelyBenign => {}
            _ => panic!("expected LikelyBenign"),
        }
        match Verdict::Uncertain {
            Verdict::Uncertain => {}
            _ => panic!("expected Uncertain"),
        }
        match Verdict::LikelyMalicious {
            Verdict::LikelyMalicious => {}
            _ => panic!("expected LikelyMalicious"),
        }
        match Verdict::Malicious {
            Verdict::Malicious => {}
            _ => panic!("expected Malicious"),
        }
    }

    #[test]
    fn test_model_health_struct() {
        let health = ModelHealth {
            models_loaded: 2,
            models_total: 5,
            ready: false,
        };
        assert_eq!(health.models_loaded, 2);
        assert_eq!(health.models_total, 5);
        assert!(!health.ready);
    }
}
