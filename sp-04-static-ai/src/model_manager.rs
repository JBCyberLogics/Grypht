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
