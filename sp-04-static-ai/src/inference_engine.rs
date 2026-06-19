use std::path::Path;
use std::time::Duration;

use ort::ep;
use ort::session::Session;
use ort::value::TensorRef;

use crate::error::StaticAIError;

pub struct InferenceEngine {
    session: Session,
    name: String,
    #[allow(dead_code)]
    provider: String,
}

impl InferenceEngine {
    pub fn new(model_path: &Path, provider: &str) -> Result<Self, StaticAIError> {
        if !model_path.exists() {
            return Err(StaticAIError::ModelLoadFailed(format!(
                "Model not found: {}",
                model_path.display()
            )));
        }

        let mut builder = Session::builder()
            .map_err(|e| StaticAIError::ModelLoadFailed(format!("builder: {}", e)))?;

        match provider {
            "CUDA" => {
                builder = builder
                    .with_execution_providers([ep::CUDA::default().build()])
                    .map_err(|e| StaticAIError::ModelLoadFailed(format!("cuda: {}", e)))?;
            }
            _ => {
                builder = builder
                    .with_execution_providers([ep::CPU::default().build()])
                    .map_err(|e| StaticAIError::ModelLoadFailed(format!("cpu: {}", e)))?;
            }
        }

        let session = builder
            .commit_from_file(model_path)
            .map_err(|e| StaticAIError::ModelLoadFailed(format!("load: {}", e)))?;

        let name = model_path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "unknown".into());

        Ok(InferenceEngine {
            session,
            name,
            provider: provider.to_string(),
        })
    }

    pub fn run(&mut self, input: &ndarray::ArrayD<f32>) -> Result<f32, StaticAIError> {
        let data = input
            .as_slice_memory_order()
            .ok_or_else(|| StaticAIError::InferenceFailed("non-contiguous input".into()))?;
        let shape = input.shape().to_vec();
        let tensor = TensorRef::from_array_view((shape, data))
            .map_err(|e| StaticAIError::InferenceFailed(format!("tensor: {}", e)))?;

        let outputs = self
            .session
            .run(ort::inputs![tensor])
            .map_err(|e| StaticAIError::InferenceFailed(format!("run: {}", e)))?;

        if outputs.len() == 0 {
            return Err(StaticAIError::InferenceFailed("no outputs".into()));
        }

        let output = &outputs[0];

        if let Ok(array) = output.try_extract_array::<f32>() {
            let max_score = array.iter().copied().fold(f32::NEG_INFINITY, f32::max);
            Ok(max_score.max(0.0).min(1.0))
        } else if let Ok(array) = output.try_extract_array::<f64>() {
            let max_score = array.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            Ok((max_score as f32).max(0.0).min(1.0))
        } else {
            Err(StaticAIError::InferenceFailed(
                "unsupported output type".into(),
            ))
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn benchmark(&mut self) -> Duration {
        let input = ndarray::Array1::from(vec![0.0f32; 512]).into_dyn();
        let start = std::time::Instant::now();
        for _ in 0..10 {
            let _ = self.run(&input);
        }
        Duration::from_nanos(start.elapsed().as_nanos() as u64 / 10)
    }
}
