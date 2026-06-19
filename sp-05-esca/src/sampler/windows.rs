use crate::error::EscaError;
use crate::sampler::Sampler;

pub struct WindowsSampler;

impl Sampler for WindowsSampler {
    fn start(&mut self) -> Result<(), EscaError> {
        Err(EscaError::UnsupportedPlatform)
    }

    fn stop(&mut self) -> Result<(), EscaError> {
        Err(EscaError::UnsupportedPlatform)
    }

    fn next_sample(&mut self) -> Result<Vec<f32>, EscaError> {
        Err(EscaError::UnsupportedPlatform)
    }
}
