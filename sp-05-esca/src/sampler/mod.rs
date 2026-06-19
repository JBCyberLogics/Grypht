use crate::error::EscaError;

pub trait Sampler: Send {
    fn start(&mut self) -> Result<(), EscaError>;
    fn stop(&mut self) -> Result<(), EscaError>;
    fn next_sample(&mut self) -> Result<Vec<f32>, EscaError>;
}

#[derive(Debug, Clone)]
pub struct SamplerConfig {
    pub buffer_size: usize,
    pub sample_interval_us: u64,
    pub scale_factor: f32,
    pub channels: u8,
}

impl Default for SamplerConfig {
    fn default() -> Self {
        SamplerConfig {
            buffer_size: 1024,
            sample_interval_us: 2,
            scale_factor: 1e-5,
            channels: 2,
        }
    }
}

cfg_if::cfg_if! {
    if #[cfg(target_os = "linux")] {
        mod linux;
        pub use linux::LinuxSampler;

        pub fn create_sampler(config: &SamplerConfig) -> Result<Box<dyn Sampler>, EscaError> {
            LinuxSampler::new(config).map(|s| Box::new(s) as Box<dyn Sampler>)
        }
    } else if #[cfg(target_os = "windows")] {
        mod windows;
        pub use windows::WindowsSampler;

        pub fn create_sampler(_config: &SamplerConfig) -> Result<Box<dyn Sampler>, EscaError> {
            Err(EscaError::UnsupportedPlatform)
        }
    } else {
        compile_error!("Unsupported platform for ESCA sampler");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sampler_config_default() {
        let config = SamplerConfig::default();
        assert_eq!(config.buffer_size, 1024);
        assert_eq!(config.sample_interval_us, 2);
        assert!((config.scale_factor - 1e-5).abs() < 1e-10);
        assert_eq!(config.channels, 2);
    }

    #[test]
    fn test_sampler_config_custom() {
        let config = SamplerConfig {
            buffer_size: 512,
            sample_interval_us: 10,
            scale_factor: 2.5e-5,
            channels: 4,
        };
        assert_eq!(config.buffer_size, 512);
        assert_eq!(config.sample_interval_us, 10);
        assert!((config.scale_factor - 2.5e-5).abs() < 1e-10);
        assert_eq!(config.channels, 4);
    }
}
