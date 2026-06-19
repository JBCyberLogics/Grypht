pub mod config;
pub mod error;
pub mod sampler;
pub mod signal;
pub mod detector;
pub mod bus_client;

pub use config::EscaConfig;
pub use error::EscaError;
pub use sampler::{Sampler, SamplerConfig, create_sampler};
pub use signal::{SignalProcessor, SignalFeatures};
pub use signal::fft_processor::FftProcessor;
pub use signal::statistical_tests::StatisticalAnalyzer;
pub use detector::{EscaDetector, EscaThreat};
pub use bus_client::EscaBusClient;
