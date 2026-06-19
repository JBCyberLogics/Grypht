use std::os::unix::net::UnixStream;
use std::io::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::error::EscaError;
use crate::signal::SignalFeatures;

use grypht_bus::{Message, MessageType};

pub struct EscaBusClient {
    stream: Option<UnixStream>,
    bus_path: String,
    endpoint_id: u32,
    sequence: u64,
}

impl EscaBusClient {
    pub fn new(bus_path: &str, endpoint_id: u32) -> Self {
        EscaBusClient {
            stream: None,
            bus_path: bus_path.to_string(),
            endpoint_id,
            sequence: 0,
        }
    }

    pub fn connect(&mut self) -> Result<(), EscaError> {
        let stream = UnixStream::connect(&self.bus_path)
            .map_err(|_| EscaError::BusDisconnected)?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(|_| EscaError::BusDisconnected)?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(|_| EscaError::BusDisconnected)?;
        self.stream = Some(stream);
        Ok(())
    }

    fn send_message(&mut self, msg: &Message) -> Result<(), EscaError> {
        let bytes = msg.to_bytes()
            .map_err(|_| EscaError::BusDisconnected)?;
        let len = bytes.len() as u32;
        let header = len.to_be_bytes();

        let stream = self.stream.as_mut()
            .ok_or(EscaError::BusDisconnected)?;

        stream.write_all(&header)
            .map_err(|_| EscaError::BusDisconnected)?;
        stream.write_all(&bytes)
            .map_err(|_| EscaError::BusDisconnected)?;
        stream.flush()
            .map_err(|_| EscaError::BusDisconnected)?;
        Ok(())
    }

    pub fn send_heartbeat(&mut self) -> Result<(), EscaError> {
        let msg = Message::heartbeat(self.endpoint_id);
        self.send_message(&msg)
    }

    pub fn publish_result(
        &mut self,
        features: &SignalFeatures,
        threat_score: f32,
        verdict_str: &str,
    ) -> Result<(), EscaError> {
        self.sequence += 1;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let payload = EscaResultPayload {
            sequence: self.sequence,
            timestamp_ms: now,
            endpoint_id: self.endpoint_id,
            spectral_energy: features.spectral_energy,
            dominant_freq: features.dominant_freq,
            spectral_entropy: features.spectral_entropy,
            mean: features.mean,
            variance: features.variance,
            skewness: features.skewness,
            kurtosis: features.kurtosis,
            chi_square_stat: features.chi_square_stat,
            threat_score,
            verdict: verdict_str.to_string(),
        };

        let payload_bytes = bincode::serialize(&payload)
            .map_err(|_| EscaError::BusDisconnected)?;

        let msg = Message::new(
            MessageType::Event,
            self.endpoint_id,
            0,
            payload_bytes,
            Vec::new(),
        );

        self.send_message(&msg)
    }
}

#[derive(Debug, Serialize)]
struct EscaResultPayload {
    sequence: u64,
    timestamp_ms: u64,
    endpoint_id: u32,
    spectral_energy: f64,
    dominant_freq: f64,
    spectral_entropy: f64,
    mean: f64,
    variance: f64,
    skewness: f64,
    kurtosis: f64,
    chi_square_stat: f64,
    threat_score: f32,
    verdict: String,
}
