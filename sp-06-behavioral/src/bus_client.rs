use std::io::Write;

use grypht_bus::message::{Message, MessageType};
use serde::Serialize;
use tracing::info;

use crate::error::BehavioralError;

pub struct BehavioralBusClient {
    bus_path: String,
    endpoint_id: u32,
    stream: Option<std::os::unix::net::UnixStream>,
}

impl BehavioralBusClient {
    pub fn new(bus_path: &str, endpoint_id: u32) -> Self {
        BehavioralBusClient {
            bus_path: bus_path.to_string(),
            endpoint_id,
            stream: None,
        }
    }

    pub fn connect(&mut self) -> Result<(), BehavioralError> {
        let stream = std::os::unix::net::UnixStream::connect(&self.bus_path)
            .map_err(|_| BehavioralError::BusDisconnected)?;
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .map_err(|_| BehavioralError::BusDisconnected)?;
        self.stream = Some(stream);
        info!("Connected to bus at {}", self.bus_path);
        Ok(())
    }

    pub fn send_heartbeat(&mut self) -> Result<(), BehavioralError> {
        let msg = Message::heartbeat(self.endpoint_id);
        self.send_message(&msg)
    }

    pub fn publish_anomaly<T: Serialize>(&mut self, payload: &T) -> Result<(), BehavioralError> {
        let payload_bytes = bincode::serialize(payload)
            .map_err(|e| BehavioralError::AnomalyDetectionFailed(e.to_string()))?;
        let msg = Message::new(
            MessageType::Event,
            self.endpoint_id,
            0,
            payload_bytes,
            Vec::new(),
        );
        self.send_message(&msg)
    }

    fn send_message(&mut self, msg: &Message) -> Result<(), BehavioralError> {
        let bytes = msg
            .to_bytes()
            .map_err(|e| BehavioralError::AnomalyDetectionFailed(e.to_string()))?;
        let len = (bytes.len() as u32).to_be_bytes();
        let stream = self
            .stream
            .as_mut()
            .ok_or(BehavioralError::BusDisconnected)?;
        stream
            .write_all(&len)
            .map_err(|_| BehavioralError::BusDisconnected)?;
        stream
            .write_all(&bytes)
            .map_err(|_| BehavioralError::BusDisconnected)?;
        Ok(())
    }
}
