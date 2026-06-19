use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use uuid::Uuid;

use grypht_bus::{Message, MessageType};

use crate::error::StaticAIError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisRequest {
    pub request_id: Uuid,
    pub file_path: String,
    pub file_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResultPayload {
    pub request_id: Uuid,
    pub file_hash: String,
    pub file_path: String,
    pub static_ai_score: f64,
    pub verdict: String,
    pub model_name: String,
    pub inference_time_ms: u64,
    pub timestamp_ms: u64,
}

pub struct StaticAiBusClient {
    bus_path: String,
    endpoint_id: u32,
    stream: Option<UnixStream>,
    sequence: u64,
}

impl StaticAiBusClient {
    pub fn new(bus_path: &str, endpoint_id: u32) -> Self {
        StaticAiBusClient {
            bus_path: bus_path.to_string(),
            endpoint_id,
            stream: None,
            sequence: 0,
        }
    }

    pub fn connect(&mut self) -> Result<(), StaticAIError> {
        let stream = UnixStream::connect(&self.bus_path)
            .map_err(|_| StaticAIError::BusDisconnected)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|_| StaticAIError::BusDisconnected)?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|_| StaticAIError::BusDisconnected)?;
        self.stream = Some(stream);
        info!("Connected to bus at {}", self.bus_path);
        Ok(())
    }

    pub fn send_heartbeat(&mut self) -> Result<(), StaticAIError> {
        let msg = Message::heartbeat(self.endpoint_id);
        self.send_message(&msg)
    }

    pub fn publish_result(&mut self, result: &AnalysisResultPayload) -> Result<(), StaticAIError> {
        let payload_bytes = bincode::serialize(result)
            .map_err(|_| StaticAIError::BusDisconnected)?;
        let msg = Message::new(
            MessageType::Event,
            self.endpoint_id,
            0,
            payload_bytes,
            Vec::new(),
        );
        self.send_message(&msg)
    }

    pub fn read_request(&mut self) -> Result<Option<AnalysisRequest>, StaticAIError> {
        loop {
            match self.read_message() {
                Ok(Some(msg)) => {
                    match msg.header.message_type {
                        MessageType::Request | MessageType::Event => {
                            if let Ok(req) = bincode::deserialize::<AnalysisRequest>(&msg.payload) {
                                return Ok(Some(req));
                            }
                            continue;
                        }
                        MessageType::Heartbeat => {
                            continue;
                        }
                        _ => {
                            continue;
                        }
                    }
                }
                Ok(None) => return Ok(None),
                Err(e) => {
                    warn!("Read error: {}", e);
                    return Err(e);
                }
            }
        }
    }

    fn send_message(&mut self, msg: &Message) -> Result<(), StaticAIError> {
        let stream = self.stream.as_mut()
            .ok_or(StaticAIError::BusDisconnected)?;

        let bytes = bincode::serialize(msg)
            .map_err(|_| StaticAIError::BusDisconnected)?;

        let len_bytes = (bytes.len() as u32).to_be_bytes();
        stream.write_all(&len_bytes)
            .map_err(|_| StaticAIError::BusDisconnected)?;
        stream.write_all(&bytes)
            .map_err(|_| StaticAIError::BusDisconnected)?;
        stream.flush()
            .map_err(|_| StaticAIError::BusDisconnected)?;

        self.sequence += 1;
        Ok(())
    }

    fn read_message(&mut self) -> Result<Option<Message>, StaticAIError> {
        let stream = self.stream.as_mut()
            .ok_or(StaticAIError::BusDisconnected)?;

        let mut len_buf = [0u8; 4];
        match stream.read_exact(&mut len_buf) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                return Ok(None);
            }
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                return Ok(None);
            }
            Err(_) => {
                self.stream = None;
                return Err(StaticAIError::BusDisconnected);
            }
        }

        let length = u32::from_be_bytes(len_buf) as usize;
        if length > 1024 * 1024 {
            return Err(StaticAIError::BusDisconnected);
        }

        let mut payload = vec![0u8; length];
        stream.read_exact(&mut payload)
            .map_err(|_| StaticAIError::BusDisconnected)?;

        let msg = bincode::deserialize(&payload)
            .map_err(|_| StaticAIError::BusDisconnected)?;

        Ok(Some(msg))
    }
}
