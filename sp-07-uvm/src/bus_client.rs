use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use grypht_bus::message::{Message, MessageType};
use tracing::{info, warn};

use crate::error::UvmError;
use crate::vm::sandbox::ExecutionResult;

pub struct UvmBusClient {
    bus_path: String,
    endpoint_id: u32,
    stream: Option<UnixStream>,
    sequence: u64,
}

impl UvmBusClient {
    pub fn new(bus_path: &str, endpoint_id: u32) -> Self {
        UvmBusClient {
            bus_path: bus_path.to_string(),
            endpoint_id,
            stream: None,
            sequence: 0,
        }
    }

    pub fn connect(&mut self) -> Result<(), UvmError> {
        let stream = UnixStream::connect(&self.bus_path)
            .map_err(|_| UvmError::BusDisconnected)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|_| UvmError::BusDisconnected)?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|_| UvmError::BusDisconnected)?;
        self.stream = Some(stream);
        info!("Connected to bus at {}", self.bus_path);
        Ok(())
    }

    pub fn send_heartbeat(&mut self) -> Result<(), UvmError> {
        let msg = Message::heartbeat(self.endpoint_id);
        self.send_message(&msg)
    }

    pub fn publish_execution_result(&mut self, result: &ExecutionResult) -> Result<(), UvmError> {
        let payload = bincode::serialize(result)
            .map_err(|_| UvmError::BusDisconnected)?;

        let msg = Message::new(
            MessageType::Event,
            self.endpoint_id,
            0,
            payload,
            Vec::new(),
        );
        self.send_message(&msg)
    }

    pub fn listen_for_analysis_requests(&mut self) -> Result<Vec<Vec<u8>>, UvmError> {
        let mut requests = Vec::new();

        loop {
            match self.read_message() {
                Ok(Some(msg)) => {
                    match msg.header.message_type {
                        MessageType::Request => {
                            requests.push(msg.payload);
                        }
                        MessageType::Heartbeat => {
                            continue;
                        }
                        _ => {}
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    warn!("Read error: {}", e);
                    break;
                }
            }
        }

        Ok(requests)
    }

    fn send_message(&mut self, msg: &Message) -> Result<(), UvmError> {
        let stream = self.stream.as_mut()
            .ok_or(UvmError::BusDisconnected)?;

        let bytes = bincode::serialize(msg)
            .map_err(|_| UvmError::BusDisconnected)?;

        let len_bytes = (bytes.len() as u32).to_be_bytes();
        stream.write_all(&len_bytes)
            .map_err(|_| UvmError::BusDisconnected)?;
        stream.write_all(&bytes)
            .map_err(|_| UvmError::BusDisconnected)?;
        stream.flush()
            .map_err(|_| UvmError::BusDisconnected)?;

        self.sequence += 1;
        Ok(())
    }

    fn read_message(&mut self) -> Result<Option<Message>, UvmError> {
        let stream = self.stream.as_mut()
            .ok_or(UvmError::BusDisconnected)?;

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
                return Err(UvmError::BusDisconnected);
            }
        }

        let length = u32::from_be_bytes(len_buf) as usize;
        if length > 1024 * 1024 {
            return Err(UvmError::BusDisconnected);
        }

        let mut payload = vec![0u8; length];
        stream.read_exact(&mut payload)
            .map_err(|_| UvmError::BusDisconnected)?;

        let msg = bincode::deserialize(&payload)
            .map_err(|_| UvmError::BusDisconnected)?;

        Ok(Some(msg))
    }
}
