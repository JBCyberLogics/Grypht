use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use grypht_bus::message::{Message, MessageType};
use tracing::info;

use crate::error::HunterError;

pub struct HunterBusClient {
    socket_path: String,
    stream: Option<UnixStream>,
}

impl HunterBusClient {
    pub fn new(socket_path: &str) -> Self {
        HunterBusClient {
            socket_path: socket_path.to_string(),
            stream: None,
        }
    }

    pub fn connect(&mut self) -> Result<(), HunterError> {
        let stream = UnixStream::connect(&self.socket_path)
            .map_err(|e| HunterError::BusError(e.to_string()))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| HunterError::BusError(e.to_string()))?;
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| HunterError::BusError(e.to_string()))?;
        self.stream = Some(stream);
        info!("Hunter-GAN connected to bus at {}", self.socket_path);
        Ok(())
    }

    pub fn register_endpoint(&mut self, endpoint_id: u32, name: &str) -> Result<(), HunterError> {
        let msg = Message::new(
            MessageType::Request,
            endpoint_id,
            0,
            format!("register:{}", name).into_bytes(),
            Vec::new(),
        );
        self.send_message(&msg)
    }

    pub fn send_heartbeat(&mut self, endpoint_id: u32) -> Result<(), HunterError> {
        let msg = Message::heartbeat(endpoint_id);
        self.send_message(&msg)
    }

    pub fn send_containment_result(
        &mut self,
        threat_report: &[u8],
        endpoint_id: u32,
        recipient_id: u32,
    ) -> Result<(), HunterError> {
        let msg = Message::new(
            MessageType::Event,
            endpoint_id,
            recipient_id,
            threat_report.to_vec(),
            Vec::new(),
        );
        self.send_message(&msg)
    }

    pub fn read_containment_event(&mut self) -> Result<Option<Vec<u8>>, HunterError> {
        let stream = self
            .stream
            .as_mut()
            .ok_or_else(|| HunterError::BusError("Not connected".into()))?;

        let mut len_buf = [0u8; 4];
        match stream.read_exact(&mut len_buf) {
            Ok(_) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Ok(None)
            }
            Err(e) => return Err(HunterError::BusError(e.to_string())),
        }

        let length = u32::from_be_bytes(len_buf) as usize;
        if length > 1024 * 1024 {
            return Err(HunterError::BusError("Frame too large".into()));
        }

        let mut payload = vec![0u8; length];
        stream
            .read_exact(&mut payload)
            .map_err(|e| HunterError::BusError(e.to_string()))?;

        let msg: Message =
            bincode::deserialize(&payload).map_err(|e| HunterError::BusError(e.to_string()))?;

        if msg.header.message_type == MessageType::Command && msg.header.sender_id == 6 {
            Ok(Some(msg.payload))
        } else {
            Ok(None)
        }
    }

    fn send_message(&mut self, msg: &Message) -> Result<(), HunterError> {
        let stream = self
            .stream
            .as_mut()
            .ok_or_else(|| HunterError::BusError("Not connected".into()))?;

        let bytes = msg
            .to_bytes()
            .map_err(|e| HunterError::BusError(e.to_string()))?;
        let len = (bytes.len() as u32).to_be_bytes();

        stream
            .write_all(&len)
            .map_err(|e| HunterError::BusError(e.to_string()))?;
        stream
            .write_all(&bytes)
            .map_err(|e| HunterError::BusError(e.to_string()))?;
        stream
            .flush()
            .map_err(|e| HunterError::BusError(e.to_string()))?;

        Ok(())
    }
}
