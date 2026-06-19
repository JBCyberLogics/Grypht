use serde::{Deserialize, Serialize};
use crc32fast::Hasher;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum BridgeMessageType {
    Event,
    Command,
    Ack,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeEnvelope {
    pub message_type: BridgeMessageType,
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
    pub crc32: u32,
}

impl BridgeEnvelope {
    pub fn new(message_type: BridgeMessageType, payload: Vec<u8>) -> Self {
        let mut hasher = Hasher::new();
        hasher.update(&payload);
        let crc32 = hasher.finalize();

        BridgeEnvelope {
            message_type,
            payload,
            crc32,
        }
    }

    pub fn verify_integrity(&self) -> bool {
        let mut hasher = Hasher::new();
        hasher.update(&self.payload);
        hasher.finalize() == self.crc32
    }
}
