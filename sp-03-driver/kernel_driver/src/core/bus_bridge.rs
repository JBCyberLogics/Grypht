use crc32fast::Hasher;
use grypht_bus::MessageType;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeEnvelope {
    pub message_type: MessageType,
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
    pub crc32: u32,
}

impl BridgeEnvelope {
    pub fn new(message_type: MessageType, payload: Vec<u8>) -> Self {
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

    pub fn to_bus_message(&self) -> Result<grypht_bus::Message, bincode::Error> {
        let bytes = bincode::serialize(self)?;
        Ok(grypht_bus::Message::new(
            self.message_type,
            1,
            0,
            bytes,
            Vec::new(),
        ))
    }
}
