use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum MessageType {
    Request,
    Response,
    Event,
    Heartbeat,
    Error,
    Command,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum DeliveryStatus {
    Delivered,
    Pending,
    Failed,
    Rejected,
    Timeout,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageHeader {
    pub version: u8,
    pub message_type: MessageType,
    pub sequence_number: u64,
    pub timestamp_ms: u64,
    pub sender_id: u32,
    pub recipient_id: u32,
    pub payload_length: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub header: MessageHeader,
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl Message {
    pub fn new(
        msg_type: MessageType,
        sender_id: u32,
        recipient_id: u32,
        payload: Vec<u8>,
        signature: Vec<u8>,
    ) -> Self {
        let now = Utc::now();
        Message {
            header: MessageHeader {
                version: 1,
                message_type: msg_type,
                sequence_number: now.timestamp_nanos_opt().unwrap_or(0) as u64,
                timestamp_ms: now.timestamp_millis() as u64,
                sender_id,
                recipient_id,
                payload_length: payload.len() as u32,
            },
            payload,
            signature,
        }
    }

    pub fn heartbeat(sender_id: u32) -> Self {
        Message::new(
            MessageType::Heartbeat,
            sender_id,
            0,
            Vec::new(),
            Vec::new(),
        )
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, bincode::Error> {
        bincode::serialize(self)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, bincode::Error> {
        bincode::deserialize(bytes)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageReceipt {
    pub message_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub status: DeliveryStatus,
}

impl MessageReceipt {
    pub fn new(status: DeliveryStatus) -> Self {
        MessageReceipt {
            message_id: Uuid::new_v4(),
            timestamp: Utc::now(),
            status,
        }
    }

    pub fn delivered() -> Self {
        Self::new(DeliveryStatus::Delivered)
    }

    pub fn pending() -> Self {
        Self::new(DeliveryStatus::Pending)
    }

    pub fn failed() -> Self {
        Self::new(DeliveryStatus::Failed)
    }
}
