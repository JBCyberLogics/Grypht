use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

use crate::endpoint_registry::EndpointId;
use crate::error::BusError;
use crate::message::{Message, MessageReceipt};

pub type SealedMessage = Message;

struct RemoteClient {
    conn_id: u64,
    tx: mpsc::UnboundedSender<Vec<u8>>,
}

pub struct MessageRouter {
    channels: Arc<RwLock<HashMap<EndpointId, mpsc::Sender<SealedMessage>>>>,
    receivers: Arc<RwLock<HashMap<EndpointId, mpsc::Receiver<SealedMessage>>>>,
    remote_clients: Arc<RwLock<HashMap<EndpointId, RemoteClient>>>,
    next_conn_id: AtomicU64,
    capacity: usize,
}

impl MessageRouter {
    pub fn new(capacity: usize) -> Self {
        MessageRouter {
            channels: Arc::new(RwLock::new(HashMap::new())),
            receivers: Arc::new(RwLock::new(HashMap::new())),
            remote_clients: Arc::new(RwLock::new(HashMap::new())),
            next_conn_id: AtomicU64::new(1),
            capacity,
        }
    }

    pub fn route(&self, msg: SealedMessage) -> Result<MessageReceipt, BusError> {
        let recipient = msg.header.recipient_id;

        // Try local channels first
        let local = self.channels.read();
        if let Some(tx) = local.get(&recipient) {
            let tx_clone = tx.clone();
            tokio::spawn(async move {
                let _ = tx_clone.try_send(msg);
            });
            return Ok(MessageReceipt::delivered());
        }
        drop(local);

        // Try remote clients
        let remote = self.remote_clients.read();
        if let Some(client) = remote.get(&recipient) {
            if let Ok(msg_bytes) = msg.to_bytes() {
                let len = (msg_bytes.len() as u32).to_be_bytes();
                let mut framed = Vec::with_capacity(4 + msg_bytes.len());
                framed.extend_from_slice(&len);
                framed.extend_from_slice(&msg_bytes);
                let _ = client.tx.send(framed);
            }
            return Ok(MessageReceipt::delivered());
        }

        Err(BusError::EndpointNotFound(recipient))
    }

    pub fn create_channel(&self, endpoint: EndpointId) -> Result<(), BusError> {
        let (tx, rx) = mpsc::channel(self.capacity);
        let mut senders = self.channels.write();
        senders.insert(endpoint, tx);
        let mut recvs = self.receivers.write();
        recvs.insert(endpoint, rx);
        Ok(())
    }

    pub async fn receive_for(&self, endpoint: EndpointId) -> Result<SealedMessage, BusError> {
        let mut rx = {
            let mut recvs = self.receivers.write();
            recvs
                .remove(&endpoint)
                .ok_or(BusError::EndpointNotFound(endpoint))?
        };
        let msg = rx.recv().await.ok_or(BusError::ShuttingDown)?;
        {
            let mut recvs = self.receivers.write();
            recvs.insert(endpoint, rx);
        }
        Ok(msg)
    }

    pub fn remove_channel(&self, endpoint: EndpointId) -> Result<(), BusError> {
        let mut senders = self.channels.write();
        senders.remove(&endpoint);
        let mut recvs = self.receivers.write();
        recvs.remove(&endpoint);
        Ok(())
    }

    pub fn register_client(&self, endpoint: EndpointId) -> (mpsc::UnboundedReceiver<Vec<u8>>, u64) {
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::unbounded_channel();
        let mut clients = self.remote_clients.write();
        clients.insert(endpoint, RemoteClient { conn_id, tx });
        (rx, conn_id)
    }

    pub fn unregister_client(&self, endpoint: EndpointId, conn_id: u64) {
        let mut clients = self.remote_clients.write();
        if let Some(client) = clients.get(&endpoint) {
            if client.conn_id == conn_id {
                clients.remove(&endpoint);
            }
        }
    }

    pub fn channel_count(&self) -> usize {
        let sender = self.channels.read();
        sender.len()
    }
}
