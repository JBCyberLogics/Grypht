use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;
use tracing::{error, info};

use crate::config::BusConfig;
use crate::endpoint_registry::EndpointId;
use crate::error::BusError;
use crate::message::{Message, MessageType};
use crate::message_router::MessageRouter;

pub struct PlatformIpc {
    config: BusConfig,
    router: Arc<MessageRouter>,
    #[allow(dead_code)]
    endpoint_id: EndpointId,
}

impl PlatformIpc {
    pub fn new(config: &BusConfig, router: Arc<MessageRouter>, endpoint_id: EndpointId) -> Self {
        PlatformIpc {
            config: config.clone(),
            router,
            endpoint_id,
        }
    }

    pub async fn start(&self) -> Result<(), BusError> {
        let socket_path = std::env::var("GRYPHT_BUS_SOCKET")
            .unwrap_or_else(|_| format!("/tmp/grypht_bus_{}.sock", self.config.node_identity));

        let _ = tokio::fs::remove_file(&socket_path).await;

        let listener = UnixListener::bind(&socket_path)
            .map_err(|e| BusError::PlatformError(format!("Failed to bind socket: {}", e)))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = std::fs::metadata(&socket_path)
                .map_err(|e| BusError::PlatformError(e.to_string()))?;
            let mut perms = metadata.permissions();
            perms.set_mode(0o600);
            let _ = std::fs::set_permissions(&socket_path, perms);
        }

        info!("Bus listening on {}", socket_path);

        let router = self.router.clone();

        loop {
            match listener.accept().await {
                Ok((stream, _addr)) => {
                    let router = router.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_connection(stream, router).await {
                            error!("Connection handler error: {}", e);
                        }
                    });
                }
                Err(e) => {
                    error!("Failed to accept connection: {}", e);
                }
            }
        }
    }
}

async fn handle_connection(stream: UnixStream, router: Arc<MessageRouter>) -> Result<(), BusError> {
    let (mut reader, writer) = stream.into_split();
    let (output_tx, mut output_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    tokio::spawn(async move {
        let mut writer = writer;
        while let Some(data) = output_rx.recv().await {
            if writer.write_all(&data).await.is_err() {
                break;
            }
        }
    });

    let mut is_first_message = true;
    let mut client_endpoint_id = 0u32;
    let mut client_conn_id = 0u64;
    let mut length_buf = [0u8; 4];

    loop {
        match reader.read_exact(&mut length_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                if client_endpoint_id != 0 {
                    router.unregister_client(client_endpoint_id, client_conn_id);
                }
                return Ok(());
            }
            Err(e) => {
                if client_endpoint_id != 0 {
                    router.unregister_client(client_endpoint_id, client_conn_id);
                }
                return Err(BusError::ConnectionError(e.to_string()));
            }
        }

        let length = u32::from_be_bytes(length_buf) as usize;
        if length > 1024 * 1024 {
            if client_endpoint_id != 0 {
                router.unregister_client(client_endpoint_id, client_conn_id);
            }
            return Err(BusError::InvalidMessage("frame too large".into()));
        }

        let mut payload = vec![0u8; length];
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|e| BusError::ConnectionError(e.to_string()))?;

        let message: Message =
            bincode::deserialize(&payload).map_err(|e| BusError::InvalidMessage(e.to_string()))?;

        if is_first_message {
            is_first_message = false;

            if message.header.message_type == MessageType::Command
                && message.header.sender_id != 0
                && message.header.recipient_id == 0
                && message.payload.is_empty()
                && message.signature.is_empty()
            {
                client_endpoint_id = message.header.sender_id;
                let (push_rx, conn_id) = router.register_client(client_endpoint_id);
                client_conn_id = conn_id;

                let output_tx_clone = output_tx.clone();
                tokio::spawn(async move {
                    let mut rx = push_rx;
                    while let Some(framed) = rx.recv().await {
                        if output_tx_clone.send(framed).is_err() {
                            break;
                        }
                    }
                });
                info!("Client {} registered for push", client_endpoint_id);
                continue;
            }
        }

        let receipt = router.route(message)?;

        let receipt_bytes =
            bincode::serialize(&receipt).map_err(|_e| BusError::SerializationError)?;
        let len = (receipt_bytes.len() as u32).to_be_bytes();
        let mut framed = Vec::with_capacity(4 + receipt_bytes.len());
        framed.extend_from_slice(&len);
        framed.extend_from_slice(&receipt_bytes);
        if output_tx.send(framed).is_err() {
            if client_endpoint_id != 0 {
                router.unregister_client(client_endpoint_id, client_conn_id);
            }
            return Err(BusError::ConnectionError("writer task died".into()));
        }
    }
}
