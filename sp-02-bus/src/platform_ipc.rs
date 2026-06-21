use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tracing::{error, info};

use crate::config::BusConfig;
use crate::endpoint_registry::EndpointId;
use crate::error::BusError;
use crate::message::{Message, MessageType};
use crate::message_router::MessageRouter;

#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

pub struct PlatformIpc {
    config: BusConfig,
    router: Arc<MessageRouter>,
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
        #[cfg(unix)]
        {
            self.start_unix().await
        }
        #[cfg(windows)]
        {
            self.start_named_pipe().await
        }
    }

    #[cfg(unix)]
    async fn start_unix(&self) -> Result<(), BusError> {
        let socket_path = std::env::var("GRYPHT_BUS_SOCKET")
            .unwrap_or_else(|_| format!("/tmp/grypht_bus_{}.sock", self.config.node_identity));

        let _ = tokio::fs::remove_file(&socket_path).await;

        let listener = UnixListener::bind(&socket_path)
            .map_err(|e| BusError::PlatformError(format!("Failed to bind socket: {}", e)))?;

        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(metadata) = std::fs::metadata(&socket_path) {
                let mut perms = metadata.permissions();
                perms.set_mode(0o600);
                let _ = std::fs::set_permissions(&socket_path, perms);
            }
        }

        info!("Bus listening on unix socket: {}", socket_path);

        let router = self.router.clone();

        loop {
            match listener.accept().await {
                Ok((stream, _addr)) => {
                    let router = router.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_unix_connection(stream, router).await {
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

    #[cfg(windows)]
    async fn start_named_pipe(&self) -> Result<(), BusError> {
        let pipe_name = std::env::var("GRYPHT_BUS_SOCKET")
            .unwrap_or_else(|_| format!(r"\\.\pipe\grypht_bus_{}", self.config.node_identity));

        info!("Bus listening on named pipe: {}", pipe_name);

        let router = self.router.clone();

        loop {
            match tokio::net::windows::named_pipe::ServerOptions::new()
                .first_pipe_instance(true)
                .create(pipe_name.as_str())
            {
                Ok(pipe) => {
                    let router = router.clone();
                    let pipe_name_clone = pipe_name.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_named_pipe_connection(pipe, router, &pipe_name_clone).await {
                            error!("Named pipe handler error: {}", e);
                        }
                    });
                }
                Err(e) => {
                    error!("Failed to create named pipe: {}", e);
                }
            }
        }
    }
}

#[cfg(unix)]
async fn handle_unix_connection(
    stream: UnixStream,
    router: Arc<MessageRouter>,
) -> Result<(), BusError> {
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

    handle_framed_io(&mut reader, output_tx, router).await
}

#[cfg(windows)]
async fn handle_named_pipe_connection(
    mut pipe: tokio::net::windows::named_pipe::NamedPipeServer,
    router: Arc<MessageRouter>,
    _pipe_name: &str,
) -> Result<(), BusError> {
    pipe.connect().await
        .map_err(|e| BusError::ConnectionError(e.to_string()))?;

    let (mut reader, writer) = pipe.split();
    let (output_tx, mut output_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    tokio::spawn(async move {
        use tokio::io::AsyncWrite;
        let mut writer = writer;
        while let Some(data) = output_rx.recv().await {
            if writer.write_all(&data).await.is_err() {
                break;
            }
        }
    });

    handle_framed_io(&mut reader, output_tx, router).await
}

async fn handle_framed_io(
    reader: &mut (impl AsyncReadExt + Unpin),
    output_tx: mpsc::UnboundedSender<Vec<u8>>,
    router: Arc<MessageRouter>,
) -> Result<(), BusError> {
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
