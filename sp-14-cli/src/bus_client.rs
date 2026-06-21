use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tracing::debug;

use crate::error::CliError;

#[cfg(unix)]
use tokio::net::UnixStream as PlatformStream;
#[cfg(windows)]
use tokio::net::windows::named_pipe::NamedPipeClient as PlatformStream;

pub struct BusClient {
    stream: bool,
    socket_path: String,
    timeout_secs: u64,
}

impl BusClient {
    pub fn new(socket_path: &str, timeout_secs: u64) -> Self {
        BusClient {
            stream: false,
            socket_path: socket_path.to_string(),
            timeout_secs,
        }
    }

    #[cfg(unix)]
    pub async fn connect(&mut self) -> Result<(), CliError> {
        let _ = PlatformStream::connect(&self.socket_path).await.map_err(|e| {
            CliError::BusConnectionFailed(format!("Cannot connect to {}: {}", self.socket_path, e))
        })?;
        debug!("Connected to bus at {}", self.socket_path);
        self.stream = true;
        Ok(())
    }

    #[cfg(windows)]
    pub async fn connect(&mut self) -> Result<(), CliError> {
        use tokio::net::windows::named_pipe::ClientOptions;
        let _ = ClientOptions::new().open(&self.socket_path).await.map_err(|e| {
            CliError::BusConnectionFailed(format!("Cannot connect to {}: {}", self.socket_path, e))
        })?;
        debug!("Connected to bus at {}", self.socket_path);
        self.stream = true;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn is_connected(&self) -> bool {
        self.stream
    }

    pub async fn send_request(&mut self, request_type: &str, params: Value) -> Result<Value, CliError> {
        if !self.stream {
            return Err(CliError::BusDisconnected);
        }

        let body = serde_json::json!({
            "type": request_type,
            "params": params,
        });
        let body_bytes = serde_json::to_vec(&body)?;

        let len = (body_bytes.len() as u32).to_be_bytes();
        let mut framed = Vec::with_capacity(4 + body_bytes.len());
        framed.extend_from_slice(&len);
        framed.extend_from_slice(&body_bytes);

        let mut stream = self.open_stream().await?;

        stream.write_all(&framed).await.map_err(|e| CliError::BusConnectionFailed(e.to_string()))?;

        let mut len_buf = [0u8; 4];
        let read_fut = stream.read_exact(&mut len_buf);
        let result = if self.timeout_secs > 0 {
            timeout(Duration::from_secs(self.timeout_secs), read_fut).await
                .map_err(|_| CliError::RequestTimeout(self.timeout_secs))?
        } else {
            read_fut.await
        };
        result.map_err(|e| CliError::BusConnectionFailed(e.to_string()))?;

        let response_len = u32::from_be_bytes(len_buf) as usize;
        if response_len > 1024 * 1024 {
            return Err(CliError::InvalidResponse("response too large".into()));
        }

        let mut response_buf = vec![0u8; response_len];
        stream.read_exact(&mut response_buf).await.map_err(|e| {
            CliError::BusConnectionFailed(e.to_string())
        })?;

        let response: Value = serde_json::from_slice(&response_buf)?;
        Ok(response)
    }

    #[cfg(unix)]
    async fn open_stream(&self) -> Result<PlatformStream, CliError> {
        PlatformStream::connect(&self.socket_path).await
            .map_err(|e| CliError::BusConnectionFailed(e.to_string()))
    }

    #[cfg(windows)]
    async fn open_stream(&self) -> Result<PlatformStream, CliError> {
        tokio::net::windows::named_pipe::ClientOptions::new()
            .open(&self.socket_path).await
            .map_err(|e| CliError::BusConnectionFailed(e.to_string()))
    }

    pub async fn disconnect(&mut self) {
        self.stream = false;
    }
}
