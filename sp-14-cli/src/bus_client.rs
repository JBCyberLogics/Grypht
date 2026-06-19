use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::timeout;
use tracing::debug;

use crate::error::CliError;

pub struct BusClient {
    stream: Option<UnixStream>,
    socket_path: String,
    timeout_secs: u64,
}

impl BusClient {
    pub fn new(socket_path: &str, timeout_secs: u64) -> Self {
        BusClient {
            stream: None,
            socket_path: socket_path.to_string(),
            timeout_secs,
        }
    }

    pub async fn connect(&mut self) -> Result<(), CliError> {
        let stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
            CliError::BusConnectionFailed(format!("Cannot connect to {}: {}", self.socket_path, e))
        })?;
        debug!("Connected to bus at {}", self.socket_path);
        self.stream = Some(stream);
        Ok(())
    }

    #[allow(dead_code)]
    pub fn is_connected(&self) -> bool {
        self.stream.is_some()
    }

    pub async fn send_request(&mut self, request_type: &str, params: Value) -> Result<Value, CliError> {
        let stream = self.stream.as_mut().ok_or(CliError::BusDisconnected)?;

        let body = serde_json::json!({
            "type": request_type,
            "params": params,
        });
        let body_bytes = serde_json::to_vec(&body)?;

        let len = (body_bytes.len() as u32).to_be_bytes();
        let mut framed = Vec::with_capacity(4 + body_bytes.len());
        framed.extend_from_slice(&len);
        framed.extend_from_slice(&body_bytes);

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

    pub async fn disconnect(&mut self) {
        if let Some(mut stream) = self.stream.take() {
            let _ = stream.shutdown().await;
        }
    }
}
