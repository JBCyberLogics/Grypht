use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

#[derive(Debug)]
pub struct BridgeBusClient {
    socket_path: String,
    timeout_secs: u64,
}

impl BridgeBusClient {
    pub fn new(socket_path: &str, timeout_secs: u64) -> Self {
        BridgeBusClient {
            socket_path: socket_path.to_string(),
            timeout_secs,
        }
    }

    pub fn send_request(&self, request_type: &str, params: Value) -> Result<String, String> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;

        rt.block_on(self.send_request_async(request_type, params))
    }

    async fn send_request_async(&self, request_type: &str, params: Value) -> Result<String, String> {
        let mut stream = self.open_stream().await?;

        let body = serde_json::json!({
            "type": request_type,
            "params": params,
        });
        let body_bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;

        let len = (body_bytes.len() as u32).to_be_bytes();
        let mut framed = Vec::with_capacity(4 + body_bytes.len());
        framed.extend_from_slice(&len);
        framed.extend_from_slice(&body_bytes);

        stream.write_all(&framed).await.map_err(|e| e.to_string())?;

        let mut len_buf = [0u8; 4];
        let read_fut = stream.read_exact(&mut len_buf);
        if self.timeout_secs > 0 {
            timeout(Duration::from_secs(self.timeout_secs), read_fut)
                .await
                .map_err(|_| format!("request timed out after {}s", self.timeout_secs))?
                .map_err(|e| e.to_string())?;
        } else {
            read_fut.await.map_err(|e| e.to_string())?;
        }

        let response_len = u32::from_be_bytes(len_buf) as usize;
        if response_len > 1024 * 1024 {
            return Err("response too large".into());
        }

        let mut response_buf = vec![0u8; response_len];
        stream.read_exact(&mut response_buf).await.map_err(|e| e.to_string())?;

        let _response: Value = serde_json::from_slice(&response_buf).map_err(|e| e.to_string())?;

        String::from_utf8(response_buf).map_err(|e| e.to_string())
    }

    #[cfg(unix)]
    async fn open_stream(&self) -> Result<tokio::net::UnixStream, String> {
        tokio::net::UnixStream::connect(&self.socket_path)
            .await
            .map_err(|e| format!("connect failed: {}", e))
    }

    #[cfg(windows)]
    async fn open_stream(&self) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, String> {
        tokio::net::windows::named_pipe::ClientOptions::new()
            .open(&self.socket_path)
            .await
            .map_err(|e| format!("connect failed: {}", e))
    }
}
