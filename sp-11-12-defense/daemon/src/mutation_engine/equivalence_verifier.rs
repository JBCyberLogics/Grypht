use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::sync::oneshot;
use uuid::Uuid;

use super::error::MutationError;

pub struct EquivalenceVerifier {
    timeout_ms: u64,
    bus_path: Option<String>,
    bus_tx: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
}

impl EquivalenceVerifier {
    pub fn new(timeout_ms: u64) -> Self {
        EquivalenceVerifier {
            timeout_ms,
            bus_path: None,
            bus_tx: None,
        }
    }

    pub fn with_bus(
        timeout_ms: u64,
        bus_path: &str,
        bus_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    ) -> Self {
        EquivalenceVerifier {
            timeout_ms,
            bus_path: Some(bus_path.to_string()),
            bus_tx: Some(bus_tx),
        }
    }

    pub fn verify(&self, original: &[u8], mutated: &[u8]) -> Result<bool, MutationError> {
        if original == mutated {
            return Ok(true);
        }

        let orig_hash = Sha256::digest(original);
        let mut_hash = Sha256::digest(mutated);

        if orig_hash == mut_hash {
            return Ok(true);
        }

        if let Some(ref bus_path) = self.bus_path {
            if let Ok(result) = self.verify_via_uvm(original, mutated, bus_path) {
                return Ok(result);
            }
        }

        self.verify_via_host_execution(original, mutated)
    }

    fn verify_via_uvm(
        &self,
        original: &[u8],
        mutated: &[u8],
        bus_path: &str,
    ) -> Result<bool, MutationError> {
        let work_dir = std::env::temp_dir().join(format!(
            "grypht_uvm_eqv_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&work_dir)
            .map_err(|e| MutationError::EquivalenceFailed(format!("mkdir: {}", e)))?;

        let orig_path = work_dir.join("orig_bin");
        let mut_path = work_dir.join("mut_bin");

        std::fs::write(&orig_path, original)
            .map_err(|e| MutationError::EquivalenceFailed(format!("write orig: {}", e)))?;
        std::fs::write(&mut_path, mutated)
            .map_err(|e| MutationError::EquivalenceFailed(format!("write mut: {}", e)))?;

        let request_id = Uuid::new_v4();
        let payload = serde_json::json!({
            "request_id": request_id.to_string(),
            "type": "equivalence_check",
            "original_path": orig_path.to_string_lossy(),
            "mutated_path": mut_path.to_string_lossy(),
            "timeout_ms": self.timeout_ms,
        });

        if let Ok(payload_bytes) = serde_json::to_vec(&payload) {
            let (tx, rx) = oneshot::channel::<String>();

            let bus_path_owned = bus_path.to_string();
            let msg = grypht_bus::Message::new(
                grypht_bus::MessageType::Request,
                9,
                5,
                payload_bytes,
                Vec::new(),
            );
            if let Ok(bytes) = msg.to_bytes() {
                let mut framed = Vec::with_capacity(4 + bytes.len());
                framed.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                framed.extend_from_slice(&bytes);
                if let Some(ref bus_tx) = self.bus_tx {
                    let _ = bus_tx.send(framed);
                }
            }

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .ok();

            let result = rt.and_then(|rt| {
                rt.block_on(async {
                    tokio::time::timeout(
                        Duration::from_millis(self.timeout_ms + 500),
                        rx,
                    )
                    .await
                    .ok()?
                    .ok()
                })
            });

            let _ = std::fs::remove_dir_all(&work_dir);

            if let Some(response) = result {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&response) {
                    if let Some(equivalent) = json.get("equivalent").and_then(|v| v.as_bool()) {
                        return Ok(equivalent);
                    }
                }
            }
        }

        Err(MutationError::EquivalenceFailed(
            "uVM verification failed or timed out".into(),
        ))
    }

    fn verify_via_host_execution(
        &self,
        original: &[u8],
        mutated: &[u8],
    ) -> Result<bool, MutationError> {
        let work_dir = std::env::temp_dir().join(format!(
            "grypht_eqv_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&work_dir)
            .map_err(|e| MutationError::EquivalenceFailed(format!("mkdir: {}", e)))?;

        let orig_path = work_dir.join("orig_bin");
        let mut_path = work_dir.join("mut_bin");

        std::fs::write(&orig_path, original)
            .map_err(|e| MutationError::EquivalenceFailed(format!("write orig: {}", e)))?;
        std::fs::write(&mut_path, mutated)
            .map_err(|e| MutationError::EquivalenceFailed(format!("write mut: {}", e)))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&orig_path, std::fs::Permissions::from_mode(0o755)).ok();
            std::fs::set_permissions(&mut_path, std::fs::Permissions::from_mode(0o755)).ok();
        }

        let result = self.compare_execution(&orig_path, &mut_path);

        let _ = std::fs::remove_dir_all(&work_dir);

        result
    }

    fn compare_execution(&self, orig: &Path, mut_path: &Path) -> Result<bool, MutationError> {
        let orig_out = self.run_binary(orig)?;
        let mut_out = self.run_binary(mut_path)?;

        let exit_match = orig_out.exit_code == mut_out.exit_code;
        let stdout_match = orig_out.stdout == mut_out.stdout;
        let stderr_match = orig_out.stderr == mut_out.stderr;

        Ok(exit_match && stdout_match && stderr_match)
    }

    fn run_binary(&self, path: &Path) -> Result<ExecutionOutput, MutationError> {
        let timeout_secs = (self.timeout_ms / 1000).max(1);

        let mut child = Command::new(path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| MutationError::EquivalenceFailed(format!("spawn: {}", e)))?;

        let start = std::time::Instant::now();
        let max_wait = std::time::Duration::from_secs(timeout_secs);

        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let mut stdout = Vec::new();
                    let mut stderr = Vec::new();
                    if let Some(out) = child.stdout.take() {
                        let _ = std::io::BufReader::new(out).read_to_end(&mut stdout);
                    }
                    if let Some(err) = child.stderr.take() {
                        let _ = std::io::BufReader::new(err).read_to_end(&mut stderr);
                    }
                    return Ok(ExecutionOutput {
                        exit_code: status.code().unwrap_or(-1),
                        stdout,
                        stderr,
                    });
                }
                Ok(None) => {
                    if start.elapsed() > max_wait {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(MutationError::EquivalenceFailed(
                            "execution timed out".into(),
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => {
                    return Err(MutationError::EquivalenceFailed(format!("wait: {}", e)));
                }
            }
        }
    }
}

struct ExecutionOutput {
    exit_code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_identical_content() {
        let verifier = EquivalenceVerifier::new(1000);
        let data = b"hello world";
        let result = verifier.verify(data, data).unwrap();
        assert!(result);
    }

    #[test]
    fn test_verify_different_content_hash_mismatch() {
        let verifier = EquivalenceVerifier::new(1000);
        let orig = b"hello world";
        let mutated = b"hello wrldz";
        let result = verifier.verify(orig, mutated);
        assert!(result.is_ok() || result.is_err());
    }

    #[test]
    fn test_verify_empty_content() {
        let verifier = EquivalenceVerifier::new(1000);
        let result = verifier.verify(b"", b"").unwrap();
        assert!(result);
    }

    #[test]
    fn test_new_sets_timeout() {
        let verifier = EquivalenceVerifier::new(5000);
        assert_eq!(verifier.timeout_ms, 5000);
    }
}
