use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::UvmConfig;
use crate::error::UvmError;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum Verdict {
    Benign,
    Suspicious,
    Malicious,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub file_operations: Vec<String>,
    pub network_connections: Vec<(String, u16)>,
    pub execution_time_ms: u64,
    pub memory_peak_bytes: u64,
    pub verdict: Verdict,
}

pub struct Sandbox {
    instance_id: Uuid,
    sandbox_dir: PathBuf,
    config: UvmConfig,
}

impl Sandbox {
    pub fn new(config: &UvmConfig) -> Result<Self, UvmError> {
        let instance_id = Uuid::new_v4();
        let sandbox_dir = PathBuf::from(&config.sandbox_temp_dir).join(instance_id.to_string());

        std::fs::create_dir_all(&sandbox_dir)
            .map_err(|e| UvmError::SandboxInitFailed(format!("create dir: {}", e)))?;

        Ok(Sandbox {
            instance_id,
            sandbox_dir,
            config: config.clone(),
        })
    }

    pub fn execute(&self, file_path: &Path) -> Result<ExecutionResult, UvmError> {
        if !file_path.exists() {
            return Err(UvmError::InvalidFilePath(
                file_path.to_string_lossy().into(),
            ));
        }

        let file_name = file_path
            .file_name()
            .ok_or_else(|| UvmError::InvalidFilePath("no file name".into()))?;
        let target_path = self.sandbox_dir.join(file_name);

        std::fs::copy(file_path, &target_path)
            .map_err(|e| UvmError::FileReadFailed(format!("copy: {}", e)))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = std::fs::metadata(&target_path)
                .map_err(|e| UvmError::FileReadFailed(e.to_string()))?;
            let mut perms = metadata.permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&target_path, perms)
                .map_err(|e| UvmError::FileReadFailed(e.to_string()))?;
        }

        let start = Instant::now();

        let output = std::process::Command::new(&target_path)
            .current_dir(&self.sandbox_dir)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .output()
            .map_err(|e| UvmError::VmStartFailed(format!("exec: {}", e)))?;

        let elapsed = start.elapsed();

        let file_operations = self.detect_file_operations();
        let verdict = self.determine_verdict(
            output.status.code().unwrap_or(-1),
            &output.stdout,
            &output.stderr,
            elapsed,
        );

        Ok(ExecutionResult {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into(),
            stderr: String::from_utf8_lossy(&output.stderr).into(),
            file_operations,
            network_connections: Vec::new(),
            execution_time_ms: elapsed.as_millis() as u64,
            memory_peak_bytes: 0,
            verdict,
        })
    }

    pub fn cleanup(&self) -> Result<(), UvmError> {
        if self.sandbox_dir.exists() {
            std::fs::remove_dir_all(&self.sandbox_dir)
                .map_err(|e| UvmError::SandboxInitFailed(format!("cleanup: {}", e)))?;
        }
        Ok(())
    }

    fn detect_file_operations(&self) -> Vec<String> {
        let mut ops = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&self.sandbox_dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    ops.push(name.to_string());
                }
            }
        }
        ops
    }

    fn determine_verdict(
        &self,
        exit_code: i32,
        _stdout: &[u8],
        _stderr: &[u8],
        elapsed: std::time::Duration,
    ) -> Verdict {
        if exit_code != 0 {
            return Verdict::Suspicious;
        }
        if elapsed.as_secs() > self.config.vm_timeout_seconds {
            return Verdict::Suspicious;
        }
        Verdict::Benign
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}
