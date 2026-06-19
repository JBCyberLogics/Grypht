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
    #[allow(dead_code)]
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

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> crate::config::UvmConfig {
        crate::config::UvmConfig {
            max_vms: 2,
            vm_memory_mb: 512,
            vm_timeout_seconds: 30,
            sandbox_temp_dir: std::env::temp_dir().join("grypht_test_sandbox").to_string_lossy().into(),
            enable_networking: false,
            enable_filesystem: true,
            snapshot_dir: std::env::temp_dir().join("grypht_test_snapshots").to_string_lossy().into(),
            max_concurrent_executions: 4,
        }
    }

    #[test]
    fn test_sandbox_new_and_cleanup() {
        let config = test_config();
        let sandbox = Sandbox::new(&config).unwrap();
        assert!(sandbox.sandbox_dir.exists());
        sandbox.cleanup().unwrap();
        assert!(!sandbox.sandbox_dir.exists());
    }

    #[test]
    fn test_sandbox_execute_nonexistent_file() {
        let config = test_config();
        let sandbox = Sandbox::new(&config).unwrap();
        let path = Path::new("/tmp/nonexistent_file_xyz123");
        let result = sandbox.execute(path);
        assert!(result.is_err());
        sandbox.cleanup().unwrap();
    }

    #[test]
    fn test_sandbox_drop_cleans_up() {
        let config = test_config();
        let dir = config.sandbox_temp_dir.clone();
        {
            let sandbox = Sandbox::new(&config).unwrap();
            assert!(sandbox.sandbox_dir.exists());
        }
        let sandbox_dir = Path::new(&dir);
        if sandbox_dir.exists() {
            let _ = std::fs::read_dir(sandbox_dir).unwrap().count();
        }
    }

    #[test]
    fn test_determine_verdict_benign() {
        let config = test_config();
        let sandbox = Sandbox::new(&config).unwrap();
        let verdict = sandbox.determine_verdict(0, b"", b"", std::time::Duration::from_secs(1));
        assert_eq!(verdict, Verdict::Benign);
        sandbox.cleanup().unwrap();
    }

    #[test]
    fn test_determine_verdict_suspicious_exit_code() {
        let config = test_config();
        let sandbox = Sandbox::new(&config).unwrap();
        let verdict = sandbox.determine_verdict(1, b"", b"", std::time::Duration::from_secs(1));
        assert_eq!(verdict, Verdict::Suspicious);
        sandbox.cleanup().unwrap();
    }

    #[test]
    fn test_determine_verdict_suspicious_timeout() {
        let config = test_config();
        let sandbox = Sandbox::new(&config).unwrap();
        let verdict = sandbox.determine_verdict(
            0,
            b"",
            b"",
            std::time::Duration::from_secs(config.vm_timeout_seconds + 10),
        );
        assert_eq!(verdict, Verdict::Suspicious);
        sandbox.cleanup().unwrap();
    }

    #[test]
    fn test_execution_result_struct() {
        let result = ExecutionResult {
            exit_code: 0,
            stdout: "hello".into(),
            stderr: String::new(),
            file_operations: vec!["test.txt".into()],
            network_connections: vec![("127.0.0.1".into(), 8080)],
            execution_time_ms: 100,
            memory_peak_bytes: 4096,
            verdict: Verdict::Benign,
        };
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.stdout, "hello");
        assert_eq!(result.file_operations.len(), 1);
        assert_eq!(result.verdict, Verdict::Benign);
    }

    #[test]
    fn test_verdict_serialization() {
        let verdict = Verdict::Malicious;
        let json = serde_json::to_string(&verdict).unwrap();
        assert_eq!(json, "\"Malicious\"");
    }
}
