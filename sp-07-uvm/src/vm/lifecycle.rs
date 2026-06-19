use std::time::Instant;

use serde::{Deserialize, Serialize};
use tracing::info;
use uuid::Uuid;

use crate::error::UvmError;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum VmState {
    Allocated,
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmConfig {
    pub memory_mb: u64,
    pub cpu_limit: f64,
    pub enable_net: bool,
    pub rootfs_path: String,
}

#[derive(Debug, Clone)]
pub struct VmInstance {
    pub id: Uuid,
    pub state: VmState,
    pub config: VmConfig,
    pub started_at: Option<Instant>,
    pub memory_used: u64,
    pub pid: Option<u32>,
}

impl VmInstance {
    pub fn new(config: VmConfig) -> Self {
        VmInstance {
            id: Uuid::new_v4(),
            state: VmState::Allocated,
            config,
            started_at: None,
            memory_used: 0,
            pid: None,
        }
    }

    pub fn start(&mut self) -> Result<(), UvmError> {
        self.state = VmState::Starting;
        info!("Starting VM {}", self.id);

        #[cfg(target_os = "linux")]
        {
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                use nix::sched::unshare;
                use nix::sched::CloneFlags;

                let mut flags = CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWPID;
                if !self.config.enable_net {
                    flags |= CloneFlags::CLONE_NEWNET;
                }
                let _ = unshare(flags);
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
            } else if pid > 0 {
                self.pid = Some(pid as u32);
                self.state = VmState::Running;
                self.started_at = Some(Instant::now());
                info!("VM {} started with PID {}", self.id, pid);
            } else {
                self.state = VmState::Failed;
                return Err(UvmError::VmStartFailed("fork failed".into()));
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            return Err(UvmError::UnsupportedPlatform);
        }

        Ok(())
    }

    pub fn stop(&mut self) -> Result<(), UvmError> {
        self.state = VmState::Stopping;
        info!("Stopping VM {}", self.id);

        if let Some(pid) = self.pid {
            #[cfg(target_os = "linux")]
            {
                let pid = pid as i32;
                let result = unsafe { libc::kill(pid, libc::SIGKILL) };
                if result == 0 {
                    let _ = unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
                }
            }
            self.pid = None;
        }

        self.state = VmState::Stopped;
        self.started_at = None;
        info!("VM {} stopped", self.id);
        Ok(())
    }

    pub fn status(&self) -> VmState {
        self.state
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_vm_config() -> VmConfig {
        VmConfig {
            memory_mb: 512,
            cpu_limit: 1.0,
            enable_net: false,
            rootfs_path: "/tmp/grypht_rootfs".into(),
        }
    }

    #[test]
    fn test_vm_instance_new() {
        let config = test_vm_config();
        let vm = VmInstance::new(config.clone());
        assert_eq!(vm.state, VmState::Allocated);
        assert_eq!(vm.config.memory_mb, 512);
        assert!(vm.started_at.is_none());
        assert!(vm.pid.is_none());
        assert_eq!(vm.memory_used, 0);
    }

    #[test]
    fn test_vm_instance_status() {
        let config = test_vm_config();
        let vm = VmInstance::new(config);
        assert_eq!(vm.status(), VmState::Allocated);
    }

    #[test]
    fn test_vm_instance_start_not_linux() {
        if cfg!(not(target_os = "linux")) {
            let config = test_vm_config();
            let mut vm = VmInstance::new(config);
            let result = vm.start();
            assert!(result.is_err());
            assert_eq!(vm.state, VmState::Failed);
        }
    }

    #[test]
    fn test_vm_config_defaults() {
        let config = test_vm_config();
        assert!(!config.enable_net);
        assert_eq!(config.memory_mb, 512);
        assert!((config.cpu_limit - 1.0).abs() < 1e-6);
    }

    #[test]
    fn test_vm_state_transitions() {
        let config = test_vm_config();
        let mut vm = VmInstance::new(config);
        assert_eq!(vm.state, VmState::Allocated);
        vm.state = VmState::Running;
        assert_eq!(vm.status(), VmState::Running);
        vm.state = VmState::Stopped;
        assert_eq!(vm.status(), VmState::Stopped);
        vm.state = VmState::Failed;
        assert_eq!(vm.status(), VmState::Failed);
    }
}
