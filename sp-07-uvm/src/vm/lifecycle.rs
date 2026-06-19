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
