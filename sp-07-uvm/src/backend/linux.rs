use std::ffi::CString;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::FromRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use nix::sched::{clone, unshare, CloneFlags};
use nix::sys::signal::Signal;
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{close, pipe, Pid};
use parking_lot::Mutex;
use tracing::info;
use uuid::Uuid;

use crate::backend::Backend;
use crate::config::UvmConfig;
use crate::error::UvmError;
use crate::vm::sandbox::{ExecutionResult, Verdict};

struct VmEntry {
    pid: Mutex<Option<u32>>,
    sandbox_dir: PathBuf,
    created_at: Instant,
}

pub struct LinuxBackend {
    config: UvmConfig,
    vms: DashMap<Uuid, VmEntry>,
}

impl LinuxBackend {
    pub fn new(config: &UvmConfig) -> Result<Self, UvmError> {
        std::fs::create_dir_all(&config.sandbox_temp_dir)
            .map_err(|e| UvmError::SandboxInitFailed(format!("create sandbox dir: {}", e)))?;
        Ok(LinuxBackend {
            config: config.clone(),
            vms: DashMap::new(),
        })
    }

    pub fn create_vm(&self) -> Result<Uuid, UvmError> {
        let vm_id = Uuid::new_v4();
        let sandbox_dir = PathBuf::from(&self.config.sandbox_temp_dir).join(vm_id.to_string());

        std::fs::create_dir_all(&sandbox_dir)
            .map_err(|e| UvmError::VmCreationFailed(format!("dir: {}", e)))?;

        let (out_r, out_w) = pipe()
            .map_err(|_| UvmError::VmCreationFailed("pipe".into()))?;

        let enable_networking = self.config.enable_networking;
        let mut stack = vec![0u8; 2 * 1024 * 1024];

        let pid = unsafe {
            clone(
                Box::new(move || {
                    let _ = close(out_r);
                    let _ = libc::dup2(out_w, 1);
                    let _ = libc::dup2(out_w, 2);
                    let _ = close(out_w);

                    let mut flags = CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWPID;
                    if !enable_networking {
                        flags |= CloneFlags::CLONE_NEWNET;
                    }
                    let _ = unshare(flags);

                    loop {
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }),
                &mut stack,
                CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWPID | CloneFlags::CLONE_NEWNET,
                Some(Signal::SIGCHLD as i32),
            )
        }
        .map_err(|e| UvmError::VmCreationFailed(format!("clone: {}", e)))?;

        let _ = close(out_w);
        let _ = close(out_r);

        let entry = VmEntry {
            pid: Mutex::new(Some(pid.as_raw() as u32)),
            sandbox_dir,
            created_at: Instant::now(),
        };

        self.vms.insert(vm_id, entry);
        info!("Created VM {} with PID {}", vm_id, pid);

        Ok(vm_id)
    }

    pub fn destroy_vm(&self, id: Uuid) -> Result<(), UvmError> {
        if let Some(entry) = self.vms.get(&id) {
            if let Some(pid) = *entry.pid.lock() {
            let _ = unsafe { libc::kill(pid as i32, libc::SIGKILL) };
            let _ = waitpid(Pid::from_raw(pid as i32), None);
            }
            let _ = std::fs::remove_dir_all(&entry.sandbox_dir);
        }
        self.vms.remove(&id);
        info!("Destroyed VM {}", id);
        Ok(())
    }

    pub fn execute_in_vm(
        &self,
        vm_id: Uuid,
        file_path: &Path,
        config: &UvmConfig,
    ) -> Result<ExecutionResult, UvmError> {
        let sandbox_dir = PathBuf::from(&config.sandbox_temp_dir).join(vm_id.to_string());

        std::fs::create_dir_all(&sandbox_dir)
            .map_err(|e| UvmError::VmStartFailed(e.to_string()))?;

        let file_name = file_path
            .file_name()
            .ok_or_else(|| UvmError::InvalidFilePath("no file name".into()))?;
        let target_path = sandbox_dir.join(file_name);

        std::fs::copy(file_path, &target_path)
            .map_err(|e| UvmError::FileReadFailed(e.to_string()))?;

        std::fs::set_permissions(&target_path, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| UvmError::FileReadFailed(e.to_string()))?;

        let (out_r, out_w) = pipe()
            .map_err(|e| UvmError::VmStartFailed(e.to_string()))?;
        let (err_r, err_w) = pipe()
            .map_err(|e| UvmError::VmStartFailed(e.to_string()))?;

        let mut stack = vec![0u8; 2 * 1024 * 1024];
        let target_c = target_path.to_string_lossy().to_string();
        let timeout_secs = config.vm_timeout_seconds;
        let memory_bytes = config.vm_memory_mb * 1024 * 1024;

        let start = Instant::now();

        let pid = unsafe {
            clone(
                Box::new(move || {
                    let _ = close(out_r);
                    let _ = close(err_r);
                    let _ = libc::dup2(out_w, 1);
                    let _ = libc::dup2(err_w, 2);
                    let _ = close(out_w);
                    let _ = close(err_w);

                    let cpu_rlim = libc::rlimit {
                        rlim_cur: timeout_secs as libc::rlim_t,
                        rlim_max: (timeout_secs + 5) as libc::rlim_t,
                    };
                    libc::setrlimit(libc::RLIMIT_CPU, &cpu_rlim);
                    let mem_rlim = libc::rlimit {
                        rlim_cur: memory_bytes as libc::rlim_t,
                        rlim_max: memory_bytes as libc::rlim_t,
                    };
                    libc::setrlimit(libc::RLIMIT_AS, &mem_rlim);

                    let _ = unshare(CloneFlags::CLONE_NEWNS);

                    let c_path = CString::new(target_c.as_bytes()).unwrap_or_default();
                    libc::execv(c_path.as_ptr(), std::ptr::null());
                    1
                }),
                &mut stack,
                CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWPID | CloneFlags::CLONE_NEWNET,
                Some(Signal::SIGCHLD as i32),
            )
        }
        .map_err(|e| UvmError::VmStartFailed(e.to_string()))?;

        let _ = close(out_w);
        let _ = close(err_w);

        let mut out_file = unsafe { std::fs::File::from_raw_fd(out_r) };
        let mut err_file = unsafe { std::fs::File::from_raw_fd(err_r) };

        use std::io::Read;
        let mut stdout = String::new();
        let mut stderr = String::new();
        let _ = out_file.read_to_string(&mut stdout);
        let _ = err_file.read_to_string(&mut stderr);

        let wait_timeout = Duration::from_secs(timeout_secs + 5);
        let wait_start = Instant::now();
        let mut exit_code = -1;

        loop {
            match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::Exited(_, code)) => {
                    exit_code = code;
                    break;
                }
                Ok(WaitStatus::Signaled(_, sig, _)) => {
                    exit_code = -(sig as i32);
                    break;
                }
                Ok(WaitStatus::StillAlive) => {
                    if wait_start.elapsed() > wait_timeout {
                        let _ = unsafe { libc::kill(pid.as_raw(), libc::SIGKILL) };
                        let _ = waitpid(pid, None);
                        return Err(UvmError::ExecutionTimeout);
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Ok(_) => break,
                Err(_) => break,
            }
        }

        let elapsed = start.elapsed();

        let verdict = if exit_code == 0 {
            Verdict::Benign
        } else if elapsed.as_secs() >= timeout_secs {
            Verdict::Suspicious
        } else {
            Verdict::Suspicious
        };

        Ok(ExecutionResult {
            exit_code,
            stdout,
            stderr,
            file_operations: Vec::new(),
            network_connections: Vec::new(),
            execution_time_ms: elapsed.as_millis() as u64,
            memory_peak_bytes: 0,
            verdict,
        })
    }

    pub fn read_file(&self, vm_id: Uuid, path: &Path) -> Result<Vec<u8>, UvmError> {
        if let Some(entry) = self.vms.get(&vm_id) {
            let full_path = entry.sandbox_dir.join(path);
            std::fs::read(&full_path)
                .map_err(|e| UvmError::FileReadFailed(e.to_string()))
        } else {
            Err(UvmError::VmStartFailed("VM not found".into()))
        }
    }

    pub fn write_file(&self, vm_id: Uuid, path: &Path, data: &[u8]) -> Result<(), UvmError> {
        if let Some(entry) = self.vms.get(&vm_id) {
            let full_path = entry.sandbox_dir.join(path);
            if let Some(parent) = full_path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| UvmError::FileReadFailed(e.to_string()))?;
            }
            std::fs::write(&full_path, data)
                .map_err(|e| UvmError::FileReadFailed(e.to_string()))
        } else {
            Err(UvmError::VmStartFailed("VM not found".into()))
        }
    }

    pub fn cleanup_vm(&self, vm_id: Uuid) -> Result<(), UvmError> {
        self.destroy_vm(vm_id)
    }
}

impl Backend for LinuxBackend {
    fn create_vm(&self) -> Result<Uuid, UvmError> {
        self.create_vm()
    }

    fn destroy_vm(&self, id: Uuid) -> Result<(), UvmError> {
        self.destroy_vm(id)
    }

    fn execute_in_vm(
        &self,
        vm_id: Uuid,
        file_path: &Path,
        config: &UvmConfig,
    ) -> Result<ExecutionResult, UvmError> {
        self.execute_in_vm(vm_id, file_path, config)
    }

    fn read_file(&self, vm_id: Uuid, path: &Path) -> Result<Vec<u8>, UvmError> {
        self.read_file(vm_id, path)
    }

    fn write_file(&self, vm_id: Uuid, path: &Path, data: &[u8]) -> Result<(), UvmError> {
        self.write_file(vm_id, path, data)
    }
}
