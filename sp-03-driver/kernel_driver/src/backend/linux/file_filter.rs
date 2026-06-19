use std::ffi::CString;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tracing::info;

use crate::core::config::CoreConfig;
use crate::core::error::CoreError;

const FAN_CLASS_CONTENT: u32 = 4;
const FAN_REPORT_DFID_NAME: u32 = 0x0c00;
const FAN_MARK_ADD: u32 = 1;
const FAN_MARK_MOUNT: u32 = 0x10;
const FAN_OPEN: u64 = 0x00000020;
const FAN_CLOSE_WRITE: u64 = 0x00000008;
const FAN_ACCESS: u64 = 0x00000001;
const FAN_MODIFY: u64 = 0x00000002;
const FAN_DELETE: u64 = 0x00000200;
const FAN_RENAME: u64 = 0x01000000;

pub struct FileFilter {
    fd: Mutex<Option<RawFd>>,
    active: AtomicBool,
}

impl Default for FileFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl FileFilter {
    pub fn new() -> Self {
        FileFilter {
            fd: Mutex::new(None),
            active: AtomicBool::new(false),
        }
    }

    pub fn initialize(&self, _config: &CoreConfig) -> Result<(), CoreError> {
        info!("Initializing Linux fanotify file filter");

        let fd = fire_fanotify_init(FAN_CLASS_CONTENT | FAN_REPORT_DFID_NAME, 0)
            .map_err(|e| CoreError::FileFilterFailed(format!("fanotify_init: {}", e)))?;

        let root = CString::new("/").unwrap();
        fire_fanotify_mark(
            fd,
            FAN_MARK_ADD | FAN_MARK_MOUNT,
            FAN_OPEN | FAN_CLOSE_WRITE | FAN_ACCESS | FAN_MODIFY | FAN_DELETE | FAN_RENAME,
            libc::AT_FDCWD,
            root.as_ptr(),
        )
        .map_err(|e| {
            unsafe {
                libc::close(fd);
            }
            CoreError::FileFilterFailed(format!("fanotify_mark: {}", e))
        })?;

        *self.fd.lock().unwrap() = Some(fd);
        info!(
            "fanotify initialized (fd={}), monitoring entire filesystem",
            fd
        );
        self.active.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub fn shutdown(&self) {
        if let Some(fd) = *self.fd.lock().unwrap() {
            unsafe {
                libc::close(fd);
            }
        }
        *self.fd.lock().unwrap() = None;
        self.active.store(false, Ordering::Relaxed);
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }
}

fn fire_fanotify_init(flags: u32, event_f_flags: i32) -> Result<i32, String> {
    let ret = unsafe { libc::syscall(libc::SYS_fanotify_init, flags, event_f_flags) as i32 };
    if ret < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(ret)
}

fn fire_fanotify_mark(
    fd: i32,
    flags: u32,
    mask: u64,
    dirfd: i32,
    pathname: *const i8,
) -> Result<(), String> {
    let ret =
        unsafe { libc::syscall(libc::SYS_fanotify_mark, fd, flags, mask, dirfd, pathname) as i32 };
    if ret < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}
