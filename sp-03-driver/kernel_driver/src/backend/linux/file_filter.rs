use std::ffi::CString;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tracing::info;
use uuid::Uuid;

use crate::core::config::CoreConfig;
use crate::core::error::CoreError;
use crate::core::event_types::FileEvent;
use crate::core::event_types::FileOperation;

const FAN_CLASS_CONTENT: u32 = 4;
const FAN_REPORT_TID: u32 = 0x100;
const FAN_MARK_ADD: u32 = 1;
const FAN_MARK_MOUNT: u32 = 0x10;
const FAN_OPEN: u64 = 0x00000020;
const FAN_CLOSE_WRITE: u64 = 0x00000008;
const FAN_CLOSE_NOWRITE: u64 = 0x00000010;
const FAN_ACCESS: u64 = 0x00000001;
const FAN_MODIFY: u64 = 0x00000002;
const FAN_DELETE: u64 = 0x00000200;
const FAN_RENAME: u64 = 0x01000000;
const FAN_ONDIR: u64 = 0x40000000;
const FAN_EVENT_OK: u64 = 0x00000004;
const FAN_ACCESS_PERM: u64 = 0x00020000;
const FAN_OPEN_PERM: u64 = 0x00010000;
const FAN_ALL_MASK: u64 = FAN_OPEN | FAN_CLOSE_WRITE | FAN_CLOSE_NOWRITE | FAN_ACCESS | FAN_MODIFY | FAN_DELETE | FAN_RENAME | FAN_ONDIR | FAN_EVENT_OK | FAN_ACCESS_PERM | FAN_OPEN_PERM;

#[repr(C)]
struct fanotify_event_metadata {
    event_len: u32,
    vers: u8,
    reserved: u8,
    metadata_len: u16,
    mask: u64,
    fd: i32,
    pid: i32,
    tid: i32,
}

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

        let fd = fire_fanotify_init(FAN_CLASS_CONTENT | FAN_REPORT_TID, 0)
            .map_err(|e| CoreError::FileFilterFailed(format!("fanotify_init: {}", e)))?;

        let root = CString::new("/").unwrap();
        fire_fanotify_mark(
            fd,
            FAN_MARK_ADD | FAN_MARK_MOUNT,
            FAN_OPEN | FAN_CLOSE_WRITE | FAN_CLOSE_NOWRITE | FAN_ACCESS | FAN_MODIFY | FAN_DELETE | FAN_RENAME,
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

    pub fn fd(&self) -> Option<RawFd> {
        *self.fd.lock().unwrap()
    }

    pub fn read_events(&self) -> Vec<FileEvent> {
        let fd = match *self.fd.lock().unwrap() {
            Some(fd) => fd,
            None => return Vec::new(),
        };

        let mut events = Vec::new();
        let mut buf = vec![0u8; 4096];

        match unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) } {
            n if n > 0 => {
                buf.truncate(n as usize);
                let mut offset = 0;
                while offset + std::mem::size_of::<fanotify_event_metadata>() <= buf.len() {
                    let meta: &fanotify_event_metadata = unsafe {
                        &*(buf.as_ptr().add(offset) as *const fanotify_event_metadata)
                    };
                    if meta.fd < 0 && meta.mask == 0 {
                        break;
                    }
                    let mask = meta.mask;
                    let event_fd = meta.fd;
                    let pid = meta.pid as u32;
                    let tid = meta.tid as u32;

                    let operation = fanotify_mask_to_operation(mask);
                    let file_path = if event_fd >= 0 {
                        get_path_from_fd(event_fd).unwrap_or_default()
                    } else {
                        String::new()
                    };

                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default();
                    let timestamp_ns = now.as_nanos() as u64;

                    if event_fd >= 0 {
                        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
                        if unsafe { libc::fstat(event_fd as i32, &mut stat) } == 0 {
                            let file_event = FileEvent {
                                event_id: Uuid::new_v4(),
                                timestamp_ns,
                                operation,
                                pid,
                                tid,
                                process_name: String::new(),
                                uid: unsafe { stat.st_uid },
                                gid: unsafe { stat.st_gid },
                                file_path: file_path.clone(),
                                inode: stat.st_ino,
                                device_major: unsafe { libc::major(stat.st_dev) },
                                device_minor: unsafe { libc::minor(stat.st_dev) },
                                file_size_bytes: stat.st_size as u64,
                                is_canary: file_path.contains(".grypht_canary"),
                                is_removable: false,
                            };
                            events.push(file_event);
                        } else {
                            events.push(FileEvent {
                                event_id: Uuid::new_v4(),
                                timestamp_ns,
                                operation,
                                pid,
                                tid,
                                process_name: String::new(),
                                uid: 0,
                                gid: 0,
                                file_path,
                                inode: 0,
                                device_major: 0,
                                device_minor: 0,
                                file_size_bytes: 0,
                                is_canary: false,
                                is_removable: false,
                            });
                        }
                        unsafe { libc::close(event_fd as i32); }
                    }

                    if meta.event_len == 0 {
                        break;
                    }
                    offset += meta.event_len as usize;
                }
            }
            _ => {}
        }

        events
    }
}

fn fanotify_mask_to_operation(mask: u64) -> FileOperation {
    if mask & FAN_OPEN != 0 {
        FileOperation::Open
    } else if mask & FAN_CLOSE_WRITE != 0 {
        FileOperation::CloseModified
    } else if mask & FAN_CLOSE_NOWRITE != 0 {
        FileOperation::CloseUnmodified
    } else if mask & FAN_ACCESS != 0 {
        FileOperation::Access
    } else if mask & FAN_MODIFY != 0 {
        FileOperation::Write
    } else if mask & FAN_DELETE != 0 {
        FileOperation::Delete
    } else if mask & FAN_RENAME != 0 {
        FileOperation::Rename
    } else {
        FileOperation::Read
    }
}

fn get_path_from_fd(fd: i32) -> Option<String> {
    let mut buf = vec![0u8; 4096];
    let proc_path = format!("/proc/self/fd/{}", fd);
    let cpath = CString::new(proc_path).ok()?;
    let ret = unsafe {
        libc::readlink(
            cpath.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len() - 1,
        )
    };
    if ret < 0 {
        return None;
    }
    buf.truncate(ret as usize);
    String::from_utf8(buf).ok()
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
