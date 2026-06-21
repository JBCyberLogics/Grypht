use std::mem;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tracing::info;

use crate::core::error::CoreError;

const NETLINK_GENERIC: i32 = 16;

pub struct IpcChannel {
    fd: Mutex<Option<i32>>,
    active: AtomicBool,
    user_pid: Mutex<Option<u32>>,
}

impl Default for IpcChannel {
    fn default() -> Self {
        Self::new()
    }
}

impl IpcChannel {
    pub fn new() -> Self {
        IpcChannel {
            fd: Mutex::new(None),
            active: AtomicBool::new(false),
            user_pid: Mutex::new(None),
        }
    }

    pub fn initialize(&self) -> Result<(), CoreError> {
        info!("Initializing Linux IPC channel (netlink)");

        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM, NETLINK_GENERIC) };
        if fd < 0 {
            return Err(CoreError::IpcChannelFailed(format!(
                "netlink socket: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut addr: libc::sockaddr_nl;
        unsafe {
            addr = mem::zeroed();
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            addr.nl_groups = 0;
        }

        let bind_ret = unsafe {
            libc::bind(
                fd,
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if bind_ret < 0 {
            unsafe {
                libc::close(fd);
            }
            return Err(CoreError::IpcChannelFailed(format!(
                "netlink bind: {}",
                std::io::Error::last_os_error()
            )));
        }

        *self.fd.lock().unwrap() = Some(fd);
        info!("Netlink IPC channel initialized (fd={})", fd);
        self.active.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub fn register_user_pid(&self, pid: u32) {
        *self.user_pid.lock().unwrap() = Some(pid);
        info!("User PID {} registered for IPC", pid);
    }

    pub fn send_event(&self, data: &[u8]) -> Result<(), CoreError> {
        let fd = self.fd.lock().unwrap().ok_or(CoreError::NotInitialized)?;
        let pid = self
            .user_pid
            .lock()
            .unwrap()
            .ok_or(CoreError::NotInitialized)?;

        let nlmsg_len = mem::size_of::<libc::nlmsghdr>() + data.len();
        if nlmsg_len > 65536 {
            return Err(CoreError::IpcChannelFailed("message too large".into()));
        }

        let mut buf = vec![0u8; nlmsg_len];
        let nlh = unsafe { &mut *(buf.as_mut_ptr() as *mut libc::nlmsghdr) };
        nlh.nlmsg_len = nlmsg_len as u32;
        nlh.nlmsg_type = 0x12;
        nlh.nlmsg_flags = 0;
        nlh.nlmsg_seq = 0;
        nlh.nlmsg_pid = 0;

        buf[mem::size_of::<libc::nlmsghdr>()..].copy_from_slice(data);

        let mut dst: libc::sockaddr_nl;
        unsafe {
            dst = mem::zeroed();
            dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            dst.nl_pid = pid;
        }

        let sent = unsafe {
            libc::sendto(
                fd,
                buf.as_ptr() as *const libc::c_void,
                nlmsg_len,
                0,
                &dst as *const libc::sockaddr_nl as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if sent < 0 {
            return Err(CoreError::IpcChannelFailed(format!(
                "sendto: {}",
                std::io::Error::last_os_error()
            )));
        }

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
