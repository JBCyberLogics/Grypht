use std::mem;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tracing::info;

use crate::core::error::CoreError;

const NETLINK_CONNECTOR: i32 = 11;
const CN_IDX_PROC: u32 = 0x1;
const CN_VAL_PROC: u32 = 0x1;
const PROC_EVENT_FORK: u32 = 0x00000001;
const PROC_EVENT_EXEC: u32 = 0x00000002;
const PROC_EVENT_EXIT: u32 = 0x80000000;

pub struct ProcessMonitor {
    fd: Mutex<Option<i32>>,
    active: AtomicBool,
}

impl Default for ProcessMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessMonitor {
    pub fn new() -> Self {
        ProcessMonitor {
            fd: Mutex::new(None),
            active: AtomicBool::new(false),
        }
    }

    pub fn initialize(&self) -> Result<(), CoreError> {
        info!("Initializing Linux process monitor (taskstats netlink connector)");

        let fd = open_connector()
            .map_err(|e| CoreError::ProcessMonitorFailed(format!("connector socket: {}", e)))?;

        send_connector_msg(
            fd,
            CN_IDX_PROC,
            CN_VAL_PROC,
            PROC_EVENT_FORK | PROC_EVENT_EXEC | PROC_EVENT_EXIT,
        )
        .map_err(|e| CoreError::ProcessMonitorFailed(format!("subscribe events: {}", e)))?;

        *self.fd.lock().unwrap() = Some(fd);
        info!(
            "Netlink connector socket opened (fd={}), subscribed to FORK/EXEC/EXIT events",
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

fn open_connector() -> Result<i32, String> {
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM, NETLINK_CONNECTOR) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }

    let mut addr: libc::sockaddr_nl;
    unsafe {
        addr = mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_groups = CN_IDX_PROC;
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
        return Err(std::io::Error::last_os_error().to_string());
    }

    Ok(fd)
}

fn send_connector_msg(fd: i32, idx: u32, val: u32, events: u32) -> Result<(), String> {
    let nlmsg_len =
        mem::size_of::<libc::nlmsghdr>() + mem::size_of::<libc::nlmsgerr>() + mem::size_of::<u32>();

    let mut buf = vec![0u8; nlmsg_len];
    let nlh = unsafe { &mut *(buf.as_mut_ptr() as *mut libc::nlmsghdr) };
    nlh.nlmsg_len = nlmsg_len as u32;
    nlh.nlmsg_type = 0x11;
    nlh.nlmsg_flags = (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;
    nlh.nlmsg_seq = 1;
    nlh.nlmsg_pid = 0;

    let msg_bytes = idx.to_ne_bytes();
    let val_bytes = val.to_ne_bytes();
    let evt_bytes = events.to_ne_bytes();

    let off = mem::size_of::<libc::nlmsghdr>();
    buf[off..off + 4].copy_from_slice(&msg_bytes);
    buf[off + 4..off + 8].copy_from_slice(&val_bytes);
    buf[off + 8..off + 12].copy_from_slice(&evt_bytes);

    let mut dst_addr: libc::sockaddr_nl;
    unsafe {
        dst_addr = mem::zeroed();
        dst_addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        dst_addr.nl_pid = 0;
        dst_addr.nl_groups = CN_IDX_PROC;
    }

    let sent = unsafe {
        libc::sendto(
            fd,
            buf.as_ptr() as *const libc::c_void,
            nlmsg_len,
            0,
            &dst_addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };
    if sent < 0 {
        unsafe {
            libc::close(fd);
        }
        return Err(std::io::Error::last_os_error().to_string());
    }

    Ok(())
}
