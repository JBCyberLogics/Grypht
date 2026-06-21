use std::mem;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tracing::info;
use uuid::Uuid;

use crate::core::error::CoreError;
use crate::core::event_types::ProcessEvent;
use crate::core::event_types::ProcessEventType;

const NETLINK_CONNECTOR: i32 = 11;
const CN_IDX_PROC: u32 = 0x1;
const CN_VAL_PROC: u32 = 0x1;
const PROC_EVENT_FORK: u32 = 0x00000001;
const PROC_EVENT_EXEC: u32 = 0x00000002;
const PROC_EVENT_EXIT: u32 = 0x80000000;

#[repr(C)]
struct nlmsghdr {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
}

#[repr(C)]
struct cn_msg {
    id: cn_id,
    seq: u32,
    ack: u32,
    len: u16,
    flags: u16,
}

#[repr(C)]
struct cn_id {
    idx: u32,
    val: u32,
}

#[repr(C)]
struct proc_event_hdr {
    what: u32,
    cpu: u32,
    timestamp_ns: u64,
}

#[repr(C)]
struct fork_proc_event {
    parent_pid: u32,
    parent_tgid: u32,
    child_pid: u32,
    child_tgid: u32,
}

#[repr(C)]
struct exec_proc_event {
    pid: u32,
    tgid: u32,
}

#[repr(C)]
struct exit_proc_event {
    pid: u32,
    tgid: u32,
    exit_code: u32,
    exit_signal: u32,
}

const NLMSG_OK: u16 = 0x0000;
const NLMSG_DONE: u16 = 0x0003;
const NLMSG_ERROR: u16 = 0x0002;
const NLMSG_DATA_OFF: usize = 16;
const CN_MSG_OFF: usize = 28;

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

    pub fn fd(&self) -> Option<i32> {
        *self.fd.lock().unwrap()
    }

    pub fn read_events(&self) -> Vec<ProcessEvent> {
        let fd = match *self.fd.lock().unwrap() {
            Some(fd) => fd,
            None => return Vec::new(),
        };

        let mut events = Vec::new();
        let mut buf = vec![0u8; 65536];

        let mut src: libc::sockaddr_nl = unsafe { mem::zeroed() };
        let mut src_len = mem::size_of::<libc::sockaddr_nl>() as u32;

        let n = unsafe {
            libc::recvfrom(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                libc::MSG_DONTWAIT,
                &mut src as *mut libc::sockaddr_nl as *mut libc::sockaddr,
                &mut src_len,
            )
        };
        if n <= 0 {
            return events;
        }
        buf.truncate(n as usize);

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let timestamp_ns = now.as_nanos() as u64;

        if buf.len() < NLMSG_DATA_OFF {
            return events;
        }

        let nlh: &nlmsghdr = unsafe { &*(buf.as_ptr() as *const nlmsghdr) };
        if nlh.nlmsg_type == NLMSG_ERROR || nlh.nlmsg_type == NLMSG_DONE {
            return events;
        }

        let data = &buf[NLMSG_DATA_OFF..];
        if data.len() < CN_MSG_OFF - NLMSG_DATA_OFF {
            return events;
        }

        let cn_hdr: &cn_msg = unsafe { &*(data.as_ptr() as *const cn_msg) };
        if cn_hdr.id.idx != CN_IDX_PROC || cn_hdr.id.val != CN_VAL_PROC {
            return events;
        }

        let proc_data = &data[CN_MSG_OFF - NLMSG_DATA_OFF..];
        if proc_data.len() < mem::size_of::<proc_event_hdr>() {
            return events;
        }

        let hdr: &proc_event_hdr = unsafe { &*(proc_data.as_ptr() as *const proc_event_hdr) };

        let (event_type, pid, ppid, process_name) = match hdr.what {
            PROC_EVENT_FORK => {
                if proc_data.len() < mem::size_of::<proc_event_hdr>() + mem::size_of::<fork_proc_event>() {
                    return events;
                }
                let fe: &fork_proc_event = unsafe {
                    &*(proc_data.as_ptr().add(mem::size_of::<proc_event_hdr>()) as *const fork_proc_event)
                };
                (ProcessEventType::Fork, fe.child_pid, fe.parent_pid, String::new())
            }
            PROC_EVENT_EXEC => {
                if proc_data.len() < mem::size_of::<proc_event_hdr>() + mem::size_of::<exec_proc_event>() {
                    return events;
                }
                let ee: &exec_proc_event = unsafe {
                    &*(proc_data.as_ptr().add(mem::size_of::<proc_event_hdr>()) as *const exec_proc_event)
                };
                (ProcessEventType::Exec, ee.pid, 0, String::new())
            }
            PROC_EVENT_EXIT => {
                if proc_data.len() < mem::size_of::<proc_event_hdr>() + mem::size_of::<exit_proc_event>() {
                    return events;
                }
                let ee: &exit_proc_event = unsafe {
                    &*(proc_data.as_ptr().add(mem::size_of::<proc_event_hdr>()) as *const exit_proc_event)
                };
                (ProcessEventType::Exit, ee.pid, 0, String::new())
            }
            _ => return events,
        };

        let cmdline = read_proc_cmdline(pid).unwrap_or_default();
        let exe_path = read_proc_exe(pid).unwrap_or_default();

        events.push(ProcessEvent {
            event_id: Uuid::new_v4(),
            timestamp_ns,
            event_type,
            pid,
            ppid,
            tgid: pid,
            process_name,
            exe_path,
            cmdline: if cmdline.is_empty() { Vec::new() } else { vec![cmdline] },
            uid: 0,
            euid: 0,
            gid: 0,
            start_time_ns: 0,
            cpu_time_ns: 0,
        });

        events
    }
}

fn read_proc_cmdline(pid: u32) -> Option<String> {
    let path = format!("/proc/{}/cmdline", pid);
    std::fs::read_to_string(&path).ok().map(|s| s.replace('\0', " "))
}

fn read_proc_exe(pid: u32) -> Option<String> {
    let path = format!("/proc/{}/exe", pid);
    std::fs::read_link(&path).ok().map(|p| p.to_string_lossy().to_string())
}

pub fn parse_proc_stat(pid: u32) -> Option<ProcStatInfo> {
    let path = format!("/proc/{}/stat", pid);
    let content = std::fs::read_to_string(&path).ok()?;

    // Format: pid (comm) state ppid pgrp session tty_nr tpgid flags minflt cminflt majflt cmajflt
    // utime stime cutime cstime priority nice num_threads itrealvalue starttime
    // Find the last ')' to split comm from the rest
    let close_paren = content.rfind(')')?;
    let after_paren = &content[close_paren + 2..];
    let fields: Vec<&str> = after_paren.split_whitespace().collect();

    if fields.len() < 20 {
        return None;
    }

    Some(ProcStatInfo {
        pid,
        comm: content[content.find('(').map(|i| i + 1)?..close_paren].to_string(),
        state: fields[0].chars().next().unwrap_or('?'),
        ppid: fields[1].parse().ok()?,
        pgrp: fields[2].parse().ok()?,
        session: fields[3].parse().ok()?,
        tty_nr: fields[4].parse().ok()?,
        utime: fields[11].parse().ok()?,
        stime: fields[12].parse().ok()?,
        num_threads: fields[17].parse().ok()?,
        starttime: fields[19].parse().ok()?,
        vsize: fields.get(22).and_then(|s| s.parse().ok()).unwrap_or(0),
        rss: fields.get(23).and_then(|s| s.parse().ok()).unwrap_or(0),
        processor: fields.get(38).and_then(|s| s.parse().ok()).unwrap_or(0),
    })
}

pub struct ProcStatInfo {
    pub pid: u32,
    pub comm: String,
    pub state: char,
    pub ppid: u32,
    pub pgrp: u32,
    pub session: u32,
    pub tty_nr: u32,
    pub utime: u64,
    pub stime: u64,
    pub num_threads: u32,
    pub starttime: u64,
    pub vsize: u64,
    pub rss: u64,
    pub processor: u32,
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
