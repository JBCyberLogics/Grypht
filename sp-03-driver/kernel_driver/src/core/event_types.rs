use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum FileOperation {
    Open,
    Read,
    Write,
    CloseModified,
    CloseUnmodified,
    Delete,
    Rename,
    Access,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum ProcessEventType {
    Fork,
    Exec,
    Exit,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum BreakpointType {
    Read,
    Write,
    ReadWrite,
    Execute,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum CommandType {
    SetBreakpoints,
    AddCanary,
    RemoveCanary,
    RotateBreakpoints,
    SuspendMonitoring,
    ResumeMonitoring,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEvent {
    pub event_id: Uuid,
    pub timestamp_ns: u64,
    pub operation: FileOperation,
    pub pid: u32,
    pub tid: u32,
    pub process_name: String,
    pub uid: u32,
    pub gid: u32,
    pub file_path: String,
    pub inode: u64,
    pub device_major: u32,
    pub device_minor: u32,
    pub file_size_bytes: u64,
    pub is_canary: bool,
    pub is_removable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEvent {
    pub event_id: Uuid,
    pub timestamp_ns: u64,
    pub event_type: ProcessEventType,
    pub pid: u32,
    pub ppid: u32,
    pub tgid: u32,
    pub process_name: String,
    pub exe_path: String,
    pub cmdline: Vec<String>,
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub start_time_ns: u64,
    pub cpu_time_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadEvent {
    pub event_id: Uuid,
    pub timestamp_ns: u64,
    pub tid: u32,
    pub pid: u32,
    pub start_address: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakpointEvent {
    pub event_id: Uuid,
    pub timestamp_ns: u64,
    pub trigger_type: BreakpointType,
    pub accessed_address: u64,
    pub pid: u32,
    pub tid: u32,
    pub process_name: String,
    pub canary_id: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityEvent {
    pub event_id: Uuid,
    pub timestamp_ns: u64,
    pub integrity_ok: bool,
    pub computed_hash: Vec<u8>,
    pub known_good_hash: Vec<u8>,
    pub tpm_pcr_used: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatEvent {
    pub event_id: Uuid,
    pub timestamp_ns: u64,
    pub uptime_seconds: u64,
    pub events_processed: u64,
    pub events_dropped: u64,
    pub active_breakpoints: u8,
    pub monitored_canaries: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverCommand {
    pub command_type: CommandType,
    pub payload: Vec<u8>,
}
