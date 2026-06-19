use std::sync::atomic::{AtomicBool, Ordering};
use ntapi::ntexapi::SYSTEM_PROCESS_INFORMATION;
use ntapi::ntpsapi::NtQueryInformationProcess;
use tracing::info;

use crate::core::error::CoreError;

pub struct ProcessMonitor {
    active: AtomicBool,
}

impl ProcessMonitor {
    pub fn new() -> Self {
        ProcessMonitor {
            active: AtomicBool::new(false),
        }
    }

    pub fn initialize(&self) -> Result<(), CoreError> {
        info!("Initializing Windows process monitor (PsSetCreateProcessNotifyRoutineEx)");

        let status = unsafe {
            PsSetCreateProcessNotifyRoutineEx(Some(process_notify_callback), 0i32)
        };
        if status < 0 {
            return Err(CoreError::ProcessMonitorFailed(format!(
                "PsSetCreateProcessNotifyRoutineEx failed: NTSTATUS 0x{:x}",
                status
            )));
        }

        info!("Process notification callback registered");
        self.active.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub fn shutdown(&self) {
        unsafe {
            PsSetCreateProcessNotifyRoutineEx(Some(process_notify_callback), 1i32);
        }
        info!("Process notification callback removed");
        self.active.store(false, Ordering::Relaxed);
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }
}

const PSP_CREATE_PROCESS_NOTIFY_CREATE: u32 = 0;
const PSP_CREATE_PROCESS_NOTIFY_EXIT: u32 = 1;

unsafe extern "system" fn process_notify_callback(
    parent_id: isize,
    process_id: isize,
    create_flag: u8,
) {
    let _ = parent_id;
    let _ = process_id;
    if create_flag == PSP_CREATE_PROCESS_NOTIFY_CREATE as u8 {
        info!("Process created: PID={}", process_id as u32);
    } else if create_flag == PSP_CREATE_PROCESS_NOTIFY_EXIT as u8 {
        info!("Process exited: PID={}", process_id as u32);
    }
}

extern "system" {
    fn PsSetCreateProcessNotifyRoutineEx(
        notify_routine: Option<unsafe extern "system" fn(isize, isize, u8)>,
        remove: i32,
    ) -> i32;
}
