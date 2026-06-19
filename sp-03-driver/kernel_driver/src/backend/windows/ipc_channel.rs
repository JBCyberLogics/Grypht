use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tracing::info;

use crate::core::error::CoreError;

pub struct IpcChannel {
    port_handle: Mutex<Option<isize>>,
    filter_handle: Mutex<Option<isize>>,
    active: AtomicBool,
}

impl IpcChannel {
    pub fn new() -> Self {
        IpcChannel {
            port_handle: Mutex::new(None),
            filter_handle: Mutex::new(None),
            active: AtomicBool::new(false),
        }
    }

    pub fn initialize(&self) -> Result<(), CoreError> {
        info!("Initializing Windows IPC channel (FltCreateCommunicationPort)");

        let filter_handle = 0isize;
        let mut port_handle: isize = 0;

        let status = unsafe {
            FltCreateCommunicationPort(
                filter_handle,
                &mut port_handle as *mut isize,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                None,
                None,
                1,
            )
        };
        if status != 0 {
            return Err(CoreError::IpcChannelFailed(format!(
                "FltCreateCommunicationPort failed: NTSTATUS 0x{:x}",
                status
            )));
        }

        *self.filter_handle.lock().unwrap() = Some(filter_handle);
        *self.port_handle.lock().unwrap() = Some(port_handle);
        info!("IPC communication port created");
        self.active.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub fn send_event(&self, data: &[u8]) -> Result<(), CoreError> {
        let port = self
            .port_handle
            .lock()
            .unwrap()
            .ok_or(CoreError::NotInitialized)?;

        let mut reply_buf = [0u8; 256];
        let mut reply_len: u32 = 0;

        let status = unsafe {
            FltSendMessage(
                port,
                &mut 0u32 as *mut u32,
                data.as_ptr() as *const std::ffi::c_void,
                data.len() as u32,
                reply_buf.as_mut_ptr() as *mut std::ffi::c_void,
                &mut reply_len as *mut u32,
                std::ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(CoreError::IpcChannelFailed(format!(
                "FltSendMessage failed: NTSTATUS 0x{:x}",
                status
            )));
        }
        Ok(())
    }

    pub fn shutdown(&self) {
        if let Some(port) = *self.port_handle.lock().unwrap() {
            unsafe {
                FltCloseCommunicationPort(port);
            }
            info!("Communication port closed");
        }
        *self.filter_handle.lock().unwrap() = None;
        *self.port_handle.lock().unwrap() = None;
        self.active.store(false, Ordering::Relaxed);
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }
}

extern "system" {
    fn FltCreateCommunicationPort(
        filter: isize,
        server_port: *mut isize,
        object_attributes: *const std::ffi::c_void,
        port_name: *const std::ffi::c_void,
        default_connection_context: *const std::ffi::c_void,
        connect_notify: Option<unsafe extern "system" fn() -> i32>,
        disconnect_notify: Option<unsafe extern "system" fn(*mut std::ffi::c_void)>,
        max_connections: u32,
    ) -> i32;

    fn FltSendMessage(
        port: isize,
        message_id: *mut u32,
        message: *const std::ffi::c_void,
        message_size: u32,
        reply: *mut std::ffi::c_void,
        reply_size: *mut u32,
        timeout: *mut std::ffi::c_void,
    ) -> i32;

    fn FltCloseCommunicationPort(port: isize) -> i32;
}
