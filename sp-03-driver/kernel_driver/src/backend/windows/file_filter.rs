use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tracing::info;

use crate::core::config::CoreConfig;
use crate::core::error::CoreError;

const FLT_ALTITUDE: *const u8 = b"370000\0" as *const u8;

pub struct FileFilter {
    handle: Mutex<Option<isize>>,
    active: AtomicBool,
}

impl FileFilter {
    pub fn new() -> Self {
        FileFilter {
            handle: Mutex::new(None),
            active: AtomicBool::new(false),
        }
    }

    pub fn initialize(&self, _config: &CoreConfig) -> Result<(), CoreError> {
        info!("Initializing Windows minifilter file filter (altitude 370000)");

        let mut reg: ntapi::ntrtl::UNICODE_STRING = ntapi::ntrtl::UNICODE_STRING::default();
        let altitude_wide: Vec<u16> = "370000".encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            ntapi::ntrtl::RtlInitUnicodeString(
                &mut reg as *mut ntapi::ntrtl::UNICODE_STRING,
                altitude_wide.as_ptr(),
            );
        }

        let mut handle: isize = 0;
        let registration = FltRegistration::default();

        let status = unsafe {
            FltRegisterFilter(
                std::ptr::null_mut(),
                &registration as *const FltRegistration as *const std::ffi::c_void,
                &mut handle as *mut isize,
            )
        };
        if status < 0 {
            return Err(CoreError::FileFilterFailed(format!(
                "FltRegisterFilter failed: NTSTATUS 0x{:x}",
                status
            )));
        }

        unsafe {
            FltStartFiltering(handle);
        }

        *self.handle.lock().unwrap() = Some(handle);
        info!("Minifilter registered and started at altitude 370000");
        self.active.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub fn shutdown(&self) {
        if let Some(handle) = *self.handle.lock().unwrap() {
            unsafe {
                FltUnregisterFilter(handle);
            }
            info!("Minifilter unregistered");
        }
        *self.handle.lock().unwrap() = None;
        self.active.store(false, Ordering::Relaxed);
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }
}

#[repr(C)]
struct FltRegistration {
    size: u16,
    version: u16,
    flags: u32,
    context_alloc_cleanup: Option<unsafe extern "system" fn()>,
    context_alloc_allocate: Option<unsafe extern "system" fn()>,
    file_context_allocate: Option<unsafe extern "system" fn()>,
    file_context_cleanup: Option<unsafe extern "system" fn()>,
    filter_unload: Option<unsafe extern "system" fn(u32) -> i32>,
    instance_setup: Option<
        unsafe extern "system" fn(isize, isize, u32, isize, isize, *const std::ffi::c_void) -> i32,
    >,
    instance_query_teardown: Option<unsafe extern "system" fn() -> i32>,
    instance_teardown_start:
        Option<unsafe extern "system" fn(isize, isize, u32, isize, isize, *const std::ffi::c_void)>,
    instance_teardown_complete: Option<unsafe extern "system" fn()>,
    generate_file_name: Option<unsafe extern "system" fn() -> i32>,
    normalize_name_component: Option<unsafe extern "system" fn() -> i32>,
    normalize_context_cleanup: Option<unsafe extern "system" fn()>,
    transaction_notification: Option<unsafe extern "system" fn()>,
    normalize_name_component_ex: Option<unsafe extern "system" fn() -> i32>,
    section_notification: Option<unsafe extern "system" fn() -> i32>,
    operation_registration: *const FltOperationRegistration,
    connect_port: Option<
        unsafe extern "system" fn(isize, *mut std::ffi::c_void, u32, *mut std::ffi::c_void) -> i32,
    >,
    disconnect_port: Option<unsafe extern "system" fn(*mut std::ffi::c_void)>,
    supported_contexts: *const std::ffi::c_void,
    pre_operation:
        Option<unsafe extern "system" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) -> i32>,
    post_operation:
        Option<unsafe extern "system" fn(*mut std::ffi::c_void, *mut std::ffi::c_void, u32) -> i32>,
    reserved: usize,
    volume_notification: Option<unsafe extern "system" fn()>,
}

impl Default for FltRegistration {
    fn default() -> Self {
        FltRegistration {
            size: std::mem::size_of::<FltRegistration>() as u16,
            version: 0x0003u16,
            flags: 0,
            context_alloc_cleanup: None,
            context_alloc_allocate: None,
            file_context_allocate: None,
            file_context_cleanup: None,
            filter_unload: Some(unload_callback),
            instance_setup: Some(instance_setup_callback),
            instance_query_teardown: None,
            instance_teardown_start: Some(instance_teardown_callback),
            instance_teardown_complete: None,
            generate_file_name: None,
            normalize_name_component: None,
            normalize_context_cleanup: None,
            transaction_notification: None,
            normalize_name_component_ex: None,
            section_notification: None,
            operation_registration: OPERATION_REGISTRATION.as_ptr(),
            connect_port: Some(connect_port_callback),
            disconnect_port: None,
            supported_contexts: std::ptr::null(),
            pre_operation: Some(pre_operation_callback),
            post_operation: Some(post_operation_callback),
            reserved: 0,
            volume_notification: None,
        }
    }
}

#[repr(C)]
struct FltOperationRegistration {
    major_function: u8,
    flags: u8,
    pre_operation:
        Option<unsafe extern "system" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) -> i32>,
    post_operation:
        Option<unsafe extern "system" fn(*mut std::ffi::c_void, *mut std::ffi::c_void, u32) -> i32>,
    reserved: *const std::ffi::c_void,
}

const IRP_MJ_CREATE: u8 = 0x00;
const IRP_MJ_READ: u8 = 0x03;
const IRP_MJ_WRITE: u8 = 0x04;
const IRP_MJ_CLEANUP: u8 = 0x12;
const IRP_MJ_SET_INFORMATION: u8 = 0x16;

static OPERATION_REGISTRATION: [FltOperationRegistration; 6] = [
    FltOperationRegistration {
        major_function: IRP_MJ_CREATE,
        flags: 0,
        pre_operation: Some(pre_create),
        post_operation: None,
        reserved: std::ptr::null(),
    },
    FltOperationRegistration {
        major_function: IRP_MJ_READ,
        flags: 0,
        pre_operation: Some(pre_read),
        post_operation: None,
        reserved: std::ptr::null(),
    },
    FltOperationRegistration {
        major_function: IRP_MJ_WRITE,
        flags: 0,
        pre_operation: Some(pre_write),
        post_operation: None,
        reserved: std::ptr::null(),
    },
    FltOperationRegistration {
        major_function: IRP_MJ_CLEANUP,
        flags: 0,
        pre_operation: None,
        post_operation: Some(post_cleanup),
        reserved: std::ptr::null(),
    },
    FltOperationRegistration {
        major_function: IRP_MJ_SET_INFORMATION,
        flags: 0,
        pre_operation: Some(pre_set_info),
        post_operation: None,
        reserved: std::ptr::null(),
    },
    FltOperationRegistration {
        major_function: 0x80,
        flags: 0,
        pre_operation: None,
        post_operation: None,
        reserved: std::ptr::null(),
    },
];

unsafe extern "system" fn unload_callback(_flags: u32) -> i32 {
    0
}

unsafe extern "system" fn instance_setup_callback(
    _flt: isize,
    _instance: isize,
    _reason: u32,
    _volume: isize,
    _filter: isize,
    _context: *const std::ffi::c_void,
) -> i32 {
    0
}

unsafe extern "system" fn instance_teardown_callback(
    _flt: isize,
    _instance: isize,
    _reason: u32,
    _volume: isize,
    _filter: isize,
    _context: *const std::ffi::c_void,
) {
}

unsafe extern "system" fn connect_port_callback(
    _port: isize,
    _notify: *mut std::ffi::c_void,
    _notify_size: u32,
    _context: *mut std::ffi::c_void,
) -> i32 {
    0
}

unsafe extern "system" fn pre_operation_callback(
    _cb_data: *mut std::ffi::c_void,
    _completion_context: *mut std::ffi::c_void,
) -> i32 {
    0
}

unsafe extern "system" fn post_operation_callback(
    _cb_data: *mut std::ffi::c_void,
    _completion_context: *mut std::ffi::c_void,
    _flags: u32,
) -> i32 {
    -1i32
}

unsafe extern "system" fn pre_create(
    _cb_data: *mut std::ffi::c_void,
    _completion_context: *mut std::ffi::c_void,
) -> i32 {
    0
}

unsafe extern "system" fn pre_read(
    _cb_data: *mut std::ffi::c_void,
    _completion_context: *mut std::ffi::c_void,
) -> i32 {
    0
}

unsafe extern "system" fn pre_write(
    _cb_data: *mut std::ffi::c_void,
    _completion_context: *mut std::ffi::c_void,
) -> i32 {
    0
}

unsafe extern "system" fn post_cleanup(
    _cb_data: *mut std::ffi::c_void,
    _completion_context: *mut std::ffi::c_void,
    _flags: u32,
) -> i32 {
    -1i32
}

unsafe extern "system" fn pre_set_info(
    _cb_data: *mut std::ffi::c_void,
    _completion_context: *mut std::ffi::c_void,
) -> i32 {
    0
}

extern "system" {
    fn FltRegisterFilter(
        driver: *mut std::ffi::c_void,
        registration: *const std::ffi::c_void,
        ret_handle: *mut isize,
    ) -> i32;

    fn FltStartFiltering(handle: isize) -> i32;

    fn FltUnregisterFilter(handle: isize) -> i32;
}
