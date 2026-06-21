use std::ffi::CString;
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use std::time::Instant;
use std::{mem, ptr};

use dashmap::DashMap;
use parking_lot::Mutex;
use tracing::info;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::backend::Backend;
use crate::config::UvmConfig;
use crate::error::UvmError;
use crate::vm::sandbox::{ExecutionResult, Verdict};

const KVM_API_VERSION: u32 = 12;
const KVM_CREATE_VM: u64 = 0x0000ae01;
const KVM_GET_API_VERSION: u64 = 0x0000ae00;
const KVM_CHECK_EXTENSION: u64 = 0x0000ae03;
const KVM_CREATE_VCPU: u64 = 0x0000ae41;
const KVM_RUN: u64 = 0x0000ae80;
const KVM_GET_VCPU_MMAP_SIZE: u64 = 0x0000ae04;
const KVM_SET_USER_MEMORY_REGION: u64 = 0x4020ae46;
const KVM_GET_SREGS: u64 = 0x8138ae83;
const KVM_SET_SREGS: u64 = 0x4138ae84;
const KVM_GET_REGS: u64 = 0x8070ae81;
const KVM_SET_REGS: u64 = 0x4070ae82;
const KVM_SET_CPUID2: u64 = 0x4008ae90;
const KVM_CAP_USER_MEMORY: u32 = 8;
const KVM_CAP_SET_TSS_ADDR: u32 = 42;
const KVM_CAP_EXT_CPUID: u32 = 7;
const KVM_EXIT_HLT: u32 = 5;
const KVM_EXIT_IO: u32 = 2;
const KVM_EXIT_SHUTDOWN: u32 = 8;
const KVM_EXIT_FAIL_ENTRY: u32 = 9;
const KVM_EXIT_INTERNAL_ERROR: u32 = 17;

const KVM_SET_TSS_ADDR: u64 = 0x4008ae46;

const MEM_REGION_SIZE: u64 = 2 * 1024 * 1024;
const TSS_ADDR: u64 = 0xfffbd000;
const CODE_START: u64 = 0x1000;

#[repr(C)]
struct KvmUserspaceMemoryRegion {
    slot: u32,
    flags: u32,
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
}

#[repr(C)]
struct KvmRegs {
    rax: u64,
    rbx: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    rsp: u64,
    rbp: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rip: u64,
    rflags: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KvmSegment {
    base: u64,
    limit: u32,
    selector: u16,
    type_: u8,
    present: u8,
    dpl: u8,
    db: u8,
    s: u8,
    l: u8,
    g: u8,
    avl: u8,
    unusable: u8,
    padding: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KvmDtable {
    base: u64,
    limit: u16,
    padding: [u16; 3],
}

#[repr(C)]
struct KvmSregs {
    cs: KvmSegment,
    ds: KvmSegment,
    es: KvmSegment,
    fs: KvmSegment,
    gs: KvmSegment,
    ss: KvmSegment,
    tr: KvmSegment,
    ldt: KvmSegment,
    gdt: KvmDtable,
    idt: KvmDtable,
    cr0: u64,
    cr2: u64,
    cr3: u64,
    cr4: u64,
    cr8: u64,
    efer: u64,
    apic_base: u64,
    interrupt_bitmap: [u64; 4],
}

#[repr(C)]
struct KvmRun {
    request_interrupt_window: u8,
    immediate_exit: u8,
    padding1: [u8; 6],
    exit_reason: u32,
    ready_for_interrupt_injection: u8,
    if_flag: u8,
    flags: u16,
    cr8: u64,
    apic_base: u64,
    exit: KvmRunExit,
}

#[repr(C)]
union KvmRunExit {
    io: KvmIoExit,
    hlt: KvmHltExit,
    shutdown: KvmShutdownExit,
    fail_entry: KvmFailEntry,
    internal: KvmInternalError,
}

#[repr(C)]
#[derive(Default, Copy, Clone)]
struct KvmIoExit {
    direction: u8,
    size: u8,
    port: u16,
    count: u32,
    data_offset: u64,
}

#[repr(C)]
#[derive(Default, Copy, Clone)]
struct KvmHltExit {}

#[repr(C)]
#[derive(Default, Copy, Clone)]
struct KvmShutdownExit {}

#[repr(C)]
#[derive(Default, Copy, Clone)]
struct KvmFailEntry {
    hardware_entry_failure_reason: u64,
}

#[repr(C)]
#[derive(Default, Copy, Clone)]
struct KvmInternalError {
    suberror: u32,
    ndata: u32,
    data: [u64; 16],
}

struct KvmInstance {
    vm_fd: RawFd,
    vcpu_fd: RawFd,
    mem_ptr: *mut u8,
    mem_size: u64,
    run_mmap: *mut u8,
    run_size: usize,
}

unsafe impl Send for KvmInstance {}
unsafe impl Sync for KvmInstance {}

impl KvmInstance {
    fn new(kvm_fd: RawFd) -> Result<Self, UvmError> {
        let vm_fd = create_vm(kvm_fd)?;
        let mem_size = MEM_REGION_SIZE;
        let mem_ptr = setup_memory(vm_fd, mem_size)?;
        let vcpu_fd = create_vcpu(vm_fd)?;
        let (run_mmap, run_size) = map_vcpu_run(vcpu_fd)?;
        let sregs = setup_protected_mode(vcpu_fd)?;
        set_sregs(vcpu_fd, &sregs)?;

        Ok(KvmInstance {
            vm_fd,
            vcpu_fd,
            mem_ptr,
            mem_size,
            run_mmap,
            run_size,
        })
    }

    fn load_code(&self, code: &[u8]) -> Result<(), UvmError> {
        if code.len() > (self.mem_size as usize - CODE_START as usize) {
            return Err(UvmError::VmCreationFailed("code too large".into()));
        }
        unsafe {
            ptr::copy_nonoverlapping(code.as_ptr(), self.mem_ptr.add(CODE_START as usize), code.len());
        }
        Ok(())
    }

    fn run(&self) -> Result<(i32, Vec<u8>), UvmError> {
        let run = self.run_mmap as *mut KvmRun;
        let mut regs = get_regs(self.vcpu_fd)?;

        regs.rip = CODE_START;
        regs.rsp = MEM_REGION_SIZE - 0x1000;
        regs.rflags = 2;
        set_regs(self.vcpu_fd, &regs)?;

        let mut exit_code = 0;
        let mut output = Vec::new();

        loop {
            let ret = unsafe { libc::ioctl(self.vcpu_fd as i32, KVM_RUN, 0) };
            if ret < 0 {
                return Err(UvmError::VmStartFailed("KVM_RUN failed".into()));
            }

            let exit_reason = unsafe { (*run).exit_reason };
            match exit_reason {
                KVM_EXIT_HLT => {
                    exit_code = 0;
                    break;
                }
                KVM_EXIT_IO => unsafe {
                    let io = &(*run).exit.io;
                    if io.direction == 0 {
                        let port = io.port;
                        let data_ptr = self.run_mmap.add(io.data_offset as usize);
                        let data = ptr::read(data_ptr as *const [u8; 1]);
                        if port == 0xe9 {
                            output.push(data[0]);
                            if data[0] == 0 {
                                exit_code = data[0] as i32;
                            }
                        }
                    }
                },
                KVM_EXIT_SHUTDOWN => {
                    exit_code = 0;
                    break;
                }
                KVM_EXIT_FAIL_ENTRY => {
                    return Err(UvmError::VmStartFailed("KVM fail entry".into()));
                }
                KVM_EXIT_INTERNAL_ERROR => {
                    return Err(UvmError::VmStartFailed("KVM internal error".into()));
                }
                _ => {
                    return Err(UvmError::VmStartFailed(format!(
                        "unhandled KVM exit: {}",
                        exit_reason
                    )));
                }
            }
        }

        Ok((exit_code, output))
    }
}

impl Drop for KvmInstance {
    fn drop(&mut self) {
        if !self.mem_ptr.is_null() {
            unsafe {
                std::slice::from_raw_parts_mut(self.mem_ptr, self.mem_size as usize)
                    .zeroize();
                libc::munmap(self.mem_ptr as *mut libc::c_void, self.mem_size as usize);
            }
        }
        if !self.run_mmap.is_null() {
            unsafe {
                libc::munmap(self.run_mmap as *mut libc::c_void, self.run_size);
            }
        }
        if self.vcpu_fd >= 0 {
            unsafe { libc::close(self.vcpu_fd); }
        }
        if self.vm_fd >= 0 {
            unsafe { libc::close(self.vm_fd); }
        }
    }
}

fn open_kvm() -> Result<RawFd, UvmError> {
    let path = CString::new("/dev/kvm").unwrap();
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR) };
    if fd < 0 {
        return Err(UvmError::VmCreationFailed(
            "Cannot open /dev/kvm — KVM not available".into(),
        ));
    }
    Ok(fd)
}

fn check_api_version(kvm_fd: RawFd) -> Result<(), UvmError> {
    let version = unsafe { libc::ioctl(kvm_fd, KVM_GET_API_VERSION, 0) };
    if version < 0 || version as u32 != KVM_API_VERSION {
        return Err(UvmError::VmCreationFailed(format!(
            "KVM API version mismatch: got {}, expected {}",
            version, KVM_API_VERSION
        )));
    }
    Ok(())
}

fn check_extension(kvm_fd: RawFd, cap: u32) -> bool {
    let ret = unsafe { libc::ioctl(kvm_fd, KVM_CHECK_EXTENSION, cap as libc::c_ulong) };
    ret > 0
}

fn create_vm(kvm_fd: RawFd) -> Result<RawFd, UvmError> {
    if !check_extension(kvm_fd, KVM_CAP_USER_MEMORY) {
        return Err(UvmError::VmCreationFailed("KVM lacks USER_MEMORY capability".into()));
    }
    let vm_fd = unsafe { libc::ioctl(kvm_fd, KVM_CREATE_VM, 0) };
    if vm_fd < 0 {
        return Err(UvmError::VmCreationFailed("KVM_CREATE_VM failed".into()));
    }
    if check_extension(kvm_fd, KVM_CAP_SET_TSS_ADDR) {
        unsafe { libc::ioctl(vm_fd, KVM_SET_TSS_ADDR, TSS_ADDR as libc::c_ulong) };
    }
    Ok(vm_fd)
}

fn setup_memory(vm_fd: RawFd, size: u64) -> Result<*mut u8, UvmError> {
    let mem = unsafe {
        libc::mmap(
            ptr::null_mut(),
            size as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if mem == libc::MAP_FAILED {
        return Err(UvmError::VmCreationFailed("mmap failed".into()));
    }

    let region = KvmUserspaceMemoryRegion {
        slot: 0,
        flags: 0,
        guest_phys_addr: 0,
        memory_size: size,
        userspace_addr: mem as u64,
    };

    let ret = unsafe {
        libc::ioctl(
            vm_fd,
            KVM_SET_USER_MEMORY_REGION,
            &region as *const KvmUserspaceMemoryRegion,
        )
    };
    if ret < 0 {
        unsafe { libc::munmap(mem, size as usize); }
        return Err(UvmError::VmCreationFailed("SET_USER_MEMORY_REGION failed".into()));
    }

    Ok(mem as *mut u8)
}

fn create_vcpu(vm_fd: RawFd) -> Result<RawFd, UvmError> {
    let vcpu_fd = unsafe { libc::ioctl(vm_fd, KVM_CREATE_VCPU, 0) };
    if vcpu_fd < 0 {
        return Err(UvmError::VmCreationFailed("KVM_CREATE_VCPU failed".into()));
    }
    Ok(vcpu_fd)
}

fn map_vcpu_run(vcpu_fd: RawFd) -> Result<(*mut u8, usize), UvmError> {
    let size = unsafe { libc::ioctl(vcpu_fd, KVM_GET_VCPU_MMAP_SIZE, 0) };
    if size <= 0 {
        return Err(UvmError::VmCreationFailed("GET_VCPU_MMAP_SIZE failed".into()));
    }
    let run_size = size as usize;
    let run = unsafe {
        libc::mmap(
            ptr::null_mut(),
            run_size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            vcpu_fd,
            0,
        )
    };
    if run == libc::MAP_FAILED {
        return Err(UvmError::VmCreationFailed("mmap vcpu run failed".into()));
    }
    Ok((run as *mut u8, run_size))
}

fn setup_protected_mode(_vcpu_fd: RawFd) -> Result<KvmSregs, UvmError> {
    let mut sregs: KvmSregs = unsafe { mem::zeroed() };

    sregs.cs.base = 0;
    sregs.cs.selector = 0;
    sregs.cs.type_ = 0xb;
    sregs.cs.present = 1;
    sregs.cs.s = 1;
    sregs.cs.dpl = 0;
    sregs.cs.db = 1;
    sregs.cs.g = 1;
    sregs.cs.limit = 0xffffffff;

    sregs.ds = sregs.cs;
    sregs.es = sregs.cs;
    sregs.fs = sregs.cs;
    sregs.gs = sregs.cs;
    sregs.ss = sregs.cs;

    sregs.cr0 = 0x31;

    Ok(sregs)
}

fn set_sregs(vcpu_fd: RawFd, sregs: &KvmSregs) -> Result<(), UvmError> {
    let ret = unsafe { libc::ioctl(vcpu_fd, KVM_SET_SREGS, sregs as *const KvmSregs) };
    if ret < 0 {
        return Err(UvmError::VmCreationFailed("KVM_SET_SREGS failed".into()));
    }
    Ok(())
}

fn get_regs(vcpu_fd: RawFd) -> Result<KvmRegs, UvmError> {
    let mut regs: KvmRegs = unsafe { mem::zeroed() };
    let ret = unsafe { libc::ioctl(vcpu_fd, KVM_GET_REGS, &mut regs as *mut KvmRegs) };
    if ret < 0 {
        return Err(UvmError::VmStartFailed("KVM_GET_REGS failed".into()));
    }
    Ok(regs)
}

fn set_regs(vcpu_fd: RawFd, regs: &KvmRegs) -> Result<(), UvmError> {
    let ret = unsafe { libc::ioctl(vcpu_fd, KVM_SET_REGS, regs as *const KvmRegs) };
    if ret < 0 {
        return Err(UvmError::VmStartFailed("KVM_SET_REGS failed".into()));
    }
    Ok(())
}

impl KvmBackend {
    pub fn is_available() -> bool {
        let fd = unsafe { libc::open(CString::new("/dev/kvm").unwrap().as_ptr(), libc::O_RDWR) };
        if fd < 0 {
            return false;
        }
        unsafe { libc::close(fd); }
        true
    }
}

struct KvmVmEntry {
    instance: Option<KvmInstance>,
    code_addr: u64,
    created_at: Instant,
}

pub struct KvmBackend {
    config: UvmConfig,
    vms: DashMap<Uuid, KvmVmEntry>,
    kvm_fd: Mutex<Option<RawFd>>,
}

impl KvmBackend {
    pub fn new(config: &UvmConfig) -> Result<Self, UvmError> {
        let kvm_path = CString::new("/dev/kvm").unwrap();
        let kvm_fd = unsafe { libc::open(kvm_path.as_ptr(), libc::O_RDWR) };
        if kvm_fd < 0 {
            return Err(UvmError::VmCreationFailed("KVM not available".into()));
        }
        check_api_version(kvm_fd)?;

        std::fs::create_dir_all(&config.sandbox_temp_dir)
            .map_err(|e| UvmError::SandboxInitFailed(format!("create sandbox dir: {}", e)))?;

        Ok(KvmBackend {
            config: config.clone(),
            vms: DashMap::new(),
            kvm_fd: Mutex::new(Some(kvm_fd)),
        })
    }

    pub fn create_vm(&self) -> Result<Uuid, UvmError> {
        let vm_id = Uuid::new_v4();
        let kvm_fd = self
            .kvm_fd
            .lock()
            .ok_or_else(|| UvmError::VmCreationFailed("KVM not initialized".into()))?;

        let instance = KvmInstance::new(kvm_fd)?;

        let sandbox_dir = PathBuf::from(&self.config.sandbox_temp_dir).join(vm_id.to_string());
        std::fs::create_dir_all(&sandbox_dir)
            .map_err(|e| UvmError::VmCreationFailed(format!("dir: {}", e)))?;

        let entry = KvmVmEntry {
            instance: Some(instance),
            code_addr: CODE_START,
            created_at: Instant::now(),
        };

        self.vms.insert(vm_id, entry);
        info!("Created KVM VM {}", vm_id);
        Ok(vm_id)
    }

    pub fn destroy_vm(&self, id: Uuid) -> Result<(), UvmError> {
        if let Some(entry) = self.vms.get(&id) {
            if let Some(ref instance) = entry.instance {
                unsafe {
                    let mem_size = instance.mem_size as usize;
                    if !instance.mem_ptr.is_null() {
                        std::slice::from_raw_parts_mut(instance.mem_ptr, mem_size).zeroize();
                    }
                }
            }
            let sandbox_dir = PathBuf::from(&self.config.sandbox_temp_dir).join(id.to_string());
            let _ = std::fs::remove_dir_all(&sandbox_dir);
        }
        self.vms.remove(&id);
        info!("Destroyed KVM VM {}", id);
        Ok(())
    }

    fn build_uart_code(&self, payload: &[u8]) -> Vec<u8> {
        let mut code = Vec::new();

        code.extend_from_slice(&[0xb8, 0x00, 0x00, 0x00, 0x00]);
        let len = payload.len().min(255) as u8;
        code.push(len);
        code.extend_from_slice(&[0xbb, 0x00, 0x00, 0x00, 0x00]);
        let code_addr = (CODE_START + 0x20) as u64;
        code.extend_from_slice(&[0xb9]);
        code.extend_from_slice(&code_addr.to_le_bytes()[..8]);
        code.extend_from_slice(&[0xba, 0xe9, 0x03, 0x00, 0x00]);

        let mut idx = 0usize;
        while (idx as u8) < len {
            let byte = if idx < payload.len() { payload[idx] } else { 0 };
            code.extend_from_slice(&[0xb0, byte]);
            code.extend_from_slice(&[0xee]);
            idx += 1;
        }

        code.extend_from_slice(&[0xb8, 0x00, 0x00, 0x00, 0x00]);
        code.extend_from_slice(&[0xf4]);
        code.resize(code.len() + 256 - (code.len() % 256), 0x90);

        code
    }

    pub fn execute_in_vm(
        &self,
        vm_id: Uuid,
        file_path: &Path,
        config: &UvmConfig,
    ) -> Result<ExecutionResult, UvmError> {
        let payload = std::fs::read(file_path)
            .map_err(|e| UvmError::FileReadFailed(e.to_string()))?;

        let start = Instant::now();

        if let Some(entry) = self.vms.get(&vm_id) {
            if let Some(ref instance) = entry.instance {
                let code = self.build_uart_code(&payload);
                instance.load_code(&code)?;
                let (exit_code, output) = instance.run()?;

                let elapsed = start.elapsed();
                let stdout = String::from_utf8_lossy(&output).to_string();

                let verdict = if exit_code == 0 {
                    Verdict::Benign
                } else if elapsed.as_secs() >= config.vm_timeout_seconds {
                    Verdict::Suspicious
                } else {
                    Verdict::Suspicious
                };

                Ok(ExecutionResult {
                    exit_code,
                    stdout,
                    stderr: String::new(),
                    file_operations: Vec::new(),
                    network_connections: Vec::new(),
                    execution_time_ms: elapsed.as_millis() as u64,
                    memory_peak_bytes: MEM_REGION_SIZE,
                    verdict,
                })
            } else {
                Err(UvmError::VmStartFailed("VM instance not initialized".into()))
            }
        } else {
            Err(UvmError::VmStartFailed("VM not found".into()))
        }
    }

    pub fn read_file(&self, vm_id: Uuid, path: &Path) -> Result<Vec<u8>, UvmError> {
        if self.vms.contains_key(&vm_id) {
            let full_path = PathBuf::from(&self.config.sandbox_temp_dir)
                .join(vm_id.to_string())
                .join(path);
            std::fs::read(&full_path).map_err(|e| UvmError::FileReadFailed(e.to_string()))
        } else {
            Err(UvmError::VmStartFailed("VM not found".into()))
        }
    }

    pub fn write_file(&self, vm_id: Uuid, path: &Path, data: &[u8]) -> Result<(), UvmError> {
        if self.vms.contains_key(&vm_id) {
            let full_path = PathBuf::from(&self.config.sandbox_temp_dir)
                .join(vm_id.to_string())
                .join(path);
            if let Some(parent) = full_path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| UvmError::FileReadFailed(e.to_string()))?;
            }
            std::fs::write(&full_path, data).map_err(|e| UvmError::FileReadFailed(e.to_string()))
        } else {
            Err(UvmError::VmStartFailed("VM not found".into()))
        }
    }

    pub fn cleanup_vm(&self, vm_id: Uuid) -> Result<(), UvmError> {
        self.destroy_vm(vm_id)
    }
}

impl Backend for KvmBackend {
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
