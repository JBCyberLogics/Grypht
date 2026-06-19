use std::sync::atomic::{AtomicBool, Ordering};

use libc::{c_int, c_ulong, close, pid_t, read};

use crate::error::EscaError;
use crate::sampler::Sampler;
use crate::sampler::SamplerConfig;

#[cfg(target_arch = "x86_64")]
const SYS_PERF_EVENT_OPEN: i64 = 298;
#[cfg(target_arch = "aarch64")]
const SYS_PERF_EVENT_OPEN: i64 = 241;

const PERF_TYPE_HARDWARE: u32 = 0;
const PERF_COUNT_HW_CPU_CYCLES: u64 = 0;

const PERF_ATTR_DISABLED: u64 = 1 << 0;
const PERF_ATTR_ENABLE_ON_EXEC: u64 = 1 << 2;

#[repr(C)]
struct perf_event_attr {
    type_: u32,
    size: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup_events: u32,
    bp_type: u32,
    config1: u64,
    config2: u64,
    branch_sample_type: u64,
    sample_regs_user: u64,
    sample_stack_user: u32,
    clockid: i32,
    sample_regs_intr: u64,
    aux_watermark: u32,
    sample_max_stack: u16,
    __reserved_2: u16,
    aux_sample_size: u32,
    __reserved_3: u32,
    sig_data: u64,
}

impl perf_event_attr {
    fn new(config: u64) -> Self {
        perf_event_attr {
            type_: PERF_TYPE_HARDWARE,
            size: std::mem::size_of::<perf_event_attr>() as u32,
            config,
            sample_period: 0,
            sample_type: 0,
            read_format: 0,
            flags: PERF_ATTR_DISABLED | PERF_ATTR_ENABLE_ON_EXEC,
            wakeup_events: 0,
            bp_type: 0,
            config1: 0,
            config2: 0,
            branch_sample_type: 0,
            sample_regs_user: 0,
            sample_stack_user: 0,
            clockid: -1,
            sample_regs_intr: 0,
            aux_watermark: 0,
            sample_max_stack: 0,
            __reserved_2: 0,
            aux_sample_size: 0,
            __reserved_3: 0,
            sig_data: 0,
        }
    }
}

pub struct LinuxSampler {
    fd: c_int,
    running: AtomicBool,
    config: SamplerConfig,
    prev_val: u64,
}

impl LinuxSampler {
    pub fn new(config: &SamplerConfig) -> Result<Self, EscaError> {
        let mut attr = perf_event_attr::new(PERF_COUNT_HW_CPU_CYCLES);
        let fd = unsafe {
            libc::syscall(
                SYS_PERF_EVENT_OPEN,
                &mut attr as *mut perf_event_attr as *mut libc::c_void,
                0 as pid_t,
                -1 as c_int,
                -1 as c_int,
                0 as c_ulong,
            ) as c_int
        };

        if fd < 0 {
            return Err(EscaError::SignalAcquisitionFailed(
                "perf_event_open failed: check permissions (CAP_PERFMON or root)".into(),
            ));
        }

        Ok(LinuxSampler {
            fd,
            running: AtomicBool::new(false),
            config: config.clone(),
            prev_val: 0,
        })
    }

    fn read_counter(&self) -> Result<u64, EscaError> {
        let mut val: u64 = 0;
        let n = unsafe {
            read(
                self.fd,
                &mut val as *mut u64 as *mut libc::c_void,
                std::mem::size_of::<u64>(),
            )
        };
        if n != std::mem::size_of::<u64>() as isize {
            return Err(EscaError::SignalAcquisitionFailed(
                "Failed to read perf counter".into(),
            ));
        }
        Ok(val)
    }
}

impl Sampler for LinuxSampler {
    fn start(&mut self) -> Result<(), EscaError> {
        if self.fd < 0 {
            return Err(EscaError::SignalAcquisitionFailed(
                "Invalid file descriptor".into(),
            ));
        }
        self.prev_val = self.read_counter()?;
        self.running.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), EscaError> {
        self.running.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn next_sample(&mut self) -> Result<Vec<f32>, EscaError> {
        if !self.running.load(Ordering::SeqCst) {
            return Err(EscaError::SignalAcquisitionFailed(
                "Sampler not started".into(),
            ));
        }

        let mut samples = Vec::with_capacity(self.config.buffer_size);
        for _ in 0..self.config.buffer_size {
            let curr = self.read_counter()?;
            let delta = curr.wrapping_sub(self.prev_val);
            let voltage = (delta as f32) * self.config.scale_factor;
            samples.push(voltage);
            self.prev_val = curr;
        }

        Ok(samples)
    }
}

impl Drop for LinuxSampler {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                close(self.fd);
            }
        }
    }
}
