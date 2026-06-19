pub mod process_monitor;
pub mod syscall_tracker;

pub use process_monitor::{ProcessEvent, ProcessEventType, ProcessInfo, ProcessMonitor};
pub use syscall_tracker::SyscallTracker;

pub struct MonitorHandle {
    pub syscall_tracker: SyscallTracker,
    pub process_monitor: ProcessMonitor,
    running: bool,
}

impl MonitorHandle {
    pub fn new(syscall_window_size: usize) -> Self {
        MonitorHandle {
            syscall_tracker: SyscallTracker::new(syscall_window_size),
            process_monitor: ProcessMonitor::new(),
            running: false,
        }
    }

    pub fn start(&mut self) {
        self.running = true;
    }

    pub fn stop(&mut self) {
        self.running = false;
    }

    pub fn status(&self) -> bool {
        self.running
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_monitor_handle_new() {
        let handle = MonitorHandle::new(100);
        assert!(!handle.status());
    }

    #[test]
    fn test_monitor_handle_start_stop() {
        let mut handle = MonitorHandle::new(100);
        assert!(!handle.status());
        handle.start();
        assert!(handle.status());
        handle.stop();
        assert!(!handle.status());
    }
}
