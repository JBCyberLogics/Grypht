use tracing::info;

pub struct ProcessMonitor;

impl ProcessMonitor {
    pub fn new() -> Self {
        ProcessMonitor
    }

    pub fn initialize(&self) -> Result<(), String> {
        info!("Windows process monitor stub");
        // Full implementation:
        // PsSetCreateProcessNotifyRoutineEx
        // Extract PID, PPID, image name
        // SID via SeQueryInformationToken
        Ok(())
    }
}
