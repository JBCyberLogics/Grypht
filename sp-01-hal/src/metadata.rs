use chrono::{DateTime, Utc};
use nix::unistd::gethostname;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::log::ProbeLog;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeMetadata {
    pub timestamp: DateTime<Utc>,
    pub probe_id: Uuid,
    pub boot_id: String,
    pub hostname: String,
    pub username: String,
}

pub fn collect(_log: &mut ProbeLog) -> ProbeMetadata {
    let timestamp = Utc::now();
    let probe_id = Uuid::now_v7();

    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    let hostname = gethostname()
        .map(|h| h.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "unknown".into());

    let username = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| whoami::username());

    ProbeMetadata {
        timestamp,
        probe_id,
        boot_id,
        hostname,
        username,
    }
}
