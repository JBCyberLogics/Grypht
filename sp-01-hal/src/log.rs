use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProbeLog {
    pub duration_ms: u64,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}
