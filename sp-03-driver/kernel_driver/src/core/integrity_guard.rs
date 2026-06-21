use sha2::{Digest, Sha384};
use std::sync::Mutex;

use crate::core::error::CoreError;
use crate::core::event_types::IntegrityEvent;
use uuid::Uuid;

pub struct IntegrityGuard {
    known_good_hash: [u8; 48],
    last_result: Mutex<Option<IntegrityEvent>>,
}

impl IntegrityGuard {
    pub fn new(known_good_hash: [u8; 48]) -> Self {
        IntegrityGuard {
            known_good_hash,
            last_result: Mutex::new(None),
        }
    }

    pub fn verify(&self) -> Result<bool, CoreError> {
        let computed = self.compute_self_hash()?;
        let ok = computed == self.known_good_hash;

        let event = IntegrityEvent {
            event_id: Uuid::new_v4(),
            timestamp_ns: current_time_ns(),
            integrity_ok: ok,
            computed_hash: computed.to_vec(),
            known_good_hash: self.known_good_hash.to_vec(),
            tpm_pcr_used: 0,
        };

        if let Ok(mut last) = self.last_result.lock() {
            *last = Some(event);
        }

        Ok(ok)
    }

    pub fn get_last_result(&self) -> Option<IntegrityEvent> {
        self.last_result.lock().ok().and_then(|r| r.clone())
    }

    pub fn computed_hash(&self) -> [u8; 48] {
        self.compute_self_hash().unwrap_or(self.known_good_hash)
    }

    fn compute_self_hash(&self) -> Result<[u8; 48], CoreError> {
        let exe_path =
            std::env::current_exe().map_err(|e| CoreError::IntegrityCheckFailed(e.to_string()))?;

        let data =
            std::fs::read(&exe_path).map_err(|e| CoreError::IntegrityCheckFailed(e.to_string()))?;

        let mut hasher = Sha384::new();
        hasher.update(&data);
        let result = hasher.finalize();

        let mut hash = [0u8; 48];
        hash.copy_from_slice(&result);
        Ok(hash)
    }
}

fn current_time_ns() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}
