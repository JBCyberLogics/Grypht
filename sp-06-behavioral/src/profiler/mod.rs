pub mod behavioral_profile;

use std::time::Duration;

use chrono::Utc;
use dashmap::DashMap;

pub use behavioral_profile::BehavioralProfile;

use crate::error::BehavioralError;
use crate::monitor::process_monitor::ProcessEvent;

pub struct Profiler {
    profiles: DashMap<u32, BehavioralProfile>,
    max_profiles: usize,
    retention: Duration,
}

impl Profiler {
    pub fn new(max_profiles: usize, retention_hours: u64) -> Self {
        Profiler {
            profiles: DashMap::new(),
            max_profiles,
            retention: Duration::from_secs(retention_hours * 3600),
        }
    }

    pub fn update(&self, pid: u32, event: &ProcessEvent) -> Result<(), BehavioralError> {
        let mut entry = self
            .profiles
            .entry(pid)
            .or_insert_with(|| BehavioralProfile::new(pid, &event.name));
        entry.last_seen = Utc::now();
        if self.profiles.len() > self.max_profiles {
            self.prune_old();
        }
        Ok(())
    }

    pub fn get_profile(&self, pid: u32) -> Option<BehavioralProfile> {
        self.profiles.get(&pid).map(|r| r.clone())
    }

    pub fn prune_old(&self) {
        let cutoff = Utc::now()
            - chrono::Duration::from_std(self.retention).unwrap_or(chrono::Duration::hours(24));
        let to_remove: Vec<u32> = self
            .profiles
            .iter()
            .filter(|r| r.last_seen < cutoff)
            .map(|r| r.pid)
            .collect();
        for pid in to_remove {
            self.profiles.remove(&pid);
        }
    }

    pub fn all_profiles(&self) -> Vec<BehavioralProfile> {
        self.profiles.iter().map(|r| r.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_profiler_new() {
        let profiler = Profiler::new(100, 24);
        assert!(profiler.all_profiles().is_empty());
    }

    #[test]
    fn test_profiler_get_nonexistent() {
        let profiler = Profiler::new(100, 24);
        assert!(profiler.get_profile(99999).is_none());
    }

    #[test]
    fn test_profiler_prune_empty() {
        let profiler = Profiler::new(100, 24);
        profiler.prune_old();
        assert!(profiler.all_profiles().is_empty());
    }
}
