use std::num::NonZeroUsize;

use dashmap::DashMap;
use lru::LruCache;
use parking_lot::Mutex;

use crate::error::BehavioralError;

pub struct SyscallTracker {
    windows: DashMap<u32, Mutex<LruCache<u64, u64>>>,
    window_size: usize,
}

impl SyscallTracker {
    pub fn new(window_size: usize) -> Self {
        SyscallTracker {
            windows: DashMap::new(),
            window_size,
        }
    }

    pub fn track(&self, pid: u32, syscall_num: u64, _args: &[u64]) -> Result<(), BehavioralError> {
        let cap = NonZeroUsize::new(self.window_size).unwrap_or(NonZeroUsize::new(100).unwrap());
        let entry = self
            .windows
            .entry(pid)
            .or_insert_with(|| Mutex::new(LruCache::new(cap)));
        let mut cache = entry.lock();
        let count = cache.get(&syscall_num).copied().unwrap_or(0);
        cache.put(syscall_num, count + 1);
        Ok(())
    }

    pub fn get_window(&self, pid: u32) -> Option<DashMap<u64, u64>> {
        let entry = self.windows.get(&pid)?;
        let cache = entry.lock();
        let result = DashMap::new();
        for (k, v) in cache.iter() {
            result.insert(*k, *v);
        }
        Some(result)
    }

    pub fn anomaly_score(&self, pid: u32) -> f64 {
        let entry = match self.windows.get(&pid) {
            Some(e) => e,
            None => return 0.0,
        };
        let cache = entry.lock();
        let total: u64 = cache.iter().map(|(_, v)| v).sum();
        if total == 0 {
            return 0.0;
        }
        let unusual_patterns = [
            59, 61, 62, 82, 101, 231, 256, 257, 272, 273, 274, 275, 322, 329, 200, 201, 202, 203,
            298, 299, 300, 248, 249,
        ];
        let unusual_count: u64 = cache
            .iter()
            .filter(|(k, _)| unusual_patterns.contains(k))
            .map(|(_, v)| v)
            .sum();
        unusual_count as f64 / total as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_syscall_tracker_new() {
        let tracker = SyscallTracker::new(100);
        assert!((tracker.anomaly_score(1)).abs() < 1e-6);
    }

    #[test]
    fn test_syscall_tracker_track_normal() {
        let tracker = SyscallTracker::new(100);
        tracker.track(1, 0, &[]).unwrap();
        tracker.track(1, 1, &[]).unwrap();
        tracker.track(1, 2, &[]).unwrap();
        let score = tracker.anomaly_score(1);
        assert!((score).abs() < 1e-6);
    }

    #[test]
    fn test_syscall_tracker_track_unusual() {
        let tracker = SyscallTracker::new(100);
        tracker.track(1, 59, &[]).unwrap();
        tracker.track(1, 61, &[]).unwrap();
        tracker.track(1, 0, &[]).unwrap();
        tracker.track(1, 0, &[]).unwrap();
        let score = tracker.anomaly_score(1);
        assert!((score - 0.5).abs() < 1e-6, "expected 0.5 got {}", score);
    }

    #[test]
    fn test_syscall_tracker_get_window() {
        let tracker = SyscallTracker::new(50);
        tracker.track(1, 0, &[]).unwrap();
        tracker.track(1, 1, &[]).unwrap();
        let window = tracker.get_window(1);
        assert!(window.is_some());
        let map = window.unwrap();
        assert_eq!(map.get(&0).map(|v| *v), Some(1));
        assert_eq!(map.get(&1).map(|v| *v), Some(1));
    }

    #[test]
    fn test_syscall_tracker_get_window_nonexistent() {
        let tracker = SyscallTracker::new(50);
        assert!(tracker.get_window(99999).is_none());
    }

    #[test]
    fn test_syscall_tracker_multi_pid() {
        let tracker = SyscallTracker::new(100);
        tracker.track(1, 0, &[]).unwrap();
        tracker.track(2, 59, &[]).unwrap();
        let score1 = tracker.anomaly_score(1);
        let score2 = tracker.anomaly_score(2);
        assert!((score1).abs() < 1e-6);
        assert!((score2 - 1.0).abs() < 1e-6);
    }
}
