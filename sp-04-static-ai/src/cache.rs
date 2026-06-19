use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct AnalysisResult {
    pub threat_score: f32,
    pub cached: bool,
}

struct CacheEntry {
    result: AnalysisResult,
    inserted_at: Instant,
}

pub struct AnalysisCache {
    entries: Mutex<HashMap<String, CacheEntry>>,
    max_entries: usize,
    ttl: Duration,
}

impl AnalysisCache {
    pub fn new(max_entries: usize, ttl_seconds: u64) -> Self {
        AnalysisCache {
            entries: Mutex::new(HashMap::new()),
            max_entries,
            ttl: Duration::from_secs(ttl_seconds),
        }
    }

    pub fn get(&self, hash: &str) -> Option<AnalysisResult> {
        let mut map = self.entries.lock().ok()?;
        if let Some(entry) = map.get(hash) {
            if entry.inserted_at.elapsed() < self.ttl {
                return Some(entry.result.clone());
            }
            map.remove(hash);
        }
        None
    }

    pub fn put(&self, hash: String, result: AnalysisResult) {
        if let Ok(mut map) = self.entries.lock() {
            if map.len() >= self.max_entries {
                map.clear();
            }
            map.insert(
                hash,
                CacheEntry {
                    result,
                    inserted_at: Instant::now(),
                },
            );
        }
    }

    pub fn invalidate(&self, hash: &str) {
        if let Ok(mut map) = self.entries.lock() {
            map.remove(hash);
        }
    }

    pub fn clear(&self) {
        if let Ok(mut map) = self.entries.lock() {
            map.clear();
        }
    }

    pub fn stats(&self) -> CacheStats {
        let entries = self.entries.lock().map(|m| m.len()).unwrap_or(0);
        CacheStats {
            hits: 0,
            misses: 0,
            hit_rate: 0.0,
            entries,
            memory_bytes: entries as u64 * 1024,
        }
    }
}

pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub hit_rate: f64,
    pub entries: usize,
    pub memory_bytes: u64,
}
