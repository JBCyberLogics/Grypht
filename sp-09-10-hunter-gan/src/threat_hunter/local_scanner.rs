use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use aho_corasick::AhoCorasick;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::error::HunterError;

use super::yara_generator::YaraRule;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanMatch {
    pub file_path: String,
    pub rule_name: String,
    pub matched_string: String,
    pub offset: u64,
    pub file_hash: String,
    pub file_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub files_scanned: u64,
    pub total_files: u64,
    pub matches_found: u64,
    pub elapsed_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryMatch {
    pub key_path: String,
    pub value_name: String,
    pub rule_name: String,
    pub matched_data: String,
}

pub struct LocalScanner {
    #[allow(dead_code)]
    threads: u8,
    files_scanned: Arc<AtomicU64>,
    matches_found: Arc<AtomicU64>,
    started_at: Arc<std::sync::Mutex<Option<Instant>>>,
}

impl LocalScanner {
    pub fn new(threads: u8) -> Self {
        LocalScanner {
            threads,
            files_scanned: Arc::new(AtomicU64::new(0)),
            matches_found: Arc::new(AtomicU64::new(0)),
            started_at: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    pub fn scan(
        &self,
        rules: &[YaraRule],
        root_paths: &[&str],
    ) -> Result<Vec<ScanMatch>, HunterError> {
        let started = Instant::now();
        {
            let mut sa = self.started_at.lock().unwrap();
            *sa = Some(started);
        }

        let patterns: Vec<&[u8]> = rules
            .iter()
            .flat_map(|r| r.strings.iter().map(|s| s.pattern_bytes.as_slice()))
            .collect();

        if patterns.is_empty() {
            return Ok(Vec::new());
        }

        let _ac = AhoCorasick::new(&patterns)
            .map_err(|e| HunterError::LocalScanFailed(format!("Aho-Corasick build: {}", e)))?;

        let file_list: Vec<_> = root_paths
            .iter()
            .flat_map(|root| {
                WalkDir::new(root)
                    .into_iter()
                    .filter_map(|e| e.ok())
                    .filter(|e| e.file_type().is_file())
                    .map(|e| e.path().to_path_buf())
                    .collect::<Vec<_>>()
            })
            .collect();

        let _total_files = file_list.len() as u64;
        let files_scanned = self.files_scanned.clone();
        let matches_found = self.matches_found.clone();

        let results: Vec<ScanMatch> = file_list
            .par_iter()
            .filter_map(|path| {
                let content = fs::read(path).ok()?;
                files_scanned.fetch_add(1, Ordering::SeqCst);

                let mut hash = Sha256::new();
                hash.update(&content);
                let file_hash = format!("{:x}", hash.finalize());
                let file_size = content.len() as u64;

                let mut path_matches = Vec::new();
                for (rule_idx, rule) in rules.iter().enumerate() {
                    for (str_idx, s) in rule.strings.iter().enumerate() {
                        let ac2 = AhoCorasick::new([s.pattern_bytes.as_slice()]).ok()?;
                        for m in ac2.find_iter(&content) {
                            matches_found.fetch_add(1, Ordering::SeqCst);
                            path_matches.push(ScanMatch {
                                file_path: path.to_string_lossy().to_string(),
                                rule_name: rule.rule_name.clone(),
                                matched_string: format!("{}_{}", rule_idx, str_idx),
                                offset: m.start() as u64,
                                file_hash: file_hash.clone(),
                                file_size,
                            });
                        }
                    }
                }

                if path_matches.is_empty() {
                    None
                } else {
                    Some(path_matches)
                }
            })
            .flatten()
            .collect();

        Ok(results)
    }

    pub fn scan_registry(&self, _patterns: &[String]) -> Result<Vec<RegistryMatch>, HunterError> {
        Ok(Vec::new())
    }

    pub fn get_scan_progress(&self) -> ScanProgress {
        let elapsed = self
            .started_at
            .lock()
            .unwrap()
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0);

        ScanProgress {
            files_scanned: self.files_scanned.load(Ordering::SeqCst),
            total_files: 0,
            matches_found: self.matches_found.load(Ordering::SeqCst),
            elapsed_seconds: elapsed,
        }
    }
}
