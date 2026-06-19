use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tracing::{error, info, warn};
use walkdir::WalkDir;

use super::atomic_deployer::AtomicDeployer;
use super::disassembler::BinaryDisassembler;
use super::equivalence_verifier::EquivalenceVerifier;
use super::error::MutationError;
use super::mutator::CodeMutator;
use grypht_defense::config::MutationConfig;

pub struct MutationOrchestrator {
    config: MutationConfig,
    disassembler: BinaryDisassembler,
    mutator: Arc<RwLock<CodeMutator>>,
    verifier: EquivalenceVerifier,
    deployer: AtomicDeployer,
}

impl MutationOrchestrator {
    pub fn new(config: MutationConfig) -> Self {
        let timeout = config.equivalence_test_timeout_ms;
        MutationOrchestrator {
            disassembler: BinaryDisassembler::new(),
            mutator: Arc::new(RwLock::new(CodeMutator::new())),
            verifier: EquivalenceVerifier::new(timeout),
            deployer: AtomicDeployer::new(),
            config,
        }
    }

    pub async fn start(&self) -> Result<(), MutationError> {
        info!(
            "Mutation orchestrator started: {}% coverage, {}m interval, {} cores",
            self.config.coverage_percent, self.config.interval_minutes, self.config.logical_cores
        );

        if !self.config.enabled {
            info!("Mutation engine disabled by configuration");
            return Ok(());
        }

        if !self.disassembler.is_available() {
            warn!("Capstone disassembler not available — mutation limited");
        }

        let interval = Duration::from_secs(self.config.interval_minutes as u64 * 60);
        let mut tick = tokio::time::interval(interval);
        tick.tick().await;

        loop {
            tokio::select! {
                _ = tick.tick() => {
                    if let Err(e) = self.run_mutation_cycle().await {
                        error!("Mutation cycle failed: {}", e);
                    }
                }
                _ = tokio::signal::ctrl_c() => {
                    info!("Mutation orchestrator stopping...");
                    break;
                }
            }
        }

        Ok(())
    }

    pub async fn stop(&self) -> Result<(), MutationError> {
        info!("Mutation orchestrator stopped");
        let cleaned = self
            .deployer
            .cleanup_backups(self.config.interval_minutes as u64 * 120)
            .unwrap_or(0);
        if cleaned > 0 {
            info!("Cleaned up {} stale backups", cleaned);
        }
        Ok(())
    }

    pub async fn force_cycle(&self) -> Result<(), MutationError> {
        warn!("Mutation cycle forced");
        self.run_mutation_cycle().await
    }

    async fn run_mutation_cycle(&self) -> Result<(), MutationError> {
        info!("Starting mutation cycle");
        let binaries = self.find_mutation_targets()?;

        if binaries.is_empty() {
            info!("No mutation targets found");
            return Ok(());
        }

        info!("Found {} candidate binaries", binaries.len());

        let selected = {
            let mutator = self.mutator.write().await;
            mutator.select_mutation_targets(&binaries, self.config.coverage_percent)
        };

        if selected.is_empty() {
            info!("No binaries selected for mutation");
            return Ok(());
        }

        info!("Selected {} binaries for mutation", selected.len());
        let mut mutated_count = 0;

        for (path, original_data) in &selected {
            if original_data.len() > self.config.max_binary_size_bytes as usize {
                info!("Skipping {}: binary too large", path);
                continue;
            }

            if self.is_path_excluded(path) {
                info!("Skipping {}: excluded path", path);
                continue;
            }

            match self.mutate_single_binary(path, original_data).await {
                Ok(true) => {
                    info!("Successfully mutated: {}", path);
                    mutated_count += 1;
                }
                Ok(false) => {
                    info!("Skipped {} (no mutation applied)", path);
                }
                Err(e) => {
                    warn!("Mutation failed for {}: {}", path, e);
                    if let Err(rollback_err) = self.deployer.rollback(path) {
                        error!("Rollback failed for {}: {}", path, rollback_err);
                    }
                }
            }
        }

        info!(
            "Mutation cycle complete: {}/{} binaries mutated",
            mutated_count,
            selected.len()
        );
        Ok(())
    }

    async fn mutate_single_binary(
        &self,
        path: &str,
        original_data: &[u8],
    ) -> Result<bool, MutationError> {
        let mutated = {
            let mut mutator = self.mutator.write().await;
            mutator.apply_mutations(original_data)?
        };

        if mutated == original_data {
            return Ok(false);
        }

        if !self.verifier.verify(original_data, &mutated)? {
            warn!(
                "Equivalence verification failed for {} — not deploying",
                path
            );
            return Err(MutationError::EquivalenceFailed(
                "behavioral mismatch".into(),
            ));
        }

        self.deployer.deploy(path, &mutated)?;
        Ok(true)
    }

    fn find_mutation_targets(&self) -> Result<Vec<(String, u64)>, MutationError> {
        let mut targets = Vec::new();
        let search_dirs = self.get_search_directories();

        for dir in &search_dirs {
            if !dir.exists() {
                continue;
            }

            for entry in WalkDir::new(dir)
                .max_depth(3)
                .follow_links(false)
                .into_iter()
                .filter_map(|e| e.ok())
            {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }

                if self.is_path_excluded(&path.to_string_lossy()) {
                    continue;
                }

                if let Ok(meta) = path.metadata() {
                    if meta.len() == 0 || meta.len() > self.config.max_binary_size_bytes {
                        continue;
                    }
                }

                if is_executable(path) {
                    let size = path.metadata().map(|m| m.len()).unwrap_or(0);
                    targets.push((path.to_string_lossy().to_string(), size));
                }
            }
        }

        targets.sort_by(|a, b| b.1.cmp(&a.1));
        targets.truncate(100);

        Ok(targets)
    }

    fn get_search_directories(&self) -> Vec<std::path::PathBuf> {
        let mut dirs = vec![
            std::path::PathBuf::from("/usr/bin"),
            std::path::PathBuf::from("/usr/local/bin"),
            std::path::PathBuf::from("/bin"),
        ];

        if let Ok(home) = std::env::var("HOME") {
            dirs.push(std::path::PathBuf::from(format!("{}/.local/bin", home)));
            dirs.push(std::path::PathBuf::from(format!("{}/bin", home)));
        }

        dirs
    }

    fn is_path_excluded(&self, path: &str) -> bool {
        self.config
            .excluded_paths
            .iter()
            .any(|excluded| path.starts_with(excluded) || path.contains("/grypht"))
    }
}

fn is_executable(path: &std::path::Path) -> bool {
    if let Ok(meta) = path.metadata() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            return meta.is_file() && meta.permissions().mode() & 0o111 != 0;
        }
        #[cfg(not(unix))]
        {
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            return meta.is_file() && (ext == "exe" || ext == "com" || ext.is_empty());
        }
    }
    false
}
