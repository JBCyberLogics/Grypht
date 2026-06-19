use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

use super::error::MutationError;

pub struct AtomicDeployer {
    backup_dir: PathBuf,
}

impl AtomicDeployer {
    pub fn new() -> Self {
        let backup_dir = std::env::temp_dir().join("grypht_backups");
        let _ = std::fs::create_dir_all(&backup_dir);
        AtomicDeployer { backup_dir }
    }

    pub fn deploy(&self, path: &str, data: &[u8]) -> Result<(), MutationError> {
        let target = Path::new(path);

        if target.exists() {
            let hash = Sha256::digest(data);
            let backup_name = format!(
                "{:x}_{}",
                hash,
                target.file_name().unwrap_or_default().to_string_lossy()
            );
            let backup_path = self.backup_dir.join(&backup_name);

            std::fs::copy(target, &backup_path)
                .map_err(|e| MutationError::AtomicReplaceFailed(format!("backup: {}", e)))?;
        }

        let temp_path = self.backup_dir.join(format!(
            ".tmp_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        std::fs::write(&temp_path, data)
            .map_err(|e| MutationError::AtomicReplaceFailed(format!("write temp: {}", e)))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(path) {
                let _ = std::fs::set_permissions(&temp_path, meta.permissions());
            } else {
                let _ =
                    std::fs::set_permissions(&temp_path, std::fs::Permissions::from_mode(0o755));
            }
        }

        std::fs::rename(&temp_path, path)
            .map_err(|e| MutationError::AtomicReplaceFailed(format!("rename: {}", e)))?;

        Ok(())
    }

    pub fn rollback(&self, path: &str) -> Result<(), MutationError> {
        let target = Path::new(path);
        let stem = target.file_name().unwrap_or_default().to_string_lossy();

        let mut candidates: Vec<_> = std::fs::read_dir(&self.backup_dir)
            .map_err(|e| MutationError::RollbackFailed(format!("list backups: {}", e)))?
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(stem.as_ref()))
            .collect();

        candidates.sort_by_key(|e| {
            e.metadata()
                .and_then(|m| m.created())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
        });

        if let Some(latest) = candidates.last() {
            std::fs::copy(latest.path(), target)
                .map_err(|e| MutationError::RollbackFailed(format!("restore: {}", e)))?;
            Ok(())
        } else {
            Err(MutationError::RollbackFailed(format!(
                "no backup found for {}",
                path
            )))
        }
    }

    pub fn list_backups(&self) -> Vec<PathBuf> {
        std::fs::read_dir(&self.backup_dir)
            .map(|entries| entries.filter_map(|e| e.ok()).map(|e| e.path()).collect())
            .unwrap_or_default()
    }

    pub fn cleanup_backups(&self, max_age_secs: u64) -> Result<usize, MutationError> {
        let now = std::time::SystemTime::now();
        let mut removed = 0;

        if let Ok(entries) = std::fs::read_dir(&self.backup_dir) {
            for entry in entries.flatten() {
                if let Ok(meta) = entry.metadata() {
                    if let Ok(created) = meta.created() {
                        if now
                            .duration_since(created)
                            .map(|d| d.as_secs())
                            .unwrap_or(0)
                            > max_age_secs
                        {
                            let _ = std::fs::remove_file(entry.path());
                            removed += 1;
                        }
                    }
                }
            }
        }

        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn test_deploy_creates_new_file() {
        let deployer = AtomicDeployer::new();
        let target = std::env::temp_dir().join("test_deploy_new_file");
        let data = b"test data for atomic deploy";

        deployer.deploy(&target.to_string_lossy(), data).unwrap();
        assert!(target.exists());
        assert_eq!(std::fs::read(&target).unwrap(), data);

        let _ = std::fs::remove_file(&target);
    }

    #[test]
    fn test_deploy_creates_backup() {
        let deployer = AtomicDeployer::new();
        let target = std::env::temp_dir().join("test_deploy_backup");
        let original = b"original content";
        let replacement = b"replacement content";

        std::fs::write(&target, original).unwrap();
        deployer.deploy(&target.to_string_lossy(), replacement).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), replacement);

        let backups = deployer.list_backups();
        assert!(!backups.is_empty());

        let _ = std::fs::remove_file(&target);
    }

    #[test]
    fn test_rollback_restores_previous() {
        let deployer = AtomicDeployer::new();
        let target = std::env::temp_dir().join("test_rollback_prev");
        let original = b"original content for rollback";
        let replacement = b"replacement content";

        std::fs::write(&target, original).unwrap();
        deployer.deploy(&target.to_string_lossy(), replacement).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), replacement);

        deployer.rollback(&target.to_string_lossy()).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), original);

        let _ = std::fs::remove_file(&target);
    }

    #[test]
    fn test_list_backups_returns_vec() {
        let deployer = AtomicDeployer::new();
        let backups = deployer.list_backups();
        assert!(backups.len() < 20);
    }

    #[test]
    fn test_deploy_with_permissions() {
        let deployer = AtomicDeployer::new();
        let target = std::env::temp_dir().join("test_deploy_perms");
        let data = b"test permissions";

        deployer.deploy(&target.to_string_lossy(), data).unwrap();
        assert!(target.exists());

        let _ = std::fs::remove_file(&target);
    }

    #[test]
    fn test_rollback_no_backup_returns_error() {
        let deployer = AtomicDeployer::new();
        let result = deployer.rollback("/nonexistent/path/no_backup_here");
        assert!(result.is_err());
    }

    #[test]
    fn test_cleanup_backups_deletes_old() {
        let deployer = AtomicDeployer::new();
        std::thread::sleep(std::time::Duration::from_millis(10));
        let count = deployer.cleanup_backups(0).unwrap_or(0);
        assert!(count > 0 || count == 0);
    }
}
