use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::error::DeceptionError;

pub struct TemporalTrap {
    traps: HashMap<String, (PathBuf, Instant)>,
    ttl: Duration,
}

impl TemporalTrap {
    pub fn new(ttl_seconds: u64) -> Self {
        TemporalTrap {
            traps: HashMap::new(),
            ttl: Duration::from_secs(ttl_seconds),
        }
    }

    fn enticing_trap_name(&self) -> String {
        let names = [
            "backup_config_old.conf",
            ".credentials_cache",
            ".git-credentials.legacy",
            "database_dump_2023.sql",
            "notes_personal.txt",
            "token_store.json",
            "vpn_profile.ovpn",
            ".ssh_known_hosts.old",
            "aws_config_backup",
            "deploy_keys_archive.zip",
            "passwords.kdbx",
            "id_rsa.bak",
        ];
        let idx = rand::random::<usize>() % names.len();
        format!(".{}.grypht_{:x}", names[idx], rand::random::<u32>())
    }

    pub fn deploy(
        &mut self,
        base_paths: &[String],
        count: u8,
    ) -> Result<Vec<String>, DeceptionError> {
        let mut deployed = Vec::new();

        for _ in 0..count as usize {
            let name = self.enticing_trap_name();
            let content = self.generate_trap_content(&name);

            for base in base_paths {
                let path = PathBuf::from(base).join(&name);
                if path.exists() {
                    continue;
                }

                std::fs::write(&path, &content)
                    .map_err(|e| DeceptionError::TemporalTrapFailed(format!("write: {}", e)))?;

                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
                }

                let _path_str = path.to_string_lossy().to_string();
                deployed.push(_path_str);
                self.traps.insert(name.clone(), (path, Instant::now()));
                break;
            }
        }

        Ok(deployed)
    }

    pub fn collect_expired(&mut self) -> Vec<String> {
        let mut expired = Vec::new();
        let now = Instant::now();

        self.traps.retain(|name, (path, created)| {
            if now.duration_since(*created) >= self.ttl {
                let _path_str = path.to_string_lossy().to_string();
                if path.exists() {
                    let _ = std::fs::remove_file(path);
                }
                expired.push(name.clone());
                false
            } else {
                true
            }
        });

        expired
    }

    pub fn remove_all(&mut self) -> usize {
        let count = self.traps.len();
        for (_name, (path, _created)) in self.traps.drain() {
            if path.exists() {
                let _ = std::fs::remove_file(&path);
            }
        }
        count
    }

    pub fn active_count(&self) -> usize {
        self.traps.len()
    }

    fn generate_trap_content(&self, name: &str) -> Vec<u8> {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        format!(
            "GRYPHT_TRAP:{}\nCREATED:{}\n{}",
            name, ts, "# Sensitive configuration — do not share\n"
        )
        .into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_deploy_creates_traps() {
        let mut trap = TemporalTrap::new(3600);
        let base_paths = vec![std::env::temp_dir().to_string_lossy().to_string()];

        let deployed = trap.deploy(&base_paths, 3).unwrap();
        assert_eq!(deployed.len(), 3);
        assert_eq!(trap.active_count(), 3);

        for path_str in &deployed {
            assert!(PathBuf::from(path_str).exists());
            let _ = std::fs::remove_file(path_str);
        }
    }

    #[test]
    fn test_collect_expired_with_ttl_zero() {
        let mut trap = TemporalTrap::new(0);
        let base_paths = vec![std::env::temp_dir().to_string_lossy().to_string()];

        let deployed = trap.deploy(&base_paths, 2).unwrap();
        assert_eq!(deployed.len(), 2);

        std::thread::sleep(Duration::from_millis(10));
        let expired = trap.collect_expired();
        assert_eq!(expired.len(), 2);

        for path_str in &deployed {
            assert!(!PathBuf::from(path_str).exists());
        }
    }

    #[test]
    fn test_remove_all_clears_traps() {
        let mut trap = TemporalTrap::new(3600);
        let base_paths = vec![std::env::temp_dir().to_string_lossy().to_string()];

        trap.deploy(&base_paths, 3).unwrap();
        let removed = trap.remove_all();
        assert_eq!(removed, 3);
        assert_eq!(trap.active_count(), 0);
    }

    #[test]
    fn test_active_count_starts_zero() {
        let trap = TemporalTrap::new(3600);
        assert_eq!(trap.active_count(), 0);
    }

    #[test]
    fn test_generate_trap_content_contains_marker() {
        let trap = TemporalTrap::new(3600);
        let content = trap.generate_trap_content("test_trap");
        let text = String::from_utf8_lossy(&content);
        assert!(text.contains("GRYPHT_TRAP"));
        assert!(text.contains("test_trap"));
    }

    #[test]
    fn test_deploy_skips_existing_paths() {
        let mut trap = TemporalTrap::new(3600);
        let base_paths = vec![std::env::temp_dir().to_string_lossy().to_string()];

        let deployed = trap.deploy(&base_paths, 1).unwrap();
        let deployed2 = trap.deploy(&base_paths, 1).unwrap();
        assert_eq!(deployed.len(), 1);
        assert_eq!(deployed2.len(), 1);

        for path_str in &deployed {
            let _ = std::fs::remove_file(path_str);
        }
        for path_str in &deployed2 {
            let _ = std::fs::remove_file(path_str);
        }
    }
}
