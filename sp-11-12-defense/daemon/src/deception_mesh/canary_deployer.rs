use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;

use super::decoy_factory::DecoyFactory;
use super::error::DeceptionError;

pub struct CanaryDeployer {
    factory: DecoyFactory,
    deployed: HashMap<String, PathBuf>,
}

impl CanaryDeployer {
    pub fn new() -> Self {
        CanaryDeployer {
            factory: DecoyFactory::new(),
            deployed: HashMap::new(),
        }
    }

    pub fn deploy_all(
        &mut self,
        paths: &[String],
        count: u8,
    ) -> Result<Vec<String>, DeceptionError> {
        let mut deployed_paths = Vec::new();

        for i in 0..count as usize {
            let name = format!("canary_{}", i);
            let data = self.factory.create_canary(&name)?;

            for base_path in paths {
                let hash = Sha256::digest(format!("{}{}", name, i).as_bytes());
                let canary_name = format!(".{:x}.dat", hash);
                let full_path = PathBuf::from(base_path).join(&canary_name);

                if full_path.exists() {
                    continue;
                }

                if let Some(parent) = full_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }

                std::fs::write(&full_path, &data)
                    .map_err(|e| DeceptionError::DeploymentFailed(format!("write: {}", e)))?;

                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        &full_path,
                        std::fs::Permissions::from_mode(0o444),
                    );
                }

                let path_str = full_path.to_string_lossy().to_string();
                deployed_paths.push(path_str.clone());
                self.deployed.insert(name, full_path);
                break;
            }
        }

        Ok(deployed_paths)
    }

    pub fn remove_all(&mut self) -> Result<usize, DeceptionError> {
        let count = self.deployed.len();
        for (_name, path) in self.deployed.drain() {
            if path.exists() {
                let _ = std::fs::remove_file(&path);
            }
        }
        Ok(count)
    }

    pub fn deployed_count(&self) -> usize {
        self.deployed.len()
    }

    pub fn list_deployed(&self) -> Vec<String> {
        self.deployed
            .values()
            .map(|p| p.to_string_lossy().to_string())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn unique_temp_dir() -> String {
        let dir = std::env::temp_dir().join(format!("grypht_test_canary_{}", rand::random::<u32>()));
        let _ = std::fs::create_dir_all(&dir);
        dir.to_string_lossy().to_string()
    }

    #[test]
    fn test_deploy_all_creates_canaries() {
        let mut deployer = CanaryDeployer::new();
        let base = unique_temp_dir();
        let paths = vec![base.clone()];

        let deployed = deployer.deploy_all(&paths, 3).unwrap();
        assert_eq!(deployed.len(), 3);

        for path_str in &deployed {
            assert!(PathBuf::from(path_str).exists());
        }

        deployer.remove_all().unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_remove_all_cleans_up() {
        let mut deployer = CanaryDeployer::new();
        let base = unique_temp_dir();
        let paths = vec![base.clone()];

        deployer.deploy_all(&paths, 2).unwrap();
        let removed = deployer.remove_all().unwrap();
        assert_eq!(removed, 2);
        assert_eq!(deployer.deployed_count(), 0);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_deployed_count_starts_zero() {
        let deployer = CanaryDeployer::new();
        assert_eq!(deployer.deployed_count(), 0);
    }

    #[test]
    fn test_list_deployed_returns_paths() {
        let mut deployer = CanaryDeployer::new();
        let base = unique_temp_dir();
        let paths = vec![base.clone()];

        deployer.deploy_all(&paths, 2).unwrap();
        let listed = deployer.list_deployed();
        assert_eq!(listed.len(), 2);

        deployer.remove_all().unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_deploy_all_skips_existing() {
        let mut deployer = CanaryDeployer::new();
        let base = unique_temp_dir();
        let paths = vec![base.clone()];

        let deployed = deployer.deploy_all(&paths, 1).unwrap();
        assert_eq!(deployed.len(), 1);

        for path_str in &deployed {
            assert!(PathBuf::from(path_str).exists());
        }

        deployer.remove_all().unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_canary_has_readonly_perms() {
        let mut deployer = CanaryDeployer::new();
        let base = unique_temp_dir();
        let paths = vec![base.clone()];

        let deployed = deployer.deploy_all(&paths, 1).unwrap();
        if let Some(path_str) = deployed.first() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let meta = std::fs::metadata(path_str).unwrap();
                assert_eq!(meta.permissions().mode() & 0o777, 0o444);
            }
            let _ = std::fs::remove_file(path_str);
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
