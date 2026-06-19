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
