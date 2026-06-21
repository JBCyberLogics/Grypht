use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::error::BehavioralError;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum CanaryType {
    File,
    Process,
    Network,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum CanaryTriggerType {
    FileRead,
    FileWrite,
    FileDelete,
    ProcessExec,
    NetworkConnect,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Canary {
    pub id: Uuid,
    pub canary_type: CanaryType,
    pub path: Option<PathBuf>,
    pub identifier: String,
    pub content: Vec<u8>,
    pub deployed_at: DateTime<Utc>,
    pub triggered: bool,
    pub trigger_type: Option<CanaryTriggerType>,
    pub trigger_count: u32,
}

impl Canary {
    pub fn new_file(path: &Path, identifier: &str) -> Self {
        let mut rng = rand::rng();
        let content: Vec<u8> = (0..64).map(|_| rng.random::<u8>()).collect();

        Canary {
            id: Uuid::new_v4(),
            canary_type: CanaryType::File,
            path: Some(path.to_path_buf()),
            identifier: identifier.to_string(),
            content,
            deployed_at: Utc::now(),
            triggered: false,
            trigger_type: None,
            trigger_count: 0,
        }
    }

    pub fn is_triggered(&self) -> bool {
        self.triggered
    }

    pub fn mark_triggered(&mut self, trigger_type: CanaryTriggerType) {
        self.triggered = true;
        self.trigger_type = Some(trigger_type);
        self.trigger_count += 1;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryAlert {
    pub canary_id: Uuid,
    pub canary_type: CanaryType,
    pub identifier: String,
    pub path: Option<PathBuf>,
    pub trigger_type: CanaryTriggerType,
    pub triggered_at: DateTime<Utc>,
    pub severity: CanaryAlertSeverity,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum CanaryAlertSeverity {
    Low,
    Medium,
    High,
    Critical,
}

pub struct CanaryHandler {
    canaries: Vec<Canary>,
    deploy_dir: PathBuf,
    check_interval: Duration,
    running: bool,
}

impl CanaryHandler {
    pub fn new(deploy_dir: &Path, check_interval_secs: u64) -> Self {
        let _ = std::fs::create_dir_all(deploy_dir);
        CanaryHandler {
            canaries: Vec::new(),
            deploy_dir: deploy_dir.to_path_buf(),
            check_interval: Duration::from_secs(check_interval_secs),
            running: false,
        }
    }

    pub fn deploy_canary(&mut self, base_name: &str) -> Result<Canary, BehavioralError> {
        let path = self.deploy_dir.join(format!("{}_{}", base_name, Uuid::new_v4()));
        let canary = Canary::new_file(&path, base_name);

        std::fs::write(&path, &canary.content).map_err(|e| {
            BehavioralError::CanaryDeploymentFailed(format!("write: {}", e))
        })?;

        info!("Deployed canary {} at {}", canary.id, path.display());
        self.canaries.push(canary.clone());
        Ok(canary)
    }

    pub fn remove_canary(&mut self, id: Uuid) -> Result<(), BehavioralError> {
        let pos = self
            .canaries
            .iter()
            .position(|c| c.id == id)
            .ok_or_else(|| BehavioralError::CanaryDeploymentFailed(format!("Canary not found: {}", id)))?;

        let canary = &self.canaries[pos];
        if let Some(ref path) = canary.path {
            if path.exists() {
                let _ = std::fs::remove_file(path);
                info!("Removed canary file: {}", path.display());
            }
        }
        self.canaries.remove(pos);
        Ok(())
    }

    pub fn check_canaries(&mut self) -> Vec<CanaryAlert> {
        let mut alerts = Vec::new();
        let mut triggered_indices = Vec::new();

        for (i, canary) in self.canaries.iter().enumerate() {
            if canary.triggered {
                continue;
            }

            match canary.canary_type {
                CanaryType::File => {
                    if let Some(ref path) = canary.path {
                        let triggered = if !path.exists() {
                            true
                        } else if let Ok(contents) = std::fs::read(path) {
                            contents != canary.content
                        } else {
                            false
                        };

                        if triggered {
                            triggered_indices.push((i, CanaryTriggerType::FileDelete));
                        }
                    }
                }
                CanaryType::Process | CanaryType::Network => {}
            }
        }

        for (idx, trigger_type) in &triggered_indices {
            let path_clone = self.canaries[*idx].path.clone();
            let identifier = self.canaries[*idx].identifier.clone();
            let cid = self.canaries[*idx].id;
            let ctype = self.canaries[*idx].canary_type;

            self.canaries[*idx].mark_triggered(*trigger_type);

            alerts.push(CanaryAlert {
                canary_id: cid,
                canary_type: ctype,
                identifier,
                path: path_clone,
                trigger_type: *trigger_type,
                triggered_at: Utc::now(),
                severity: CanaryAlertSeverity::High,
            });
            warn!("Canary triggered: {} at {:?}", cid, self.canaries[*idx].path);
        }

        alerts
    }

    pub fn deploy_default_canaries(&mut self) {
        let default_names = vec![
            "backup_config",
            "auth_token_store",
            "vpn_credentials",
            "db_connection",
            "admin_backup",
        ];
        for name in &default_names {
            match self.deploy_canary(name) {
                Ok(c) => info!("Deployed default canary: {} ({})", name, c.id),
                Err(e) => error!("Failed to deploy canary {}: {}", name, e),
            }
        }
    }

    pub fn start(&mut self) {
        self.running = true;
        info!("Canary handler started (check interval: {:?})", self.check_interval);
    }

    pub fn stop(&mut self) {
        self.running = false;
        info!("Canary handler stopped");
    }

    pub fn is_running(&self) -> bool {
        self.running
    }

    pub fn canaries(&self) -> &[Canary] {
        &self.canaries
    }

    pub fn triggered_canaries(&self) -> Vec<&Canary> {
        self.canaries.iter().filter(|c| c.is_triggered()).collect()
    }

    pub fn active_canaries(&self) -> Vec<&Canary> {
        self.canaries.iter().filter(|c| !c.is_triggered()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_canary_new() {
        let tmp = std::env::temp_dir();
        let canary = Canary::new_file(&tmp.join("test_canary"), "test");
        assert!(!canary.content.is_empty());
        assert_eq!(canary.identifier, "test");
    }

    #[test]
    fn test_deploy_and_remove_canary() {
        let tmp = std::env::temp_dir().join("canary_test");
        let _ = std::fs::create_dir_all(&tmp);
        let mut handler = CanaryHandler::new(&tmp, 60);
        let canary = handler.deploy_canary("test_deploy").unwrap();
        assert!(canary.path.as_ref().unwrap().exists());
        handler.remove_canary(canary.id).unwrap();
        assert!(!canary.path.as_ref().unwrap().exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_deploy_default_canaries() {
        let tmp = std::env::temp_dir().join("canary_defaults");
        let _ = std::fs::create_dir_all(&tmp);
        let mut handler = CanaryHandler::new(&tmp, 60);
        handler.deploy_default_canaries();
        assert_eq!(handler.canaries().len(), 5);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_check_canaries_no_trigger() {
        let tmp = std::env::temp_dir().join("canary_check");
        let _ = std::fs::create_dir_all(&tmp);
        let mut handler = CanaryHandler::new(&tmp, 60);
        handler.deploy_canary("safe").unwrap();
        let alerts = handler.check_canaries();
        assert!(alerts.is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_check_canaries_triggered_on_delete() {
        let tmp = std::env::temp_dir().join("canary_trigger");
        let _ = std::fs::create_dir_all(&tmp);
        let mut handler = CanaryHandler::new(&tmp, 60);
        let canary = handler.deploy_canary("trigger_test").unwrap();
        std::fs::remove_file(canary.path.as_ref().unwrap()).unwrap();
        let alerts = handler.check_canaries();
        assert!(!alerts.is_empty());
        assert_eq!(alerts[0].trigger_type, CanaryTriggerType::FileDelete);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_remove_nonexistent_canary() {
        let tmp = std::env::temp_dir().join("canary_nonexist");
        let _ = std::fs::create_dir_all(&tmp);
        let mut handler = CanaryHandler::new(&tmp, 60);
        let result = handler.remove_canary(Uuid::new_v4());
        assert!(result.is_err());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_triggered_canaries() {
        let tmp = std::env::temp_dir().join("canary_triggered_list");
        let _ = std::fs::create_dir_all(&tmp);
        let mut handler = CanaryHandler::new(&tmp, 60);
        handler.deploy_canary("a").unwrap();
        let c2 = handler.deploy_canary("b").unwrap();
        std::fs::remove_file(c2.path.as_ref().unwrap()).unwrap();
        handler.check_canaries();
        assert_eq!(handler.triggered_canaries().len(), 1);
        assert_eq!(handler.active_canaries().len(), 1);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
