use std::time::Duration;
use tokio::sync::RwLock;
use tracing::{error, info};

use super::canary_deployer::CanaryDeployer;
use super::credential_injector::CredentialInjector;
use super::error::DeceptionError;
use super::kerberos_tgt_generator::KerberosTgtGenerator;
use super::registry_deployer::RegistryDeployer;
use super::temporal_trap::TemporalTrap;
use grypht_defense::config::DeceptionConfig;
use std::sync::Arc;

pub struct RotationScheduler {
    config: DeceptionConfig,
    canary_deployer: Arc<RwLock<CanaryDeployer>>,
    credential_injector: Arc<RwLock<CredentialInjector>>,
    kerberos_gen: KerberosTgtGenerator,
    registry_deployer: Arc<RwLock<RegistryDeployer>>,
    temporal_trap: Arc<RwLock<TemporalTrap>>,
}

impl RotationScheduler {
    pub fn new(
        config: DeceptionConfig,
        canary_deployer: Arc<RwLock<CanaryDeployer>>,
        credential_injector: Arc<RwLock<CredentialInjector>>,
        registry_deployer: Arc<RwLock<RegistryDeployer>>,
        temporal_trap: Arc<RwLock<TemporalTrap>>,
    ) -> Self {
        RotationScheduler {
            kerberos_gen: KerberosTgtGenerator::new(),
            config,
            canary_deployer,
            credential_injector,
            registry_deployer,
            temporal_trap,
        }
    }

    pub async fn start(&self) -> Result<(), DeceptionError> {
        info!(
            "Rotation scheduler started: {}m interval",
            self.config.rotation_interval_minutes
        );

        if !self.config.enabled {
            info!("Deception mesh disabled by configuration");
            return Ok(());
        }

        let interval = Duration::from_secs(self.config.rotation_interval_minutes as u64 * 60);
        let mut tick = tokio::time::interval(interval);
        tick.tick().await;

        loop {
            tokio::select! {
                _ = tick.tick() => {
                    info!("Rotation cycle triggered");
                    self.rotate().await;
                }
                _ = tokio::signal::ctrl_c() => {
                    info!("Rotation scheduler stopping...");
                    break;
                }
            }
        }

        Ok(())
    }

    pub async fn rotate_now(&self) -> Result<(), DeceptionError> {
        info!("Forced rotation");
        self.rotate().await;
        Ok(())
    }

    async fn rotate(&self) {
        if let Err(e) = self.rotate_canaries().await {
            error!("Canary rotation failed: {}", e);
        }
        if let Err(e) = self.rotate_credentials().await {
            error!("Credential rotation failed: {}", e);
        }
        if let Err(e) = self.rotate_traps().await {
            error!("Temporal trap rotation failed: {}", e);
        }
    }

    async fn rotate_canaries(&self) -> Result<(), DeceptionError> {
        let mut deployer = self.canary_deployer.write().await;

        let removed = deployer.remove_all()?;
        info!("Removed {} existing canaries", removed);

        let paths = self.config.canary_storage_paths.clone();
        let deployed = deployer.deploy_all(&paths, self.config.canary_count)?;
        info!("Deployed {} new canaries", deployed.len());
        Ok(())
    }

    async fn rotate_credentials(&self) -> Result<(), DeceptionError> {
        let removed = {
            let mut injector = self.credential_injector.write().await;
            injector.remove_all()?
        };
        info!("Removed {} credential artifacts", removed);

        let mut injector = self.credential_injector.write().await;
        let deployed = injector.inject()?;
        info!("Injected {} new credential artifacts", deployed.len());
        Ok(())
    }

    async fn rotate_traps(&self) -> Result<(), DeceptionError> {
        let mut trap = self.temporal_trap.write().await;
        let expired = trap.collect_expired();
        if !expired.is_empty() {
            info!("Cleaned up {} expired temporal traps", expired.len());
        }
        Ok(())
    }
}
