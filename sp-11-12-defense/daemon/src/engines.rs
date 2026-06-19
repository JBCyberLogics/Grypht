use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use tracing::info;

use grypht_defense::config::DefenseConfig;

pub async fn start(config: &DefenseConfig) -> (JoinHandle<()>, JoinHandle<()>) {
    let mutation_config = config.mutation.clone();
    let mutation_handle: JoinHandle<()> = if mutation_config.enabled {
        info!("Starting mutation engine...");
        tokio::spawn(async move {
            let orchestrator =
                crate::mutation_engine::mutation_orchestrator::MutationOrchestrator::new(
                    mutation_config,
                );
            if let Err(e) = orchestrator.start().await {
                tracing::error!("Mutation orchestrator error: {:?}", e);
            }
        })
    } else {
        info!("Mutation engine disabled");
        tokio::spawn(async { std::future::pending::<()>().await })
    };

    let deception_handle: JoinHandle<()> = if config.deception.enabled {
        info!("Starting deception mesh...");

        let canary_deployer = Arc::new(RwLock::new(
            crate::deception_mesh::canary_deployer::CanaryDeployer::new(),
        ));
        let credential_injector = Arc::new(RwLock::new(
            crate::deception_mesh::credential_injector::CredentialInjector::new(),
        ));
        let registry_deployer = Arc::new(RwLock::new(
            crate::deception_mesh::registry_deployer::RegistryDeployer::new(),
        ));
        let temporal_trap = Arc::new(RwLock::new(
            crate::deception_mesh::temporal_trap::TemporalTrap::new(
                (config.deception.temporal_trap_count as u64) * 60,
            ),
        ));

        let deploy_paths = config.deception.canary_storage_paths.clone();
        let canary_count = config.deception.canary_count;
        let registry_count = config.deception.decoy_registry_count;

        {
            let mut cd = canary_deployer.write().await;
            if let Ok(paths) = cd.deploy_all(&deploy_paths, canary_count) {
                info!("Deployed {} canary files", paths.len());
            }
        }

        {
            let mut ci = credential_injector.write().await;
            if let Ok(paths) = ci.inject() {
                info!("Injected {} credential artifacts", paths.len());
            }
        }

        {
            let mut rd = registry_deployer.write().await;
            if let Ok(paths) = rd.deploy_all(registry_count) {
                info!("Deployed {} registry decoys", paths.len());
            }
        }

        {
            let mut tt = temporal_trap.write().await;
            if let Ok(paths) = tt.deploy(&deploy_paths, config.deception.temporal_trap_count) {
                info!("Deployed {} temporal traps", paths.len());
            }
        }

        let decoy_config = config.deception.clone();
        tokio::spawn(async move {
            let scheduler = crate::deception_mesh::rotation_scheduler::RotationScheduler::new(
                decoy_config,
                canary_deployer,
                credential_injector,
                registry_deployer,
                temporal_trap,
            );
            if let Err(e) = scheduler.start().await {
                tracing::error!("Rotation scheduler error: {:?}", e);
            }
        })
    } else {
        info!("Deception mesh disabled");
        tokio::spawn(async { std::future::pending::<()>().await })
    };

    (mutation_handle, deception_handle)
}
