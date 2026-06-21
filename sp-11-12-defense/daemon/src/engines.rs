use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use grypht_defense::config::DefenseConfig;

use crate::deception_mesh::canary_deployer::CanaryDeployer;
use crate::deception_mesh::counter_exploitation::CounterExploitation;

pub struct EngineHandles {
    pub mutation_handle: JoinHandle<()>,
    pub deception_handle: JoinHandle<()>,
    pub counter_exploitation_handle: JoinHandle<()>,
    pub canary_paths: Vec<String>,
}

pub async fn start(config: &DefenseConfig, bus_tx: tokio::sync::mpsc::Sender<Vec<u8>>) -> EngineHandles {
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

    let (deception_handle, counter_exploitation_handle, canary_paths) = if config.deception.enabled {
        info!("Starting deception mesh...");

        let canary_deployer = Arc::new(RwLock::new(CanaryDeployer::new()));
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

        let deployed_canary_paths = {
            let mut cd = canary_deployer.write().await;
            match cd.deploy_all(&deploy_paths, canary_count) {
                Ok(paths) => {
                    info!("Deployed {} canary files", paths.len());
                    paths
                }
                Err(e) => {
                    warn!("Canary deployment failed: {}", e);
                    Vec::new()
                }
            }
        };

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

        let canary_paths_clone = deployed_canary_paths.clone();

        let ce_bus_tx = bus_tx.clone();
        let counter_exploitation_handle: JoinHandle<()> = if config.deception.counter_exploitation_enabled
            && !deployed_canary_paths.is_empty()
        {
            info!(
                "Starting counter-exploitation watcher for {} canaries",
                deployed_canary_paths.len()
            );
            let mut ce = CounterExploitation::new(5);
            ce.add_watches(&deployed_canary_paths);

            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    if let Ok(events) = ce.check_all() {
                        for event in events {
                            warn!(
                                "CANARY ACCESS DETECTED: {} (access #{})",
                                event.path, event.access_number
                            );
                            if let Ok(payload) = serde_json::to_vec(&serde_json::json!({
                                "event": "canary_access",
                                "path": event.path,
                                "access_number": event.access_number,
                                "detected_at_ns": event.detected_at
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_nanos())
                                    .unwrap_or(0)
                            })) {
                                let _ = ce_bus_tx.send(payload).await;
                            }
                        }
                    }
                }
            })
        } else {
            info!("Counter-exploitation disabled");
            tokio::spawn(async { std::future::pending::<()>().await })
        };

        let decoy_config = config.deception.clone();
        let d_handle: JoinHandle<()> = tokio::spawn(async move {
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
        });

        (d_handle, counter_exploitation_handle, canary_paths_clone)
    } else {
        info!("Deception mesh disabled");
        (
            tokio::spawn(async { std::future::pending::<()>().await }),
            tokio::spawn(async { std::future::pending::<()>().await }),
            Vec::new(),
        )
    };

    EngineHandles {
        mutation_handle,
        deception_handle,
        counter_exploitation_handle,
        canary_paths,
    }
}
