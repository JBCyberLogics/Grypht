use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use uuid::Uuid;

use std::io::Write;
use std::os::unix::net::UnixStream;

use grypht_bus::{BusCore, Message, MessageType};

use crate::error::OrchestratorError;
use crate::verdict_engine::Verdict;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ContainmentAction {
    UvmDestroyed,
    ProcessTreeFrozen,
    NetworkTarPitted,
    ForensicsCaptured,
    UserNotified,
    ThreatHunterDispatched,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainmentResult {
    pub uvm_id: Uuid,
    pub success: bool,
    pub actions_taken: Vec<ContainmentAction>,
    pub duration_us: u64,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ContainmentCommand {
    pub uvm_id: Uuid,
    pub command_type: String,
    pub reason: String,
}

enum DispatcherBackend {
    Internal(Arc<BusCore>),
    External(String),
}

pub struct ContainmentDispatcher {
    backend: DispatcherBackend,
}

impl ContainmentDispatcher {
    pub fn new(bus: Arc<BusCore>) -> Self {
        ContainmentDispatcher {
            backend: DispatcherBackend::Internal(bus),
        }
    }

    pub fn new_with_socket(socket_path: &str) -> Self {
        ContainmentDispatcher {
            backend: DispatcherBackend::External(socket_path.to_string()),
        }
    }

    async fn send_command(
        &self,
        endpoint_id: u32,
        cmd: ContainmentCommand,
    ) -> Result<(), OrchestratorError> {
        match &self.backend {
            DispatcherBackend::Internal(bus) => {
                let payload = bincode::serialize(&cmd)
                    .map_err(|e| OrchestratorError::ContainmentFailed(e.to_string()))?;
                bus.send(endpoint_id, payload)
                    .await
                    .map_err(|e| OrchestratorError::ContainmentFailed(e.to_string()))?;
                Ok(())
            }
            DispatcherBackend::External(socket_path) => {
                let payload = bincode::serialize(&cmd)
                    .map_err(|e| OrchestratorError::ContainmentFailed(e.to_string()))?;
                let msg = Message::new(MessageType::Command, 6, endpoint_id, payload, Vec::new());
                let bytes = msg
                    .to_bytes()
                    .map_err(|e| OrchestratorError::ContainmentFailed(e.to_string()))?;
                let mut stream = UnixStream::connect(socket_path)
                    .map_err(|e| OrchestratorError::ContainmentFailed(e.to_string()))?;
                let len = (bytes.len() as u32).to_be_bytes();
                stream
                    .write_all(&len)
                    .map_err(|e| OrchestratorError::ContainmentFailed(e.to_string()))?;
                stream
                    .write_all(&bytes)
                    .map_err(|e| OrchestratorError::ContainmentFailed(e.to_string()))?;
                Ok(())
            }
        }
    }

    pub async fn execute_containment(
        &self,
        uvm_id: Uuid,
        verdict: Verdict,
    ) -> Result<ContainmentResult, OrchestratorError> {
        let start = Instant::now();
        let mut actions = Vec::new();
        let mut errors = Vec::new();

        let reason = match &verdict {
            Verdict::Critical { reason } => reason.clone(),
            Verdict::High { reason } => reason.clone(),
            Verdict::Medium { reason } => reason.clone(),
            Verdict::Benign => "benign".into(),
        };

        match &verdict {
            Verdict::Critical { .. } => {
                match self.destroy_uvm(uvm_id).await {
                    Ok(_) => actions.push(ContainmentAction::UvmDestroyed),
                    Err(e) => {
                        errors.push(format!("destroy_uvm: {}", e));
                        warn!("Failed to destroy UVM {}: {}", uvm_id, e);
                    }
                }
                match self.freeze_process_tree(uvm_id).await {
                    Ok(_) => actions.push(ContainmentAction::ProcessTreeFrozen),
                    Err(e) => {
                        errors.push(format!("freeze_process_tree: {}", e));
                        warn!("Failed to freeze process tree {}: {}", uvm_id, e);
                    }
                }
                match self.tar_pit_network(uvm_id).await {
                    Ok(_) => actions.push(ContainmentAction::NetworkTarPitted),
                    Err(e) => {
                        errors.push(format!("tar_pit_network: {}", e));
                        warn!("Failed to tar-pit network {}: {}", uvm_id, e);
                    }
                }
                match self.capture_forensics(uvm_id, &reason).await {
                    Ok(_) => actions.push(ContainmentAction::ForensicsCaptured),
                    Err(e) => {
                        errors.push(format!("capture_forensics: {}", e));
                        warn!("Failed to capture forensics {}: {}", uvm_id, e);
                    }
                }
                match self.notify_user(uvm_id, &verdict).await {
                    Ok(_) => actions.push(ContainmentAction::UserNotified),
                    Err(e) => {
                        errors.push(format!("notify_user: {}", e));
                        warn!("Failed to notify user {}: {}", uvm_id, e);
                    }
                }
                match self.dispatch_threat_hunter(uvm_id).await {
                    Ok(_) => actions.push(ContainmentAction::ThreatHunterDispatched),
                    Err(e) => {
                        errors.push(format!("dispatch_threat_hunter: {}", e));
                        warn!("Failed to dispatch threat hunter {}: {}", uvm_id, e);
                    }
                }
            }
            Verdict::High { .. } => {
                match self.freeze_process_tree(uvm_id).await {
                    Ok(_) => actions.push(ContainmentAction::ProcessTreeFrozen),
                    Err(e) => {
                        errors.push(format!("freeze_process_tree: {}", e));
                        warn!("Failed to freeze process tree {}: {}", uvm_id, e);
                    }
                }
                match self.tar_pit_network(uvm_id).await {
                    Ok(_) => actions.push(ContainmentAction::NetworkTarPitted),
                    Err(e) => {
                        errors.push(format!("tar_pit_network: {}", e));
                        warn!("Failed to tar-pit network {}: {}", uvm_id, e);
                    }
                }
                match self.capture_forensics(uvm_id, &reason).await {
                    Ok(_) => actions.push(ContainmentAction::ForensicsCaptured),
                    Err(e) => {
                        errors.push(format!("capture_forensics: {}", e));
                        warn!("Failed to capture forensics {}: {}", uvm_id, e);
                    }
                }
            }
            Verdict::Medium { .. } => {
                match self.capture_forensics(uvm_id, &reason).await {
                    Ok(_) => actions.push(ContainmentAction::ForensicsCaptured),
                    Err(e) => {
                        errors.push(format!("capture_forensics: {}", e));
                        warn!("Failed to capture forensics {}: {}", uvm_id, e);
                    }
                }
                match self.notify_user(uvm_id, &verdict).await {
                    Ok(_) => actions.push(ContainmentAction::UserNotified),
                    Err(e) => {
                        errors.push(format!("notify_user: {}", e));
                        warn!("Failed to notify user {}: {}", uvm_id, e);
                    }
                }
            }
            Verdict::Benign => {}
        }

        if !errors.is_empty() && actions.is_empty() {
            return Err(OrchestratorError::ContainmentFailed(errors.join("; ")));
        }

        let duration_us = start.elapsed().as_micros() as u64;

        Ok(ContainmentResult {
            uvm_id,
            success: errors.is_empty(),
            actions_taken: actions,
            duration_us,
            errors,
        })
    }

    async fn destroy_uvm(&self, uvm_id: Uuid) -> Result<(), OrchestratorError> {
        let cmd = ContainmentCommand {
            uvm_id,
            command_type: "destroy".into(),
            reason: "Critical threat detected".into(),
        };
        self.send_command(5, cmd).await?;
        info!("Sent destroy command for UVM {} to UVM manager", uvm_id);
        Ok(())
    }

    pub async fn freeze_process_tree(&self, uvm_id: Uuid) -> Result<(), OrchestratorError> {
        let cmd = ContainmentCommand {
            uvm_id,
            command_type: "freeze".into(),
            reason: "Process tree containment".into(),
        };
        self.send_command(5, cmd).await?;
        info!("Sent freeze command for UVM {} process tree", uvm_id);
        Ok(())
    }

    pub async fn tar_pit_network(&self, uvm_id: Uuid) -> Result<(), OrchestratorError> {
        let cmd = ContainmentCommand {
            uvm_id,
            command_type: "tar_pit".into(),
            reason: "Network containment".into(),
        };
        self.send_command(5, cmd).await?;
        info!("Sent tar-pit command for UVM {} network", uvm_id);
        Ok(())
    }

    pub async fn capture_forensics(
        &self,
        uvm_id: Uuid,
        reason: &str,
    ) -> Result<(), OrchestratorError> {
        let cmd = ContainmentCommand {
            uvm_id,
            command_type: "capture_forensics".into(),
            reason: reason.into(),
        };
        self.send_command(7, cmd).await?;
        info!("Sent forensics capture command for UVM {}", uvm_id);
        Ok(())
    }

    pub async fn notify_user(
        &self,
        uvm_id: Uuid,
        verdict: &Verdict,
    ) -> Result<(), OrchestratorError> {
        let cmd = ContainmentCommand {
            uvm_id,
            command_type: "notify".into(),
            reason: format!("{:?}", verdict),
        };
        self.send_command(11, cmd).await?;
        info!("Sent notification for UVM {} verdict {:?}", uvm_id, verdict);
        Ok(())
    }

    async fn dispatch_threat_hunter(&self, uvm_id: Uuid) -> Result<(), OrchestratorError> {
        let cmd = ContainmentCommand {
            uvm_id,
            command_type: "hunt".into(),
            reason: "Threat hunter dispatch".into(),
        };
        self.send_command(7, cmd).await?;
        info!("Dispatched threat hunter for UVM {}", uvm_id);
        Ok(())
    }
}
