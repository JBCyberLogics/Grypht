use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::RwLock;

use crate::certificate_manager::CertificateManager;
use crate::config::BusConfig;
use crate::crypto_engine::CryptoEngine;
use crate::endpoint_registry::{Endpoint, EndpointId, EndpointRegistry, EndpointStatus};
use crate::error::BusError;
use crate::message::{Message, MessageReceipt, MessageType};
use crate::message_router::MessageRouter;
use crate::platform_ipc::PlatformIpc;

pub struct BusCore {
    initialized: AtomicBool,
    config: BusConfig,
    crypto: RwLock<Option<CryptoEngine>>,
    cert_manager: RwLock<Option<CertificateManager>>,
    registry: EndpointRegistry,
    router: Arc<MessageRouter>,
    #[allow(dead_code)]
    ipc: RwLock<Option<PlatformIpc>>,
    messages_processed: AtomicU64,
    messages_dropped: AtomicU64,
    started_at: Instant,
}

impl BusCore {
    pub fn new(config: BusConfig) -> Result<Self, BusError> {
        Ok(BusCore {
            initialized: AtomicBool::new(false),
            crypto: RwLock::new(None),
            cert_manager: RwLock::new(None),
            registry: EndpointRegistry::new(),
            router: Arc::new(MessageRouter::new(256)),
            ipc: RwLock::new(None),
            messages_processed: AtomicU64::new(0),
            messages_dropped: AtomicU64::new(0),
            started_at: Instant::now(),
            config,
        })
    }

    pub async fn initialize(&self) -> Result<(), BusError> {
        if self.initialized.load(Ordering::SeqCst) {
            return Err(BusError::AlreadyInitialized);
        }

        let crypto = CryptoEngine::new(&self.config)?;
        let mut cert_manager = CertificateManager::new(&self.config)?;
        let cert = cert_manager.generate_node_certificate()?;

        *self.crypto.write().await = Some(crypto);
        *self.cert_manager.write().await = Some(cert_manager);

        let predefined: Vec<(u32, &str, &str)> = vec![
            (1, "kernel_driver", "SP-03 Kernel-mode interception driver"),
            (2, "static_ai_engine", "SP-04 Static file analysis engine"),
            (3, "esca_engine", "SP-05 EM side-channel analysis engine"),
            (4, "behavioral_engine", "SP-06 Behavioral analysis engine"),
            (5, "uvm_manager", "SP-07 Micro-VM manager"),
            (6, "orchestrator", "SP-08 Central orchestration engine"),
            (7, "threat_hunter", "SP-09 Autonomous threat hunter"),
            (8, "predictive_engine", "SP-10 Predictive GAN engine"),
            (9, "mutation_engine", "SP-11 Code mutation engine"),
            (10, "deception_mesh", "SP-12 Deception mesh manager"),
            (11, "dashboard", "SP-13 User interface dashboard"),
            (12, "cli_controller", "SP-14 Command-line interface"),
            (
                13,
                "installer_updater",
                "SP-15 Installer and update manager",
            ),
        ];

        for (id, name, desc) in &predefined {
            self.registry
                .register_predefined(*id, name, desc, cert.clone())?;
        }

        self.initialized.store(true, Ordering::SeqCst);
        Ok(())
    }

    pub async fn register_endpoint(&self, endpoint: Endpoint) -> Result<EndpointId, BusError> {
        let id = self.registry.register(endpoint)?;
        self.router.create_channel(id)?;
        Ok(id)
    }

    pub async fn unregister_endpoint(&self, id: EndpointId) -> Result<(), BusError> {
        self.registry.unregister(id)?;
        self.router.remove_channel(id)?;
        Ok(())
    }

    pub async fn send(
        &self,
        target: EndpointId,
        payload: Vec<u8>,
    ) -> Result<MessageReceipt, BusError> {
        if !self.initialized.load(Ordering::SeqCst) {
            return Err(BusError::NotInitialized);
        }

        let cert = {
            let cm = self.cert_manager.read().await;
            cm.as_ref().map(|c| c.get_certificate())
        };

        let encrypted_payload = {
            let crypto = self.crypto.read().await;
            match crypto.as_ref() {
                Some(c) => c.encrypt_message(&payload, &[])?,
                None => return Err(BusError::NotInitialized),
            }
        };

        let msg = Message::new(
            MessageType::Request,
            0,
            target,
            encrypted_payload,
            cert.map(|c| c.signature).unwrap_or_default(),
        );

        match self.router.route(msg) {
            Ok(receipt) => {
                self.messages_processed.fetch_add(1, Ordering::Relaxed);
                Ok(receipt)
            }
            Err(e) => {
                self.messages_dropped.fetch_add(1, Ordering::Relaxed);
                Err(e)
            }
        }
    }

    pub async fn receive(
        &self,
        endpoint: EndpointId,
        timeout_ms: u64,
    ) -> Result<Message, BusError> {
        if !self.initialized.load(Ordering::SeqCst) {
            return Err(BusError::NotInitialized);
        }
        let msg = if timeout_ms > 0 {
            match tokio::time::timeout(
                std::time::Duration::from_millis(timeout_ms),
                self.router.receive_for(endpoint),
            )
            .await
            {
                Ok(result) => result?,
                Err(_) => return Err(BusError::Timeout),
            }
        } else {
            self.router.receive_for(endpoint).await?
        };

        let decrypted_payload = {
            let crypto = self.crypto.read().await;
            match crypto.as_ref() {
                Some(c) => c.decrypt_message(&msg.payload)?,
                None => return Err(BusError::NotInitialized),
            }
        };

        Ok(Message {
            payload: decrypted_payload,
            ..msg
        })
    }

    pub fn health_check(&self) -> BusHealth {
        BusHealth {
            active: self.initialized.load(Ordering::SeqCst),
            endpoints_registered: self.registry.count(),
            messages_processed: self.messages_processed.load(Ordering::Relaxed),
            messages_dropped: self.messages_dropped.load(Ordering::Relaxed),
            uptime_seconds: self.started_at.elapsed().as_secs(),
            crypto_status: CryptoStatus::Ready,
            memory_usage_bytes: 0,
        }
    }

    pub async fn get_endpoint_status(&self, id: EndpointId) -> Result<EndpointStatus, BusError> {
        self.registry
            .lookup(id)
            .map(|e| e.status)
            .ok_or(BusError::EndpointNotFound(id))
    }

    pub async fn list_endpoints(&self) -> Vec<(EndpointId, String, EndpointStatus)> {
        self.registry
            .list_all()
            .into_iter()
            .map(|(id, ep)| (id, ep.name, ep.status))
            .collect()
    }

    pub async fn start_ipc(&self) -> Result<(), BusError> {
        let ipc = PlatformIpc::new(&self.config, self.router.clone(), 6);
        ipc.start().await
    }

    pub async fn shutdown(&self) -> Result<(), BusError> {
        self.initialized.store(false, Ordering::SeqCst);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_busconfig() -> BusConfig {
        BusConfig {
            node_identity: "test-node".into(),
            hardware_aes_ni: false,
            hardware_sha_ni: false,
            cpu_simd_level: 0,
            cpu_core_count: 4,
            ram_total_gb: 8.0,
            tpm_available: false,
            tpm_version: None,
            max_message_size: 65536,
            max_connections: 16,
            message_timeout_ms: 5000,
            platform: "Linux".into(),
            session_key: [0x42u8; 32],
        }
    }

    #[tokio::test]
    async fn test_buscore_new_succeeds() {
        let config = make_test_busconfig();
        let bus = BusCore::new(config);
        assert!(bus.is_ok());
        let bus = bus.unwrap();
        assert!(!bus.initialized.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn test_initialize_succeeds() {
        let config = make_test_busconfig();
        let bus = BusCore::new(config).unwrap();
        let result = bus.initialize().await;
        assert!(result.is_ok());
        assert!(bus.initialized.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn test_initialize_registers_13_endpoints() {
        let config = make_test_busconfig();
        let bus = BusCore::new(config).unwrap();
        bus.initialize().await.unwrap();
        assert_eq!(bus.registry.count(), 13);
    }

    #[tokio::test]
    async fn test_list_endpoints_returns_13() {
        let config = make_test_busconfig();
        let bus = BusCore::new(config).unwrap();
        bus.initialize().await.unwrap();
        let endpoints = bus.list_endpoints().await;
        assert_eq!(endpoints.len(), 13);
    }

    #[tokio::test]
    async fn test_double_initialize_fails() {
        let config = make_test_busconfig();
        let bus = BusCore::new(config).unwrap();
        bus.initialize().await.unwrap();
        let result = bus.initialize().await;
        match result {
            Err(BusError::AlreadyInitialized) => {}
            _ => panic!("Expected AlreadyInitialized error, got {:?}", result),
        }
    }

    #[tokio::test]
    async fn test_send_before_init_returns_not_initialized() {
        let config = make_test_busconfig();
        let bus = BusCore::new(config).unwrap();
        let result = bus.send(1, vec![0u8; 16]).await;
        match result {
            Err(BusError::NotInitialized) => {}
            _ => panic!("Expected NotInitialized error, got {:?}", result),
        }
    }

    #[tokio::test]
    async fn test_health_check_after_init() {
        let config = make_test_busconfig();
        let bus = BusCore::new(config).unwrap();
        bus.initialize().await.unwrap();

        let health = bus.health_check();
        assert!(health.active);
        assert_eq!(health.endpoints_registered, 13);
        assert_eq!(health.messages_processed, 0);
        assert_eq!(health.messages_dropped, 0);
        assert!(matches!(health.crypto_status, CryptoStatus::Ready));
    }

    #[tokio::test]
    async fn test_get_endpoint_status_for_known_endpoint() {
        let config = make_test_busconfig();
        let bus = BusCore::new(config).unwrap();
        bus.initialize().await.unwrap();

        let status = bus.get_endpoint_status(1).await;
        assert!(status.is_ok());
        assert_eq!(status.unwrap(), EndpointStatus::Active);
    }

    #[tokio::test]
    async fn test_get_endpoint_status_for_unknown_endpoint() {
        let config = make_test_busconfig();
        let bus = BusCore::new(config).unwrap();
        bus.initialize().await.unwrap();

        let status = bus.get_endpoint_status(999).await;
        match status {
            Err(BusError::EndpointNotFound(999)) => {}
            _ => panic!("Expected EndpointNotFound(999), got {:?}", status),
        }
    }

    #[tokio::test]
    async fn test_shutdown_sets_initialized_false() {
        let config = make_test_busconfig();
        let bus = BusCore::new(config).unwrap();
        bus.initialize().await.unwrap();
        assert!(bus.initialized.load(Ordering::SeqCst));

        bus.shutdown().await.unwrap();
        assert!(!bus.initialized.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn test_health_check_before_init() {
        let config = make_test_busconfig();
        let bus = BusCore::new(config).unwrap();

        let health = bus.health_check();
        assert!(!health.active);
        assert_eq!(health.endpoints_registered, 0);
        assert_eq!(health.messages_processed, 0);
        assert_eq!(health.messages_dropped, 0);
    }
}

#[derive(Debug, Clone)]
pub enum CryptoStatus {
    Ready,
    Degraded,
    Unavailable,
}

#[derive(Debug, Clone)]
pub struct BusHealth {
    pub active: bool,
    pub endpoints_registered: usize,
    pub messages_processed: u64,
    pub messages_dropped: u64,
    pub uptime_seconds: u64,
    pub crypto_status: CryptoStatus,
    pub memory_usage_bytes: u64,
}
