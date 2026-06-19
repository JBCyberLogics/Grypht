use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};

use crate::config::BusConfig;
use crate::error::BusError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Certificate {
    pub node_id: String,
    pub public_key: Vec<u8>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateStatus {
    pub valid: bool,
    pub expires_in_hours: f64,
    pub rotation_recommended: bool,
}

pub struct CertificateManager {
    config: BusConfig,
    certificate: Option<Certificate>,
}

impl CertificateManager {
    pub fn new(config: &BusConfig) -> Result<Self, BusError> {
        Ok(CertificateManager {
            config: config.clone(),
            certificate: None,
        })
    }

    pub fn generate_node_certificate(&mut self) -> Result<Certificate, BusError> {
        let now = Utc::now();
        let expires = now + chrono::Duration::hours(24 * 365); // 1 year

        let (private_key, public_key) = self.config.session_key.split_at(16);
        let mut hasher = Sha384::new();
        hasher.update(self.config.node_identity.as_bytes());
        hasher.update(private_key);
        let signature = hasher.finalize().to_vec();

        let cert = Certificate {
            node_id: self.config.node_identity.clone(),
            public_key: public_key.to_vec(),
            issued_at: now,
            expires_at: expires,
            signature,
        };

        self.certificate = Some(cert.clone());
        Ok(cert)
    }

    pub fn get_certificate(&self) -> Certificate {
        self.certificate
            .clone()
            .unwrap_or_else(|| Certificate {
                node_id: self.config.node_identity.clone(),
                public_key: vec![],
                issued_at: Utc::now(),
                expires_at: Utc::now(),
                signature: vec![],
            })
    }

    pub fn get_certificate_status(&self) -> CertificateStatus {
        match &self.certificate {
            Some(cert) => {
                let now = Utc::now();
                let expires_in = cert.expires_at.signed_duration_since(now);
                let expires_in_hours = expires_in.num_hours() as f64;
                let valid = now < cert.expires_at && !cert.signature.is_empty();
                let rotation_recommended = expires_in_hours < 24.0 * 30.0;

                CertificateStatus {
                    valid,
                    expires_in_hours,
                    rotation_recommended,
                }
            }
            None => CertificateStatus {
                valid: false,
                expires_in_hours: 0.0,
                rotation_recommended: true,
            },
        }
    }

    pub fn rotate_certificate(&mut self) -> Result<(), BusError> {
        self.generate_node_certificate()?;
        Ok(())
    }
}
