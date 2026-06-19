use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU32, Ordering};

use crate::certificate_manager::Certificate;
use crate::error::BusError;

pub type EndpointId = u32;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum EndpointStatus {
    Active,
    Inactive,
    Degraded,
    ShuttingDown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Endpoint {
    pub name: String,
    pub description: String,
    pub certificate: Certificate,
    pub registered_at: DateTime<Utc>,
    pub status: EndpointStatus,
}

pub struct EndpointRegistry {
    next_id: AtomicU32,
    endpoints: DashMap<EndpointId, Endpoint>,
    by_name: DashMap<String, EndpointId>,
}

impl Default for EndpointRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl EndpointRegistry {
    pub fn new() -> Self {
        
        EndpointRegistry {
            next_id: AtomicU32::new(1),
            endpoints: DashMap::new(),
            by_name: DashMap::new(),
        }
    }

    pub fn register(&self, endpoint: Endpoint) -> Result<EndpointId, BusError> {
        let name = endpoint.name.clone();
        if self.by_name.contains_key(&name) {
            return Err(BusError::EndpointAlreadyExists(name));
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.endpoints.insert(id, endpoint);
        self.by_name.insert(name, id);
        Ok(id)
    }

    pub fn register_predefined(
        &self,
        id: EndpointId,
        name: &str,
        description: &str,
        certificate: Certificate,
    ) -> Result<(), BusError> {
        if self.endpoints.contains_key(&id) {
            return Err(BusError::EndpointAlreadyExists(name.into()));
        }

        let endpoint = Endpoint {
            name: name.to_string(),
            description: description.to_string(),
            certificate,
            registered_at: Utc::now(),
            status: EndpointStatus::Active,
        };

        self.endpoints.insert(id, endpoint);
        self.by_name.insert(name.to_string(), id);
        Ok(())
    }

    pub fn unregister(&self, id: EndpointId) -> Result<(), BusError> {
        let (_id, ep) = self
            .endpoints
            .remove(&id)
            .ok_or(BusError::EndpointNotFound(id))?;
        self.by_name.remove(&ep.name);
        Ok(())
    }

    pub fn lookup(&self, id: EndpointId) -> Option<Endpoint> {
        self.endpoints.get(&id).map(|e| e.clone())
    }

    pub fn lookup_by_name(&self, name: &str) -> Option<EndpointId> {
        self.by_name.get(name).map(|id| *id)
    }

    pub fn count(&self) -> usize {
        self.endpoints.len()
    }

    pub fn list_all(&self) -> Vec<(EndpointId, Endpoint)> {
        self.endpoints
            .iter()
            .map(|entry| (*entry.key(), entry.value().clone()))
            .collect()
    }

    pub fn is_registered(&self, id: EndpointId) -> bool {
        self.endpoints.contains_key(&id)
    }
}
