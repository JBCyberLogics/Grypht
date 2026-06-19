use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum ComponentStatus {
    Healthy,
    Warning,
    Critical,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentHealth {
    pub endpoint_id: u32,
    pub component_name: String,
    pub last_heartbeat: DateTime<Utc>,
    pub heartbeat_interval_seconds: u64,
    pub missed_heartbeats: u64,
    pub status: ComponentStatus,
}

pub struct HeartbeatMonitor {
    components: DashMap<u32, ComponentHealth>,
}

impl Default for HeartbeatMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl HeartbeatMonitor {
    pub fn new() -> Self {
        HeartbeatMonitor {
            components: DashMap::new(),
        }
    }

    pub fn register_component(&self, endpoint_id: u32, name: String, interval_seconds: u64) {
        self.components.insert(
            endpoint_id,
            ComponentHealth {
                endpoint_id,
                component_name: name,
                last_heartbeat: Utc::now(),
                heartbeat_interval_seconds: interval_seconds,
                missed_heartbeats: 0,
                status: ComponentStatus::Healthy,
            },
        );
    }

    pub fn record_heartbeat(&self, endpoint_id: u32) {
        if let Some(mut entry) = self.components.get_mut(&endpoint_id) {
            entry.last_heartbeat = Utc::now();
            entry.missed_heartbeats = 0;
            entry.status = ComponentStatus::Healthy;
        }
    }

    pub fn check_all(&self) -> Vec<(u32, ComponentStatus)> {
        let now = Utc::now();
        let mut results = Vec::new();

        let keys: Vec<u32> = self.components.iter().map(|e| *e.key()).collect();

        for id in keys {
            if let Some(mut entry) = self.components.get_mut(&id) {
                let elapsed_ms = (now - entry.last_heartbeat).num_milliseconds().max(0) as u64;
                let interval_ms = entry.heartbeat_interval_seconds * 1000;

                if elapsed_ms > interval_ms * 3 {
                    let missed = elapsed_ms / interval_ms;
                    entry.missed_heartbeats = missed.max(entry.missed_heartbeats);
                    entry.status = ComponentStatus::Critical;
                } else if elapsed_ms > interval_ms * 2 {
                    let missed = elapsed_ms / interval_ms;
                    entry.missed_heartbeats = missed.max(entry.missed_heartbeats);
                    entry.status = ComponentStatus::Warning;
                } else if elapsed_ms > interval_ms {
                    let missed = elapsed_ms / interval_ms;
                    entry.missed_heartbeats = missed.max(entry.missed_heartbeats);
                    entry.status = ComponentStatus::Warning;
                } else {
                    entry.status = ComponentStatus::Healthy;
                }

                results.push((id, entry.status));
            }
        }

        results
    }

    pub fn get_component_health(&self, endpoint_id: u32) -> Option<ComponentHealth> {
        self.components.get(&endpoint_id).map(|e| e.clone())
    }

    pub fn get_unhealthy_components(&self) -> Vec<ComponentHealth> {
        self.components
            .iter()
            .filter(|e| e.status != ComponentStatus::Healthy)
            .map(|e| e.value().clone())
            .collect()
    }
}
