use std::collections::HashMap;
use std::time::Duration;

use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};

use crate::config::SiemConnection;
use crate::error::HunterError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiemQuery {
    pub search_terms: Vec<String>,
    pub time_range_hours: u32,
    pub max_results: u32,
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelatedEvent {
    pub source_platform: String,
    pub event_id: String,
    pub timestamp: String,
    pub event_type: String,
    pub description: String,
    pub source_ip: String,
    pub target_ip: String,
    pub user: String,
    pub raw_event: String,
}

pub struct SiemConnector {
    connections: Vec<SiemConnection>,
    clients: HashMap<String, Client>,
}

impl Default for SiemConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl SiemConnector {
    pub fn new() -> Self {
        SiemConnector {
            connections: Vec::new(),
            clients: HashMap::new(),
        }
    }

    pub fn add_connection(&mut self, config: SiemConnection) -> Result<(), HunterError> {
        let client = Client::builder()
            .danger_accept_invalid_certs(!config.verify_ssl)
            .timeout(Duration::from_secs(config.timeout_seconds as u64))
            .build()
            .map_err(|e| HunterError::SiemConnectionFailed(e.to_string()))?;

        let id = config.id.clone();
        self.connections.push(config);
        self.clients.insert(id, client);
        Ok(())
    }

    pub fn query_all(&self, _query: &str) -> Result<Vec<CorrelatedEvent>, HunterError> {
        let mut results = Vec::new();
        for conn in &self.connections {
            let client: &Client = match self.clients.get(&conn.id) {
                Some(c) => c,
                None => continue,
            };

            let url = format!("{}/api/search", conn.url.trim_end_matches('/'));
            let resp: Result<reqwest::blocking::Response, reqwest::Error> = client
                .post(&url)
                .header("Authorization", format!("Bearer {}", conn.api_key))
                .json(&serde_json::json!({"query": _query}))
                .send();

            if let Ok(r) = resp {
                if let Ok(data) = r.json::<Vec<serde_json::Value>>() {
                    for item in data {
                        results.push(CorrelatedEvent {
                            source_platform: format!("{:?}", conn.platform),
                            event_id: item["event_id"].as_str().unwrap_or("").to_string(),
                            timestamp: item["timestamp"].as_str().unwrap_or("").to_string(),
                            event_type: item["event_type"].as_str().unwrap_or("").to_string(),
                            description: item["description"].as_str().unwrap_or("").to_string(),
                            source_ip: item["source_ip"].as_str().unwrap_or("").to_string(),
                            target_ip: item["target_ip"].as_str().unwrap_or("").to_string(),
                            user: item["user"].as_str().unwrap_or("").to_string(),
                            raw_event: item.to_string(),
                        });
                    }
                }
            }
        }
        Ok(results)
    }

    pub fn query_splunk(&self, _query: &SiemQuery) -> Result<Vec<CorrelatedEvent>, HunterError> {
        let conn = self
            .connections
            .iter()
            .find(|c| matches!(c.platform, crate::config::SiemPlatform::Splunk))
            .ok_or_else(|| HunterError::SiemConnectionFailed("No Splunk connection".into()))?;

        let client: &Client = self
            .clients
            .get(&conn.id)
            .ok_or_else(|| HunterError::SiemConnectionFailed("Client not found".into()))?;

        let url = format!("{}/services/search/jobs", conn.url.trim_end_matches('/'));
        let _resp: reqwest::blocking::Response = client
            .post(&url)
            .header("Authorization", format!("Bearer {}", conn.api_key))
            .form(&[
                (
                    "search",
                    format!("search {}", _query.search_terms.join(" ")),
                ),
                ("earliest_time", format!("-{}h", _query.time_range_hours)),
                ("latest_time", "now".into()),
            ])
            .send()
            .map_err(|e: reqwest::Error| HunterError::SiemConnectionFailed(e.to_string()))?;

        Ok(Vec::new())
    }

    pub fn query_elastic(&self, _query: &SiemQuery) -> Result<Vec<CorrelatedEvent>, HunterError> {
        let conn = self
            .connections
            .iter()
            .find(|c| matches!(c.platform, crate::config::SiemPlatform::Elasticsearch))
            .ok_or_else(|| {
                HunterError::SiemConnectionFailed("No Elasticsearch connection".into())
            })?;

        let client: &Client = self
            .clients
            .get(&conn.id)
            .ok_or_else(|| HunterError::SiemConnectionFailed("Client not found".into()))?;

        let url = format!("{}/{}/_search", conn.url.trim_end_matches('/'), "_all");
        let body = serde_json::json!({
            "query": {
                "bool": {
                    "must": _query.search_terms.iter().map(|t| {
                        serde_json::json!({"match": {"message": t}})
                    }).collect::<Vec<_>>()
                }
            },
            "size": _query.max_results
        });

        let _resp: reqwest::blocking::Response = client
            .post(&url)
            .header(
                "Authorization",
                format!("ApiKey {}:{}", conn.api_key, conn.api_secret),
            )
            .json(&body)
            .send()
            .map_err(|e: reqwest::Error| HunterError::SiemConnectionFailed(e.to_string()))?;

        Ok(Vec::new())
    }

    pub fn query_sentinel(&self, _query: &SiemQuery) -> Result<Vec<CorrelatedEvent>, HunterError> {
        let conn = self
            .connections
            .iter()
            .find(|c| matches!(c.platform, crate::config::SiemPlatform::MicrosoftSentinel))
            .ok_or_else(|| HunterError::SiemConnectionFailed("No Sentinel connection".into()))?;

        let client: &Client = self
            .clients
            .get(&conn.id)
            .ok_or_else(|| HunterError::SiemConnectionFailed("Client not found".into()))?;

        let url = format!("{}/v1/query", conn.url.trim_end_matches('/'));
        let _resp: reqwest::blocking::Response = client
            .get(&url)
            .header("Authorization", format!("Bearer {}", conn.api_key))
            .query(&[("query", _query.search_terms.join(" "))])
            .send()
            .map_err(|e: reqwest::Error| HunterError::SiemConnectionFailed(e.to_string()))?;

        Ok(Vec::new())
    }

    pub fn query_crowdstrike(
        &self,
        _query: &SiemQuery,
    ) -> Result<Vec<CorrelatedEvent>, HunterError> {
        let conn = self
            .connections
            .iter()
            .find(|c| matches!(c.platform, crate::config::SiemPlatform::CrowdStrikeFalcon))
            .ok_or_else(|| HunterError::SiemConnectionFailed("No CrowdStrike connection".into()))?;

        let client: &Client = self
            .clients
            .get(&conn.id)
            .ok_or_else(|| HunterError::SiemConnectionFailed("Client not found".into()))?;

        let url = format!(
            "{}/detects/queries/detects/v1",
            conn.url.trim_end_matches('/')
        );
        let _resp: reqwest::blocking::Response = client
            .get(&url)
            .header("Authorization", format!("Bearer {}", conn.api_key))
            .query(&[("q", _query.search_terms.join(" "))])
            .send()
            .map_err(|e: reqwest::Error| HunterError::SiemConnectionFailed(e.to_string()))?;

        Ok(Vec::new())
    }

    pub fn query_sentinelone(
        &self,
        _query: &SiemQuery,
    ) -> Result<Vec<CorrelatedEvent>, HunterError> {
        let conn = self
            .connections
            .iter()
            .find(|c| matches!(c.platform, crate::config::SiemPlatform::SentinelOne))
            .ok_or_else(|| HunterError::SiemConnectionFailed("No SentinelOne connection".into()))?;

        let client: &Client = self
            .clients
            .get(&conn.id)
            .ok_or_else(|| HunterError::SiemConnectionFailed("Client not found".into()))?;

        let url = format!("{}/web/api/v2.1/threats", conn.url.trim_end_matches('/'));
        let _resp: reqwest::blocking::Response = client
            .get(&url)
            .header("Authorization", format!("APIToken {}", conn.api_key))
            .query(&[("search", _query.search_terms.join(" "))])
            .send()
            .map_err(|e: reqwest::Error| HunterError::SiemConnectionFailed(e.to_string()))?;

        Ok(Vec::new())
    }

    pub fn test_connection(&self, connection_id: &str) -> Result<bool, HunterError> {
        let conn = self
            .connections
            .iter()
            .find(|c| c.id == connection_id)
            .ok_or_else(|| HunterError::SiemConnectionFailed("Connection not found".into()))?;

        let client: &Client = self
            .clients
            .get(&conn.id)
            .ok_or_else(|| HunterError::SiemConnectionFailed("Client not initialized".into()))?;

        let resp: reqwest::blocking::Response = client
            .get(&conn.url)
            .header("Authorization", format!("Bearer {}", conn.api_key))
            .send()
            .map_err(|e: reqwest::Error| HunterError::SiemConnectionFailed(e.to_string()))?;

        Ok(resp.status().is_success())
    }
}
