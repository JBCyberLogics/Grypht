use serde::{Deserialize, Serialize};
use tracing::info;

use crate::error::HunterError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallConfig {
    pub iptables_chain: String,
    pub interface: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdrConfig {
    pub api_url: String,
    pub api_token: String,
}

pub struct RemediationActions;

impl Default for RemediationActions {
    fn default() -> Self {
        Self::new()
    }
}

impl RemediationActions {
    pub fn new() -> Self {
        RemediationActions
    }

    pub fn block_ip(&self, ip: &str, _firewall_config: &FirewallConfig) -> Result<(), HunterError> {
        let status = std::process::Command::new("iptables")
            .arg("-A")
            .arg(&_firewall_config.iptables_chain)
            .arg("-s")
            .arg(ip)
            .arg("-j")
            .arg("DROP")
            .status()
            .map_err(|e| HunterError::RemediationFailed(e.to_string()))?;

        if !status.success() {
            return Err(HunterError::RemediationFailed(format!(
                "iptables block failed for {}",
                ip
            )));
        }
        Ok(())
    }

    pub fn isolate_endpoint(
        &self,
        hostname: &str,
        _edr_config: &EdrConfig,
    ) -> Result<(), HunterError> {
        info!(
            "EDR isolation for {} would call {} (stub — network required)",
            hostname, _edr_config.api_url
        );
        Ok(())
    }

    pub fn rotate_credentials(&self, _user: &str, _domain: &str) -> Result<(), HunterError> {
        info!(
            "Credential rotation for {}@{} would trigger IdP API call (stub)",
            _user, _domain
        );
        Ok(())
    }

    pub fn distribute_yara_rules(
        &self,
        rules: &[String],
        targets: &[String],
    ) -> Result<(), HunterError> {
        info!(
            "Would distribute {} YARA rules to {} targets (stub — push API required)",
            rules.len(),
            targets.len()
        );
        Ok(())
    }
}
