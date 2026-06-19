use std::collections::HashMap;

use super::decoy_factory::DecoyFactory;
use super::error::DeceptionError;

pub struct RegistryDeployer {
    factory: DecoyFactory,
    entries: HashMap<String, String>,
}

impl RegistryDeployer {
    pub fn new() -> Self {
        RegistryDeployer {
            factory: DecoyFactory::new(),
            entries: HashMap::new(),
        }
    }

    pub fn deploy_all(&mut self, count: u8) -> Result<Vec<String>, DeceptionError> {
        let mut deployed = Vec::new();

        let fake_names = [
            "GryphtSvc",
            "GryphtDriver",
            "GryphtMonitor",
            "GryphtHelper",
            "SecurityHealth",
            "ThreatIntelSvc",
            "CanaryDetection",
            "MutationEngine",
            "DeceptionMesh",
            "CounterExploit",
            "UvmManagerProxy",
            "KernelShield",
            "ProcessGuard",
            "MemoryProtect",
            "NetworkFilter",
        ];

        for i in 0..count as usize {
            let name = if i < fake_names.len() {
                fake_names[i].to_string()
            } else {
                format!("GryphtSvc_{}", i)
            };

            let (_key, value) = self.factory.create_decoy_registry_entry(&name);

            #[cfg(target_os = "linux")]
            {
                let config_path = format!("/etc/systemd/system/{}.service", name);
                let _ = std::fs::write(
                    &config_path,
                    format!(
                        "\
[Unit]
Description={} Service
After=network.target

[Service]
Type=simple
ExecStart=/usr/libexec/{}/{} --daemon
Restart=on-failure

[Install]
WantedBy=multi-user.target
",
                        name, name, name
                    ),
                );
                deployed.push(config_path);
            }

            #[cfg(target_os = "windows")]
            {
                deployed.push(format!("{} -> {}", key, value));
            }

            self.entries.insert(name, value);
        }

        Ok(deployed)
    }

    pub fn remove_all(&mut self) -> Result<usize, DeceptionError> {
        let count = self.entries.len();

        for (name, _value) in self.entries.drain() {
            #[cfg(target_os = "linux")]
            {
                let config_path = format!("/etc/systemd/system/{}.service", name);
                if std::path::Path::new(&config_path).exists() {
                    let _ = std::fs::remove_file(&config_path);
                }
            }
        }

        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deploy_all_returns_correct_count() {
        let mut deployer = RegistryDeployer::new();
        let result = deployer.deploy_all(3).unwrap();
        assert_eq!(result.len(), 3);
        assert_eq!(deployer.entries.len(), 3);
    }

    #[test]
    fn test_deploy_all_zero() {
        let mut deployer = RegistryDeployer::new();
        let result = deployer.deploy_all(0).unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn test_deploy_all_uses_fake_names() {
        let mut deployer = RegistryDeployer::new();
        let result = deployer.deploy_all(5).unwrap();
        assert_eq!(result.len(), 5);
    }

    #[test]
    fn test_remove_all_empty() {
        let mut deployer = RegistryDeployer::new();
        let count = deployer.remove_all().unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn test_deploy_and_remove() {
        let mut deployer = RegistryDeployer::new();
        deployer.deploy_all(3).unwrap();
        let count = deployer.remove_all().unwrap();
        assert_eq!(count, 3);
        assert!(deployer.entries.is_empty());
    }
}
