use rand::Rng;
use sha2::{Digest, Sha256};

use super::error::DeceptionError;

pub struct DecoyFactory;

impl DecoyFactory {
    pub fn new() -> Self {
        DecoyFactory
    }

    pub fn get_enticing_canary_name(&self) -> String {
        let names = [
            "production_secrets.env",
            "aws_credentials.conf",
            "database_password.txt",
            "backup_keys.asc",
            "jenkins_api.token",
            "kubeconfig_old.yaml",
            "ssl_cert_backup.pem",
            "github_pat.txt",
            "docker_config.json",
            "git_config_extra",
            "npmrc_auth",
            "pip_credentials.conf",
            "mysql_my.cnf",
            "postgres_pgpass.conf",
            "redis_sentinel.conf",
            "ansible_vault.key",
            "terraform_tfvars",
            "cloudflare_api.token",
            "jwt_secret.key",
            "ssh_privkey_old",
        ];
        let idx = rand::random::<usize>() % names.len();
        names[idx].to_string()
    }

    pub fn create_canary(&self, name: &str) -> Result<Vec<u8>, DeceptionError> {
        let mut rng = rand::thread_rng();
        let hash_hex = Sha256::digest(name.as_bytes())
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>();
        let marker = format!("GRYPHT_CANARY_{}", hash_hex);

        let mut content = Vec::new();
        let size = rng.gen_range(4096..65536);

        let header = format!(
            "{} v{} GENERATED FILE — DO NOT MODIFY\n{}\n",
            marker,
            env!("CARGO_PKG_VERSION"),
            "#".repeat(72)
        );
        content.extend_from_slice(header.as_bytes());

        while content.len() < size {
            let line_len = rng.gen_range(8..128);
            let line: String = (0..line_len)
                .map(|_| {
                    let charset =
                        b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 \t";
                    charset[rng.gen_range(0..charset.len())] as char
                })
                .collect();
            content.extend_from_slice(line.as_bytes());
            content.push(b'\n');
        }

        content.truncate(size);
        content.extend_from_slice(b"\n");
        content.extend_from_slice(marker.as_bytes());
        content.extend_from_slice(b"\n");

        Ok(content)
    }

    pub fn create_credential_blob(&self, service: &str, _username: &str) -> Vec<u8> {
        let mut rng = rand::thread_rng();
        let password: String = (0..24)
            .map(|_| {
                let charset =
                    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*";
                charset[rng.gen_range(0..charset.len())] as char
            })
            .collect();

        format!("{}:{}\n", service, password).into_bytes()
    }

    pub fn create_bogus_kerberos_tgt(&self, _realm: &str, _username: &str) -> Vec<u8> {
        let mut rng = rand::thread_rng();
        let size = rng.gen_range(512..4096);
        let mut blob = vec![0u8; size];
        rng.fill(&mut blob[..]);

        let magic = b"GRYPHT_KRB_TGT";
        blob[..magic.len()].copy_from_slice(magic);

        blob
    }

    pub fn create_decoy_registry_entry(&self, name: &str) -> (String, String) {
        let mut rng = rand::thread_rng();
        let key = format!(
            "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\{}",
            name
        );
        let value = format!("0x{:08x}", rng.gen_range(0x1000u32..0xFFFFFFFFu32));
        (key, value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_canary_contains_marker() {
        let factory = DecoyFactory::new();
        let data = factory.create_canary("test_canary").unwrap();
        let text = String::from_utf8_lossy(&data);
        assert!(text.contains("GRYPHT_CANARY_"));
        assert!(text.len() >= 4096);
        assert!(text.len() <= 65536 + 200);
    }

    #[test]
    fn test_create_canary_different_names_different_markers() {
        let factory = DecoyFactory::new();
        let data1 = factory.create_canary("canary_a").unwrap();
        let data2 = factory.create_canary("canary_b").unwrap();
        assert_ne!(data1, data2);
    }

    #[test]
    fn test_create_credential_blob_format() {
        let factory = DecoyFactory::new();
        let blob = factory.create_credential_blob("github.com", "git");
        let text = String::from_utf8_lossy(&blob);
        assert!(text.contains("github.com:"));
        assert!(text.len() > 10);
    }

    #[test]
    fn test_create_bogus_kerberos_tgt_size_range() {
        let factory = DecoyFactory::new();
        let blob = factory.create_bogus_kerberos_tgt("TEST.LOCAL", "testuser");
        assert!(blob.len() >= 512);
        assert!(blob.len() <= 4096);
    }

    #[test]
    fn test_create_bogus_kerberos_tgt_magic_bytes() {
        let factory = DecoyFactory::new();
        let blob = factory.create_bogus_kerberos_tgt("TEST.LOCAL", "testuser");
        let magic = b"GRYPHT_KRB_TGT";
        assert_eq!(&blob[..magic.len()], magic);
    }

    #[test]
    fn test_create_decoy_registry_entry_format() {
        let factory = DecoyFactory::new();
        let (key, value) = factory.create_decoy_registry_entry("TestService");
        assert!(key.contains("TestService"));
        assert!(key.starts_with("HKEY_LOCAL_MACHINE"));
        assert!(value.starts_with("0x"));
    }

    #[test]
    fn test_create_canary_empty_name() {
        let factory = DecoyFactory::new();
        let result = factory.create_canary("");
        assert!(result.is_ok());
    }

    #[test]
    fn test_create_credential_blob_unique_password() {
        let factory = DecoyFactory::new();
        let blob1 = factory.create_credential_blob("svc1", "user");
        let blob2 = factory.create_credential_blob("svc2", "user");
        assert_ne!(blob1, blob2);
    }
}
