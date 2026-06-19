use rand::Rng;
use sha2::{Digest, Sha256};

use super::error::DeceptionError;

pub struct DecoyFactory;

impl DecoyFactory {
    pub fn new() -> Self {
        DecoyFactory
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
