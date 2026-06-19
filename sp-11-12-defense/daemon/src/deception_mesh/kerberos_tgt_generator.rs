use super::decoy_factory::DecoyFactory;
use super::error::DeceptionError;

pub struct KerberosTgtGenerator {
    factory: DecoyFactory,
}

impl KerberosTgtGenerator {
    pub fn new() -> Self {
        KerberosTgtGenerator {
            factory: DecoyFactory::new(),
        }
    }

    pub fn generate(&self) -> Result<Vec<u8>, DeceptionError> {
        let realm = format!(
            "GRYPHT.LOCAL.{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        );
        let username = format!("canary_{:x}", rand::random::<u32>());
        Ok(self.factory.create_bogus_kerberos_tgt(&realm, &username))
    }

    pub fn generate_ticket_cache(&self, count: u8) -> Result<Vec<Vec<u8>>, DeceptionError> {
        let mut tickets = Vec::with_capacity(count as usize);
        for _ in 0..count {
            tickets.push(self.generate()?);
        }
        Ok(tickets)
    }
}
