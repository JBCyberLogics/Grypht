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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_returns_non_empty() {
        let gen = KerberosTgtGenerator::new();
        let result = gen.generate().unwrap();
        assert!(!result.is_empty());
        let magic = b"GRYPHT_KRB_TGT";
        assert_eq!(&result[..magic.len()], magic);
    }

    #[test]
    fn test_generate_ticket_cache_returns_correct_count() {
        let gen = KerberosTgtGenerator::new();
        let tickets = gen.generate_ticket_cache(3).unwrap();
        assert_eq!(tickets.len(), 3);
        let magic = b"GRYPHT_KRB_TGT";
        for ticket in &tickets {
            assert!(!ticket.is_empty());
            assert_eq!(&ticket[..magic.len()], magic);
        }
    }

    #[test]
    fn test_generate_ticket_cache_empty() {
        let gen = KerberosTgtGenerator::new();
        let tickets = gen.generate_ticket_cache(0).unwrap();
        assert!(tickets.is_empty());
    }

    #[test]
    fn test_generate_unique_each_call() {
        let gen = KerberosTgtGenerator::new();
        let t1 = gen.generate().unwrap();
        let t2 = gen.generate().unwrap();
        assert_ne!(t1, t2);
    }
}
