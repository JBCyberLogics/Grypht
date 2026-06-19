use crate::error::DeceptionError;

pub struct KerberosTgtGenerator;

impl KerberosTgtGenerator {
    pub fn new() -> Self {
        KerberosTgtGenerator
    }

    pub fn generate(&self) -> Result<Vec<u8>, DeceptionError> {
        Ok(Vec::new())
    }
}
