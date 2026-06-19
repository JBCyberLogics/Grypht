use crate::error::DeceptionError;

pub struct DecoyFactory;

impl DecoyFactory {
    pub fn new() -> Self {
        DecoyFactory
    }

    pub fn create_canary(&self, _name: &str) -> Result<Vec<u8>, DeceptionError> {
        Ok(Vec::new())
    }
}
