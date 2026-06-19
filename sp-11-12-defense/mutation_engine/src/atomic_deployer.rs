use crate::error::MutationError;

pub struct AtomicDeployer;

impl AtomicDeployer {
    pub fn new() -> Self {
        AtomicDeployer
    }

    pub fn deploy(&self, _path: &str, _data: &[u8]) -> Result<(), MutationError> {
        Ok(())
    }

    pub fn rollback(&self, _path: &str) -> Result<(), MutationError> {
        Ok(())
    }
}
