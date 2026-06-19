use crate::error::DeceptionError;

pub struct CanaryDeployer;

impl CanaryDeployer {
    pub fn new() -> Self {
        CanaryDeployer
    }

    pub fn deploy_all(&self) -> Result<(), DeceptionError> {
        Ok(())
    }

    pub fn remove_all(&self) -> Result<(), DeceptionError> {
        Ok(())
    }
}
