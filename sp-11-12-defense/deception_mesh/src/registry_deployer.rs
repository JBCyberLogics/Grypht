use crate::error::DeceptionError;

pub struct RegistryDeployer;

impl RegistryDeployer {
    pub fn new() -> Self {
        RegistryDeployer
    }

    pub fn deploy_all(&self) -> Result<(), DeceptionError> {
        Ok(())
    }
}
