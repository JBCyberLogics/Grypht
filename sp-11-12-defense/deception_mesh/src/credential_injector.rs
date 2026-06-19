use crate::error::DeceptionError;

pub struct CredentialInjector;

impl CredentialInjector {
    pub fn new() -> Self {
        CredentialInjector
    }

    pub fn inject(&self) -> Result<(), DeceptionError> {
        Ok(())
    }

    pub fn remove_all(&self) -> Result<(), DeceptionError> {
        Ok(())
    }
}
