use crate::error::DeceptionError;

pub struct RotationScheduler;

impl RotationScheduler {
    pub fn new() -> Self {
        RotationScheduler
    }

    pub async fn start(&self) -> Result<(), DeceptionError> {
        Ok(())
    }

    pub async fn rotate_now(&self) -> Result<(), DeceptionError> {
        Ok(())
    }
}
