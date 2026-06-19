use crate::error::DeceptionError;

pub struct TemporalTrap;

impl TemporalTrap {
    pub fn new() -> Self {
        TemporalTrap
    }

    pub fn deploy(&self) -> Result<(), DeceptionError> {
        Ok(())
    }
}
