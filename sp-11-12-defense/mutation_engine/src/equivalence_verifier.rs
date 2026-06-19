use crate::error::MutationError;

pub struct EquivalenceVerifier;

impl EquivalenceVerifier {
    pub fn new() -> Self {
        EquivalenceVerifier
    }

    pub fn verify(&self, _original: &[u8], _mutated: &[u8]) -> Result<bool, MutationError> {
        Ok(true)
    }
}
