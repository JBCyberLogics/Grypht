use crate::error::MutationError;

pub struct CodeMutator;

impl CodeMutator {
    pub fn new() -> Self {
        CodeMutator
    }

    pub fn apply_mutations(&self, _block: &[u8]) -> Result<Vec<u8>, MutationError> {
        Ok(Vec::new())
    }
}
