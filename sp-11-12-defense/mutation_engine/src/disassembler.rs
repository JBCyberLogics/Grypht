use crate::error::MutationError;

pub struct BinaryDisassembler;

impl BinaryDisassembler {
    pub fn new() -> Self {
        BinaryDisassembler
    }

    pub fn disassemble(&self, _code: &[u8], _base_address: u64) -> Result<Vec<u8>, MutationError> {
        Ok(Vec::new())
    }
}
