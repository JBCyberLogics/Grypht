use capstone::arch::BuildsCapstone;

use super::error::MutationError;

pub struct BinaryDisassembler {
    engine: Option<capstone::Capstone>,
}

unsafe impl Send for BinaryDisassembler {}
unsafe impl Sync for BinaryDisassembler {}

impl BinaryDisassembler {
    pub fn new() -> Self {
        let engine = capstone::Capstone::new()
            .x86()
            .mode(capstone::arch::x86::ArchMode::Mode64)
            .build()
            .ok();
        BinaryDisassembler { engine }
    }

    pub fn is_available(&self) -> bool {
        self.engine.is_some()
    }

    pub fn disassemble(&self, code: &[u8], base_address: u64) -> Result<Vec<u8>, MutationError> {
        let engine = self
            .engine
            .as_ref()
            .ok_or_else(|| MutationError::DisassemblyFailed("capstone not available".into()))?;

        let instructions = engine
            .disasm_all(code, base_address)
            .map_err(|e| MutationError::DisassemblyFailed(format!("{e:?}")))?;

        let mut disassembly = Vec::new();
        for insn in instructions.iter() {
            let mnemonic = insn.mnemonic().unwrap_or("");
            let op_str = insn.op_str().unwrap_or("");
            let line = format!("0x{:x}:\t{}\t{}\n", insn.address(), mnemonic, op_str);
            disassembly.extend_from_slice(line.as_bytes());
        }

        Ok(disassembly)
    }

    pub fn get_instruction_count(
        &self,
        code: &[u8],
        base_address: u64,
    ) -> Result<usize, MutationError> {
        let engine = self
            .engine
            .as_ref()
            .ok_or_else(|| MutationError::DisassemblyFailed("capstone not available".into()))?;

        let instructions = engine
            .disasm_all(code, base_address)
            .map_err(|e| MutationError::DisassemblyFailed(format!("{e:?}")))?;

        Ok(instructions.len())
    }
}
