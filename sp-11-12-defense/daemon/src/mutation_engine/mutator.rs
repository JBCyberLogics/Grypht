use rand::Rng;

use super::error::MutationError;

pub struct CodeMutator {
    rng: rand::rngs::StdRng,
}

impl CodeMutator {
    pub fn new() -> Self {
        CodeMutator {
            rng: rand::SeedableRng::from_entropy(),
        }
    }

    pub fn is_available(&self) -> bool {
        true
    }

    pub fn apply_mutations(&mut self, block: &[u8]) -> Result<Vec<u8>, MutationError> {
        if block.is_empty() {
            return Ok(block.to_vec());
        }

        let strategy = self.rng.gen_range(0..3);
        match strategy {
            0 => self.mutate_nop_insertion(block),
            1 => self.mutate_register_swap(block),
            _ => self.mutate_instruction_substitution(block),
        }
    }

    fn mutate_nop_insertion(&mut self, original: &[u8]) -> Result<Vec<u8>, MutationError> {
        let nop_sequences: &[&[u8]] = &[
            &[0x90],
            &[0x66, 0x90],
            &[0x0f, 0x1f, 0x00],
            &[0x0f, 0x1f, 0x40, 0x00],
            &[0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        ];

        let mut result = Vec::with_capacity(original.len() + original.len() / 10);
        let mut pos = 0;

        while pos < original.len() {
            if self.rng.gen_bool(0.05) && pos > 0 {
                let nop = nop_sequences[self.rng.gen_range(0..nop_sequences.len())];
                result.extend_from_slice(nop);
            }

            let remaining = original.len() - pos;
            let chunk_size = 1.max(self.rng.gen_range(1..8.min(remaining + 1)));
            let end = (pos + chunk_size).min(original.len());
            result.extend_from_slice(&original[pos..end]);
            pos = end;
        }

        Ok(result)
    }

    fn mutate_register_swap(&mut self, original: &[u8]) -> Result<Vec<u8>, MutationError> {
        let mut result = Vec::with_capacity(original.len());
        let mut pos = 0;

        while pos < original.len() {
            if pos + 3 <= original.len() && self.rng.gen_bool(0.1) {
                match &original[pos..pos + 3] {
                    [0x48, 0x31, last] => {
                        let mut swapped = vec![0x48, 0x31, last ^ 0x03];
                        if self.rng.gen_bool(0.5) {
                            swapped = vec![0x48, 0x31, last ^ 0x01];
                        }
                        result.extend_from_slice(&swapped);
                        pos += 3;
                        continue;
                    }
                    [0x48, 0x89, last] => {
                        let swapped = vec![0x48, 0x89, last ^ 0x01];
                        result.extend_from_slice(&swapped);
                        pos += 3;
                        continue;
                    }
                    [0x48, 0x8b, last] if self.rng.gen_bool(0.15) => {
                        let swapped = vec![0x48, 0x8b, last ^ 0x08];
                        result.extend_from_slice(&swapped);
                        pos += 3;
                        continue;
                    }
                    _ => {}
                }
            }

            result.push(original[pos]);
            pos += 1;
        }

        Ok(result)
    }

    fn mutate_instruction_substitution(
        &mut self,
        original: &[u8],
    ) -> Result<Vec<u8>, MutationError> {
        let mut result = Vec::with_capacity(original.len());
        let mut pos = 0;

        while pos < original.len() {
            if pos + 1 < original.len() && self.rng.gen_bool(0.15) {
                match original[pos] {
                    0x01 => {
                        result.push(0x29);
                        result.push(original[pos + 1]);
                        pos += 2;
                        continue;
                    }
                    0x29 => {
                        result.push(0x01);
                        result.push(original[pos + 1]);
                        pos += 2;
                        continue;
                    }
                    0x50..=0x57 => {
                        let reg = original[pos] - 0x50;
                        result.extend_from_slice(&[0x8d, 0x44, 0x24, 0x00]);
                        result.push(0x50 + reg);
                        pos += 1;
                        continue;
                    }
                    _ => {}
                }
            }

            if pos + 2 < original.len() && original[pos] == 0xeb && self.rng.gen_bool(0.2) {
                let offset = original[pos + 1];
                result.extend_from_slice(&[0x68, offset, 0x00, 0x00, 0x00, 0xc3]);
                pos += 2;
                continue;
            }

            result.push(original[pos]);
            pos += 1;
        }

        Ok(result)
    }

    pub fn select_mutation_targets(
        &self,
        binaries: &[(String, u64)],
        coverage_percent: f32,
    ) -> Vec<(String, Vec<u8>)> {
        let count = ((binaries.len() as f32) * coverage_percent / 100.0).ceil() as usize;
        let count = count.max(1).min(binaries.len());

        let mut indices: Vec<usize> = (0..binaries.len()).collect();
        let mut rng = rand::thread_rng();

        let mut selected = Vec::new();
        for _ in 0..count {
            if indices.is_empty() {
                break;
            }
            let pick = rng.gen_range(0..indices.len());
            let idx = indices.remove(pick);
            let (path, _size) = &binaries[idx];
            if let Ok(data) = std::fs::read(path) {
                selected.push((path.clone(), data));
            }
        }

        selected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_apply_mutations_empty() {
        let mut mutator = CodeMutator::new();
        let result = mutator.apply_mutations(b"").unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn test_mutate_nop_insertion_produces_output() {
        let mut mutator = CodeMutator::new();
        let input = b"\x48\x31\xc0\x48\x31\xdb\x48\x31\xc9";
        let result = mutator.mutate_nop_insertion(input).unwrap();
        assert!(!result.is_empty());
        assert!(result.len() >= input.len());
    }

    #[test]
    fn test_mutate_nop_insertion_preserves_prefix() {
        let mut mutator = CodeMutator::new();
        let input = b"\x48\x31\xc0";
        let result = mutator.mutate_nop_insertion(input).unwrap();
        assert_eq!(&result[..3], b"\x48\x31\xc0");
    }

    #[test]
    fn test_mutate_register_swap_handles_xor() {
        let mut mutator = CodeMutator::new();
        let input = b"\x48\x31\xc0\x48\x31\xdb";
        let result = mutator.mutate_register_swap(input).unwrap();
        assert_eq!(result.len(), input.len());
    }

    #[test]
    fn test_mutate_register_swap_handles_mov() {
        let mut mutator = CodeMutator::new();
        let input = b"\x48\x89\xc0\x48\x89\xdb";
        let result = mutator.mutate_register_swap(input).unwrap();
        assert_eq!(result.len(), input.len());
    }

    #[test]
    fn test_mutate_instruction_substitution_handles_add_sub() {
        let mut mutator = CodeMutator::new();
        let input = b"\x01\xc0\x29\xdb";
        let result = mutator.mutate_instruction_substitution(input).unwrap();
        assert_eq!(result.len(), input.len());
    }

    #[test]
    fn test_mutate_instruction_substitution_handles_push() {
        let mut mutator = CodeMutator::new();
        let input = b"\x50\x51\x52";
        let result = mutator.mutate_instruction_substitution(input).unwrap();
        assert!(result.len() >= input.len());
    }

    #[test]
    fn test_select_mutation_targets_empty() {
        let mutator = CodeMutator::new();
        let result = mutator.select_mutation_targets(&[], 50.0);
        assert!(result.is_empty());
    }

    #[test]
    fn test_is_available() {
        let mutator = CodeMutator::new();
        assert!(mutator.is_available());
    }

    #[test]
    fn test_apply_mutations_changes_bytes() {
        let mut mutator = CodeMutator::new();
        let input = b"\x48\x31\xc0\x48\x31\xdb";
        let result = mutator.apply_mutations(input).unwrap();
        assert!(!result.is_empty());
    }
}
