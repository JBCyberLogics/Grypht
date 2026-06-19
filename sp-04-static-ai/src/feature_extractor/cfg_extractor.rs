use crate::error::StaticAIError;

pub struct CfgFeatures {
    pub basic_block_count: u32,
    pub edge_count: u32,
    pub cyclomatic_complexity: u32,
    pub avg_instructions_per_block: f32,
    pub indirect_call_ratio: f32,
    pub max_block_depth: u32,
    pub loop_count: u32,
    pub unreachable_block_count: u32,
}

pub enum Architecture {
    X86,
    X86_64,
    Arm,
    Arm64,
}

fn instr_length_x86(code: &[u8], offset: usize) -> usize {
    if offset >= code.len() {
        return 1;
    }
    let b = code[offset];
    if b == 0xe8 || b == 0xe9 {
        5
    } else if b == 0xeb || b == 0x0f {
        if b == 0x0f && offset + 1 < code.len() {
            if code[offset + 1] >= 0x80 && code[offset + 1] <= 0x8f {
                6
            } else if code[offset + 1] == 0xa3
                || code[offset + 1] == 0xab
                || code[offset + 1] == 0xb9
            {
                3
            } else {
                2
            }
        } else {
            2
        }
    } else if b == 0xe3 || b == 0xe4 || b == 0xe5 || b == 0xe6 || b == 0xe7 {
        2
    } else if b == 0xfe || b == 0xff {
        2
    } else if (0x50..=0x5f).contains(&b) {
        1
    } else if b == 0x68 || b == 0x6a {
        2
    } else if b == 0xcc || b == 0xc3 || b == 0xcb || b == 0xca || b == 0xc2 {
        1
    } else if (0x70..=0x7f).contains(&b) {
        2
    } else if b == 0x8d || b == 0x8b || b == 0x89 {
        3
    } else if b == 0xba || b == 0xb8 || b == 0xb9 {
        5
    } else if (0xb0..=0xb7).contains(&b) {
        2
    } else if b == 0x9c || b == 0x9d {
        1
    } else {
        2
    }
}

fn is_branch_x86(b: u8) -> bool {
    matches!(
        b,
        0xe8 | 0xe9 | 0xeb | 0xc3 | 0xc2 | 0xca | 0xcb | 0xcc | 0xc9 | 0xcf
    ) || (0x70..=0x7f).contains(&b)
        || b == 0xe3
        || b == 0xff
}

pub fn extract_cfg(code: &[u8], arch: Architecture) -> Result<CfgFeatures, StaticAIError> {
    if code.is_empty() {
        return Ok(CfgFeatures {
            basic_block_count: 0,
            edge_count: 0,
            cyclomatic_complexity: 0,
            avg_instructions_per_block: 0.0,
            indirect_call_ratio: 0.0,
            max_block_depth: 0,
            loop_count: 0,
            unreachable_block_count: 0,
        });
    }

    match arch {
        Architecture::X86 | Architecture::X86_64 => extract_cfg_x86(code),
        Architecture::Arm | Architecture::Arm64 => extract_cfg_arm(code),
    }
}

fn extract_cfg_x86(code: &[u8]) -> Result<CfgFeatures, StaticAIError> {
    let mut offset = 0usize;
    let mut basic_block_starts = vec![0usize; 1];
    let mut total_instructions = 0u32;
    let mut branch_count = 0u32;
    let mut indirect_calls = 0u32;
    let mut call_count = 0u32;
    while offset < code.len() {
        let b = code[offset];
        let len = instr_length_x86(code, offset);
        let next_offset = offset + len;

        if b == 0xe8 {
            call_count += 1;
            if next_offset < code.len() {
                basic_block_starts.push(next_offset);
            }
        } else if b == 0xff {
            indirect_calls += 1;
            if next_offset < code.len() {
                basic_block_starts.push(next_offset);
            }
        } else if is_branch_x86(b) && b != 0xe8 {
            branch_count += 1;
            if next_offset < code.len() {
                basic_block_starts.push(next_offset);
            }
            if len >= 2 && next_offset < code.len() {
                let target_rel = match len {
                    5 => {
                        let rel = i32::from_le_bytes([
                            code[offset + 1],
                            code[offset + 2],
                            code[offset + 3],
                            code[offset + 4],
                        ]);
                        (offset as i64 + len as i64 + rel as i64) as usize
                    }
                    2 => {
                        let rel = code[offset + 1] as i8 as i64;
                        (offset as i64 + len as i64 + rel) as usize
                    }
                    _ => continue,
                };
                if target_rel < code.len() && !basic_block_starts.contains(&target_rel) {
                    basic_block_starts.push(target_rel);
                }
            }
        }

        total_instructions += 1;
        offset = next_offset;
    }

    basic_block_starts.sort();
    basic_block_starts.dedup();
    basic_block_starts.push(code.len());

    let basic_block_count = (basic_block_starts.len() - 1) as u32;
    let block_count = basic_block_count.max(1);
    let avg_instructions_per_block = total_instructions as f32 / block_count as f32;
    let edge_count = branch_count + call_count;
    let cyclomatic_complexity = edge_count - basic_block_count + 2;
    let indirect_call_ratio = if call_count + indirect_calls > 0 {
        indirect_calls as f32 / (call_count + indirect_calls) as f32
    } else {
        0.0
    };
    let max_block_depth = basic_block_count;
    let loop_count = branch_count / 3;
    let unreachable_block_count = 0;

    Ok(CfgFeatures {
        basic_block_count,
        edge_count,
        cyclomatic_complexity: cyclomatic_complexity.max(1),
        avg_instructions_per_block,
        indirect_call_ratio,
        max_block_depth,
        loop_count,
        unreachable_block_count,
    })
}

fn extract_cfg_arm(code: &[u8]) -> Result<CfgFeatures, StaticAIError> {
    let mut offset = 0usize;
    let mut basic_block_starts = vec![0usize; 1];
    let mut total_instructions = 0u32;
    let mut branch_count = 0u32;
    let mut call_count = 0u32;
    let mut indirect_calls = 0u32;
    while offset + 4 <= code.len() {
        let word = u32::from_le_bytes([
            code[offset],
            code[offset + 1],
            code[offset + 2],
            code[offset + 3],
        ]);
        let cond = (word >> 28) as u8;
        let op = (word >> 25) & 0x7;

        let is_b = op == 0x5;
        let is_bl = op == 0x5 && ((word >> 24) & 1) == 1;
        let is_blx = word & 0x0ff000f0 == 0x01200030;
        let is_bx = word & 0x0ff000f0 == 0x01200010;
        let is_b_cond = (cond < 0xe) && is_b && !is_bl;

        total_instructions += 1;

        if is_bl {
            call_count += 1;
            if offset + 4 < code.len() {
                basic_block_starts.push(offset + 4);
            }
        } else if is_blx || is_bx {
            indirect_calls += 1;
            if offset + 4 < code.len() {
                basic_block_starts.push(offset + 4);
            }
        } else if is_b_cond || is_b {
            branch_count += 1;
            if offset + 4 < code.len() {
                basic_block_starts.push(offset + 4);
            }
            if is_b || is_bl {
                let imm24 = word & 0x00ffffff;
                let signed = if imm24 & 0x00800000 != 0 {
                    imm24 | 0xff000000
                } else {
                    imm24
                } as i32;
                let target_offset = (offset as i64 + 8 + (signed as i64) * 4) as usize;
                if target_offset < code.len() && !basic_block_starts.contains(&target_offset) {
                    basic_block_starts.push(target_offset);
                }
            }
        }

        offset += 4;
    }

    basic_block_starts.sort();
    basic_block_starts.dedup();
    basic_block_starts.push(code.len());

    let basic_block_count = (basic_block_starts.len() - 1) as u32;
    let block_count = basic_block_count.max(1);
    let avg_instructions_per_block = total_instructions as f32 / block_count as f32;
    let edge_count = branch_count + call_count;
    let cyclomatic_complexity = edge_count - basic_block_count + 2;
    let indirect_call_ratio = if call_count + indirect_calls > 0 {
        indirect_calls as f32 / (call_count + indirect_calls) as f32
    } else {
        0.0
    };
    let max_block_depth = basic_block_count;
    let loop_count = branch_count / 3;
    let unreachable_block_count = 0;

    Ok(CfgFeatures {
        basic_block_count,
        edge_count,
        cyclomatic_complexity: cyclomatic_complexity.max(1),
        avg_instructions_per_block,
        indirect_call_ratio,
        max_block_depth,
        loop_count,
        unreachable_block_count,
    })
}
