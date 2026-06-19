use crate::error::StaticAIError;

use goblin::elf::Elf;
use goblin::mach;
use goblin::pe::PE;
use goblin::Object;

pub struct BinaryFeatures {
    pub num_sections: u32,
    pub entry_point_rva: u64,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub import_count: u32,
    pub export_count: u32,
    pub tls_present: bool,
    pub digital_signature_present: bool,
    pub overlay_size: u64,
    pub code_section_entropy: f64,
    pub data_section_entropy: f64,
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let len = data.len() as f64;
    let inv_len = 1.0 / len;
    freq.iter().copied().filter(|&c| c > 0).fold(0.0, |acc, c| {
        let p = c as f64 * inv_len;
        acc - p * p.log2()
    })
}

fn pe_section_data<'a>(
    section: &goblin::pe::section_table::SectionTable,
    bytes: &'a [u8],
) -> &'a [u8] {
    let start = section.pointer_to_raw_data as usize;
    let size = section.size_of_raw_data as usize;
    if start + size > bytes.len() {
        &[]
    } else {
        &bytes[start..start + size]
    }
}

fn elf_section_data<'a>(shdr: &goblin::elf::SectionHeader, bytes: &'a [u8]) -> &'a [u8] {
    let start = shdr.sh_offset as usize;
    let size = shdr.sh_size as usize;
    if start + size > bytes.len() {
        &[]
    } else {
        &bytes[start..start + size]
    }
}

pub fn parse_pe(data: &[u8]) -> Result<BinaryFeatures, StaticAIError> {
    let pe = PE::parse(data)
        .map_err(|e| StaticAIError::FeatureExtractionFailed(format!("PE: {}", e)))?;

    let num_sections = pe.sections.len() as u32;
    let entry_point_rva = pe.entry as u64;
    let image_base = pe.image_base as u64;

    let section_alignment = pe
        .header
        .optional_header
        .as_ref()
        .map(|opt| opt.windows_fields.section_alignment)
        .unwrap_or(0);
    let file_alignment = pe
        .header
        .optional_header
        .as_ref()
        .map(|opt| opt.windows_fields.file_alignment)
        .unwrap_or(0);

    let import_count = pe.imports.len() as u32;
    let export_count = pe.exports.len() as u32;

    let tls_present = pe.tls_data.is_some();

    let has_cert = !pe.certificates.is_empty();

    let overlay_size = 0;

    let code_section_entropy = pe
        .sections
        .iter()
        .filter(|s| s.characteristics & 0x20_000_000 != 0)
        .map(|s| shannon_entropy(pe_section_data(s, data)))
        .fold(0.0f64, f64::max);

    let data_section_entropy = pe
        .sections
        .iter()
        .filter(|s| s.characteristics & 0x20_000_000 == 0)
        .map(|s| shannon_entropy(pe_section_data(s, data)))
        .fold(0.0f64, f64::max);

    Ok(BinaryFeatures {
        num_sections,
        entry_point_rva,
        image_base,
        section_alignment,
        file_alignment,
        import_count,
        export_count,
        tls_present,
        digital_signature_present: has_cert,
        overlay_size,
        code_section_entropy,
        data_section_entropy,
    })
}

pub fn parse_elf(data: &[u8]) -> Result<BinaryFeatures, StaticAIError> {
    let elf = Elf::parse(data)
        .map_err(|e| StaticAIError::FeatureExtractionFailed(format!("ELF: {}", e)))?;

    let num_sections = elf.section_headers.len() as u32;
    let entry_point_rva = elf.entry;
    let image_base = elf
        .program_headers
        .first()
        .map(|ph| ph.p_vaddr)
        .unwrap_or(0);

    let section_alignment = elf
        .section_headers
        .first()
        .map(|s| s.sh_addralign as u32)
        .unwrap_or(0);

    let import_count = elf.dynsyms.len() as u32;

    let tls_present = elf
        .section_headers
        .iter()
        .any(|s| s.sh_flags & goblin::elf::section_header::SHF_TLS as u64 != 0);

    let digital_signature_present = elf.section_headers.iter().any(|s| {
        elf.shdr_strtab
            .get_at(s.sh_name)
            .is_some_and(|n| n == ".note.gnu.build-id" || n == ".gnu.hash")
    });

    let code_section_entropy = elf
        .section_headers
        .iter()
        .filter(|s| s.sh_flags & 0x6 != 0)
        .map(|s| shannon_entropy(elf_section_data(s, data)))
        .fold(0.0f64, f64::max);

    let data_section_entropy = elf
        .section_headers
        .iter()
        .filter(|s| s.sh_flags & 0x6 == 0)
        .map(|s| shannon_entropy(elf_section_data(s, data)))
        .fold(0.0f64, f64::max);

    Ok(BinaryFeatures {
        num_sections,
        entry_point_rva,
        image_base,
        section_alignment,
        file_alignment: 0,
        import_count,
        export_count: import_count,
        tls_present,
        digital_signature_present,
        overlay_size: 0,
        code_section_entropy,
        data_section_entropy,
    })
}

pub fn parse_macho(data: &[u8]) -> Result<BinaryFeatures, StaticAIError> {
    let macho = mach::MachO::parse(data, 0)
        .map_err(|e| StaticAIError::FeatureExtractionFailed(format!("Mach-O: {}", e)))?;

    let num_sections = macho
        .segments
        .iter()
        .filter_map(|seg| seg.sections().ok())
        .flatten()
        .count() as u32;

    let entry_point_rva = macho.entry;

    let section_alignment = macho
        .segments
        .iter()
        .filter_map(|seg| seg.sections().ok())
        .flatten()
        .map(|(s, _)| s.align)
        .next()
        .map(|align| 1u32 << align)
        .unwrap_or(0);

    let import_count = macho.imports().map(|i| i.len() as u32).unwrap_or(0);

    let export_count = macho.exports().map(|e| e.len() as u32).unwrap_or(0);

    let digital_signature_present = macho
        .segments
        .iter()
        .filter_map(|seg| seg.sections().ok())
        .flatten()
        .any(|(s, _)| {
            s.segname().is_ok_and(|n| n == "__LINKEDIT")
                && s.name().is_ok_and(|n| n == "__code_signature")
        });

    let mut code_section_entropy = 0.0f64;
    let mut data_section_entropy = 0.0f64;
    for seg in &macho.segments {
        if let Ok(sections) = seg.sections() {
            for (section, section_data) in sections {
                let ent = shannon_entropy(section_data);
                let is_code = section.flags & 0x80000000 != 0;
                if is_code && ent > code_section_entropy {
                    code_section_entropy = ent;
                } else if !is_code && ent > data_section_entropy {
                    data_section_entropy = ent;
                }
            }
        }
    }

    Ok(BinaryFeatures {
        num_sections,
        entry_point_rva,
        image_base: 0,
        section_alignment,
        file_alignment: 0,
        import_count,
        export_count,
        tls_present: false,
        digital_signature_present,
        overlay_size: 0,
        code_section_entropy,
        data_section_entropy,
    })
}

pub fn auto_parse(data: &[u8]) -> Result<BinaryFeatures, StaticAIError> {
    let object = Object::parse(data)
        .map_err(|e| StaticAIError::FeatureExtractionFailed(format!("auto: {}", e)))?;
    match object {
        Object::PE(_) => parse_pe(data),
        Object::Elf(_) => parse_elf(data),
        Object::Mach(_) => parse_macho(data),
        _ => Err(StaticAIError::UnsupportedFormat),
    }
}
