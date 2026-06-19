use std::path::Path;

use sha2::Digest;

use crate::error::StaticAIError;

pub mod archive_parser;
pub mod binary_parser;
pub mod cfg_extractor;
pub mod entropy_mapper;
pub mod import_analyzer;
pub mod media_parser;
pub mod pdf_analyzer;
pub mod script_parser;
pub mod string_analyzer;

pub enum FileFormat {
    Pe,
    Elf,
    MachO,
    Png,
    Jpeg,
    Gif,
    Mp4,
    Mp3,
    Zip,
    Pdf,
    Script,
    Unknown,
}

fn detect_format(data: &[u8]) -> FileFormat {
    let header = if data.len() > 4096 {
        &data[..4096]
    } else {
        data
    };
    if header.len() < 4 {
        return FileFormat::Unknown;
    }

    if header.starts_with(b"MZ") {
        return FileFormat::Pe;
    }
    if header.starts_with(b"\x7fELF") {
        return FileFormat::Elf;
    }
    if header.starts_with(b"\x89PNG") {
        return FileFormat::Png;
    }
    if header.starts_with(b"\xff\xd8\xff") {
        return FileFormat::Jpeg;
    }
    if header.starts_with(b"GIF8") {
        return FileFormat::Gif;
    }
    if header.starts_with(b"\x00\x00\x00\x00ftyp") || header.starts_with(b"\x00\x00\x00\x1cftyp") {
        return FileFormat::Mp4;
    }
    if header.starts_with(b"ID3") {
        return FileFormat::Mp3;
    }
    if header.starts_with(b"PK\x03\x04") {
        return FileFormat::Zip;
    }
    if header.starts_with(b"%PDF") {
        return FileFormat::Pdf;
    }
    if header.starts_with(b"#!") || header.starts_with(b"<script") || header.starts_with(b"<?xml") {
        return FileFormat::Script;
    }
    FileFormat::Unknown
}

pub struct FeatureExtractor;

impl Default for FeatureExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl FeatureExtractor {
    pub fn new() -> Self {
        FeatureExtractor
    }

    pub fn extract_features(&self, file_path: &Path) -> Result<[f32; 512], StaticAIError> {
        let data =
            std::fs::read(file_path).map_err(|e| StaticAIError::FileReadFailed(e.to_string()))?;
        let format = detect_format(&data);
        self.extract_features_from_bytes(&data, format)
    }

    pub fn extract_features_from_bytes(
        &self,
        data: &[u8],
        _format: FileFormat,
    ) -> Result<[f32; 512], StaticAIError> {
        let mut features = [0f32; 512];
        let len = data.len();

        features[0] = len as f32;
        features[1] = sha2::Sha256::digest(data)
            .as_slice()
            .iter()
            .map(|&b| b as f32)
            .sum::<f32>()
            / 256.0;

        let entropy = entropy_mapper::calculate_entropy_curve(data);
        for (i, &v) in entropy.iter().enumerate().take(128) {
            if i < 128 {
                features[64 + i] = v;
            }
        }

        Ok(features)
    }
}
