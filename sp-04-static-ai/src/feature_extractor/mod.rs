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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_format_pe() {
        assert!(matches!(detect_format(b"MZ\x90\x00"), FileFormat::Pe));
    }

    #[test]
    fn test_detect_format_elf() {
        assert!(matches!(detect_format(b"\x7fELF\x02\x01\x01\x00"), FileFormat::Elf));
    }

    #[test]
    fn test_detect_format_png() {
        assert!(matches!(detect_format(b"\x89PNG\r\n\x1a\n"), FileFormat::Png));
    }

    #[test]
    fn test_detect_format_jpeg() {
        assert!(matches!(detect_format(b"\xff\xd8\xff\xe0"), FileFormat::Jpeg));
    }

    #[test]
    fn test_detect_format_gif() {
        assert!(matches!(detect_format(b"GIF89a\x01\x00"), FileFormat::Gif));
    }

    #[test]
    fn test_detect_format_zip() {
        assert!(matches!(detect_format(b"PK\x03\x04\x00\x00"), FileFormat::Zip));
    }

    #[test]
    fn test_detect_format_pdf() {
        assert!(matches!(detect_format(b"%PDF-1.4"), FileFormat::Pdf));
    }

    #[test]
    fn test_detect_format_script_shebang() {
        assert!(matches!(detect_format(b"#!/bin/bash\n"), FileFormat::Script));
    }

    #[test]
    fn test_detect_format_unknown() {
        assert!(matches!(detect_format(b"\x00\x01\x02\x03"), FileFormat::Unknown));
    }

    #[test]
    fn test_detect_format_empty() {
        assert!(matches!(detect_format(b""), FileFormat::Unknown));
    }

    #[test]
    fn test_detect_format_mp4() {
        assert!(matches!(detect_format(b"\x00\x00\x00\x00ftyp"), FileFormat::Mp4));
    }

    #[test]
    fn test_detect_format_mp3() {
        assert!(matches!(detect_format(b"ID3\x04\x00\x00\x00"), FileFormat::Mp3));
    }

    #[test]
    fn test_extract_features_empty() {
        let extractor = FeatureExtractor::new();
        let features = extractor.extract_features_from_bytes(&[], FileFormat::Unknown).unwrap();
        assert_eq!(features.len(), 512);
        assert!((features[0]).abs() < 1e-6);
    }

    #[test]
    fn test_extract_features_small_data() {
        let extractor = FeatureExtractor::new();
        let data = b"hello world";
        let features = extractor.extract_features_from_bytes(data, FileFormat::Unknown).unwrap();
        assert_eq!(features.len(), 512);
        assert!((features[0] - 11.0).abs() < 1e-6);
        assert!(features[1] > 0.0);
    }

    #[test]
    fn test_extract_features_from_file_not_found() {
        let extractor = FeatureExtractor::new();
        let result = extractor.extract_features(Path::new("/tmp/nonexistent_file_grypht_test_xyz"));
        assert!(result.is_err());
    }

    #[test]
    fn test_feature_extractor_default() {
        let extractor = FeatureExtractor::default();
        let features = extractor.extract_features_from_bytes(b"test", FileFormat::Unknown).unwrap();
        assert_eq!(features.len(), 512);
    }

    #[test]
    fn test_detect_format_short_bytes() {
        assert!(matches!(detect_format(b"ab"), FileFormat::Unknown));
        assert!(matches!(detect_format(b"abc"), FileFormat::Unknown));
    }

    #[test]
    fn test_detect_format_mp4_alt() {
        assert!(matches!(detect_format(b"\x00\x00\x00\x1cftyp"), FileFormat::Mp4));
    }
}
