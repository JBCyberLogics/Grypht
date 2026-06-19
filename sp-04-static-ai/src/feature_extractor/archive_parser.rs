use std::io::Cursor;

use crate::error::StaticAIError;

pub struct ArchiveFeatures {
    pub total_files: u32,
    pub executable_count: u32,
    pub script_count: u32,
    pub archive_depth: u32,
    pub password_protected: bool,
    pub deceptive_extension_count: u32,
    pub suspicious_ratio: f32,
}

pub struct ArchiveEntry {
    pub name: String,
    pub size: u64,
    pub is_executable: bool,
}

const EXECUTABLE_EXTS: &[&str] = &[
    "exe", "dll", "scr", "com", "pif", "bat", "cmd", "msi", "vbs", "ps1",
];
const DECEPTIVE_EXTS: &[&str] = &[
    "doc", "docx", "xls", "xlsx", "pdf", "ppt", "pptx", "jpg", "png", "txt",
];

fn extension(name: &str) -> String {
    name.rsplit('.')
        .next()
        .map(|s| s.to_lowercase())
        .unwrap_or_default()
}

fn is_executable(name: &str) -> bool {
    let ext = extension(name);
    EXECUTABLE_EXTS.contains(&ext.as_str())
}

fn is_deceptive(name: &str) -> bool {
    let lower = name.to_lowercase();
    let ext = extension(name);
    DECEPTIVE_EXTS.contains(&ext.as_str())
        && (lower.contains(".exe")
            || lower.contains(".scr")
            || lower.contains(".vbs")
            || lower.contains(".bat")
            || lower.contains(".cmd")
            || lower.contains(".ps1")
            || lower.contains(".js")
            || lower.contains(".jar"))
}

pub fn parse_zip(data: &[u8]) -> Result<ArchiveFeatures, StaticAIError> {
    let reader = Cursor::new(data);
    let mut archive = zip::ZipArchive::new(reader)
        .map_err(|e| StaticAIError::FeatureExtractionFailed(format!("zip: {}", e)))?;

    let total_files = archive.len() as u32;
    let password_protected = std::str::from_utf8(archive.comment())
        .unwrap_or("")
        .contains("encrypted");

    let mut executable_count = 0u32;
    let mut script_count = 0u32;
    let mut deceptive_count = 0u32;

    for i in 0..archive.len() {
        let entry = match archive.by_index(i) {
            Ok(e) => e,
            Err(_) => continue,
        };
        let name = entry.name().to_string();
        let ext = extension(&name);

        if is_executable(&name) {
            executable_count += 1;
        }
        if ext == "vbs" || ext == "ps1" || ext == "bat" || ext == "cmd" || ext == "js" {
            script_count += 1;
        }
        if is_deceptive(&name) {
            deceptive_count += 1;
        }
    }

    let suspicious_ratio = if total_files > 0 {
        (executable_count + script_count + deceptive_count) as f32 / total_files as f32
    } else {
        0.0
    };

    Ok(ArchiveFeatures {
        total_files,
        executable_count,
        script_count,
        archive_depth: 1,
        password_protected,
        deceptive_extension_count: deceptive_count,
        suspicious_ratio,
    })
}

pub fn enumerate_contents(data: &[u8]) -> Result<Vec<ArchiveEntry>, StaticAIError> {
    let reader = Cursor::new(data);
    let mut archive = zip::ZipArchive::new(reader)
        .map_err(|e| StaticAIError::FeatureExtractionFailed(format!("zip enumerate: {}", e)))?;

    let mut entries = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let entry = match archive.by_index(i) {
            Ok(e) => e,
            Err(_) => continue,
        };
        entries.push(ArchiveEntry {
            name: entry.name().to_string(),
            size: entry.size(),
            is_executable: is_executable(entry.name()),
        });
    }
    Ok(entries)
}
