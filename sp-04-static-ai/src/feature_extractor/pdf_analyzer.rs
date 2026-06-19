use crate::error::StaticAIError;

pub struct PdfFeatures {
    pub has_javascript: bool,
    pub has_open_action: bool,
    pub has_launch_action: bool,
    pub has_embedded_file: bool,
    pub has_acroform: bool,
    pub stream_count: u32,
    pub object_count: u32,
    pub xref_table_anomalies: u32,
    pub incremental_update_count: u32,
}

pub fn analyze_pdf(data: &[u8]) -> Result<PdfFeatures, StaticAIError> {
    let content = String::from_utf8_lossy(data);
    Ok(PdfFeatures {
        has_javascript: content.contains("/JavaScript") || content.contains("/JS"),
        has_open_action: content.contains("/OpenAction"),
        has_launch_action: content.contains("/Launch"),
        has_embedded_file: content.contains("/EmbeddedFile") || content.contains("/EF"),
        has_acroform: content.contains("/AcroForm"),
        stream_count: content.matches("stream\n").count() as u32,
        object_count: content.matches(" obj\n").count() as u32,
        xref_table_anomalies: 0,
        incremental_update_count: content.matches("%%EOF").count().saturating_sub(1) as u32,
    })
}
