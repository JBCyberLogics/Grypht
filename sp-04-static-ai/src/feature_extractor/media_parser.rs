use crate::error::StaticAIError;

pub struct MediaFeatures {
    pub format_valid: bool,
    pub structural_anomaly_count: u32,
    pub non_standard_chunk_count: u32,
    pub data_after_eof_size: u64,
    pub excessive_metadata_size: bool,
    pub hidden_data_score: f32,
}

pub fn parse_png(data: &[u8]) -> Result<MediaFeatures, StaticAIError> {
    Ok(MediaFeatures {
        format_valid: data.len() > 8 && data.starts_with(b"\x89PNG"),
        structural_anomaly_count: 0,
        non_standard_chunk_count: 0,
        data_after_eof_size: 0,
        excessive_metadata_size: false,
        hidden_data_score: 0.0,
    })
}

pub fn parse_jpeg(data: &[u8]) -> Result<MediaFeatures, StaticAIError> {
    Ok(MediaFeatures {
        format_valid: data.len() > 2 && data.starts_with(b"\xff\xd8\xff"),
        structural_anomaly_count: 0,
        non_standard_chunk_count: 0,
        data_after_eof_size: 0,
        excessive_metadata_size: false,
        hidden_data_score: 0.0,
    })
}

pub fn parse_gif(data: &[u8]) -> Result<MediaFeatures, StaticAIError> {
    Ok(MediaFeatures {
        format_valid: data.len() > 6
            && (data.starts_with(b"GIF89a") || data.starts_with(b"GIF87a")),
        structural_anomaly_count: 0,
        non_standard_chunk_count: 0,
        data_after_eof_size: 0,
        excessive_metadata_size: false,
        hidden_data_score: 0.0,
    })
}

pub fn parse_mp4(data: &[u8]) -> Result<MediaFeatures, StaticAIError> {
    Ok(MediaFeatures {
        format_valid: data.len() > 8 && data[4..8].starts_with(b"ftyp"),
        structural_anomaly_count: 0,
        non_standard_chunk_count: 0,
        data_after_eof_size: 0,
        excessive_metadata_size: false,
        hidden_data_score: 0.0,
    })
}

pub fn parse_mp3(data: &[u8]) -> Result<MediaFeatures, StaticAIError> {
    Ok(MediaFeatures {
        format_valid: data.len() > 3 && data.starts_with(b"ID3"),
        structural_anomaly_count: 0,
        non_standard_chunk_count: 0,
        data_after_eof_size: 0,
        excessive_metadata_size: false,
        hidden_data_score: 0.0,
    })
}
