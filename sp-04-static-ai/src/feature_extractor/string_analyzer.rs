pub struct SuspiciousCommand {
    pub command: String,
    pub offset: usize,
}

pub fn extract_strings(data: &[u8], min_length: usize) -> Vec<String> {
    let mut strings = Vec::new();
    let mut current = Vec::new();
    for &b in data {
        if b.is_ascii_graphic() || b == b' ' {
            current.push(b);
        } else {
            if current.len() >= min_length {
                if let Ok(s) = String::from_utf8(current.clone()) {
                    strings.push(s);
                }
            }
            current.clear();
        }
    }
    strings
}

pub fn detect_urls(strings: &[String]) -> Vec<String> {
    strings
        .iter()
        .filter(|s| s.contains("http://") || s.contains("https://") || s.contains("ftp://"))
        .cloned()
        .collect()
}

pub fn detect_ips(strings: &[String]) -> Vec<String> {
    strings
        .iter()
        .filter(|s| {
            let parts: Vec<&str> = s.split('.').collect();
            parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
        })
        .cloned()
        .collect()
}

pub fn detect_base64(strings: &[String]) -> Vec<String> {
    strings
        .iter()
        .filter(|s| {
            s.len() > 40
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
        })
        .cloned()
        .collect()
}

pub fn detect_suspicious_commands(strings: &[String]) -> Vec<SuspiciousCommand> {
    let keywords = [
        "Invoke-Expression",
        "IEX ",
        "-EncodedCommand",
        "DownloadString",
        "FromBase64String",
        "eval(",
        "exec(",
        "base64 -d",
        "curl | bash",
    ];
    let mut results = Vec::new();
    for s in strings {
        for kw in &keywords {
            if let Some(pos) = s.find(kw) {
                results.push(SuspiciousCommand {
                    command: s.chars().take(80).collect(),
                    offset: pos,
                });
            }
        }
    }
    results
}
