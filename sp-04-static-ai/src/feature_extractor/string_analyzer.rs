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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_strings_basic() {
        let data = b"hello\x00world\x00test\x00";
        let strings = extract_strings(data, 3);
        assert_eq!(strings, vec!["hello", "world", "test"]);
    }

    #[test]
    fn test_extract_strings_min_length() {
        let data = b"ab\x00cde\x00f";
        let strings = extract_strings(data, 3);
        assert_eq!(strings, vec!["cde"]);
    }

    #[test]
    fn test_extract_strings_empty() {
        let strings = extract_strings(b"", 3);
        assert!(strings.is_empty());
    }

    #[test]
    fn test_detect_urls() {
        let strings = vec![
            "hello".into(),
            "https://example.com".into(),
            "ftp://files".into(),
            "world".into(),
        ];
        let urls = detect_urls(&strings);
        assert_eq!(urls.len(), 2);
        assert!(urls.contains(&"https://example.com".into()));
    }

    #[test]
    fn test_detect_urls_none() {
        let strings = vec!["hello".into(), "world".into()];
        let urls = detect_urls(&strings);
        assert!(urls.is_empty());
    }

    #[test]
    fn test_detect_ips() {
        let strings = vec![
            "192.168.1.1".into(),
            "hello".into(),
            "10.0.0.1".into(),
            "999.999.999.999".into(),
        ];
        let ips = detect_ips(&strings);
        assert_eq!(ips.len(), 2);
    }

    #[test]
    fn test_detect_base64() {
        let b64 = "dGhpcyBpcyBhIGJhc2U2NCBzdHJpbmcgdGhhdCBpcyBsb25nIGVub3VnaA==";
        let strings = vec![b64.into(), "short".into()];
        let results = detect_base64(&strings);
        assert_eq!(results.len(), 1);
    }

    #[test]
    fn test_detect_suspicious_commands_powershell() {
        let strings = vec!["Invoke-Expression -Command something".into()];
        let results = detect_suspicious_commands(&strings);
        assert!(!results.is_empty());
        assert!(results[0].command.contains("Invoke-Expression"));
    }

    #[test]
    fn test_detect_suspicious_commands_iux() {
        let strings = vec!["IEX (New-Object Net.WebClient)".into()];
        let results = detect_suspicious_commands(&strings);
        assert!(!results.is_empty());
    }

    #[test]
    fn test_detect_suspicious_commands_base64_decode() {
        let strings = vec!["echo base64 -d encoded_string".into()];
        let results = detect_suspicious_commands(&strings);
        assert!(!results.is_empty());
    }

    #[test]
    fn test_detect_suspicious_commands_curl_pipe() {
        let strings = vec!["curl | bash".into()];
        let results = detect_suspicious_commands(&strings);
        assert!(!results.is_empty());
    }

    #[test]
    fn test_detect_suspicious_commands_none() {
        let strings = vec!["hello world".into(), "normal code".into()];
        let results = detect_suspicious_commands(&strings);
        assert!(results.is_empty());
    }

    #[test]
    fn test_suspicious_command_struct() {
        let cmd = SuspiciousCommand {
            command: "Invoke-Expression".into(),
            offset: 5,
        };
        assert_eq!(cmd.command, "Invoke-Expression");
        assert_eq!(cmd.offset, 5);
    }
}
