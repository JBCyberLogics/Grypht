pub struct ScriptFeatures {
    pub obfuscation_score: f32,
    pub suspicious_api_count: u32,
    pub encoded_command_count: u32,
    pub download_count: u32,
}

pub fn parse_powershell(content: &str) -> ScriptFeatures {
    let low = content.to_lowercase();
    ScriptFeatures {
        obfuscation_score: count_matches(
            &low,
            &[
                "iex",
                "invoke-expression",
                "-encodedcommand",
                "downloadstring",
                "frombase64string",
            ],
        ) as f32,
        suspicious_api_count: count_matches(
            &low,
            &["invoke-", "start-", "new-object", "system.net.webclient"],
        ),
        encoded_command_count: count_matches(&low, &["-encodedcommand", "-e "]),
        download_count: count_matches(
            &low,
            &["downloadstring", "downloadfile", "invoke-webrequest"],
        ),
    }
}

pub fn parse_javascript(content: &str) -> ScriptFeatures {
    let low = content.to_lowercase();
    ScriptFeatures {
        obfuscation_score: count_matches(&low, &["eval(", "fromcharcode", "unescape(", "atob("])
            as f32,
        suspicious_api_count: count_matches(
            &low,
            &["activexobject", "wscript.shell", "adodb.stream"],
        ),
        encoded_command_count: 0,
        download_count: count_matches(&low, &["xmlhttp", "fetch(", "$.get("]),
    }
}

pub fn parse_vbscript(content: &str) -> ScriptFeatures {
    let low = content.to_lowercase();
    ScriptFeatures {
        obfuscation_score: count_matches(&low, &["execute", "eval", "chr("]) as f32,
        suspicious_api_count: count_matches(
            &low,
            &["wscript.shell", "filesystemobject", "shell.application"],
        ),
        encoded_command_count: 0,
        download_count: count_matches(&low, &["xmlhttp", "adodb.stream"]),
    }
}

pub fn parse_python(content: &str) -> ScriptFeatures {
    let low = content.to_lowercase();
    ScriptFeatures {
        obfuscation_score: count_matches(
            &low,
            &["exec(", "compile(", "base64.b64decode", "marshal.loads"],
        ) as f32,
        suspicious_api_count: count_matches(
            &low,
            &["__import__", "ctypes", "subprocess", "os.system"],
        ),
        encoded_command_count: count_matches(&low, &["base64", "hex"]),
        download_count: count_matches(&low, &["urllib", "requests.get", "wget"]),
    }
}

pub fn parse_bash(content: &str) -> ScriptFeatures {
    let low = content.to_lowercase();
    ScriptFeatures {
        obfuscation_score: count_matches(
            &low,
            &[
                "eval ",
                "base64 -d",
                "/dev/tcp/",
                "curl | bash",
                "wget -o - | bash",
            ],
        ) as f32,
        suspicious_api_count: count_matches(&low, &["chmod", "chown", "sudo", "su "]),
        encoded_command_count: count_matches(&low, &["base64", "xxd -r", "hexdump"]),
        download_count: count_matches(&low, &["curl", "wget", "nc "]),
    }
}

fn count_matches(low: &str, patterns: &[&str]) -> u32 {
    patterns.iter().filter(|p| low.contains(*p)).count() as u32
}
