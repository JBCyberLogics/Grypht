use std::collections::HashMap;

pub fn categorize_imports(imports: &[String]) -> HashMap<&'static str, u32> {
    let mut result = HashMap::new();
    result.insert("crypto", 0u32);
    result.insert("filesystem", 0);
    result.insert("network", 0);
    result.insert("process", 0);
    result.insert("registry", 0);
    result.insert("service", 0);
    result.insert("evasion", 0);

    let crypto_keywords = [
        "CryptEncrypt",
        "CryptDecrypt",
        "BCryptEncrypt",
        "EVP_EncryptInit",
    ];
    let fs_keywords = [
        "CreateFile",
        "ReadFile",
        "WriteFile",
        "open",
        "read",
        "write",
    ];
    let net_keywords = [
        "socket",
        "connect",
        "send",
        "recv",
        "WinHttpOpen",
        "InternetOpen",
    ];
    let proc_keywords = ["CreateProcess", "VirtualAlloc", "fork", "execve", "mmap"];
    let reg_keywords = ["RegOpenKey", "RegSetValue", "RegCreateKey", "RegDeleteKey"];
    let svc_keywords = ["CreateService", "StartService", "OpenSCManager"];
    let ev_keywords = [
        "IsDebuggerPresent",
        "CheckRemoteDebuggerPresent",
        "GetTickCount",
        "rdtsc",
    ];

    for import in imports {
        for kw in &crypto_keywords {
            if import.contains(kw) {
                *result.get_mut("crypto").unwrap() += 1;
            }
        }
        for kw in &fs_keywords {
            if import.contains(kw) {
                *result.get_mut("filesystem").unwrap() += 1;
            }
        }
        for kw in &net_keywords {
            if import.contains(kw) {
                *result.get_mut("network").unwrap() += 1;
            }
        }
        for kw in &proc_keywords {
            if import.contains(kw) {
                *result.get_mut("process").unwrap() += 1;
            }
        }
        for kw in &reg_keywords {
            if import.contains(kw) {
                *result.get_mut("registry").unwrap() += 1;
            }
        }
        for kw in &svc_keywords {
            if import.contains(kw) {
                *result.get_mut("service").unwrap() += 1;
            }
        }
        for kw in &ev_keywords {
            if import.contains(kw) {
                *result.get_mut("evasion").unwrap() += 1;
            }
        }
    }

    result
}
