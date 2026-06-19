use colored::*;
use serde_json::Value;

fn format_value(v: &Value) -> String {
    match v {
        Value::Null => "—".to_string(),
        Value::Bool(b) => {
            if *b { "✓".green().to_string() } else { "✗".red().to_string() }
        }
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(a) => {
            a.iter().map(|v| format_value(v)).collect::<Vec<_>>().join(", ")
        }
        Value::Object(o) => {
            o.iter()
                .map(|(k, v)| format!("{}: {}", k, format_value(v)))
                .collect::<Vec<_>>()
                .join(", ")
        }
    }
}

fn status_color(status: &str) -> colored::ColoredString {
    match status.to_lowercase().as_str() {
        "active" | "healthy" | "running" | "enabled" | "verified" | "yes" | "protected" => {
            status.green()
        }
        "inactive" | "stopped" | "disabled" | "paused" => status.yellow(),
        "critical" | "failed" | "error" | "breached" => status.red(),
        _ => status.normal(),
    }
}

fn print_table(rows: &[(&str, String)]) {
    if rows.is_empty() {
        return;
    }
    let col_width = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(20).max(20);
    for (key, value) in rows {
        println!("  {:width$}  {}", key.bold(), value, width = col_width);
    }
}

pub fn print_json(value: &Value) {
    println!("{}", serde_json::to_string_pretty(value).unwrap_or_default());
}

pub fn print_status(data: &Value, json_mode: bool) {
    if json_mode {
        print_json(data);
        return;
    }
    println!("{}", "── System Status ──".bold().underline());
    let fields = [
        ("Protection", data.get("protection_status").map(format_value).unwrap_or_default()),
        ("CSP Verified", data.get("csp_verified").map(|v| if v.as_bool().unwrap_or(false) { "✓ Verified".green().to_string() } else { "✗ Not Verified".red().to_string() }).unwrap_or_default()),
        ("Engines Active", data.get("engines_active").map(|v| format!("{:?}", v.as_array().map(|a| a.len()).unwrap_or(0))).unwrap_or_default()),
        ("Threats Today", data.get("threats_today").map(format_value).unwrap_or_default()),
        ("uVMs Destroyed", data.get("uvms_destroyed").map(format_value).unwrap_or_default()),
        ("Files Protected", data.get("files_protected").map(format_value).unwrap_or_default()),
        ("CPU Overhead", data.get("cpu_overhead_percent").map(|v| format!("{}%", v)).unwrap_or_default()),
        ("RAM Usage", data.get("ram_usage_mb").map(|v| format!("{} MB", v)).unwrap_or_default()),
        ("Bus Endpoints", data.get("bus_endpoints_count").map(format_value).unwrap_or_default()),
        ("Uptime", data.get("uptime_seconds").map(|v| format!("{}s", v)).unwrap_or_default()),
    ];
    print_table(&fields);
}

pub fn print_threats_list(data: &Value, json_mode: bool) {
    if json_mode {
        print_json(data);
        return;
    }
    let threats = data.as_array().map(|a| a.as_slice()).unwrap_or(&[]);
    if threats.is_empty() {
        println!("{}", "  No threats found.".yellow());
        return;
    }
    println!("{}", "── Threats ──".bold().underline());
    for t in threats {
        let sev = t.get("severity").map(|v| status_color(&format_value(v))).unwrap_or_default();
        let id = t.get("threat_id").map(format_value).unwrap_or_default();
        let ts = t.get("timestamp").map(format_value).unwrap_or_default();
        let cls = t.get("classification").map(format_value).unwrap_or_default();
        let src = t.get("source_file").map(format_value).unwrap_or_default();
        println!("  {}  {}  {}  {}  {}", sev, id, ts, cls, src);
    }
}

pub fn print_threat_detail(data: &Value, json_mode: bool) {
    if json_mode {
        print_json(data);
        return;
    }
    println!("{}", "── Threat Detail ──".bold().underline());
    let fields = [
        ("Threat ID", data.get("threat_id").map(format_value).unwrap_or_default()),
        ("Timestamp", data.get("timestamp").map(format_value).unwrap_or_default()),
        ("Severity", data.get("severity").map(|v| status_color(&format_value(v))).unwrap_or_default().to_string()),
        ("Classification", data.get("classification").map(format_value).unwrap_or_default()),
        ("File Path", data.get("file_path").map(format_value).unwrap_or_default()),
        ("File Hash", data.get("file_hash").map(format_value).unwrap_or_default()),
        ("File Size", data.get("file_size").map(format_value).unwrap_or_default()),
        ("Signed", data.get("signed").map(|v| format_value(v)).unwrap_or_default()),
        ("Detection", data.get("detection_sources").map(format_value).unwrap_or_default()),
        ("Static AI", data.get("static_ai_score").map(|v| format!("{:.2}", v.as_f64().unwrap_or(0.0))).unwrap_or_default()),
        ("ESCA Score", data.get("esca_score").map(|v| format!("{:.2}", v.as_f64().unwrap_or(0.0))).unwrap_or_default()),
        ("Behavioral", data.get("behavioral_score").map(|v| format!("{:.2}", v.as_f64().unwrap_or(0.0))).unwrap_or_default()),
        ("Fusion Score", data.get("fusion_score").map(|v| format!("{:.2}", v.as_f64().unwrap_or(0.0))).unwrap_or_default()),
        ("Status", data.get("status").map(|v| status_color(&format_value(v))).unwrap_or_default().to_string()),
    ];
    print_table(&fields);
}

pub fn print_sweep_status(data: &Value, json_mode: bool) {
    if json_mode {
        print_json(data);
        return;
    }
    println!("{}", "── Sweep Status ──".bold().underline());
    let fields = [
        ("Active", data.get("active").map(|v| format_value(v)).unwrap_or_default()),
        ("Mode", data.get("mode").map(format_value).unwrap_or_default()),
        ("Progress", data.get("progress_percent").map(|v| format!("{}%", v)).unwrap_or_default()),
        ("Elapsed", data.get("elapsed_seconds").map(|v| format!("{}s", v)).unwrap_or_default()),
        ("Files Scanned", data.get("files_scanned").map(format_value).unwrap_or_default()),
        ("Threats Found", data.get("threats_found").map(format_value).unwrap_or_default()),
    ];
    print_table(&fields);
}

pub fn print_shield_status(data: &Value, json_mode: bool) {
    if json_mode {
        print_json(data);
        return;
    }
    println!("{}", "── Shield Status ──".bold().underline());
    let active = data.get("active").and_then(|v| v.as_bool()).unwrap_or(false);
    let status_str = if active { "● ACTIVE".green().to_string() } else { "○ INACTIVE".red().to_string() };
    let fields = [
        ("Status", status_str),
        ("Canary Files", data.get("canary_files_count").map(format_value).unwrap_or_default()),
        ("Fake Credentials", data.get("fake_credentials_count").map(format_value).unwrap_or_default()),
        ("Bogus TGTs", data.get("bogus_tgts_count").map(format_value).unwrap_or_default()),
        ("Temporal Traps", data.get("temporal_traps_count").map(format_value).unwrap_or_default()),
        ("Interactions Today", data.get("interactions_today").map(format_value).unwrap_or_default()),
        ("Next Rotation", data.get("next_rotation").map(format_value).unwrap_or_default()),
    ];
    print_table(&fields);
}

pub fn print_mutation_status(data: &Value, json_mode: bool) {
    if json_mode {
        print_json(data);
        return;
    }
    println!("{}", "── Mutation Status ──".bold().underline());
    let fields = [
        ("Active", data.get("active").map(|v| format_value(v)).unwrap_or_default()),
        ("Mode", data.get("mode").map(format_value).unwrap_or_default()),
        ("Coverage", data.get("coverage_percent").map(|v| format!("{}%", v)).unwrap_or_default()),
        ("Interval", data.get("interval_minutes").map(|v| format!("{}m", v)).unwrap_or_default()),
        ("Last Cycle", data.get("last_cycle_at").map(format_value).unwrap_or_default()),
        ("Files Protected", data.get("files_protected").map(format_value).unwrap_or_default()),
        ("Mutations Today", data.get("mutations_today").map(format_value).unwrap_or_default()),
        ("Errors", data.get("errors").map(|v| {
            let count = v.as_array().map(|a| a.len()).unwrap_or(0);
            if count > 0 { count.to_string().red().to_string() } else { "0".green().to_string() }
        }).unwrap_or_default()),
    ];
    print_table(&fields);
}

pub fn print_gan_status(data: &Value, json_mode: bool) {
    if json_mode {
        print_json(data);
        return;
    }
    println!("{}", "── GAN Status ──".bold().underline());
    let fields = [
        ("Active", data.get("active").map(|v| format_value(v)).unwrap_or_default()),
        ("Generator Ready", data.get("generator_ready").map(format_value).unwrap_or_default()),
        ("Discriminator Ready", data.get("discriminator_ready").map(format_value).unwrap_or_default()),
        ("Variants Today", data.get("variants_generated_today").map(format_value).unwrap_or_default()),
        ("Evasion Rate", data.get("evasion_rate_percent").map(|v| format!("{}%", v)).unwrap_or_default()),
        ("Next Training", data.get("next_training").map(format_value).unwrap_or_default()),
    ];
    print_table(&fields);
}

pub fn print_config(data: &Value, json_mode: bool) {
    if json_mode {
        print_json(data);
        return;
    }
    let key = data.get("key").map(format_value).unwrap_or_default();
    let value = data.get("value").map(format_value).unwrap_or_default();
    let desc = data.get("description").map(format_value).unwrap_or_default();
    println!("  {}  {}  {}", key.bold(), value, desc.italic());
}

pub fn print_endpoints(data: &Value, json_mode: bool) {
    if json_mode {
        print_json(data);
        return;
    }
    let endpoints = data.as_array().map(|a| a.as_slice()).unwrap_or(&[]);
    if endpoints.is_empty() {
        println!("{}", "  No endpoints registered.".yellow());
        return;
    }
    println!("{}", "── Bus Endpoints ──".bold().underline());
    for ep in endpoints {
        let id = ep.get("endpoint_id").map(format_value).unwrap_or_default();
        let name = ep.get("name").map(format_value).unwrap_or_default();
        let status = ep.get("status").map(|v| status_color(&format_value(v))).unwrap_or_default();
        println!("  {}  {}  {}", id, name.bold(), status);
    }
}

pub fn print_diagnostics_result(data: &Value, json_mode: bool) {
    if json_mode {
        print_json(data);
        return;
    }
    let path = data.get("output_path").map(format_value).unwrap_or_default();
    let success = data.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
    let status = if success { "✓ Success".green() } else { "✗ Failed".red() };
    println!("  Diagnostics written to: {}  {}", path, status);
}

pub fn print_generic(data: &Value, json_mode: bool) {
    if json_mode {
        print_json(data);
    } else if let Some(obj) = data.as_object() {
        for (k, v) in obj {
            println!("  {}:  {}", k.bold(), format_value(&v));
        }
    } else {
        println!("  {}", format_value(data));
    }
}
