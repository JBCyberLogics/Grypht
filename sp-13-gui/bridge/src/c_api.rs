use std::ffi::{CStr, CString};
use std::os::raw::c_char;

use serde_json::{json, Value};

use crate::bus_client::BridgeBusClient;

fn default_socket() -> String {
    #[cfg(unix)]
    {
        std::env::var("GRYPHT_BUS_SOCKET")
            .unwrap_or_else(|_| "/tmp/grypht_orchestrator.sock".to_string())
    }
    #[cfg(windows)]
    {
        std::env::var("GRYPHT_BUS_SOCKET")
            .unwrap_or_else(|_| r"\\.\pipe\grypht_bus".to_string())
    }
}

fn make_client(socket: Option<&str>) -> Result<BridgeBusClient, String> {
    let path = socket.unwrap_or_else(|| {
        Box::leak(default_socket().into_boxed_str())
    });
    Ok(BridgeBusClient::new(path, 10))
}

fn c_str_or_empty<'a>(s: *const c_char) -> &'a str {
    if s.is_null() {
        ""
    } else {
        unsafe { CStr::from_ptr(s) }.to_str().unwrap_or("")
    }
}

fn to_c_string(s: &str) -> *mut c_char {
    match CString::new(s) {
        Ok(cs) => cs.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn request_json(client: &BridgeBusClient, req_type: &str, params: Value) -> *mut c_char {
    match client.send_request(req_type, params) {
        Ok(json) => to_c_string(&json),
        Err(e) => to_c_string(&format!("{{\"error\":\"{}\"}}", e)),
    }
}

fn action(client: &BridgeBusClient, req_type: &str, params: Value) -> i32 {
    match client.send_request(req_type, params) {
        Ok(resp) => {
            if resp.contains("\"success\":true") || resp.contains("\"success\": true") {
                0
            } else {
                -1
            }
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_connect(socket_path: *const c_char) -> i32 {
    let path = c_str_or_empty(socket_path);
    match make_client(Some(path)) {
        Ok(_) => 0,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_disconnect(_handle: i32) {}

#[no_mangle]
pub extern "C" fn grypht_dashboard_get_system_state(_handle: i32) -> *mut c_char {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    request_json(&client, "get_system_state", Value::Null)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_get_threats(
    _handle: i32,
    limit: u32,
    _offset: u32,
    severity_filter: *const c_char,
    type_filter: *const c_char,
    search_query: *const c_char,
) -> *mut c_char {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    let params = json!({
        "limit": limit,
        "offset": 0,
        "severity_filter": c_str_or_empty(severity_filter),
        "type_filter": c_str_or_empty(type_filter),
        "search_query": c_str_or_empty(search_query),
    });
    request_json(&client, "get_threats", params)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_get_threat_detail(
    _handle: i32,
    threat_id: *const c_char,
) -> *mut c_char {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    let params = json!({ "threat_id": c_str_or_empty(threat_id) });
    request_json(&client, "get_threat_detail", params)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_get_uvm_status(_handle: i32) -> *mut c_char {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    request_json(&client, "get_uvm_status", json!({"active": true}))
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_get_deception_status(_handle: i32) -> *mut c_char {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    request_json(&client, "get_deception_status", Value::Null)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_get_mutation_status(_handle: i32) -> *mut c_char {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    request_json(&client, "get_mutation_status", Value::Null)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_get_gan_status(_handle: i32) -> *mut c_char {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    request_json(&client, "get_gan_status", Value::Null)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_get_resource_breakdown(_handle: i32) -> *mut c_char {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    request_json(&client, "get_system_state", Value::Null)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_subscribe_events(
    _handle: i32,
    _callback: Option<extern "C" fn(*const c_char)>,
) {
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_start_sweep(
    _handle: i32,
    full_sweep: i32,
) -> i32 {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    action(&client, "start_sweep", json!({"full": full_sweep != 0}))
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_stop_sweep(_handle: i32) -> i32 {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    action(&client, "stop_sweep", Value::Null)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_pause_protection(
    _handle: i32,
    duration_minutes: u32,
) -> i32 {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    action(&client, "pause_protection", json!({"duration_minutes": duration_minutes}))
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_resume_protection(_handle: i32) -> i32 {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    action(&client, "resume_protection", Value::Null)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_rotate_decoys(_handle: i32) -> i32 {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    action(&client, "rotate_decoys", Value::Null)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_force_mutation(_handle: i32) -> i32 {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    action(&client, "force_mutation", Value::Null)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_start_gan_training(_handle: i32) -> i32 {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    action(&client, "start_gan_training", Value::Null)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_get_config(
    _handle: i32,
    key: *const c_char,
) -> *mut c_char {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    let params = json!({"key": c_str_or_empty(key)});
    request_json(&client, "get_config", params)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_set_config(
    _handle: i32,
    key: *const c_char,
    value_json: *const c_char,
) -> i32 {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    let params = json!({"key": c_str_or_empty(key), "value": c_str_or_empty(value_json)});
    action(&client, "set_config", params)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_export_forensic_report(
    _handle: i32,
    threat_id: *const c_char,
    output_path: *const c_char,
) -> i32 {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    let params = json!({
        "threat_id": c_str_or_empty(threat_id),
        "output_path": c_str_or_empty(output_path),
        "format": "json",
    });
    action(&client, "export_forensic_report", params)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_export_diagnostics(
    _handle: i32,
    output_path: *const c_char,
) -> i32 {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    let params = json!({"output_path": c_str_or_empty(output_path)});
    action(&client, "export_diagnostics", params)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_check_for_updates(_handle: i32) -> *mut c_char {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    request_json(&client, "check_for_updates", Value::Null)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_install_update(_handle: i32) -> i32 {
    let client = make_client(None).ok().expect("BridgeBusClient creation failed");
    action(&client, "install_update", Value::Null)
}

#[no_mangle]
pub extern "C" fn grypht_dashboard_free_string(s: *mut c_char) {
    if !s.is_null() {
        unsafe {
            let _ = CString::from_raw(s);
        }
    }
}
