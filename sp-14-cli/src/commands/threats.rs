use serde_json::{json, Value};

use crate::bus_client::BusClient;
use crate::error::CliError;
use crate::output;

pub async fn handle_threats_list(
    client: &mut BusClient,
    limit: Option<u32>,
    severity: Option<String>,
    hours: Option<u32>,
    json_mode: bool,
) -> Result<(), CliError> {
    let params = json!({
        "limit": limit.unwrap_or(50),
        "offset": 0,
        "severity_filter": severity,
        "type_filter": Value::Null,
        "search_query": Value::Null,
        "hours": hours,
    });
    let response = client.send_request("get_threats", params).await?;
    output::print_threats_list(&response, json_mode);
    Ok(())
}

pub async fn handle_threats_show(
    client: &mut BusClient,
    threat_id: &str,
    json_mode: bool,
) -> Result<(), CliError> {
    let params = json!({ "threat_id": threat_id });
    let response = client.send_request("get_threat_detail", params).await?;
    output::print_threat_detail(&response, json_mode);
    Ok(())
}

pub async fn handle_threats_export(
    client: &mut BusClient,
    threat_id: &str,
    output_path: &str,
    format: &str,
) -> Result<(), CliError> {
    let params = json!({
        "threat_id": threat_id,
        "output_path": output_path,
        "format": format,
    });
    let response = client.send_request("export_forensic_report", params).await?;
    output::print_diagnostics_result(&response, false);
    let success = response.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
    if !success {
        return Err(CliError::ExportFailed(response.get("error").and_then(|v| v.as_str()).unwrap_or("unknown").to_string()));
    }
    Ok(())
}
