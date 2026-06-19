use serde_json::json;

use crate::bus_client::BusClient;
use crate::error::CliError;
use crate::output;

pub async fn handle_diagnostics(
    client: &mut BusClient,
    output_path: &str,
) -> Result<(), CliError> {
    let params = json!({ "output_path": output_path });
    let response = client.send_request("export_diagnostics", params).await?;
    output::print_diagnostics_result(&response, false);
    let success = response.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
    if !success {
        return Err(CliError::ExportFailed(response.get("error").and_then(|v| v.as_str()).unwrap_or("unknown").to_string()));
    }
    Ok(())
}
