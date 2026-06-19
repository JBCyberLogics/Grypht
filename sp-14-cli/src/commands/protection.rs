use serde_json::json;

use crate::bus_client::BusClient;
use crate::error::CliError;
use crate::output;

pub async fn handle_protection_pause(
    client: &mut BusClient,
    duration_minutes: u32,
) -> Result<(), CliError> {
    let params = json!({ "duration_minutes": duration_minutes });
    let response = client.send_request("pause_protection", params).await?;
    output::print_generic(&response, false);
    Ok(())
}

pub async fn handle_protection_resume(client: &mut BusClient) -> Result<(), CliError> {
    let response = client.send_request("resume_protection", json!({})).await?;
    output::print_generic(&response, false);
    Ok(())
}
