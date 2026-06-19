use serde_json::json;

use crate::bus_client::BusClient;
use crate::error::CliError;
use crate::output;

pub async fn handle_sweep_start(
    client: &mut BusClient,
    full: bool,
) -> Result<(), CliError> {
    let params = json!({ "full": full });
    let response = client.send_request("start_sweep", params).await?;
    output::print_generic(&response, false);
    Ok(())
}

pub async fn handle_sweep_stop(client: &mut BusClient) -> Result<(), CliError> {
    let response = client.send_request("stop_sweep", json!({})).await?;
    output::print_generic(&response, false);
    Ok(())
}

pub async fn handle_sweep_status(
    client: &mut BusClient,
    json_mode: bool,
) -> Result<(), CliError> {
    let response = client.send_request("get_sweep_status", json!({})).await?;
    output::print_sweep_status(&response, json_mode);
    Ok(())
}
