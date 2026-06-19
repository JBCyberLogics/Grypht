use serde_json::json;

use crate::bus_client::BusClient;
use crate::error::CliError;
use crate::output;

pub async fn handle_shield_status(
    client: &mut BusClient,
    json_mode: bool,
) -> Result<(), CliError> {
    let response = client.send_request("get_deception_status", json!({})).await?;
    output::print_shield_status(&response, json_mode);
    Ok(())
}

pub async fn handle_shield_rotate(client: &mut BusClient) -> Result<(), CliError> {
    let response = client.send_request("rotate_decoys", json!({})).await?;
    output::print_generic(&response, false);
    Ok(())
}
