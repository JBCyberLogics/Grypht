use serde_json::json;

use crate::bus_client::BusClient;
use crate::error::CliError;
use crate::output;

pub async fn handle_updates_check(
    client: &mut BusClient,
    json_mode: bool,
) -> Result<(), CliError> {
    let response = client.send_request("check_for_updates", json!({})).await?;
    output::print_generic(&response, json_mode);
    Ok(())
}

pub async fn handle_updates_install(client: &mut BusClient) -> Result<(), CliError> {
    let response = client.send_request("install_update", json!({})).await?;
    output::print_generic(&response, false);
    Ok(())
}
