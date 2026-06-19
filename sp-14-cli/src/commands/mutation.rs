use serde_json::json;

use crate::bus_client::BusClient;
use crate::error::CliError;
use crate::output;

pub async fn handle_mutation_status(
    client: &mut BusClient,
    json_mode: bool,
) -> Result<(), CliError> {
    let response = client.send_request("get_mutation_status", json!({})).await?;
    output::print_mutation_status(&response, json_mode);
    Ok(())
}

pub async fn handle_mutation_force(client: &mut BusClient) -> Result<(), CliError> {
    let response = client.send_request("force_mutation", json!({})).await?;
    output::print_generic(&response, false);
    Ok(())
}
