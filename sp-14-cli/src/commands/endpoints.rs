use serde_json::json;

use crate::bus_client::BusClient;
use crate::error::CliError;
use crate::output;

pub async fn handle_endpoints(
    client: &mut BusClient,
    json_mode: bool,
) -> Result<(), CliError> {
    let response = client.send_request("list_endpoints", json!({})).await?;
    output::print_endpoints(&response, json_mode);
    Ok(())
}
