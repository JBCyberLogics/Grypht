use serde_json::Value;

use crate::bus_client::BusClient;
use crate::error::CliError;
use crate::output;

pub async fn handle_status(
    client: &mut BusClient,
    json_mode: bool,
) -> Result<(), CliError> {
    let response = client.send_request("get_system_state", Value::Null).await?;
    output::print_status(&response, json_mode);
    Ok(())
}
