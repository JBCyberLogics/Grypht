use serde_json::json;

use crate::bus_client::BusClient;
use crate::error::CliError;
use crate::output;

pub async fn handle_config_get(
    client: &mut BusClient,
    key: &str,
    json_mode: bool,
) -> Result<(), CliError> {
    let params = json!({ "key": key });
    let response = client.send_request("get_config", params).await?;
    output::print_config(&response, json_mode);
    Ok(())
}

pub async fn handle_config_set(
    client: &mut BusClient,
    key: &str,
    value: &str,
) -> Result<(), CliError> {
    let params = json!({ "key": key, "value": value });
    let response = client.send_request("set_config", params).await?;
    output::print_generic(&response, false);
    Ok(())
}
