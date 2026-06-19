use serde_json::json;

use crate::bus_client::BusClient;
use crate::error::CliError;
use crate::output;

pub async fn handle_gan_status(
    client: &mut BusClient,
    json_mode: bool,
) -> Result<(), CliError> {
    let response = client.send_request("get_gan_status", json!({})).await?;
    output::print_gan_status(&response, json_mode);
    Ok(())
}

pub async fn handle_gan_start(client: &mut BusClient) -> Result<(), CliError> {
    let response = client.send_request("start_gan_training", json!({})).await?;
    output::print_generic(&response, false);
    Ok(())
}
