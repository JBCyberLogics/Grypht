use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::log::ProbeLog;

const DMI_BASE: &str = "/sys/class/dmi/id";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Motherboard {
    pub vendor: String,
    pub product_name: String,
    pub version: String,
    pub serial_number: String,
    pub bios_vendor: String,
    pub bios_version: String,
    pub bios_release_date: String,
}

pub fn collect(_log: &mut ProbeLog) -> Motherboard {
    Motherboard {
        vendor: read_dmi("board_vendor"),
        product_name: read_dmi("board_name"),
        version: read_dmi("board_version"),
        serial_number: read_dmi("board_serial"),
        bios_vendor: read_dmi("bios_vendor"),
        bios_version: read_dmi("bios_version"),
        bios_release_date: read_dmi("bios_date"),
    }
}

fn read_dmi(attr: &str) -> String {
    let path = Path::new(DMI_BASE).join(attr);
    std::fs::read_to_string(&path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}
