use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::log::ProbeLog;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Battery {
    pub name: String,
    pub manufacturer: String,
    pub model_name: String,
    pub technology: String,
    pub state: String,
    pub capacity_percent: f64,
    pub energy_now_wh: f64,
    pub energy_full_wh: f64,
    pub voltage_now_v: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Power {
    pub has_battery: bool,
    pub ac_power_connected: bool,
    pub batteries: Vec<Battery>,
}

const POWER_SUPPLY: &str = "/sys/class/power_supply";

pub fn collect(_log: &mut ProbeLog) -> Power {
    let supply_dir = Path::new(POWER_SUPPLY);
    let mut batteries = Vec::new();
    let mut ac_power = false;
    let mut has_battery = false;

    if supply_dir.exists() {
        if let Ok(entries) = std::fs::read_dir(supply_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();

                // AC power supplies
                if name.starts_with("AC") || name.starts_with("ADP") {
                    if let Ok(online) = std::fs::read_to_string(entry.path().join("online")) {
                        if online.trim() == "1" {
                            ac_power = true;
                        }
                    }
                    continue;
                }

                // Batteries
                if name.starts_with("BAT") {
                    has_battery = true;
                    let bat = Battery {
                        name: name.clone(),
                        manufacturer: read_bat(&entry.path(), "manufacturer"),
                        model_name: read_bat(&entry.path(), "model_name"),
                        technology: read_bat(&entry.path(), "technology"),
                        state: read_bat(&entry.path(), "status"),
                        capacity_percent: read_bat_f64(&entry.path(), "capacity"),
                        energy_now_wh: read_bat_f64(&entry.path(), "energy_now") / 1_000_000.0,
                        energy_full_wh: read_bat_f64(&entry.path(), "energy_full") / 1_000_000.0,
                        voltage_now_v: read_bat_f64(&entry.path(), "voltage_now") / 1_000_000.0,
                    };
                    batteries.push(bat);
                }
            }
        }
    }

    Power {
        has_battery,
        ac_power_connected: ac_power,
        batteries,
    }
}

fn read_bat(path: &Path, attr: &str) -> String {
    std::fs::read_to_string(path.join(attr))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn read_bat_f64(path: &Path, attr: &str) -> f64 {
    std::fs::read_to_string(path.join(attr))
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .unwrap_or(0.0)
}
