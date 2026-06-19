use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::log::ProbeLog;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub name: String,
    pub mac_address: Option<String>,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub is_up: bool,
    pub speed_mbps: Option<u64>,
    pub is_loopback: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Network {
    pub interfaces: Vec<NetworkInterface>,
}

pub fn collect(log: &mut ProbeLog) -> Network {
    let mut interfaces = Vec::new();

    let net_dir = Path::new("/sys/class/net");
    if net_dir.exists() {
        if let Ok(entries) = std::fs::read_dir(net_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();

                let mac = std::fs::read_to_string(entry.path().join("address"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| s != "00:00:00:00:00:00");

                let operstate = std::fs::read_to_string(entry.path().join("operstate"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                let is_up = operstate == "up";

                let speed = std::fs::read_to_string(entry.path().join("speed"))
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .filter(|&s| s > 0 && s < 100000);

                let is_loopback = name == "lo";

                let (ipv4, ipv6) = get_interface_addrs(&name);

                interfaces.push(NetworkInterface {
                    name,
                    mac_address: mac,
                    ipv4_addresses: ipv4,
                    ipv6_addresses: ipv6,
                    is_up,
                    speed_mbps: speed,
                    is_loopback,
                });
            }
        }
    }

    if interfaces.is_empty() {
        log.warnings.push("No network interfaces found".into());
    }

    Network { interfaces }
}

fn get_interface_addrs(ifname: &str) -> (Vec<String>, Vec<String>) {
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();

    unsafe {
        let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut addrs) != 0 {
            return (ipv4, ipv6);
        }

        let mut cur = addrs;
        while !cur.is_null() {
            let ifa = &*cur;
            let name = std::ffi::CStr::from_ptr(ifa.ifa_name)
                .to_string_lossy()
                .into_owned();

            if name == ifname && !ifa.ifa_addr.is_null() {
                match (*ifa.ifa_addr).sa_family as i32 {
                    libc::AF_INET => {
                        let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        let octets = u32::from_be(sin.sin_addr.s_addr).to_be_bytes();
                        ipv4.push(format!(
                            "{}.{}.{}.{}",
                            octets[0], octets[1], octets[2], octets[3]
                        ));
                    }
                    libc::AF_INET6 => {
                        let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        let segments: Vec<String> = sin6
                            .sin6_addr
                            .s6_addr
                            .chunks(2)
                            .map(|c| format!("{:02x}{:02x}", c[0] as u16, c[1] as u16))
                            .collect();
                        let addr = segments.join(":");
                        ipv6.push(addr);
                    }
                    _ => {}
                }
            }
            cur = ifa.ifa_next;
        }

        libc::freeifaddrs(addrs);
    }

    (ipv4, ipv6)
}
