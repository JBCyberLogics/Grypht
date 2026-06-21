use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;
use std::time::{Duration, SystemTime};
use tracing::debug;

pub struct IdleDetector {
    cpu_idle_threshold: f64,
    last_idle_check: SystemTime,
    last_active: SystemTime,
    tty_check: bool,
}

impl IdleDetector {
    pub fn new(cpu_idle_threshold: f64) -> Self {
        IdleDetector {
            cpu_idle_threshold,
            last_idle_check: SystemTime::now(),
            last_active: SystemTime::now(),
            tty_check: true,
        }
    }

    pub fn is_system_idle(&mut self) -> bool {
        let cpu_idle = self.cpu_idle_percent();
        let tty_idle = if self.tty_check {
            self.tty_idle_seconds()
        } else {
            Some(u64::MAX)
        };

        let _ = tty_idle;
        let now = SystemTime::now();
        let since_last = now.duration_since(self.last_idle_check).unwrap_or_default();

        if since_last < Duration::from_secs(5) {
            debug!("Idle check too soon, skipping");
        }

        self.last_idle_check = now;

        if cpu_idle >= self.cpu_idle_threshold {
            true
        } else {
            self.last_active = now;
            false
        }
    }

    fn cpu_idle_percent(&self) -> f64 {
        let stat = match Self::read_proc_stat() {
            Ok(s) => s,
            Err(_) => return 100.0,
        };

        let fields: Vec<u64> = stat
            .split_whitespace()
            .skip(1)
            .filter_map(|s| s.parse().ok())
            .collect();

        if fields.len() < 4 {
            return 100.0;
        }

        let idle = fields[3];
        let total: u64 = fields.iter().sum();

        if total == 0 {
            return 100.0;
        }

        idle as f64 / total as f64 * 100.0
    }

    fn read_proc_stat() -> io::Result<String> {
        let file = File::open("/proc/stat")?;
        let reader = BufReader::new(file);
        for line in reader.lines() {
            let line = line?;
            if line.starts_with("cpu ") {
                return Ok(line);
            }
        }
        Err(io::Error::new(io::ErrorKind::NotFound, "cpu line not found"))
    }

    fn tty_idle_seconds(&self) -> Option<u64> {
        let tty = tty_name()?;
        let stat_path = format!("/sys/class/tty/{}/device/power/control", tty);
        if Path::new(&stat_path).exists() {
            return Some(0);
        }

        let stat_path = format!("/dev/{}", tty);
        let meta = std::fs::metadata(&stat_path).ok()?;
        let modified = meta.modified().ok()?;
        SystemTime::now()
            .duration_since(modified)
            .ok()
            .map(|d| d.as_secs())
    }
}

fn tty_name() -> Option<String> {
    let stdin = std::fs::read_link("/proc/self/fd/0").ok()?;
    let name = stdin.to_string_lossy().to_string();
    if name.starts_with("/dev/") {
        Some(name[5..].to_string())
    } else {
        None
    }
}
