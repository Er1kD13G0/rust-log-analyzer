use crate::models::{LogEvento, TipoEvento};
use regex::Regex;
use std::error::Error;
use std::fs;

pub fn parse_log_file(filepath: &str) -> Result<Vec<LogEvento>, Box<dyn Error>> {
    let content = fs::read_to_string(filepath)?;

    let failed_re = Regex::new(
        r"^(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+).*Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)",
    )?;
    let success_re = Regex::new(
        r"^(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+).*Accepted \S+ for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)",
    )?;

    let mut events = Vec::new();

    for line in content.lines() {
        if let Some(caps) = failed_re.captures(line) {
            events.push(LogEvento {
                timestamp: caps["timestamp"].to_string(),
                user: caps["user"].to_string(),
                ip: caps["ip"].to_string(),
                tipo: TipoEvento::FalhaLogin,
            });
        } else if let Some(caps) = success_re.captures(line) {
            events.push(LogEvento {
                timestamp: caps["timestamp"].to_string(),
                user: caps["user"].to_string(),
                ip: caps["ip"].to_string(),
                tipo: TipoEvento::SucessoLogin,
            });
        }
    }

    Ok(events)
}
