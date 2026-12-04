//! Listening sockets from `ss -tulpnH`, falling back to /proc/net.

use crate::model::{ListenEntry, SectionState, SectionStatus};
use crate::process;
use std::fs;

const MAX_ENTRIES: usize = 1000;

pub fn collect() -> (Vec<ListenEntry>, SectionStatus) {
    match process::run_text("ss", &["-tulpnH"]) {
        Ok(text) => (
            parse_ss(&text),
            SectionStatus::ok("ss -tulpnH (process names only for this user's sockets)"),
        ),
        Err(e) => match from_proc() {
            Some(v) => (
                v,
                SectionStatus::with(
                    SectionState::Partial,
                    "/proc/net/{tcp,tcp6,udp,udp6}",
                    format!("ss: {e}; process names not available"),
                ),
            ),
            None => (
                vec![],
                SectionStatus::with(
                    if e.is_missing() {
                        SectionState::Unavailable
                    } else {
                        SectionState::Failed
                    },
                    "ss -tulpnH; /proc/net",
                    format!("ss: {e}; /proc/net unreadable"),
                ),
            ),
        },
    }
}

pub fn parse_ss(text: &str) -> Vec<ListenEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        // Netid State Recv-Q Send-Q Local:Port Peer:Port [Process]
        let process = parts.get(6).map(|s| {
            // users:(("name",pid=1,fd=3)) -> name
            s.split('"').nth(1).unwrap_or(s).to_string()
        });
        entries.push(ListenEntry {
            protocol: parts[0].to_string(),
            state: parts[1].to_string(),
            local: parts[4].to_string(),
            process,
        });
        if entries.len() >= MAX_ENTRIES {
            break;
        }
    }
    entries
}

fn from_proc() -> Option<Vec<ListenEntry>> {
    let mut entries = Vec::new();
    let mut any = false;
    for (file, proto) in [
        ("/proc/net/tcp", "tcp"),
        ("/proc/net/tcp6", "tcp"),
        ("/proc/net/udp", "udp"),
        ("/proc/net/udp6", "udp"),
    ] {
        let Ok(text) = fs::read_to_string(file) else {
            continue;
        };
        any = true;
        for line in text.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            let st = parts[3];
            // TCP LISTEN = 0A; UDP bound sockets show 07 (unconnected).
            if (proto == "tcp" && st != "0A") || (proto == "udp" && st != "07") {
                continue;
            }
            entries.push(ListenEntry {
                protocol: proto.into(),
                local: parse_proc_addr(parts[1]),
                state: if proto == "tcp" { "LISTEN" } else { "UNCONN" }.into(),
                process: None,
            });
        }
    }
    any.then_some(entries)
}

pub fn parse_proc_addr(s: &str) -> String {
    let Some((ip_hex, port_hex)) = s.split_once(':') else {
        return s.to_string();
    };
    let port = u16::from_str_radix(port_hex, 16).unwrap_or(0);
    if ip_hex.len() == 8 {
        if let Ok(n) = u32::from_str_radix(ip_hex, 16) {
            let b = n.to_le_bytes();
            return format!("{}.{}.{}.{}:{port}", b[0], b[1], b[2], b[3]);
        }
    }
    if ip_hex.len() == 32 {
        // Four little-endian 32-bit words.
        let mut bytes = [0u8; 16];
        for w in 0..4 {
            let Ok(n) = u32::from_str_radix(&ip_hex[w * 8..w * 8 + 8], 16) else {
                return format!("{ip_hex}:{port}");
            };
            bytes[w * 4..w * 4 + 4].copy_from_slice(&n.to_le_bytes());
        }
        return format!("[{}]:{port}", std::net::Ipv6Addr::from(bytes));
    }
    format!("{ip_hex}:{port}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_v4_v6() {
        assert_eq!(parse_proc_addr("0100007F:0050"), "127.0.0.1:80");
        assert_eq!(
            parse_proc_addr("00000000000000000000000001000000:0016"),
            "[::1]:22"
        );
    }

    #[test]
    fn parse_ss_lines() {
        let v = parse_ss(
            "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\nudp UNCONN 0 0 [::]:5353 [::]:*\n",
        );
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].process.as_deref(), Some("sshd"));
        assert_eq!(v[1].local, "[::]:5353");
    }
}
