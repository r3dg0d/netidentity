//! Connected Wi-Fi network. Uses `nmcli ... --rescan no` so no radio scan is
//! triggered, then `iw dev`.

use crate::model::{SectionState, SectionStatus, Wifi};
use crate::process;

pub fn collect() -> (Wifi, SectionStatus) {
    let mut errors = Vec::new();
    let mut tried = Vec::new();
    if process::command_exists("nmcli") {
        tried.push("nmcli");
        match process::run_text(
            "nmcli",
            &[
                "-t",
                "-f",
                "ACTIVE,SSID,DEVICE",
                "dev",
                "wifi",
                "list",
                "--rescan",
                "no",
            ],
        ) {
            Ok(t) => {
                let st = parse_nmcli(&t);
                return (st, SectionStatus::ok("nmcli dev wifi list --rescan no"));
            }
            Err(e) => errors.push(format!("nmcli: {e}")),
        }
    }
    if process::command_exists("iw") {
        tried.push("iw");
        match process::run_text("iw", &["dev"]) {
            Ok(t) => return (parse_iw(&t), SectionStatus::ok("iw dev")),
            Err(e) => errors.push(format!("iw: {e}")),
        }
    }
    if tried.is_empty() {
        return (
            Wifi::default(),
            SectionStatus::with(
                SectionState::Unavailable,
                "nmcli; iw",
                "neither nmcli nor iw found on PATH",
            ),
        );
    }
    (
        Wifi::default(),
        SectionStatus::with(SectionState::Failed, tried.join("; "), errors.join("; ")),
    )
}

/// Split an nmcli terse line, honouring `\:` escapes.
fn split_terse(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    out.last_mut().unwrap().push(n);
                }
            }
            ':' => out.push(String::new()),
            c => out.last_mut().unwrap().push(c),
        }
    }
    out
}

pub fn parse_nmcli(text: &str) -> Wifi {
    for line in text.lines() {
        let p = split_terse(line);
        if p.first().map(String::as_str) == Some("yes") {
            return Wifi {
                ssid: p.get(1).cloned().filter(|s| !s.is_empty()),
                device: p.get(2).cloned().filter(|s| !s.is_empty()),
                method: Some("nmcli".into()),
            };
        }
    }
    Wifi {
        method: Some("nmcli".into()),
        ..Default::default()
    }
}

pub fn parse_iw(text: &str) -> Wifi {
    let mut iface = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Interface ") {
            iface = Some(rest.to_string());
        }
        if let Some(rest) = t.strip_prefix("ssid ") {
            return Wifi {
                ssid: Some(rest.to_string()),
                device: iface,
                method: Some("iw".into()),
            };
        }
    }
    Wifi {
        method: Some("iw".into()),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nmcli_escapes() {
        let w = parse_nmcli("no:Other:wlan0\nyes:Cafe\\:Guest:wlan0\n");
        assert_eq!(w.ssid.as_deref(), Some("Cafe:Guest"));
        assert_eq!(w.device.as_deref(), Some("wlan0"));
        assert!(parse_nmcli("no:x:wlan0").ssid.is_none());
    }
    #[test]
    fn iw_parse() {
        let w = parse_iw("phy#0\n\tInterface wlan0\n\t\tssid ExampleNet\n");
        assert_eq!(w.ssid.as_deref(), Some("ExampleNet"));
    }
}
