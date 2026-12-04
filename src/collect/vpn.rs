//! VPN state: tunnel-like interfaces plus mullvad / tailscale / wg CLIs when
//! present. Read-only: never connects or disconnects anything.

use crate::model::{Interface, SectionState, SectionStatus, ServiceProbe, Vpn};
use crate::process::{self, RunError};

pub fn collect(ifaces: &[Interface]) -> (Vpn, SectionStatus) {
    let mut st = Vpn::default();
    let mut notes = Vec::new();
    let mut sources = vec!["interfaces"];

    for i in ifaces.iter().filter(|i| i.is_vpn_like) {
        st.wireguard_ifaces.extend(
            (i.kind.as_deref() == Some("wireguard") || i.name.starts_with("wg"))
                .then(|| i.name.clone()),
        );
        if i.is_up() {
            st.tunnels.push(i.name.clone());
            st.active_hints.push(format!("tunnel-up:{}", i.name));
        }
    }

    if process::command_exists("mullvad") {
        sources.push("mullvad status");
        match process::run_text("mullvad", &["status"]) {
            Ok(t) => {
                let p = mullvad_probe(&t);
                if p.state == "connected" {
                    st.active_hints.push("mullvad-connected".into());
                }
                st.mullvad = Some(p);
            }
            Err(e) => notes.push(format!("mullvad status: {e}")),
        }
    }

    if process::command_exists("tailscale") {
        sources.push("tailscale status --json");
        match process::run_text("tailscale", &["status", "--json"]) {
            Ok(t) => {
                let state = serde_json::from_str::<serde_json::Value>(&t)
                    .ok()
                    .and_then(|v| v.get("BackendState")?.as_str().map(|s| s.to_lowercase()))
                    .unwrap_or_else(|| "unknown".into());
                if state == "running" {
                    st.active_hints.push("tailscale-running".into());
                }
                st.tailscale = Some(ServiceProbe {
                    state,
                    detail: None,
                });
            }
            // `tailscale status` exits non-zero when stopped/logged out.
            Err(RunError::Exit { .. }) => {
                st.tailscale = Some(ServiceProbe {
                    state: "stopped".into(),
                    detail: None,
                })
            }
            Err(e) => notes.push(format!("tailscale: {e}")),
        }
    }

    st.active = !st.tunnels.is_empty()
        || st.mullvad.as_ref().is_some_and(|m| m.state == "connected")
        || st.tailscale.as_ref().is_some_and(|m| m.state == "running");

    let status = if notes.is_empty() {
        SectionStatus::ok(sources.join("; "))
    } else {
        SectionStatus::with(SectionState::Partial, sources.join("; "), notes.join("; "))
    };
    (st, status)
}

pub fn mullvad_probe(text: &str) -> ServiceProbe {
    let first = text.lines().next().unwrap_or("").trim();
    let l = first.to_lowercase();
    let state = if l.starts_with("connected") {
        "connected"
    } else if l.starts_with("disconnected") {
        "disconnected"
    } else if l.starts_with("connecting") {
        "connecting"
    } else if l.starts_with("blocked") || l.contains("error") {
        "blocked"
    } else {
        "unknown"
    };
    ServiceProbe {
        state: state.into(),
        detail: Some(text.trim().chars().take(300).collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mullvad_states() {
        assert_eq!(mullvad_probe("Connected\n  Relay: x").state, "connected");
        assert_eq!(mullvad_probe("Disconnected").state, "disconnected");
        assert_eq!(mullvad_probe("???").state, "unknown");
    }
}
