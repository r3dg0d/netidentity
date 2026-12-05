//! mDNS / UPnP exposure hints, derived from the listening-socket list plus the
//! avahi / miniupnpd service state. Best-effort: no SSDP traffic is sent.

use crate::model::{ListenEntry, MdnsUpnp, SectionState, SectionStatus};
use crate::process;
use std::path::Path;

pub fn collect(listening: &[ListenEntry], listening_ok: bool) -> (MdnsUpnp, SectionStatus) {
    let mut st = MdnsUpnp {
        notes: vec![
            "Best-effort: based on local sockets and service state; no discovery traffic is sent."
                .into(),
        ],
        ..Default::default()
    };
    let port = |p: &str| listening.iter().any(|l| l.local.ends_with(p));
    st.mdns_ports_listening = port(":5353");
    if port(":1900") {
        st.upnp_hints.push("udp/1900 bound (SSDP)".into());
    }
    if Path::new("/run/avahi-daemon/socket").exists() {
        st.avahi_running = Some(true);
    } else if process::command_exists("systemctl") {
        if let Ok(out) = process::run_output(
            "systemctl",
            &systemctl_is_active("avahi-daemon"),
            process::DEFAULT_TIMEOUT,
            4096,
        ) {
            st.avahi_running = Some(String::from_utf8_lossy(&out.stdout).trim() == "active");
        }
    }
    if process::command_exists("systemctl") {
        if let Ok(out) = process::run_output(
            "systemctl",
            &systemctl_is_active("miniupnpd"),
            process::DEFAULT_TIMEOUT,
            4096,
        ) {
            if String::from_utf8_lossy(&out.stdout).trim() == "active" {
                st.upnp_hints.push("miniupnpd active".into());
            }
        }
    }
    let status = if listening_ok {
        SectionStatus::ok("listening sockets; avahi socket; systemctl is-active")
    } else {
        SectionStatus::with(
            SectionState::Partial,
            "avahi socket; systemctl is-active",
            "listening sockets unavailable, so port 5353/1900 state is unknown",
        )
    };
    (st, status)
}

/// `--no-ask-password`: a missing privilege must never raise a polkit dialog.
pub fn systemctl_is_active(unit: &str) -> [&str; 3] {
    ["--no-ask-password", "is-active", unit]
}

#[cfg(test)]
mod tests {
    #[test]
    fn systemctl_never_asks_for_password() {
        assert_eq!(super::systemctl_is_active("x")[0], "--no-ask-password");
    }
}
