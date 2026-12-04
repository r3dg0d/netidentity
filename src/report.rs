//! `privsec.report/v1` envelope for `netidentity report --json`.
//!
//! The redacted snapshot is included as an additional top-level `snapshot`
//! field (allowed by the schema's additive-evolution rule) so consumers that
//! read `snapshot.interfaces` keep working.

use crate::model::{PublicIpStatus, SectionState, Snapshot, SECTIONS};
use crate::sanitize::{redact_addr, redact_snapshot, RedactOpts, Reveal, REDACTED};
use chrono::{DateTime, Utc};
use serde::Serialize;

pub const SCHEMA: &str = "privsec.report/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Informational,
    AttentionRecommended,
    /// Part of the shared schema; no netidentity finding uses it yet.
    #[allow(dead_code)]
    ConfigurationIssue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Observed,
    Unavailable,
    Unverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub source: String,
    pub observation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub status: Status,
    pub confidence: Confidence,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limitation: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub remediation_hints: Vec<String>,
    pub check: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related_tool: Option<String>,
}

impl Finding {
    fn new(
        id: &str,
        check: &str,
        title: impl Into<String>,
        sev: Severity,
        status: Status,
        conf: Confidence,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            severity: sev,
            status,
            confidence: conf,
            evidence: vec![],
            limitation: None,
            remediation_hints: vec![],
            check: check.into(),
            related_tool: None,
        }
    }
    fn ev(mut self, source: impl Into<String>, obs: impl Into<String>) -> Self {
        self.evidence.push(Evidence {
            source: source.into(),
            observation: obs.into(),
        });
        self
    }
    fn limit(mut self, l: impl Into<String>) -> Self {
        self.limitation = Some(l.into());
        self
    }
    fn hint(mut self, h: impl Into<String>) -> Self {
        self.remediation_hints.push(h.into());
        self
    }
    fn tool(mut self, t: &str) -> Self {
        self.related_tool = Some(t.into());
        self
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Operation {
    pub id: String,
    pub kind: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: String,
    pub state: &'static str,
    pub duration_ms: u64,
    pub findings: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OpError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Redaction {
    pub hidden: Vec<&'static str>,
    pub note: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub schema: &'static str,
    pub tool: &'static str,
    pub version: &'static str,
    pub operation: Operation,
    pub state: &'static str,
    pub checks: Vec<Check>,
    pub findings: Vec<Finding>,
    pub limitations: Vec<String>,
    pub errors: Vec<OpError>,
    /// Source snapshot: `live` or the stored snapshot id.
    pub source: String,
    pub redaction: Redaction,
    pub snapshot: Snapshot,
}

fn section_findings(s: &Snapshot, out: &mut Vec<Finding>) {
    for name in SECTIONS.iter().filter(|n| **n != "public_ip") {
        let Some(st) = s.sections.get(*name) else {
            continue;
        };
        let status = match st.status {
            SectionState::Failed | SectionState::Unavailable => Status::Unavailable,
            _ => continue,
        };
        let mut f = Finding::new(
            &format!("netidentity.{name}.unavailable"),
            name,
            format!("{name} could not be collected"),
            Severity::AttentionRecommended,
            status,
            Confidence::High,
        )
        .ev(st.source.clone(), st.error.clone().unwrap_or_default())
        .limit("Missing evidence is not a pass: this aspect of the network identity is unknown.");
        if *name == "firewall" {
            f = f.hint("Reading the nftables/iptables ruleset usually requires root; run `sudo nft list ruleset` yourself to inspect it.");
        }
        out.push(f);
    }
}

pub fn findings(s: &Snapshot, o: &RedactOpts) -> Vec<Finding> {
    let mut out = Vec::new();
    section_findings(s, &mut out);
    let ok = |n: &str| s.section(n).comparable();

    if ok("interfaces") {
        let up = s
            .interfaces
            .iter()
            .filter(|i| i.is_up() && !i.is_loopback)
            .count();
        let vpn = s.interfaces.iter().filter(|i| i.is_vpn_like).count();
        out.push(
            Finding::new(
                "netidentity.interfaces",
                "interfaces",
                format!(
                    "{} interface(s), {up} up (excluding loopback)",
                    s.interfaces.len()
                ),
                Severity::Informational,
                Status::Observed,
                Confidence::High,
            )
            .ev(
                s.sections["interfaces"].source.clone(),
                format!(
                    "{} interfaces; {vpn} tunnel-like; global IPv6 present: {}",
                    s.interfaces.len(),
                    s.ipv6_enabled
                ),
            ),
        );
        let hw: Vec<&str> = s
            .interfaces
            .iter()
            .filter(|i| {
                i.is_up()
                    && !i.is_loopback
                    && !i.is_vpn_like
                    && i.mac.is_some()
                    && i.mac_assign.as_deref() == Some("permanent")
            })
            .map(|i| i.name.as_str())
            .collect();
        if !hw.is_empty() {
            out.push(
                Finding::new("netidentity.mac.permanent", "interfaces", "Up interface(s) use their factory MAC address", Severity::Informational, Status::Observed, Confidence::High)
                    .ev("/sys/class/net/*/addr_assign_type", format!("permanent MAC on: {}", hw.join(", ")))
                    .limit("A factory MAC identifies this device to every local network it joins; whether that matters depends on your threat model.")
                    .hint("Consider MAC randomisation for untrusted networks.")
                    .tool("macrandom"),
            );
        }
    }

    if ok("routes") {
        let gw = s.default_gateway.as_deref().map(|g| redact_addr(g, o));
        let f = match &gw {
            Some(g) => Finding::new(
                "netidentity.gateway",
                "routes",
                "Default IPv4 gateway present",
                Severity::Informational,
                Status::Observed,
                Confidence::High,
            )
            .ev(
                "ip -j route",
                format!(
                    "gateway {g}; {} default route(s) across tables",
                    s.default_gateways.len()
                ),
            ),
            None => Finding::new(
                "netidentity.gateway",
                "routes",
                "No IPv4 default gateway in the main table",
                Severity::Informational,
                Status::Observed,
                Confidence::High,
            )
            .ev(
                "ip -j route",
                format!(
                    "{} default route(s) across all tables",
                    s.default_gateways.len()
                ),
            ),
        };
        out.push(f);
    }

    if ok("vpn") {
        let f = if s.vpn.active {
            let mut detail = s.vpn.tunnels.join(", ");
            if let Some(m) = &s.vpn.mullvad {
                detail.push_str(&format!("; mullvad: {}", m.state));
            }
            Finding::new("netidentity.vpn", "vpn", "VPN appears active", Severity::Informational, Status::Observed, Confidence::Medium)
                .ev(s.sections["vpn"].source.clone(), detail)
                .limit("Detection uses interface types/names and VPN client status; it does not prove traffic uses the tunnel.")
        } else {
            Finding::new(
                "netidentity.vpn",
                "vpn",
                "No active VPN detected",
                Severity::Informational,
                Status::Observed,
                Confidence::Medium,
            )
            .ev(
                s.sections["vpn"].source.clone(),
                "no tunnel-like interface up and no VPN client reports connected",
            )
            .limit("Heuristic: a VPN with an unusual interface name may be missed.")
            .tool("mullvadctl")
        };
        out.push(f);
        if s.vpn.active && ok("routes") {
            for (fam, e, needs) in [
                ("ipv4", &s.effective_routes.ipv4, true),
                ("ipv6", &s.effective_routes.ipv6, s.ipv6_enabled),
            ] {
                let Some(dev) = e.as_ref().and_then(|e| e.dev.clone()) else {
                    continue;
                };
                let via_tunnel = s.vpn.tunnels.contains(&dev)
                    || s.interfaces.iter().any(|i| i.name == dev && i.is_vpn_like);
                if !via_tunnel && needs {
                    out.push(
                        Finding::new(&format!("netidentity.vpn.{fam}_bypass"), "vpn", format!("{} traffic would leave via {dev}, not the VPN tunnel", fam.to_uppercase()), Severity::AttentionRecommended, Status::Observed, Confidence::Medium)
                            .ev(format!("ip -j route get ({fam} documentation address)"), format!("egress device {dev}; tunnels: {}", s.vpn.tunnels.join(", ")))
                            .limit("A kernel route lookup without packet marks; policy routing or a deliberate split tunnel may explain it.")
                            .hint("Check the VPN client's IPv6/kill-switch settings, or disable IPv6 on the physical link if the VPN does not carry it.")
                            .tool("mullvadctl"),
                    );
                }
            }
        }
    }

    if ok("dns") {
        let mut obs = format!(
            "nameservers: {}",
            if s.dns.nameservers.is_empty() {
                "(none)".into()
            } else {
                s.dns.nameservers.join(", ")
            }
        );
        if s.dns.stub_resolved {
            obs.push_str("; systemd-resolved stub");
            for l in &s.dns.per_link {
                obs.push_str(&format!("; {}: {}", l.link, l.servers.join(" ")));
            }
        }
        out.push(
            Finding::new(
                "netidentity.dns",
                "dns",
                "Resolver configuration",
                Severity::Informational,
                Status::Observed,
                Confidence::High,
            )
            .ev(s.sections["dns"].source.clone(), obs)
            .limit("Shows configured resolvers only; does not test where queries actually go.")
            .tool("dnscheck"),
        );
    }

    if ok("listening") {
        let exposed: Vec<String> = s
            .listening_ports
            .iter()
            .filter(|l| !l.is_loopback())
            .map(|l| {
                format!(
                    "{} {}{}",
                    l.protocol,
                    redact_addr(&l.local, o),
                    l.process
                        .as_deref()
                        .map(|p| format!(" ({p})"))
                        .unwrap_or_default()
                )
            })
            .collect();
        let f = if exposed.is_empty() {
            Finding::new(
                "netidentity.listening",
                "listening",
                "Only loopback listeners",
                Severity::Informational,
                Status::Observed,
                Confidence::High,
            )
            .ev(
                s.sections["listening"].source.clone(),
                format!("{} socket(s), all loopback", s.listening_ports.len()),
            )
        } else {
            Finding::new(
                "netidentity.listening",
                "listening",
                format!("{} socket(s) bound beyond loopback", exposed.len()),
                Severity::AttentionRecommended,
                Status::Observed,
                Confidence::High,
            )
            .ev(
                s.sections["listening"].source.clone(),
                exposed
                    .iter()
                    .take(20)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; "),
            )
            .limit(
                "A bound socket may still be filtered by a firewall; reachability was not tested.",
            )
            .hint("Review whether these services need to be reachable from the network.")
        };
        out.push(f);
    }

    if ok("mdns_upnp") {
        if s.mdns_upnp.mdns_ports_listening || s.mdns_upnp.avahi_running == Some(true) {
            out.push(
                Finding::new(
                    "netidentity.mdns",
                    "mdns_upnp",
                    "mDNS responder active",
                    Severity::AttentionRecommended,
                    Status::Observed,
                    Confidence::Medium,
                )
                .ev(
                    "udp/5353; avahi",
                    format!(
                        "port 5353 bound: {}; avahi running: {:?}",
                        s.mdns_upnp.mdns_ports_listening, s.mdns_upnp.avahi_running
                    ),
                )
                .limit("mDNS can announce the hostname and services to the local network.")
                .hint("Disable mDNS publishing on untrusted networks if you do not need it."),
            );
        }
        if !s.mdns_upnp.upnp_hints.is_empty() {
            out.push(
                Finding::new(
                    "netidentity.upnp",
                    "mdns_upnp",
                    "UPnP/SSDP activity hints",
                    Severity::AttentionRecommended,
                    Status::Observed,
                    Confidence::Low,
                )
                .ev("sockets; systemctl", s.mdns_upnp.upnp_hints.join("; ")),
            );
        }
    }

    if ok("firewall") {
        out.push(
            Finding::new(
                "netidentity.firewall",
                "firewall",
                format!(
                    "Firewall ruleset readable ({})",
                    s.firewall.backend.as_deref().unwrap_or("?")
                ),
                Severity::Informational,
                Status::Observed,
                Confidence::High,
            )
            .ev(
                s.sections["firewall"].source.clone(),
                s.firewall.summary.first().cloned().unwrap_or_default(),
            )
            .limit("Lists tables and policies only; rules are not evaluated."),
        );
    }

    if ok("wifi") && s.wifi.ssid.is_some() {
        let ssid = if o.shows(Reveal::Ssid) {
            s.wifi.ssid.clone().unwrap_or_default()
        } else {
            REDACTED.into()
        };
        out.push(
            Finding::new(
                "netidentity.wifi",
                "wifi",
                "Connected to a Wi-Fi network",
                Severity::Informational,
                Status::Observed,
                Confidence::High,
            )
            .ev(
                s.wifi.method.clone().unwrap_or_default(),
                format!("ssid {ssid} on {}", s.wifi.device.as_deref().unwrap_or("?")),
            ),
        );
    }

    let p = &s.public_ip;
    let f = match p.status {
        PublicIpStatus::NotChecked => Finding::new("netidentity.public_ip", "public_ip", "Public IP not checked", Severity::Informational, Status::Unavailable, Confidence::High)
            .ev("opt-in public IP lookup", p.reason.clone().unwrap_or_default())
            .limit("The public (egress) address is unknown for this run; this is not a pass.")
            .hint("Opt in with public_ip.enabled=true in config and --public-ip (contacts the configured echo services)."),
        PublicIpStatus::Verified => {
            let addr = if o.shows(Reveal::PublicIp) { p.address.clone().unwrap_or_default() } else { REDACTED.into() };
            let mut obs = format!("address {addr}");
            if let Some(a) = &p.asn {
                obs.push_str(&format!("; {}", if o.shows(Reveal::PublicIp) { a.as_str() } else { REDACTED }));
            }
            Finding::new("netidentity.public_ip", "public_ip", "Public IP verified", Severity::Informational, Status::Observed, Confidence::High)
                .ev(p.endpoints.iter().map(|e| e.endpoint.clone()).collect::<Vec<_>>().join(", "), obs)
                .limit(p.reason.clone().unwrap_or_default())
        }
        PublicIpStatus::Failed => Finding::new("netidentity.public_ip", "public_ip", "Public IP lookup failed", Severity::AttentionRecommended, Status::Unavailable, Confidence::High)
            .ev("public IP endpoints", p.endpoints.iter().map(|e| format!("{}: {}", e.endpoint, e.error.clone().unwrap_or_default())).collect::<Vec<_>>().join("; ")),
        PublicIpStatus::Inconsistent => Finding::new("netidentity.public_ip", "public_ip", "Public IP endpoints disagree", Severity::AttentionRecommended, Status::Unverified, Confidence::Medium)
            .ev("public IP endpoints", p.reason.clone().unwrap_or_default()),
    };
    out.push(f);
    out
}

pub fn build(
    s: &Snapshot,
    o: &RedactOpts,
    started: DateTime<Utc>,
    source: String,
    errors: Vec<OpError>,
) -> Report {
    // Findings are built from the redacted view so evidence never carries
    // more than the snapshot shown next to it.
    let redacted = redact_snapshot(s, o);
    let findings = findings(&redacted, o);
    let mut checks = Vec::new();
    for name in SECTIONS {
        let st = s.sections.get(*name);
        let (state, error) = match st.map(|x| x.status) {
            Some(SectionState::Ok) => ("completed", None),
            Some(SectionState::Partial) => ("completed", st.and_then(|x| x.error.clone())),
            Some(SectionState::Skipped) => ("skipped", st.and_then(|x| x.error.clone())),
            Some(_) => ("failed", st.and_then(|x| x.error.clone())),
            None => ("skipped", Some("not recorded in this snapshot".into())),
        };
        checks.push(Check {
            name: (*name).into(),
            state,
            duration_ms: 0,
            findings: findings.iter().filter(|f| f.check == *name).count(),
            error,
        });
    }
    let n_bad = s
        .sections
        .iter()
        .filter(|(k, v)| {
            k.as_str() != "public_ip" && !v.status.comparable() && v.status != SectionState::Skipped
        })
        .count();
    let n_partial = s
        .sections
        .values()
        .filter(|v| v.status == SectionState::Partial)
        .count();
    let state = if n_bad >= SECTIONS.len() - 1 {
        "failed"
    } else if n_bad > 0 || n_partial > 0 || !errors.is_empty() {
        "partial"
    } else {
        "succeeded"
    };
    let finished = Utc::now();
    let mut limitations = vec![
        "Local, passive inspection: describes configuration, not observed traffic.".to_string(),
        "VPN, mDNS and UPnP detection are heuristics.".to_string(),
        "Process names for listening sockets are only visible for this user's processes unless run as root.".to_string(),
    ];
    if s.public_ip.status == PublicIpStatus::NotChecked {
        limitations.push("Public IP was not checked (opt-in only).".into());
    }
    if s.migrated_from.is_some() {
        limitations.push(
            "Report built from a migrated 0.1 snapshot; some fields were not recorded.".into(),
        );
    }
    Report {
        schema: SCHEMA,
        tool: "netidentity",
        version: env!("CARGO_PKG_VERSION"),
        operation: Operation {
            id: uuid::Uuid::new_v4().to_string(),
            kind: "report".into(),
            started_at: started,
            finished_at: finished,
            duration_ms: (finished - started).num_milliseconds().max(0) as u64,
        },
        state,
        checks,
        findings,
        limitations,
        errors,
        source,
        redaction: Redaction {
            hidden: o.hidden_list(),
            note:
                "Hidden values are replaced with [redacted]; pass --show-sensitive to include them.",
        },
        snapshot: redacted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;

    fn snap() -> Snapshot {
        let mut s = parse_snapshot(crate::model::tests::LEGACY_V1).unwrap();
        s.migrated_from = None;
        for n in SECTIONS {
            s.sections.insert((*n).into(), SectionStatus::ok("test"));
        }
        s.sections.insert(
            "public_ip".into(),
            SectionStatus::with(SectionState::Skipped, "opt-in", "offline"),
        );
        s
    }

    #[test]
    fn envelope_shape() {
        let r = build(
            &snap(),
            &RedactOpts::default(),
            Utc::now(),
            "live".into(),
            vec![],
        );
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["schema"], SCHEMA);
        assert_eq!(v["tool"], "netidentity");
        assert!(v["snapshot"]["interfaces"].is_array());
        assert!(v["snapshot"]["vpn"]["active_hints"].is_array());
        assert_eq!(v["state"], "succeeded");
        for f in v["findings"].as_array().unwrap() {
            for k in ["id", "title", "severity", "status", "confidence"] {
                assert!(f.get(k).is_some(), "{k} missing in {f}");
            }
        }
    }

    #[test]
    fn public_ip_not_checked_is_unavailable_never_ok() {
        let r = build(
            &snap(),
            &RedactOpts::default(),
            Utc::now(),
            "live".into(),
            vec![],
        );
        let f = r
            .findings
            .iter()
            .find(|f| f.id == "netidentity.public_ip")
            .unwrap();
        assert_eq!(f.status, Status::Unavailable);
        assert_eq!(r.snapshot.public_ip.status, PublicIpStatus::NotChecked);
    }

    #[test]
    fn failed_sections_become_unavailable_findings_and_partial_state() {
        let mut s = snap();
        s.sections.insert(
            "listening".into(),
            SectionStatus::with(SectionState::Failed, "ss", "timed out"),
        );
        let r = build(
            &s,
            &RedactOpts::default(),
            Utc::now(),
            "live".into(),
            vec![],
        );
        assert_eq!(r.state, "partial");
        assert!(r.findings.iter().any(
            |f| f.id == "netidentity.listening.unavailable" && f.status == Status::Unavailable
        ));
        assert!(!r.findings.iter().any(|f| f.id == "netidentity.listening"));
    }

    #[test]
    fn verified_public_ip_redacted_by_default() {
        let mut s = snap();
        s.public_ip = PublicIp {
            status: PublicIpStatus::Verified,
            address: Some("198.51.100.4".into()),
            ..Default::default()
        };
        let r = build(
            &s,
            &RedactOpts::default(),
            Utc::now(),
            "live".into(),
            vec![],
        );
        assert!(!serde_json::to_string(&r).unwrap().contains("198.51.100.4"));
        let r = build(&s, &RedactOpts::all(), Utc::now(), "live".into(), vec![]);
        assert!(serde_json::to_string(&r).unwrap().contains("198.51.100.4"));
    }
}
