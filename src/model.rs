//! Snapshot schema (version 2) and migration from the unversioned 0.1 format.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Current on-disk snapshot schema.
pub const SNAPSHOT_SCHEMA_VERSION: u32 = 2;

/// Sections collected for every snapshot, in display order.
pub const SECTIONS: &[&str] = &[
    "hostname",
    "interfaces",
    "routes",
    "dns",
    "vpn",
    "listening",
    "firewall",
    "wifi",
    "mdns_upnp",
    "public_ip",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SectionState {
    /// Collected completely from an authoritative source.
    Ok,
    /// Some sources worked, others did not.
    Partial,
    /// The source exists but returned an error (permission, timeout, bad output).
    Failed,
    /// The source is not present on this system (tool missing).
    Unavailable,
    /// Not attempted on purpose (offline, opt-in disabled).
    Skipped,
}

impl SectionState {
    /// Can the data in this section be compared with another snapshot?
    pub fn comparable(self) -> bool {
        matches!(self, SectionState::Ok | SectionState::Partial)
    }
    pub fn as_str(self) -> &'static str {
        match self {
            SectionState::Ok => "ok",
            SectionState::Partial => "partial",
            SectionState::Failed => "failed",
            SectionState::Unavailable => "unavailable",
            SectionState::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionStatus {
    pub status: SectionState,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl SectionStatus {
    pub fn ok(source: impl Into<String>) -> Self {
        Self {
            status: SectionState::Ok,
            source: source.into(),
            error: None,
        }
    }
    pub fn with(status: SectionState, source: impl Into<String>, error: impl Into<String>) -> Self {
        Self {
            status,
            source: source.into(),
            error: Some(error.into()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema_version: u32,
    pub id: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub tool_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Set when this record was converted from an older schema.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migrated_from: Option<u32>,
    pub offline: bool,
    /// Per-section collection outcome. A comparison never treats a failed or
    /// unavailable section as "nothing there".
    pub sections: BTreeMap<String, SectionStatus>,
    pub hostname: Option<String>,
    pub interfaces: Vec<Interface>,
    pub local_ips: Vec<String>,
    pub ipv6_enabled: bool,
    pub routes: Routes,
    pub default_gateways: Vec<Gateway>,
    /// Lowest-metric IPv4 default gateway (kept for 0.1 consumers).
    pub default_gateway: Option<String>,
    pub effective_routes: EffectiveRoutes,
    pub public_ip: PublicIp,
    pub vpn: Vpn,
    pub dns: Dns,
    pub listening_ports: Vec<ListenEntry>,
    pub firewall: Firewall,
    pub wifi: Wifi,
    pub mdns_upnp: MdnsUpnp,
    pub notes: Vec<String>,
}

impl Snapshot {
    pub fn section(&self, name: &str) -> SectionState {
        self.sections
            .get(name)
            .map_or(SectionState::Unavailable, |s| s.status)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    /// Stable identity: `dev:<bus id>[#port]` for hardware, `name:<ifname>` otherwise.
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub ifindex: Option<u32>,
    #[serde(default)]
    pub altnames: Vec<String>,
    /// iproute2 link_type (ether, loopback, none, …).
    #[serde(default)]
    pub link_type: Option<String>,
    /// Kernel driver kind for virtual links (wireguard, tun, bridge, veth, …).
    #[serde(default)]
    pub kind: Option<String>,
    pub mac: Option<String>,
    #[serde(default)]
    pub permanent_mac: Option<String>,
    /// permanent, random, stolen, set (from sysfs addr_assign_type).
    #[serde(default)]
    pub mac_assign: Option<String>,
    pub operstate: Option<String>,
    #[serde(default)]
    pub flags: Vec<String>,
    #[serde(default)]
    pub mtu: Option<u32>,
    pub addresses: Vec<Address>,
    /// `addr/prefix` strings (0.1 compatibility).
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub is_loopback: bool,
    pub is_vpn_like: bool,
}

impl Interface {
    pub fn is_up(&self) -> bool {
        self.flags.iter().any(|f| f == "UP")
            || matches!(self.operstate.as_deref(), Some("UP") | Some("up"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Address {
    /// `inet` or `inet6`.
    pub family: String,
    pub address: String,
    pub prefixlen: u8,
    #[serde(default)]
    pub scope: Option<String>,
    /// IPv6 privacy (temporary) address; rotates by design.
    #[serde(default)]
    pub temporary: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Routes {
    pub ipv4: Vec<Route>,
    pub ipv6: Vec<Route>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub dst: String,
    #[serde(default)]
    pub gateway: Option<String>,
    #[serde(default)]
    pub dev: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub metric: Option<u32>,
    /// Routing table; `None` means main.
    #[serde(default)]
    pub table: Option<String>,
    #[serde(default)]
    pub prefsrc: Option<String>,
}

impl Route {
    /// Identity used by comparisons (metric changes are reported separately).
    pub fn ident(&self) -> String {
        let mut s = self.dst.clone();
        if let Some(g) = &self.gateway {
            s.push_str(&format!(" via {g}"));
        }
        if let Some(d) = &self.dev {
            s.push_str(&format!(" dev {d}"));
        }
        if let Some(t) = &self.table {
            s.push_str(&format!(" table {t}"));
        }
        s
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gateway {
    pub family: String,
    pub address: Option<String>,
    pub dev: Option<String>,
    pub metric: Option<u32>,
    pub table: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveRoutes {
    /// Kernel route lookup (`ip route get`) for a documentation-range address;
    /// sends no packets. Shows which interface new IPv4 traffic would leave by.
    pub ipv4: Option<Egress>,
    pub ipv6: Option<Egress>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Egress {
    pub dev: Option<String>,
    pub gateway: Option<String>,
    pub prefsrc: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PublicIpStatus {
    /// Not looked up. `reason` says why; this is never "no public IP".
    #[default]
    NotChecked,
    /// All endpoints that answered agreed.
    Verified,
    /// Every endpoint failed.
    Failed,
    /// Endpoints returned different addresses.
    Inconsistent,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicIp {
    pub status: PublicIpStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_org: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<EndpointResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointResult {
    pub endpoint: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceProbe {
    /// Normalised state word (connected, disconnected, running, stopped, unknown).
    pub state: String,
    /// Raw first line(s) of the CLI output; may name relays/locations, so it is redacted on export.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vpn {
    /// A VPN-like interface is up, or a VPN client reports connected.
    pub active: bool,
    /// VPN-like interfaces that are up.
    pub tunnels: Vec<String>,
    #[serde(default)]
    pub mullvad: Option<ServiceProbe>,
    #[serde(default)]
    pub tailscale: Option<ServiceProbe>,
    #[serde(default)]
    pub wireguard_ifaces: Vec<String>,
    /// Short machine-readable hints (0.1 compatibility).
    pub active_hints: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dns {
    pub nameservers: Vec<String>,
    pub search: Vec<String>,
    pub stub_resolved: bool,
    #[serde(default)]
    pub per_link: Vec<LinkDns>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkDns {
    pub link: String,
    pub servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenEntry {
    pub protocol: String,
    pub local: String,
    pub state: String,
    pub process: Option<String>,
}

impl ListenEntry {
    /// Bound only to a loopback address.
    pub fn is_loopback(&self) -> bool {
        let host = self
            .local
            .rsplit_once(':')
            .map_or(self.local.as_str(), |(h, _)| h);
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let host = host.split('%').next().unwrap_or(host);
        host.parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Firewall {
    pub backend: Option<String>,
    pub readable: bool,
    pub summary: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wifi {
    pub ssid: Option<String>,
    pub device: Option<String>,
    pub method: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdnsUpnp {
    pub avahi_running: Option<bool>,
    pub mdns_ports_listening: bool,
    pub upnp_hints: Vec<String>,
    pub notes: Vec<String>,
}

// ---------------------------------------------------------------------------
// Loading and migration

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("not valid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error(
        "snapshot schema_version {0} is newer than this netidentity supports ({SNAPSHOT_SCHEMA_VERSION}); \
         upgrade netidentity to read it"
    )]
    TooNew(u64),
    #[error("unrecognised snapshot format: {0}")]
    Shape(String),
}

/// Parse a snapshot document of any supported version, migrating older ones.
pub fn parse_snapshot(text: &str) -> Result<Snapshot, LoadError> {
    let v: serde_json::Value = serde_json::from_str(text)?;
    match v.get("schema_version").and_then(|x| x.as_u64()) {
        Some(n) if n == u64::from(SNAPSHOT_SCHEMA_VERSION) => Ok(serde_json::from_value(v)?),
        Some(n) if n > u64::from(SNAPSHOT_SCHEMA_VERSION) => Err(LoadError::TooNew(n)),
        Some(1) | None => {
            let legacy: LegacySnapshot =
                serde_json::from_value(v).map_err(|e| LoadError::Shape(e.to_string()))?;
            Ok(migrate_v1(legacy))
        }
        Some(n) => Err(LoadError::Shape(format!("unknown schema_version {n}"))),
    }
}

/// The netidentity 0.1 snapshot shape (no schema_version; treated as version 1).
#[derive(Debug, Deserialize)]
pub struct LegacySnapshot {
    pub id: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub interfaces: Vec<LegacyIface>,
    #[serde(default)]
    pub local_ips: Vec<String>,
    #[serde(default)]
    pub public_ip: Option<String>,
    #[serde(default)]
    pub public_ip_error: Option<String>,
    #[serde(default)]
    pub default_gateway: Option<String>,
    #[serde(default)]
    pub routes_summary: Vec<String>,
    #[serde(default)]
    pub vpn: LegacyVpn,
    #[serde(default)]
    pub dns: Dns,
    #[serde(default)]
    pub ipv6_enabled: bool,
    #[serde(default)]
    pub listening_ports: Vec<ListenEntry>,
    #[serde(default)]
    pub firewall: Firewall,
    #[serde(default)]
    pub wifi: Wifi,
    #[serde(default)]
    pub mdns_upnp: MdnsUpnp,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct LegacyIface {
    pub name: String,
    #[serde(default)]
    pub operstate: Option<String>,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub ipv4: Vec<String>,
    #[serde(default)]
    pub ipv6: Vec<String>,
    #[serde(default)]
    pub is_loopback: bool,
    #[serde(default)]
    pub is_vpn_like: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct LegacyVpn {
    #[serde(default)]
    pub mullvad: Option<String>,
    #[serde(default)]
    pub wireguard_ifaces: Vec<String>,
    #[serde(default)]
    pub tailscale: Option<String>,
    #[serde(default)]
    pub active_hints: Vec<String>,
}

fn split_cidr(s: &str, family: &str) -> Address {
    let (addr, prefix) = s.split_once('/').unwrap_or((s, ""));
    let default_prefix = if family == "inet" { 32 } else { 128 };
    Address {
        family: family.into(),
        address: addr.to_string(),
        prefixlen: prefix.parse().unwrap_or(default_prefix),
        scope: None,
        temporary: false,
    }
}

/// Parse a 0.1 `routes_summary` line (`ip route` text, `v6: ` prefix for IPv6).
fn legacy_route(line: &str) -> (bool, Route) {
    let (v6, line) = match line.strip_prefix("v6: ") {
        Some(rest) => (true, rest),
        None => (false, line),
    };
    let parts: Vec<&str> = line.split_whitespace().collect();
    let after = |k: &str| {
        parts
            .iter()
            .position(|p| *p == k)
            .and_then(|i| parts.get(i + 1))
            .map(|s| s.to_string())
    };
    (
        v6,
        Route {
            dst: parts.first().map_or_else(String::new, |s| s.to_string()),
            gateway: after("via"),
            dev: after("dev"),
            protocol: after("proto"),
            metric: after("metric").and_then(|m| m.parse().ok()),
            table: after("table"),
            prefsrc: after("src"),
        },
    )
}

/// Convert a 0.1 snapshot. 0.1 could not tell "collection failed" from
/// "nothing there", so empty sections that cannot genuinely be empty are
/// marked unavailable instead of being compared as empty.
pub fn migrate_v1(l: LegacySnapshot) -> Snapshot {
    let src = "netidentity 0.1 snapshot";
    let mut sections = BTreeMap::new();
    let mut put = |name: &str, empty_means_failure: bool| {
        let st = if empty_means_failure {
            SectionStatus::with(
                SectionState::Unavailable,
                src,
                "0.1 snapshot recorded nothing here; it did not record whether collection failed",
            )
        } else {
            SectionStatus::ok(src)
        };
        sections.insert(name.to_string(), st);
    };
    put(
        "hostname",
        l.hostname
            .as_deref()
            .is_none_or(|h| h.is_empty() || h == "unknown"),
    );
    put("interfaces", l.interfaces.is_empty());
    put("routes", l.routes_summary.is_empty());
    put("dns", l.dns.nameservers.is_empty());
    put("vpn", false);
    put("listening", l.listening_ports.is_empty());
    put("firewall", !l.firewall.readable);
    put("wifi", false);
    put("mdns_upnp", false);

    let public_ip = match l.public_ip {
        Some(ip) => {
            sections.insert("public_ip".into(), SectionStatus::ok(src));
            PublicIp {
                status: PublicIpStatus::Verified,
                reason: Some(
                    "recorded by netidentity 0.1 (single endpoint, not cross-checked)".into(),
                ),
                address: Some(ip),
                ..Default::default()
            }
        }
        None => {
            let reason = l
                .public_ip_error
                .unwrap_or_else(|| "not recorded by netidentity 0.1".into());
            sections.insert(
                "public_ip".into(),
                SectionStatus::with(SectionState::Skipped, src, reason.clone()),
            );
            PublicIp {
                status: PublicIpStatus::NotChecked,
                reason: Some(reason),
                ..Default::default()
            }
        }
    };

    let interfaces: Vec<Interface> = l
        .interfaces
        .into_iter()
        .map(|i| {
            let mut addresses: Vec<Address> =
                i.ipv4.iter().map(|a| split_cidr(a, "inet")).collect();
            addresses.extend(i.ipv6.iter().map(|a| split_cidr(a, "inet6")));
            Interface {
                key: format!("name:{}", i.name),
                name: i.name,
                ifindex: None,
                altnames: vec![],
                link_type: None,
                kind: None,
                mac: i.mac,
                permanent_mac: None,
                mac_assign: None,
                operstate: i.operstate,
                flags: vec![],
                mtu: None,
                addresses,
                ipv4: i.ipv4,
                ipv6: i.ipv6,
                is_loopback: i.is_loopback,
                is_vpn_like: i.is_vpn_like,
            }
        })
        .collect();

    let mut routes = Routes::default();
    let mut default_gateways = Vec::new();
    for line in &l.routes_summary {
        let (v6, r) = legacy_route(line);
        if r.dst == "default" {
            default_gateways.push(Gateway {
                family: if v6 { "inet6" } else { "inet" }.into(),
                address: r.gateway.clone(),
                dev: r.dev.clone(),
                metric: r.metric,
                table: r.table.clone(),
            });
        }
        if v6 {
            routes.ipv6.push(r);
        } else {
            routes.ipv4.push(r);
        }
    }

    let tunnels: Vec<String> = interfaces
        .iter()
        .filter(|i| {
            i.is_vpn_like
                && i.operstate.as_deref().is_some_and(|s| {
                    s.eq_ignore_ascii_case("up") || s.eq_ignore_ascii_case("unknown")
                })
        })
        .map(|i| i.name.clone())
        .collect();
    let mullvad = l.vpn.mullvad.map(|d| ServiceProbe {
        state: if d.to_lowercase().starts_with("connected") {
            "connected".into()
        } else if d.to_lowercase().contains("disconnected") {
            "disconnected".into()
        } else {
            "unknown".into()
        },
        detail: Some(d),
    });
    let vpn = Vpn {
        active: !tunnels.is_empty() || mullvad.as_ref().is_some_and(|m| m.state == "connected"),
        tunnels,
        mullvad,
        tailscale: l.vpn.tailscale.map(|d| ServiceProbe {
            state: "unknown".into(),
            detail: Some(d),
        }),
        wireguard_ifaces: l.vpn.wireguard_ifaces,
        active_hints: l.vpn.active_hints,
    };

    Snapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        id: l.id,
        created_at: l.created_at,
        tool_version: "0.1".into(),
        label: None,
        migrated_from: Some(1),
        offline: l.offline,
        sections,
        hostname: l.hostname,
        interfaces,
        local_ips: l.local_ips,
        ipv6_enabled: l.ipv6_enabled,
        routes,
        default_gateways,
        default_gateway: l.default_gateway,
        effective_routes: EffectiveRoutes::default(),
        public_ip,
        vpn,
        dns: l.dns,
        listening_ports: l.listening_ports,
        firewall: l.firewall,
        wifi: l.wifi,
        mdns_upnp: l.mdns_upnp,
        notes: l.notes,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const LEGACY_V1: &str = r#"{
      "id": "11111111-2222-4333-8444-555555555555",
      "created_at": "2026-01-02T03:04:05Z",
      "hostname": "host.example.com",
      "interfaces": [
        {"name":"lo","operstate":"unknown","mac":null,"ipv4":["127.0.0.1/8"],"ipv6":["::1/128"],"is_loopback":true,"is_vpn_like":false},
        {"name":"eth0","operstate":"up","mac":"02:00:00:00:00:01","ipv4":["192.0.2.10/24"],"ipv6":[],"is_loopback":false,"is_vpn_like":false}
      ],
      "local_ips": ["127.0.0.1/8","192.0.2.10/24"],
      "public_ip": null,
      "public_ip_error": "offline mode",
      "macs": [{"iface":"eth0","mac":"02:00:00:00:00:01"}],
      "default_gateway": "192.0.2.1",
      "routes_summary": ["default via 192.0.2.1 dev eth0 proto dhcp metric 100", "192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.10"],
      "vpn": {"mullvad": null, "wireguard_ifaces": [], "tailscale": null, "active_hints": []},
      "dns": {"nameservers": ["192.0.2.53"], "search": [], "stub_resolved": false},
      "ipv6_enabled": false,
      "listening_ports": [],
      "firewall": {"backend": null, "readable": false, "summary": []},
      "wifi": {"ssid": null, "device": null, "method": null},
      "mdns_upnp": {"avahi_running": null, "mdns_ports_listening": false, "upnp_hints": [], "notes": []},
      "offline": true,
      "notes": []
    }"#;

    #[test]
    fn migrates_v1_snapshot() {
        let s = parse_snapshot(LEGACY_V1).unwrap();
        assert_eq!(s.schema_version, SNAPSHOT_SCHEMA_VERSION);
        assert_eq!(s.migrated_from, Some(1));
        assert_eq!(s.interfaces.len(), 2);
        assert_eq!(s.interfaces[1].key, "name:eth0");
        assert_eq!(s.interfaces[1].addresses[0].prefixlen, 24);
        assert_eq!(s.default_gateways[0].address.as_deref(), Some("192.0.2.1"));
        assert_eq!(s.routes.ipv4.len(), 2);
        // 0.1 offline snapshot: public IP not checked, never blank-as-ok
        assert_eq!(s.public_ip.status, PublicIpStatus::NotChecked);
        assert_eq!(s.section("public_ip"), SectionState::Skipped);
        // empty listening list in 0.1 is ambiguous
        assert_eq!(s.section("listening"), SectionState::Unavailable);
        assert_eq!(s.section("interfaces"), SectionState::Ok);
    }

    #[test]
    fn refuses_newer_schema() {
        let e = parse_snapshot(r#"{"schema_version": 99}"#).unwrap_err();
        assert!(matches!(e, LoadError::TooNew(99)));
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_snapshot("not json").is_err());
        assert!(parse_snapshot(r#"{"hello":1}"#).is_err());
    }

    #[test]
    fn listen_loopback_detection() {
        let e = |l: &str| ListenEntry {
            protocol: "tcp".into(),
            local: l.into(),
            state: "LISTEN".into(),
            process: None,
        };
        assert!(e("127.0.0.1:631").is_loopback());
        assert!(e("[::1]:631").is_loopback());
        assert!(!e("0.0.0.0:22").is_loopback());
        assert!(!e("*:5353").is_loopback());
        assert!(!e("[::]:22").is_loopback());
    }
}
