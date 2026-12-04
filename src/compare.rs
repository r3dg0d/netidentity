//! Snapshot comparison.
//!
//! A section is compared only when it was collected in both snapshots; a
//! failed, unavailable or skipped section is listed under `not_compared`
//! instead of producing "everything removed". Interfaces are matched by
//! stable key (hardware bus id) so a rename is a rename, not remove + add.
//! IPv6 privacy-address rotation is counted, not reported as changes.

use crate::model::{Interface, PublicIpStatus, SectionState, Snapshot};
use crate::sanitize::{
    local_globals, redact_addr, redact_dns_server, RedactOpts, Reveal, REDACTED,
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub const COMPARE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    Address,
    Mac,
    Ssid,
    Hostname,
    PublicIp,
}

#[derive(Debug, Clone, Serialize)]
pub struct Change {
    pub category: String,
    /// added, removed, modified, renamed
    pub kind: String,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sensitivity: Option<Sensitivity>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NotCompared {
    pub section: String,
    pub before: String,
    pub after: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapRef {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub label: Option<String>,
    pub migrated_from: Option<u32>,
}

impl From<&Snapshot> for SnapRef {
    fn from(s: &Snapshot) -> Self {
        Self {
            id: s.id.clone(),
            created_at: s.created_at,
            label: s.label.clone(),
            migrated_from: s.migrated_from,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VpnSide {
    pub active: bool,
    pub tunnels: Vec<String>,
    pub ipv4_egress_dev: Option<String>,
    pub ipv6_egress_dev: Option<String>,
    /// None when the egress route was not collected.
    pub ipv4_via_tunnel: Option<bool>,
    pub ipv6_via_tunnel: Option<bool>,
    pub dns_servers: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VpnAssessment {
    pub before: VpnSide,
    pub after: VpnSide,
    /// changed, unchanged, not_comparable
    pub public_ip: String,
    pub dns_changed: Option<bool>,
    pub observations: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Comparison {
    pub schema_version: u32,
    pub kind: &'static str,
    pub before: SnapRef,
    pub after: SnapRef,
    pub changes: Vec<Change>,
    pub not_compared: Vec<NotCompared>,
    pub caveats: Vec<String>,
    pub ignored_temporary_ipv6_changes: usize,
    pub vpn: VpnAssessment,
    pub summary: BTreeMap<String, usize>,
    /// Global addresses of both snapshots, for DNS-server redaction.
    #[serde(skip)]
    pub local_globals: Vec<std::net::IpAddr>,
}

struct Ctx {
    changes: Vec<Change>,
}

impl Ctx {
    fn push(
        &mut self,
        cat: &str,
        kind: &str,
        subject: &str,
        before: Option<String>,
        after: Option<String>,
        sens: Option<Sensitivity>,
    ) {
        self.changes.push(Change {
            category: cat.into(),
            kind: kind.into(),
            subject: subject.into(),
            before,
            after,
            sensitivity: sens,
        });
    }
    fn scalar<T: PartialEq + std::fmt::Display>(
        &mut self,
        cat: &str,
        subject: &str,
        a: Option<T>,
        b: Option<T>,
        sens: Option<Sensitivity>,
    ) {
        if a != b {
            self.push(
                cat,
                "modified",
                subject,
                a.map(|v| v.to_string()),
                b.map(|v| v.to_string()),
                sens,
            );
        }
    }
    fn set(
        &mut self,
        cat: &str,
        subject: &str,
        a: impl IntoIterator<Item = String>,
        b: impl IntoIterator<Item = String>,
        sens: Option<Sensitivity>,
    ) {
        let a: BTreeSet<String> = a.into_iter().collect();
        let b: BTreeSet<String> = b.into_iter().collect();
        for x in a.difference(&b) {
            self.push(cat, "removed", subject, Some(x.clone()), None, sens);
        }
        for x in b.difference(&a) {
            self.push(cat, "added", subject, None, Some(x.clone()), sens);
        }
    }
}

fn section_gate(
    a: &Snapshot,
    b: &Snapshot,
    name: &str,
    nc: &mut Vec<NotCompared>,
    caveats: &mut Vec<String>,
) -> bool {
    let (sa, sb) = (a.section(name), b.section(name));
    if sa.comparable() && sb.comparable() {
        if sa == SectionState::Partial || sb == SectionState::Partial {
            caveats.push(format!(
                "{name}: partially collected (before: {}, after: {}); removals may be collection gaps",
                sa.as_str(),
                sb.as_str()
            ));
        }
        return true;
    }
    let why = |s: &Snapshot| {
        s.sections
            .get(name)
            .and_then(|x| x.error.clone())
            .unwrap_or_else(|| "no record".into())
    };
    let mut reasons = Vec::new();
    if !sa.comparable() {
        reasons.push(format!("before: {}", why(a)));
    }
    if !sb.comparable() {
        reasons.push(format!("after: {}", why(b)));
    }
    nc.push(NotCompared {
        section: name.into(),
        before: sa.as_str().into(),
        after: sb.as_str().into(),
        reason: reasons.join("; "),
    });
    false
}

fn stable_addrs(i: &Interface) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut stable = BTreeSet::new();
    let mut temp = BTreeSet::new();
    for a in &i.addresses {
        let s = format!("{}/{}", a.address, a.prefixlen);
        if a.temporary {
            temp.insert(s);
        } else {
            stable.insert(s);
        }
    }
    (stable, temp)
}

fn compare_interfaces(a: &[Interface], b: &[Interface], c: &mut Ctx) -> usize {
    let mut ignored = 0;
    let mut unmatched_b: Vec<&Interface> = b.iter().collect();
    let mut pairs = Vec::new();
    let mut unmatched_a = Vec::new();
    for ia in a {
        if let Some(pos) = unmatched_b.iter().position(|ib| ib.key == ia.key) {
            pairs.push((ia, unmatched_b.remove(pos)));
        } else {
            unmatched_a.push(ia);
        }
    }
    // Second pass: same name (e.g. legacy name-keyed snapshots vs device keys).
    let mut still_a = Vec::new();
    for ia in unmatched_a {
        if let Some(pos) = unmatched_b.iter().position(|ib| ib.name == ia.name) {
            pairs.push((ia, unmatched_b.remove(pos)));
        } else {
            still_a.push(ia);
        }
    }
    for ia in still_a {
        c.push(
            "interface",
            "removed",
            &ia.name,
            Some(ia.name.clone()),
            None,
            None,
        );
    }
    for ib in unmatched_b {
        c.push(
            "interface",
            "added",
            &ib.name,
            None,
            Some(ib.name.clone()),
            None,
        );
    }
    for (ia, ib) in pairs {
        let subj = ib.name.as_str();
        if ia.name != ib.name {
            c.push(
                "interface",
                "renamed",
                subj,
                Some(ia.name.clone()),
                Some(ib.name.clone()),
                None,
            );
        }
        c.scalar(
            "interface",
            &format!("{subj} operstate"),
            ia.operstate.clone(),
            ib.operstate.clone(),
            None,
        );
        c.scalar("interface", &format!("{subj} mtu"), ia.mtu, ib.mtu, None);
        {
            c.scalar(
                "mac",
                subj,
                ia.mac.clone(),
                ib.mac.clone(),
                Some(Sensitivity::Mac),
            );
        }
        if ia.mac_assign.is_some() && ib.mac_assign.is_some() {
            c.scalar(
                "mac",
                &format!("{subj} assignment"),
                ia.mac_assign.clone(),
                ib.mac_assign.clone(),
                None,
            );
        }
        let (sa, ta) = stable_addrs(ia);
        let (sb, tb) = stable_addrs(ib);
        c.set("address", subj, sa, sb, Some(Sensitivity::Address));
        ignored += ta.symmetric_difference(&tb).count();
    }
    ignored
}

fn egress_via_tunnel(s: &Snapshot, dev: Option<&String>) -> Option<bool> {
    let dev = dev?;
    Some(
        s.vpn.tunnels.contains(dev) || s.interfaces.iter().any(|i| &i.name == dev && i.is_vpn_like),
    )
}

fn vpn_side(s: &Snapshot) -> VpnSide {
    let routes_ok = s.section("routes").comparable();
    let v4 = s.effective_routes.ipv4.as_ref().and_then(|e| e.dev.clone());
    let v6 = s.effective_routes.ipv6.as_ref().and_then(|e| e.dev.clone());
    let mut dns: Vec<String> = s.dns.nameservers.clone();
    for l in &s.dns.per_link {
        dns.extend(l.servers.iter().map(|x| format!("{x} ({})", l.link)));
    }
    VpnSide {
        active: s.vpn.active,
        tunnels: s.vpn.tunnels.clone(),
        ipv4_via_tunnel: if routes_ok {
            egress_via_tunnel(s, v4.as_ref())
        } else {
            None
        },
        ipv6_via_tunnel: if routes_ok {
            egress_via_tunnel(s, v6.as_ref())
        } else {
            None
        },
        ipv4_egress_dev: v4,
        ipv6_egress_dev: v6,
        dns_servers: dns,
    }
}

fn assess_vpn(a: &Snapshot, b: &Snapshot, dns_ok: bool) -> VpnAssessment {
    let before = vpn_side(a);
    let after = vpn_side(b);
    let mut obs = Vec::new();
    let mut lim = vec![
        "Based on local routing and resolver state only; does not prove traffic actually leaves through the tunnel.".to_string(),
    ];
    if before.active != after.active {
        obs.push(format!(
            "VPN went from {} to {}",
            if before.active { "active" } else { "inactive" },
            if after.active { "active" } else { "inactive" }
        ));
    } else {
        obs.push(format!(
            "VPN state unchanged ({})",
            if after.active { "active" } else { "inactive" }
        ));
    }
    for (fam, bdev, adev, via) in [
        (
            "IPv4",
            &before.ipv4_egress_dev,
            &after.ipv4_egress_dev,
            after.ipv4_via_tunnel,
        ),
        (
            "IPv6",
            &before.ipv6_egress_dev,
            &after.ipv6_egress_dev,
            after.ipv6_via_tunnel,
        ),
    ] {
        if bdev != adev {
            obs.push(format!(
                "{fam} egress moved from {} to {}",
                bdev.as_deref().unwrap_or("(no route)"),
                adev.as_deref().unwrap_or("(no route)")
            ));
        }
        if after.active && via == Some(false) {
            obs.push(format!(
                "{fam} traffic would still leave via {} (not a tunnel) while a VPN is active",
                adev.as_deref().unwrap_or("?")
            ));
        }
        if via.is_none() {
            lim.push(format!(
                "{fam} egress route was not collected in the after snapshot"
            ));
        }
    }
    let dns_changed = if dns_ok {
        let changed = before.dns_servers != after.dns_servers;
        if before.active != after.active && !changed {
            obs.push("DNS servers did not change when VPN state changed; check that DNS is handled by the VPN".into());
        }
        Some(changed)
    } else {
        lim.push("DNS was not collected in both snapshots".into());
        None
    };
    let pa = &a.public_ip;
    let pb = &b.public_ip;
    let public_ip = if pa.status == PublicIpStatus::Verified
        && pb.status == PublicIpStatus::Verified
    {
        if pa.address == pb.address {
            if before.active != after.active {
                obs.push("Public IP did not change when VPN state changed".into());
            }
            "unchanged"
        } else {
            "changed"
        }
    } else {
        lim.push(
            "Public IP was not verified in both snapshots (opt-in: public_ip.enabled + --public-ip), so egress identity is not compared".into(),
        );
        "not_comparable"
    };
    VpnAssessment {
        before,
        after,
        public_ip: public_ip.into(),
        dns_changed,
        observations: obs,
        limitations: lim,
    }
}

pub fn compare(a: &Snapshot, b: &Snapshot) -> Comparison {
    let mut c = Ctx { changes: vec![] };
    let mut nc = Vec::new();
    let mut caveats = Vec::new();
    let mut ignored = 0;
    if a.migrated_from.is_some() || b.migrated_from.is_some() {
        caveats.push("one snapshot was migrated from netidentity 0.1; fields 0.1 did not record are not compared".into());
    }

    if section_gate(a, b, "hostname", &mut nc, &mut caveats) {
        c.scalar(
            "hostname",
            "hostname",
            a.hostname.clone(),
            b.hostname.clone(),
            Some(Sensitivity::Hostname),
        );
    }
    // Interfaces are compared only when fully collected on both sides: the
    // sysfs-only fallback (partial) has no addresses, so comparing it would
    // report every address as removed.
    let iface_partial = a.section("interfaces") == SectionState::Partial
        || b.section("interfaces") == SectionState::Partial;
    if iface_partial {
        nc.push(NotCompared {
            section: "interfaces".into(),
            before: a.section("interfaces").as_str().into(),
            after: b.section("interfaces").as_str().into(),
            reason: "interfaces only partially collected (addresses missing) in one snapshot"
                .into(),
        });
    } else if section_gate(a, b, "interfaces", &mut nc, &mut caveats) {
        ignored = compare_interfaces(&a.interfaces, &b.interfaces, &mut c);
        if a.migrated_from.is_none() && b.migrated_from.is_none() {
            c.scalar(
                "ipv6",
                "global IPv6 address present",
                Some(a.ipv6_enabled),
                Some(b.ipv6_enabled),
                None,
            );
        }
    }
    if section_gate(a, b, "routes", &mut nc, &mut caveats) {
        let gw = |s: &Snapshot| {
            s.default_gateways
                .iter()
                .map(|g| {
                    let mut x = format!("{} default", g.family);
                    if let Some(v) = &g.address {
                        x.push_str(&format!(" via {v}"));
                    }
                    if let Some(v) = &g.dev {
                        x.push_str(&format!(" dev {v}"));
                    }
                    if let Some(v) = &g.table {
                        x.push_str(&format!(" table {v}"));
                    }
                    x
                })
                .collect::<Vec<_>>()
        };
        c.set(
            "gateway",
            "default route",
            gw(a),
            gw(b),
            Some(Sensitivity::Address),
        );
        let rt = |s: &Snapshot| {
            s.routes
                .ipv4
                .iter()
                .chain(s.routes.ipv6.iter())
                .filter(|r| r.dst != "default")
                .map(|r| r.ident())
                .collect::<Vec<_>>()
        };
        c.set("route", "route", rt(a), rt(b), Some(Sensitivity::Address));
        if a.migrated_from.is_none() && b.migrated_from.is_none() {
            for (fam, ea, eb) in [
                ("ipv4", &a.effective_routes.ipv4, &b.effective_routes.ipv4),
                ("ipv6", &a.effective_routes.ipv6, &b.effective_routes.ipv6),
            ] {
                let d = |e: &Option<crate::model::Egress>| {
                    e.as_ref().map(|e| {
                        format!(
                            "dev {}{}",
                            e.dev.as_deref().unwrap_or("?"),
                            e.gateway
                                .as_deref()
                                .map(|g| format!(" via {g}"))
                                .unwrap_or_default()
                        )
                    })
                };
                c.scalar(
                    "egress",
                    &format!("{fam} egress"),
                    d(ea),
                    d(eb),
                    Some(Sensitivity::Address),
                );
            }
        }
    }
    let dns_ok = section_gate(a, b, "dns", &mut nc, &mut caveats);
    if dns_ok {
        c.set(
            "dns",
            "nameserver",
            a.dns.nameservers.clone(),
            b.dns.nameservers.clone(),
            None,
        );
        c.set(
            "dns",
            "search domain",
            a.dns.search.clone(),
            b.dns.search.clone(),
            None,
        );
        c.scalar(
            "dns",
            "systemd-resolved stub",
            Some(a.dns.stub_resolved),
            Some(b.dns.stub_resolved),
            None,
        );
        let pl = |s: &Snapshot| {
            s.dns
                .per_link
                .iter()
                .map(|l| format!("{}: {}", l.link, l.servers.join(" ")))
                .collect::<Vec<_>>()
        };
        c.set("dns", "per-link servers", pl(a), pl(b), None);
    }
    if section_gate(a, b, "vpn", &mut nc, &mut caveats) {
        c.scalar(
            "vpn",
            "active",
            Some(a.vpn.active),
            Some(b.vpn.active),
            None,
        );
        c.set(
            "vpn",
            "tunnel",
            a.vpn.tunnels.clone(),
            b.vpn.tunnels.clone(),
            None,
        );
        let st = |p: &Option<crate::model::ServiceProbe>| p.as_ref().map(|p| p.state.clone());
        c.scalar(
            "vpn",
            "mullvad",
            st(&a.vpn.mullvad),
            st(&b.vpn.mullvad),
            None,
        );
        c.scalar(
            "vpn",
            "tailscale",
            st(&a.vpn.tailscale),
            st(&b.vpn.tailscale),
            None,
        );
    }
    if section_gate(a, b, "listening", &mut nc, &mut caveats) {
        let l = |s: &Snapshot| {
            s.listening_ports
                .iter()
                .map(|p| format!("{} {}", p.protocol, p.local))
                .collect::<Vec<_>>()
        };
        c.set(
            "listening",
            "socket",
            l(a),
            l(b),
            Some(Sensitivity::Address),
        );
    }
    if section_gate(a, b, "wifi", &mut nc, &mut caveats) {
        c.scalar(
            "wifi",
            "ssid",
            a.wifi.ssid.clone(),
            b.wifi.ssid.clone(),
            Some(Sensitivity::Ssid),
        );
    }
    if section_gate(a, b, "mdns_upnp", &mut nc, &mut caveats) {
        c.scalar(
            "mdns_upnp",
            "mDNS port bound",
            Some(a.mdns_upnp.mdns_ports_listening),
            Some(b.mdns_upnp.mdns_ports_listening),
            None,
        );
        c.set(
            "mdns_upnp",
            "UPnP hint",
            a.mdns_upnp.upnp_hints.clone(),
            b.mdns_upnp.upnp_hints.clone(),
            None,
        );
    }
    if section_gate(a, b, "firewall", &mut nc, &mut caveats) {
        c.scalar(
            "firewall",
            "backend",
            a.firewall.backend.clone(),
            b.firewall.backend.clone(),
            None,
        );
        let pol = |s: &Snapshot| {
            s.firewall
                .summary
                .iter()
                .filter(|l| l.contains("policy") || l.starts_with("-P ") || l.starts_with("table "))
                .cloned()
                .collect::<Vec<_>>()
        };
        c.set("firewall", "table/policy", pol(a), pol(b), None);
    }
    let pub_ok = a.public_ip.status == PublicIpStatus::Verified
        && b.public_ip.status == PublicIpStatus::Verified;
    if pub_ok {
        c.scalar(
            "public_ip",
            "public IP",
            a.public_ip.address.clone(),
            b.public_ip.address.clone(),
            Some(Sensitivity::PublicIp),
        );
        if a.public_ip.asn.is_some() && b.public_ip.asn.is_some() {
            c.scalar(
                "public_ip",
                "ASN",
                a.public_ip.asn.clone(),
                b.public_ip.asn.clone(),
                Some(Sensitivity::PublicIp),
            );
        }
    } else {
        let d = |s: &Snapshot| {
            format!(
                "{:?}: {}",
                s.public_ip.status,
                s.public_ip.reason.clone().unwrap_or_default()
            )
            .to_lowercase()
        };
        nc.push(NotCompared {
            section: "public_ip".into(),
            before: a.section("public_ip").as_str().into(),
            after: b.section("public_ip").as_str().into(),
            reason: format!(
                "not verified in both snapshots (before {}; after {})",
                d(a),
                d(b)
            ),
        });
    }

    let mut summary = BTreeMap::new();
    for ch in &c.changes {
        *summary.entry(ch.category.clone()).or_insert(0) += 1;
    }
    Comparison {
        schema_version: COMPARE_SCHEMA_VERSION,
        kind: "netidentity.compare",
        before: a.into(),
        after: b.into(),
        vpn: assess_vpn(a, b, dns_ok),
        changes: c.changes,
        not_compared: nc,
        caveats,
        ignored_temporary_ipv6_changes: ignored,
        summary,
        local_globals: local_globals(a)
            .into_iter()
            .chain(local_globals(b))
            .collect(),
    }
}

fn red_val(v: &mut Option<String>, s: Sensitivity, o: &RedactOpts) {
    let Some(x) = v else { return };
    let show = match s {
        Sensitivity::Mac => o.shows(Reveal::Mac),
        Sensitivity::Ssid => o.shows(Reveal::Ssid),
        Sensitivity::Hostname => o.shows(Reveal::Hostname),
        Sensitivity::PublicIp => o.shows(Reveal::PublicIp),
        Sensitivity::Address => {
            *x = x
                .split(' ')
                .map(|w| redact_addr(w, o))
                .collect::<Vec<_>>()
                .join(" ");
            return;
        }
    };
    if !show {
        *x = REDACTED.into();
    }
}

pub fn redact_comparison(c: &Comparison, o: &RedactOpts) -> Comparison {
    let mut c = c.clone();
    for ch in &mut c.changes {
        if let Some(s) = ch.sensitivity {
            red_val(&mut ch.before, s, o);
            red_val(&mut ch.after, s, o);
        }
    }
    for ch in c.changes.iter_mut().filter(|ch| ch.category == "dns") {
        for v in [&mut ch.before, &mut ch.after].into_iter().flatten() {
            *v = v
                .split(' ')
                .map(|w| redact_dns_server(w, &c.local_globals, o))
                .collect::<Vec<_>>()
                .join(" ");
        }
    }
    let locals = c.local_globals.clone();
    for side in [&mut c.vpn.before, &mut c.vpn.after] {
        for d in &mut side.dns_servers {
            let (addr, rest) = d.split_once(' ').map_or((d.as_str(), ""), |(a, r)| (a, r));
            let r = redact_dns_server(addr, &locals, o);
            *d = if rest.is_empty() {
                r
            } else {
                format!("{r} {rest}")
            };
        }
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::interfaces::parse_ip_addr_json;
    use crate::collect::interfaces::tests::IP_ADDR_JSON;
    use crate::model::*;
    use std::path::Path;

    pub fn base() -> Snapshot {
        let mut s = parse_snapshot(crate::model::tests::LEGACY_V1).unwrap();
        s.migrated_from = None;
        for n in SECTIONS {
            s.sections.insert((*n).into(), SectionStatus::ok("test"));
        }
        s.interfaces = parse_ip_addr_json(IP_ADDR_JSON, Path::new("/nonexistent")).unwrap();
        s.vpn.tunnels = vec![];
        s.vpn.active = false;
        s.effective_routes.ipv4 = Some(Egress {
            dev: Some("testeth0".into()),
            gateway: Some("192.0.2.1".into()),
            prefsrc: None,
        });
        s
    }

    #[test]
    fn identical_snapshots_have_no_changes() {
        let a = base();
        let c = compare(&a, &a.clone());
        assert!(c.changes.is_empty(), "{:?}", c.changes);
    }

    #[test]
    fn failed_section_is_not_compared_not_removed() {
        let a = base();
        let mut b = base();
        b.interfaces.clear();
        b.sections.insert(
            "interfaces".into(),
            SectionStatus::with(SectionState::Failed, "ip", "timed out"),
        );
        b.listening_ports.clear();
        b.sections.insert(
            "listening".into(),
            SectionStatus::with(SectionState::Unavailable, "ss", "ss not found"),
        );
        let c = compare(&a, &b);
        assert!(!c.changes.iter().any(|x| x.category == "interface"));
        assert!(c
            .not_compared
            .iter()
            .any(|n| n.section == "interfaces" && n.reason.contains("timed out")));
        assert!(c.not_compared.iter().any(|n| n.section == "listening"));
        // sysfs-only fallback (partial, no addresses) is not compared either
        let mut b2 = base();
        for i in &mut b2.interfaces {
            i.addresses.clear();
        }
        b2.sections.insert(
            "interfaces".into(),
            SectionStatus::with(SectionState::Partial, "sysfs", "ip missing"),
        );
        let c = compare(&a, &b2);
        assert!(!c.changes.iter().any(|x| x.category == "address"));
        assert!(c.not_compared.iter().any(|n| n.section == "interfaces"));
    }

    #[test]
    fn rename_detected_by_stable_key() {
        let a = base();
        let mut b = base();
        let i = b
            .interfaces
            .iter_mut()
            .find(|i| i.name == "testeth0")
            .unwrap();
        i.name = "lan0".into(); // key stays name:testeth0 -> same hardware
        let c = compare(&a, &b);
        let r: Vec<_> = c.changes.iter().filter(|x| x.kind == "renamed").collect();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].before.as_deref(), Some("testeth0"));
        assert!(!c
            .changes
            .iter()
            .any(|x| x.kind == "removed" && x.category == "interface"));
    }

    #[test]
    fn temporary_ipv6_rotation_ignored() {
        let a = base();
        let mut b = base();
        let i = b
            .interfaces
            .iter_mut()
            .find(|i| i.name == "testeth0")
            .unwrap();
        for ad in &mut i.addresses {
            if ad.temporary {
                ad.address = "2001:db8::beef".into();
            }
        }
        let c = compare(&a, &b);
        assert!(c.changes.is_empty(), "{:?}", c.changes);
        assert_eq!(c.ignored_temporary_ipv6_changes, 2);
    }

    #[test]
    fn gateway_and_mac_changes_redacted() {
        let a = base();
        let mut b = base();
        b.interfaces
            .iter_mut()
            .find(|i| i.name == "testeth0")
            .unwrap()
            .mac = Some("02:00:00:00:00:02".into());
        b.default_gateways[0].address = Some("198.51.100.1".into());
        let c = compare(&a, &b);
        assert!(c.changes.iter().any(|x| x.category == "mac"));
        assert!(c.changes.iter().any(|x| x.category == "gateway"));
        let r = redact_comparison(&c, &RedactOpts::default());
        let t = serde_json::to_string(&r).unwrap();
        assert!(!t.contains("02:00:00:00:00:02") && !t.contains("198.51.100.1"));
        let full = serde_json::to_string(&redact_comparison(&c, &RedactOpts::all())).unwrap();
        assert!(full.contains("198.51.100.1"));
    }

    #[test]
    fn vpn_before_after() {
        let a = base();
        let mut b = base();
        b.vpn.active = true;
        b.vpn.tunnels = vec!["wg0".into()];
        b.effective_routes.ipv4 = Some(Egress {
            dev: Some("wg0".into()),
            gateway: None,
            prefsrc: None,
        });
        b.effective_routes.ipv6 = Some(Egress {
            dev: Some("testeth0".into()),
            gateway: None,
            prefsrc: None,
        });
        let c = compare(&a, &b);
        assert_eq!(c.vpn.after.ipv4_via_tunnel, Some(true));
        assert!(c
            .vpn
            .observations
            .iter()
            .any(|o| o.contains("IPv6 traffic would still leave via testeth0")));
        assert!(c
            .vpn
            .observations
            .iter()
            .any(|o| o.contains("DNS servers did not change")));
        assert_eq!(c.vpn.public_ip, "not_comparable");
        assert!(c.not_compared.iter().any(|n| n.section == "public_ip"));
    }

    #[test]
    fn public_ip_compared_only_when_verified() {
        let mut a = base();
        let mut b = base();
        for (s, ip) in [(&mut a, "198.51.100.4"), (&mut b, "203.0.113.9")] {
            s.public_ip.status = PublicIpStatus::Verified;
            s.public_ip.address = Some(ip.into());
        }
        let c = compare(&a, &b);
        assert!(c.changes.iter().any(|x| x.category == "public_ip"));
        assert_eq!(c.vpn.public_ip, "changed");
    }
}
