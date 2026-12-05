//! Secret scrubbing for free-form text, and privacy redaction for anything
//! printed or exported.
//!
//! Snapshots on disk keep real values (they are the user's own 0600 records
//! and comparisons need them). Everything written to stdout or exported is
//! redacted by default: public IP / ASN, globally routable addresses, MAC
//! addresses, Wi-Fi SSIDs, the hostname and VPN client detail text.

use crate::model::{Address, Snapshot};
use regex::Regex;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::OnceLock;

pub const REDACTED: &str = "[redacted]";

fn secret_patterns() -> &'static [Regex] {
    static CELL: OnceLock<Vec<Regex>> = OnceLock::new();
    CELL.get_or_init(|| {
        vec![
            Regex::new(r"(?i)bearer\s+[a-z0-9\-._~+/]+=*").unwrap(),
            Regex::new(
                r"(?i)(api[_-]?key|token|secret|password|passwd|authorization)\s*[:=]\s*\S+.*",
            )
            .unwrap(),
            Regex::new(
                r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
            )
            .unwrap(),
            Regex::new(r"(?i)psk\s*[:=]\s*\S+").unwrap(),
        ]
    })
}

/// Secret scrubber for free-form strings (built-ins plus `redact_patterns`).
#[derive(Default)]
pub struct Sanitizer {
    extra: Vec<Regex>,
}

impl Sanitizer {
    pub fn new(patterns: &[String]) -> Self {
        Self {
            extra: patterns.iter().filter_map(|p| Regex::new(p).ok()).collect(),
        }
    }

    pub fn scrub(&self, input: &str) -> String {
        let mut out = input.to_string();
        for re in secret_patterns().iter().chain(self.extra.iter()) {
            out = re.replace_all(&out, "[REDACTED]").into_owned();
        }
        out
    }

    pub fn scrub_free_text(&self, s: &mut Snapshot) {
        for v in s.firewall.summary.iter_mut().chain(s.notes.iter_mut()) {
            *v = self.scrub(v);
        }
        for p in [&mut s.vpn.mullvad, &mut s.vpn.tailscale]
            .into_iter()
            .flatten()
        {
            if let Some(d) = &mut p.detail {
                *d = self.scrub(d);
            }
        }
        if let Some(r) = &mut s.public_ip.reason {
            *r = self.scrub(r);
        }
    }
}

/// What may be revealed. Everything is hidden by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum)]
pub enum Reveal {
    PublicIp,
    GlobalAddresses,
    Mac,
    Ssid,
    Hostname,
    VpnDetail,
}

#[derive(Debug, Clone, Default)]
pub struct RedactOpts {
    pub reveal: BTreeSet<Reveal>,
}

impl RedactOpts {
    pub fn all() -> Self {
        Self {
            reveal: [
                Reveal::PublicIp,
                Reveal::GlobalAddresses,
                Reveal::Mac,
                Reveal::Ssid,
                Reveal::Hostname,
                Reveal::VpnDetail,
            ]
            .into_iter()
            .collect(),
        }
    }
    pub fn shows(&self, r: Reveal) -> bool {
        self.reveal.contains(&r)
    }
    pub fn hidden_list(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        for (r, n) in [
            (Reveal::PublicIp, "public_ip"),
            (Reveal::GlobalAddresses, "global_addresses"),
            (Reveal::Mac, "mac"),
            (Reveal::Ssid, "ssid"),
            (Reveal::Hostname, "hostname"),
            (Reveal::VpnDetail, "vpn_detail"),
        ] {
            if !self.shows(r) {
                v.push(n);
            }
        }
        v
    }
}

/// Globally routable (i.e. could identify this network on the internet).
/// Private, loopback, link-local, CGNAT and ULA ranges are not.
pub fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_global(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80)
        }
    }
}

fn host_of(s: &str) -> Option<(IpAddr, String, String)> {
    // returns (ip, prefix, suffix) such that prefix+ip+suffix == s
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some((ip, String::new(), String::new()));
    }
    if let Some((h, rest)) = s.split_once('/') {
        if let Ok(ip) = h.parse::<IpAddr>() {
            return Some((ip, String::new(), format!("/{rest}")));
        }
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((h, tail)) = rest.split_once(']') {
            let h0 = h.split('%').next().unwrap_or(h);
            if let Ok(ip) = h0.parse::<IpAddr>() {
                return Some((ip, "[".into(), format!("]{tail}")));
            }
        }
    }
    if let Some((h, port)) = s.rsplit_once(':') {
        let h0 = h.split('%').next().unwrap_or(h);
        if let Ok(ip) = h0.parse::<IpAddr>() {
            return Some((ip, String::new(), format!(":{port}")));
        }
    }
    None
}

/// Globally routable addresses configured on this machine's interfaces.
pub fn local_globals(s: &Snapshot) -> Vec<IpAddr> {
    s.interfaces
        .iter()
        .flat_map(|i| i.addresses.iter())
        .filter_map(|a| a.address.parse::<IpAddr>().ok())
        .filter(|ip| is_global(*ip))
        .collect()
}

fn same_site(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x.octets()[..3] == y.octets()[..3],
        (IpAddr::V6(x), IpAddr::V6(y)) => x.segments()[..3] == y.segments()[..3],
        _ => false,
    }
}

/// DNS servers stay visible (which resolver is used is the point), except a
/// global address inside this machine's own public prefix (/24 IPv4, /48
/// IPv6), e.g. the home router's IPv6 address, which would reveal the prefix.
pub fn redact_dns_server(s: &str, locals: &[IpAddr], o: &RedactOpts) -> String {
    if o.shows(Reveal::GlobalAddresses) {
        return s.to_string();
    }
    match s.parse::<IpAddr>() {
        Ok(ip) if is_global(ip) && locals.iter().any(|l| same_site(*l, ip)) => {
            redact_addr(s, &RedactOpts::default())
        }
        _ => s.to_string(),
    }
}

/// Redact a string holding an address (optionally with /prefix or :port) if
/// the address is globally routable.
pub fn redact_addr(s: &str, opts: &RedactOpts) -> String {
    if opts.shows(Reveal::GlobalAddresses) {
        return s.to_string();
    }
    match host_of(s) {
        Some((ip, pre, suf)) if is_global(ip) => {
            let fam = if ip.is_ipv4() { "ipv4" } else { "ipv6" };
            format!("{pre}[redacted-{fam}]{suf}")
        }
        _ => s.to_string(),
    }
}

fn red_opt(v: &mut Option<String>, show: bool) {
    if !show && v.is_some() {
        *v = Some(REDACTED.into());
    }
}

fn red_addr_opt(v: &mut Option<String>, o: &RedactOpts) {
    if let Some(s) = v {
        *s = redact_addr(s, o);
    }
}

fn red_address(a: &mut Address, o: &RedactOpts) {
    a.address = redact_addr(&a.address, o);
}

/// Return a copy of the snapshot with sensitive values replaced.
pub fn redact_snapshot(s: &Snapshot, o: &RedactOpts) -> Snapshot {
    let locals = local_globals(s);
    let mut s = s.clone();
    red_opt(&mut s.hostname, o.shows(Reveal::Hostname));
    let show_mac = o.shows(Reveal::Mac);
    for i in &mut s.interfaces {
        red_opt(&mut i.mac, show_mac);
        red_opt(&mut i.permanent_mac, show_mac);
        if !show_mac {
            // altnames like enx<mac> embed the MAC
            i.altnames.retain(|a| !a.starts_with("enx"));
        }
        for a in &mut i.addresses {
            red_address(a, o);
        }
        for a in i.ipv4.iter_mut().chain(i.ipv6.iter_mut()) {
            *a = redact_addr(a, o);
        }
    }
    for a in &mut s.local_ips {
        *a = redact_addr(a, o);
    }
    for r in s.routes.ipv4.iter_mut().chain(s.routes.ipv6.iter_mut()) {
        r.dst = redact_addr(&r.dst, o);
        red_addr_opt(&mut r.gateway, o);
        red_addr_opt(&mut r.prefsrc, o);
    }
    for g in &mut s.default_gateways {
        red_addr_opt(&mut g.address, o);
    }
    red_addr_opt(&mut s.default_gateway, o);
    for e in [&mut s.effective_routes.ipv4, &mut s.effective_routes.ipv6]
        .into_iter()
        .flatten()
    {
        red_addr_opt(&mut e.gateway, o);
        red_addr_opt(&mut e.prefsrc, o);
    }
    for l in &mut s.listening_ports {
        l.local = redact_addr(&l.local, o);
    }
    if !o.shows(Reveal::PublicIp) {
        red_opt(&mut s.public_ip.address, false);
        red_opt(&mut s.public_ip.asn, false);
        red_opt(&mut s.public_ip.as_org, false);
        for e in &mut s.public_ip.endpoints {
            red_opt(&mut e.address, false);
        }
    }
    for d in s
        .dns
        .nameservers
        .iter_mut()
        .chain(s.dns.per_link.iter_mut().flat_map(|l| l.servers.iter_mut()))
    {
        *d = redact_dns_server(d, &locals, o);
    }
    red_opt(&mut s.wifi.ssid, o.shows(Reveal::Ssid));
    if !o.shows(Reveal::VpnDetail) {
        for p in [&mut s.vpn.mullvad, &mut s.vpn.tailscale]
            .into_iter()
            .flatten()
        {
            red_opt(&mut p.detail, false);
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_token() {
        let s = Sanitizer::default().scrub("Authorization: Bearer abcdef123456");
        assert!(s.contains("[REDACTED]") && !s.contains("abcdef"));
        assert_eq!(Sanitizer::default().scrub("eth0 up"), "eth0 up");
    }

    #[test]
    fn user_patterns() {
        let s = Sanitizer::new(&["corp-[0-9]+".into()]).scrub("relay corp-42 ok");
        assert_eq!(s, "relay [REDACTED] ok");
    }

    #[test]
    fn global_detection() {
        for g in ["198.51.100.4", "2001:db8::1", "8.8.8.8"] {
            assert!(is_global(g.parse().unwrap()), "{g}");
        }
        for l in [
            "10.0.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "fe80::1",
            "fd00::1",
            "::1",
            "127.0.0.1",
        ] {
            assert!(!is_global(l.parse().unwrap()), "{l}");
        }
    }

    #[test]
    fn address_forms() {
        let o = RedactOpts::default();
        assert_eq!(redact_addr("198.51.100.4/24", &o), "[redacted-ipv4]/24");
        assert_eq!(
            redact_addr("[2001:db8::1]:443", &o),
            "[[redacted-ipv6]]:443"
        );
        assert_eq!(redact_addr("198.51.100.4:22", &o), "[redacted-ipv4]:22");
        assert_eq!(redact_addr("10.0.0.1:22", &o), "10.0.0.1:22");
        assert_eq!(redact_addr("*:5353", &o), "*:5353");
        assert_eq!(redact_addr("default", &o), "default");
        assert_eq!(
            redact_addr("198.51.100.4", &RedactOpts::all()),
            "198.51.100.4"
        );
    }

    #[test]
    fn dns_in_own_prefix_redacted() {
        let locals = vec!["2001:db8:1:2::10".parse().unwrap()];
        let o = RedactOpts::default();
        assert_eq!(
            redact_dns_server("2001:db8:1:9::1", &locals, &o),
            "[redacted-ipv6]"
        );
        assert_eq!(
            redact_dns_server("2001:db8:99::53", &locals, &o),
            "2001:db8:99::53"
        );
        assert_eq!(redact_dns_server("192.168.1.1", &locals, &o), "192.168.1.1");
    }

    #[test]
    fn snapshot_redaction() {
        let mut s = crate::model::parse_snapshot(crate::model::tests::LEGACY_V1).unwrap();
        s.wifi.ssid = Some("ExampleNet".into());
        s.public_ip.address = Some("198.51.100.4".into());
        let r = redact_snapshot(&s, &RedactOpts::default());
        let text = serde_json::to_string(&r).unwrap();
        for secret in [
            "02:00:00:00:00:01",
            "ExampleNet",
            "198.51.100.4",
            "host.example.com",
            "192.0.2.10",
        ] {
            assert!(!text.contains(secret), "{secret} leaked");
        }
        let full = redact_snapshot(&s, &RedactOpts::all());
        assert_eq!(full.wifi.ssid.as_deref(), Some("ExampleNet"));
    }
}
