//! Collect network identity facts from the local system (read-only).

pub mod dns;
pub mod firewall;
pub mod hostname;
pub mod interfaces;
pub mod listening;
pub mod mdns_upnp;
pub mod public_ip;
pub mod routes;
pub mod vpn;
pub mod wifi;

use crate::config::PublicIpConfig;
use crate::model::*;
use crate::sanitize::Sanitizer;
use chrono::Utc;
use std::collections::BTreeMap;
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct CollectOpts {
    pub offline: bool,
    pub dry_run: bool,
    /// `--public-ip` given on the command line.
    pub public_ip_flag: bool,
    pub public_ip: PublicIpConfig,
    pub sysfs_root: PathBuf,
    pub resolv_conf: PathBuf,
    pub label: Option<String>,
}

impl CollectOpts {
    pub fn new(public_ip: PublicIpConfig) -> Self {
        Self {
            offline: false,
            dry_run: false,
            public_ip_flag: false,
            public_ip,
            sysfs_root: PathBuf::from("/sys"),
            resolv_conf: PathBuf::from("/etc/resolv.conf"),
            label: None,
        }
    }
}

/// Collect a full snapshot. Never fails: each section records its own status.
pub fn collect(opts: &CollectOpts, sanitizer: &Sanitizer) -> Snapshot {
    let mut sections = BTreeMap::new();
    let (hostname, s) = hostname::collect();
    sections.insert("hostname".into(), s);
    let (ifaces, s) = interfaces::collect(&opts.sysfs_root);
    sections.insert("interfaces".into(), s);
    let rd = routes::collect();
    sections.insert("routes".into(), rd.status);
    let (dns, s) = dns::collect(&opts.resolv_conf);
    sections.insert("dns".into(), s);
    let (vpn, s) = vpn::collect(&ifaces);
    sections.insert("vpn".into(), s);
    let (listening_ports, s) = listening::collect();
    let listening_ok = s.status.comparable();
    sections.insert("listening".into(), s);
    let (firewall, s) = firewall::collect();
    sections.insert("firewall".into(), s);
    let (wifi, s) = wifi::collect();
    sections.insert("wifi".into(), s);
    let (mdns_upnp, s) = mdns_upnp::collect(&listening_ports, listening_ok);
    sections.insert("mdns_upnp".into(), s);

    let public_ip = match public_ip::plan(
        &opts.public_ip,
        opts.public_ip_flag,
        opts.offline,
        opts.dry_run,
    ) {
        public_ip::Plan::Skip(reason) => {
            sections.insert(
                "public_ip".into(),
                SectionStatus::with(SectionState::Skipped, "opt-in public IP lookup", reason),
            );
            public_ip::not_checked(reason)
        }
        public_ip::Plan::Run => {
            let r = public_ip::lookup(&opts.public_ip);
            let src = opts.public_ip.endpoints.join(", ");
            let st = match r.status {
                PublicIpStatus::Verified => SectionStatus::ok(src),
                PublicIpStatus::Inconsistent => SectionStatus::with(
                    SectionState::Partial,
                    src,
                    r.reason.clone().unwrap_or_default(),
                ),
                _ => SectionStatus::with(
                    SectionState::Failed,
                    src,
                    r.reason.clone().unwrap_or_default(),
                ),
            };
            sections.insert("public_ip".into(), st);
            r
        }
    };

    let local_ips = ifaces
        .iter()
        .flat_map(|i| i.addresses.iter())
        .map(|a| format!("{}/{}", a.address, a.prefixlen))
        .collect();
    let ipv6_enabled = ifaces
        .iter()
        .flat_map(|i| i.addresses.iter())
        .any(|a| a.family == "inet6" && a.scope.as_deref() == Some("global"));
    let default_gateway = routes::primary_v4_gateway(&rd.gateways);

    let mut notes = vec![
        "Snapshots are stored unredacted with mode 0600; output and exports redact public IPs, global addresses, MACs, SSIDs and hostnames unless asked.".to_string(),
    ];
    if opts.offline {
        notes.push("Collected with --offline: no external contact.".into());
    }

    let mut snap = Snapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        id: Uuid::new_v4().to_string(),
        created_at: Utc::now(),
        tool_version: env!("CARGO_PKG_VERSION").into(),
        label: opts.label.clone(),
        migrated_from: None,
        offline: opts.offline,
        sections,
        hostname,
        interfaces: ifaces,
        local_ips,
        ipv6_enabled,
        routes: rd.routes,
        default_gateways: rd.gateways,
        default_gateway,
        effective_routes: rd.effective,
        public_ip,
        vpn,
        dns,
        listening_ports,
        firewall,
        wifi,
        mdns_upnp,
        notes,
    };
    sanitizer.scrub_free_text(&mut snap);
    snap
}

/// Cheap subset used by `watch` after a kernel event: interfaces, routes,
/// resolver config and VPN tunnels. Other fields keep their defaults and are
/// marked skipped so comparisons ignore them.
pub fn collect_light(opts: &CollectOpts) -> Snapshot {
    let mut sections = BTreeMap::new();
    let (ifaces, s) = interfaces::collect(&opts.sysfs_root);
    sections.insert("interfaces".into(), s);
    let rd = routes::collect();
    sections.insert("routes".into(), rd.status);
    let (dns, s) = dns::collect(&opts.resolv_conf);
    sections.insert("dns".into(), s);
    let mut vpn = Vpn::default();
    for i in ifaces.iter().filter(|i| i.is_vpn_like && i.is_up()) {
        vpn.tunnels.push(i.name.clone());
    }
    vpn.active = !vpn.tunnels.is_empty();
    sections.insert("vpn".into(), SectionStatus::ok("interfaces (tunnels only)"));
    for name in [
        "hostname",
        "listening",
        "firewall",
        "wifi",
        "mdns_upnp",
        "public_ip",
    ] {
        sections.insert(
            name.into(),
            SectionStatus::with(SectionState::Skipped, "watch", "not collected by watch"),
        );
    }
    let default_gateway = routes::primary_v4_gateway(&rd.gateways);
    Snapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        id: Uuid::new_v4().to_string(),
        created_at: Utc::now(),
        tool_version: env!("CARGO_PKG_VERSION").into(),
        label: None,
        migrated_from: None,
        offline: true,
        sections,
        hostname: None,
        local_ips: vec![],
        ipv6_enabled: false,
        interfaces: ifaces,
        routes: rd.routes,
        default_gateways: rd.gateways,
        default_gateway,
        effective_routes: rd.effective,
        public_ip: public_ip::not_checked("not collected by watch"),
        vpn,
        dns,
        listening_ports: vec![],
        firewall: Firewall::default(),
        wifi: Wifi::default(),
        mdns_upnp: MdnsUpnp::default(),
        notes: vec![],
    }
}
