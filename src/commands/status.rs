//! `netidentity status --json`: one document with everything a desktop
//! widget needs. Collects live (no external contact unless the public-IP
//! opt-in is active), never writes.

use crate::commands::Ctx;
use crate::compare::{self, redact_comparison};
use crate::model::PublicIpStatus;
use crate::output::print_json;
use crate::sanitize::{redact_snapshot, Reveal, REDACTED};
use anyhow::Result;
use serde_json::json;

pub const STATUS_SCHEMA_VERSION: u32 = 1;

pub fn build(ctx: &mut Ctx, history: usize) -> Result<serde_json::Value> {
    let live = ctx.collect_live(None);
    let store = ctx.store()?.clone();
    let (list, errors) = store.list_snapshots();
    let latest = list.last().map(|(_, s)| s.clone());
    let red = redact_snapshot(&live, &ctx.redact);

    // Public IP: live result if this run looked it up, else the newest saved
    // snapshot with a verified address, labelled with its age.
    let public_ip = if live.public_ip.status != PublicIpStatus::NotChecked {
        json!({"source": "live", "status": live.public_ip.status, "address": red.public_ip.address,
               "asn": red.public_ip.asn, "as_org": red.public_ip.as_org,
               "checked_at": live.public_ip.checked_at, "reason": live.public_ip.reason})
    } else if let Some((m, s)) = list
        .iter()
        .rev()
        .find(|(_, s)| s.public_ip.status == PublicIpStatus::Verified)
    {
        let show = ctx.redact.shows(Reveal::PublicIp);
        let r = |v: &Option<String>| {
            if show {
                v.clone()
            } else {
                v.as_ref().map(|_| REDACTED.to_string())
            }
        };
        json!({"source": "snapshot", "snapshot_id": m.id, "status": "verified",
               "address": r(&s.public_ip.address), "asn": r(&s.public_ip.asn), "as_org": r(&s.public_ip.as_org),
               "checked_at": s.public_ip.checked_at.unwrap_or(s.created_at),
               "reason": "from a saved snapshot; may be stale", "live_status": "not_checked",
               "live_reason": live.public_ip.reason})
    } else {
        json!({"source": "live", "status": "not_checked", "address": null, "reason": live.public_ip.reason})
    };

    let interfaces: Vec<_> = red
        .interfaces
        .iter()
        .map(|i| {
            json!({
                "name": i.name, "key": i.key, "operstate": i.operstate, "up": i.is_up(),
                "loopback": i.is_loopback, "tunnel": i.is_vpn_like, "kind": i.kind,
                "link_type": i.link_type, "mac": i.mac, "mac_assign": i.mac_assign,
                "mtu": i.mtu,
                "addresses": i.addresses.iter().map(|a| json!({
                    "family": a.family, "address": a.address, "prefixlen": a.prefixlen,
                    "scope": a.scope, "temporary": a.temporary,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    let non_loop = live
        .listening_ports
        .iter()
        .filter(|l| !l.is_loopback())
        .count();
    let tcp = live
        .listening_ports
        .iter()
        .filter(|l| l.protocol.starts_with("tcp"))
        .count();
    let recent = match &latest {
        Some(prev) => {
            let c = redact_comparison(&compare::compare(prev, &live), &ctx.redact);
            json!({"since_snapshot": prev.id, "since": prev.created_at, "changes": c.changes,
                   "not_compared": c.not_compared, "ignored_temporary_ipv6_changes": c.ignored_temporary_ipv6_changes})
        }
        None => json!({"since_snapshot": null, "changes": [], "not_compared": [],
                       "note": "no saved snapshot to compare against"}),
    };
    let events = store
        .load_events()
        .map(|l| {
            let n = l.events.len();
            l.events
                .into_iter()
                .skip(n.saturating_sub(20))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let (baselines, _) = store.list_baselines();

    Ok(json!({
        "schema_version": STATUS_SCHEMA_VERSION,
        "kind": "netidentity.status",
        "tool_version": env!("CARGO_PKG_VERSION"),
        "generated_at": live.created_at,
        "offline": live.offline,
        "redacted": ctx.redact.hidden_list(),
        "sections": live.sections,
        "hostname": red.hostname,
        "interfaces": interfaces,
        "local_addresses": red.local_ips,
        "gateway": {
            "ipv4": red.default_gateway,
            "defaults": red.default_gateways,
            "egress": red.effective_routes,
        },
        "public_ip": public_ip,
        "vpn": {
            "active": live.vpn.active,
            "tunnels": live.vpn.tunnels,
            "mullvad": live.vpn.mullvad.as_ref().map(|m| &m.state),
            "tailscale": live.vpn.tailscale.as_ref().map(|m| &m.state),
        },
        "dns": {
            "nameservers": red.dns.nameservers,
            "stub_resolved": live.dns.stub_resolved,
            "per_link": red.dns.per_link,
            "search_domains": live.dns.search.len(),
        },
        "listening": {
            "total": live.listening_ports.len(),
            "non_loopback": non_loop,
            "tcp": tcp,
            "udp": live.listening_ports.len() - tcp,
            "mdns": live.mdns_upnp.mdns_ports_listening,
            "upnp_hints": live.mdns_upnp.upnp_hints,
        },
        "wifi": {"connected": live.wifi.ssid.is_some(), "ssid": red.wifi.ssid, "device": live.wifi.device},
        "history": {
            "count": list.len(),
            "recent": list.iter().rev().take(history).map(|(m, s)| json!({
                "id": m.id, "created_at": m.created_at, "label": m.label, "vpn_active": s.vpn.active,
            })).collect::<Vec<_>>(),
            "baselines": baselines.iter().filter_map(|(_, s)| s.label.clone()).collect::<Vec<_>>(),
            "unreadable": errors.len(),
        },
        "recent_changes": recent,
        "recent_events": events,
    }))
}

pub fn run(ctx: &mut Ctx, history: usize) -> Result<i32> {
    let doc = build(ctx, history)?;
    if ctx.out.json {
        print_json(ctx.out, &doc)?;
    } else if !ctx.out.quiet {
        println!(
            "vpn: {}  interfaces: {}  public ip: {}",
            if doc["vpn"]["active"].as_bool() == Some(true) {
                "active"
            } else {
                "not detected"
            },
            doc["interfaces"].as_array().map_or(0, |a| a.len()),
            doc["public_ip"]["status"].as_str().unwrap_or("?")
        );
        println!(
            "gateway: {}",
            doc["gateway"]["ipv4"].as_str().unwrap_or("(none)")
        );
        println!(
            "listening: {} ({} beyond loopback)",
            doc["listening"]["total"], doc["listening"]["non_loopback"]
        );
        println!(
            "snapshots: {}  changes since latest: {}",
            doc["history"]["count"],
            doc["recent_changes"]["changes"]
                .as_array()
                .map_or(0, |a| a.len())
        );
        println!("(use --json for the full document)");
    }
    Ok(0)
}
