//! IPv4/IPv6 routes from `ip -j route show table all`, default gateways, and
//! the kernel's effective egress (`ip -j route get` for a documentation
//! address: a local FIB lookup that sends no packets).

use crate::model::{EffectiveRoutes, Egress, Gateway, Route, Routes, SectionState, SectionStatus};
use crate::process;
use serde::Deserialize;

const MAX_ROUTES: usize = 500;
/// TEST-NET-1 / IPv6 documentation addresses: routed like any global destination.
pub const PROBE_V4: &str = "192.0.2.1";
pub const PROBE_V6: &str = "2001:db8::1";

#[derive(Debug, Deserialize)]
struct IpRoute {
    dst: Option<String>,
    gateway: Option<String>,
    dev: Option<String>,
    protocol: Option<String>,
    metric: Option<u32>,
    table: Option<String>,
    prefsrc: Option<String>,
    #[serde(rename = "type")]
    rtype: Option<String>,
}

pub struct RouteData {
    pub routes: Routes,
    pub gateways: Vec<Gateway>,
    pub effective: EffectiveRoutes,
    pub status: SectionStatus,
}

pub fn collect() -> RouteData {
    let source = "ip -j -4/-6 route show table all; ip -j route get";
    let v4 = process::run_text("ip", &["-j", "-4", "route", "show", "table", "all"]);
    let v6 = process::run_text("ip", &["-j", "-6", "route", "show", "table", "all"]);
    let mut errors = Vec::new();
    let mut missing = false;
    let mut parse = |r: Result<String, process::RunError>, fam: &str| match r {
        Ok(t) => match parse_routes(&t) {
            Ok(v) => Some(v),
            Err(e) => {
                errors.push(format!("{fam}: {e}"));
                None
            }
        },
        Err(e) => {
            missing |= e.is_missing();
            errors.push(format!("{fam}: {e}"));
            None
        }
    };
    let r4 = parse(v4, "ipv4");
    // A kernel without IPv6 returns an error here; that's a fact, not a failure,
    // but we cannot tell the two apart reliably, so it is reported as partial.
    let r6 = parse(v6, "ipv6");
    let ok = r4.is_some() as u8 + r6.is_some() as u8;
    let routes = Routes {
        ipv4: r4.unwrap_or_default(),
        ipv6: r6.unwrap_or_default(),
    };
    let gateways = default_gateways(&routes);
    let effective = EffectiveRoutes {
        ipv4: route_get(&["-j", "-4", "route", "get", PROBE_V4]),
        ipv6: route_get(&["-j", "-6", "route", "get", PROBE_V6]),
    };
    let status = match ok {
        2 => SectionStatus::ok(source),
        1 => SectionStatus::with(SectionState::Partial, source, errors.join("; ")),
        _ if missing => SectionStatus::with(SectionState::Unavailable, source, errors.join("; ")),
        _ => SectionStatus::with(SectionState::Failed, source, errors.join("; ")),
    };
    RouteData {
        routes,
        gateways,
        effective,
        status,
    }
}

pub fn parse_routes(text: &str) -> Result<Vec<Route>, String> {
    let raw: Vec<IpRoute> =
        serde_json::from_str(text).map_err(|e| format!("unexpected ip JSON: {e}"))?;
    Ok(raw
        .into_iter()
        .filter(|r| {
            !matches!(
                r.rtype.as_deref(),
                Some("local") | Some("broadcast") | Some("multicast") | Some("anycast")
            ) && r.table.as_deref() != Some("local")
        })
        .filter_map(|r| {
            Some(Route {
                dst: r.dst?,
                gateway: r.gateway,
                dev: r.dev,
                protocol: r.protocol,
                metric: r.metric,
                table: r.table.filter(|t| t != "main"),
                prefsrc: r.prefsrc,
            })
        })
        .take(MAX_ROUTES)
        .collect())
}

pub fn default_gateways(routes: &Routes) -> Vec<Gateway> {
    let mut out = Vec::new();
    for (fam, list) in [("inet", &routes.ipv4), ("inet6", &routes.ipv6)] {
        for r in list.iter().filter(|r| r.dst == "default") {
            out.push(Gateway {
                family: fam.into(),
                address: r.gateway.clone(),
                dev: r.dev.clone(),
                metric: r.metric,
                table: r.table.clone(),
            });
        }
    }
    out
}

/// Lowest-metric IPv4 default gateway in the main table.
pub fn primary_v4_gateway(gws: &[Gateway]) -> Option<String> {
    gws.iter()
        .filter(|g| g.family == "inet" && g.table.is_none())
        .min_by_key(|g| g.metric.unwrap_or(0))
        .and_then(|g| g.address.clone().or_else(|| g.dev.clone()))
}

fn route_get(args: &[&str]) -> Option<Egress> {
    let text = process::run_text("ip", args).ok()?;
    parse_route_get(&text)
}

pub fn parse_route_get(text: &str) -> Option<Egress> {
    let v: Vec<IpRoute> = serde_json::from_str(text).ok()?;
    let r = v.into_iter().next()?;
    Some(Egress {
        dev: r.dev,
        gateway: r.gateway,
        prefsrc: r.prefsrc,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const ROUTE4: &str = r#"[
      {"dst":"default","gateway":"192.0.2.1","dev":"testeth0","protocol":"dhcp","prefsrc":"192.0.2.10","metric":100,"flags":[]},
      {"dst":"192.0.2.0/24","dev":"testeth0","protocol":"kernel","scope":"link","prefsrc":"192.0.2.10","metric":100,"flags":[]},
      {"type":"local","dst":"192.0.2.10","table":"local","dev":"testeth0","protocol":"kernel","scope":"host","prefsrc":"192.0.2.10","flags":[]},
      {"type":"broadcast","dst":"192.0.2.255","table":"local","dev":"testeth0","protocol":"kernel","scope":"link","prefsrc":"192.0.2.10","flags":[]},
      {"dst":"default","dev":"wg0","table":"51820","flags":[]}
    ]"#;

    #[test]
    fn parses_and_filters_routes() {
        let r = parse_routes(ROUTE4).unwrap();
        assert_eq!(r.len(), 3);
        let routes = Routes {
            ipv4: r,
            ipv6: vec![],
        };
        let gws = default_gateways(&routes);
        assert_eq!(gws.len(), 2);
        assert_eq!(gws[1].table.as_deref(), Some("51820"));
        assert_eq!(primary_v4_gateway(&gws).as_deref(), Some("192.0.2.1"));
    }

    #[test]
    fn parses_route_get() {
        let e = parse_route_get(
            r#"[{"dst":"192.0.2.1","gateway":"192.0.2.254","dev":"testeth0","prefsrc":"192.0.2.10","flags":[],"uid":1000,"cache":[]}]"#,
        )
        .unwrap();
        assert_eq!(e.dev.as_deref(), Some("testeth0"));
        assert!(parse_route_get("garbage").is_none());
    }
}
