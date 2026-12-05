//! Opt-in public IP / ASN lookup.
//!
//! Contacting an echo service tells its operator this machine's public
//! address, so nothing here runs unless the config enables it AND the user
//! passes `--public-ip`, and never under `--offline` or `--dry-run`. Requests
//! go through `curl` restricted to HTTPS, with a timeout and output cap.

use crate::config::PublicIpConfig;
use crate::model::{EndpointResult, PublicIp, PublicIpStatus};
use crate::process;
use chrono::Utc;
use std::net::IpAddr;
use std::time::Duration;

/// Why a lookup is (not) performed. Order matters: the first blocker wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    Run,
    Skip(&'static str),
}

pub fn plan(cfg: &PublicIpConfig, flag: bool, offline: bool, dry_run: bool) -> Plan {
    if offline {
        Plan::Skip("offline: --offline given")
    } else if dry_run {
        Plan::Skip("dry-run: no external contact")
    } else if !cfg.enabled {
        Plan::Skip("disabled: set public_ip.enabled=true in config and pass --public-ip")
    } else if !flag {
        Plan::Skip("not requested: pass --public-ip for this run")
    } else {
        Plan::Run
    }
}

pub fn not_checked(reason: &str) -> PublicIp {
    PublicIp {
        status: PublicIpStatus::NotChecked,
        reason: Some(reason.into()),
        ..Default::default()
    }
}

fn curl(url: &str, timeout: u64) -> Result<String, String> {
    let t = timeout.to_string();
    let out = process::run_output(
        "curl",
        &[
            "--proto",
            "=https",
            "--tlsv1.2",
            "-fsS",
            "--max-time",
            &t,
            "--max-redirs",
            "0",
            "-H",
            "Accept: text/plain",
            url,
        ],
        Duration::from_secs(timeout + 2),
        4096,
    )
    .map_err(|e| format!("curl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "curl exited {}: {}",
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr)
                .trim()
                .chars()
                .take(200)
                .collect::<String>()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn lookup(cfg: &PublicIpConfig) -> PublicIp {
    let mut endpoints = Vec::new();
    for ep in &cfg.endpoints {
        let r = curl(ep, cfg.timeout_secs).and_then(|body| {
            body.parse::<IpAddr>()
                .map(|ip| ip.to_string())
                .map_err(|_| "response was not an IP address".to_string())
        });
        endpoints.push(match r {
            Ok(ip) => EndpointResult {
                endpoint: ep.clone(),
                ok: true,
                address: Some(ip),
                error: None,
            },
            Err(e) => EndpointResult {
                endpoint: ep.clone(),
                ok: false,
                address: None,
                error: Some(e),
            },
        });
    }
    let mut res = evaluate(endpoints);
    res.checked_at = Some(Utc::now());
    if res.status == PublicIpStatus::Verified && cfg.asn_lookup {
        let ip = res.address.clone().unwrap_or_default();
        let url = cfg.asn_endpoint.replace("{ip}", &ip);
        match curl(&url, cfg.timeout_secs) {
            Ok(body) => {
                let (asn, org) = parse_asn(&body);
                res.asn = asn;
                res.as_org = org;
            }
            Err(e) => res.reason = Some(format!("ASN lookup failed: {e}")),
        }
    }
    res
}

/// Combine endpoint answers. Unanimous answers are verified; any
/// disagreement is inconsistent; no answer at all is failed.
pub fn evaluate(endpoints: Vec<EndpointResult>) -> PublicIp {
    let mut addrs: Vec<&String> = endpoints
        .iter()
        .filter_map(|e| e.address.as_ref())
        .collect();
    addrs.sort();
    addrs.dedup();
    let (status, address, reason) = match addrs.len() {
        0 => (
            PublicIpStatus::Failed,
            None,
            Some("no endpoint returned an address".to_string()),
        ),
        1 => {
            let n = endpoints.iter().filter(|e| e.ok).count();
            (
                PublicIpStatus::Verified,
                Some(addrs[0].clone()),
                Some(format!("{n} of {} endpoint(s) agreed", endpoints.len())),
            )
        }
        _ => (
            PublicIpStatus::Inconsistent,
            None,
            Some(
                "endpoints returned different addresses (load-balanced egress or interception)"
                    .into(),
            ),
        ),
    };
    PublicIp {
        status,
        reason,
        address,
        endpoints,
        ..Default::default()
    }
}

/// `AS64496 Example Networks` -> ("AS64496", "Example Networks").
pub fn parse_asn(body: &str) -> (Option<String>, Option<String>) {
    let clean: String = body
        .lines()
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    let clean = clean.trim();
    if clean.is_empty() {
        return (None, None);
    }
    match clean.split_once(' ') {
        Some((a, org)) if a.starts_with("AS") && a[2..].chars().all(|c| c.is_ascii_digit()) => {
            (Some(a.to_string()), Some(org.trim().to_string()))
        }
        _ if clean.starts_with("AS") && clean[2..].chars().all(|c| c.is_ascii_digit()) => {
            (Some(clean.to_string()), None)
        }
        _ => (None, Some(clean.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(addr: Option<&str>) -> EndpointResult {
        EndpointResult {
            endpoint: "https://example.com".into(),
            ok: addr.is_some(),
            address: addr.map(String::from),
            error: addr.is_none().then(|| "x".into()),
        }
    }

    #[test]
    fn plan_is_opt_in() {
        let mut cfg = PublicIpConfig::default();
        assert!(
            matches!(plan(&cfg, true, false, false), Plan::Skip(r) if r.starts_with("disabled"))
        );
        cfg.enabled = true;
        assert!(
            matches!(plan(&cfg, false, false, false), Plan::Skip(r) if r.starts_with("not requested"))
        );
        assert!(matches!(plan(&cfg, true, true, false), Plan::Skip(r) if r.starts_with("offline")));
        assert!(matches!(plan(&cfg, true, false, true), Plan::Skip(r) if r.starts_with("dry-run")));
        assert_eq!(plan(&cfg, true, false, false), Plan::Run);
    }

    #[test]
    fn evaluation() {
        let v = evaluate(vec![ep(Some("198.51.100.4")), ep(Some("198.51.100.4"))]);
        assert_eq!(v.status, PublicIpStatus::Verified);
        let v = evaluate(vec![ep(Some("198.51.100.4")), ep(None)]);
        assert_eq!(v.status, PublicIpStatus::Verified);
        let v = evaluate(vec![ep(Some("198.51.100.4")), ep(Some("198.51.100.5"))]);
        assert_eq!(v.status, PublicIpStatus::Inconsistent);
        assert!(v.address.is_none());
        let v = evaluate(vec![ep(None)]);
        assert_eq!(v.status, PublicIpStatus::Failed);
    }

    #[test]
    fn asn_parsing() {
        assert_eq!(
            parse_asn("AS64496 Example Networks\n"),
            (Some("AS64496".into()), Some("Example Networks".into()))
        );
        assert_eq!(parse_asn("AS64496"), (Some("AS64496".into()), None));
        assert_eq!(parse_asn("whatever"), (None, Some("whatever".into())));
    }
}
