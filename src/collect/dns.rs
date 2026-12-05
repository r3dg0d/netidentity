//! Resolver configuration: /etc/resolv.conf plus per-link servers from
//! `resolvectl dns` when systemd-resolved is in use.

use crate::model::{Dns, LinkDns, SectionState, SectionStatus};
use crate::process;
use std::path::Path;

/// `--no-ask-password`: a missing privilege must never raise a polkit dialog.
pub const RESOLVECTL_ARGS: &[&str] = &["--no-ask-password", "dns"];

pub fn collect(resolv_conf: &Path) -> (Dns, SectionStatus) {
    let mut st = Dns::default();
    let text = match std::fs::read_to_string(resolv_conf) {
        Ok(t) => t,
        Err(e) => {
            let state = if e.kind() == std::io::ErrorKind::NotFound {
                SectionState::Unavailable
            } else {
                SectionState::Failed
            };
            return (
                st,
                SectionStatus::with(state, resolv_conf.display().to_string(), e.to_string()),
            );
        }
    };
    parse_resolv_conf(&text, &mut st);
    let mut status = SectionStatus::ok(resolv_conf.display().to_string());
    if st.stub_resolved {
        match process::run_text("resolvectl", RESOLVECTL_ARGS) {
            Ok(t) => {
                st.per_link = parse_resolvectl_dns(&t);
                status.source.push_str("; resolvectl dns");
            }
            Err(e) => {
                status = SectionStatus::with(
                    SectionState::Partial,
                    format!("{}; resolvectl dns", resolv_conf.display()),
                    format!(
                        "systemd-resolved stub in use but upstream servers unknown: resolvectl {e}"
                    ),
                );
            }
        }
    }
    (st, status)
}

pub fn parse_resolv_conf(text: &str, st: &mut Dns) {
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('#') || t.starts_with(';') {
            if t.to_lowercase().contains("systemd-resolved") {
                st.stub_resolved = true;
            }
            continue;
        }
        let mut p = t.split_whitespace();
        match p.next() {
            Some("nameserver") => {
                if let Some(ns) = p.next() {
                    if ns == "127.0.0.53" || ns == "127.0.0.54" {
                        st.stub_resolved = true;
                    }
                    st.nameservers.push(ns.to_string());
                }
            }
            Some("search") | Some("domain") => st.search.extend(p.map(|s| s.to_string())),
            _ => {}
        }
    }
}

/// `Global: a b` / `Link 2 (eth0): a b` lines.
pub fn parse_resolvectl_dns(text: &str) -> Vec<LinkDns> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((head, rest)) = line
            .split_once(": ")
            .or_else(|| line.strip_suffix(':').map(|h| (h, "")))
        else {
            continue;
        };
        let link = if head.trim() == "Global" {
            "global".to_string()
        } else if let (Some(a), Some(b)) = (head.find('('), head.rfind(')')) {
            head[a + 1..b].to_string()
        } else {
            continue;
        };
        let servers: Vec<String> = rest.split_whitespace().map(|s| s.to_string()).collect();
        if !servers.is_empty() {
            out.push(LinkDns { link, servers });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_resolv_conf() {
        let mut st = Dns::default();
        parse_resolv_conf(
            "# managed by systemd-resolved\nnameserver 127.0.0.53\nsearch example.com\n",
            &mut st,
        );
        assert!(st.stub_resolved);
        assert_eq!(st.nameservers, vec!["127.0.0.53"]);
        assert_eq!(st.search, vec!["example.com"]);
    }

    #[test]
    fn parses_resolvectl() {
        let v = parse_resolvectl_dns(
            "Global: 192.0.2.53\nLink 2 (testeth0): 192.0.2.1 2001:db8::53\nLink 3 (wg0):\n",
        );
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].link, "testeth0");
        assert_eq!(v[1].servers.len(), 2);
    }

    #[test]
    fn resolvectl_never_asks_for_password() {
        assert!(RESOLVECTL_ARGS.contains(&"--no-ask-password"));
    }

    #[test]
    fn missing_file_is_unavailable() {
        let (_, s) = collect(Path::new("/nonexistent/resolv.conf"));
        assert_eq!(s.status, SectionState::Unavailable);
    }
}
