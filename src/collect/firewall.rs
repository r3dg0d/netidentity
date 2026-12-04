//! Firewall summary from nftables (or iptables) when readable by this user.

use crate::model::{Firewall, SectionState, SectionStatus};
use crate::process::{self, RunError};

pub fn collect() -> (Firewall, SectionStatus) {
    let mut st = Firewall::default();
    let nft = if process::command_exists("nft") {
        st.backend = Some("nftables".into());
        match process::run_text("nft", &["list", "ruleset"]) {
            Ok(text) => {
                st.readable = true;
                summarise_nft(&text, &mut st.summary);
                return (st, SectionStatus::ok("nft list ruleset"));
            }
            Err(e) => Some(e),
        }
    } else {
        None
    };
    if process::command_exists("iptables") {
        st.backend.get_or_insert_with(|| "iptables".into());
        match process::run_text("iptables", &["-S"]) {
            Ok(text) => {
                st.readable = true;
                st.summary
                    .push(format!("iptables -S lines: {}", text.lines().count()));
                st.summary.extend(
                    text.lines()
                        .filter(|l| l.starts_with("-P "))
                        .map(String::from),
                );
                return (st, SectionStatus::ok("iptables -S"));
            }
            Err(e) => return (st, unreadable(nft, Some(e))),
        }
    }
    match nft {
        Some(e) => (st, unreadable(Some(e), None)),
        None => (
            st,
            SectionStatus::with(
                SectionState::Unavailable,
                "nft; iptables",
                "neither nft nor iptables found on PATH",
            ),
        ),
    }
}

fn unreadable(nft: Option<RunError>, ipt: Option<RunError>) -> SectionStatus {
    let mut msg = Vec::new();
    if let Some(e) = nft {
        msg.push(format!("nft: {e}"));
    }
    if let Some(e) = ipt {
        msg.push(format!("iptables: {e}"));
    }
    SectionStatus::with(
        SectionState::Failed,
        "nft list ruleset; iptables -S",
        format!(
            "ruleset not readable (usually needs root): {}",
            msg.join("; ")
        ),
    )
}

pub fn summarise_nft(text: &str, out: &mut Vec<String>) {
    out.push(format!("nft ruleset lines: {}", text.lines().count()));
    out.extend(
        text.lines()
            .map(str::trim)
            .filter(|t| {
                t.starts_with("table ") || t.starts_with("chain ") || t.contains(" policy ")
            })
            .take(40)
            .map(String::from),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nft_summary() {
        let mut v = vec![];
        summarise_nft(
            "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n",
            &mut v,
        );
        assert_eq!(v.len(), 4);
    }
}
