use crate::commands::Ctx;
use crate::model::PublicIpStatus;
use crate::output::print_json;
use crate::report::{self, Severity, Status};
use anyhow::Result;
use chrono::Utc;

/// Exits 0 whenever a report was produced (opsec-check treats a non-zero exit
/// as "report unavailable"); attention items are in the findings.
pub fn run(ctx: &mut Ctx, spec: Option<&str>) -> Result<i32> {
    let started = Utc::now();
    let (snap, source) = match spec {
        Some(s) => {
            let snap = ctx.resolve(s)?;
            let id = snap.id.clone();
            (snap, id)
        }
        None => (ctx.collect_live(None), "live".to_string()),
    };
    let r = report::build(&snap, &ctx.redact, started, source, vec![]);
    if ctx.out.json {
        print_json(ctx.out, &r)?;
        return Ok(0);
    }
    if ctx.out.quiet {
        return Ok(0);
    }
    println!(
        "netidentity {} report — {} ({})",
        r.version, r.source, r.state
    );
    super::snapshot::print_human(&r.snapshot);
    println!();
    for f in &r.findings {
        let sev = match f.severity {
            Severity::Informational => "info",
            Severity::AttentionRecommended => "ATTN",
            Severity::ConfigurationIssue => "CONF",
        };
        let st = match f.status {
            Status::Observed => "",
            Status::Unavailable => " [unavailable]",
            Status::Unverified => " [unverified]",
        };
        println!("[{sev}] {}{st}", f.title);
        for e in &f.evidence {
            println!("       {}: {}", e.source, e.observation);
        }
        if let Some(l) = &f.limitation {
            println!("       note: {l}");
        }
    }
    if snap.public_ip.status == PublicIpStatus::NotChecked {
        println!(
            "\nPublic IP not checked (opt-in). Redacted: {}",
            r.redaction.hidden.join(", ")
        );
    }
    Ok(0)
}
