use crate::commands::Ctx;
use crate::model::Snapshot;
use crate::output::{self, print_json};
use crate::sanitize::redact_snapshot;
use anyhow::Result;

pub fn run(ctx: &mut Ctx, no_save: bool, label: Option<String>) -> Result<i32> {
    let snap = ctx.collect_live(label);
    let mut saved = None;
    if no_save || ctx.cli.dry_run {
        if ctx.cli.dry_run {
            output::human(ctx.out, "dry-run: snapshot not written");
        }
    } else {
        let (path, pruned) = ctx.save(&snap)?;
        tracing::info!(path = %path.display(), pruned, "saved snapshot");
        saved = Some(path);
    }
    let shown = redact_snapshot(&snap, &ctx.redact);
    if ctx.out.json {
        print_json(ctx.out, &shown)?;
    } else if !ctx.out.quiet {
        print_human(&shown);
        if let Some(p) = saved {
            println!("  saved:      {}", p.display());
        }
    }
    Ok(0)
}

pub fn print_human(s: &Snapshot) {
    println!(
        "snapshot {}{}",
        s.id,
        s.label
            .as_deref()
            .map(|l| format!(" ({l})"))
            .unwrap_or_default()
    );
    println!("  created:    {}", s.created_at);
    println!(
        "  hostname:   {}",
        s.hostname.as_deref().unwrap_or("(unknown)")
    );
    println!("  interfaces: {}", s.interfaces.len());
    for i in &s.interfaces {
        let addrs: Vec<String> = i
            .addresses
            .iter()
            .filter(|a| !a.temporary)
            .map(|a| format!("{}/{}", a.address, a.prefixlen))
            .collect();
        println!(
            "    {:<14} {:<8} {}{}",
            i.name,
            i.operstate.as_deref().unwrap_or("?"),
            addrs.join(" "),
            if i.is_vpn_like { "  [tunnel]" } else { "" }
        );
    }
    println!(
        "  gateway:    {}",
        s.default_gateway.as_deref().unwrap_or("(none)")
    );
    if let Some(e) = &s.effective_routes.ipv4 {
        println!("  egress v4:  dev {}", e.dev.as_deref().unwrap_or("?"));
    }
    if let Some(e) = &s.effective_routes.ipv6 {
        println!("  egress v6:  dev {}", e.dev.as_deref().unwrap_or("?"));
    }
    println!(
        "  vpn:        {}{}",
        if s.vpn.active {
            "active"
        } else {
            "not detected"
        },
        if s.vpn.tunnels.is_empty() {
            String::new()
        } else {
            format!(" ({})", s.vpn.tunnels.join(", "))
        }
    );
    println!("  dns:        {}", s.dns.nameservers.join(", "));
    println!(
        "  public ip:  {:?}{}{}",
        s.public_ip.status,
        s.public_ip
            .address
            .as_deref()
            .map(|a| format!(" {a}"))
            .unwrap_or_default(),
        s.public_ip
            .reason
            .as_deref()
            .map(|r| format!(" — {r}"))
            .unwrap_or_default()
    );
    if let Some(ssid) = &s.wifi.ssid {
        println!("  wifi:       {ssid}");
    }
    let bad: Vec<String> = s
        .sections
        .iter()
        .filter(|(k, v)| !v.status.comparable() && k.as_str() != "public_ip")
        .map(|(k, v)| format!("{k} ({})", v.status.as_str()))
        .collect();
    if !bad.is_empty() {
        println!("  not collected: {}", bad.join(", "));
    }
}
