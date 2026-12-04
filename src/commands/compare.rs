use crate::cli::CompareArgs;
use crate::commands::Ctx;
use crate::compare::{self, redact_comparison, Comparison};
use crate::exit_codes::{AppError, CHANGES_FOUND, REFUSED};
use crate::model::Snapshot;
use crate::output::{human, print_json};
use anyhow::Result;
use std::io::{BufRead, IsTerminal};

pub fn run(ctx: &mut Ctx, a: &CompareArgs) -> Result<i32> {
    let before: Snapshot = if let Some(name) = &a.baseline {
        ctx.store()?
            .load_baseline(name)?
            .ok_or_else(|| AppError::NotFound(format!("baseline not found: {name}")))?
    } else if let Some(spec) = a.left.as_ref().or(a.before.as_ref()) {
        ctx.resolve(spec)?
    } else {
        return Err(AppError::Usage(
            "give two snapshots, --before/--after, or --baseline NAME".into(),
        )
        .into());
    };
    let after = match a.right.as_ref().or(a.after.as_ref()) {
        Some(spec) => ctx.resolve(spec)?,
        None => {
            human(ctx.out, "comparing against a live collection (not saved)");
            ctx.collect_live(None)
        }
    };
    let c = compare::compare(&before, &after);
    emit(ctx, &c)?;
    Ok(if a.exit_code && !c.changes.is_empty() {
        CHANGES_FOUND
    } else {
        0
    })
}

pub fn emit(ctx: &Ctx, c: &Comparison) -> Result<()> {
    let c = redact_comparison(c, &ctx.redact);
    if ctx.out.json {
        return print_json(ctx.out, &c);
    }
    if ctx.out.quiet {
        return Ok(());
    }
    println!(
        "compare {} ({}) → {} ({})",
        c.before.label.as_deref().unwrap_or(&c.before.id),
        c.before.created_at,
        c.after.label.as_deref().unwrap_or(&c.after.id),
        c.after.created_at
    );
    if c.changes.is_empty() {
        println!("  no changes in the compared sections");
    }
    for ch in &c.changes {
        let sym = match ch.kind.as_str() {
            "added" => "+",
            "removed" => "-",
            "renamed" => ">",
            _ => "~",
        };
        match (&ch.before, &ch.after) {
            (Some(b), Some(a)) => println!("  {sym} [{}] {}: {b} → {a}", ch.category, ch.subject),
            (Some(v), None) | (None, Some(v)) => {
                println!("  {sym} [{}] {}: {v}", ch.category, ch.subject)
            }
            _ => println!("  {sym} [{}] {}", ch.category, ch.subject),
        }
    }
    if c.ignored_temporary_ipv6_changes > 0 {
        println!(
            "  ({} temporary IPv6 address change(s) ignored)",
            c.ignored_temporary_ipv6_changes
        );
    }
    for n in &c.not_compared {
        println!("  ? {} not compared: {}", n.section, n.reason);
    }
    for cv in &c.caveats {
        println!("  note: {cv}");
    }
    println!("VPN:");
    for o in &c.vpn.observations {
        println!("  - {o}");
    }
    for l in &c.vpn.limitations {
        println!("  (limit) {l}");
    }
    Ok(())
}

/// Guided before/after comparison around a VPN change the user makes.
pub fn vpn_compare(ctx: &mut Ctx, wait: Option<u64>, no_save: bool) -> Result<i32> {
    let save = !no_save && !ctx.cli.dry_run;
    let before = ctx.collect_live(Some("vpn-before".into()));
    if save {
        ctx.save(&before)?;
    }
    eprintln!(
        "Before snapshot taken (VPN {}). Now connect or disconnect your VPN yourself — netidentity will not change it.",
        if before.vpn.active { "active" } else { "not detected" }
    );
    match wait {
        Some(secs) => {
            eprintln!("Waiting {secs}s…");
            let end = std::time::Instant::now() + std::time::Duration::from_secs(secs);
            while std::time::Instant::now() < end {
                if crate::process::interrupted() {
                    return Ok(crate::exit_codes::INTERRUPTED);
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        None => {
            if !std::io::stdin().is_terminal() {
                return Err(AppError::Usage(
                    "vpn-compare needs a terminal to wait for Enter; use --wait SECS in scripts"
                        .into(),
                )
                .into());
            }
            eprintln!("Press Enter when done (or type q + Enter to abort).");
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line)?;
            if line.trim().eq_ignore_ascii_case("q") {
                eprintln!("aborted; no after snapshot taken");
                return Ok(REFUSED);
            }
        }
    }
    let after = ctx.collect_live(Some("vpn-after".into()));
    if save {
        ctx.save(&after)?;
    }
    let c = compare::compare(&before, &after);
    emit(ctx, &c)?;
    Ok(0)
}
