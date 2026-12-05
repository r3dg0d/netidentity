use crate::cli::BaselineCmd;
use crate::commands::Ctx;
use crate::exit_codes::AppError;
use crate::output::{human, print_json};
use crate::sanitize::redact_snapshot;
use anyhow::Result;

pub fn run(ctx: &mut Ctx, cmd: &BaselineCmd) -> Result<i32> {
    match cmd {
        BaselineCmd::Save { name, from, force } => {
            let snap = match from {
                Some(spec) => ctx.resolve(spec)?,
                None => ctx.collect_live(Some(name.clone())),
            };
            if ctx.cli.dry_run {
                human(
                    ctx.out,
                    &format!(
                        "dry-run: would save baseline '{name}' from snapshot {}",
                        snap.id
                    ),
                );
                return Ok(0);
            }
            let (store, lock) = ctx.lock()?;
            let path = store
                .save_baseline(&lock, name, &snap, *force)
                .map_err(|e| {
                    if e.to_string().contains("already exists") {
                        AppError::Refused(format!(
                            "baseline '{name}' exists (use --force to replace)"
                        ))
                        .into()
                    } else {
                        e
                    }
                })?;
            if ctx.out.json {
                print_json(
                    ctx.out,
                    &serde_json::json!({
                        "schema_version": 1, "kind": "netidentity.baseline", "action": "saved",
                        "name": name, "snapshot_id": snap.id, "path": path,
                    }),
                )?;
            } else {
                human(
                    ctx.out,
                    &format!("saved baseline '{name}' ({})", path.display()),
                );
            }
        }
        BaselineCmd::List => {
            let store = ctx.store()?.clone();
            let (list, errors) = store.list_baselines();
            let items: Vec<_> = list
                .iter()
                .map(|(m, s)| {
                    serde_json::json!({
                        "name": s.label, "snapshot_id": m.id, "created_at": m.created_at,
                    })
                })
                .collect();
            if ctx.out.json {
                print_json(
                    ctx.out,
                    &serde_json::json!({
                        "schema_version": 1, "kind": "netidentity.baselines",
                        "baselines": items, "unreadable": errors,
                    }),
                )?;
            } else if !ctx.out.quiet {
                if items.is_empty() {
                    println!("no baselines saved");
                }
                for (m, s) in &list {
                    println!(
                        "  {:<20} {}  {}",
                        s.label.as_deref().unwrap_or("?"),
                        m.created_at,
                        m.id
                    );
                }
            }
        }
        BaselineCmd::Show { name } => {
            let s = ctx
                .store()?
                .load_baseline(name)?
                .ok_or_else(|| AppError::NotFound(format!("baseline not found: {name}")))?;
            let s = redact_snapshot(&s, &ctx.redact);
            if ctx.out.json {
                print_json(ctx.out, &s)?;
            } else if !ctx.out.quiet {
                super::snapshot::print_human(&s);
            }
        }
        BaselineCmd::Delete { name } => {
            if ctx.cli.dry_run {
                human(ctx.out, &format!("dry-run: would delete baseline '{name}'"));
                return Ok(0);
            }
            let (store, lock) = ctx.lock()?;
            if !store.delete_baseline(&lock, name)? {
                return Err(AppError::NotFound(format!("baseline not found: {name}")).into());
            }
            if ctx.out.json {
                print_json(
                    ctx.out,
                    &serde_json::json!({
                        "schema_version": 1, "kind": "netidentity.baseline", "action": "deleted", "name": name,
                    }),
                )?;
            } else {
                human(ctx.out, &format!("deleted baseline '{name}'"));
            }
        }
    }
    Ok(0)
}
